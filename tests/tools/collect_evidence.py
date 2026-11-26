import argparse
import datetime
import os
import pathlib
import subprocess
import sys
import time
import urllib.request

NS = "security-pattern"
PROBE_MANIFEST = pathlib.Path("deploy/k8s/tests/netpol-probe.yaml")
AUDIT_TOOL = pathlib.Path("tests/tools/postgres_initdb.py")
EVIDENCE = pathlib.Path("evidence")
BASE = os.environ.get("E2E_BASE", "http://localhost:18080")

# (хост, порт, ожидается ли доступ из песочницы tenant-a)
TARGETS = [
    ("security.security-pattern", 8443, True),
    ("gateway.security-pattern", 8080, False),
    ("authorization.security-pattern", 8080, False),
    ("audit.security-pattern", 8080, False),
    ("postgres.security-pattern", 5432, False),
    ("vault.security-pattern", 8200, False),
    ("<TARGET_IP>", 8080, False),
    ("1.1.1.1", 443, False),
]


def run(cmd, check=False, env=None):
    result = subprocess.run(cmd, text=True, capture_output=True, env=env)
    if check and result.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd)}\n{result.stderr.strip()}")
    return result


def save(name, stamp, text):
    EVIDENCE.mkdir(exist_ok=True)
    path = EVIDENCE / f"{name}_{stamp}.txt"
    path.write_text(text, encoding="utf-8")
    print(f"  сохранено: {path}")


def step_netpol(stamp):
    if not PROBE_MANIFEST.exists():
        raise RuntimeError(f"Нет файла {PROBE_MANIFEST}. Запускай из корня репозитория.")

    lines = [f"Сетевой тест изоляции, {stamp}", "Источник: pod/probe в tenant-a (role=sandbox)", ""]
    ok = True
    run(["kubectl", "apply", "-f", str(PROBE_MANIFEST)], check=True)
    try:
        run(["kubectl", "-n", "tenant-a", "wait", "--for=condition=Ready",
             "pod/probe", "--timeout=90s"], check=True)
        run(["kubectl", "-n", "tenant-b", "wait", "--for=condition=Ready",
             "pod/target", "--timeout=90s"], check=True)
        target_ip = run(["kubectl", "-n", "tenant-b", "get", "pod", "target",
                         "-o", "jsonpath={.status.podIP}"], check=True).stdout.strip()
        if not target_ip:
            raise RuntimeError("У пода target нет IP.")

        # контроль: exec в probe работает, target действительно слушает порт
        run(["kubectl", "-n", "tenant-a", "exec", "probe", "--", "true"], check=True)
        listening = run(["kubectl", "-n", "tenant-b", "exec", "target", "--",
                         "nc", "-z", "-w", "3", "127.0.0.1", "8080"])
        if listening.returncode != 0:
            raise RuntimeError("target не слушает 8080: BLOCKED для него ничего бы не доказал.\n"
                               "Смотри: kubectl -n tenant-b logs target")
        lines += [f"Контроль: target ({target_ip}) слушает 8080 изнутри своего пода", ""]
        time.sleep(1)  # слушатель в target перезапускается после каждого соединения

        for host, port, expect_open in TARGETS:
            host = target_ip if host == "<TARGET_IP>" else host
            result = run(["kubectl", "-n", "tenant-a", "exec", "probe", "--",
                          "nc", "-z", "-w", "3", host, str(port)])
            stderr = " | ".join(result.stderr.strip().splitlines())
            if result.returncode == 0:
                state = "OPEN"
            elif "bad address" in stderr:
                state = "DNS_FAIL"
            else:
                state = "BLOCKED"
            expected = "OPEN" if expect_open else "BLOCKED"
            match = state == expected
            ok = ok and match
            line = f"{state:<8} {host}:{port:<5} ожидалось {expected:<8} {'ok' if match else 'НЕ СОВПАЛО'}"
            print("  " + line)
            lines.append(line + (f"    [{stderr}]" if stderr else ""))

        pods = run(["kubectl", "get", "pods", "-A", "-o", "wide"]).stdout.splitlines()
        lines += ["", "Поды Calico и тестовые поды:"]
        lines += [p for p in pods if any(k in p for k in ("calico", "probe", "target"))]
        lines += ["", "NetworkPolicy в tenant-a:",
                  run(["kubectl", "-n", "tenant-a", "describe", "networkpolicy"]).stdout]
    finally:
        run(["kubectl", "delete", "-f", str(PROBE_MANIFEST), "--wait=false"])

    lines.insert(2, f"Итог: {'соответствует ожиданию' if ok else 'ЕСТЬ РАСХОЖДЕНИЯ'}")
    save("netpol", stamp, "\n".join(lines) + "\n")
    return ok


def max_seq():
    result = run(["kubectl", "-n", NS, "exec", "deploy/postgres", "--",
                  "psql", "-U", "app", "-d", "security", "-At",
                  "-c", "SELECT coalesce(max(seq), 0) FROM audit_events"], check=True)
    return int(result.stdout.strip())


def step_e2e(stamp):
    try:
        urllib.request.urlopen(BASE + "/health", timeout=3).read()
    except Exception as exc:
        raise RuntimeError(
            f"Gateway недоступен по {BASE} ({exc}). Подними проброс:\n"
            f"  kubectl port-forward -n {NS} svc/gateway 18080:8080 >/dev/null 2>&1 &"
        )

    before = max_seq()
    env = dict(os.environ, E2E_BASE=BASE, E2E_TARGET="k8s")
    result = run([sys.executable, "-m", "pytest", "tests/e2e", "-v"], env=env)
    after = max_seq()

    summary = result.stdout.strip().splitlines()[-1] if result.stdout.strip() else "нет вывода"
    print("  " + summary)
    print(f"  записи аудита этого прогона: seq {before + 1}-{after}")
    save("pytest_e2e_k8s", stamp,
         f"E2E_BASE={BASE} E2E_TARGET=k8s, {stamp}\n\n{result.stdout}{result.stderr}\n"
         f"Записи аудита этого прогона: seq {before + 1}-{after}\n")
    return result.returncode == 0


def step_audit(stamp):
    if not AUDIT_TOOL.exists():
        raise RuntimeError(f"Нет файла {AUDIT_TOOL}.")
    result = run([sys.executable, str(AUDIT_TOOL), "audit"])
    tail = result.stdout.strip().splitlines()[-3:]
    for line in tail:
        print("  " + line)
    save("audit", stamp, result.stdout + result.stderr)
    return result.returncode == 0


STEPS = {"netpol": step_netpol, "e2e": step_e2e, "audit": step_audit}


def main():
    parser = argparse.ArgumentParser(description="Собрать доказательства для главы 4 в evidence/")
    parser.add_argument("steps", nargs="*", choices=[*STEPS, []],
                        help="какие шаги выполнить (по умолчанию все)")
    args = parser.parse_args()
    selected = args.steps or list(STEPS)

    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    results = {}
    for name in STEPS:
        if name not in selected:
            continue
        print(f"== {name}")
        try:
            results[name] = STEPS[name](stamp)
        except RuntimeError as exc:
            print(f"  ошибка: {exc}")
            results[name] = False

    print("\nИтог:")
    for name, passed in results.items():
        print(f"  {name:<7} {'ok' if passed else 'НЕ ПРОШЁЛ'}")
    if not all(results.values()):
        sys.exit(1)
    print("\nВсе три файла лежат в evidence/. Дальше шаг 2 из комментария в начале скрипта.")


if __name__ == "__main__":
    main()