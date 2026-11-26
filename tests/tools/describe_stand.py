#!/usr/bin/env python3
"""Собирает факты о стенде для README. Только читает, ничего не меняет.

Запуск из корня репозитория:
    python3 tests/tools/describe_stand.py [cluster] [objects] [files] [history] [checks]
"""
import json
import pathlib
import re
import subprocess
import sys

NAMESPACES = ("security-pattern", "tenant-a", "tenant-b")
K8S_DIR = pathlib.Path("deploy/k8s")
SERVICES = pathlib.Path("services")
VERIFY = pathlib.Path("evidence/audit_verify.txt")
KINDS = ("deployment,service,configmap,secret,networkpolicy,resourcequota,"
         "limitrange,serviceaccount,role,rolebinding")
AUTO = {("ConfigMap", "kube-root-ca.crt"), ("ServiceAccount", "default")}
RELEVANT = re.compile(
    r"\bkind\s+(create|delete|load|get)\b|calico|tigera|\bdocker\s+(build|buildx)\b"
    r"|\bkubectl\b.*\b(create|apply|label|annotate|kustomize)\b"
    r"|\bvault\s+(kv|secrets|write|operator|policy|auth|login|token)\b|\bopenssl\b|\bhelm\b")
REDACT = [
    (re.compile(r"(--from-literal=[^=\s]+=)\S+"), r"\1<скрыто>"),
    (re.compile(r"(?i)((?:token|password|passwd)\w*\s*[=:]\s*)[^\s'\"&,}]+"), r"\1<скрыто>"),
    (re.compile(r"(Bearer\s+)\S+"), r"\1<скрыто>"),
    (re.compile(r"eyJ[\w-]+\.[\w-]+\.[\w-]+"), "<скрыто>"),
    (re.compile(r"\bhvs\.[\w-]+"), "<скрыто>"),
]


def run(cmd):
    try:
        r = subprocess.run(cmd, text=True, capture_output=True, errors="replace", timeout=60)
    except FileNotFoundError:
        return 127, "", cmd[0] + ": команда не найдена"
    except subprocess.TimeoutExpired:
        return 124, "", "превышено время ожидания"
    return r.returncode, r.stdout, r.stderr.strip()


def show(cmd):
    code, out, err = run(cmd)
    print("$ " + " ".join(cmd))
    print(out.rstrip() if out.strip() else "(пусто)")
    if code != 0 and err:
        print("ошибка: " + err)
    print()


def redact(text):
    for pattern, repl in REDACT:
        text = pattern.sub(repl, text)
    return text


def items(cmd):
    """Объекты из JSON-вывода kubectl: список или одиночный объект."""
    code, out, err = run(cmd)
    if code != 0:
        return None, err
    try:
        data = json.loads(out)
    except ValueError:
        return None, "вывод не является JSON"
    return (data["items"] if "items" in data else [data]), ""


def step_cluster():
    show(["kubectl", "config", "current-context"])
    show(["kind", "get", "clusters"])
    show(["kubectl", "get", "nodes", "-o", "wide"])
    objs, err = items(["kubectl", "get", "deploy,ds", "-A", "-o", "json"])
    if objs is None:
        print("ошибка: " + err + "\n")
        return
    print("Образы Deployment и DaemonSet:")
    for o in objs:
        spec = o["spec"]["template"]["spec"]
        images = [c["image"] for c in spec.get("initContainers", []) + spec["containers"]]
        print("  {}/{} ({}): {}".format(o["metadata"]["namespace"], o["metadata"]["name"],
                                        o["kind"], ", ".join(sorted(set(images)))))
    print()


def manifest_objects():
    """(kind, namespace, name) всех объектов из манифестов deploy/k8s."""
    sources = [["-f", str(p)] for p in sorted(K8S_DIR.glob("*.yaml"))
               if p.name != "kustomization.yaml"]
    sources += [["-k", str(p.parent)] for p in sorted(K8S_DIR.rglob("kustomization.yaml"))]
    known = set()
    for src in sources:
        objs, err = items(["kubectl", "apply", "--dry-run=client", "-o", "json"] + src)
        if objs is None:
            print("  не разобран {}: {}".format(src[1], err.splitlines()[-1] if err else ""))
            continue
        for o in objs:
            meta = o["metadata"]
            known.add((o["kind"], meta.get("namespace", ""), meta["name"]))
    return known


def step_objects():
    known = manifest_objects()
    for ns in NAMESPACES:
        print("--- " + ns)
        objs, err = items(["kubectl", "-n", ns, "get", KINDS, "-o", "json"])
        if objs is None:
            print("  ошибка: " + err)
            continue
        for o in objs:
            kind, name = o["kind"], o["metadata"]["name"]
            if (kind, name) in AUTO:
                continue
            in_manifest = (kind, ns, name) in known or (kind, "", name) in known
            keys = ""
            if kind in ("Secret", "ConfigMap"):      # только имена ключей, без значений
                keys = "  ключи: " + ", ".join(sorted(o.get("data") or {}))
            print("  {:<8} {:<15} {}{}".format("" if in_manifest else "ВРУЧНУЮ", kind, name, keys))
    print()


def step_files():
    print("Файлы в {}:".format(K8S_DIR))
    for path in sorted(K8S_DIR.rglob("*")):
        if path.is_file() and path.name != ".DS_Store":
            print("  " + str(path))
    print()
    for path in sorted(K8S_DIR.rglob("kustomization.yaml")):
        print("--- " + str(path))
        print(redact(path.read_text(encoding="utf-8", errors="replace")).rstrip() + "\n")

    kind_found = False
    candidates = set(pathlib.Path(".").glob("*.y*ml")) | set(pathlib.Path("deploy").rglob("*.y*ml"))
    for path in sorted(candidates):
        text = path.read_text(encoding="utf-8", errors="replace")
        if "kind.x-k8s.io" in text:
            kind_found = True
            print("--- {} (конфиг kind)".format(path))
            print(text.rstrip() + "\n")
    if not kind_found:
        print("Конфиг kind в репозитории не найден.\n")

    makefile = pathlib.Path("Makefile")
    if makefile.exists():
        targets = re.findall(r"^([\w.-]+):", makefile.read_text(errors="replace"), re.M)
        print("Makefile, цели: " + ", ".join(targets))
    else:
        print("Makefile: нет")
    readmes = sorted(pathlib.Path(".").glob("README*"))
    if not readmes:
        print("README: нет")
    for path in readmes:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        print("{}: {} строк, заголовки:".format(path, len(lines)))
        for line in lines:
            if line.startswith("#"):
                print("  " + line)
    print("\nВерсии psycopg в requirements:")
    for path in sorted(SERVICES.glob("*/requirements*.txt")):
        for line in path.read_text(errors="replace").splitlines():
            if "psycopg" in line:
                print("  {}: {}".format(path, line.strip()))
    print()


def step_history():
    path = pathlib.Path.home() / ".zsh_history"
    if not path.exists():
        print("Нет файла {}\n".format(path))
        return
    text = path.read_bytes().decode("utf-8", errors="replace").replace("\\\n", " ")
    seen, found = set(), []
    for line in text.splitlines():
        line = re.sub(r"^: \d+:\d+;", "", line).strip()
        if RELEVANT.search(line) and line not in seen:
            seen.add(line)
            found.append(redact(line))
    for line in found[-80:]:
        print("  " + line[:300])
    print("\nНайдено команд: {}, показаны последние {}\n".format(len(found), min(len(found), 80)))


def step_checks():
    if VERIFY.exists():
        print("{}: {}".format(VERIFY, VERIFY.read_text(errors="replace").strip()[:300]))
    else:
        print("Нет файла {}".format(VERIFY))
    _, out, _ = run(["git", "ls-files"])
    tracked = [p for p in out.splitlines() if p.endswith(".DS_Store")]
    print(".DS_Store в индексе: " + (", ".join(tracked) if tracked else "нет"))

    print("\nКлиенты аудита (после отправки события нужен raise_for_status):")
    for path in sorted(SERVICES.glob("*/app/*.py")):
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        for i, line in enumerate(lines):
            if "v1/events" in line and not line.strip().startswith("@"):
                checked = any("raise_for_status" in item for item in lines[i:i + 4])
                print("  {}:{}  {}".format(path, i + 1,
                                          "проверяет ответ" if checked else "НЕ проверяет ответ"))
                print("      " + line.strip())
    print()
    show(["git", "status", "--short"])
    show(["git", "log", "--oneline", "-5"])


STEPS = {"cluster": step_cluster, "objects": step_objects, "files": step_files,
         "history": step_history, "checks": step_checks}


def main():
    selected = sys.argv[1:] or list(STEPS)
    unknown = [name for name in selected if name not in STEPS]
    if unknown:
        sys.exit("Неизвестный шаг: {}. Доступны: {}.".format(", ".join(unknown), ", ".join(STEPS)))
    if not K8S_DIR.is_dir():
        sys.exit("Нет каталога {}. Запускай из корня репозитория.".format(K8S_DIR))
    for name, func in STEPS.items():
        if name not in selected:
            continue
        print("===== {} =====".format(name))
        try:
            func()
        except Exception as exc:
            print("ошибка шага: {}\n".format(exc))
    print("Пришли весь этот вывод (блок history сначала просмотри сам).")


if __name__ == "__main__":
    main()
