import argparse
import datetime
import json
import pathlib
import subprocess
import sys
import time

NS = "security-pattern"
INITDB_DIR = pathlib.Path("deploy/compose/initdb")
CONFIGMAP = "postgres-initdb"
EVIDENCE_DIR = pathlib.Path("evidence")
EXPECTED_EVENTS = ("AUTH_SUCCESS", "SANDBOX_STARTED", "SANDBOX_FINISHED")


def kubectl(*args, stdin=None, check=True):
    result = subprocess.run(
        ["kubectl", "-n", NS, *args], input=stdin, text=True, capture_output=True
    )
    if check and result.returncode != 0:
        sys.exit(f"kubectl {' '.join(args)}\n{result.stderr.strip()}")
    return result.stdout


def psql(sql, *flags, check=True):
    return kubectl(
        "exec", "deploy/postgres", "--",
        "psql", "-U", "app", "-d", "security", "-v", "ON_ERROR_STOP=1", *flags, "-c", sql,
        check=check,
    )


def cmd_audit(_args):
    raw = psql(
        "SELECT coalesce(json_agg(t ORDER BY seq), '[]') FROM ("
        "SELECT seq, service, event_type, tenant_id, object_id, reason_code, prev_hash, hash "
        "FROM audit_events) t",
        "-At",
    )
    rows = json.loads(raw)
    if not rows:
        sys.exit("Журнал аудита пуст.")

    for r in rows:
        print(
            f"{r['seq']:>3}  {r['service']:<14} {r['event_type']:<18} "
            f"{r['tenant_id'] or '-':<9} {r['reason_code'] or '-':<22} {r['object_id'] or ''}"
        )

    broken = [
        cur["seq"]
        for prev, cur in zip(rows, rows[1:])
        if cur["prev_hash"] != prev["hash"]
    ]
    seen = {r["event_type"] for r in rows if r["tenant_id"] == "tenant-a"}
    missing = [e for e in EXPECTED_EVENTS if e not in seen]

    print(f"\nЗаписей: {len(rows)}")
    print("Цепочка prev_hash -> hash:", "связна" if not broken else f"разрыв на seq {broken}")
    print("События tenant-a:", "все на месте" if not missing else f"нет {missing}")
    if broken or missing:
        sys.exit(1)


def save_audit_dump():
    dump = psql("SELECT * FROM audit_events ORDER BY seq", "-x", check=False)
    if not dump.strip():
        print("Журнал аудита не сохранён: таблицы нет или она пуста.")
        return
    EVIDENCE_DIR.mkdir(exist_ok=True)
    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    path = EVIDENCE_DIR / f"audit_events_{stamp}.txt"
    path.write_text(dump, encoding="utf-8")
    print(f"Журнал аудита сохранён: {path}")


def wait_for_tables(timeout=90):
    deadline = time.time() + timeout
    while time.time() < deadline:
        out = psql("SELECT to_regclass('audit_events') IS NOT NULL", "-At", check=False)
        if out.strip() == "t":
            return True
        time.sleep(3)
    return False


def cmd_apply(args):
    files = sorted(INITDB_DIR.glob("*.sql"))
    if not files:
        sys.exit(f"В {INITDB_DIR} нет *.sql. Запускай из корня репозитория.")
    if not args.yes:
        sys.exit(
            "Перезапуск postgres сотрёт данные, если у него нет постоянного тома.\n"
            "Сохрани вывод сетевого теста и e2e, затем запусти с ключом --yes."
        )

    save_audit_dump()

    manifest = kubectl(
        "create", "configmap", CONFIGMAP,
        *[f"--from-file={f}" for f in files],
        "--dry-run=client", "-o", "yaml",
    )
    print(kubectl("apply", "-f", "-", stdin=manifest).strip())

    container = kubectl(
        "get", "deploy", "postgres",
        "-o", "jsonpath={.spec.template.spec.containers[0].name}",
    ).strip()
    patch = {
        "spec": {"template": {"spec": {
            "volumes": [{"name": "initdb", "configMap": {"name": CONFIGMAP}}],
            "containers": [{
                "name": container,
                "volumeMounts": [{
                    "name": "initdb",
                    "mountPath": "/docker-entrypoint-initdb.d",
                    "readOnly": True,
                }],
            }],
        }}}
    }
    print(kubectl("patch", "deploy", "postgres", "--type=strategic", "-p", json.dumps(patch)).strip())
    print(kubectl("rollout", "status", "deploy/postgres", "--timeout=120s").strip())

    if not wait_for_tables():
        sys.exit(
            "Таблица audit_events не появилась. Смотри логи:\n"
            f"  kubectl -n {NS} logs deploy/postgres --tail 40"
        )
    print(psql(r"\dt"))
    print("Готово. Теперь повтори e2e: данные в БД могли быть сброшены.")


def main():
    parser = argparse.ArgumentParser(description="Аудит и постоянная инициализация БД стенда")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("audit", help="показать журнал и проверить цепочку хешей").set_defaults(func=cmd_audit)

    apply_parser = sub.add_parser("apply", help="смонтировать initdb/*.sql в postgres")
    apply_parser.add_argument("--yes", action="store_true", help="подтвердить перезапуск postgres")
    apply_parser.set_defaults(func=cmd_apply)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()