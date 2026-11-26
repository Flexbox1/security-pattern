import pathlib
import re
import subprocess
import sys

SERVICES = pathlib.Path("services")
GATEWAY_MAIN = SERVICES / "gateway" / "app" / "main.py"
AUDIT_APP = SERVICES / "audit" / "app"

DB_RE = re.compile(r"psycopg|connect\(|ConnectionPool|DSN", re.I)
HASH_RE = re.compile(r"sha256|hashlib|hmac|prev_hash")
AUDIT_CLIENT_RE = re.compile(r"def audit\(")
PEM_BODY_RE = re.compile(r"[A-Za-z0-9+/=]{40,}")


def show(files, pattern, before, after):
    """Печатает совпадения с контекстом и номерами строк."""
    found = False
    for path in files:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        keep = set()
        for i, line in enumerate(lines):
            if pattern.search(line):
                keep.update(range(max(0, i - before), min(len(lines), i + after + 1)))
        if not keep:
            continue
        found = True
        print(f"--- {path}")
        prev = None
        for i in sorted(keep):
            if prev is not None and i != prev + 1:
                print("      ...")
            print(f"{i + 1:>4}  {lines[i]}")
            prev = i
        print()
    return found


def step_db():
    files = sorted(SERVICES.glob("*/app/*.py"))
    if not files:
        raise RuntimeError(f"В {SERVICES}/*/app/ нет файлов .py.")
    if not show(files, DB_RE, before=2, after=8):
        print("Подключений к БД не найдено. Пришли: ls services/*/app/\n")

    print("Клиент аудита в gateway:")
    if not GATEWAY_MAIN.exists() or not show([GATEWAY_MAIN], AUDIT_CLIENT_RE, before=0, after=12):
        print(f"  функция audit( в {GATEWAY_MAIN} не найдена\n")


def step_hash():
    files = sorted(AUDIT_APP.glob("*.py"))
    if not files:
        raise RuntimeError(f"В {AUDIT_APP} нет файлов .py.")
    if not show(files, HASH_RE, before=3, after=12):
        print("Расчёт хеша в audit не найден.\n")


def git(*args):
    return subprocess.run(
        ["git", *args], text=True, capture_output=True, errors="replace"
    )


def has_real_private_key(text):
    """True, если после заголовка приватного ключа идёт тело, а не плейсхолдер."""
    lines = [line.strip() for line in text.splitlines()]
    for i, line in enumerate(lines):
        if line.startswith("-----BEGIN") and "PRIVATE KEY" in line:
            body = next((item for item in lines[i + 1:] if item), "")
            if PEM_BODY_RE.fullmatch(body):
                return True
    return False


def step_git():
    marker = "PRIVATE KEY" + "-----"
    log = git("log", "--all", "--format=@%h", "--name-only", "-S" + marker)
    if log.returncode != 0:
        raise RuntimeError(log.stderr.strip())

    leaks, commit = [], None
    for line in log.stdout.splitlines():
        line = line.strip()
        if line.startswith("@"):
            commit = line[1:]
        elif line and commit:
            blob = git("show", f"{commit}:{line}")
            if blob.returncode == 0 and has_real_private_key(blob.stdout):
                leaks.append((commit, line))

    if leaks:
        print("Настоящий приватный ключ ЕСТЬ в истории:")
        for commit, path in leaks:
            print(f"  {commit}  {path}")
        print("Не пушь. Такой ключ считается раскрытым: до пуша нужна новая пара ключей\n"
              "и пересоздание svc-secrets. Пришли этот вывод, дам команды.")
    else:
        print("Приватных ключей в истории нет.")

    tracked = [
        path for path in git("ls-files").stdout.splitlines()
        if path.endswith(".pem") or pathlib.PurePosixPath(path).name == ".DS_Store"
    ]
    if tracked:
        print("Всё ещё отслеживаются (после коммита шага 2 должны исчезнуть):")
        for path in tracked:
            print(f"  {path}")
    else:
        print("*.pem и .DS_Store не отслеживаются.")

    for sample in (".DS_Store", "deploy/.DS_Store", "x.pem"):
        ignored = git("check-ignore", "-q", "--no-index", sample).returncode == 0
        print(f".gitignore: {sample:<17} {'игнорируется' if ignored else 'НЕ игнорируется'}")

    status = git("status", "--porcelain").stdout.strip()
    if status:
        print("Есть незакоммиченные изменения:")
        print("\n".join("  " + line for line in status.splitlines()))
    else:
        print("Рабочее дерево чистое.")
    print()


STEPS = {"db": step_db, "hash": step_hash, "git": step_git}


def main():
    selected = sys.argv[1:] or list(STEPS)
    unknown = [name for name in selected if name not in STEPS]
    if unknown:
        sys.exit(f"Неизвестный шаг: {', '.join(unknown)}. Доступны: {', '.join(STEPS)}.")
    if not SERVICES.is_dir():
        sys.exit(f"Нет каталога {SERVICES}. Запускай из корня репозитория.")

    failed = False
    for name in STEPS:
        if name not in selected:
            continue
        print(f"===== {name} =====")
        try:
            STEPS[name]()
        except RuntimeError as exc:
            print(f"ошибка: {exc}\n")
            failed = True

    print("Пришли весь этот вывод.")
    if failed:
        sys.exit(1)


if __name__ == "__main__":
    main()