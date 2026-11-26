import argparse
import difflib
import pathlib
import re
import subprocess
import sys

NS = "security-pattern"
MANIFEST = pathlib.Path("deploy/k8s/50-backends.yaml")
CONFIGMAP = "postgres-initdb"
VOLUME_ITEM = "- { name: initdb, configMap: { name: %s } }" % CONFIGMAP
MOUNT_ITEM = "- { name: initdb, mountPath: /docker-entrypoint-initdb.d, readOnly: true }"
IMAGE_RE = re.compile(r"^\s*(?:-\s+)?image:\s*[\"']?postgres\b")


def indent(line):
    return len(line) - len(line.lstrip(" "))


def is_content(line):
    stripped = line.strip()
    return bool(stripped) and not stripped.startswith("#")


def manual(reason):
    sys.exit(
        f"{reason}\nФайл не изменён. Добавь строки вручную по схеме из комментария "
        "в начале скрипта или пришли: sed -n 1,32p " + str(MANIFEST)
    )


def into_existing_list(lines, key_idx, item, offset):
    """Возвращает вставку item первым элементом уже существующего списка."""
    key = lines[key_idx]
    inline = key.split(":", 1)[1].split("#", 1)[0].strip()
    if inline:
        manual(f"Строка {key_idx + 1}: список записан в одну строку ({key.strip()}).")
    following = next((l for l in lines[key_idx + 1:] if is_content(l)), "")
    if following.lstrip().startswith("-"):
        item_indent = indent(following)
    else:
        item_indent = indent(key) + offset
    return key_idx + 1, [" " * item_indent + item]


def patch(text):
    lines = text.splitlines()

    img = next((i for i, l in enumerate(lines) if IMAGE_RE.match(l)), None)
    if img is None:
        manual("Не нашёл строку image: postgres.")

    # границы YAML-документа с Deployment postgres
    start = max((i + 1 for i in range(img) if lines[i].strip() == "---"), default=0)
    end = next((i for i in range(img, len(lines)) if lines[i].strip() == "---"), len(lines))

    if any(CONFIGMAP in l for l in lines[start:end]):
        return None

    field_indent = indent(lines[img]) + (2 if lines[img].lstrip().startswith("-") else 0)

    cont = next(
        (i for i in range(img, start - 1, -1)
         if lines[i].split("#", 1)[0].strip() == "containers:"),
        None,
    )
    if cont is None:
        manual("Не нашёл строку containers: над image: postgres.")
    pod_indent = indent(lines[cont])

    # стиль списков в файле: элементы на уровне ключа или со сдвигом на 2
    first_item = next((l for l in lines[cont + 1:end] if is_content(l)), "")
    offset = indent(first_item) - pod_indent if first_item.lstrip().startswith("-") else 2
    if offset not in (0, 2):
        offset = 2

    # конец блока контейнера postgres
    block_end = img + 1
    while block_end < end and (
        not is_content(lines[block_end]) or indent(lines[block_end]) >= field_indent
    ):
        block_end += 1
    while not is_content(lines[block_end - 1]):
        block_end -= 1

    mounts = next(
        (i for i in range(cont, block_end)
         if lines[i].strip().startswith("volumeMounts:") and indent(lines[i]) == field_indent),
        None,
    )
    volumes = next(
        (i for i in range(start, end)
         if lines[i].strip().startswith("volumes:") and indent(lines[i]) == pod_indent),
        None,
    )

    inserts = []
    if mounts is None:
        inserts.append((block_end, [
            " " * field_indent + "volumeMounts:",
            " " * (field_indent + offset) + MOUNT_ITEM,
        ]))
    else:
        inserts.append(into_existing_list(lines, mounts, MOUNT_ITEM, offset))

    if volumes is None:
        inserts.append((cont, [
            " " * pod_indent + "volumes:",
            " " * (pod_indent + offset) + VOLUME_ITEM,
        ]))
    else:
        inserts.append(into_existing_list(lines, volumes, VOLUME_ITEM, offset))

    for idx, new_lines in sorted(inserts, reverse=True):
        lines[idx:idx] = new_lines

    return "\n".join(lines) + ("\n" if text.endswith("\n") else "")


def kubectl(*args):
    return subprocess.run(["kubectl", "-n", NS, *args], text=True, capture_output=True)


def main():
    parser = argparse.ArgumentParser(description="Добавить том initdb в Deployment postgres")
    parser.add_argument("--write", action="store_true", help="записать правку в файл и проверить")
    args = parser.parse_args()

    if not MANIFEST.exists():
        sys.exit(f"Нет файла {MANIFEST}. Запускай из корня репозитория.")

    original = MANIFEST.read_text(encoding="utf-8")
    patched = patch(original)
    if patched is None:
        print(f"В {MANIFEST} уже есть {CONFIGMAP}, менять нечего.")
        return

    print("\n".join(difflib.unified_diff(
        original.splitlines(), patched.splitlines(), "до", "после", lineterm="", n=4,
    )))

    if not args.write:
        print("\nФайл не изменён. Если вставки стоят как в схеме, запусти с ключом --write.")
        return

    MANIFEST.write_text(patched, encoding="utf-8")

    check = kubectl("apply", "--dry-run=server", "-f", str(MANIFEST))
    if check.returncode != 0:
        MANIFEST.write_text(original, encoding="utf-8")
        sys.exit(
            "Кластер не принял манифест, файл возвращён в исходное состояние:\n"
            + check.stderr.strip()
        )
    print("\nПроверка dry-run:")
    print(check.stdout.strip())

    drift = kubectl("diff", "-f", str(MANIFEST))
    if drift.returncode == 0:
        print("\nМанифест совпадает с состоянием кластера.")
    elif drift.returncode == 1:
        print("\nМанифест отличается от кластера (пришли этот вывод, если отличия в postgres):")
        print(drift.stdout.strip())
    else:
        print("\nkubectl diff не выполнился:", drift.stderr.strip())

    print(f"\nГотово: {MANIFEST} обновлён. Дальше повтори e2e и запусти postgres_initdb.py audit.")


if __name__ == "__main__":
    main()