"""
Загрузка входных наборов данных (задание 5.2).

* Пути определяются относительно корня проекта, а не текущего каталога.
* Отсутствующий файл и повреждённый JSON дают InputError с именем файла,
  а не необработанный traceback.
* Для каждого входного файла считается SHA-256 — он попадает в документы,
  чтобы по отчёту можно было проверить, на каких данных он построен.
"""

import hashlib
import json
from pathlib import Path

# Корень проекта: каталог, в котором лежат data/, programs/, tests/ ...
ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT / "data"

# Имя набора → имя файла. Порядок фиксирован, чтобы вывод был воспроизводимым.
DATA_FILES = {
    "system": "system.json",
    "actors": "actors.json",
    "evidence": "evidence.json",
    "scenarios": "scenarios.json",
    "controls": "controls.json",
    "sources": "sources.json",
}


class InputError(Exception):
    """Ошибка входных данных: файл отсутствует, не читается или не является JSON."""

    def __init__(self, file, message):
        super().__init__(f"{file}: {message}")
        self.file = file
        self.message = message


def sha256_file(path):
    """SHA-256 содержимого файла (шестнадцатеричная строка)."""
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def load_json(path):
    """Читает один JSON-файл в UTF-8; любые ошибки превращаются в InputError с именем файла."""
    path = Path(path)
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        raise InputError(path.name, "файл не найден") from None
    except UnicodeDecodeError:
        raise InputError(path.name, "файл не в кодировке UTF-8") from None
    except OSError as error:
        raise InputError(path.name, f"файл не читается ({error.strerror})") from None
    try:
        return json.loads(text)
    except json.JSONDecodeError as error:
        raise InputError(path.name, f"повреждённый JSON: строка {error.lineno}, столбец {error.colno}: {error.msg}") from None


def load_data(data_dir=DATA_DIR):
    """
    Загружает все наборы. Возвращает (data, hashes):
        data   — словарь имя_набора → содержимое JSON;
        hashes — словарь имя_файла → SHA-256.
    """
    data_dir = Path(data_dir)
    data, hashes = {}, {}
    for name, filename in DATA_FILES.items():
        path = data_dir / filename
        data[name] = load_json(path)
        hashes[filename] = sha256_file(path)
    return data, hashes
