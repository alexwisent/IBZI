"""
Хранение проектов (задания 6.1 и 6.5).

    data/examples/   — исходные примеры (только чтение);
    projects/        — пользовательские сохранения (по файлу на проект);
    exports/         — экспорт карточек, схем и JSON.

Запись атомарная: сначала временный файл, затем замена. Ошибочный импорт
не записывает ничего, поэтому ранее сохранённые проекты не теряются.
"""

import copy
import json
import os
from pathlib import Path

from archlab.catalog import ROOT
from archlab.models import now_iso, slug
from archlab.validation import format_issues, parse_json, validate_project

EXAMPLES = ROOT / "data" / "examples"
PROJECTS = Path(os.environ.get("ARCHLAB_PROJECTS") or ROOT / "projects")   # можно переопределить для тестов
EXPORTS = ROOT / "exports"


class StorageError(Exception):
    def __init__(self, message, issues=None):
        super().__init__(message)
        self.issues = issues or []


def _path(pid, base=None):
    if not pid or any(ch in pid for ch in "/\\.") :
        raise StorageError(f"недопустимый id проекта «{pid}»")
    return (base or PROJECTS) / f"{pid}.json"


def write_json_atomic(path, obj):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(obj, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, path)
    return path


def list_examples():
    out = []
    for f in sorted(EXAMPLES.glob("*.json")):
        data = json.loads(f.read_text(encoding="utf-8"))
        out.append({"file": f.stem, "id": data["id"], "name": data["name"], "case": data.get("case", "")})
    return out


def load_example(name):
    path = EXAMPLES / f"{name}.json"
    if not path.exists():
        raise StorageError(f"пример «{name}» не найден")
    return json.loads(path.read_text(encoding="utf-8"))


def list_projects(base=None):
    base = base or PROJECTS
    out = []
    for f in sorted(base.glob("*.json")):
        try:
            data = json.loads(f.read_text(encoding="utf-8"))
            out.append({"id": data["id"], "name": data["name"], "revision": data.get("revision"),
                        "updated_at": data.get("meta", {}).get("updated_at"),
                        "has_final": data["versions"].get("final") is not None})
        except (OSError, ValueError, KeyError):
            out.append({"id": f.stem, "name": "(файл повреждён)", "revision": None, "updated_at": None, "has_final": False})
    return out


def load(pid, base=None):
    path = _path(pid, base)
    if not path.exists():
        raise StorageError(f"проект «{pid}» не найден")
    data, issues = parse_json(path.read_text(encoding="utf-8"), path.name)
    if issues:
        raise StorageError(format_issues(issues), issues)
    return data


def save(project, base=None):
    """Сохраняет проект только после валидации: некорректный вход не записывается."""
    issues = validate_project(project)
    if issues:
        raise StorageError(format_issues(issues), issues)
    return write_json_atomic(_path(project["id"], base), project)


def exists(pid, base=None):
    return _path(pid, base).exists()


def unique_id(pid, base=None):
    candidate, n = pid, 2
    while exists(candidate, base):
        candidate, n = f"{pid}-{n}", n + 1
    return candidate


def copy_project(pid, new_name=None, base=None):
    """Копия проекта с новым id; связи внутри копии не меняются."""
    project = copy.deepcopy(load(pid, base))
    project["name"] = new_name or f"{project['name']} (копия)"
    project["id"] = unique_id(slug(project["name"]), base)
    project["revision"] = 1
    project["meta"] = {"created_at": now_iso(), "updated_at": now_iso(), "copied_from": pid}
    save(project, base)
    return project


def import_json(text, base=None):
    """
    Импорт JSON в НОВЫЙ проект. При любой ошибке ничего не записывается
    и возвращается список ошибок; ранее сохранённые проекты не затрагиваются.
    """
    data, issues = parse_json(text, "импорт")
    if issues:
        raise StorageError(format_issues(issues), issues)
    issues = validate_project(data)
    if issues:
        raise StorageError(format_issues(issues), issues)
    data["id"] = unique_id(data["id"], base)
    data.setdefault("meta", {})["imported_at"] = now_iso()
    save(data, base)
    return data


def export_json(project):
    return json.dumps(project, ensure_ascii=False, indent=2) + "\n"
