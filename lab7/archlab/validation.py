"""
Задание 1.4. Валидатор проекта.

Различаются три класса сообщений:
    error   — ошибочный вход: проект нельзя использовать, пока ошибка не
              исправлена (нет поля, дубликат id, ссылка в пустоту, неверный
              тип, порт вне 1–65535, строка «false» вместо false);
    remark  — архитектурное замечание (публичная БД и т. п.) — выдаёт analysis.py;
    unknown — неизвестность (tls = null, ответ «не знаю») — допустима,
              но не заменяется безопасным значением.

Этот модуль проверяет только вход (класс error). Каждая ошибка указывает
раздел, объект, поле, код и текст.
"""

import json

from archlab import catalog, questionnaire
from archlab.models import (ASSET_FIELDS, IDENTITY_KINDS, KINDS, OPERATIONS, SCOPES, TRANSPORTS, VERSION_LABELS)


class Issues:
    def __init__(self):
        self.items = []

    def add(self, section, object_id, field, code, message):
        self.items.append({"cls": "error", "section": section, "object_id": object_id, "field": field,
                           "code": code, "message": message})


def _strict(value, kind):
    """Строгая проверка типа: bool не принимается за int, строка «false» — не bool."""
    if kind == "str":
        return type(value) is str and value.strip() != ""
    if kind == "str?":
        return value is None or type(value) is str
    if kind == "bool":
        return type(value) is bool
    if kind == "bool?":
        return value is None or type(value) is bool
    if kind == "list":
        return type(value) is list
    if kind == "dict":
        return type(value) is dict
    if kind == "int":
        return type(value) is int
    raise ValueError(kind)


def _fields(issues, section, obj, oid, spec):
    for field, kind in spec.items():
        if field not in obj:
            issues.add(section, oid, field, "missing_field", f"нет обязательного поля «{field}»")
        elif not _strict(obj[field], kind):
            issues.add(section, oid, field, "wrong_type", f"поле «{field}» = {obj[field]!r}: неверный тип (ожидается {kind})")


def _unique(issues, section, items):
    seen = set()
    for item in items:
        oid = item.get("id") if isinstance(item, dict) else None
        if not isinstance(oid, str) or not oid:
            issues.add(section, "?", "id", "missing_field", "у объекта нет строкового id")
        elif oid in seen:
            issues.add(section, oid, "id", "duplicate_id", f"id «{oid}» встречается повторно")
        seen.add(oid)


def validate_arch(issues, arch, label, asset_ids):
    sec = f"versions.{label}"
    for key in ("components", "connections", "flows", "identities", "permissions"):
        if not isinstance(arch.get(key), list):
            issues.add(sec, label, key, "wrong_type", f"«{key}» должен быть списком")
            return
    types, zones, subzones = catalog.types(), catalog.zone_ids(), catalog.subzone_ids()

    comps = arch["components"]
    _unique(issues, sec + ".components", comps)
    cids = {c.get("id") for c in comps if isinstance(c, dict)}
    for c in comps:
        oid = c.get("id", "?")
        _fields(issues, sec + ".components", c, oid, {"type": "str", "name": "str", "zone": "str"})
        if c.get("type") not in types:
            issues.add(sec + ".components", oid, "type", "bad_type", f"тип «{c.get('type')}» отсутствует в каталоге")
        if c.get("zone") not in zones:
            issues.add(sec + ".components", oid, "zone", "bad_zone", f"область «{c.get('zone')}» не существует")
        if c.get("subzone") not in (None, *subzones):
            issues.add(sec + ".components", oid, "subzone", "bad_zone", f"подзона «{c.get('subzone')}» не существует")

    conns = arch["connections"]
    _unique(issues, sec + ".connections", conns)
    ident_ids = {i.get("id") for i in arch["identities"] if isinstance(i, dict)}
    for c in conns:
        oid = c.get("id", "?")
        _fields(issues, sec + ".connections", c, oid,
                {"src": "str", "dst": "str", "transport": "str", "protocol": "str", "purpose": "str?", "kind": "str",
                 "data": "list", "tls": "bool?"})
        for end in ("src", "dst"):
            if c.get(end) not in cids:
                issues.add(sec + ".connections", oid, end, "bad_reference", f"узел «{c.get(end)}» не существует")
        for v in c.get("via", []) or []:
            if v not in cids:
                issues.add(sec + ".connections", oid, "via", "bad_reference", f"средство на пути «{v}» не существует")
        port = c.get("port")
        if type(port) is not int:
            issues.add(sec + ".connections", oid, "port", "wrong_type", f"порт {port!r} должен быть целым числом")
        elif not 1 <= port <= 65535:
            issues.add(sec + ".connections", oid, "port", "bad_port", f"порт {port} вне диапазона 1–65535")
        if c.get("transport") not in TRANSPORTS:
            issues.add(sec + ".connections", oid, "transport", "bad_enum", f"транспорт «{c.get('transport')}» не из {TRANSPORTS}")
        if c.get("kind") not in KINDS:
            issues.add(sec + ".connections", oid, "kind", "bad_enum", f"вид связи «{c.get('kind')}» не из {KINDS}")
        term = c.get("tls_termination")
        if term is not None and term not in cids:
            issues.add(sec + ".connections", oid, "tls_termination", "bad_reference", f"точка завершения TLS «{term}» не существует")
        if c.get("identity") not in (None, *ident_ids):
            issues.add(sec + ".connections", oid, "identity", "bad_reference", f"идентичность «{c.get('identity')}» не существует")

    conn_ids = {c.get("id") for c in conns}
    _unique(issues, sec + ".flows", arch["flows"])
    for f in arch["flows"]:
        for step in f.get("path", []):
            if step not in conn_ids:
                issues.add(sec + ".flows", f.get("id", "?"), "path", "bad_reference", f"связь «{step}» не существует")

    _unique(issues, sec + ".identities", arch["identities"])
    for i in arch["identities"]:
        _fields(issues, sec + ".identities", i, i.get("id", "?"), {"name": "str", "kind": "str"})
        if i.get("kind") not in IDENTITY_KINDS:
            issues.add(sec + ".identities", i.get("id", "?"), "kind", "bad_enum", f"вид идентичности «{i.get('kind')}» неизвестен")
        if i.get("component") not in (None, *cids):
            issues.add(sec + ".identities", i.get("id", "?"), "component", "bad_reference", f"узел «{i.get('component')}» не существует")
        if "mfa" in i and not _strict(i["mfa"], "bool?"):
            issues.add(sec + ".identities", i.get("id", "?"), "mfa", "wrong_type", f"mfa = {i['mfa']!r}: ожидается true/false/null")

    _unique(issues, sec + ".permissions", arch["permissions"])
    objects = cids | asset_ids | set(catalog.category_labels())
    for p in arch["permissions"]:
        oid = p.get("id", "?")
        if p.get("identity") not in ident_ids:
            issues.add(sec + ".permissions", oid, "identity", "bad_reference", f"идентичность «{p.get('identity')}» не существует")
        if p.get("operation") not in OPERATIONS:
            issues.add(sec + ".permissions", oid, "operation", "bad_enum", f"операция «{p.get('operation')}» не из {OPERATIONS}")
        if p.get("scope") not in SCOPES:
            issues.add(sec + ".permissions", oid, "scope", "bad_enum", f"область «{p.get('scope')}» не из {SCOPES}")
        if p.get("object") not in objects:
            issues.add(sec + ".permissions", oid, "object", "bad_reference", f"объект «{p.get('object')}» не существует")

    layout = arch.get("layout", {})
    if not isinstance(layout, dict):
        issues.add(sec, label, "layout", "wrong_type", "layout должен быть объектом id → {x, y}")
    else:
        for cid, pos in layout.items():
            if cid not in cids:
                issues.add(sec + ".layout", cid, "layout", "bad_reference", f"координаты для несуществующего узла «{cid}»")
            elif not (isinstance(pos, dict) and type(pos.get("x")) in (int, float) and type(pos.get("y")) in (int, float)):
                issues.add(sec + ".layout", cid, "layout", "wrong_type", "координаты должны быть числами x, y")


def validate_project(project):
    """Возвращает список ошибок входа (пустой список — вход корректен)."""
    issues = Issues()
    if not isinstance(project, dict):
        issues.add("project", "?", "", "wrong_type", "проект должен быть JSON-объектом")
        return issues.items
    _fields(issues, "project", project, project.get("id", "?"),
            {"id": "str", "name": "str", "answers": "dict", "versions": "dict", "assets": "list", "users": "list"})
    if issues.items:
        return issues.items

    # Активы: обязательные поля задания 1.2.
    _unique(issues, "assets", project["assets"])
    for a in project["assets"]:
        for field in ASSET_FIELDS:
            if field not in a:
                issues.add("assets", a.get("id", "?"), field, "missing_field", f"нет поля «{field}» актива")
        if "properties" in a and (type(a["properties"]) is not list or any(p not in ("C", "I", "A") for p in a["properties"])):
            issues.add("assets", a.get("id", "?"), "properties", "bad_enum", "свойства — список из C, I, A")
    _unique(issues, "users", project["users"])
    asset_ids = {a.get("id") for a in project["assets"]}

    # Ответы: тип строго по вопросу; критичная строка «false» — ошибка, а не «нет».
    known = {q["id"] for q in questionnaire.questions()}
    for qid, a in project["answers"].items():
        if qid not in known:
            issues.add("answers", qid, "", "bad_reference", f"вопрос «{qid}» не существует")
            continue
        if not isinstance(a, dict):
            issues.add("answers", qid, "", "wrong_type", "ответ должен быть объектом {value, unknown, status}")
            continue
        if a.get("status") not in ("active", "inactive"):
            issues.add("answers", qid, "status", "bad_enum", f"статус ответа «{a.get('status')}» не из active/inactive")
        if type(a.get("unknown", False)) is not bool:
            issues.add("answers", qid, "unknown", "wrong_type", f"unknown = {a.get('unknown')!r}: ожидается true/false")
        if a.get("unknown") is True or a.get("status") == "inactive":
            continue
        try:
            questionnaire.check_value(questionnaire.question(qid), a.get("value"))
        except questionnaire.AnswerError as error:
            issues.add("answers", qid, "value", "wrong_type", str(error))

    versions = project["versions"]
    for label in VERSION_LABELS:
        arch = versions.get(label)
        if label == "draft" and arch is None:
            issues.add("versions", "draft", "", "missing_field", "нет версии draft")
        if arch is not None:
            if not isinstance(arch, dict):
                issues.add("versions", label, "", "wrong_type", "версия должна быть объектом")
            else:
                validate_arch(issues, arch, label, asset_ids)
    for a in project["assets"]:
        storage = a.get("storage")
        draft_ids = {c.get("id") for v in versions.values() if isinstance(v, dict) for c in v.get("components", [])}
        if storage not in (None, "") and storage not in draft_ids:
            issues.add("assets", a.get("id", "?"), "storage", "bad_reference", f"место хранения «{storage}» не найдено среди узлов")
    return issues.items


def parse_json(text, name="проект"):
    """Разбор JSON с понятной ошибкой (строка и столбец)."""
    try:
        return json.loads(text), []
    except json.JSONDecodeError as error:
        return None, [{"cls": "error", "section": name, "object_id": "-", "field": "", "code": "bad_json",
                       "message": f"повреждённый JSON: строка {error.lineno}, столбец {error.colno}: {error.msg}"}]


def format_issues(issues):
    if not issues:
        return "Ошибок входа нет."
    return "Ошибки входа:\n" + "\n".join(
        f"  [{i['section']}] {i['object_id']}.{i['field'] or '-'} ({i['code']}): {i['message']}" for i in issues)
