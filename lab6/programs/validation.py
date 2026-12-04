"""
Задание 1.3. Валидация входных наборов: validate_data(data).

Возвращает СПИСОК ошибок; каждая ошибка — словарь с полями
    file, object_id, field, code, message.
Пустой список означает, что набор корректен.

Правила общие: они не знают заранее, где спрятан дефект.
    * структура проверяется ДО обращения к вложенным полям;
    * типы точные: строка «false» и числа 0/1 не считаются bool;
    * обязательные поля, перечисления, дубликаты id, ссылки между файлами;
    * пустые основания фактов и пустые протоколы проверенных мер;
    * противоречия: внешний профиль с внутренней возможностью,
      свойство сценария, которого нет у актива, и т. п.
"""

import re

# ---------------------------------------------------------------------------
# Справочники перечислений (отделены от функций)
# ---------------------------------------------------------------------------
IMPACTS = ("high", "moderate")
PROPERTIES = ("C", "I", "A")
POSITIONS = ("external", "internal")
INTENTS = ("deliberate", "error", "unknown")
SOURCE_TYPES = ("human", "technical")
FUNCTIONS = ("prevent", "detect", "limit", "recover")
STATES = ("planned", "implemented", "verified")
ZONES = ("any", "external", "internal")
CAP_KINDS = ("initial", "granted")
ORIGINS = ("lecture", "self_checked")
EXTERNAL_ROLE = "Внешний участник"
PLANNED_NOTE = "Запланировано"
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")

# Минимальные объёмы наборов по заданию.
MINIMUMS = {"assets": 6, "flows": 6, "trust_boundaries": 3, "actors": 5,
            "conditions": 12, "scenarios": 8, "controls": 8, "source_scenarios": 3}


class Errors:
    """Накопитель ошибок валидации."""

    def __init__(self):
        self.items = []

    def add(self, file, object_id, field, code, message):
        self.items.append({"file": file, "object_id": object_id, "field": field,
                           "code": code, "message": message})


# ---------------------------------------------------------------------------
# Проверки типов
# ---------------------------------------------------------------------------
def _type_ok(value, kind):
    """
    Точная проверка типа. Виды:
      str  — непустая строка;  str? — строка или null;
      bool — именно bool;      bool? — bool или null (null = «неизвестно»);
      list — список;           list[str] — список строк;  dict — словарь.
    type(...) is ... используется намеренно: bool не должен проходить как int и наоборот.
    """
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
    if kind == "list[str]":
        return type(value) is list and all(type(item) is str and item for item in value)
    if kind == "dict":
        return type(value) is dict
    raise ValueError(f"неизвестный вид типа {kind}")


_KIND_NAMES = {"str": "непустая строка", "str?": "строка или null", "bool": "true/false",
               "bool?": "true/false/null", "list": "список", "list[str]": "список строк",
               "dict": "объект"}


def _check_fields(errors, file, obj, oid, spec):
    """
    Проверяет обязательные поля объекта по спецификации {поле: вид}.
    Возвращает True, если объект — словарь и все поля корректны;
    иначе записывает ошибки и возвращает False (вложенные поля дальше не трогаем).
    """
    if type(obj) is not dict:
        errors.add(file, oid, "", "wrong_type", "запись должна быть объектом JSON")
        return False
    ok = True
    for field, kind in spec.items():
        if field not in obj:
            errors.add(file, oid, field, "missing_field", f"нет обязательного поля «{field}»")
            ok = False
        elif not _type_ok(obj[field], kind):
            errors.add(file, oid, field, "wrong_type",
                       f"поле «{field}» = {obj[field]!r}: ожидается {_KIND_NAMES[kind]}")
            ok = False
    return ok


def _check_enum(errors, file, oid, field, value, allowed):
    if value not in allowed:
        errors.add(file, oid, field, "bad_enum", f"значение {value!r} не из списка {list(allowed)}")


def _list_of_objects(errors, file, container, key, oid="(файл)"):
    """Достаёт список объектов из контейнера с проверкой структуры."""
    if type(container) is not dict:
        errors.add(file, oid, "", "wrong_type", "корень файла должен быть объектом JSON")
        return []
    if key not in container:
        errors.add(file, oid, key, "missing_field", f"нет обязательного списка «{key}»")
        return []
    if type(container[key]) is not list:
        errors.add(file, oid, key, "wrong_type", f"«{key}» должен быть списком")
        return []
    return container[key]


def _unique_ids(errors, file, items, label):
    """Проверка дубликатов id; возвращает словарь id → объект (только корректные id)."""
    seen = {}
    for index, item in enumerate(items):
        if type(item) is not dict or type(item.get("id")) is not str or not item.get("id"):
            errors.add(file, f"{label}[{index}]", "id", "missing_field", "нет корректного поля «id»")
            continue
        if item["id"] in seen:
            errors.add(file, item["id"], "id", "duplicate_id", f"повторяющийся id «{item['id']}»")
            continue
        seen[item["id"]] = item
    return seen


def _minimum(errors, file, count, key, label):
    if count < MINIMUMS[key]:
        errors.add(file, "(файл)", label, "too_few", f"{label}: {count}, требуется не менее {MINIMUMS[key]}")


# ---------------------------------------------------------------------------
# system.json
# ---------------------------------------------------------------------------
def _validate_system(errors, system):
    file = "system.json"
    spec = {"id": "str", "name": "str", "purpose": "str", "owner": "str", "version": "str",
            "review_date": "str", "boundaries": "dict", "dependencies": "list",
            "assets": "list", "flows": "list"}
    if not _check_fields(errors, file, system, "system", spec):
        return {}, set()
    if not DATE_RE.match(system["review_date"]):
        errors.add(file, system["id"], "review_date", "bad_format", "дата должна быть в формате ГГГГ-ММ-ДД")

    # Границы: включённые и исключённые компоненты, границы доверия.
    boundaries = system["boundaries"]
    included = _list_of_objects(errors, file, boundaries, "included", "boundaries")
    excluded = _list_of_objects(errors, file, boundaries, "excluded", "boundaries")
    trust = _list_of_objects(errors, file, boundaries, "trust_boundaries", "boundaries")
    for item in included:
        _check_fields(errors, file, item, item.get("id", "?") if type(item) is dict else "?",
                      {"id": "str", "name": "str", "owner": "str"})
    for item in excluded:
        _check_fields(errors, file, item, item.get("id", "?") if type(item) is dict else "?",
                      {"id": "str", "name": "str", "reason": "str"})
    for item in trust:
        _check_fields(errors, file, item, item.get("id", "?") if type(item) is dict else "?",
                      {"id": "str", "name": "str", "from_zone": "str", "to_zone": "str", "checks": "str"})
    for item in system["dependencies"]:
        _check_fields(errors, file, item, item.get("id", "?") if type(item) is dict else "?",
                      {"id": "str", "name": "str", "owner": "str", "provides": "str"})
    _minimum(errors, file, len(trust), "trust_boundaries", "границы доверия")

    # Узлы, на которые могут ссылаться потоки.
    nodes = {}
    for collection, label in ((included, "included"), (excluded, "excluded"),
                              (system["dependencies"], "dependencies")):
        nodes.update(_unique_ids(errors, file, collection, label))
    trust_ids = set(_unique_ids(errors, file, trust, "trust_boundaries"))

    # Активы.
    assets = _unique_ids(errors, file, system["assets"], "assets")
    _minimum(errors, file, len(system["assets"]), "assets", "активы")
    for aid, asset in assets.items():
        if not _check_fields(errors, file, asset, aid, {"name": "str", "owner": "str", "properties": "list[str]",
                                                        "consequence": "str", "impact": "str"}):
            continue
        _check_enum(errors, file, aid, "impact", asset["impact"], IMPACTS)
        if not asset["properties"]:
            errors.add(file, aid, "properties", "empty", "у актива не указано ни одного свойства C/I/A")
        for prop in asset["properties"]:
            _check_enum(errors, file, aid, "properties", prop, PROPERTIES)

    # Потоки: ссылки на узлы, активы и границы доверия.
    flows = _unique_ids(errors, file, system["flows"], "flows")
    _minimum(errors, file, len(system["flows"]), "flows", "потоки")
    for fid, flow in flows.items():
        if not _check_fields(errors, file, flow, fid, {"source": "str", "target": "str", "assets": "list[str]",
                                                       "purpose": "str", "trust_boundary": "str?"}):
            continue
        for end in ("source", "target"):
            if flow[end] not in nodes:
                errors.add(file, fid, end, "bad_reference", f"узел «{flow[end]}» не описан в границах или зависимостях")
        for aid in flow["assets"]:
            if aid not in assets:
                errors.add(file, fid, "assets", "bad_reference", f"актив «{aid}» не найден")
        if flow["trust_boundary"] is not None and flow["trust_boundary"] not in trust_ids:
            errors.add(file, fid, "trust_boundary", "bad_reference", f"граница доверия «{flow['trust_boundary']}» не найдена")
    return assets, set(nodes)


# ---------------------------------------------------------------------------
# evidence.json
# ---------------------------------------------------------------------------
def _validate_evidence(errors, evidence):
    file = "evidence.json"
    items = _list_of_objects(errors, file, evidence, "conditions")
    conditions = _unique_ids(errors, file, items, "conditions")
    _minimum(errors, file, len(items), "conditions", "условия")
    for cid, cond in conditions.items():
        if not _check_fields(errors, file, cond, cid, {"description": "str", "value": "bool?", "basis": "str?",
                                                       "checked_at": "str?", "scope": "str", "owner": "str",
                                                       "verification": "str"}):
            continue
        # Основание обязательно и для факта, и для неизвестного условия (почему неизвестно).
        if cond["basis"] is None or not cond["basis"].strip():
            errors.add(file, cid, "basis", "empty_basis", "пустое основание условия")
        if cond["value"] is not None and cond["checked_at"] is None:
            errors.add(file, cid, "checked_at", "missing_date", "у установленного факта нет даты проверки")
        if cond["checked_at"] is not None and not DATE_RE.match(cond["checked_at"]):
            errors.add(file, cid, "checked_at", "bad_format", "дата должна быть в формате ГГГГ-ММ-ДД")
    return conditions


# ---------------------------------------------------------------------------
# actors.json
# ---------------------------------------------------------------------------
def _validate_actors(errors, actors, conditions):
    file = "actors.json"
    caps = _unique_ids(errors, file, _list_of_objects(errors, file, actors, "capabilities"), "capabilities")
    for cid, cap in caps.items():
        if _check_fields(errors, file, cap, cid, {"description": "str", "zone": "str", "kind": "str"}):
            _check_enum(errors, file, cid, "zone", cap["zone"], ZONES)
            _check_enum(errors, file, cid, "kind", cap["kind"], CAP_KINDS)

    items = _list_of_objects(errors, file, actors, "actors")
    profiles = _unique_ids(errors, file, items, "actors")
    _minimum(errors, file, len(items), "actors", "профили")
    spec = {"role": "str", "position": "str", "intent": "str", "capabilities": "list[str]",
            "knowledge": "list[str]", "resources": "list[str]", "limitations": "list[str]",
            "evidence_ids": "list[str]"}
    for aid, actor in profiles.items():
        if not _check_fields(errors, file, actor, aid, spec):
            continue
        _check_enum(errors, file, aid, "position", actor["position"], POSITIONS)
        _check_enum(errors, file, aid, "intent", actor["intent"], INTENTS)
        for cap in actor["capabilities"]:
            if cap not in caps:
                errors.add(file, aid, "capabilities", "bad_reference", f"возможность «{cap}» не описана в каталоге")
                continue
            # Противоречие: стартовая возможность не может быть «выданной шагом».
            if caps[cap].get("kind") == "granted":
                errors.add(file, aid, "capabilities", "contradiction",
                           f"«{cap}» выдаётся шагом сценария и не может быть исходной возможностью")
            # Противоречие: внешний участник с внутренним доступом.
            if actor["position"] == "external" and caps[cap].get("zone") == "internal":
                errors.add(file, aid, "capabilities", "contradiction",
                           f"внешний участник не может исходно иметь внутреннюю возможность «{cap}»")
        for eid in actor["evidence_ids"]:
            if eid not in conditions:
                errors.add(file, aid, "evidence_ids", "bad_reference", f"условие «{eid}» не найдено")
        if not actor["evidence_ids"]:
            errors.add(file, aid, "evidence_ids", "empty_basis", "профиль не подкреплён ни одним свидетельством")
    if profiles and not any(type(a) is dict and a.get("role") == EXTERNAL_ROLE for a in profiles.values()):
        errors.add(file, "(файл)", "role", "missing_profile", f"нет профиля «{EXTERNAL_ROLE}»")
    return profiles, caps


# ---------------------------------------------------------------------------
# scenarios.json
# ---------------------------------------------------------------------------
def _validate_scenario(errors, file, sid, sc, assets, profiles, caps, conditions):
    spec = {"title": "str", "asset_id": "str", "actor_id": "str?", "source_type": "str", "steps": "list",
            "property": "str", "consequence": "str", "impact": "str", "owner": "str", "review_trigger": "str"}
    if not _check_fields(errors, file, sc, sid, spec):
        return
    _check_enum(errors, file, sid, "source_type", sc["source_type"], SOURCE_TYPES)
    _check_enum(errors, file, sid, "property", sc["property"], PROPERTIES)
    _check_enum(errors, file, sid, "impact", sc["impact"], IMPACTS)
    if sc["asset_id"] not in assets:
        errors.add(file, sid, "asset_id", "bad_reference", f"актив «{sc['asset_id']}» не найден в system.json")
    elif sc["property"] not in assets[sc["asset_id"]].get("properties", []):
        errors.add(file, sid, "property", "contradiction",
                   f"свойство {sc['property']} не указано у актива {sc['asset_id']}")
    # Технический источник: без человека; человек — с профилем.
    if sc["source_type"] == "technical" and sc["actor_id"] is not None:
        errors.add(file, sid, "actor_id", "contradiction", "у технического источника actor_id должен быть null")
    if sc["source_type"] == "human":
        if sc["actor_id"] is None:
            errors.add(file, sid, "actor_id", "missing_field", "у сценария с человеком нужен actor_id")
        elif sc["actor_id"] not in profiles:
            errors.add(file, sid, "actor_id", "bad_reference", f"профиль «{sc['actor_id']}» не найден")
    if not sc["steps"]:
        errors.add(file, sid, "steps", "empty", "у сценария нет шагов")
    step_ids = set()
    for index, step in enumerate(sc["steps"]):
        oid = f"{sid}/{step.get('id', index) if type(step) is dict else index}"
        if not _check_fields(errors, file, step, oid, {"id": "str", "action": "str", "requires": "list[str]",
                                                       "conditions": "list[str]", "grants": "list[str]"}):
            continue
        if step["id"] in step_ids:
            errors.add(file, oid, "id", "duplicate_id", f"повторяющийся шаг «{step['id']}»")
        step_ids.add(step["id"])
        for field in ("requires", "grants"):
            for cap in step[field]:
                if cap not in caps:
                    errors.add(file, oid, field, "bad_reference", f"возможность «{cap}» не описана в каталоге")
        for cid in step["conditions"]:
            if cid not in conditions:
                errors.add(file, oid, "conditions", "bad_reference", f"условие «{cid}» не найдено в evidence.json")
        if sc["source_type"] == "technical" and step["requires"] and index == 0:
            errors.add(file, oid, "requires", "contradiction",
                       "первый шаг технического источника не может требовать навыков участника")


def _validate_scenarios(errors, scenarios, assets, profiles, caps, conditions):
    file = "scenarios.json"
    items = _list_of_objects(errors, file, scenarios, "scenarios")
    found = _unique_ids(errors, file, items, "scenarios")
    _minimum(errors, file, len(items), "scenarios", "сценарии")
    for sid, sc in found.items():
        _validate_scenario(errors, file, sid, sc, assets, profiles, caps, conditions)
    legit = {}
    if type(scenarios) is dict and "legitimate" in scenarios:
        legit = _unique_ids(errors, file, _list_of_objects(errors, file, scenarios, "legitimate"), "legitimate")
        for lid, sc in legit.items():
            if lid in found:
                errors.add(file, lid, "id", "duplicate_id", "id законной функции совпадает с id сценария")
            _validate_scenario(errors, file, lid, sc, assets, profiles, caps, conditions)
    return found, legit


# ---------------------------------------------------------------------------
# controls.json
# ---------------------------------------------------------------------------
def _validate_controls(errors, controls, scenarios, legit, conditions):
    file = "controls.json"
    items = _list_of_objects(errors, file, controls, "controls")
    found = _unique_ids(errors, file, items, "controls")
    _minimum(errors, file, len(items), "controls", "меры")
    spec = {"name": "str", "function": "str", "scenario_id": "str", "step_id": "str", "condition_id": "str",
            "new_value": "bool?", "state": "str", "owner": "str", "test": "str", "evidence": "str?"}
    for cid, ctrl in found.items():
        if not _check_fields(errors, file, ctrl, cid, spec):
            continue
        _check_enum(errors, file, cid, "function", ctrl["function"], FUNCTIONS)
        _check_enum(errors, file, cid, "state", ctrl["state"], STATES)
        # Ссылки: сценарий → шаг → условие этого шага.
        sc = scenarios.get(ctrl["scenario_id"])
        if sc is None:
            errors.add(file, cid, "scenario_id", "bad_reference", f"сценарий «{ctrl['scenario_id']}» не найден")
        else:
            steps = {s.get("id"): s for s in sc.get("steps", []) if type(s) is dict}
            step = steps.get(ctrl["step_id"])
            if step is None:
                errors.add(file, cid, "step_id", "bad_reference",
                           f"шаг «{ctrl['step_id']}» не найден в сценарии {ctrl['scenario_id']}")
            elif ctrl["condition_id"] not in step.get("conditions", []):
                errors.add(file, cid, "condition_id", "bad_reference",
                           f"условие «{ctrl['condition_id']}» не участвует в шаге {ctrl['step_id']}")
        if ctrl["condition_id"] not in conditions:
            errors.add(file, cid, "condition_id", "bad_reference", f"условие «{ctrl['condition_id']}» не найдено")
        # Протокол: verified-мера без протокола — недопустима.
        protocol = ctrl["evidence"] or ""
        if ctrl["state"] == "verified" and not protocol.strip():
            errors.add(file, cid, "evidence", "empty_protocol", "проверенная мера без протокола проверки")
        if ctrl["state"] == "planned" and PLANNED_NOTE not in str(ctrl.get("note", "")):
            errors.add(file, cid, "note", "missing_note", f"у запланированной меры нет пояснения «{PLANNED_NOTE}»")
        # Только профилактика задаёт новое значение условия.
        if ctrl["function"] == "prevent" and ctrl["new_value"] is None:
            errors.add(file, cid, "new_value", "missing_field", "мера предотвращения должна задавать new_value")
        if ctrl["function"] != "prevent" and ctrl["new_value"] is not None:
            errors.add(file, cid, "new_value", "contradiction",
                       "только мера предотвращения меняет условие; для остальных new_value = null")
        if ctrl["function"] == "limit":
            limit = ctrl.get("limit")
            if not _type_ok(limit, "dict") or not _type_ok(limit.get("consequence"), "str") \
                    or not _type_ok(limit.get("rationale"), "str"):
                errors.add(file, cid, "limit", "missing_field", "мера ограничения требует limit.consequence и limit.rationale")
        for dep in ctrl.get("depends_on", []) or []:
            if dep not in conditions:
                errors.add(file, cid, "depends_on", "bad_reference", f"условие «{dep}» не найдено")
        for lid in ctrl.get("preserves", []) or []:
            if lid not in legit:
                errors.add(file, cid, "preserves", "bad_reference", f"законная функция «{lid}» не найдена")
    return found


# ---------------------------------------------------------------------------
# sources.json
# ---------------------------------------------------------------------------
def _validate_sources(errors, sources, scenarios):
    file = "sources.json"
    items = _list_of_objects(errors, file, sources, "sources")
    found = _unique_ids(errors, file, items, "sources")
    spec = {"scenario_id": "str", "catalog": "str", "ref_id": "str?", "title": "str", "url": "str",
            "origin": "str", "accessed": "str?", "applicability": "str", "clarification": "str?"}
    covered = set()
    for sid, src in found.items():
        if not _check_fields(errors, file, src, sid, spec):
            continue
        _check_enum(errors, file, sid, "origin", src["origin"], ORIGINS)
        if src["scenario_id"] not in scenarios:
            errors.add(file, sid, "scenario_id", "bad_reference", f"сценарий «{src['scenario_id']}» не найден")
        covered.add(src["scenario_id"])
        # Непроверенный идентификатор: null + задача уточнения.
        if src["ref_id"] is None and not (src["clarification"] or "").strip():
            errors.add(file, sid, "clarification", "missing_task", "ref_id = null требует задачи уточнения")
    if len(covered) < MINIMUMS["source_scenarios"]:
        errors.add(file, "(файл)", "scenario_id", "too_few",
                   f"источники оформлены для {len(covered)} сценариев, требуется не менее {MINIMUMS['source_scenarios']}")


# ---------------------------------------------------------------------------
# Точка входа
# ---------------------------------------------------------------------------
def validate_data(data):
    """Проверяет все наборы и возвращает список ошибок (пустой — данные корректны)."""
    errors = Errors()
    if type(data) is not dict:
        errors.add("(данные)", "(все)", "", "wrong_type", "ожидается словарь наборов")
        return errors.items
    for name in ("system", "actors", "evidence", "scenarios", "controls", "sources"):
        if name not in data:
            errors.add(f"{name}.json", "(файл)", "", "missing_file", "набор не загружен")
    assets, _nodes = _validate_system(errors, data.get("system"))
    conditions = _validate_evidence(errors, data.get("evidence"))
    profiles, caps = _validate_actors(errors, data.get("actors"), conditions)
    scenarios, legit = _validate_scenarios(errors, data.get("scenarios"), assets, profiles, caps, conditions)
    _validate_controls(errors, data.get("controls"), scenarios, legit, conditions)
    _validate_sources(errors, data.get("sources"), scenarios)
    return errors.items


def format_errors(errors):
    """Текст для пользователя: заголовок «Ошибки валидации:» и по строке на ошибку."""
    lines = ["Ошибки валидации:"]
    for e in errors:
        lines.append(f"  [{e['file']}] {e['object_id']}.{e['field'] or '-'} ({e['code']}): {e['message']}")
    return "\n".join(lines)
