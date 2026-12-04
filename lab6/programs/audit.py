"""
Раздел 7. Контрольные дефекты и опыты с изменением одного условия.

Все изменения вносятся только в КОПИИ наборов (copy.deepcopy):
исходные файлы data/*.json не меняются.

Дефекты (обнаруживаются общими правилами validate_data, а не поиском
заранее известных id):
    1. неизвестный id актива в сценарии;
    2. verified-мера с пустым протоколом;
    3. условие, записанное строкой "false" вместо false.

Опыты (меняется ровно одно условие или состояние):
    1. пароль получен, второй фактор неизвестен;
    2. запись поддержки отозвана;
    3. основной API исправлен, мобильный не проверен;
    4. копия есть, время восстановления неизвестно;
    + демонстрация п. 5 методички: слабость S02 стала неизвестной, а
      исправление переведено в planned.
"""

import copy

from programs import pipeline
from programs.validation import validate_data


def _find(items, item_id):
    return next(item for item in items if item["id"] == item_id)


# ---------------------------------------------------------------------------
# Контрольные дефекты
# ---------------------------------------------------------------------------
def _defect_unknown_asset(data):
    sc = data["scenarios"]["scenarios"][1]
    sc["asset_id"] = "A99"
    return f"в сценарии {sc['id']} asset_id заменён на несуществующий «A99»"


def _defect_empty_protocol(data):
    ctrl = next(c for c in data["controls"]["controls"] if c["state"] == "verified")
    ctrl["evidence"] = ""
    return f"у проверенной меры {ctrl['id']} очищен протокол (evidence = \"\")"


def _defect_string_false(data):
    cond = next(c for c in data["evidence"]["conditions"] if c["value"] is False)
    cond["value"] = "false"
    return f"у условия {cond['id']} значение записано строкой \"false\""


DEFECTS = [
    ("Неизвестный id актива", _defect_unknown_asset),
    ("verified-мера с пустым протоколом", _defect_empty_protocol),
    ("Условие записано строкой «false»", _defect_string_false),
]


def run_defects(data):
    """Возвращает протокол: для каждого дефекта — описание и ошибки валидатора; затем «после исправления»."""
    rows = []
    combined = copy.deepcopy(data)
    for title, inject in DEFECTS:
        broken = copy.deepcopy(data)
        description = inject(broken)
        inject(combined)
        rows.append({"defect": title, "change": description, "errors": validate_data(broken)})
    combined_errors = validate_data(combined)
    fixed_errors = validate_data(data)       # исправление = исходные данные без дефектов
    return {"defects": rows, "combined_errors": combined_errors, "fixed_errors": fixed_errors,
            "fixed_model_built": not fixed_errors}


# ---------------------------------------------------------------------------
# Опыты с одним условием
# ---------------------------------------------------------------------------
def _set_condition(cond_id, value):
    def change(data):
        cond = _find(data["evidence"]["conditions"], cond_id)
        old = cond["value"]
        cond["value"] = value
        if value is None:
            cond["checked_at"] = None
            cond["basis"] = f"Опыт: значение сброшено в «неизвестно» (было {old})"
        else:
            cond["basis"] = f"Опыт: значение установлено {value} (было {old})"
            # У установленного факта должна быть дата проверки — берём дату анализа.
            cond["checked_at"] = cond.get("checked_at") or data["system"]["analysis_date"]
        return f"{cond_id}: {old} → {value}"
    return change


def _demo_s02_unknown(data):
    """П. 5 методички: слабость S02 неизвестна, исправление C01 только запланировано."""
    first = _set_condition("E02", None)(data)
    ctrl = _find(data["controls"]["controls"], "C01")
    ctrl["state"] = "planned"
    ctrl["note"] = "Запланировано: повторная проверка исправления (опыт)"
    return f"{first}; C01: verified → planned"


EXPERIMENTS = [
    {"id": "X1", "title": "Пароль получен, второй фактор неизвестен", "change": _set_condition("E17", True),
     "explanation": "Получение пароля подтверждено, но вход — отдельный этап: условие E03 (вход без второго "
                    "фактора) по-прежнему неизвестно, поэтому S01 остаётся unknown. Нужен факт о политике входа SSO."},
    {"id": "X2", "title": "Запись поддержки отозвана", "change": _set_condition("E05", False),
     "explanation": "Первый шаг S03 становится невозможным уже по исходным данным: S03 blocked и до, и после мер. "
                    "Мера C04 подтверждена фактом; пересмотр — при новом договоре поддержки."},
    {"id": "X3", "title": "Основной API исправлен, мобильный не проверен", "change": _set_condition("E16", None),
     "explanation": "Проверка владельца в основном API (C01) блокирует S02, но не закрывает альтернативный путь: "
                    "S08 становится unknown и требует проверки мобильного API."},
    {"id": "X4", "title": "Копия есть, время восстановления неизвестно", "change": _set_condition("E14", None),
     "explanation": "Статусы путей не меняются (копия — восстановление, а не предотвращение), но восстановление "
                    "по C03/C06 больше не подтверждено: нужен новый замер времени восстановления."},
    {"id": "X5", "title": "Демонстрация п. 5: слабость S02 неизвестна, C01 запланирована", "change": _demo_s02_unknown,
     "explanation": "Запланированная мера не перекрывает неизвестность: S02 становится unknown, в план добавляется "
                    "задача проверки E02. После возврата исходных данных результат воспроизводится."},
]


def _snapshot(model):
    """Сводка модели для сравнения опытов: статусы после мер, восстановление, задачи."""
    recov = {sid: [r["note"] for r in items] for sid, items in model["effects"]["recoveries"].items()}
    return {
        "after": {sid: model["after"][sid]["status"] for sid in model["scenarios"]},
        "before": {sid: model["before"][sid]["status"] for sid in model["scenarios"]},
        "recoveries": recov,
        "tasks": [t["condition_id"] for t in model["tasks"]],
    }


def run_experiments(data):
    """Выполняет опыты на копиях и сравнивает с базовой моделью."""
    base = _snapshot(pipeline.build_model(data))
    results = []
    for exp in EXPERIMENTS:
        variant = copy.deepcopy(data)
        change = exp["change"](variant)
        errors = validate_data(variant)
        if errors:
            results.append({"id": exp["id"], "title": exp["title"], "change": change, "errors": errors})
            continue
        snap = _snapshot(pipeline.build_model(variant))
        changed = {sid: (base["after"][sid], snap["after"][sid])
                   for sid in snap["after"] if snap["after"][sid] != base["after"][sid]}
        changed_before = {sid: (base["before"][sid], snap["before"][sid])
                          for sid in snap["before"] if snap["before"][sid] != base["before"][sid]}
        recov_changed = {sid: snap["recoveries"].get(sid) for sid in snap["recoveries"]
                         if snap["recoveries"].get(sid) != base["recoveries"].get(sid)}
        results.append({
            "id": exp["id"], "title": exp["title"], "change": change, "errors": [],
            "changed_after": changed, "changed_before": changed_before,
            "recoveries_changed": recov_changed,
            "new_tasks": sorted(set(snap["tasks"]) - set(base["tasks"])),
            "closed_tasks": sorted(set(base["tasks"]) - set(snap["tasks"])),
            "explanation": exp["explanation"],
        })
    # Воспроизводимость: повторный анализ исходных данных даёт тот же результат.
    reproducible = _snapshot(pipeline.build_model(data)) == base
    return {"experiments": results, "reproducible": reproducible}
