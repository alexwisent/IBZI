"""
Раздел 4. Приоритеты и задачи уточнения.

priority(impact, status) — учебная раскладка «последствие × известность пути»
из раздела 14 лекции. Это НЕ процент риска, НЕ вероятность и НЕ
официальная категория угрозы.
"""

import datetime as dt

from programs.engine import BLOCKED, CONFIRMED, UNKNOWN, unknown_conditions

# Справочник: (impact, status) → (ранг для сортировки, действие).
PRIORITY_TABLE = {
    ("high", CONFIRMED): (1, "срочные меры"),
    ("high", UNKNOWN): (2, "срочная проверка"),
    ("moderate", CONFIRMED): (3, "соразмерные меры"),
    ("moderate", UNKNOWN): (4, "плановая проверка"),
}
BARRIER = (5, "контроль барьера")

# Сроки задач уточнения от даты анализа (учебные значения).
DUE_DAYS = {"high": 14, "moderate": 30}
COMPLETION = ("Условие получило значение true или false с основанием, датой проверки и "
              "владельцем; модель перезапущена, статусы связанных сценариев обновлены")


def priority(impact, status):
    """Возвращает (ранг, действие). Любой impact при blocked — контроль барьера."""
    if status == BLOCKED:
        return BARRIER
    try:
        return PRIORITY_TABLE[(impact, status)]
    except KeyError:
        raise ValueError(f"неизвестная комбинация impact={impact!r}, status={status!r}") from None


def ranked(rows):
    """Сортировка по рангу, одинаковые приоритеты — по id сценария."""
    return sorted(rows, key=lambda row: (row["rank"], row["scenario_id"]))


def clarification_tasks(results, scenarios, evidence, analysis_date):
    """
    Задачи уточнения по всем неизвестным условиям (задание 4.2).
    Одно условие → одна задача, даже если оно встречается в нескольких
    сценариях: ссылки на все сценарии сохраняются.
    Срок — по самому высокому impact среди связанных сценариев.
    """
    base = dt.date.fromisoformat(analysis_date)
    tasks = {}
    for result in results:
        if result["status"] != UNKNOWN:
            continue
        scenario = scenarios[result["scenario_id"]]
        for cid in unknown_conditions(result):
            record = evidence.get(cid, {})
            task = tasks.setdefault(cid, {
                "condition_id": cid,
                "condition": record.get("description", cid),
                "scenarios": [],
                "owner": record.get("owner", "не назначен"),
                "method": record.get("verification", "определить способ проверки"),
                "expected_evidence": f"Протокол проверки: {record.get('verification', '')}".strip(),
                "impact": "moderate",
                "completion": COMPLETION,
            })
            task["scenarios"].append(result["scenario_id"])
            if scenario["impact"] == "high":
                task["impact"] = "high"
    for task in tasks.values():
        task["scenarios"] = sorted(set(task["scenarios"]))
        task["due"] = (base + dt.timedelta(days=DUE_DAYS[task["impact"]])).isoformat()
    return [tasks[k] for k in sorted(tasks)]


def source_tasks(sources):
    """Задачи уточнения источников: непроверенный ref_id или не зафиксирована дата обращения."""
    tasks = []
    for src in sorted(sources, key=lambda s: s["id"]):
        if src["ref_id"] is None or src["accessed"] is None:
            tasks.append({"source_id": src["id"], "scenario_id": src["scenario_id"], "catalog": src["catalog"],
                          "ref_id": src["ref_id"], "origin": src["origin"],
                          "task": src.get("clarification") or "зафиксировать дату обращения",
                          "note": "Источник не меняет evidence автоматически"})
    return tasks
