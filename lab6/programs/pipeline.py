"""
Конвейер анализа: исходные пути → меры к копии → повторный анализ →
приоритеты → противоречия. Возвращает «модель» — словарь со всеми
результатами, из которого reporting.py формирует документы.

Аналитическая часть модели детерминирована: одинаковые данные дают
одинаковый результат (время запуска хранится отдельно, в reporting).
"""

import copy

from programs import controls as ctl
from programs import engine
from programs import priority as pr


def _scenario_map(data):
    return {s["id"]: s for s in data["scenarios"]["scenarios"]}


def build_model(data):
    """Строит модель по уже ПРОВЕРЕННЫМ данным (validate_data вернул пустой список)."""
    data = copy.deepcopy(data)          # защита исходных структур от изменения
    evidence = engine.evidence_index(data["evidence"])
    actors = {a["id"]: a for a in data["actors"]["actors"]}
    scenarios = _scenario_map(data)
    legitimate = {s["id"]: s for s in data["scenarios"].get("legitimate", [])}
    all_paths = {**scenarios, **legitimate}

    # 1. Исходный анализ (без мер).
    before = {r["scenario_id"]: r for r in engine.analyse_all(data, include_legitimate=True)}

    # 2. Применение мер к копии: эффекты ограничены сценарием и шагом.
    effects = ctl.apply_controls(data["controls"]["controls"], all_paths, evidence)

    # 3. Повторный анализ с эффектами мер.
    after = {r["scenario_id"]: r for r in engine.analyse_all(data, effects["overrides"], include_legitimate=True)}

    # 4. Приоритеты по состоянию ПОСЛЕ мер (и справочно — до).
    rows = []
    for sid, sc in sorted(scenarios.items()):
        rank, action = pr.priority(sc["impact"], after[sid]["status"])
        rank0, action0 = pr.priority(sc["impact"], before[sid]["status"])
        rows.append({"scenario_id": sid, "impact": sc["impact"], "status": after[sid]["status"],
                     "rank": rank, "action": action, "action_before": action0})
    priorities = pr.ranked(rows)

    # 5. Противоречия и конфликтующие права:
    #    конфликт эффектов мер + потеря законной функции после исправления.
    conflicts = list(effects["diagnostics"])
    for ctrl in data["controls"]["controls"]:
        for lid in ctrl.get("preserves", []):
            if lid in after and after[lid]["status"] != engine.CONFIRMED:
                conflicts.append(f"{ctrl['id']}: законная функция {lid} после меры имеет статус "
                                 f"{after[lid]['status']} — исправление нарушает законный доступ")

    # 6. Задачи уточнения и задачи по источникам.
    tasks = pr.clarification_tasks([after[s] for s in sorted(scenarios)], scenarios, evidence,
                                   data["system"]["analysis_date"])
    src_tasks = pr.source_tasks(data["sources"]["sources"])

    return {
        "data": data,
        "evidence": evidence,
        "actors": actors,
        "scenarios": scenarios,
        "legitimate": legitimate,
        "before": before,
        "after": after,
        "effects": effects,
        "priorities": priorities,
        "conflicts": conflicts,
        "tasks": tasks,
        "source_tasks": src_tasks,
    }


def status_counts(results, ids):
    """Количество confirmed / unknown / blocked среди указанных сценариев."""
    counts = {engine.CONFIRMED: 0, engine.UNKNOWN: 0, engine.BLOCKED: 0}
    for sid in ids:
        counts[results[sid]["status"]] += 1
    return counts


def compare_controls(data, scenario_id, variants):
    """
    Задание 3.3: один сценарий при разных наборах мер.
    variants — список (название, набор id мер).
    Возвращает строки: вариант, статус, итог с учётом обнаружения/восстановления.
    """
    evidence = engine.evidence_index(data["evidence"])
    actors = {a["id"]: a for a in data["actors"]["actors"]}
    paths = {s["id"]: s for s in data["scenarios"]["scenarios"] + data["scenarios"].get("legitimate", [])}
    scenario = paths[scenario_id]
    rows = []
    for name, ids in variants:
        effects = ctl.apply_controls(data["controls"]["controls"], paths, evidence, only=set(ids))
        result = engine.analyse(engine.actor_for(scenario, actors), scenario, evidence,
                                effects["overrides"].get(scenario_id))
        rows.append({"variant": name, "controls": sorted(ids), "status": result["status"],
                     "outcome": ctl.outcome_label(result["status"], scenario, effects),
                     "reason": result["reason"]})
    return rows
