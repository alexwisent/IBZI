"""
Задания 2.3–2.4. Движок анализа сценария: analyse(actor, scenario, evidence).

Статусы (учебные, НЕ официальная актуальность угроз):
    confirmed — каждый переход подтверждён в учебном наборе;
    blocked   — обязательный переход невозможен по модели (ложное условие
                или нет нужной возможности);
    unknown   — не хватает свидетельств (условие null или возможность
                получена только «возможно»).

Алгоритм:
    1. Проверить входы (структура профиля, сценария, свидетельств).
    2. Идти по шагам последовательно. Условия шага соединены И.
    3. Возможности делятся на ГАРАНТИРОВАННЫЕ (исходные + выданные
       подтверждёнными шагами) и ВОЗМОЖНЫЕ (выданные шагами после
       неизвестного перехода). Возможное не становится подтверждённым.
    4. Первый заблокированный шаг блокирует всю последовательную цепочку,
       даже если до него был неизвестный шаг.
    5. Для каждого шага сохраняется трасса: шаг, проверка, значение, вывод.

Функция не изменяет переданные структуры (работает с копиями множеств).
"""

CONFIRMED, BLOCKED, UNKNOWN = "confirmed", "blocked", "unknown"

# Служебный профиль технического источника: не нарушитель, без возможностей.
TECHNICAL_PROFILE = {"id": "TECHNICAL", "role": "Технический источник (служебный профиль)", "capabilities": []}


class EngineInputError(ValueError):
    """Некорректные входы движка (сценарий без шагов, профиль без capabilities и т. п.)."""


def _check_inputs(actor, scenario, evidence):
    """Проверка входов ДО анализа: без неё обращение к вложенным полям небезопасно."""
    if type(scenario) is not dict or type(scenario.get("steps")) is not list or not scenario["steps"]:
        raise EngineInputError("сценарий должен быть объектом с непустым списком steps")
    if type(actor) is not dict or type(actor.get("capabilities")) is not list:
        raise EngineInputError(f"{scenario.get('id')}: профиль участника должен содержать список capabilities")
    if type(evidence) is not dict:
        raise EngineInputError("evidence должен быть словарём id → запись условия")
    for step in scenario["steps"]:
        if type(step) is not dict:
            raise EngineInputError(f"{scenario.get('id')}: шаг должен быть объектом")
        for field in ("id", "requires", "conditions", "grants"):
            if field not in step:
                raise EngineInputError(f"{scenario.get('id')}: у шага нет поля «{field}»")


def evidence_index(evidence_data):
    """Превращает evidence.json ({"conditions": [...]}) в словарь id → запись."""
    return {item["id"]: item for item in evidence_data.get("conditions", [])}


def actor_for(scenario, actors_by_id):
    """Профиль для сценария: реальный участник или служебный технический профиль."""
    if scenario.get("source_type") == "technical" or scenario.get("actor_id") is None:
        return TECHNICAL_PROFILE
    return actors_by_id[scenario["actor_id"]]


def _combine(verdicts):
    """Итог набора проверок: любой blocked → blocked; иначе любой unknown → unknown."""
    if BLOCKED in verdicts:
        return BLOCKED
    if UNKNOWN in verdicts:
        return UNKNOWN
    return CONFIRMED


def analyse(actor, scenario, evidence, overrides=None):
    """
    Анализирует один сценарий.

    actor     — профиль (для технического источника — TECHNICAL_PROFILE);
    scenario  — карточка сценария;
    evidence  — словарь id → {value, basis, ...};
    overrides — эффекты проверенных мер: {(step_id, condition_id): новое_значение}.
                Действуют только в этом сценарии и только на этом шаге;
                исходные свидетельства не меняются.

    Возвращает словарь: scenario_id, actor_id, status, reason, trace,
    guaranteed, possible.
    """
    _check_inputs(actor, scenario, evidence)
    overrides = overrides or {}
    guaranteed = set(actor["capabilities"])   # копия: исходный профиль не меняется
    possible = set()
    overall = CONFIRMED
    trace, reason = [], "все переходы подтверждены учебными свидетельствами"

    for index, step in enumerate(scenario["steps"]):
        checks = []

        # --- 1. Возможности, которые требует шаг -------------------------
        for cap in step["requires"]:
            if cap in guaranteed:
                verdict, note = CONFIRMED, "возможность гарантирована (исходная или выдана подтверждённым шагом)"
            elif cap in possible:
                verdict, note = UNKNOWN, "возможность только возможна: выдана после неизвестного перехода"
            else:
                verdict, note = BLOCKED, "у участника нет этой возможности, и её не выдал ни один шаг"
            checks.append({"type": "requires", "id": cap, "value": None, "verdict": verdict, "explanation": note})

        # --- 2. Условия шага (соединены И) -------------------------------
        for cid in step["conditions"]:
            record = evidence.get(cid)
            if record is None:
                checks.append({"type": "condition", "id": cid, "value": None, "verdict": UNKNOWN,
                               "explanation": "условие отсутствует в наборе свидетельств"})
                continue
            value, source = record.get("value"), "свидетельство"
            if (step["id"], cid) in overrides:
                value, source = overrides[(step["id"], cid)], "проверенная мера"
            if value is True:
                verdict = CONFIRMED
            elif value is False:
                verdict = BLOCKED
            else:
                verdict = UNKNOWN
            word = {True: "истинно", False: "ложно", None: "неизвестно"}[value]
            checks.append({"type": "condition", "id": cid, "value": value, "verdict": verdict,
                           "explanation": f"{record.get('description', cid)} — {word} ({source}: "
                                          f"{record.get('basis') if source == 'свидетельство' else 'эффект меры'})"})

        step_status = _combine([c["verdict"] for c in checks])

        # --- 3. Выдача прав: гарантированно или только возможно ----------
        if step_status == CONFIRMED and overall == CONFIRMED:
            guaranteed.update(step["grants"])
            granted_as = "гарантированно"
        elif step_status != BLOCKED:
            possible.update(g for g in step["grants"] if g not in guaranteed)
            granted_as = "возможно"
        else:
            granted_as = "не выдано"

        trace.append({"step_id": step["id"], "action": step.get("action", ""), "checks": checks,
                      "status": step_status, "grants": list(step["grants"]), "granted_as": granted_as})

        # --- 4. Итог цепочки ---------------------------------------------
        if step_status == BLOCKED:
            first = next(c for c in checks if c["verdict"] == BLOCKED)
            overall = BLOCKED
            reason = f"шаг {step['id']} невозможен: {first['id']} — {first['explanation']}"
            # Оставшиеся шаги не анализируются: последовательная цепочка прервана.
            for rest in scenario["steps"][index + 1:]:
                trace.append({"step_id": rest["id"], "action": rest.get("action", ""), "checks": [],
                              "status": "not_reached", "grants": list(rest["grants"]), "granted_as": "не выдано"})
            break
        if step_status == UNKNOWN and overall == CONFIRMED:
            first = next(c for c in checks if c["verdict"] == UNKNOWN)
            overall = UNKNOWN
            reason = f"шаг {step['id']} не подтверждён: {first['id']} — {first['explanation']}"

    return {
        "scenario_id": scenario.get("id"),
        "actor_id": actor.get("id"),
        "status": overall,
        "reason": reason,
        "trace": trace,
        "guaranteed": sorted(guaranteed),
        "possible": sorted(possible - guaranteed),
    }


def unknown_conditions(result):
    """Условия, из-за которых путь неизвестен (для задач уточнения), в порядке трассы."""
    found = []
    for step in result["trace"]:
        for check in step["checks"]:
            if check["type"] == "condition" and check["verdict"] == UNKNOWN and check["id"] not in found:
                found.append(check["id"])
    return found


def analyse_all(data, overrides_by_scenario=None, include_legitimate=False):
    """Анализ всех сценариев набора. Возвращает список результатов в порядке id."""
    evidence = evidence_index(data["evidence"])
    actors = {a["id"]: a for a in data["actors"]["actors"]}
    overrides_by_scenario = overrides_by_scenario or {}
    items = list(data["scenarios"]["scenarios"])
    if include_legitimate:
        items += data["scenarios"].get("legitimate", [])
    results = []
    for scenario in sorted(items, key=lambda s: s["id"]):
        results.append(analyse(actor_for(scenario, actors), scenario, evidence,
                               overrides_by_scenario.get(scenario["id"])))
    return results
