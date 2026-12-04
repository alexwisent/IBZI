"""
Раздел 3. Применение мер защиты: apply_controls(controls, scenarios, evidence).

Правила (задание 3.2):
    * Путь меняет ТОЛЬКО мера предотвращения (prevent) в состоянии verified
      с непустым протоколом. Её эффект — новое значение условия, но только
      в указанном сценарии и шаге (overrides); evidence.json не меняется.
    * planned/implemented-меры фиксируются, но результат не меняют
      («Запланировано» — не значит «работает»).
    * detect и recover фиксируются отдельно и НЕ превращают confirmed в blocked:
      журнал не равен блокировке, копия не отменяет раскрытие.
    * limit меняет состав последствий с обоснованием, а не статус пути.
    * Противоречащие эффекты на одно условие одного шага → диагностика,
      ни один из конфликтующих эффектов не применяется.
"""

import copy

from programs.engine import CONFIRMED

FUNCTION_NAMES = {"prevent": "предотвращение", "detect": "обнаружение",
                  "limit": "ограничение", "recover": "восстановление"}
STATE_NAMES = {"planned": "запланирована", "implemented": "внедрена, не проверена", "verified": "проверена"}


def _empty_effects():
    return {"overrides": {}, "detections": {}, "recoveries": {}, "limits": {},
            "applied": [], "ignored": [], "diagnostics": []}


def apply_controls(controls, scenarios, evidence, only=None):
    """
    controls  — список мер (controls.json["controls"]);
    scenarios — словарь id → сценарий;
    evidence  — словарь id → условие;
    only      — необязательный набор id мер (для сравнительных опытов).

    Возвращает словарь эффектов (исходные структуры не изменяются).
    """
    effects = _empty_effects()
    proposed = {}   # (сценарий, шаг, условие) → [(мера, значение)]

    for ctrl in sorted(controls, key=lambda c: c["id"]):
        if only is not None and ctrl["id"] not in only:
            continue
        cid, sid = ctrl["id"], ctrl["scenario_id"]

        # Проверка ссылок и протокола прямо при применении (защита от непроверенных данных).
        scenario = scenarios.get(sid)
        step = next((s for s in (scenario or {}).get("steps", []) if s["id"] == ctrl["step_id"]), None)
        if scenario is None or step is None or ctrl["condition_id"] not in step["conditions"]:
            effects["diagnostics"].append(f"{cid}: ссылка на сценарий/шаг/условие не разрешается — мера не применена")
            effects["ignored"].append({"id": cid, "reason": "неразрешённая ссылка"})
            continue
        if ctrl["state"] != "verified":
            reason = ctrl.get("note") or f"состояние {ctrl['state']}: эффект не подтверждён"
            effects["ignored"].append({"id": cid, "scenario_id": sid, "reason": reason})
            continue
        if not (ctrl.get("evidence") or "").strip():
            effects["diagnostics"].append(f"{cid}: verified без протокола — мера не применена")
            effects["ignored"].append({"id": cid, "scenario_id": sid, "reason": "нет протокола проверки"})
            continue

        function = ctrl["function"]
        if function == "prevent":
            proposed.setdefault((sid, ctrl["step_id"], ctrl["condition_id"]), []).append((cid, ctrl["new_value"]))
        elif function == "detect":
            effects["detections"].setdefault(sid, []).append(
                {"id": cid, "name": ctrl["name"], "note": "событие будет замечено, но не остановлено"})
            effects["applied"].append(cid)
        elif function == "recover":
            # Восстановление подтверждено, только если все условия-основания истинны.
            missing = [d for d in ctrl.get("depends_on", []) if evidence.get(d, {}).get("value") is not True]
            effects["recoveries"].setdefault(sid, []).append({
                "id": cid, "name": ctrl["name"], "confirmed": not missing,
                "note": ("восстановление подтверждено: " + ", ".join(ctrl.get("depends_on", [])))
                if not missing else "восстановление НЕ подтверждено: не установлены " + ", ".join(missing)})
            effects["applied"].append(cid)
        elif function == "limit":
            effects["limits"].setdefault(sid, []).append(
                {"id": cid, "name": ctrl["name"], "consequence": ctrl["limit"]["consequence"],
                 "rationale": ctrl["limit"]["rationale"]})
            effects["applied"].append(cid)

    # Конфликты: разные значения одного условия на одном шаге одного сценария.
    for (sid, step_id, cond), values in sorted(proposed.items()):
        distinct = {v for _, v in values}
        ids = [c for c, _ in values]
        if len(distinct) > 1:
            effects["diagnostics"].append(
                f"конфликт эффектов: меры {', '.join(ids)} задают условию {cond} в {sid}/{step_id} "
                f"разные значения {sorted(map(str, distinct))} — эффект не применён")
            effects["ignored"].extend({"id": c, "scenario_id": sid, "reason": "конфликт эффектов"} for c in ids)
            continue
        effects["overrides"].setdefault(sid, {})[(step_id, cond)] = values[0][1]
        effects["applied"].extend(ids)

    effects["applied"].sort()
    return effects


def adjusted_consequence(scenario, effects):
    """Последствие после мер ограничения (или исходное, если ограничений нет)."""
    limits = effects["limits"].get(scenario["id"], [])
    return limits[-1]["consequence"] if limits else scenario["consequence"]


def outcome_label(status, scenario, effects):
    """
    Человекочитаемый итог с учётом обнаружения и восстановления:
    «confirmed с обнаружением», «confirmed с сохранением факта раскрытия» и т. п.
    Обнаружение и восстановление не меняют статус пути — только поясняют его.
    """
    sid = scenario["id"]
    parts = [status]
    if status == CONFIRMED:
        if effects["detections"].get(sid):
            parts.append("с обнаружением")
        recoveries = effects["recoveries"].get(sid, [])
        if recoveries:
            if scenario.get("property") == "C":
                # Копия возвращает данные, но не делает раскрытые сведения снова тайными.
                parts.append("с сохранением факта раскрытия")
            elif any(r["confirmed"] for r in recoveries):
                parts.append("с подтверждённым восстановлением")
            else:
                parts.append("восстановление не подтверждено")
    return " ".join(parts)


def without_controls(data):
    """Копия данных без мер — для сравнительного опыта «до»."""
    clone = copy.deepcopy(data)
    clone["controls"]["controls"] = []
    return clone
