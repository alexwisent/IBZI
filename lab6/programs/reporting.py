"""
Задания 0.3 и 5.3. Экспорт документов.

    documents/system_scope.txt     — паспорт, границы, потоки, смена доверия;
    documents/threat_model.json    — сценарии, статусы и трассы до/после мер;
    documents/actor_model.json     — профили участников и их основания;
    reports/remediation_plan.json  — уточнения, меры, контроль барьеров;
    reports/final_report.txt       — итоговый отчёт (8 карточек и др.);
    reports/conflicts.txt          — отчёт о конфликтующих правах;
    reports/events.log             — журнал событий запуска.

Аналитическая часть документов детерминирована. Время запуска хранится
отдельным полем generated_at и не влияет на остальное содержимое.
Ошибка записи превращается в WriteError (код завершения 3).
"""

import datetime as dt
import json
from pathlib import Path

from programs import controls as ctl
from programs import engine
from programs.loader import ROOT

DOCUMENTS = ROOT / "documents"
REPORTS = ROOT / "reports"

STATUS_RU = {"confirmed": "подтверждён", "unknown": "неизвестен", "blocked": "заблокирован",
             "not_reached": "не достигнут"}
PROPERTY_RU = {"C": "конфиденциальность", "I": "целостность", "A": "доступность"}
POSITION_RU = {"external": "внешний", "internal": "внутренний"}
INTENT_RU = {"deliberate": "умышленное действие", "error": "ошибка", "unknown": "не установлено"}


class WriteError(Exception):
    """Документ не удалось записать (нет прав, нет места и т. п.)."""


# ---------------------------------------------------------------------------
# Запись файлов
# ---------------------------------------------------------------------------
def write_text(path, text):
    path = Path(path)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    except OSError as error:
        raise WriteError(f"{path.name}: не удалось записать ({error.strerror})") from None
    return path


def write_json(path, obj):
    return write_text(path, json.dumps(obj, ensure_ascii=False, indent=2, sort_keys=False) + "\n")


def _header(model, hashes, generated_at):
    """Общая шапка JSON-документов: версия, контрольные суммы, время отдельно."""
    system = model["data"]["system"]
    return {"model_version": system["version"], "system_id": system["id"],
            "analysis_date": system["analysis_date"], "input_sha256": dict(sorted(hashes.items())),
            "generated_at": generated_at}


# ---------------------------------------------------------------------------
# Задание 0.3. Паспорт границ системы
# ---------------------------------------------------------------------------
def scope_text(system):
    """Текст system_scope.txt: компоненты, зависимости, активы, потоки и смена доверия."""
    b = system["boundaries"]
    nodes = {n["id"]: n for n in b["included"] + b["excluded"] + system["dependencies"]}
    assets = {a["id"]: a for a in system["assets"]}
    trust = {t["id"]: t for t in b["trust_boundaries"]}
    lines = [f"ПАСПОРТ СИСТЕМЫ {system['id']} — {system['name']}",
             f"Версия модели: {system['version']}; дата анализа: {system['analysis_date']}; "
             f"пересмотр: {system['review_date']}",
             f"Назначение: {system['purpose']}", f"Владелец: {system['owner']}", "",
             "ВКЛЮЧЁННЫЕ КОМПОНЕНТЫ (граница анализа)"]
    lines += [f"  {c['id']:<10} {c['name']} — отвечает: {c['owner']}" for c in b["included"]]
    lines += ["", "ИСКЛЮЧЁННЫЕ КОМПОНЕНТЫ"]
    lines += [f"  {c['id']:<10} {c['name']} — причина: {c['reason']}" for c in b["excluded"]]
    lines += ["", "ВНЕШНИЕ ЗАВИСИМОСТИ (не входят в систему, но влияют на неё)"]
    lines += [f"  {d['id']:<10} {d['name']} — {d['provides']}; отвечает: {d['owner']}" for d in system["dependencies"]]
    lines += ["", "ГРАНИЦЫ ДОВЕРИЯ"]
    lines += [f"  {t['id']} {t['name']}: {t['from_zone']} → {t['to_zone']}. Нужные проверки: {t['checks']}"
              for t in b["trust_boundaries"]]
    lines += ["", "АКТИВЫ (владелец, свойства, последствие для процесса)"]
    for a in system["assets"]:
        props = ", ".join(PROPERTY_RU[p] for p in a["properties"])
        lines.append(f"  {a['id']} {a['name']} [{a['impact']}] — владелец: {a['owner']}; {props}")
        lines.append(f"       последствие: {a['consequence']}")
    lines += ["", "ПОТОКИ ДАННЫХ И СМЕНА ДОВЕРИЯ"]
    for f in system["flows"]:
        src, dst = nodes[f["source"]]["name"], nodes[f["target"]]["name"]
        names = ", ".join(f"{aid} ({assets[aid]['name']})" for aid in f["assets"])
        lines.append(f"  {f['id']} {src} → {dst}: {f['purpose']}")
        lines.append(f"       данные: {names}")
        if f["trust_boundary"]:
            t = trust[f["trust_boundary"]]
            lines.append(f"       пересекает {t['id']} ({t['name']}): доверие меняется — {t['checks']}")
        else:
            lines.append("       внутри одной зоны доверия")
    # Пример связи актив → поток → ответственный (требование приёмки 0.3).
    example = system["assets"][0]
    linked = [f for f in system["flows"] if example["id"] in f["assets"]]
    lines += ["", "ПРИМЕР СВЯЗИ АКТИВА С ПОТОКОМ И ОТВЕТСТВЕННЫМ",
              f"  {example['id']} {example['name']} (владелец: {example['owner']}) передаётся потоками "
              + ", ".join(f"{f['id']} ({nodes[f['target']]['name']}, отвечает {nodes[f['target']]['owner']})"
                          for f in linked)]
    transfer = system.get("lab4_transfer", {})
    if transfer:
        lines += ["", "ПЕРЕНОС ИЗ ЛАБОРАТОРНОЙ № 4 (задание 0.2)"]
        for key, title in (("transferred", "Перенесено"), ("not_transferred", "Не перенесено"),
                           ("requires_confirmation", "Требует подтверждения")):
            lines += [f"  {title}:"] + [f"    • {item}" for item in transfer.get(key, [])]
    return "\n".join(lines) + "\n"


def export_scope(system, path=None):
    """Создаёт documents/system_scope.txt."""
    return write_text(path or DOCUMENTS / "system_scope.txt", scope_text(system))


# ---------------------------------------------------------------------------
# Сборка аналитических структур
# ---------------------------------------------------------------------------
def _controls_for(model, sid):
    """Меры сценария с функцией, состоянием и фактическим эффектом."""
    eff = model["effects"]
    ignored = {i["id"]: i["reason"] for i in eff["ignored"]}
    rows = []
    for c in sorted(model["data"]["controls"]["controls"], key=lambda c: c["id"]):
        if c["scenario_id"] != sid:
            continue
        if c["id"] in ignored:
            effect = f"не применена: {ignored[c['id']]}"
        elif c["function"] == "prevent":
            effect = f"условие {c['condition_id']} на шаге {c['step_id']} → {c['new_value']}"
        elif c["function"] == "detect":
            effect = "обнаружение: событие фиксируется, путь не блокируется"
        elif c["function"] == "recover":
            notes = [r["note"] for r in eff["recoveries"].get(sid, []) if r["id"] == c["id"]]
            effect = notes[0] if notes else "восстановление"
        else:
            effect = "ограничение последствий: " + c["limit"]["consequence"]
        rows.append({"id": c["id"], "name": c["name"], "function": c["function"], "state": c["state"],
                     "owner": c["owner"], "test": c["test"], "effect": effect,
                     "note": c.get("note") or ("" if c["state"] == "verified" else "")})
    return rows


def _residual(model, sid):
    """Остаточные ограничения после мер."""
    after = model["after"][sid]
    eff = model["effects"]
    items = []
    if after["status"] == engine.UNKNOWN:
        items.append("неизвестные условия: " + ", ".join(engine.unknown_conditions(after)))
    if after["possible"]:
        items.append("права только возможны (не подтверждены): " + ", ".join(after["possible"]))
    for d in eff["detections"].get(sid, []):
        items.append(f"{d['id']}: {d['note']}")
    for r in eff["recoveries"].get(sid, []):
        items.append(f"{r['id']}: {r['note']}")
        if model["scenarios"][sid]["property"] == "C":
            items.append(f"{r['id']}: копия не отменяет факт раскрытия")
    for lim in eff["limits"].get(sid, []):
        items.append(f"{lim['id']}: {lim['rationale']}")
    for ign in eff["ignored"]:
        if ign.get("scenario_id") == sid:
            items.append(f"{ign['id']}: {ign['reason']}")
    if after["status"] == engine.BLOCKED:
        items.append("барьер держится, пока верны условия трассы; проверять при событиях пересмотра")
    return items or ["не выявлены"]


def _due(model, sid, status):
    """Срок действия по сценарию: задача уточнения, мера или плановый пересмотр."""
    system = model["data"]["system"]
    if status == engine.UNKNOWN:
        dues = [t["due"] for t in model["tasks"] if sid in t["scenarios"]]
        return min(dues) if dues else system["review_date"]
    if status == engine.CONFIRMED:
        return (dt.date.fromisoformat(system["analysis_date"]) + dt.timedelta(days=14)).isoformat()
    return system["review_date"]


def scenario_cards(model):
    """Карточки всех сценариев (общая основа для threat_model.json и final_report.txt)."""
    system = model["data"]["system"]
    assets = {a["id"]: a for a in system["assets"]}
    prio = {p["scenario_id"]: p for p in model["priorities"]}
    cards = []
    for sid, sc in sorted(model["scenarios"].items()):
        before, after = model["before"][sid], model["after"][sid]
        actor = engine.actor_for(sc, model["actors"])
        cards.append({
            "id": sid, "title": sc["title"],
            "asset": {"id": sc["asset_id"], "name": assets[sc["asset_id"]]["name"]},
            "property": sc["property"], "source_type": sc["source_type"],
            "actor": {"id": actor["id"], "role": actor.get("role")},
            "initial_access": sorted(actor["capabilities"]),
            "consequence": sc["consequence"],
            "consequence_after": ctl.adjusted_consequence(sc, model["effects"]),
            "impact": sc["impact"],
            "status_before": before["status"], "reason_before": before["reason"],
            "trace_before": before["trace"],
            "controls": _controls_for(model, sid),
            "status_after": after["status"], "reason_after": after["reason"],
            "outcome_after": ctl.outcome_label(after["status"], sc, model["effects"]),
            "trace_after": after["trace"],
            "priority": prio[sid]["action"], "priority_rank": prio[sid]["rank"],
            "residual": _residual(model, sid),
            "owner": sc["owner"], "due": _due(model, sid, after["status"]),
            "review_trigger": sc["review_trigger"],
        })
    return cards


def build_threat_model(model, hashes, generated_at):
    counts_b = {s: sum(1 for r in model["before"].values() if r["scenario_id"] in model["scenarios"] and r["status"] == s)
                for s in ("confirmed", "unknown", "blocked")}
    counts_a = {s: sum(1 for r in model["after"].values() if r["scenario_id"] in model["scenarios"] and r["status"] == s)
                for s in ("confirmed", "unknown", "blocked")}
    legit = [{"id": lid, "title": sc["title"], "status_before": model["before"][lid]["status"],
              "status_after": model["after"][lid]["status"], "trace_after": model["after"][lid]["trace"]}
             for lid, sc in sorted(model["legitimate"].items())]
    return {**_header(model, hashes, generated_at),
            "note": "Статусы confirmed/unknown/blocked — учебные результаты анализа, а не официальная актуальность угроз.",
            "analysis": {"summary": {"before": counts_b, "after": counts_a},
                         "scenarios": scenario_cards(model), "legitimate_functions": legit,
                         "conflicts": model["conflicts"] or ["конфликты не обнаружены"]}}


def build_actor_model(model, hashes, generated_at):
    data = model["data"]
    caps = {c["id"]: c for c in data["actors"]["capabilities"]}
    evidence = model["evidence"]
    profiles = []
    for actor in sorted(data["actors"]["actors"], key=lambda a: a["id"]):
        used_in = sorted(sid for sid, sc in model["scenarios"].items() if sc["actor_id"] == actor["id"])
        profiles.append({
            "id": actor["id"], "role": actor["role"], "position": actor["position"], "intent": actor["intent"],
            "capabilities": [{"id": c, "description": caps[c]["description"]} for c in actor["capabilities"]],
            "knowledge": actor["knowledge"], "resources": actor["resources"], "limitations": actor["limitations"],
            "evidence": [{"id": e, "description": evidence[e]["description"], "value": evidence[e]["value"],
                          "basis": evidence[e]["basis"]} for e in actor["evidence_ids"]],
            "scenarios": used_in})
    # Различие возможностей студента и подрядчика (требование раздела 1).
    actors = {a["id"]: a for a in data["actors"]["actors"]}
    stu, sup = set(actors["ACT-STU"]["capabilities"]), set(actors["ACT-SUP"]["capabilities"])
    return {**_header(model, hashes, generated_at),
            "note": "Возможности заданы по условиям учебного макета, а не по названию роли.",
            "analysis": {
                "profiles": profiles,
                "technical_source": {"id": engine.TECHNICAL_PROFILE["id"], "capabilities": [],
                                     "note": "Служебный профиль для технических отказов; не является нарушителем",
                                     "scenarios": sorted(s for s, sc in model["scenarios"].items()
                                                         if sc["source_type"] == "technical")},
                "comparison_student_vs_contractor": {
                    "only_student": sorted(stu - sup), "only_contractor": sorted(sup - stu),
                    "common": sorted(stu & sup),
                    "conclusion": "Студенту достаточно обычной роли и браузера для S02; подрядчику — неотозванной "
                                  "служебной записи для S03. Профессия не задаёт технический потенциал: важен доступ."}}}


def build_remediation_plan(model, hashes, generated_at):
    system = model["data"]["system"]
    controls = model["data"]["controls"]["controls"]
    protection, barriers = [], []
    for card in scenario_cards(model):
        sid = card["id"]
        if card["status_after"] == engine.CONFIRMED:
            planned = [c for c in controls if c["scenario_id"] == sid and c["state"] != "verified"]
            protection.append({
                "scenario_id": sid, "action": card["priority"],
                "measures": [{"id": c["id"], "name": c["name"], "state": c["state"], "owner": c["owner"],
                              "note": c.get("note", ""), "check": c["test"]} for c in planned],
                "why_path_open": "выбранная мера в состоянии planned: путь не перекрыт, пока мера не внедрена "
                                 "и не проверена протоколом" if planned else "мера не выбрана",
                "owner": planned[0]["owner"] if planned else card["owner"], "due": card["due"],
                "completion": "Протокол проверки меры: недопустимое действие отклонено, законная функция сохранена"})
        elif card["status_after"] == engine.BLOCKED:
            blocked_checks = [c["id"] for step in card["trace_after"] for c in step["checks"] if c["verdict"] == "blocked"]
            barriers.append({
                "scenario_id": sid, "basis": card["reason_after"], "barrier_conditions": blocked_checks,
                "verified_controls": [c["id"] for c in card["controls"] if c["state"] == "verified"
                                      and c["function"] == "prevent"],
                "recheck_when": card["review_trigger"], "next_check": system["review_date"],
                "owner": card["owner"]})
    not_verified = ([{"type": "мера", "id": c["id"], "state": c["state"], "note": c.get("note", "")}
                     for c in sorted(controls, key=lambda c: c["id"]) if c["state"] != "verified"]
                    + [{"type": "условие", "id": t["condition_id"], "state": "unknown", "note": t["condition"]}
                       for t in model["tasks"]])
    return {**_header(model, hashes, generated_at),
            "analysis": {"clarification_tasks": model["tasks"], "protection_actions": protection,
                         "barrier_controls": barriers, "source_tasks": model["source_tasks"],
                         "not_yet_verified": not_verified}}


# ---------------------------------------------------------------------------
# Итоговый отчёт
# ---------------------------------------------------------------------------
def _trace_lines(trace, indent="      "):
    lines = []
    for step in trace:
        lines.append(f"{indent}{step['step_id']}: {step['action']} → {STATUS_RU.get(step['status'], step['status'])}")
        for check in step["checks"]:
            label = "требует" if check["type"] == "requires" else "условие"
            lines.append(f"{indent}   {label} {check['id']}: {STATUS_RU[check['verdict']]} — {check['explanation']}")
        if step["grants"] and step["status"] != "not_reached":
            lines.append(f"{indent}   выдаёт {', '.join(step['grants'])} ({step['granted_as']})")
    return lines


def final_report_text(model, hashes, generated_at, tests=None, audit=None, comparison=None):
    system = model["data"]["system"]
    tm = build_threat_model(model, hashes, generated_at)
    am = build_actor_model(model, hashes, generated_at)
    plan = build_remediation_plan(model, hashes, generated_at)
    assets = {a["id"]: a for a in system["assets"]}
    L = []
    L += ["ИТОГОВЫЙ ОТЧЁТ ThreatLab — модель угроз и нарушителя",
          f"Система: {system['id']} {system['name']}",
          f"Версия модели: {system['version']}; дата анализа: {system['analysis_date']}; пересмотр: {system['review_date']}",
          "Контрольные суммы входных файлов (SHA-256):"]
    L += [f"  {name}: {digest}" for name, digest in sorted(hashes.items())]
    L += [f"Время формирования (не входит в аналитическую часть): {generated_at}",
          "Статусы confirmed/unknown/blocked — учебные результаты, а не официальная актуальность угроз;",
          "приоритет — учебная раскладка, а не процент риска.", ""]

    # 1. Паспорт, активы, потоки.
    L += ["1. ПАСПОРТ, АКТИВЫ И ПОТОКИ", f"Назначение: {system['purpose']}", f"Владелец: {system['owner']}",
          "Подробно: documents/system_scope.txt", "Активы:"]
    L += [f"  {a['id']} {a['name']} [{a['impact']}; {', '.join(a['properties'])}] — {a['owner']}" for a in system["assets"]]
    L += ["Потоки:"]
    L += [f"  {f['id']} {f['source']} → {f['target']} ({', '.join(f['assets'])}); граница: {f['trust_boundary'] or '—'}"
          for f in system["flows"]]

    # 2. Профили.
    L += ["", "2. ПРОФИЛИ УЧАСТНИКОВ (documents/actor_model.json)"]
    for p in am["analysis"]["profiles"]:
        L.append(f"  {p['id']} {p['role']}: {POSITION_RU[p['position']]}, {INTENT_RU[p['intent']]}")
        L.append(f"      возможности: {', '.join(c['id'] for c in p['capabilities'])}")
        L.append(f"      ограничения: {'; '.join(p['limitations'])}")
        L.append(f"      основания: {', '.join(e['id'] + '=' + str(e['value']) for e in p['evidence'])}")
    cmp = am["analysis"]["comparison_student_vs_contractor"]
    L.append(f"  Студент vs подрядчик: только у студента {cmp['only_student']}, только у подрядчика "
             f"{cmp['only_contractor']}. {cmp['conclusion']}")
    L.append("  Технический источник (S07) анализируется служебным профилем без возможностей и не считается нарушителем.")

    # 3. Сводка.
    s = tm["analysis"]["summary"]
    L += ["", "3. СВОДКА СТАТУСОВ",
          f"  До мер:    подтверждено {s['before']['confirmed']}, неизвестно {s['before']['unknown']}, "
          f"заблокировано {s['before']['blocked']}",
          f"  После мер: подтверждено {s['after']['confirmed']}, неизвестно {s['after']['unknown']}, "
          f"заблокировано {s['after']['blocked']}", "  Приоритеты (после мер):"]
    L += [f"    {p['scenario_id']} [{p['impact']}/{p['status']}] → {p['action']}" for p in model["priorities"]]

    # 4. Карточки.
    L += ["", "4. КАРТОЧКИ СЦЕНАРИЕВ"]
    for c in tm["analysis"]["scenarios"]:
        a = assets[c["asset"]["id"]]
        L += ["", f"── {c['id']}. {c['title']}",
              f"  Актив и свойство: {c['asset']['id']} {a['name']} — {PROPERTY_RU[c['property']]} (impact {c['impact']})",
              f"  Источник и профиль: {'человек' if c['source_type'] == 'human' else 'технический'}, "
              f"{c['actor']['id']} ({c['actor']['role']})",
              f"  Исходный доступ: {', '.join(c['initial_access']) or 'нет (технический источник)'}",
              "  Шаги с основаниями (до мер):"]
        L += _trace_lines(c["trace_before"])
        L += [f"  Вывод до мер: {c['status_before']} — {c['reason_before']}", "  Меры:"]
        L += [f"    {m['id']} {m['name']} [{m['function']}, {m['state']}{'; ' + m['note'] if m['note'] else ''}] — {m['effect']}"
              for m in c["controls"]] or ["    не выбраны"]
        L += [f"  Вывод после мер: {c['outcome_after']} — {c['reason_after']}"]
        if c["trace_after"] != c["trace_before"]:
            L += ["  Трасса после мер:"] + _trace_lines(c["trace_after"])
        L += [f"  Эффект для процесса: {c['consequence']}"]
        if c["consequence_after"] != c["consequence"]:
            L += [f"  Последствие после ограничения: {c['consequence_after']}"]
        L += ["  Остаточные ограничения:"] + [f"    • {r}" for r in c["residual"]]
        L += [f"  Приоритет: {c['priority']}", f"  Владелец: {c['owner']}; срок действия: {c['due']}",
              f"  Причина пересмотра: {c['review_trigger']}",
              f"  Трасса: documents/threat_model.json → analysis.scenarios[{c['id']}].trace_before / trace_after"]

    # 5. Законная функция и сравнение мер.
    L += ["", "5. ЗАКОННАЯ ФУНКЦИЯ И СРАВНЕНИЕ МЕР"]
    for lf in tm["analysis"]["legitimate_functions"]:
        L.append(f"  {lf['id']} {lf['title']}: до мер {lf['status_before']}, после мер {lf['status_after']}")
    if comparison:
        L.append("  S02 при разных мерах (задание 3.3):")
        L += [f"    {r['variant']:<28} {r['outcome']}" for r in comparison]
        L.append("  Журнал фиксирует, но не блокирует; копия не отменяет раскрытие; только проверка владельца перекрывает путь.")

    # 6. План.
    p = plan["analysis"]
    L += ["", "6. ПЛАН УТОЧНЕНИЙ И ЗАЩИТЫ (reports/remediation_plan.json)", "  Задачи уточнения:"]
    L += [f"    {t['condition_id']} [{', '.join(t['scenarios'])}] {t['condition']} — {t['owner']}, до {t['due']}; "
          f"способ: {t['method']}" for t in p["clarification_tasks"]] or ["    нет"]
    L += ["  Мероприятия защиты:"]
    L += [f"    {a['scenario_id']}: {a['action']}; {a['why_path_open']}; ответственный: {a['owner']}; срок {a['due']}"
          for a in p["protection_actions"]] or ["    нет"]
    L += ["  Контроль барьеров:"]
    L += [f"    {b['scenario_id']}: {b['basis']}; повторно — {b['recheck_when']}" for b in p["barrier_controls"]]

    # 7. Источники.
    L += ["", "7. ПРИМЕНИМОСТЬ ИСТОЧНИКОВ (источник не меняет evidence автоматически)"]
    for src in model["data"]["sources"]["sources"]:
        L.append(f"  {src['scenario_id']} {src['catalog']} {src['ref_id'] or 'null (не проверен)'} «{src['title']}» "
                 f"[{'лекция' if src['origin'] == 'lecture' else 'самостоятельная проверка'}]: {src['applicability']}")
    L += ["  Задачи по источникам:"] + [f"    {t['source_id']}: {t['task']}" for t in model["source_tasks"]]

    # 8. Тесты.
    L += ["", "8. АВТОМАТИЧЕСКИЕ ТЕСТЫ (reports/tests.txt)"]
    if tests:
        L.append(f"  Всего: {tests['total']}, успешно: {tests['passed']}, провалено: {tests['failed']}, ошибок: {tests['errors']}")
    else:
        L.append("  Тесты в этом запуске не выполнялись (режим all выполняет их автоматически).")

    # 9. Дефекты и опыты.
    L += ["", "9. КОНТРОЛЬНЫЕ ДЕФЕКТЫ И ОПЫТЫ (reports/audit.txt)"]
    if audit:
        for d in audit["defects"]["defects"]:
            L.append(f"  {d['defect']}: {d['change']} → найдено ошибок: {len(d['errors'])}")
        L.append(f"  После исправления: ошибок {len(audit['defects']['fixed_errors'])}, модель построена: "
                 f"{'да' if audit['defects']['fixed_model_built'] else 'нет'}")
        for x in audit["experiments"]["experiments"]:
            L.append(f"  {x['id']} {x['title']}: {x['change']} → изменения после мер: "
                     f"{x.get('changed_after') or 'нет'}; новые задачи: {x.get('new_tasks') or 'нет'}")
        L.append(f"  Воспроизводимость после возврата исходных данных: {'да' if audit['experiments']['reproducible'] else 'нет'}")
    else:
        L.append("  Аудит в этом запуске не выполнялся (режим audit или all).")

    # 10. Конфликты, ограничения, пересмотр.
    L += ["", "10. КОНФЛИКТЫ, ОГРАНИЧЕНИЯ И ПЕРЕСМОТР"]
    L += [f"  Конфликтующие права и эффекты: {'; '.join(model['conflicts']) if model['conflicts'] else 'конфликты не обнаружены'}",
          "  Ограничения модели: учебная архитектура (подтвердить у владельца); свидетельства — учебные протоколы;",
          "  программа не обращается к инфраструктуре и не выполняет сетевых запросов; уровень защищённости и",
          "  тип угроз по ПП № 1119 не вычисляются.",
          f"  Владелец модели: {system['owner']}. Плановый пересмотр: {system['review_date']}.",
          "  Внеплановый пересмотр: новый интерфейс (например, новая версия мобильного API), изменение прав",
          "  подрядчика, начало приёмной кампании, инцидент, устаревание свидетельств."]
    return "\n".join(L) + "\n"


def conflicts_text(model):
    lines = ["ОТЧЁТ О КОНФЛИКТУЮЩИХ ПРАВАХ И ЭФФЕКТАХ МЕР"]
    lines += [f"  • {c}" for c in model["conflicts"]] if model["conflicts"] else ["  Конфликты не обнаружены."]
    lines.append("Проверено: противоречащие эффекты мер на одно условие; сохранение законных функций после исправлений.")
    return "\n".join(lines) + "\n"


def export_all(model, hashes, generated_at, tests=None, audit=None, comparison=None):
    """Записывает все документы модели. Возвращает список путей."""
    system = model["data"]["system"]
    paths = [
        export_scope(system),
        write_json(DOCUMENTS / "threat_model.json", build_threat_model(model, hashes, generated_at)),
        write_json(DOCUMENTS / "actor_model.json", build_actor_model(model, hashes, generated_at)),
        write_json(REPORTS / "remediation_plan.json", build_remediation_plan(model, hashes, generated_at)),
        write_text(REPORTS / "final_report.txt",
                   final_report_text(model, hashes, generated_at, tests, audit, comparison)),
        write_text(REPORTS / "conflicts.txt", conflicts_text(model)),
    ]
    return paths


def audit_text(audit):
    """Протокол контрольных дефектов и опытов."""
    from programs.validation import format_errors
    L = ["ПРОТОКОЛ КОНТРОЛЬНЫХ ДЕФЕКТОВ И ОПЫТОВ", "", "A. ДЕФЕКТЫ (вносятся в копии наборов)"]
    for d in audit["defects"]["defects"]:
        L += ["", f"Дефект: {d['defect']}", f"  Изменение: {d['change']}", "  До исправления:"]
        L += ["    " + line for line in format_errors(d["errors"]).splitlines()]
    L += ["", f"Все три дефекта вместе: ошибок {len(audit['defects']['combined_errors'])}"]
    L += ["    " + line for line in format_errors(audit["defects"]["combined_errors"]).splitlines()[1:]]
    L += ["", "После исправления (исходные наборы): " +
          ("ошибок нет, модель построена успешно" if not audit["defects"]["fixed_errors"]
           else format_errors(audit["defects"]["fixed_errors"]))]
    L += ["", "B. ОПЫТЫ С ИЗМЕНЕНИЕМ ОДНОГО УСЛОВИЯ"]
    for x in audit["experiments"]["experiments"]:
        L += ["", f"{x['id']}. {x['title']}", f"  Изменение: {x['change']}"]
        if x["errors"]:
            L += ["  " + format_errors(x["errors"])]
            continue
        L += [f"  Статусы до мер изменились: {x['changed_before'] or 'нет'}",
              f"  Статусы после мер изменились: {x['changed_after'] or 'нет'}",
              f"  Восстановление: {x['recoveries_changed'] or 'без изменений'}",
              f"  Новые задачи уточнения: {x['new_tasks'] or 'нет'}; закрытые: {x['closed_tasks'] or 'нет'}",
              f"  Вывод: {x['explanation']}"]
    L += ["", f"Повторный анализ исходных данных совпал с базовым: {'да' if audit['experiments']['reproducible'] else 'НЕТ'}"]
    return "\n".join(L) + "\n"
