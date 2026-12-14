"""
Раздел 4. Генератор архитектуры и реестр решений.

Правила читаются из data/rules.json. Для каждого правила:
    условие по ответам → решение (элементы, связи, права) → объяснение →
    ограничение → проверка.

Статусы решения:
    applied    — условие истинно, решение включено;
    assumption — условие неизвестно, но правило помечено assume_if_unknown:
                 решение включено как ЯВНОЕ допущение (проект не может
                 получить статус «проверен»);
    unknown    — условие неизвестно, решение не включено, нужна задача уточнения;
    excluded   — условие ложно: средство неприменимо, причина записывается.

Генератор детерминирован: одинаковые ответы и draft дают одинаковый
proposed; повторный запуск не дублирует узлы (узлы хранятся по ключам).
Если в draft есть узел того же типа, его id и имя сохраняются — так
сравнение показывает «перемещено», а не «удалено + добавлено».
"""

import copy

from archlab import catalog, layout, questionnaire
from archlab.conditions import evaluate
from archlab.models import empty_arch, input_hash


def _gid(prefix, key):
    return f"{prefix}-{key.upper().replace('_', '-')}"


def _answers_text(project, qids):
    """Цепочка объяснения начинается с ответов пользователя."""
    answers = project.get("answers", {})
    visible, _ = questionnaire.evaluate_state(answers)
    out = []
    for qid in qids:
        a = answers.get(qid)
        if not visible.get(qid):
            continue
        if a is None or a.get("status") != "active":
            out.append({"question": qid, "topic": questionnaire.question(qid)["topic"], "answer": "нет ответа"})
        else:
            out.append({"question": qid, "topic": questionnaire.question(qid)["topic"],
                        "answer": questionnaire.answer_label(qid, a.get("value"), a.get("unknown"))})
    return out


def _resolve_tls(project, keys):
    """Точка завершения TLS публичного входа из ответа tls_termination (неизвестно → None)."""
    lookup = questionnaire.lookup_for(project)
    state, value = lookup("tls_termination")
    if state != "value":
        return None
    if value == "perimeter":
        return next((k for k in ("waf", "proxy", "web") if k in keys), None)
    if value == "app":
        return "app"
    if value == "provider":
        return "ddos" if "ddos" in keys else None
    return None


def evaluate_rules(project):
    """Статус каждого правила по текущим ответам."""
    lookup = questionnaire.lookup_for(project)
    facts = questionnaire.facts()
    result = []
    for rule in catalog.rules_data()["rules"]:
        value = evaluate(rule.get("when"), lookup, facts)
        if value is True:
            status = "applied"
        elif value is None:
            status = "assumption" if rule.get("assume_if_unknown") else "unknown"
        else:
            status = "excluded"
        result.append((rule, status))
    return result, lookup, facts


def generate(project):
    """
    Строит proposed по ответам. Возвращает словарь:
        arch       — новая версия proposed;
        decisions  — реестр решений (все правила, в т. ч. исключённые);
        conflicts  — конфликты требований с вариантами решения.
    Исходный проект не изменяется.
    """
    project = copy.deepcopy(project)
    evaluated, lookup, facts = evaluate_rules(project)
    selected_cats = lookup("data_categories")[1] if lookup("data_categories")[0] == "value" else None

    comps, conns, flows, idents, perms, settings = {}, {}, {}, {}, {}, []
    origin = {}                                     # ключ элемента → правила, которые его добавили

    def item_ok(item, status):
        return evaluate(item.get("when"), lookup, facts) is True

    for rule, status in evaluated:
        if status not in ("applied", "assumption"):
            continue
        adds = rule.get("adds", {})
        for c in adds.get("components", []):
            if item_ok(c, status):
                entry = comps.setdefault(c["key"], copy.deepcopy(c))
                if entry is not c and c.get("props"):            # свойства от нескольких правил объединяются
                    entry.setdefault("props", {}).update(copy.deepcopy(c["props"]))
                origin.setdefault(("c", c["key"]), []).append(rule["id"])
        for i in adds.get("identities", []):
            if item_ok(i, status):
                idents.setdefault(i["key"], copy.deepcopy(i))
                origin.setdefault(("i", i["key"]), []).append(rule["id"])
        for c in adds.get("connections", []):
            if item_ok(c, status):
                conns.setdefault(c["key"], dict(copy.deepcopy(c), rule=rule["id"]))
                origin.setdefault(("n", c["key"]), []).append(rule["id"])
        for p in adds.get("permissions", []):
            if item_ok(p, status):
                perms.setdefault(p["key"], dict(copy.deepcopy(p), rule=rule["id"]))
                origin.setdefault(("p", p["key"]), []).append(rule["id"])
        for f in adds.get("flows", []):
            if item_ok(f, status):
                flows.setdefault(f["key"], dict(copy.deepcopy(f), rule=rule["id"]))
        for s in adds.get("settings", []):
            if s not in settings:
                settings.append(s)

    # --- Сопоставление с draft: сохраняем id и имена узлов того же типа --------
    draft = project["versions"]["draft"]
    free = list(draft["components"])
    key_to_id = {}
    for key, c in comps.items():
        match = next((d for d in free if d["type"] == c["type"] and d["zone"] == c["zone"]), None) \
            or next((d for d in free if d["type"] == c["type"]), None)
        if match:
            free.remove(match)
            key_to_id[key] = match["id"]
            c["_draft"] = match
        else:
            key_to_id[key] = _gid("G", key)

    arch = empty_arch("proposed")
    for key, c in comps.items():
        props = copy.deepcopy(c.get("props", {}))
        if props.get("fail_mode") == "@ips_blocking":
            props["fail_mode"] = lookup("ips_blocking")[1]
        if "observes" in props:
            props["observes"] = [_gid("GC", k) for k in props["observes"]]   # уточняется ниже
            props["_observes_keys"] = c["props"]["observes"]
        draft_comp = c.get("_draft")
        arch["components"].append({
            "id": key_to_id[key], "type": c["type"], "name": draft_comp["name"] if draft_comp else c["name"],
            "zone": c["zone"], "subzone": c.get("subzone") if c["zone"] == "internal" else None,
            "props": props, "managed_by": c.get("managed_by", "client"), "origin": origin[("c", key)],
        })
        if draft_comp and draft_comp["zone"] == c["zone"] and draft_comp["id"] in draft.get("layout", {}):
            arch["layout"][key_to_id[key]] = copy.deepcopy(draft["layout"][draft_comp["id"]])

    ident_ids = {}
    for key, i in idents.items():
        if i.get("component") and i["component"] not in comps:
            i["component"] = None
        ident_ids[key] = _gid("GI", key)
        arch["identities"].append({
            "id": ident_ids[key], "name": i["name"], "kind": i["kind"],
            "component": key_to_id.get(i.get("component")) if i.get("component") else None,
            "mfa": i.get("mfa"), "expires": i.get("expires"), "origin": origin[("i", key)],
        })

    draft_conn = {(c["src"], c["dst"], c.get("port")): c["id"] for c in draft["connections"]}
    conn_ids = {}
    for key, c in conns.items():
        if c["src"] not in comps or c["dst"] not in comps:
            continue                                   # нет одного из концов — связь не нужна
        tls_term = _resolve_tls(project, comps) if c.get("tls_termination") == "@tls" else c.get("tls_termination")
        data = c.get("data", [])
        if selected_cats is not None:
            data = [d for d in data if d in selected_cats or d in ("logs", "config", "content", "backups", "secrets")]
        src, dst = key_to_id[c["src"]], key_to_id[c["dst"]]
        cid = draft_conn.get((src, dst, c["port"]), _gid("GC", key))
        conn_ids[key] = cid
        arch["connections"].append({
            "id": cid, "src": src, "dst": dst, "via": [key_to_id[v] for v in c.get("via", []) if v in comps],
            "transport": c["transport"], "protocol": c["protocol"], "port": c["port"], "purpose": c["purpose"],
            "kind": c["kind"], "data": data, "tls": c.get("tls"),
            "tls_termination": key_to_id.get(tls_term) if tls_term else None,
            "identity": ident_ids.get(c.get("identity")), "basis": c["rule"],
        })
    for comp in arch["components"]:
        keys = comp["props"].pop("_observes_keys", None)
        if keys is not None:
            comp["props"]["observes"] = [conn_ids[k] for k in keys if k in conn_ids]

    for key, p in perms.items():
        if p["identity"] not in ident_ids:
            continue
        obj = key_to_id.get(p["object"], p["object"]) if p["object"] in comps else p["object"]
        if p["object"] not in comps and p["object"] not in catalog.category_labels():
            continue
        arch["permissions"].append({"id": _gid("GP", key), "identity": ident_ids[p["identity"]], "operation": p["operation"],
                                    "object": obj, "scope": p["scope"], "note": p.get("note", ""), "basis": p["rule"]})

    for key, f in flows.items():
        path = [conn_ids[k] for k in f["path"] if k in conn_ids]
        if path:
            arch["flows"].append({"id": _gid("GF", key), "name": f["name"], "data": f["data"], "path": path,
                                  "purpose": f["purpose"], "protection": f["protection"], "basis": f["rule"]})
    arch["settings"] = settings
    arch["based_on"] = input_hash(project)
    arch["rules_version"] = catalog.rules_version()
    layout.autoplace(arch)

    decisions = []
    added_by = {}
    for comp in arch["components"]:
        for rid in comp["origin"]:
            added_by.setdefault(rid, []).append(comp["id"])
    for conn in arch["connections"]:
        added_by.setdefault(conn["basis"], []).append(conn["id"])
    for perm in arch["permissions"]:
        added_by.setdefault(perm["basis"], []).append(perm["id"])
    for rule, status in evaluated:
        reason = ""
        if status == "excluded":
            reason = rule.get("exclude_reason", "условие правила не выполнено")
        elif status == "unknown":
            reason = "Нет сведений для решения: ответ «не знаю» или вопрос ещё не отвечен — см. задачи уточнения."
        elif status == "assumption":
            reason = "Сведения неизвестны; решение включено как явное допущение до уточнения."
        decisions.append({
            "id": f"D-{rule['id']}", "rule": rule["id"], "title": rule["title"], "status": status,
            "principle": rule.get("principle", ""), "answers": _answers_text(project, rule.get("inputs", [])),
            "requirement": rule["requirement"], "elements": added_by.get(rule["id"], []) if status in ("applied", "assumption") else [],
            "effect": rule["explanation"], "limitation": rule["limitation"], "check": rule["check"],
            "source": rule.get("source", ""), "owner": rule.get("owner", ""), "reason": reason,
        })

    conflicts = []
    applied = {r["id"] for r, s in evaluated if s in ("applied", "assumption")}
    for c in catalog.rules_data().get("conflicts", []):
        if evaluate(c.get("when"), lookup, facts) is True and c["with_rule"] in applied:
            conflicts.append({"id": c["id"], "title": c["title"], "with_rule": c["with_rule"], "problem": c["problem"],
                              "options": c["options"], "resolution": project.get("conflict_resolutions", {}).get(c["id"])})
    return {"arch": arch, "decisions": decisions, "conflicts": conflicts}


def rule_titles():
    data = catalog.rules_data()
    return {r["id"]: r["title"] for r in data["rules"] + data.get("conflicts", [])}
