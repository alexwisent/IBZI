"""
Задание 4.3. Версии draft / proposed / final.

diff(draft, proposed) — список изменений: добавлено, удалено, перемещено,
изменены связи, права, идентичности, потоки, настройки.

accept(project, ids) — final = draft + выбранные изменения (можно принять
предложение целиком или отдельные изменения).

reject(project, id, reason, residual) — ручной отказ от рекомендации
фиксируется с причиной и остаточным ограничением.
"""

import copy

from archlab import layout
from archlab.models import index

CONN_FIELDS = ("via", "transport", "protocol", "port", "purpose", "kind", "data", "tls", "tls_termination", "identity")
PERM_FIELDS = ("identity", "operation", "object", "scope")


def _conn_label(c, comps):
    name = lambda i: comps.get(i, {}).get("name", i)
    return f"{name(c['src'])} → {name(c['dst'])} ({c['protocol']} {c['port']})"


def diff(draft, proposed):
    """Изменения от draft к proposed. id изменения стабилен: вид + id элемента."""
    changes = []
    dc, pc = index(draft["components"]), index(proposed["components"])
    names = {**dc, **pc}
    for cid, comp in pc.items():
        if cid not in dc:
            changes.append({"id": f"add:{cid}", "kind": "add_component", "element": cid,
                            "title": f"Добавить «{comp['name']}» в {comp['zone']}", "after": comp, "rules": comp.get("origin", [])})
        elif (dc[cid]["zone"], dc[cid].get("subzone")) != (comp["zone"], comp.get("subzone")):
            changes.append({"id": f"move:{cid}", "kind": "move_component", "element": cid,
                            "title": f"Переместить «{comp['name']}»: {dc[cid]['zone']} → {comp['zone']}",
                            "before": dc[cid], "after": comp, "rules": comp.get("origin", [])})
        elif any(dc[cid].get("props", {}).get(k) != v for k, v in comp.get("props", {}).items()):
            keys = [k for k, v in comp["props"].items() if dc[cid].get("props", {}).get(k) != v]
            changes.append({"id": f"change:{cid}", "kind": "change_component", "element": cid,
                            "title": f"Настроить «{comp['name']}»: {', '.join(keys)}", "before": dc[cid], "after": comp,
                            "rules": comp.get("origin", [])})
    for cid, comp in dc.items():
        if cid not in pc:
            changes.append({"id": f"remove:{cid}", "kind": "remove_component", "element": cid,
                            "title": f"Удалить «{comp['name']}» (нет правила, требующего этот элемент)", "before": comp, "rules": []})

    dn, pn = index(draft["connections"]), index(proposed["connections"])
    for cid, conn in pn.items():
        if cid not in dn:
            changes.append({"id": f"add:{cid}", "kind": "add_connection", "element": cid,
                            "title": f"Разрешить связь {_conn_label(conn, names)}", "after": conn, "rules": [conn.get("basis")]})
        else:
            before = {k: dn[cid].get(k) for k in CONN_FIELDS}
            after = {k: conn.get(k) for k in CONN_FIELDS}
            if before != after:
                fields = [k for k in CONN_FIELDS if before[k] != after[k]]
                changes.append({"id": f"change:{cid}", "kind": "change_connection", "element": cid,
                                "title": f"Изменить связь {_conn_label(conn, names)}: {', '.join(fields)}",
                                "before": dn[cid], "after": conn, "rules": [conn.get("basis")]})
    for cid, conn in dn.items():
        if cid not in pn:
            changes.append({"id": f"remove:{cid}", "kind": "remove_connection", "element": cid,
                            "title": f"Запретить связь {_conn_label(conn, names)} (нет основания в правилах)", "before": conn, "rules": []})

    for key, kind in (("identities", "identity"), ("permissions", "permission"), ("flows", "flow")):
        d, p = index(draft.get(key, [])), index(proposed.get(key, []))
        for oid, obj in p.items():
            if oid not in d:
                changes.append({"id": f"add:{oid}", "kind": f"add_{kind}", "element": oid,
                                "title": f"Добавить {kind}: {obj.get('name') or _perm_label(obj)}", "after": obj,
                                "rules": [obj.get("basis")] if obj.get("basis") else obj.get("origin", [])})
            elif kind == "permission" and any(d[oid].get(f) != obj.get(f) for f in PERM_FIELDS):
                changes.append({"id": f"change:{oid}", "kind": "change_permission", "element": oid,
                                "title": f"Изменить право: {_perm_label(d[oid])} → {_perm_label(obj)}", "before": d[oid], "after": obj,
                                "rules": [obj.get("basis")]})
        for oid, obj in d.items():
            if oid not in p:
                changes.append({"id": f"remove:{oid}", "kind": f"remove_{kind}", "element": oid,
                                "title": f"Удалить {kind}: {obj.get('name') or _perm_label(obj)}", "before": obj, "rules": []})
    if sorted(draft.get("settings", [])) != sorted(proposed.get("settings", [])):
        changes.append({"id": "settings", "kind": "settings", "element": "settings", "title": "Принять организационные настройки",
                        "before": draft.get("settings", []), "after": proposed.get("settings", []), "rules": []})
    return changes


def _perm_label(p):
    return f"{p.get('identity')} {p.get('operation')} {p.get('object')} [{p.get('scope')}]"


def apply_changes(draft, proposed, change_ids):
    """final = копия draft с применёнными изменениями. Удаление узла удаляет его связи."""
    final = copy.deepcopy(draft)
    final["label"] = "final"
    final["stale"] = False
    final["based_on"] = proposed.get("based_on")
    by_id = {c["id"]: c for c in diff(draft, proposed)}
    skipped = []
    for chid in change_ids:
        ch = by_id.get(chid)
        if ch is None:
            skipped.append({"id": chid, "reason": "изменение не найдено в текущем сравнении"})
            continue
        k, el = ch["kind"], ch["element"]
        if k == "add_component":
            final["components"].append(copy.deepcopy(ch["after"]))
            if el in proposed["layout"]:
                final["layout"][el] = copy.deepcopy(proposed["layout"][el])
        elif k == "move_component":
            comp = next(c for c in final["components"] if c["id"] == el)
            comp["zone"], comp["subzone"] = ch["after"]["zone"], ch["after"].get("subzone")
            comp.setdefault("props", {}).update(copy.deepcopy(ch["after"].get("props", {})))
            final["layout"][el] = copy.deepcopy(proposed["layout"].get(el, {}))
        elif k == "change_component":
            comp = next(c for c in final["components"] if c["id"] == el)
            comp.setdefault("props", {}).update(copy.deepcopy(ch["after"].get("props", {})))
        elif k == "remove_component":
            remove_component(final, el)
        elif k in ("add_connection", "change_connection"):
            final["connections"] = [c for c in final["connections"] if c["id"] != el]
            final["connections"].append(copy.deepcopy(ch["after"]))
        elif k == "remove_connection":
            final["connections"] = [c for c in final["connections"] if c["id"] != el]
        elif k.startswith(("add_", "change_")) and k.split("_", 1)[1] in ("identity", "permission", "flow"):
            key = {"identity": "identities", "permission": "permissions", "flow": "flows"}[k.split("_", 1)[1]]
            final[key] = [x for x in final[key] if x["id"] != el] + [copy.deepcopy(ch["after"])]
        elif k.startswith("remove_"):
            key = {"identity": "identities", "permission": "permissions", "flow": "flows"}[k.split("_", 1)[1]]
            final[key] = [x for x in final[key] if x["id"] != el]
        elif k == "settings":
            final["settings"] = list(ch["after"])
    # Связи, у которых не оказалось концов (не приняли добавление узла), убираются с пометкой.
    ids = {c["id"] for c in final["components"]}
    for conn in list(final["connections"]):
        if conn["src"] not in ids or conn["dst"] not in ids:
            final["connections"].remove(conn)
            skipped.append({"id": conn["id"], "reason": "связь не добавлена: не принят один из её узлов"})
        else:
            conn["via"] = [v for v in conn.get("via", []) if v in ids]
            if conn.get("tls_termination") not in ids:
                conn["tls_termination"] = None
    conn_ids = {c["id"] for c in final["connections"]}
    ident_ids = {i["id"] for i in final["identities"]}
    for conn in final["connections"]:
        if conn.get("identity") not in ident_ids:
            conn["identity"] = None
    for ident in final["identities"]:
        if ident.get("component") not in ids:
            ident["component"] = None
    final["permissions"] = [p for p in final["permissions"] if p["identity"] in ident_ids]
    for f in final["flows"]:
        f["path"] = [s for s in f["path"] if s in conn_ids]
    final["flows"] = [f for f in final["flows"] if f["path"]]
    for comp in final["components"]:
        if "observes" in comp.get("props", {}):
            comp["props"]["observes"] = [o for o in comp["props"]["observes"] if o in conn_ids]
    layout.autoplace(final)
    return final, skipped


def remove_component(arch, comp_id):
    """Удаление узла вместе со связями, где он конец или средство на пути."""
    arch["components"] = [c for c in arch["components"] if c["id"] != comp_id]
    removed = [c["id"] for c in arch["connections"] if comp_id in (c["src"], c["dst"])]
    arch["connections"] = [c for c in arch["connections"] if c["id"] not in removed]
    for c in arch["connections"]:
        c["via"] = [v for v in c.get("via", []) if v != comp_id]
        if c.get("tls_termination") == comp_id:
            c["tls_termination"] = None
    for ident in arch["identities"]:
        if ident.get("component") == comp_id:
            ident["component"] = None
    arch["permissions"] = [p for p in arch["permissions"] if p.get("object") != comp_id]
    for f in arch["flows"]:
        f["path"] = [s for s in f["path"] if s not in removed]
    arch["flows"] = [f for f in arch["flows"] if f["path"]]
    arch.get("layout", {}).pop(comp_id, None)
    return removed
