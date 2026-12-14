"""
Раздел 3. Операции ручного конструктора.

Веб-интерфейс выполняет перенос мышью, а изменения проекта проходят
через эти функции: добавление, перенос, удаление (со связями), настройка
свойств, создание и удаление направленных связей. Все функции работают
с версией архитектуры (draft или final) и не трогают другие версии.
"""

import copy

from archlab import catalog, layout
from archlab.versions import remove_component


class EditError(ValueError):
    pass


def _next_id(arch, prefix):
    used = {c["id"] for c in arch["components"]} | {c["id"] for c in arch["connections"]}
    n = 1
    while f"{prefix}{n}" in used:
        n += 1
    return f"{prefix}{n}"


def add_component(arch, type_id, zone=None, subzone=None, name=None, x=None, y=None, comp_id=None):
    info = catalog.type_info(type_id)
    if info is None:
        raise EditError(f"тип «{type_id}» отсутствует в каталоге")
    if x is not None and y is not None:
        z, s = layout.zone_at(x, y)
        zone, subzone = zone or z, subzone or s
    if zone not in catalog.zone_ids():
        raise EditError(f"область «{zone}» не существует")
    comp = {"id": comp_id or _next_id(arch, "N"), "type": type_id, "name": name or info["name"], "zone": zone,
            "subzone": (subzone or info.get("default_subzone") or "app") if zone == "internal" else None,
            "props": {}, "managed_by": "provider" if info["category"] == "external" else "client", "origin": ["manual"]}
    arch["components"].append(comp)
    if x is not None and y is not None:
        arch.setdefault("layout", {})[comp["id"]] = {"x": round(x), "y": round(y)}
    layout.autoplace(arch)
    return comp


def move_component(arch, comp_id, x, y):
    """Перенос мышью: область и подзона определяются по координате. Черновую ошибку можно сохранить."""
    comp = next((c for c in arch["components"] if c["id"] == comp_id), None)
    if comp is None:
        raise EditError(f"узел {comp_id} не найден")
    zone, sub = layout.zone_at(x, y)
    if zone is None:
        raise EditError("координата вне учебных областей")
    comp["zone"], comp["subzone"] = zone, sub if zone == "internal" else None
    arch.setdefault("layout", {})[comp_id] = {"x": round(x), "y": round(y)}
    return comp


def delete_component(arch, comp_id):
    if not any(c["id"] == comp_id for c in arch["components"]):
        raise EditError(f"узел {comp_id} не найден")
    return remove_component(arch, comp_id)


def update_component(arch, comp_id, **fields):
    comp = next((c for c in arch["components"] if c["id"] == comp_id), None)
    if comp is None:
        raise EditError(f"узел {comp_id} не найден")
    for key in ("name", "zone", "subzone", "props", "managed_by"):
        if key in fields:
            comp[key] = copy.deepcopy(fields[key])
    return comp


def connect(arch, src, dst, protocol="HTTPS", port=443, transport="tcp", purpose="", kind="service", data=None,
            tls=None, tls_termination=None, identity=None, via=None, conn_id=None):
    ids = {c["id"] for c in arch["components"]}
    for end in (src, dst):
        if end not in ids:
            raise EditError(f"узел {end} не найден")
    if src == dst:
        raise EditError("связь узла с самим собой не нужна")
    conn = {"id": conn_id or _next_id(arch, "L"), "src": src, "dst": dst, "via": list(via or []), "transport": transport,
            "protocol": protocol, "port": port, "purpose": purpose, "kind": kind, "data": list(data or []),
            "tls": tls, "tls_termination": tls_termination, "identity": identity, "basis": "manual" if purpose else None}
    arch["connections"].append(conn)
    return conn


def disconnect(arch, conn_id):
    before = len(arch["connections"])
    arch["connections"] = [c for c in arch["connections"] if c["id"] != conn_id]
    if len(arch["connections"]) == before:
        raise EditError(f"связь {conn_id} не найдена")
    for f in arch["flows"]:
        f["path"] = [s for s in f["path"] if s != conn_id]
    arch["flows"] = [f for f in arch["flows"] if f["path"]]


def placement_hint(type_id, zone):
    """Подсказка при выборе/переносе (3.3): назначение, принцип, ограничения, рекомендация."""
    info = catalog.type_info(type_id) or {}
    ok = zone in info.get("allowed_zones", [])
    return {"ok": ok, "function": info.get("function"), "theory": info.get("theory"), "limitations": info.get("limitations"),
            "advice": info.get("placement_advice"),
            "problem": None if ok else f"«{info.get('name')}» в области {catalog.zone_name(zone)} — нетипичное размещение. "
                                       f"{info.get('placement_advice', '')} Черновик можно сохранить, но замечание останется в списке."}
