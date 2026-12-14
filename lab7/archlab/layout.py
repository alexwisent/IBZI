"""
Геометрия холста: пять учебных областей и подзоны Internal.

Модуль нужен только для отображения: логика проекта (зона, подзона)
хранится в компонентах, а координаты — отдельно в arch["layout"].
Если координаты не заданы, узел размещается в свободный слот своей области.
"""

WIDTH, HEIGHT = 1400, 660
TOP = 64                       # высота заголовков областей
NODE_W, NODE_H = 150, 46

COLUMNS = {                    # x-диапазоны областей
    "internet": (10, 230),
    "perimeter1": (240, 400),
    "dmz": (410, 650),
    "perimeter2": (660, 820),
    "internal": (830, 1390),
}
BANDS = {                      # y-диапазоны подзон Internal
    "app": (TOP + 6, 250),
    "data": (256, 452),
    "mgmt": (458, HEIGHT - 10),
}


def geometry():
    """Описание геометрии для веб-конструктора (один источник для Python и JS)."""
    return {"width": WIDTH, "height": HEIGHT, "top": TOP, "node_w": NODE_W, "node_h": NODE_H,
            "columns": COLUMNS, "bands": BANDS}


def slots(zone, subzone=None):
    """Центры свободных позиций области (по порядку заполнения)."""
    x1, x2 = COLUMNS[zone]
    if zone != "internal":
        cx = (x1 + x2) / 2
        return [(cx, TOP + 52 + i * 78) for i in range(7)]
    y1, y2 = BANDS.get(subzone or "app")
    xs = [x1 + 95, x1 + 280, x1 + 465]
    ys = [y1 + 48, y1 + 128]
    return [(x, y) for y in ys for x in xs]


def zone_at(x, y):
    """Область и подзона по координате (для переноса узла мышью)."""
    for zone, (x1, x2) in COLUMNS.items():
        if x1 <= x <= x2:
            if zone == "internal":
                for sub, (y1, y2) in BANDS.items():
                    if y1 <= y <= y2:
                        return zone, sub
                return zone, "app"
            return zone, None
    return None, None


def autoplace(arch):
    """Назначает координаты узлам без позиции или с позицией вне своей области."""
    layout = arch.setdefault("layout", {})
    taken = {}
    for comp in arch["components"]:
        pos = layout.get(comp["id"])
        if pos and zone_at(pos["x"], pos["y"])[0] == comp["zone"]:
            taken.setdefault((comp["zone"], comp.get("subzone") if comp["zone"] == "internal" else None), []).append((pos["x"], pos["y"]))
    for comp in arch["components"]:
        pos = layout.get(comp["id"])
        if pos and zone_at(pos["x"], pos["y"])[0] == comp["zone"]:
            continue
        key = (comp["zone"], (comp.get("subzone") or "app") if comp["zone"] == "internal" else None)
        used = taken.setdefault(key, [])
        free = [s for s in slots(comp["zone"], key[1]) if all(abs(s[0] - u[0]) > 20 or abs(s[1] - u[1]) > 20 for u in used)]
        x, y = free[0] if free else (slots(comp["zone"], key[1])[-1][0], slots(comp["zone"], key[1])[-1][1] + 10 * len(used))
        layout[comp["id"]] = {"x": round(x), "y": round(y)}
        used.append((x, y))
    for cid in list(layout):
        if cid not in {c["id"] for c in arch["components"]}:
            del layout[cid]
    return arch
