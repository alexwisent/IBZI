"""
Построение схем (задания 5.1–5.2): три представления одной модели.

    context     — контекст системы (C4, уровень 1): кто и какие внешние системы
                  взаимодействуют с сервисом, без внутренних узлов;
    deployment  — размещение по пяти областям и подзонам Internal со связями,
                  портами, TLS, наблюдателем IDS и потоками в SIEM;
    dataflow    — потоки данных (DFD): внешние сущности, процессы, хранилища,
                  границы доверия и категории данных на каждой связи.

Схема строится из модели, а не рисуется отдельно: изменение модели сразу
меняет SVG. Тип связи различается не только цветом, но и рисунком линии
и текстовой подписью (схема читается при печати в оттенках серого).
"""

from html import escape

from . import catalog, layout
from .models import KIND_NAMES, index

STYLE = {  # цвет, пунктир, подпись в легенде
    "user": ("#1f5fbf", "", "пользовательская"),
    "service": ("#4a4a4a", "", "служебная"),
    "data": ("#222222", "10 3", "доступ к данным"),
    "admin": ("#c0392b", "8 4", "административная"),
    "log": ("#2e7d32", "2 4", "журнал → SIEM"),
    "event": ("#6a1b9a", "2 4", "событие IDS → SIEM"),
    "backup": ("#e67e22", "12 4 2 4", "копирование"),
    "callback": ("#00796b", "6 3", "обратный вызов"),
}
CATEGORY_FILL = {"actor": "#fff8e1", "network": "#eceff1", "control": "#fde0dc", "service": "#e3f2fd",
                 "data": "#e8f5e9", "monitor": "#f3e5f5", "external": "#fffde7"}
ZONE_FILL = {"internet": "#fafafa", "perimeter1": "#fff3f0", "dmz": "#fffbe6", "perimeter2": "#fff3f0", "internal": "#f1f8f4"}
VIEWS = {"context": "Контекст системы (C4, уровень 1)", "deployment": "Размещение по областям и связи",
         "dataflow": "Потоки данных (DFD) и границы доверия"}
LAYERS = ("user", "service", "data", "admin", "log", "event", "backup", "callback")


def _e(text):
    return escape(str(text), quote=True)


def _tls_label(conn):
    if conn.get("tls") is True:
        return "TLS"
    if conn.get("tls") is False:
        return "без TLS"
    return "TLS ?"


def _defs():
    out = ["<defs>"]
    for kind, (color, _, _) in STYLE.items():
        out.append(f'<marker id="arr-{kind}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" '
                   f'orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="{color}"/></marker>')
    out.append('<marker id="arr-plain" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" '
               'orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="#555"/></marker>')
    out.append("</defs>")
    return out


def _header(project, arch, view, width):
    version = arch.get("label", "?")
    stale = " · УСТАРЕЛА: входные данные изменились" if arch.get("stale") else ""
    return [f'<rect x="0" y="0" width="{width}" height="40" fill="#263238"/>',
            f'<text x="12" y="17" fill="#fff" font-size="14" font-weight="bold">{_e(project["name"])} — {_e(VIEWS[view])}</text>',
            f'<text x="12" y="33" fill="#cfd8dc" font-size="11">проект {_e(project["id"])} · ревизия {project.get("revision", 1)} · '
            f'версия {_e(version)} · правила {_e(catalog.rules_version())}{_e(stale)}</text>']


def _svg(width, height, body, title):
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" width="{width}" height="{height}" '
            f'font-family="Segoe UI, Arial, sans-serif" role="img"><title>{_e(title)}</title>'
            + "".join(body) + "</svg>")


def _node(x, y, comp, w=layout.NODE_W, h=layout.NODE_H, shape="rect"):
    info = catalog.type_info(comp["type"]) or {"icon": "?", "name": comp["type"], "category": "service"}
    fill = CATEGORY_FILL.get(info["category"], "#fff")
    left, top = x - w / 2, y - h / 2
    out = [f'<g class="node" data-id="{_e(comp["id"])}">']
    if shape == "circle":
        out.append(f'<ellipse cx="{x}" cy="{y}" rx="{w / 2}" ry="{h / 2 + 4}" fill="{fill}" stroke="#37474f" stroke-width="1.4"/>')
    elif shape == "store":   # хранилище в DFD: открытый с боков прямоугольник
        out.append(f'<rect x="{left}" y="{top}" width="{w}" height="{h}" fill="{fill}" stroke="none"/>')
        out.append(f'<line x1="{left}" y1="{top}" x2="{left + w}" y2="{top}" stroke="#37474f" stroke-width="1.6"/>')
        out.append(f'<line x1="{left}" y1="{top + h}" x2="{left + w}" y2="{top + h}" stroke="#37474f" stroke-width="1.6"/>')
        out.append(f'<line x1="{left + 14}" y1="{top}" x2="{left + 14}" y2="{top + h}" stroke="#37474f" stroke-width="1"/>')
    else:
        dash = ' stroke-dasharray="5 3"' if comp.get("managed_by") == "provider" else ""
        out.append(f'<rect x="{left}" y="{top}" width="{w}" height="{h}" rx="7" fill="{fill}" stroke="#37474f" stroke-width="1.4"{dash}/>')
    name = comp["name"] if len(comp["name"]) <= 22 else comp["name"][:21] + "…"
    out.append(f'<text x="{x}" y="{y - 3}" text-anchor="middle" font-size="12" font-weight="600">{_e(info["icon"])} {_e(name)}</text>')
    out.append(f'<text x="{x}" y="{y + 13}" text-anchor="middle" font-size="10" fill="#546e7a">{_e(comp["id"])} · {_e(info["name"][:24])}</text>')
    out.append("</g>")
    return out


def _edge_point(src, dst, w=layout.NODE_W, h=layout.NODE_H):
    """Точка на границе прямоугольника src в направлении dst."""
    (x1, y1), (x2, y2) = src, dst
    dx, dy = x2 - x1, y2 - y1
    if dx == 0 and dy == 0:
        return x1, y1
    sx = (w / 2) / abs(dx) if dx else float("inf")
    sy = (h / 2) / abs(dy) if dy else float("inf")
    s = min(sx, sy)
    return x1 + dx * s, y1 + dy * s


def _legend(x, y, kinds, extra=()):
    out = [f'<g class="legend"><rect x="{x}" y="{y}" width="1380" height="{38 + 18 * ((len(kinds) + len(extra) + 3) // 4)}" '
           f'fill="#fff" stroke="#b0bec5"/><text x="{x + 10}" y="{y + 16}" font-size="12" font-weight="bold">Легенда</text>']
    items = [(k, STYLE[k]) for k in kinds]
    for i, (kind, (color, dash, label)) in enumerate(items):
        cx, cy = x + 10 + (i % 4) * 340, y + 32 + (i // 4) * 18
        out.append(f'<line x1="{cx}" y1="{cy}" x2="{cx + 46}" y2="{cy}" stroke="{color}" stroke-width="2.2" '
                   f'stroke-dasharray="{dash}" marker-end="url(#arr-{kind})"/>')
        out.append(f'<text x="{cx + 54}" y="{cy + 4}" font-size="11">{_e(label)}</text>')
    for j, text in enumerate(extra):
        i = len(items) + j
        cx, cy = x + 10 + (i % 4) * 340, y + 32 + (i // 4) * 18
        out.append(f'<text x="{cx}" y="{cy + 4}" font-size="11">{_e(text)}</text>')
    out.append("</g>")
    return out


# ---------------------------------------------------------------------------
# Размещение (deployment)
# ---------------------------------------------------------------------------
def deployment(project, arch, layers=None):
    layers = set(layers or LAYERS)
    layout.autoplace(arch)
    pos = {cid: (p["x"], p["y"] + 40) for cid, p in arch["layout"].items()}
    comps = index(arch["components"])
    W, H = layout.WIDTH, layout.HEIGHT + 40
    body = _defs() + _header(project, arch, "deployment", W)
    for z in catalog.zones()["zones"]:
        x1, x2 = layout.COLUMNS[z["id"]]
        dash = ' stroke-dasharray="6 4"' if z["kind"] == "control" else ""
        body.append(f'<rect x="{x1}" y="44" width="{x2 - x1}" height="{H - 50}" fill="{ZONE_FILL[z["id"]]}" stroke="#90a4ae"{dash}/>')
        body.append(f'<text x="{(x1 + x2) / 2}" y="64" text-anchor="middle" font-size="13" font-weight="bold">{_e(z["name"])}</text>')
        if z["kind"] == "control":
            body.append(f'<text x="{(x1 + x2) / 2}" y="80" text-anchor="middle" font-size="10" fill="#78909c">рубеж контроля</text>')
        for sub in z.get("subzones", []):
            y1, y2 = layout.BANDS[sub["id"]]
            body.append(f'<rect x="{x1 + 6}" y="{y1 + 40 + 20}" width="{x2 - x1 - 12}" height="{y2 - y1 - 22}" fill="none" '
                        f'stroke="#a5d6a7" stroke-dasharray="4 3"/>')
            body.append(f'<text x="{x1 + 14}" y="{y1 + 40 + 34}" font-size="11" fill="#2e7d32">{_e(sub["name"])}</text>')
    # Связи (под узлами). На линии — номер строки таблицы связей, порт и TLS;
    # полные сведения — в таблице под схемой и во всплывающей подсказке.
    labels, rows = [], []
    for conn in arch["connections"]:
        if conn["kind"] not in layers or conn["src"] not in pos or conn["dst"] not in pos:
            continue
        color, dash, _ = STYLE[conn["kind"]]
        chain = [conn["src"]] + [v for v in conn.get("via", []) if v in pos] + [conn["dst"]]
        pts = [pos[c] for c in chain]
        start = _edge_point(pts[0], pts[1])
        end = _edge_point(pts[-1], pts[-2])
        path = [start] + pts[1:-1] + [end]
        d = " ".join(f"{'M' if i == 0 else 'L'}{x:.0f},{y:.0f}" for i, (x, y) in enumerate(path))
        tls = _tls_label(conn)
        num = len(rows) + 1
        rows.append((num, conn, tls))
        thin = conn["kind"] in ("log", "event")
        body.append(f'<path class="conn" data-id="{_e(conn["id"])}" d="{d}" fill="none" stroke="{color}" '
                    f'stroke-width="{1.1 if thin else 1.8}" stroke-dasharray="{dash}" marker-end="url(#arr-{conn["kind"]})" opacity="0.9">'
                    f'<title>#{num} {_e(conn["id"])}: {_e(comps[conn["src"]]["name"])} → {_e(comps[conn["dst"]]["name"])}, '
                    f'{_e(conn["protocol"])} {conn["transport"]}/{conn["port"]}, {_e(tls)}; назначение: {_e(conn.get("purpose") or "не указано")}; '
                    f'тип: {_e(KIND_NAMES[conn["kind"]])}</title></path>')
        (ax, ay), (bx, by) = path[-2], path[-1]
        t = 0.5 if len(path) == 2 else 0.45
        mx, my = ax + (bx - ax) * t, ay + (by - ay) * t
        text = f"#{num}" if thin else f"#{num} {conn['port']} · {tls}"
        labels.append((mx, my, text, color, conn.get("tls") is not True and conn["kind"] in ("user", "service", "data")))
    # IDS — наблюдатель: пунктир к наблюдаемому участку, а не звено пути.
    for comp in arch["components"]:
        for cid in comp.get("props", {}).get("observes", []) or []:
            conn = next((c for c in arch["connections"] if c["id"] == cid), None)
            if conn and comp["id"] in pos and conn["src"] in pos and conn["dst"] in pos:
                (ax, ay), (bx, by) = pos[conn["src"]], pos[conn["dst"]]
                x, y = pos[comp["id"]]
                body.append(f'<line x1="{x}" y1="{y - 23}" x2="{(ax + bx) / 2:.0f}" y2="{(ay + by) / 2:.0f}" stroke="#6a1b9a" '
                            f'stroke-width="1.2" stroke-dasharray="1 4"><title>{_e(comp["name"])} получает копию трафика {cid} '
                            f'(наблюдатель, не блокирует)</title></line>')
                labels.append((x, y - 30, "копия трафика", "#6a1b9a", False))
    for comp in arch["components"]:
        if comp["id"] in pos:
            body += _node(*pos[comp["id"]], comp)
    for mx, my, text, color, warn in labels:
        w = 6.1 * len(text) + 8
        fill = "#ffebee" if warn else "#ffffff"
        body.append(f'<rect class="lbl" x="{mx - w / 2:.0f}" y="{my - 9:.0f}" width="{w:.0f}" height="14" rx="3" fill="{fill}" opacity="0.92"/>')
        body.append(f'<text x="{mx:.0f}" y="{my + 2:.0f}" text-anchor="middle" font-size="10" fill="{color}">{_e(text)}</text>')
    shown = [k for k in LAYERS if k in layers and any(c["kind"] == k for c in arch["connections"])]
    extra = ["пунктирная рамка узла — управляет поставщик", "#N — строка таблицы связей ниже",
             "розовая подпись — участок без подтверждённого TLS", "точки фиолетовым — IDS наблюдает копию трафика"]
    leg = _legend(10, H + 6, shown, extra)
    y = H + 6 + 38 + 18 * ((len(shown) + len(extra) + 3) // 4) + 14
    table = _conn_table(rows, comps, 10, y)
    return _svg(W, y + 26 + 17 * len(rows) + 10, body + leg + table, f"{project['name']}: размещение")


def _conn_table(rows, comps, x, y):
    cols = [(0, "№"), (36, "id"), (196, "откуда → куда (через)"), (650, "протокол / порт"), (800, "TLS"), (900, "тип"), (1030, "назначение")]
    out = [f'<g class="conn-table"><text x="{x}" y="{y}" font-size="12" font-weight="bold">Таблица связей (default deny: '
           f'разрешено только перечисленное)</text>']
    for cx, title in cols:
        out.append(f'<text x="{x + cx}" y="{y + 18}" font-size="10.5" font-weight="bold" fill="#455a64">{_e(title)}</text>')
    for i, (num, conn, tls) in enumerate(rows):
        yy = y + 35 + i * 17
        if i % 2 == 0:
            out.append(f'<rect x="{x - 4}" y="{yy - 12}" width="1388" height="17" fill="#f5f7f8"/>')
        via = ", ".join(comps[v]["name"] for v in conn.get("via", []) if v in comps)
        route = f'{comps[conn["src"]]["name"]} → {comps[conn["dst"]]["name"]}' + (f" (через {via})" if via else "")
        term = f' до {conn["tls_termination"]}' if conn.get("tls") and conn.get("tls_termination") else ""
        cells = [f"#{num}", conn["id"], route[:78], f'{conn["protocol"]} {conn["transport"]}/{conn["port"]}', tls + term,
                 KIND_NAMES[conn["kind"]], (conn.get("purpose") or "— не указано —")[:58]]
        color = STYLE[conn["kind"]][0]
        for (cx, _), cell in zip(cols, cells):
            out.append(f'<text x="{x + cx}" y="{yy}" font-size="10" fill="{color if cx == 0 else "#263238"}">{_e(cell)}</text>')
    out.append("</g>")
    return out


# ---------------------------------------------------------------------------
# Контекст (C4, уровень 1)
# ---------------------------------------------------------------------------
def context(project, arch, layers=None):
    comps = index(arch["components"])
    actors = [c for c in arch["components"] if (catalog.type_info(c["type"]) or {}).get("category") == "actor"]
    externals = [c for c in arch["components"] if c["zone"] == "internet" and c not in actors]
    inside = {c["id"] for c in arch["components"]} - {c["id"] for c in actors + externals}
    W, H = 1400, 120 + 90 * max(len(actors), len(externals), 3)
    body = _defs() + _header(project, arch, "context", W)
    sx, sy, sw, sh = 520, 90, 360, H - 150
    body.append(f'<rect x="{sx}" y="{sy}" width="{sw}" height="{sh}" rx="14" fill="#e3f2fd" stroke="#1565c0" stroke-width="2"/>')
    body.append(f'<text x="{sx + sw / 2}" y="{sy + 30}" text-anchor="middle" font-size="16" font-weight="bold">{_e(project["name"])}</text>')
    purpose = project.get("purpose") or ""
    for i in range(0, min(len(purpose), 240), 48):
        body.append(f'<text x="{sx + sw / 2}" y="{sy + 56 + i // 48 * 16}" text-anchor="middle" font-size="11" fill="#37474f">'
                    f'{_e(purpose[i:i + 48])}</text>')
    body.append(f'<text x="{sx + sw / 2}" y="{sy + sh - 16}" text-anchor="middle" font-size="11" fill="#546e7a">'
                f'внутренних элементов: {len(inside)} (см. схему размещения)</text>')
    place = {}
    for i, c in enumerate(actors):
        place[c["id"]] = (170, 120 + i * 90)
    for i, c in enumerate(externals):
        place[c["id"]] = (1230, 120 + i * 90)
    center = (sx + sw / 2, sy + sh / 2)
    # Агрегируем связи участника с системой: протоколы и данные.
    agg = {}
    for conn in arch["connections"]:
        for outer, other, direction in ((conn["src"], conn["dst"], "out"), (conn["dst"], conn["src"], "in")):
            if outer in place and other in inside:
                a = agg.setdefault((outer, direction), {"protocols": set(), "data": set(), "kinds": set()})
                a["protocols"].add(f'{conn["protocol"]}:{conn["port"]}')
                a["data"].update(conn.get("data", []))
                a["kinds"].add(conn["kind"])
    for (outer, direction), a in agg.items():
        x, y = place[outer]
        tx = sx if x < sx else sx + sw
        ty = min(max(y, sy + 20), sy + sh - 20)
        start, end = ((x + 75 if x < sx else x - 75, y), (tx, ty))
        if direction == "in":
            start, end = (tx, ty + 8), (x + 75 if x < sx else x - 75, y + 8)
        kind = sorted(a["kinds"])[0]
        color, dash, _ = STYLE[kind]
        body.append(f'<line x1="{start[0]}" y1="{start[1]}" x2="{end[0]}" y2="{end[1]}" stroke="{color}" stroke-width="1.8" '
                    f'stroke-dasharray="{dash}" marker-end="url(#arr-{kind})"/>')
        label = ", ".join(sorted(a["protocols"]))[:46]
        lx, ly = (start[0] + end[0]) / 2, (start[1] + end[1]) / 2 - (6 if direction == "out" else -12)
        body.append(f'<text x="{lx}" y="{ly}" text-anchor="middle" font-size="10" fill="{color}">{_e(label)}</text>')
    for cid, (x, y) in place.items():
        body += _node(x, y, comps[cid])
    body.append(f'<text x="170" y="{H - 30}" text-anchor="middle" font-size="12" font-weight="bold">Пользователи</text>')
    body.append(f'<text x="1230" y="{H - 30}" text-anchor="middle" font-size="12" font-weight="bold">Внешние системы</text>')
    shown = sorted({k for a in agg.values() for k in a["kinds"]}, key=LAYERS.index)
    leg = _legend(10, H, shown, ["подпись связи — протоколы и порты", "внутренние узлы скрыты на уровне контекста"])
    return _svg(W, H + 60 + 18 * ((len(shown) + 5) // 4), body + leg, f"{project['name']}: контекст")


# ---------------------------------------------------------------------------
# Потоки данных (DFD)
# ---------------------------------------------------------------------------
def dataflow(project, arch, layers=None):
    layout.autoplace(arch)
    comps = index(arch["components"])
    data_conns = [c for c in arch["connections"] if c.get("data")]
    used = {c["src"] for c in data_conns} | {c["dst"] for c in data_conns}
    pos = {cid: (p["x"], p["y"] + 40) for cid, p in arch["layout"].items() if cid in used}
    W, H = layout.WIDTH, layout.HEIGHT + 40
    body = _defs() + _header(project, arch, "dataflow", W)
    # Границы доверия — пунктирные линии между областями.
    for zid in ("perimeter1", "perimeter2"):
        x1, x2 = layout.COLUMNS[zid]
        for x in (x1, x2):
            body.append(f'<line x1="{x}" y1="46" x2="{x}" y2="{H - 4}" stroke="#c62828" stroke-width="1.4" stroke-dasharray="8 5"/>')
    for z in catalog.zones()["zones"]:
        x1, x2 = layout.COLUMNS[z["id"]]
        body.append(f'<text x="{(x1 + x2) / 2}" y="62" text-anchor="middle" font-size="12" fill="#78909c">{_e(z["name"])}</text>')
    flow_conns = {cid for f in arch.get("flows", []) for cid in f.get("path", [])}
    for conn in data_conns:
        if conn["src"] not in pos or conn["dst"] not in pos:
            continue
        color = "#c62828" if conn.get("tls") is not True and set(conn["data"]) & catalog.SENSITIVE else "#37474f"
        width = 2.6 if conn["id"] in flow_conns else 1.4
        a, b = pos[conn["src"]], pos[conn["dst"]]
        start, end = _edge_point(a, b), _edge_point(b, a)
        body.append(f'<line x1="{start[0]:.0f}" y1="{start[1]:.0f}" x2="{end[0]:.0f}" y2="{end[1]:.0f}" stroke="{color}" '
                    f'stroke-width="{width}" marker-end="url(#arr-plain)"><title>{_e(conn["id"])}: {", ".join(conn["data"])}</title></line>')
        mx, my = (start[0] + end[0]) / 2, (start[1] + end[1]) / 2
        text = f'{conn["id"]}: {", ".join(conn["data"])} · {_tls_label(conn)}'
        w = 5.8 * len(text) + 8
        body.append(f'<rect x="{mx - w / 2:.0f}" y="{my - 9:.0f}" width="{w:.0f}" height="13" fill="#fff" opacity="0.9"/>')
        body.append(f'<text x="{mx:.0f}" y="{my + 1:.0f}" text-anchor="middle" font-size="9.5" fill="{color}">{_e(text)}</text>')
    for cid, (x, y) in pos.items():
        comp = comps[cid]
        cat = (catalog.type_info(comp["type"]) or {}).get("category")
        shape = "store" if comp["type"] in catalog.DATA_TYPES else ("rect" if cat in ("actor", "external") else "circle")
        body += _node(x, y, comp, shape=shape)
    flows_text = [f'{f["id"]}: {f["name"]} — защита: {f.get("protection") or "не указана"}' for f in arch.get("flows", [])]
    extra = ["прямоугольник — внешняя сущность", "овал — процесс", "открытый прямоугольник — хранилище",
             "красный пунктир — граница доверия", "красная связь — чувствительные данные без TLS",
             "жирная связь — входит в описанный поток"] + flows_text[:6]
    leg = _legend(10, H + 6, [], extra)
    return _svg(W, H + 60 + 18 * ((len(extra) + 3) // 4), body + leg, f"{project['name']}: потоки данных")


RENDER = {"context": context, "deployment": deployment, "dataflow": dataflow}


def render(project, label="final", view="deployment", layers=None):
    arch = project["versions"].get(label)
    if arch is None:
        raise KeyError(f"версия {label} ещё не создана")
    if view not in RENDER:
        raise KeyError(f"неизвестное представление {view}")
    return RENDER[view](project, arch, layers)
