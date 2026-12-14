"""
Итоговая карточка проекта (задания 6.2–6.5).

build(project)  — карточка как словарь: все разделы 6.2, теоретическое
                  обоснование 6.3 и логический вывод 6.4;
to_html(card)   — автономный HTML (стили и SVG встроены, внешних ресурсов нет).

Воспроизводимость: SHA-256 считается по аналитической части проекта
(без времени, ревизии и журнала UI). Время формирования хранится отдельно,
в блоке run, и не влияет на хеш.
"""

from html import escape

from . import analysis, catalog, diagram, questionnaire, service
from .models import KIND_NAMES, analytic_part, index, now_iso, sha256

RESPONSIBILITY = {   # кто отвечает за уровень при модели размещения (лекция, раздел 07)
    "own": {"Физическая площадка и сеть": "организация", "ОС и платформа": "организация",
            "Приложение и конфигурация": "организация", "Учётные записи и права": "организация", "Данные и копии": "организация"},
    "iaas": {"Физическая площадка и сеть": "провайдер", "ОС и платформа": "организация",
             "Приложение и конфигурация": "организация", "Учётные записи и права": "организация", "Данные и копии": "организация"},
    "paas": {"Физическая площадка и сеть": "провайдер", "ОС и платформа": "провайдер",
             "Приложение и конфигурация": "организация", "Учётные записи и права": "организация", "Данные и копии": "организация"},
    "saas": {"Физическая площадка и сеть": "провайдер", "ОС и платформа": "провайдер",
             "Приложение и конфигурация": "провайдер (настройки арендатора — организация)",
             "Учётные записи и права": "организация", "Данные и копии": "организация (экспорт и проверка)"},
}
ZONE_WHY = {
    "internet": "Внешняя среда: пользователи и внешние сервисы, которые владелец не контролирует; любое входящее соединение отсюда считается недоверенным.",
    "perimeter1": "Рубеж контроля входа: здесь отбрасывается всё, кроме опубликованных портов, и (при наличии) фильтруются HTTP-запросы и объёмные атаки.",
    "dmz": "Буфер для узлов, которым нужен внешний доступ. Их захват не должен давать прямого доступа к данным и управлению — только к разрешённым связям.",
    "perimeter2": "Рубеж перехода во внутренний контур: из DMZ пропускаются только конкретные связи «узел → узел:порт».",
    "internal": "Внутренний контур с подзонами приложений, данных и управления; внутри тоже действуют отдельные права и запрет по умолчанию.",
}
GLOSSARY = {
    "default_deny": ("Запрет по умолчанию", "Разрешено только то, что явно перечислено правилом (src, dst, transport, port). Всё прочее отбрасывается — и в схеме, и в анализаторе."),
    "least_privilege": ("Минимальные привилегии", "Каждая идентичность получает только операции, нужные её задаче; захват узла раскрывает ровно эти права."),
    "defense_in_depth": ("Эшелонирование", "Несколько независимых слоёв: отказ одного (например, WAF) не открывает данные, если работают другие (параметризация, права роли)."),
    "observability": ("Наблюдаемость", "События попадают в централизованный журнал; без назначенной реакции alert не останавливает атаку."),
    "resilience": ("Восстановимость", "Копии изолированы от администратора данных, восстановление проверено и измерено относительно RPO/RTO."),
    "segmentation": ("Сегментация", "Области ограничивают, куда может пойти захваченный узел; сегментация не заменяет проверку прав на объект."),
    "object_authz": ("Объектная авторизация", "Даже через разрешённое соединение пользователь получает только свои записи (scope = own) — это проверяет приложение."),
    "shared_responsibility": ("Разделённая ответственность", "В IaaS/PaaS/SaaS провайдер отвечает за нижние уровни, организация — за учётные записи, настройки и данные."),
}


def _answer(project, qid):
    a = project.get("answers", {}).get(qid)
    if not a or a.get("status") == "inactive":
        return None
    return a.get("value") if not a.get("unknown") else None


def _label(project, qid):
    a = project.get("answers", {}).get(qid)
    if not a or a.get("status") == "inactive":
        return "—"
    return questionnaire.answer_label(qid, a.get("value"), a.get("unknown", False))


def _version_label(project):
    for label in ("final", "proposed", "draft"):
        if project["versions"].get(label):
            return label
    return "draft"


def build(project, label=None):
    label = label or _version_label(project)
    arch = project["versions"][label]
    comps = index(arch["components"])
    name = lambda cid: comps.get(cid, {}).get("name", cid)
    findings = analysis.run_checks(project, arch)
    legit = analysis.legit_operations(project, arch)
    dangerous = analysis.dangerous_paths(project, arch)
    tasks = questionnaire.tasks(project)
    decisions = project.get("decisions", [])
    status = service.status(project) if label == "final" else service.STATUS_DRAFT
    applied = [d for d in decisions if d["status"] in ("applied", "assumption")]
    excluded = [d for d in decisions if d["status"] == "excluded"]

    passport = {
        "id": project["id"], "name": project["name"], "revision": project.get("revision", 1), "version": label,
        "stale": bool(arch.get("stale")), "rules_version": catalog.rules_version(),
        "catalog_version": catalog.catalog()["version"], "status": status,
        "sha256": sha256(analytic_part(project)),
    }
    boundaries = {
        "purpose": project.get("purpose", ""), "constraints": project.get("constraints", []),
        "in_scope": sorted({catalog.zone_name(c["zone"]) for c in arch["components"]}),
        "out_of_scope": ["Защита устройств пользователей", "Внутренняя безопасность поставщиков (платёжный шлюз, SaaS, почта) — только границы и настройки арендатора",
                         "Код приложения: проверяются только архитектурные решения (роль БД, scope = own)"],
    }
    users = {"users": project.get("users", []),
             "owners": sorted({a["owner"] for a in project.get("assets", [])})}
    data = {"categories": _label(project, "data_categories"), "retention": _label(project, "retention"),
            "readers": _label(project, "sensitive_readers"),
            "storage": [{"asset": a["name"], "where": name(a["storage"]) if a.get("storage") else "не привязано к узлу",
                         "retention": a["retention"]} for a in project.get("assets", [])]}
    connections = [{"id": c["id"], "route": f"{name(c['src'])} → {name(c['dst'])}", "via": [name(v) for v in c.get("via", [])],
                    "channel": f"{c['protocol']} {c['transport']}/{c['port']}",
                    "tls": {True: "TLS" + (f" до {name(c['tls_termination'])}" if c.get("tls_termination") else ""), False: "без TLS", None: "неизвестно"}[c.get("tls")],
                    "kind": KIND_NAMES[c["kind"]], "purpose": c.get("purpose") or "не указано", "data": c.get("data", []),
                    "basis": c.get("basis") or "—"} for c in arch["connections"]]
    integrations = [{"id": c["id"], "name": c["name"], "type": (catalog.type_info(c["type"]) or {}).get("name", c["type"]),
                     "managed_by": "поставщик" if c.get("managed_by") == "provider" else "организация"}
                    for c in arch["components"] if c["zone"] == "internet" and (catalog.type_info(c["type"]) or {}).get("category") == "external"]
    hosting = _answer(project, "hosting") or "own"
    placement = {"hosting": _label(project, "hosting"), "cloud_owner": _label(project, "cloud_owner"),
                 "matrix": RESPONSIBILITY.get(hosting, RESPONSIBILITY["own"]),
                 "provider_nodes": [c["name"] for c in arch["components"] if c.get("managed_by") == "provider"]}
    admin_conns = [c for c in arch["connections"] if c["kind"] == "admin"]
    admin = {
        "method": _label(project, "remote_admin"), "source": _label(project, "admin_source"), "mfa": _label(project, "admin_mfa"),
        "targets": _label(project, "admin_targets"),
        "path": [f"{c['id']}: {name(c['src'])} → {name(c['dst'])} ({c['protocol']} {c['port']})" for c in admin_conns],
        "roles": [{"id": i["id"], "name": i["name"], "kind": i["kind"],
                   "mfa": {True: "да", False: "нет", None: "не указано"}[i.get("mfa")],
                   "expires": i.get("expires") or ("срок договора" if i["kind"] == "contractor" else "бессрочно (персональная)"),
                   "rights": [f"{p['operation']} [{p['scope']}] на {name(p['object'])}" for p in arch["permissions"] if p["identity"] == i["id"]]}
                  for i in arch["identities"] if i["kind"] in ("admin", "contractor")],
        "revocation": _label(project, "contractor_term") if _answer(project, "contractor_access") else
        "Персональные учётные записи блокируются при увольнении; общих учётных записей нет",
    }
    controls = []
    for c in arch["components"]:
        info = catalog.type_info(c["type"]) or {}
        if info.get("category") in ("control", "monitor") or c["type"] in ("secrets_vault", "backup_storage"):
            rules = [d for d in decisions if d["rule"] in c.get("origin", [])]
            controls.append({"id": c["id"], "name": c["name"], "type": info.get("name", c["type"]),
                             "why": "; ".join(f"{d['rule']}: {d['requirement']}" for d in rules) or "добавлено вручную",
                             "owner": "; ".join(sorted({d.get("owner", "") for d in rules if d.get("owner")})) or "владелец сервиса",
                             "limitation": info.get("limitations", "")})
    not_needed = [{"rule": d["rule"], "title": d["title"], "reason": d["reason"]} for d in excluded]
    backups = {"backups": _label(project, "backups"), "admin": _label(project, "backup_admin"),
               "restore_tested": _label(project, "restore_tested"),
               "rpo": _label(project, "rpo_minutes"), "rto": _label(project, "rto_minutes"),
               "nodes": [c["name"] for c in arch["components"] if c["type"] == "backup_storage"],
               "rights": [f"{p['id']}: {p['operation']} [{p['scope']}] на {name(p['object'])}" for p in arch["permissions"]
                          if comps.get(p["object"], {}).get("type") == "backup_storage"]}
    residual = [{"source": d["rule"], "text": d["limitation"]} for d in applied]
    residual += [{"source": r["change_id"], "text": f"отказ: {r['reason']} → {r['residual']}"} for r in project["review"].get("rejected", [])]
    assumptions = [{"rule": d["rule"], "title": d["title"], "reason": d["reason"]} for d in decisions if d["status"] in ("assumption", "unknown")]
    plan = [f"[{f['severity']}] {f['element']}: {f['fix']}" for f in findings if f["severity"] in ("error", "unknown")]
    plan += [f"Уточнить: {t['what']} — {t['who']}" for t in tasks if not any(t["question"] == f["element"] for f in findings)]
    plan += [f"[warning] {f['element']}: {f['fix']}" for f in findings if f["severity"] == "warning"]

    theory = _theory(project, arch, decisions, controls, not_needed)
    conclusion = _conclusion(project, arch, legit, dangerous, findings, tasks, status)
    return {
        "passport": passport, "boundaries": boundaries, "users": users, "assets": project.get("assets", []), "data": data,
        "connections": connections, "integrations": integrations, "placement": placement, "admin": admin,
        "controls": controls, "not_needed": not_needed,
        "diagrams": {v: diagram.render(project, label, v) for v in ("context", "deployment", "dataflow")},
        "decisions": decisions, "review": project.get("review", {}), "conflicts": project.get("conflicts", []),
        "checks": {"findings": findings, "summary": analysis.summary(findings), "legit": legit, "dangerous": dangerous},
        "backups": backups, "assumptions": assumptions, "tasks": tasks, "residual": residual, "plan": plan,
        "theory": theory, "conclusion": conclusion,
        "answer_log": project.get("answer_log", []),
        "run": {"generated_at": now_iso(), "note": "время формирования не входит в SHA-256"},
    }


def _theory(project, arch, decisions, controls, not_needed):
    used_zones = []
    for z in catalog.zones()["zones"]:
        members = [c["name"] for c in arch["components"] if c["zone"] == z["id"]]
        if members:
            used_zones.append({"zone": z["name"], "why": ZONE_WHY[z["id"]], "members": members})
    channels = []
    for c in arch["connections"]:
        sens = sorted(set(c.get("data", [])) & catalog.SENSITIVE)
        if c.get("tls") is True and sens:
            channels.append(f"{c['id']}: TLS, потому что передаются {', '.join(sens)}; "
                            f"шифрование завершается на «{index(arch['components']).get(c.get('tls_termination'), {}).get('name', '?')}» — "
                            "после этой точки участок защищается собственным TLS.")
    storage = []
    for c in arch["components"]:
        if c["type"] in catalog.DATA_TYPES:
            info = catalog.type_info(c["type"]) or {}
            storage.append(f"«{c['name']}» в {catalog.zone_name(c['zone'])}" + (f"/{c['subzone']}" if c.get("subzone") else "")
                           + f": {info.get('theory', '')}")
    principles = sorted({d.get("principle") for d in decisions if d["status"] in ("applied", "assumption") and d.get("principle")})
    glossary = [{"key": k, "title": GLOSSARY[k][0], "text": GLOSSARY[k][1]} for k in GLOSSARY
                if k in principles or k in ("default_deny", "segmentation", "object_authz", "shared_responsibility")]
    elements = []
    for c in arch["components"]:
        info = catalog.type_info(c["type"]) or {}
        elements.append({"id": c["id"], "name": c["name"], "type": info.get("name", c["type"]), "function": info.get("function", ""),
                         "theory": info.get("theory", ""), "limitations": info.get("limitations", ""), "source": info.get("source", "")})
    return {"zones": used_zones, "channels": channels, "storage": storage, "controls": controls,
            "not_needed": not_needed, "glossary": glossary, "elements": elements,
            "owners": [{"rule": d["rule"], "title": d["title"], "owner": d.get("owner", "")} for d in decisions if d["status"] != "excluded"]}


def _conclusion(project, arch, legit, dangerous, findings, tasks, status):
    comps = index(arch["components"])
    name = lambda cid: comps.get(cid, {}).get("name", cid)
    provided = [f"{op['title']} — {op['status']}" for op in legit]
    limited = [f"{p['title']} — {p['status']}: {p['reason']}" for p in dangerous]
    captured = []
    for c in arch["components"]:
        if c["zone"] == "dmz" or c["type"] in ("app_api", "file_processor"):
            outs = [x for x in arch["connections"] if x["src"] == c["id"] and x["kind"] not in ("log", "event")]
            reach = ", ".join(f"{name(x['dst'])}:{x['port']}" for x in outs) or "ничего, кроме самого узла"
            captured.append(f"«{c['name']}»: доступно {reach}")
    needed = [f"{t['topic']}: {t['what']} ({t['who']})" for t in tasks]
    needed += [f"{f['title']}: {f['basis']}" for f in findings if f["severity"] == "unknown" and f["check"] != "CHK18"]
    todo = [f"{f['element']}: {f['fix']}" for f in findings if f["severity"] == "error"]
    todo += ["Проверить фактические правила firewall/WAF/VPN на соответствие таблице связей",
             "Назначить ответственного за реакцию на alert SIEM и регламент эскалации"]
    meaning = {
        service.STATUS_DRAFT: "Итоговая версия не принята или устарела после изменения входных данных; выводы предварительные.",
        service.STATUS_VIOLATIONS: "Есть неустранённые ошибки архитектуры; внедрять в текущем виде нельзя.",
        service.STATUS_UNCLEAR: "Ошибок нет, но остались неизвестные критичные сведения или допущения; статус «проверен» недоступен до уточнения.",
        service.STATUS_VERIFIED: "Архитектура прошла реализованный набор проверок. Это не сертификация и не доказательство отсутствия уязвимостей.",
    }[status]
    return {"provided": provided, "limited": limited, "captured": captured, "needed": needed, "todo": todo,
            "status": status, "meaning": meaning}


# ---------------------------------------------------------------------------
# Автономный HTML
# ---------------------------------------------------------------------------
CSS = """
body{font-family:'Segoe UI',Arial,sans-serif;margin:0;background:#f4f6f8;color:#1c2833;font-size:14px}
main{max-width:1440px;margin:0 auto;padding:20px}
header.card{background:#263238;color:#fff;padding:18px 24px}
header.card h1{margin:0 0 6px;font-size:22px}
.badge{display:inline-block;padding:3px 10px;border-radius:12px;font-weight:600;font-size:13px}
.b-черновик{background:#eceff1;color:#37474f}.b-требует{background:#fff3cd;color:#7a5b00}
.b-есть{background:#fde0dc;color:#a12622}.b-проверен{background:#dff3e4;color:#1b5e20}
section{background:#fff;border:1px solid #d5dde3;border-radius:8px;margin:16px 0;padding:14px 20px}
h2{font-size:18px;margin:4px 0 10px;color:#1f3a56}
table{border-collapse:collapse;width:100%;margin:6px 0}
th,td{border:1px solid #cfd8dc;padding:4px 7px;text-align:left;vertical-align:top;font-size:13px}
th{background:#eef2f5}
.error{color:#a12622;font-weight:600}.unknown{color:#7a5b00;font-weight:600}.warning{color:#5d4037}
.reachable{color:#1b5e20;font-weight:600}.blocked{color:#37474f;font-weight:600}
.svg{overflow-x:auto;border:1px solid #e0e0e0;margin:8px 0}
details{margin:4px 0}summary{cursor:pointer;color:#1f5fbf}
.muted{color:#607d8b;font-size:12px}
code{background:#eef2f5;padding:1px 4px;border-radius:3px}
"""


def _e(x):
    return escape("" if x is None else str(x))


def _table(headers, rows):
    out = ["<table><tr>" + "".join(f"<th>{_e(h)}</th>" for h in headers) + "</tr>"]
    for r in rows:
        out.append("<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>")
    out.append("</table>")
    return "".join(out)


def _list(items):
    return "<ul>" + "".join(f"<li>{_e(i)}</li>" for i in items) + "</ul>" if items else "<p class='muted'>нет</p>"


def to_html(card):
    p = card["passport"]
    badge = p["status"].split()[0]
    s = []
    s.append(f"""<header class="card"><h1>Карточка проекта: {_e(p['name'])}</h1>
<div>id <code style="color:#263238">{_e(p['id'])}</code> · ревизия {p['revision']} · версия архитектуры <b>{_e(p['version'])}</b>
· набор правил {_e(p['rules_version'])} · каталог {_e(p['catalog_version'])}
· статус <span class="badge b-{_e(badge)}">{_e(p['status'])}</span>{' · <b>УСТАРЕЛА</b>' if p['stale'] else ''}</div>
<div class="muted" style="color:#b0bec5">SHA-256 исходных данных: {_e(p['sha256'])}</div></header><main>""")
    toc = ["1. Паспорт", "2. Назначение и границы", "3. Пользователи и владельцы", "4. Активы", "5. Данные", "6. Подключения и интеграции",
           "7. Размещение и ответственность", "8. Административный путь", "9. Средства защиты", "10. Схемы", "11. Решения",
           "12. Проверки", "13. Копии и восстановление", "14. Допущения и план", "15. Обоснование", "16. Вывод", "17. Журнал ответов"]
    s.append("<section><h2>Содержание</h2>" + " · ".join(f"<a href='#s{i + 1}'>{_e(t)}</a>" for i, t in enumerate(toc)) + "</section>")

    s.append(f"<section id='s1'><h2>1. Паспорт и версия</h2>" + _table(["Поле", "Значение"], [
        ["Идентификатор", _e(p["id"])], ["Название", _e(p["name"])], ["Ревизия проекта", p["revision"]],
        ["Версия архитектуры", _e(p["version"])], ["Версия набора правил / каталога", f"{_e(p['rules_version'])} / {_e(p['catalog_version'])}"],
        ["Статус", _e(p["status"])], ["SHA-256 аналитической части", f"<code>{_e(p['sha256'])}</code>"],
        ["Сформировано (не входит в хеш)", _e(card["run"]["generated_at"])]]) + "</section>")
    b = card["boundaries"]
    s.append(f"<section id='s2'><h2>2. Назначение и границы</h2><p>{_e(b['purpose'])}</p><b>Ограничения</b>{_list(b['constraints'])}"
             f"<b>Охват (области на схеме):</b> {_e(', '.join(b['in_scope']))}<br><b>Вне охвата</b>{_list(b['out_of_scope'])}</section>")
    u = card["users"]
    s.append("<section id='s3'><h2>3. Пользователи и владельцы</h2>" + _table(["id", "Пользователь", "Группа", "Откуда", "Устройства"],
             [[_e(x["id"]), _e(x["name"]), _e(x["group"]), _e(x["source"]), _e(x["devices"])] for x in u["users"]])
             + f"<b>Владельцы активов:</b> {_e(', '.join(u['owners']))}</section>")
    s.append("<section id='s4'><h2>4. Активы и свойства безопасности</h2>" + _table(
        ["id", "Актив", "Владелец", "Ценность", "Категория", "Свойства", "Где хранится", "Читатели", "Срок", "Последствия нарушения"],
        [[_e(a["id"]), _e(a["name"]), _e(a["owner"]), _e(a["value"]), _e(a["category"]), _e(", ".join(a["properties"])),
          _e(a.get("storage") or "—"), _e(a["readers"]), _e(a["retention"]), _e(a["impact"])] for a in card["assets"]]) + "</section>")
    d = card["data"]
    s.append(f"<section id='s5'><h2>5. Категории, хранение и сроки данных</h2><p><b>Категории:</b> {_e(d['categories'])}<br>"
             f"<b>Сроки хранения:</b> {_e(d['retention'])}<br><b>Кто читает чувствительные записи:</b> {_e(d['readers'])}</p>"
             + _table(["Актив", "Где хранится", "Срок"], [[_e(x["asset"]), _e(x["where"]), _e(x["retention"])] for x in d["storage"]]) + "</section>")
    s.append("<section id='s6'><h2>6. Подключения и интеграции</h2><p class='muted'>Разрешены только перечисленные связи (запрет по умолчанию).</p>"
             + _table(["id", "Маршрут", "Через", "Канал", "TLS", "Тип", "Данные", "Назначение", "Основание"],
                      [[_e(c["id"]), _e(c["route"]), _e(", ".join(c["via"]) or "—"), _e(c["channel"]), _e(c["tls"]), _e(c["kind"]),
                        _e(", ".join(c["data"]) or "—"), _e(c["purpose"]), _e(c["basis"])] for c in card["connections"]])
             + "<b>Внешние интеграции</b>" + _table(["id", "Сервис", "Тип", "Кто управляет"],
                                                    [[_e(i["id"]), _e(i["name"]), _e(i["type"]), _e(i["managed_by"])] for i in card["integrations"]]) + "</section>")
    pl = card["placement"]
    s.append(f"<section id='s7'><h2>7. Размещение и ответственность</h2><p><b>Модель:</b> {_e(pl['hosting'])}; <b>облачный аккаунт:</b> {_e(pl['cloud_owner'])}</p>"
             + _table(["Уровень", "Кто отвечает"], [[_e(k), _e(v)] for k, v in pl["matrix"].items()])
             + f"<b>Узлы под управлением поставщика:</b> {_e(', '.join(pl['provider_nodes']) or 'нет')}</section>")
    a = card["admin"]
    s.append(f"<section id='s8'><h2>8. Административный путь, роли и отзыв доступа</h2><p><b>Способ:</b> {_e(a['method'])}; "
             f"<b>источник:</b> {_e(a['source'])}; <b>MFA:</b> {_e(a['mfa'])}; <b>цели:</b> {_e(a['targets'])}</p><b>Путь</b>{_list(a['path'])}"
             + _table(["id", "Роль", "Тип", "MFA", "Срок", "Права"], [[_e(r["id"]), _e(r["name"]), _e(r["kind"]), _e(r["mfa"]), _e(r["expires"]),
                                                                    _e("; ".join(r["rights"]) or "—")] for r in a["roles"]])
             + f"<p><b>Отзыв доступа:</b> {_e(a['revocation'])}</p></section>")
    s.append("<section id='s9'><h2>9. Выбранные средства защиты</h2>" + _table(["id", "Средство", "Тип", "Почему выбрано", "Ответственный", "Ограничение"],
             [[_e(c["id"]), _e(c["name"]), _e(c["type"]), _e(c["why"]), _e(c["owner"]), _e(c["limitation"])] for c in card["controls"]])
             + "<b>Не потребовались</b>" + _table(["Правило", "Решение", "Почему не нужно в этом проекте"],
                                                  [[_e(n["rule"]), _e(n["title"]), _e(n["reason"])] for n in card["not_needed"]]) + "</section>")
    s.append("<section id='s10'><h2>10. Подробная схема</h2>"
             + "".join(f"<h3>{_e(diagram.VIEWS[v])}</h3><div class='svg'>{card['diagrams'][v]}</div>" for v in ("context", "deployment", "dataflow"))
             + "</section>")
    st = {"applied": "применено", "assumption": "допущение", "unknown": "неизвестно", "excluded": "исключено"}
    rows = []
    for dd in card["decisions"]:
        chain = "; ".join(f"{x['topic']}: {x['answer']}" for x in dd["answers"])
        rows.append([f"<a id='{_e(dd['id'])}'></a>{_e(dd['id'])}", _e(st[dd["status"]]), _e(chain), _e(dd["requirement"]),
                     f"{_e(dd['rule'])} — {_e(dd['title'])}", _e(", ".join(dd["elements"]) or "—"),
                     _e(dd["effect"] if dd["status"] != "excluded" else dd["reason"]), _e(dd["check"]), _e(dd.get("owner", "")), _e(dd["source"])])
    s.append("<section id='s11'><h2>11. Решения с причинами</h2><p class='muted'>Цепочка: ответ → требование → правило → элементы → эффект → проверка.</p>"
             + _table(["id", "Статус", "Ответы", "Требование", "Правило", "Элементы", "Эффект / причина исключения", "Чем проверить", "Ответственный", "Источник"], rows)
             + "<b>Отказы от рекомендаций</b>" + _table(["Изменение", "Причина", "Остаточное ограничение"],
                [[_e(r["change_id"]) + " " + _e(r["title"]), _e(r["reason"]), _e(r["residual"])] for r in card["review"].get("rejected", [])])
             + "<b>Конфликты требований</b>" + _table(["id", "Проблема", "Варианты", "Принятое решение"],
                [[_e(c["id"]), _e(c["problem"]), _e(" | ".join(c["options"])), _e(c.get("resolution") or "НЕ РЕШЁН")] for c in card["conflicts"]])
             + "</section>")
    ch = card["checks"]
    sm = ch["summary"]
    s.append(f"<section id='s12'><h2>12. Результаты проверок</h2><p>Ошибок: <span class='error'>{sm['error']}</span>, "
             f"неизвестностей: <span class='unknown'>{sm['unknown']}</span>, замечаний: <span class='warning'>{sm['warning']}</span></p>"
             + _table(["Проверка", "Важность", "Элемент", "Основание", "Последствие", "Исправление"],
                      [[f"{_e(f['check'])} {_e(f['title'])}", f"<span class='{f['severity']}'>{f['severity']}</span>", _e(f["element"]),
                        _e(f["basis"]), _e(f["consequence"]), _e(f["fix"])] for f in ch["findings"]])
             + "<b>Законные операции</b>" + _table(["id", "Операция", "Статус", "Шаги"],
                [[_e(o["id"]), _e(o["title"]), f"<span class='{o['status']}'>{o['status']}</span>",
                  _e("; ".join(f"{c[0]}: {'да' if c[1] else ('нет' if c[1] is False else '?')} ({c[2]})" for c in o["checks"]))] for o in ch["legit"]])
             + "<b>Опасные пути</b>" + _table(["id", "Путь", "Статус", "Основание"],
                [[_e(x["id"]), _e(x["title"]), f"<span class='{x['status']}'>{x['status']}</span>", _e(x["reason"])] for x in ch["dangerous"]])
             + "</section>")
    bk = card["backups"]
    s.append(f"<section id='s13'><h2>13. Резервные копии и восстановление</h2>" + _table(["Параметр", "Значение"], [
        ["Копии делаются", _e(bk["backups"])], ["Кто управляет копиями", _e(bk["admin"])], ["Восстановление проверено", _e(bk["restore_tested"])],
        ["RPO, мин", _e(bk["rpo"])], ["RTO, мин", _e(bk["rto"])], ["Узлы", _e(", ".join(bk["nodes"]) or "—")],
        ["Права на копии", _e("; ".join(bk["rights"]) or "—")]]) + "</section>")
    s.append("<section id='s14'><h2>14. Допущения, неизвестности, остаточные ограничения и план действий</h2><b>Допущения и неизвестные решения</b>"
             + _list([f"{x['rule']} {x['title']}: {x['reason']}" for x in card["assumptions"]])
             + "<b>Задачи уточнения</b>" + _table(["id", "Что выяснить", "У кого", "Что заблокировано"],
                [[_e(t["id"]), _e(t["what"]), _e(t["who"]), _e(t["blocks"])] for t in card["tasks"]])
             + "<b>Остаточные ограничения</b>" + _list([f"{r['source']}: {r['text']}" for r in card["residual"]])
             + "<b>План действий</b><ol>" + "".join(f"<li>{_e(x)}</li>" for x in card["plan"]) + "</ol></section>")
    th = card["theory"]
    s.append("<section id='s15'><h2>15. Теоретическое обоснование этого проекта</h2><h3>Почему такие зоны</h3>"
             + _table(["Область", "Зачем в этом проекте", "Элементы"], [[_e(z["zone"]), _e(z["why"]), _e(", ".join(z["members"]))] for z in th["zones"]])
             + "<h3>Почему такие каналы</h3>" + _list(th["channels"]) + "<h3>Почему такие способы хранения</h3>" + _list(th["storage"])
             + "<h3>Почему эти средства защиты и почему некоторые не потребовались</h3>"
             + _list([f"{c['name']}: {c['why']}" for c in th["controls"]])
             + _list([f"Не нужно — {n['title']}: {n['reason']}" for n in th["not_needed"]])
             + "<h3>Кто отвечает за решения</h3>" + _table(["Правило", "Решение", "Ответственный"],
                [[f"<a href='#D-{_e(o['rule'])}'>{_e(o['rule'])}</a>", _e(o["title"]), _e(o["owner"])] for o in th["owners"]])
             + "<h3>Справки по элементам</h3>"
             + "".join(f"<details id='el-{_e(el['id'])}'><summary>{_e(el['id'])} — {_e(el['name'])} ({_e(el['type'])})</summary>"
                       f"<p><b>Функция:</b> {_e(el['function'])}<br><b>Теория:</b> {_e(el['theory'])}<br><b>Ограничения:</b> {_e(el['limitations'])}"
                       f"<br><span class='muted'>Источник: {_e(el['source'])}</span></p></details>" for el in th["elements"])
             + "<h3>Общие определения</h3>"
             + "".join(f"<details><summary>{_e(g['title'])}</summary><p>{_e(g['text'])}</p></details>" for g in th["glossary"])
             + "</section>")
    c = card["conclusion"]
    s.append(f"<section id='s16'><h2>16. Логический вывод</h2><p><b>Статус:</b> <span class='badge b-{_e(badge)}'>{_e(c['status'])}</span> — {_e(c['meaning'])}</p>"
             + "<b>Какие законные функции обеспечены</b>" + _list(c["provided"])
             + "<b>Какие опасные пути ограничены и каким контролем</b>" + _list(c["limited"])
             + "<b>Что остаётся доступным захваченному компоненту</b>" + _list(c["captured"])
             + "<b>Какие сведения ещё нужны</b>" + _list(c["needed"])
             + "<b>Что сделать до внедрения</b>" + _list(c["todo"])
             + "<p class='muted'>Процент «безопасности» не вычисляется: статус означает только прохождение реализованных правил.</p></section>")
    s.append("<section id='s17'><h2>17. Журнал ответов</h2>" + _table(["№", "Вопрос", "Действие", "Значение", "Причина"],
             [[e["seq"], _e(e["qid"]), _e(e["action"]), _e(e.get("value")), _e(e.get("reason", ""))] for e in card["answer_log"]]) + "</section>")
    s.append(f"<p class='muted'>Карточка сформирована ArchLab {_e(card['run']['generated_at'])}. Автономный файл: внешних ресурсов нет.</p></main>")
    return ("<!DOCTYPE html><html lang='ru'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width, initial-scale=1'>"
            f"<title>Карточка {_e(p['id'])} — {_e(p['name'])}</title><style>{CSS}</style></head><body>" + "".join(s) + "</body></html>")
