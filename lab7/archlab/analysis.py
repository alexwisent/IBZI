"""
Раздел 5. Проверка архитектуры.

    allowed()        — разрешение соединения по точной паре (src, dst,
                       transport, destination_port), запрет по умолчанию (5.5);
    authorize()      — авторизация операции отдельно от сети, в т. ч. scope=own;
    path_status()    — путь из конечного списка обязательных проверок:
                       reachable — все пройдены; blocked — хотя бы одна не
                       пройдена; unknown — отказов нет, но сведений не хватает;
    alternatives()   — достаточно одного доступного пути; blocked — только
                       если закрыты все;
    run_checks()     — общие проверки по СВОЙСТВАМ элементов (тип, зона, вид
                       связи, данные, права), а не по заранее известным именам;
    legit_operations / dangerous_paths — законные функции и опасные пути;
    details()        — подробности узла или связи для схемы (5.3).

Успешная проверка означает прохождение реализованного набора правил,
а не сертификацию и не доказательство абсолютной безопасности.
"""

from archlab import catalog, questionnaire
from archlab.catalog import ACTOR_TYPES, DATA_TYPES, PROVIDER_TYPES, SENSITIVE
from archlab.models import index

REACHABLE, BLOCKED, UNKNOWN = "reachable", "blocked", "unknown"
ADMIN_PORTS = {22, 3389, 5432, 3306, 1433, 27017, 6379}
CHECK_TITLES = {
    "CHK01": "Публичная доступность хранилища данных",
    "CHK02": "Прямой публичный административный путь",
    "CHK03": "Избыточная связь между зонами",
    "CHK04": "Нет основания разрешения связи",
    "CHK05": "Чувствительные данные по незащищённому участку",
    "CHK06": "WAF без доступа к HTTP",
    "CHK07": "Лишние права сервисной роли",
    "CHK08": "Нет объектной авторизации",
    "CHK09": "Удаление данных и копий одной ролью",
    "CHK10": "Значимая административная операция не журналируется",
    "CHK11": "Размещение не соответствует каталогу",
    "CHK12": "IDS включён в путь трафика",
    "CHK13": "Узел без связей",
    "CHK14": "Секрет интеграции вне хранилища секретов",
    "CHK15": "Восстановление не подтверждено",
    "CHK16": "Административный вход без MFA",
    "CHK17": "Бессрочный доступ подрядчика",
    "CHK18": "Неизвестные критичные сведения",
    "CHK19": "Неразрешённый конфликт требований",
}


# ---------------------------------------------------------------------------
# Разрешение связей и авторизация
# ---------------------------------------------------------------------------
def allowed(arch, src, dst, transport, port):
    """Запрет по умолчанию: разрешено, только если есть точное правило-связь."""
    for c in arch["connections"]:
        if (c["src"], c["dst"], c["transport"], c["port"]) == (src, dst, transport, port):
            return {"allowed": True, "connection": c["id"], "reason": f"разрешено связью {c['id']}: {c['purpose']}"}
    return {"allowed": False, "connection": None, "reason": "нет явного разрешения — запрет по умолчанию"}


IMPLIES = {"read_write": {"read", "write"}, "admin": {"read", "write", "read_write", "delete", "admin"}}


def authorize(arch, identity, operation, obj, owner=None, requester=None, role=None):
    """
    Авторизация операции над объектом. Сеть здесь не учитывается: связь
    может быть разрешена, а операция — запрещена (чужая запись).
    Возвращает (решение, пояснение): allow / deny / unknown.
    """
    perms = [p for p in arch["permissions"] if p["identity"] == identity and p["object"] == obj
             and (p["operation"] == operation or operation in IMPLIES.get(p["operation"], set()))]
    if not perms:
        return "deny", "нет права на эту операцию (запрет по умолчанию)"
    for p in perms:
        if p["scope"] in ("all", "app_tables"):
            return "allow", f"право {p['id']}: {p['operation']} [{p['scope']}]"
        if p["scope"] == "own":
            if owner is None or requester is None:
                return "unknown", "неизвестен владелец записи или запрашивающий"
            if owner == requester:
                return "allow", f"право {p['id']}: запись принадлежит запрашивающему (scope = own)"
        if p["scope"] == "role":
            if role is None:
                return "unknown", "не указана роль сотрудника"
            return "allow", f"право {p['id']}: доступ в пределах роли «{role}»"
    return "deny", "запись принадлежит другому пользователю (scope = own)"


def path_status(checks):
    """checks — список (название, True/False/None, пояснение)."""
    values = [c[1] for c in checks]
    if False in values:
        return BLOCKED
    if None in values:
        return UNKNOWN
    return REACHABLE


def alternatives(statuses):
    if REACHABLE in statuses:
        return REACHABLE
    if UNKNOWN in statuses:
        return UNKNOWN
    return BLOCKED


# ---------------------------------------------------------------------------
# Вспомогательные функции
# ---------------------------------------------------------------------------
def _types(arch):
    return {c["id"]: c["type"] for c in arch["components"]}


def _category(comp):
    info = catalog.type_info(comp["type"]) or {}
    return info.get("category", "")


def find_by_type(arch, *type_ids):
    return [c for c in arch["components"] if c["type"] in type_ids]


def find_conn(arch, src_types, dst_types, kinds=None):
    t = _types(arch)
    for c in arch["connections"]:
        if t.get(c["src"]) in src_types and t.get(c["dst"]) in dst_types and (kinds is None or c["kind"] in kinds):
            return c
    return None


def _hop(arch, label, src_types, dst_types, sensitive=False):
    """Проверка участка пути: связь существует (default deny) и, для чувствительных данных, защищена TLS."""
    c = find_conn(arch, src_types, dst_types)
    if c is None:
        return [(label, False, "нет разрешённой связи — запрет по умолчанию")]
    out = [(label, True, f"{c['id']}: {c['protocol']} {c['port']}")]
    if sensitive:
        tls = c.get("tls")
        out.append((f"{label}: TLS", tls, "TLS включён" if tls else ("TLS не задан" if tls is None else "без TLS")))
    return out


def _fact(project, name):
    from archlab.conditions import evaluate
    return evaluate({"fact": name}, questionnaire.lookup_for(project), questionnaire.facts())


def _answer(project, qid):
    state, value = questionnaire.lookup_for(project)(qid)
    return value if state == "value" else (None if state != "na" else "n/a")


# ---------------------------------------------------------------------------
# Законные операции и опасные пути
# ---------------------------------------------------------------------------
ENTRY = ("reverse_proxy", "web_server")


def _identity(arch, kind, component_type=None):
    t = _types(arch)
    for i in arch["identities"]:
        if i["kind"] == kind and (component_type is None or t.get(i.get("component")) == component_type):
            return i["id"]
    return None


def legit_operations(project, arch):
    """Законные операции, вытекающие из ответов; каждая проверяется как путь."""
    ops = []
    if _answer(project, "public_web") is True:
        ops.append({"id": "L1", "title": "Посетитель открывает публичную страницу",
                    "checks": _hop(arch, "Internet → вход", ACTOR_TYPES, ENTRY)})
    if _fact(project, "personal_records") is True and find_by_type(arch, "database"):
        cust = next((i["id"] for i in arch["identities"] if i["kind"] == "user" and
                     any(p["identity"] == i["id"] and p["scope"] == "own" for p in arch["permissions"])), None)
        db = find_by_type(arch, "database")[0]["id"]
        decision, why = authorize(arch, cust, "read", db, owner="U1", requester="U1") if cust else ("deny", "нет идентичности пользователя с правом на свои записи")
        checks = (_hop(arch, "Internet → веб-вход", ACTOR_TYPES, ENTRY, True)
                  + _hop(arch, "Веб-вход → приложение", ENTRY, ("app_api",), True)
                  + _hop(arch, "Приложение → БД", ("app_api",), ("database",), True)
                  + [("Авторизация: своя запись", {"allow": True, "deny": False}.get(decision), why)])
        ops.append({"id": "L2", "title": "Пользователь открывает свою запись (заказ / медкарту)", "checks": checks})
    if _fact(project, "remote_admin_any") is True:
        checks = _hop(arch, "Администратор → VPN", ("admin_user",), ("vpn",))
        targets = [t for t in ("admin_panel", "bastion") if find_by_type(arch, t)]
        alt = [path_status(checks + _hop(arch, f"VPN → {t}", ("vpn",), (t,))) for t in targets] or [BLOCKED]
        ops.append({"id": "L3", "title": "Администратор входит в административный интерфейс",
                    "checks": checks + [("Доступна хотя бы одна административная цель", {REACHABLE: True, BLOCKED: False}.get(alternatives(alt)), ", ".join(targets) or "нет целей")]})
    if find_by_type(arch, "payment_gateway"):
        ops.append({"id": "L4", "title": "Платёжный шлюз сообщает статус оплаты (callback)",
                    "checks": _hop(arch, "Шлюз → веб-вход", ("payment_gateway",), ENTRY, True)})
    if find_by_type(arch, "web_server") and find_by_type(arch, "admin_panel"):
        ops.append({"id": "L5", "title": "Автор публикует статью",
                    "checks": _hop(arch, "Админ-панель → веб-сервер", ("admin_panel",), ("web_server",))})
    if _answer(project, "backups") is True:
        ops.append({"id": "L6", "title": "Контур копий снимает копию данных",
                    "checks": [("Копирование", alternatives([path_status(_hop(arch, "Копии → БД", ("backup_storage",), ("database",))),
                                                               path_status(_hop(arch, "Копии → веб-сервер", ("backup_storage",), ("web_server",)))]) == REACHABLE,
                                "связь контура копий с источником")]})
    for op in ops:
        op["status"] = path_status(op["checks"])
    return ops


def dangerous_paths(project, arch):
    """Опасные пути: ожидаемый результат — blocked."""
    t = _types(arch)
    paths = []
    internet = [c["id"] for c in arch["components"] if c["zone"] == "internet"]
    data = [c for c in arch["components"] if c["type"] in DATA_TYPES]
    for d in data:
        hits = [c for c in arch["connections"] if c["dst"] == d["id"] and c["src"] in internet]
        paths.append({"id": f"P-NET-{d['id']}", "title": f"Internet → {d['name']} напрямую",
                      "status": REACHABLE if hits else BLOCKED,
                      "reason": f"разрешено связью {hits[0]['id']}" if hits else "нет разрешения — запрет по умолчанию"})
    for entry in [c for c in arch["components"] if c["zone"] == "dmz"]:
        reach = {c["dst"] for c in arch["connections"] if c["src"] == entry["id"]}
        for d in data:
            paths.append({"id": f"P-DMZ-{entry['id']}-{d['id']}", "title": f"Захваченный «{entry['name']}» → {d['name']}",
                          "status": REACHABLE if d["id"] in reach else BLOCKED,
                          "reason": "прямая связь разрешена" if d["id"] in reach else "прямой связи нет; доступны только разрешённые узлу связи"})
    servers = [c for c in arch["components"] if _category(c) == "service"]
    for s in servers:
        hits = [c for c in arch["connections"] if c["dst"] == s["id"] and c["src"] in internet and c["port"] in ADMIN_PORTS]
        if s["zone"] != "dmz" or hits:
            paths.append({"id": f"P-SSH-{s['id']}", "title": f"Internet → {s['name']} по административному порту",
                          "status": REACHABLE if hits else BLOCKED,
                          "reason": f"разрешено связью {hits[0]['id']}" if hits else "административный порт закрыт для Internet"})
    db = find_by_type(arch, "database")
    cust = next((i["id"] for i in arch["identities"] if i["kind"] == "user"), None)
    if db and cust and _fact(project, "personal_records") is True:
        decision, why = authorize(arch, cust, "read", db[0]["id"], owner="U2", requester="U1")
        paths.append({"id": "P-FOREIGN", "title": "Чужая запись через разрешённый API",
                      "status": {"allow": REACHABLE, "deny": BLOCKED}.get(decision, UNKNOWN), "reason": why})
    return paths


# ---------------------------------------------------------------------------
# Общие проверки (5.4)
# ---------------------------------------------------------------------------
def run_checks(project, arch):
    comps = index(arch["components"])
    findings = []

    def add(check, severity, element, basis, consequence, fix):
        findings.append({"id": f"{check}:{element}", "check": check, "title": CHECK_TITLES[check], "severity": severity,
                         "element": element, "basis": basis, "consequence": consequence, "fix": fix})

    zone = lambda cid: comps.get(cid, {}).get("zone")
    typ = lambda cid: comps.get(cid, {}).get("type")
    name = lambda cid: comps.get(cid, {}).get("name", cid)

    # CHK01 — хранилище данных в публичной области или с прямой связью из Internet.
    for c in arch["components"]:
        if c["type"] in DATA_TYPES and c["zone"] != "internal":
            add("CHK01", "error", c["id"], f"«{c['name']}» размещено в {catalog.zone_name(c['zone'])}",
                "Хранилище с данными доступно публичным узлам: захват или ошибка правила раскрывает данные.",
                "Перенести в Internal (подзона данных) и разрешить соединения только от приложения.")
    for conn in arch["connections"]:
        if typ(conn["dst"]) in DATA_TYPES and zone(conn["src"]) == "internet":
            add("CHK01", "error", conn["id"], f"связь {name(conn['src'])} → {name(conn['dst'])}:{conn['port']} из Internet",
                "Данные доступны напрямую из внешней сети в обход приложения и проверки прав.",
                "Удалить связь; доступ к данным — только через приложение его ролью.")

    # CHK02 — административный доступ из Internet не через VPN.
    for conn in arch["connections"]:
        admin_like = conn["kind"] == "admin" or conn["port"] in ADMIN_PORTS or typ(conn["dst"]) in ("admin_panel", "bastion")
        if zone(conn["src"]) == "internet" and admin_like and typ(conn["dst"]) != "vpn":
            add("CHK02", "error", conn["id"], f"{name(conn['src'])} → {name(conn['dst'])} ({conn['protocol']} {conn['port']}) из Internet",
                "Административный интерфейс открыт для подбора паролей и эксплуатации уязвимостей.",
                "Администрировать через VPN с MFA и bastion; закрыть порт для Internet.")
    for c in arch["components"]:
        if c["type"] == "admin_panel" and c["zone"] != "internal":
            add("CHK02", "error", c["id"], f"админ-панель в {catalog.zone_name(c['zone'])}",
                "Админ-панель доступна из публичной части.", "Перенести в Internal (подзона управления).")

    # CHK03 — связь в обход уровня приложения или минуя DMZ.
    for conn in arch["connections"]:
        if zone(conn["src"]) == "dmz" and typ(conn["dst"]) in DATA_TYPES and conn["kind"] != "backup":
            add("CHK03", "error", conn["id"], f"{name(conn['src'])} (DMZ) → {name(conn['dst'])} напрямую",
                "Захваченный публичный узел получает прямой доступ к данным, минуя проверку операции.",
                "Разрешить только DMZ → приложение:443; к данным обращается приложение.")
        elif zone(conn["src"]) == "internet" and zone(conn["dst"]) == "internal" and conn["kind"] not in ("callback",) \
                and typ(conn["src"]) not in PROVIDER_TYPES:
            add("CHK03", "error", conn["id"], f"{name(conn['src'])} → {name(conn['dst'])} минует DMZ",
                "Внешний участник обращается во внутренний контур без контролируемого входа.",
                "Завести обращение через веб-вход или VPN в DMZ.")

    # CHK04 — у разрешения нет назначения.
    for conn in arch["connections"]:
        if not (conn.get("purpose") or "").strip():
            add("CHK04", "warning", conn["id"], f"у связи {name(conn['src'])} → {name(conn['dst'])} не указано назначение",
                "Связь нельзя проверить на необходимость; её рано разрешать.", "Указать назначение, данные и владельца правила.")

    # CHK05 — чувствительные данные без TLS.
    for conn in arch["connections"]:
        sens = sorted(set(conn.get("data", [])) & SENSITIVE)
        if not sens:
            continue
        if conn.get("tls") is False:
            add("CHK05", "error", conn["id"], f"данные {sens} передаются без TLS",
                "Данные читаются и подменяются на участке.", "Включить TLS и указать точку его завершения.")
        elif conn.get("tls") is None:
            add("CHK05", "unknown", conn["id"], f"для данных {sens} не указано, есть ли TLS",
                "Защищённость участка неизвестна.", "Уточнить TLS на участке (задача уточнения).")

    # CHK06 — WAF видит HTTP только после завершения TLS.
    for waf in find_by_type(arch, "waf"):
        through = [c for c in arch["connections"] if waf["id"] in c.get("via", [])]
        if not through:
            add("CHK06", "warning", waf["id"], "WAF не стоит на пути ни одной связи",
                "WAF ничего не проверяет.", "Включить WAF в путь публичного HTTP-входа.")
        for conn in through:
            term = conn.get("tls_termination")
            if conn.get("tls") and term is None:
                add("CHK06", "unknown", conn["id"], "неизвестно, где завершается TLS",
                    "Неизвестно, видит ли WAF содержимое запросов.", "Уточнить точку завершения TLS.")
            elif conn.get("tls") and term not in conn["via"][:conn["via"].index(waf["id"]) + 1]:
                add("CHK06", "error", conn["id"], f"TLS завершается на «{name(term)}», после WAF",
                    "WAF видит только зашифрованный поток и не анализирует HTTP.",
                    "Завершать TLS на WAF или на прокси перед ним; участок до приложения защищать отдельным TLS.")

    # CHK07 — лишние права сервисной роли и общие учётные записи.
    idents = index(arch["identities"])
    for p in arch["permissions"]:
        ident = idents.get(p["identity"], {})
        if ident.get("kind") == "service" and (p["operation"] in ("admin", "delete") or
                                               (p["scope"] == "all" and typ(p["object"]) == "database" and p["operation"] != "read")):
            add("CHK07", "error", p["id"], f"сервисная идентичность «{ident.get('name')}»: {p['operation']} [{p['scope']}] на {name(p['object'])}",
                "Захват сервиса даёт права администратора данных.", "Оставить только операции, нужные задаче сервиса.")
    users = {}
    for conn in arch["connections"]:
        if conn.get("identity") and idents.get(conn["identity"], {}).get("kind") == "service":
            users.setdefault(conn["identity"], set()).add(conn["src"])
    for iid, srcs in users.items():
        if len(srcs) > 1:
            add("CHK07", "warning", iid, f"одна сервисная учётная запись у узлов {sorted(srcs)}",
                "Утечка самого слабого узла раскрывает полномочия остальных.", "Выдать каждому сервису свою идентичность.")

    # CHK08 — объектная авторизация.
    for p in arch["permissions"]:
        if idents.get(p["identity"], {}).get("kind") == "user" and typ(p["object"]) == "database" and p["scope"] == "all":
            add("CHK08", "error", p["id"], f"пользователь «{idents[p['identity']]['name']}» читает все записи БД",
                "Любой пользователь через разрешённый API получает чужие записи.", "Ограничить scope = own и проверять владельца.")
    personal = _fact(project, "personal_records")
    has_db = bool(find_by_type(arch, "database"))
    own = any(p["scope"] == "own" and idents.get(p["identity"], {}).get("kind") == "user" for p in arch["permissions"])
    if personal is True and has_db and not own:
        ownership = _answer(project, "object_ownership")
        add("CHK08", "unknown" if ownership is None else "error", "permissions",
            "пользователи работают с личными записями, но правило «только свои записи» не задано",
            "Сегментация не мешает читать чужую запись через разрешённый API.", "Добавить право scope = own и проверку владельца в приложении.")

    # CHK09 — одна роль удаляет и данные, и копии.
    for iid, ident in idents.items():
        ops = {(typ(p["object"]), p["operation"]) for p in arch["permissions"] if p["identity"] == iid}
        data_del = any(t == "database" and o in ("delete", "admin") for t, o in ops)
        backup_del = any(t == "backup_storage" and o in ("delete", "admin") for t, o in ops)
        if data_del and backup_del:
            add("CHK09", "error", iid, f"«{ident['name']}» может удалить и данные, и копии",
                "Одна скомпрометированная учётная запись уничтожает и данные, и возможность восстановления.",
                "Удаление копий — отдельной ролью с MFA или неизменяемое удержание.")

    # CHK10 — административная операция без журнала.
    sinks = {c["id"] for c in arch["components"] if c["type"] == "siem"}
    logged = {c["src"] for c in arch["connections"] if c["kind"] in ("log", "event") and c["dst"] in sinks}
    for conn in arch["connections"]:
        if conn["kind"] != "admin":
            continue
        dst = comps.get(conn["dst"], {})
        if not (dst.get("props", {}).get("audit_log") or conn["dst"] in logged):
            add("CHK10", "warning", conn["id"], f"операции через {name(conn['src'])} → {name(conn['dst'])} не журналируются",
                "После инцидента невозможно установить, кто и что сделал.",
                "Включить журнал на целевом узле или передачу событий в SIEM.")

    # CHK11 — размещение не по каталогу (замечание к ручному конструктору, 3.3).
    for c in arch["components"]:
        info = catalog.type_info(c["type"]) or {}
        if info and c["zone"] not in info["allowed_zones"]:
            add("CHK11", "warning", c["id"], f"«{c['name']}» в {catalog.zone_name(c['zone'])}; допустимо: "
                + ", ".join(catalog.zone_name(z) for z in info["allowed_zones"]),
                info.get("limitations", ""), info.get("placement_advice", ""))

    # CHK12 — IDS — наблюдатель, не звено пути.
    for conn in arch["connections"]:
        for v in conn.get("via", []):
            if typ(v) == "ids":
                add("CHK12", "error", conn["id"], "IDS указан средством на пути связи",
                    "Схема обещает блокировку, которой IDS не выполняет.", "Изобразить IDS наблюдателем (копия трафика), события — в SIEM.")

    # CHK13 — узел без связей.
    linked = {c["src"] for c in arch["connections"]} | {c["dst"] for c in arch["connections"]} | \
             {v for c in arch["connections"] for v in c.get("via", [])}
    for c in arch["components"]:
        if c["id"] not in linked and not c.get("props", {}).get("observes"):
            add("CHK13", "warning", c["id"], f"«{c['name']}» не участвует ни в одной связи",
                "Элемент не выполняет функцию на схеме или связь забыли описать.", "Добавить связь с назначением или удалить элемент.")

    # CHK14 — секрет интеграции в коде или конфигурации без хранилища.
    secret = _answer(project, "payment_secret")
    if secret in ("code", "config_file") and not find_by_type(arch, "secrets_vault"):
        add("CHK14", "error", "payment_secret", f"ключ платёжного API хранится: {questionnaire.answer_label('payment_secret', secret)}",
            "Ключ попадает в историю репозитория и копии; утечка позволяет проводить операции от имени сервиса.",
            "Перенести ключ в хранилище секретов, отозвать и заменить прежний ключ.")

    # CHK15 — копии и восстановление.
    if has_db and _answer(project, "backups") is False:
        add("CHK15", "warning", "backups", "резервные копии не делаются",
            "Потерю или шифрование данных нечем восстановить.", "Настроить независимые копии и проверить восстановление.")
    if _answer(project, "backups") is True and _answer(project, "restore_tested") != "yes":
        add("CHK15", "unknown", "restore_tested", "восстановление из копии не проверялось",
            "Соответствие RPO/RTO неизвестно.", "Выполнить пробное восстановление и измерить потерю данных и простой.")

    # CHK16 — MFA административных идентичностей.
    for ident in arch["identities"]:
        if ident["kind"] in ("admin", "contractor"):
            if ident.get("mfa") is False:
                add("CHK16", "error", ident["id"], f"«{ident['name']}» без MFA", "Украденного пароля достаточно для входа.", "Включить MFA.")
            elif ident.get("mfa") is None:
                add("CHK16", "unknown", ident["id"], f"для «{ident['name']}» не указано, есть ли MFA",
                    "Защищённость административного входа неизвестна.", "Уточнить MFA.")

    if _answer(project, "vpn_auth") == "password_only" and find_by_type(arch, "vpn"):
        add("CHK16", "error", "vpn_auth", "VPN принимает вход по одному паролю",
            "Украденный или подобранный пароль открывает внутренний административный путь.",
            "Персональные сертификаты и MFA для VPN; отзыв сертификата при увольнении.")

    # CHK17 — подрядчик без срока.
    if _answer(project, "contractor_term") == "indefinite":
        add("CHK17", "error", "contractor_term", "доступ подрядчика бессрочный",
            "После окончания договора доступ сохраняется.", "Ограничить сроком договора и описать процедуру отзыва.")

    # CHK18 — неизвестные критичные сведения (не заменяются безопасным значением).
    for t in questionnaire.tasks(project):
        add("CHK18", "unknown", t["question"], f"неизвестно: {t['topic']}", f"Заблокировано: {t['blocks']}",
            f"{t['what']} (ответственный: {t['who']})")

    # CHK19 — конфликты требований.
    for c in project.get("conflicts", []):
        if not c.get("resolution"):
            add("CHK19", "unknown", c["id"], c["problem"], "Решение не принято: генератор не разрешает конфликт молча.",
                "Выбрать один из вариантов: " + "; ".join(c["options"]))
    order = {"error": 0, "unknown": 1, "warning": 2}
    findings.sort(key=lambda f: (order[f["severity"]], f["check"], f["element"]))
    return findings


def summary(findings):
    counts = {"error": 0, "unknown": 0, "warning": 0}
    for f in findings:
        counts[f["severity"]] += 1
    return counts


# ---------------------------------------------------------------------------
# Подробности узла или связи (5.3)
# ---------------------------------------------------------------------------
def details(project, arch, element_id):
    comps = index(arch["components"])
    conns = index(arch["connections"])
    idents = index(arch["identities"])
    decisions = {d["rule"]: d for d in project.get("decisions", [])}
    name = lambda cid: comps.get(cid, {}).get("name", cid)
    if element_id in comps:
        c = comps[element_id]
        info = catalog.type_info(c["type"]) or {}
        out_conns = [x for x in arch["connections"] if x["src"] == element_id]
        in_conns = [x for x in arch["connections"] if x["dst"] == element_id]
        rules = [decisions[r] for r in c.get("origin", []) if r in decisions]
        logs = [x for x in out_conns if x["kind"] in ("log", "event")]
        return {
            "kind": "component", "id": element_id, "name": c["name"], "type": info.get("name", c["type"]),
            "zone": catalog.zone_name(c["zone"]) + (f" / {c['subzone']}" if c.get("subzone") else ""),
            "what": info.get("function", ""),
            "who": [i["name"] for i in arch["identities"] if i.get("component") == element_id] or ["—"],
            "data": sorted({d for x in in_conns + out_conns for d in x.get("data", [])}),
            "identity_check": "; ".join(sorted({f"{x['id']}: {idents.get(x.get('identity'), {}).get('name', 'не задана')}" for x in in_conns})) or "входящих связей нет",
            "allowed_by": [f"{r['rule']} — {r['title']}" for r in rules] or ["ручное размещение (draft)"],
            "logged": [f"{x['id']} → {name(x['dst'])}" for x in logs] or (["локальный журнал"] if c.get("props", {}).get("audit_log") else ["не журналируется"]),
            "if_compromised": [f"{name(x['dst'])} по {x['protocol']} {x['port']} ({x['purpose']})" for x in out_conns if x["kind"] not in ("log", "event")]
                              or ["исходящих связей нет — атакующий ограничен самим узлом"],
            "residual": [r["limitation"] for r in rules] or [info.get("limitations", "")],
            "theory": info.get("theory", ""), "source": info.get("source", ""), "props": c.get("props", {}),
        }
    if element_id in conns:
        x = conns[element_id]
        rule = decisions.get(x.get("basis"))
        return {
            "kind": "connection", "id": element_id, "name": f"{name(x['src'])} → {name(x['dst'])}",
            "what": x["purpose"], "who": idents.get(x.get("identity"), {}).get("name", "идентичность не задана"),
            "data": x.get("data", []), "channel": f"{x['transport'].upper()} {x['port']} / {x['protocol']}",
            "via": [name(v) for v in x.get("via", [])],
            "tls": {True: f"TLS, завершается на «{name(x.get('tls_termination'))}»", False: "без TLS", None: "неизвестно"}[x.get("tls")],
            "identity_check": "сервисная идентичность и токен пользователя" if x["kind"] in ("user", "service") else "персональная учётная запись с MFA" if x["kind"] == "admin" else "идентичность источника",
            "allowed_by": f"{rule['rule']} — {rule['title']}" if rule else (x.get("basis") or "ручная связь (draft)"),
            "logged": "события получателя передаются в SIEM" if any(c["src"] == x["dst"] and c["kind"] == "log" for c in arch["connections"]) else "журнал получателя не подключён к SIEM",
            "if_compromised": f"захваченный «{name(x['src'])}» сохраняет доступ к «{name(x['dst'])}» по этому каналу",
            "residual": rule["limitation"] if rule else "основание задано вручную",
        }
    raise KeyError(f"элемент {element_id} не найден в версии {arch.get('label')}")
