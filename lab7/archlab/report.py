"""
Задания 7.1, 7.2, 7.4: сквозные сценарии, опыты и дефекты с протоколами.

Запуск из каталога lab7:  python -m archlab.report

Создаёт:
    reports/scenarios.md     — 12 сценариев S01–S12 (вход, действия, ожидаемое, факт, версия, доказательство);
    reports/experiments.md   — 4 опыта с изменением одного условия;
    reports/defects.md       — 3 дефекта: сообщения до исправления и повторный расчёт после;
    reports/defects/*.json   — копии проекта с внесёнными дефектами;
    projects/*.json          — сохранённые проекты с версиями draft / proposed / final;
    exports/<id>/            — карточка HTML, схемы SVG и JSON трёх кейсов.

Все действия выполняются через те же функции, что использует интерфейс.
"""

import copy
import datetime as dt
import json

from archlab import analysis, catalog, diagram, project_card, questionnaire, service, storage, validation, versions
from archlab.catalog import ROOT
from archlab.models import analytic_part, canonical, index, sha256

REPORTS = ROOT / "reports"


def _example(name):
    return copy.deepcopy(storage.load_example(name))


def _accept(p, reject=None):
    service.generate(p)
    for c in p["conflicts"]:
        if not c.get("resolution"):
            service.resolve_conflict(p, c["id"], c["options"][0])
            service.generate(p)
    for change_id, reason in (reject or {}).items():
        service.reject(p, change_id, reason)
    service.accept(p, "all")
    return p


def _ver(p, label="final"):
    arch = p["versions"].get(label) or {}
    return f"{p['id']} rev {p['revision']} · {label} · правила {catalog.rules_version()} · sha256 {sha256(analytic_part(p))[:12]}…"


# ---------------------------------------------------------------------------
# 7.1. Сценарии
# ---------------------------------------------------------------------------
def scenarios():
    rows = []

    def add(sid, title, inp, actions, expected, actual, ok, version, proof):
        rows.append({"id": sid, "title": title, "input": inp, "actions": actions, "expected": expected,
                     "actual": actual, "ok": ok, "version": version, "proof": proof})

    # S01 — частично заполненный проект
    from archlab.models import new_project
    p = new_project("Частичный проект", "PRJ-S01")
    service.set_inputs(p, purpose="Сайт кружка робототехники")
    service.answer(p, "user_groups", ["visitors", "admins"])
    issues = validation.validate_project(p)
    nxt = questionnaire.next_question(p)
    service.generate(p)
    st = service.status(p)
    unknown = [d["rule"] for d in p["decisions"] if d["status"] == "unknown"]
    add("S01", "Частично заполненный проект", "назначение и группы пользователей; остальные вопросы без ответа",
        "сохранить проект, получить следующий вопрос, сформировать предварительное предложение",
        "проект валиден; опрос предлагает следующий вопрос; правила без сведений — unknown; статус «черновик»",
        f"ошибок входа: {len(issues)}; следующий вопрос: {nxt}; решений unknown: {len(unknown)} ({', '.join(unknown[:6])}…); статус: {st}",
        not issues and nxt is not None and unknown and st == service.STATUS_DRAFT, _ver(p, "proposed"),
        f"decisions[R01].status = {next(d['status'] for d in p['decisions'] if d['rule'] == 'R01')}")

    # S02 — ветка удалённого администрирования
    p = new_project("Админ", "PRJ-S02")
    service.answer(p, "remote_admin", "vpn_bastion")
    vis, _ = questionnaire.evaluate_state(p["answers"])
    shown = [q for q in ("vpn_auth", "admin_source", "admin_mfa", "admin_targets", "browser_admin_filter") if vis[q]]
    add("S02", "Ветка удалённого администрирования", "remote_admin = «через VPN и bastion»",
        "ответить на вопрос способа администрирования",
        "появляются вопросы: аутентификация VPN, источник, MFA, целевые узлы; вопрос о фильтре браузерной панели скрыт",
        f"видимы: {', '.join(shown)}", shown == ["vpn_auth", "admin_source", "admin_mfa", "admin_targets"], _ver(p, "draft"),
        "answer_log: " + "; ".join(f"{e['action']} {e['qid']}" for e in p["answer_log"]))

    # S03 — изменение прежнего ответа
    p = _accept(_example("orbita"))
    before = {c["id"] for c in p["versions"]["final"]["components"]}
    change = service.answer(p, "remote_admin", "vpn")
    stale = p["versions"]["final"]["stale"]
    service.answer(p, "vpn_auth", "cert_mfa")
    service.generate(p)
    after = {c["id"] for c in p["versions"]["proposed"]["components"]}
    add("S03", "Изменение прежнего ответа", "«Орбита», принятая final; remote_admin: browser → vpn",
        "изменить ответ, ответить на появившийся вопрос, сформировать предложение заново",
        "ответ browser_admin_filter → inactive с записью; final помечен устаревшим; новое предложение пересчитано",
        f"деактивированы: {change['deactivated']}; появились: {change['appeared']}; final.stale = {stale}; "
        f"узлы proposed совпадают с прежним final: {after == before}",
        change["deactivated"] == ["browser_admin_filter"] and change["appeared"] == ["vpn_auth"] and stale,
        _ver(p, "proposed"), f"answer_log[-3:] = {[(e['action'], e['qid']) for e in p['answer_log'][-3:]]}")

    # S04 — неизвестный критичный факт
    p = _example("orbita")
    service.answer(p, "admin_mfa", unknown=True)
    _accept(p)
    tasks = questionnaire.tasks(p)
    r09 = next(d for d in p["decisions"] if d["rule"] == "R09")
    add("S04", "Неизвестный критичный факт", "«Орбита»: admin_mfa = «не знаю»",
        "ответить «не знаю», сформировать и принять предложение",
        "создана задача уточнения; решение по MFA — допущение; статус не может быть «проверен»",
        f"задачи: {[t['id'] for t in tasks]}; R09: {r09['status']}; статус: {service.status(p)}",
        any(t["id"] == "T-admin_mfa" for t in tasks) and service.status(p) == service.STATUS_UNCLEAR, _ver(p),
        f"T-admin_mfa: {tasks[0]['what']} — {tasks[0]['who']}; блокирует: {tasks[0]['blocks']}")

    # S05 — ручное размещение и соединение
    from archlab import editor
    p = _example("blog")
    arch = p["versions"]["draft"]
    web = editor.add_component(arch, "web_server", x=530, y=120)
    usr = editor.add_component(arch, "external_user", x=120, y=120)
    conn = editor.connect(arch, usr["id"], web["id"], "HTTPS", 443, purpose="Чтение статей", kind="user",
                          data=["public_content"], tls=True, tls_termination=web["id"])
    db = editor.add_component(arch, "database", x=530, y=300)
    service.save_version(p, "draft", arch)
    found = {(f["check"], f["element"]) for f in analysis.run_checks(p, arch)}
    add("S05", "Ручное размещение и соединение", "пустой черновик блога",
        "поставить веб-сервер в DMZ, пользователя в Internet, связать HTTPS 443; поставить БД в DMZ",
        "узлы получают область по координате; связь сохранена; БД в DMZ даёт замечания CHK01/CHK11",
        f"{web['id']} → {web['zone']}, {usr['id']} → {usr['zone']}, {db['id']} → {db['zone']}; связь {conn['id']}; "
        f"замечания по БД: {sorted(c for c, e in found if e == db['id'])}",
        web["zone"] == "dmz" and ("CHK01", db["id"]) in found and ("CHK11", db["id"]) in found, _ver(p, "draft"),
        f"layout = {arch['layout']}")

    # S06 — автоматическое предложение
    p = _example("orbita")
    res = service.generate(p)
    kinds = {}
    for c in res["diff"]:
        kinds[c["kind"]] = kinds.get(c["kind"], 0) + 1
    applied = [d["rule"] for d in p["decisions"] if d["status"] == "applied"]
    excluded = [d["rule"] for d in p["decisions"] if d["status"] == "excluded"]
    add("S06", "Автоматическое предложение", "«Орбита» с ошибочным черновиком",
        "сформировать proposed и сравнить с draft",
        "proposed отдельная версия; есть добавления, перемещения, изменения связей и прав; часть правил исключена с причиной",
        f"изменений {len(res['diff'])}: {kinds}; применено {len(applied)}; исключено {excluded}",
        kinds.get("move_component") and kinds.get("add_component") and kinds.get("change_connection") and excluded,
        _ver(p, "proposed"), "move:N5 (DMZ → Internal), move:N7, remove:L5 (SSH из Internet), change:P1 (admin → read_write app_tables)")

    # S07 — ручное отклонение рекомендации
    p = _example("orbita")
    service.generate(p)
    rej = service.reject(p, "add:G-IDS", "IDS разворачивается на втором этапе; до этого журналы веб-входа идут в SIEM")
    service.accept(p, "all")
    in_final = "G-IDS" in {c["id"] for c in p["versions"]["final"]["components"]}
    card = project_card.build(p)
    add("S07", "Ручное отклонение рекомендации", "«Орбита», proposed", "отклонить add:G-IDS с причиной, принять остальное",
        "отказ записан с причиной и остаточным ограничением; IDS нет в final; карточка показывает остаточный риск",
        f"G-IDS в final: {in_final}; остаточное: {rej['residual'][:90]}…; в карточке: "
        f"{any(r['source'] == 'add:G-IDS' for r in card['residual'])}",
        not in_final and any(r["source"] == "add:G-IDS" for r in card["residual"]), _ver(p),
        f"review.rejected = {[(r['change_id'], r['reason'][:30]) for r in p['review']['rejected']]}")

    # S08 — запрет прямого Internet → БД
    p = _accept(_example("orbita"))
    final, draft = p["versions"]["final"], p["versions"]["draft"]
    a = analysis.allowed(final, "N1", "N6", "tcp", 5432)
    paths = {x["id"]: x["status"] for x in analysis.dangerous_paths(p, final)}
    draft_paths = {x["id"]: x["status"] for x in analysis.dangerous_paths(p, draft)}
    add("S08", "Запрет прямого Internet → БД", "«Орбита» final; запрос N1 → N6 tcp/5432",
        "проверить разрешение соединения и опасные пути", "запрет по умолчанию; P-NET-N6 blocked; захваченный веб-вход не достаёт БД",
        f"allowed = {a['allowed']} ({a['reason']}); P-NET-N6 = {paths['P-NET-N6']}; P-DMZ-N4-N6 = {paths['P-DMZ-N4-N6']}; "
        f"в черновике P-DMZ-N5-N6 = {draft_paths.get('P-DMZ-N5-N6')}",
        not a["allowed"] and paths["P-NET-N6"] == "blocked" and paths["P-DMZ-N4-N6"] == "blocked", _ver(p),
        "analysis.allowed(final, 'N1', 'N6', 'tcp', 5432)")

    # S09 — своя и чужая запись
    cust = next(i["id"] for i in final["identities"] if i["kind"] == "user" and
                any(x["identity"] == i["id"] and x["scope"] == "own" for x in final["permissions"]))
    own = analysis.authorize(final, cust, "read", "N6", owner="U1", requester="U1")
    foreign = analysis.authorize(final, cust, "read", "N6", owner="U2", requester="U1")
    net = analysis.path_status(analysis._hop(final, "вход", catalog.ACTOR_TYPES, analysis.ENTRY))
    add("S09", "Своя и чужая запись через разрешённый API", "«Орбита» final; покупатель U1 читает заказ U1 и заказ U2",
        "проверить сетевой путь и авторизацию операции отдельно",
        "сетевой путь один и тот же (reachable); своя запись — allow, чужая — deny (scope = own)",
        f"сеть: {net}; своя: {own[0]} ({own[1]}); чужая: {foreign[0]} ({foreign[1]})",
        net == "reachable" and own[0] == "allow" and foreign[0] == "deny", _ver(p), f"право {cust}: read_write [own] на N6")

    # S10 — экспорт и повторный импорт
    import tempfile
    from pathlib import Path
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        storage.save(p, base)
        q = storage.import_json(storage.export_json(p), base)
        same = all(canonical(q["versions"][v]) == canonical(p["versions"][v]) for v in ("draft", "proposed", "final"))
        bad = None
        try:
            storage.import_json(storage.export_json(p)[:-200], base)
        except storage.StorageError as error:
            bad = error.issues[0]["code"]
        files = sorted(f.name for f in base.iterdir())
    add("S10", "Экспорт и повторный импорт", "«Орбита» с тремя версиями", "экспортировать JSON, импортировать; затем импортировать обрезанный файл",
        "новый проект с новым id, версии и связи совпадают; обрезанный файл отклонён без записи",
        f"новый id {q['id']}; версии совпадают: {same}; обрезанный: {bad}; файлы в хранилище: {files}",
        same and q["id"] != p["id"] and bad == "bad_json" and len(files) == 2, _ver(p), "storage.import_json → validate_project")

    # S11 — применение к двум другим кейсам
    blog, med = _accept(_example("blog")), _accept(_example("medical"))
    tb = {c["type"] for c in blog["versions"]["final"]["components"]}
    tm = {c["type"] for c in med["versions"]["final"]["components"]}
    add("S11", "Применение к двум другим кейсам", "личный блог; медицинский портал",
        "сформировать и принять предложения для обоих кейсов",
        "блог: нет WAF, БД, bastion, SIEM, IDS (лишнего не добавлено); медпортал: SaaS-граница, карантин файлов, IPS, конфликт X01",
        f"блог ({len(tb)} типов): {sorted(tb)}; статус {service.status(blog)}. Медпортал: SaaS {('saas_app' in tm)}, "
        f"обработчик файлов {('file_processor' in tm)}, IPS {('ips' in tm)}, конфликт {[c['id'] for c in med['conflicts']]}; статус {service.status(med)}",
        not ({"waf", "database", "bastion", "siem", "ids"} & tb) and {"saas_app", "file_processor", "ips"} <= tm,
        f"{_ver(blog)}; {_ver(med)}", "decisions блога: исключено " + ", ".join(d["rule"] for d in blog["decisions"] if d["status"] == "excluded"))

    # S12 — законные операции после исправлений
    res = []
    for name in ("orbita", "blog", "medical"):
        q = _accept(_example(name))
        legit = analysis.legit_operations(q, q["versions"]["final"])
        res.append((name, [(op["id"], op["status"]) for op in legit]))
    ok = all(s == "reachable" for _, ops in res for _, s in ops)
    add("S12", "Сохранение законных операций после исправлений", "три кейса после принятия предложений",
        "проверить законные операции L1–L6", "все законные операции reachable: исправления не сломали работу сервиса",
        "; ".join(f"{n}: {ops}" for n, ops in res), ok, "final трёх кейсов", "analysis.legit_operations")

    lines = ["# Протокол сквозных сценариев (задание 7.1)", "",
             f"Сформирован: {dt.datetime.now().isoformat(timespec='seconds')} командой `python -m archlab.report`. "
             f"Набор правил {catalog.rules_version()}, каталог {catalog.catalog()['version']}.", "",
             f"Итог: {sum(1 for r in rows if r['ok'])} из {len(rows)} сценариев соответствуют ожиданию.", ""]
    for r in rows:
        lines += [f"## {r['id']}. {r['title']} — {'соответствует' if r['ok'] else 'НЕ СООТВЕТСТВУЕТ'}", "",
                  f"- **Вход:** {r['input']}", f"- **Действия:** {r['actions']}", f"- **Ожидаемый результат:** {r['expected']}",
                  f"- **Фактический результат:** {r['actual']}", f"- **Версия:** {r['version']}", f"- **Доказательство:** `{r['proof']}`", ""]
    (REPORTS / "scenarios.md").write_text("\n".join(lines), encoding="utf-8")
    return rows


# ---------------------------------------------------------------------------
# 7.2. Опыты
# ---------------------------------------------------------------------------
def experiments():
    out = ["# Опыты с изменением одного условия (задание 7.2)", "",
           "Каждый опыт меняет ровно одно условие и сравнивает результат с исходной итоговой версией «Орбиты».", ""]
    p = _accept(_example("orbita"))
    final = p["versions"]["final"]
    comps = index(final["components"])

    # Опыт 1: захвачен публичный узел.
    def reach(arch, start):
        direct = {c["dst"]: c for c in arch["connections"] if c["src"] == start and c["kind"] not in ("log", "event")}
        return direct

    out += ["## Опыт 1. Захвачен публичный узел", "",
            "Условие: атакующий получил выполнение кода на веб-входе (reverse proxy, N4 в DMZ). "
            "Сравниваем, куда он может обратиться напрямую, в черновике и в итоговой версии.", "",
            "| Цель | final: прямая связь от N4 | Что ещё нужно атакующему | draft: прямая связь от N4 |", "|---|---|---|---|"]
    rf, rd = reach(final, "N4"), reach(p["versions"]["draft"], "N4")
    draft_app = reach(p["versions"]["draft"], "N5")
    for target, title in (("N5", "API (приложение)"), ("N6", "БД заказов"), ("N8", "Резервные копии")):
        f = rf.get(target)
        d = rd.get(target)
        need = {"N5": "только разрешённые операции API под своей сессией; проверка прав приложения (scope = own)",
                "N6": "захватить ещё и приложение N5 и действовать ролью app_tables (без DROP и копий)",
                "N8": "копии инициирует контур копий (pull), входящих связей к N8 из DMZ/приложения нет"}[target]
        out.append(f"| {title} | {'да: ' + f['protocol'] + ' ' + str(f['port']) if f else 'нет (запрет по умолчанию)'} | {need} | "
                   f"{'да: ' + d['protocol'] + ' ' + str(d['port']) if d else 'нет'}"
                   + (f"; при захвате N5 (в DMZ) — БД напрямую ({draft_app['N6']['protocol']} {draft_app['N6']['port']})" if target == "N6" and "N6" in draft_app else "") + " |")
    dang = [x for x in analysis.dangerous_paths(p, final) if x["id"].startswith("P-DMZ-N4")]
    out += ["", "Опасные пути из анализатора (final): " + "; ".join(f"{x['title']} — **{x['status']}**" for x in dang), "",
            "**Вывод.** В итоговой версии захват веб-входа даёт только канал к API по HTTPS 443: БД и копии недоступны напрямую. "
            "Данные, доступные через API, по-прежнему зависят от проверки прав в приложении — сегментация не заменяет объектную авторизацию. "
            "В черновике приложение стояло в DMZ и имело прямую связь с БД, поэтому захват публичной части сразу открывал данные.", ""]

    # Опыт 2: WAF отключён, параметризация включена.
    app = next(c for c in final["components"] if c["type"] == "app_api")
    perm = next(x for x in final["permissions"] if x["object"] == "N6" and x["identity"] == "GI-SVC-APP")

    def layers(waf_on, param_on):
        return [("WAF: типовые сигнатуры SQL-инъекций", False if waf_on else True, "блокирует известные шаблоны" if waf_on else "WAF отключён"),
                ("Приложение: ввод передаётся только параметром запроса", False if param_on else True,
                 "ввод не становится частью SQL" if param_on else "конкатенация строк")]
    out += ["## Опыт 2. WAF отключён, параметризация включена", "",
            "Условие: из пути пользовательского трафика убран WAF (G-WAF); приложение использует параметризованные запросы "
            f"(свойство N5: parameterized_queries = {app['props'].get('parameterized_queries')}). "
            "Атака: SQL-инъекция в параметре поиска заказов с целью прочитать чужие заказы. "
            "Путь атаки reachable, только если пропускают все слои (анализатор path_status: любой отказ → blocked).", "",
            "| Вариант | WAF | Параметризация | Итог пути атаки | Ущерб при успехе (ограничен ролью БД) |", "|---|---|---|---|---|"]
    for name, waf, param in (("Исходный final", True, True), ("WAF отключён (опыт)", False, True),
                             ("WAF есть, параметризации нет", True, False), ("Нет ни WAF, ни параметризации", False, False)):
        ls = layers(waf, param)
        st = analysis.path_status(ls)
        if waf and not param:
            st = "blocked для известных шаблонов; unknown для обхода сигнатур"
        dmg = "—" if st == "blocked" else f"чтение/изменение таблиц приложения (право {perm['operation']} [{perm['scope']}]); DROP, чужие схемы и копии недоступны"
        out.append(f"| {name} | {'блок' if waf else 'отключён'} | {'да' if param else 'нет'} | {st} | {dmg} |")
    q = copy.deepcopy(p)
    for c in q["versions"]["final"]["connections"]:
        c["via"] = [v for v in c.get("via", []) if v != "G-WAF"]
    waf_findings = [f["check"] + ":" + f["element"] for f in analysis.run_checks(q, q["versions"]["final"]) if f["check"] == "CHK06"]
    out += ["", f"Проверки после удаления WAF из пути: CHK06 = {waf_findings or 'нет замечаний к пути'}; "
            "WAF как узел без пути помечается замечанием «WAF не стоит на пути ни одной связи».", "",
            "**Вывод.** Слои независимы: отключение WAF не делает инъекцию успешной, пока приложение параметризует запросы, "
            "а роль БД ограничена. WAF снижает поток массовых атак и закрывает типовые шаблоны до исправления кода, "
            "но не заменяет параметризацию; параметризация не защищает от логических ошибок авторизации — их закрывает scope = own.", ""]

    # Опыт 3: SIEM сформировала alert без реакции.
    out += ["## Опыт 3. Alert SIEM без настроенной реакции", "",
            "Условие: IDS (G-IDS) заметила сканирование и попытку SQL-инъекции на участке веб-вход → приложение и отправила событие в SIEM; "
            "SIEM сформировала alert, но ответственный за реакцию и регламент не назначены.", "",
            "| Шаг | Что происходит | Статус атаки |", "|---|---|---|",
            "| 1 | Копия трафика GC-C-PROXY-APP поступает на IDS (наблюдатель, не звено пути) | запрос дошёл до приложения |",
            "| 2 | IDS → SIEM: событие GC-E-IDS (Syslog/TLS 6514) | атака продолжается |",
            "| 3 | SIEM коррелирует с журналом веб-входа и создаёт alert | атака продолжается |",
            "| 4 | Реакции нет: никто не блокирует адрес, не отзывает сессию | **не заблокирована** |", "",
            f"Проверка модели: IDS в via ни одной связи: {not any('G-IDS' in c.get('via', []) for c in final['connections'])}; "
            "IPS в этом кейсе исключён (ips_blocking = «нет»).", "",
            "**Вывод.** Alert — это сигнал, а не блокировка: без назначенного ответственного и регламента атака продолжается. "
            "В карточке это отражено в плане действий («назначить ответственного за реакцию на alert SIEM»). "
            "Автоматическая блокировка требует IPS с выбранным поведением при отказе (fail-open / fail-closed) — это отдельное решение R17.", ""]

    # Опыт 4: восстановление из копии.
    rpo = p["answers"]["rpo_minutes"]["value"]
    rto = p["answers"]["rto_minutes"]["value"]
    t = lambda s: dt.datetime.fromisoformat("2026-12-10T" + s)
    measured = {"авария": t("14:20:00"), "последнее сохранённое состояние": t("14:10:00"),
                "начало восстановления": t("14:35:00"), "сервис подтверждённо вернулся": t("18:45:00")}
    loss = (measured["авария"] - measured["последнее сохранённое состояние"]).total_seconds() / 60
    downtime = (measured["сервис подтверждённо вернулся"] - measured["авария"]).total_seconds() / 60

    def verdict(value, limit):
        if value is None:
            return "unknown"
        return "выполнено" if value <= limit else "НЕ выполнено"
    out += ["## Опыт 4. Копия есть — проверяем фактическое восстановление", "",
            f"Требования «Орбиты»: RPO = {rpo} мин, RTO = {rto} мин. Ответ опроса restore_tested = «нет».", "",
            "### 4а. Без измерений (как в проекте сейчас)", "",
            f"Потеря данных: unknown; простой: unknown. Вывод по RPO — **{verdict(None, rpo)}**, по RTO — **{verdict(None, rto)}**. "
            "Наличие копии не доказывает возможность восстановления (CHK15 в проверках — unknown).", "",
            "### 4б. Учебное пробное восстановление на стенде (журнал измерений)", "",
            "| Момент | Время |", "|---|---|"] + [f"| {k} | {v.strftime('%Y-%m-%d %H:%M')} |" for k, v in measured.items()] + [
            "", f"Потеря данных = авария − последнее сохранённое состояние = {loss:.0f} мин → RPO {rpo} мин: **{verdict(loss, rpo)}**.",
            f"Полный простой = подтверждённое возвращение − авария = {downtime:.0f} мин → RTO {rto} мин: **{verdict(downtime, rto)}**.", "",
            "**Вывод.** Копия соответствует RPO, но полный простой превышает RTO: ручное развёртывание приложения и проверка целостности "
            "заняли больше времени, чем допускает бизнес. Нужны автоматизированный сценарий восстановления и регулярная тренировка. "
            "Пока протокол реального восстановления не приложен к проекту, вывод для «Орбиты» остаётся unknown.", ""]
    (REPORTS / "experiments.md").write_text("\n".join(out), encoding="utf-8")


# ---------------------------------------------------------------------------
# 7.4. Дефекты
# ---------------------------------------------------------------------------
def defects():
    folder = REPORTS / "defects"
    folder.mkdir(parents=True, exist_ok=True)
    base = _accept(_example("orbita"))
    cases = []

    def d1(p):
        p["versions"]["final"]["connections"][0]["dst"] = "N99"

    def fix1(p, orig):
        p["versions"]["final"]["connections"][0]["dst"] = orig["versions"]["final"]["connections"][0]["dst"]

    def d2(p):
        p["versions"]["final"]["connections"][2]["port"] = 70000

    def fix2(p, orig):
        p["versions"]["final"]["connections"][2]["port"] = orig["versions"]["final"]["connections"][2]["port"]

    def d3(p):
        p["answers"]["object_ownership"]["value"] = "false"

    def fix3(p, orig):
        p["answers"]["object_ownership"]["value"] = True

    lines = ["# Протокол дефектов (задание 7.4)", "",
             "Дефекты внесены в КОПИИ проекта «Орбита» (файлы в reports/defects/). Исходный проект не изменялся.", ""]
    for n, (title, inject, fix) in enumerate((("Связь с отсутствующим узлом", d1, fix1), ("Порт 70000", d2, fix2),
                                               ("Критичный ответ строкой «false»", d3, fix3)), 1):
        p = copy.deepcopy(base)
        inject(p)
        name = f"D{n}_{['missing_node', 'port_70000', 'string_false'][n - 1]}.json"
        (folder / name).write_text(json.dumps(p, ensure_ascii=False, indent=2), encoding="utf-8")
        text = (folder / name).read_text(encoding="utf-8")
        try:
            storage.import_json(text, folder / "_tmp")
            msg, issues = "импорт прошёл (ОШИБКА: дефект не обнаружен)", []
        except storage.StorageError as error:
            msg, issues = str(error), error.issues
        try:
            service.save_version(copy.deepcopy(p), "final", p["versions"]["final"])
            ui = "сохранение версии прошло"
        except service.ServiceError as error:
            ui = "интерфейс получает ответ 400 с тем же списком ошибок; сервис продолжает работать"
        fix(p, base)
        after = validation.validate_project(p)
        result = service.analyze(p, "final")
        lines += [f"## D{n}. {title}", "", f"- Файл копии: `reports/defects/{name}`",
                  f"- Класс ошибки: {', '.join(sorted({i['code'] for i in issues}))}; поле: {', '.join(sorted({i['section'] + ' / ' + i['object_id'] + '.' + i['field'] for i in issues}))}",
                  "- Сообщение валидатора до исправления:", "", "```", msg, "```", f"- Интерфейс: {ui}.",
                  f"- После исправления: ошибок входа {len(after)}; повторный расчёт выполнен — ошибок {result['summary']['error']}, "
                  f"неизвестностей {result['summary']['unknown']}, замечаний {result['summary']['warning']}; статус «{service.status(p)}».", ""]
        cases.append((title, bool(issues), not after))
    import shutil
    shutil.rmtree(folder / "_tmp", ignore_errors=True)
    (REPORTS / "defects.md").write_text("\n".join(lines), encoding="utf-8")
    return cases


# ---------------------------------------------------------------------------
# Сохранённые проекты и экспорт (6.5)
# ---------------------------------------------------------------------------
def saved_projects():
    from archlab.server import export_all
    out = []
    plans = (("orbita", {"add:G-IDS": "IDS разворачивается на втором этапе; до этого события веб-входа идут в SIEM"}),
             ("blog", None), ("medical", None))
    for name, reject in plans:
        p = _example(name)
        target = storage.PROJECTS / f"{p['id']}.json"
        if target.exists():
            target.unlink()
        _accept(p, reject)
        storage.save(p)
        out.append((p["id"], export_all(p, "final"), service.status(p)))
    return out


def main():
    REPORTS.mkdir(exist_ok=True)
    rows = scenarios()
    print(f"Сценарии: {sum(1 for r in rows if r['ok'])}/{len(rows)} → reports/scenarios.md")
    for r in rows:
        if not r["ok"]:
            print("  НЕ СООТВЕТСТВУЕТ:", r["id"], r["actual"])
    experiments()
    print("Опыты → reports/experiments.md")
    cases = defects()
    print("Дефекты:", [(t, "обнаружен" if found else "НЕ обнаружен", "исправлен" if fixed else "НЕ исправлен") for t, found, fixed in cases])
    for pid, exp, st in saved_projects():
        print(f"Проект {pid}: {st}; экспорт {exp['dir']}: {len(exp['files'])} файлов")


if __name__ == "__main__":
    main()
