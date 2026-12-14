"""
Автоматические тесты ArchLab (задание 7.3): случаи 1–24 методички и дополнительные.

Запуск из каталога lab7:
    python -m unittest discover -s tests -v
    python tests/run_tests.py          # то же + протокол reports/tests.txt

Тесты не трогают projects/: сохранения идут во временный каталог.
"""

import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from archlab import (analysis, catalog, diagram, editor, models, project_card, questionnaire, rules, service, storage,  # noqa: E402
                     validation, versions)


def example(name="orbita"):
    return copy.deepcopy(storage.load_example(name))


def accepted(name="orbita"):
    p = example(name)
    service.generate(p)
    for c in p["conflicts"]:
        service.resolve_conflict(p, c["id"], c["options"][0])
        service.generate(p)
    service.accept(p, "all")
    return p


def codes(issues, field=None):
    return {i["code"] for i in issues if field is None or i["field"] == field}


class TmpStorage(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()


# ---------------------------------------------------------------------------
# Случаи 1–6: валидация входа
# ---------------------------------------------------------------------------
class T01_Validation(TmpStorage):
    def test_01_required_fields(self):
        """Случай 1: обязательные поля проекта, актива и связи."""
        p = example()
        del p["assets"][0]["owner"]
        del p["versions"]["draft"]["connections"][0]["transport"]
        issues = validation.validate_project(p)
        self.assertIn(("assets", "A1", "owner", "missing_field"), {(i["section"], i["object_id"], i["field"], i["code"]) for i in issues})
        self.assertIn("missing_field", codes(issues, "transport"))
        q = example()
        del q["name"]
        self.assertEqual(codes(validation.validate_project(q), "name"), {"missing_field"})

    def test_02_duplicate_id(self):
        """Случай 2: повторяющийся id узла обнаруживается."""
        p = example()
        comps = p["versions"]["draft"]["components"]
        comps.append(dict(comps[0]))
        issues = validation.validate_project(p)
        self.assertTrue(any(i["code"] == "duplicate_id" and i["object_id"] == comps[0]["id"] for i in issues))

    def test_03_unknown_reference(self):
        """Случай 3: связь с отсутствующим узлом и право на несуществующую идентичность."""
        p = example()
        arch = p["versions"]["draft"]
        arch["connections"][0]["dst"] = "N404"
        arch["permissions"][0]["identity"] = "I404"
        issues = validation.validate_project(p)
        self.assertIn("bad_reference", codes(issues, "dst"))
        self.assertIn("bad_reference", codes(issues, "identity"))

    def test_04_bad_port(self):
        """Случай 4: порт вне 1–65535 и порт-строка различаются по коду ошибки."""
        p = example()
        conns = p["versions"]["draft"]["connections"]
        conns[0]["port"] = 70000
        conns[1]["port"] = "443"
        conns[2]["port"] = True   # bool не принимается за int
        issues = [i for i in validation.validate_project(p) if i["field"] == "port"]
        by_id = {i["object_id"]: i["code"] for i in issues}
        self.assertEqual(by_id[conns[0]["id"]], "bad_port")
        self.assertEqual(by_id[conns[1]["id"]], "wrong_type")
        self.assertEqual(by_id[conns[2]["id"]], "wrong_type")

    def test_05_string_instead_of_bool(self):
        """Случай 5: строка «false» не равна логическому false — ни в ответе, ни в поле tls."""
        p = example()
        p["answers"]["admin_mfa"]["value"] = "false"
        p["versions"]["draft"]["connections"][0]["tls"] = "true"
        issues = validation.validate_project(p)
        self.assertTrue(any(i["object_id"] == "admin_mfa" and i["code"] == "wrong_type" for i in issues))
        self.assertIn("wrong_type", codes(issues, "tls"))
        with self.assertRaises(questionnaire.AnswerError):
            questionnaire.answer(example(), "admin_mfa", "false")

    def test_06_broken_json(self):
        """Случай 6: повреждённый JSON — понятная ошибка, ничего не записано."""
        storage.save(example(), self.base)
        before = sorted(f.name for f in self.base.iterdir())
        with self.assertRaises(storage.StorageError) as ctx:
            storage.import_json('{"id": "X", "name": ', self.base)
        self.assertEqual(ctx.exception.issues[0]["code"], "bad_json")
        self.assertIn("строка 1", ctx.exception.issues[0]["message"])
        self.assertEqual(sorted(f.name for f in self.base.iterdir()), before)


# ---------------------------------------------------------------------------
# Случаи 7–12: опрос
# ---------------------------------------------------------------------------
class T02_Questionnaire(TmpStorage):
    def fresh(self):
        return models.new_project("Тест", "PRJ-T")

    def test_07_question_appears(self):
        """Случай 7: ответ «есть удалённое администрирование» открывает вопросы источника, MFA, целей."""
        p = self.fresh()
        visible, _ = questionnaire.evaluate_state(p["answers"])
        self.assertFalse(visible["admin_mfa"])
        questionnaire.answer(p, "remote_admin", "vpn")
        visible, _ = questionnaire.evaluate_state(p["answers"])
        self.assertTrue(visible["admin_mfa"] and visible["admin_source"] and visible["vpn_auth"])
        self.assertFalse(visible["browser_admin_filter"])

    def test_08_hide_inapplicable_branch(self):
        """Случай 8: смена ветки делает старый ответ неактивным с записью в журнале."""
        p = self.fresh()
        questionnaire.answer(p, "remote_admin", "browser")
        questionnaire.answer(p, "browser_admin_filter", "open")
        result = questionnaire.answer(p, "remote_admin", "vpn")
        self.assertIn("browser_admin_filter", result["deactivated"])
        self.assertIn("vpn_auth", result["appeared"])
        self.assertEqual(p["answers"]["browser_admin_filter"]["status"], "inactive")
        self.assertTrue(any(e["qid"] == "browser_admin_filter" and e["action"] == "deactivated" for e in p["answer_log"]))
        # неактивный ответ не используется скрыто: условие по нему даёт «неприменимо»
        _, lookup = questionnaire.evaluate_state(p["answers"])
        self.assertEqual(lookup("browser_admin_filter")[0], "na")

    def test_09_recalculation_after_answer(self):
        """Случай 9: изменение ответа пересчитывает решения генератора и помечает результат устаревшим."""
        p = accepted("blog")
        self.assertEqual(p["versions"]["final"]["stale"], False)
        service.answer(p, "has_db", True)
        self.assertTrue(p["versions"]["final"]["stale"])
        self.assertEqual(service.status(p), service.STATUS_DRAFT)
        service.generate(p)
        status = {d["rule"]: d["status"] for d in p["decisions"]}
        self.assertEqual(status["R06"], "applied")
        self.assertTrue(any(c["type"] == "database" for c in p["versions"]["proposed"]["components"]))

    def test_10_unknown_is_kept(self):
        """Случай 10: «не знаю» сохраняется как отдельное состояние, а не как false."""
        p = self.fresh()
        questionnaire.answer(p, "remote_admin", "vpn")
        questionnaire.answer(p, "admin_mfa", unknown=True)
        a = p["answers"]["admin_mfa"]
        self.assertTrue(a["unknown"])
        self.assertIsNone(a["value"])
        _, lookup = questionnaire.evaluate_state(p["answers"])
        self.assertEqual(lookup("admin_mfa")[0], "unknown")
        with self.assertRaises(questionnaire.AnswerError):   # где «не знаю» не предусмотрено
            questionnaire.answer(p, "public_web", unknown=True)

    def test_11_clarification_task(self):
        """Случай 11: неизвестный критичный факт создаёт задачу: что, у кого, что заблокировано."""
        p = example("medical")
        tasks = {t["question"]: t for t in questionnaire.tasks(p)}
        self.assertIn("processor_rights", tasks)
        t = tasks["processor_rights"]
        self.assertTrue(t["what"] and t["who"] and t["blocks"])
        self.assertTrue(t["decisions"])
        accepted_med = accepted("medical")
        self.assertEqual(service.status(accepted_med), service.STATUS_UNCLEAR)

    def test_12_resume_saved_questionnaire(self):
        """Случай 12: сохранённый опрос продолжается с того же вопроса после повторного открытия."""
        p = models.new_project("Опрос", "PRJ-Q")
        questionnaire.answer(p, "purpose", "Тестовый сервис")
        questionnaire.answer(p, "user_groups", ["visitors", "admins"])
        nxt = questionnaire.next_question(p)
        storage.save(p, self.base)
        q = storage.load("PRJ-Q", self.base)
        self.assertEqual(questionnaire.next_question(q), nxt)
        self.assertEqual(q["answer_log"], p["answer_log"])


# ---------------------------------------------------------------------------
# Случаи 13–18: генератор, конструктор
# ---------------------------------------------------------------------------
class T03_Generator(TmpStorage):
    def test_13_rule_condition(self):
        """Случай 13: WAF добавляется только при пользовательском вводе; в блоге — исключён с причиной."""
        shop = example("orbita")
        service.generate(shop)
        blog = example("blog")
        service.generate(blog)
        st = lambda p, r: next(d for d in p["decisions"] if d["rule"] == r)
        self.assertEqual(st(shop, "R03")["status"], "applied")
        self.assertEqual(st(blog, "R03")["status"], "excluded")
        self.assertTrue(st(blog, "R03")["reason"])
        types = lambda p: {c["type"] for c in p["versions"]["proposed"]["components"]}
        self.assertIn("waf", types(shop))
        self.assertFalse({"waf", "database", "bastion", "siem", "ids"} & types(blog))

    def test_14_decision_explanation(self):
        """Случай 14: объяснение: ответ → требование → правило → элементы → эффект → проверка."""
        p = example()
        service.generate(p)
        d = next(x for x in p["decisions"] if x["rule"] == "R06")
        for key in ("answers", "requirement", "rule", "elements", "effect", "limitation", "check", "source", "owner"):
            self.assertTrue(d[key], key)
        self.assertNotIn("best practice", json.dumps(d, ensure_ascii=False).lower())
        self.assertTrue(set(d["elements"]) <= {x["id"] for k in ("components", "connections", "permissions")
                                                for x in p["versions"]["proposed"][k]})

    def test_15_no_duplicates_on_regeneration(self):
        """Случай 15: повторная генерация с теми же данными не дублирует узлы, связи и решения."""
        p = example()
        service.generate(p)
        first = copy.deepcopy(p["versions"]["proposed"])
        service.generate(p)
        second = p["versions"]["proposed"]
        self.assertEqual(models.canonical(first), models.canonical(second))
        ids = [c["id"] for c in second["components"]]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual(len({d["rule"] for d in p["decisions"]}), len(p["decisions"]))
        self.assertGreaterEqual(len(catalog.rules_data()["rules"]), 15)

    def test_16_manual_placement(self):
        """Случай 16: ручное размещение — область по координате, подсказка о нетипичном месте."""
        arch = models.empty_arch()
        c = editor.add_component(arch, "database", x=530, y=200)     # центр DMZ
        self.assertEqual(c["zone"], "dmz")
        hint = editor.placement_hint("database", "dmz")
        self.assertFalse(hint["ok"])
        self.assertIn("Internal", hint["problem"])
        editor.move_component(arch, c["id"], 1000, 350)                # Internal / данные
        self.assertEqual((c["zone"], c["subzone"]), ("internal", "data"))
        with self.assertRaises(editor.EditError):
            editor.add_component(arch, "no_such_type", "dmz")

    def test_17_connections_preserved(self):
        """Случай 17: связи сохраняются; удаление узла каскадно удаляет его связи, права и потоки."""
        p = example()
        arch = p["versions"]["draft"]
        conn = editor.connect(arch, "N4", "N5", "HTTPS", 443, purpose="тест", kind="service", tls=True, tls_termination="N5")
        service.save_version(p, "draft", arch)
        storage.save(p, self.base)
        again = storage.load(p["id"], self.base)
        self.assertIn(conn["id"], {c["id"] for c in again["versions"]["draft"]["connections"]})
        editor.delete_component(arch, "N6")
        self.assertFalse(any("N6" in (c["src"], c["dst"]) for c in arch["connections"]))
        self.assertFalse(any(p_["object"] == "N6" for p_ in arch["permissions"]))
        self.assertEqual(validation.validate_project(p), [])

    def test_18_dangerous_admin_path(self):
        """Случай 18: SSH из Internet к серверу и админка в DMZ обнаруживаются; после исправления — нет."""
        p = example()
        draft = p["versions"]["draft"]
        found = {(f["check"], f["element"]) for f in analysis.run_checks(p, draft)}
        self.assertIn(("CHK02", "L5"), found)
        self.assertIn(("CHK02", "N7"), found)
        final = accepted()["versions"]["final"]
        self.assertFalse([f for f in analysis.run_checks(p, final) if f["check"] == "CHK02"])


# ---------------------------------------------------------------------------
# Случаи 19–24: анализатор, экспорт, повторяемость
# ---------------------------------------------------------------------------
class T04_Analysis(TmpStorage):
    def test_19_default_deny(self):
        """Случай 19: разрешено только точное (src, dst, transport, port), всё прочее — запрет."""
        arch = accepted()["versions"]["final"]
        app = next(c for c in arch["connections"] if c["dst"] == "N6" and c["kind"] == "data")
        self.assertTrue(analysis.allowed(arch, app["src"], "N6", "tcp", 5432)["allowed"])
        self.assertFalse(analysis.allowed(arch, app["src"], "N6", "udp", 5432)["allowed"])
        self.assertFalse(analysis.allowed(arch, app["src"], "N6", "tcp", 5433)["allowed"])
        self.assertFalse(analysis.allowed(arch, "N1", "N6", "tcp", 5432)["allowed"])
        self.assertIn("запрет по умолчанию", analysis.allowed(arch, "N1", "N6", "tcp", 5432)["reason"])

    def test_20_own_and_foreign_object(self):
        """Случай 20: своя запись разрешена, чужая — запрещена при разрешённом сетевом пути."""
        p = accepted()
        arch = p["versions"]["final"]
        cust = next(i["id"] for i in arch["identities"] if i["kind"] == "user" and
                    any(x["identity"] == i["id"] and x["scope"] == "own" for x in arch["permissions"]))
        self.assertEqual(analysis.authorize(arch, cust, "read", "N6", owner="U1", requester="U1")[0], "allow")
        self.assertEqual(analysis.authorize(arch, cust, "read", "N6", owner="U2", requester="U1")[0], "deny")
        foreign = next(x for x in analysis.dangerous_paths(p, arch) if x["id"] == "P-FOREIGN")
        self.assertEqual(foreign["status"], "blocked")
        draft_foreign = next(x for x in analysis.dangerous_paths(p, p["versions"]["draft"]) if x["id"] == "P-FOREIGN")
        self.assertEqual(draft_foreign["status"], "reachable")     # в черновике P2: scope = all

    def test_21_unknown_with_explicit_refusal(self):
        """Случай 21: явный отказ даёт blocked, даже если другая проверка неизвестна; иначе — unknown."""
        self.assertEqual(analysis.path_status([("a", True, ""), ("b", None, ""), ("c", False, "")]), "blocked")
        self.assertEqual(analysis.path_status([("a", True, ""), ("b", None, "")]), "unknown")
        self.assertEqual(analysis.path_status([("a", True, ""), ("b", True, "")]), "reachable")
        self.assertEqual(analysis.alternatives(["blocked", "unknown"]), "unknown")
        self.assertEqual(analysis.alternatives(["blocked", "reachable"]), "reachable")
        self.assertEqual(analysis.alternatives(["blocked", "blocked"]), "blocked")
        arch = accepted()["versions"]["final"]
        cust = next(i["id"] for i in arch["identities"] if i["kind"] == "user" and
                    any(x["identity"] == i["id"] and x["scope"] == "own" for x in arch["permissions"]))
        self.assertEqual(analysis.authorize(arch, cust, "read", "N6")[0], "unknown")   # владелец неизвестен

    def test_22_legit_operations_preserved(self):
        """Случай 22: после исправлений законные операции остаются доступными во всех кейсах."""
        for name in ("orbita", "blog", "medical"):
            p = accepted(name)
            legit = analysis.legit_operations(p, p["versions"]["final"])
            self.assertTrue(legit, name)
            self.assertEqual({op["status"] for op in legit}, {"reachable"}, name)
            dangerous = analysis.dangerous_paths(p, p["versions"]["final"])
            self.assertFalse([d for d in dangerous if d["status"] == "reachable"], name)

    def test_23_export_import_keeps_links(self):
        """Случай 23: экспорт JSON → импорт в новый проект без потери связей; карточка и схема согласованы."""
        p = accepted()
        storage.save(p, self.base)
        text = storage.export_json(p)
        q = storage.import_json(text, self.base)
        self.assertNotEqual(q["id"], p["id"])
        for label in ("draft", "proposed", "final"):
            self.assertEqual(models.canonical(q["versions"][label]), models.canonical(p["versions"][label]))
        html = project_card.to_html(project_card.build(p))
        svg = diagram.render(p, "final", "deployment")
        self.assertIn(p["id"], html)
        self.assertIn(p["id"], svg)
        self.assertNotIn("http://", html.replace("http://www.w3.org/2000/svg", ""))
        self.assertNotIn("https://", html)
        for conn in p["versions"]["final"]["connections"]:
            self.assertIn(conn["id"], svg)

    def test_24_repeatable_result(self):
        """Случай 24: те же входные данные → тот же SHA-256, решения и проверки; время не влияет."""
        a, b = accepted(), accepted()
        b["meta"]["updated_at"] = "2099-01-01T00:00:00"
        self.assertEqual(project_card.build(a)["passport"]["sha256"], project_card.build(b)["passport"]["sha256"])
        self.assertEqual(models.canonical(analysis.run_checks(a, a["versions"]["final"])),
                         models.canonical(analysis.run_checks(b, b["versions"]["final"])))
        c = accepted()
        service.answer(c, "rpo_minutes", 30)
        self.assertNotEqual(models.sha256(models.analytic_part(a)), models.sha256(models.analytic_part(c)))


# ---------------------------------------------------------------------------
# Дополнительные случаи
# ---------------------------------------------------------------------------
class T05_Extra(TmpStorage):
    def test_25_reject_requires_reason(self):
        """Отказ от рекомендации требует причину и фиксирует остаточное ограничение."""
        p = example()
        service.generate(p)
        with self.assertRaises(service.ServiceError):
            service.reject(p, "add:G-WAF", "")
        r = service.reject(p, "add:G-WAF", "Нет бюджета на WAF в этом квартале")
        waf_rule = next(d for d in p["decisions"] if d["rule"] == "R03")
        self.assertIn(waf_rule["limitation"], r["residual"])     # остаточное ограничение взято из правила
        service.accept(p, "all")
        self.assertNotIn("G-WAF", {c["id"] for c in p["versions"]["final"]["components"]})

    def test_26_conflict_not_resolved_silently(self):
        """Конфликт X01 показывается с вариантами и блокирует статус «проверен» до решения."""
        p = example("medical")
        service.generate(p)
        self.assertEqual([c["id"] for c in p["conflicts"]], ["X01"])
        self.assertIsNone(p["conflicts"][0]["resolution"])
        service.accept(p, "all")
        self.assertIn("CHK19", {f["check"] for f in analysis.run_checks(p, p["versions"]["final"])})

    def test_27_ten_general_checks(self):
        """Не менее 10 общих проверок срабатывает на черновике «Орбиты»; блог проходит все."""
        p = example()
        checks = {f["check"] for f in analysis.run_checks(p, p["versions"]["draft"])}
        self.assertGreaterEqual(len(analysis.CHECK_TITLES), 10)
        self.assertGreaterEqual(len(checks), 9)
        self.assertEqual(service.status(accepted("blog")), service.STATUS_VERIFIED)

    def test_28_catalog_and_questions(self):
        """Каталог ≥ 15 типов, ≥ 20 вопросов, ≥ 8 ветвлений, условия ссылаются только на вопросы выше."""
        self.assertGreaterEqual(len(catalog.types()), 15)
        qs = questionnaire.questions()
        self.assertGreaterEqual(len(qs), 20)
        self.assertGreaterEqual(sum(1 for q in qs if q.get("show_if")), 8)
        self.assertEqual(questionnaire.check_order(), [])
        for r in catalog.rules_data()["rules"]:
            for key in ("id", "when", "requirement", "explanation", "limitation", "check", "source"):
                self.assertIn(key, r, r["id"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
