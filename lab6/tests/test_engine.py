"""
Тесты движка analyse() — случаи 1–6 и 19–24 раздела 6.

Случаи 1–6 используют маленькие синтетические сценарии (support.step/scenario),
чтобы проверять ровно одно правило движка. Случаи 19–24 работают с
учебным набором портала «Орбита» из data/.
"""

import copy
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from programs import engine, pipeline, reporting
from programs.engine import BLOCKED, CONFIRMED, UNKNOWN, analyse
from programs.loader import InputError, load_data, load_json
from tests.support import RecordedTestCase, actor, evidence, scenario, step

DATA, HASHES = load_data()


class EnginePathTests(RecordedTestCase):
    """Случаи 1–6: правила прохождения цепочки шагов."""

    # --- Случай 1: все условия true, возможность есть → confirmed -----------
    def test_01_confirmed_path(self):
        sc = scenario(step("st1", ["browser"], ["E1"]), step("st2", [], ["E2"]))
        res = analyse(actor("browser"), sc, evidence(E1=True, E2=True))
        self.check("подтверждённый путь", "browser; E1=true, E2=true", CONFIRMED, res["status"])

    # --- Случай 2: обязательное условие false → blocked ----------------------
    def test_02_false_condition(self):
        sc = scenario(step("st1", [], ["E1"]), step("st2", [], ["E2"]))
        res = analyse(actor(), sc, evidence(E1=True, E2=False))
        self.check("ложное условие", "E1=true, E2=false", (BLOCKED, "st2"),
                   (res["status"], res["reason"].split()[1]))

    # --- Случай 3: условие null → unknown ------------------------------------
    def test_03_unknown_condition(self):
        sc = scenario(step("st1", [], ["E1"]))
        res = analyse(actor(), sc, evidence(E1=None))
        self.check("неизвестное условие", "E1=null", UNKNOWN, res["status"])

    # --- Случай 4: нет стартовой возможности → blocked -----------------------
    def test_04_missing_start_capability(self):
        sc = scenario(step("st1", ["teacher_account"], ["E1"]))
        res = analyse(actor("browser"), sc, evidence(E1=True))
        self.check("недостаточная стартовая возможность", "участник: browser; шаг требует teacher_account",
                   BLOCKED, res["status"])

    # --- Случай 5: право выдаётся предыдущим шагом → confirmed ---------------
    def test_05_grant_by_previous_step(self):
        sc = scenario(step("st1", ["browser"], ["E1"], grants=["session"]),
                      step("st2", ["session"], ["E2"]))
        res = analyse(actor("browser"), sc, evidence(E1=True, E2=True))
        self.check("выдача права следующим шагом", "st1 выдаёт session, st2 требует session",
                   (CONFIRMED, ["browser", "session"]), (res["status"], res["guaranteed"]))

    # --- Случай 6: неизвестный шаг перед ложным → blocked (задание 2.4) ------
    def test_06_unknown_then_false(self):
        sc = scenario(step("st1", [], ["E1"], grants=["session"]), step("st2", ["session"], ["E2"]))
        res = analyse(actor(), sc, evidence(E1=None, E2=False))
        self.check("неизвестный первый шаг, ложное условие второго", "E1=null, E2=false",
                   (BLOCKED, [UNKNOWN, BLOCKED]), (res["status"], [t["status"] for t in res["trace"]]))


class EngineModelTests(RecordedTestCase):
    """Случаи 19–24 на учебном наборе «Орбита»."""

    # --- Случай 19: отказ питания анализируется без профиля человека ---------
    def test_19_technical_source_without_person(self):
        sc = next(s for s in DATA["scenarios"]["scenarios"] if s["id"] == "S07")
        prof = engine.actor_for(sc, {})
        res = analyse(prof, sc, engine.evidence_index(DATA["evidence"]))
        self.check("технический отказ без человека", "S07, actor_id=null",
                   ("TECHNICAL", [], BLOCKED), (res["actor_id"], prof["capabilities"], res["status"]))

    # --- Случай 20: альтернативный путь не закрывается мерой основного -------
    def test_20_alternative_path(self):
        data = copy.deepcopy(DATA)
        for cond in data["evidence"]["conditions"]:
            if cond["id"] == "E16":          # мобильный API не проверен
                cond["value"] = None
        model = pipeline.build_model(data)
        got = (model["after"]["S02"]["status"], model["after"]["S08"]["status"])
        self.check("альтернативный путь", "C01 закрывает S02; E16 (мобильный API) = null",
                   (BLOCKED, UNKNOWN), got)

    # --- Случай 21: исходные данные не изменяются -----------------------------
    def test_21_inputs_unchanged(self):
        before = copy.deepcopy(DATA)
        pipeline.build_model(DATA)
        sc = DATA["scenarios"]["scenarios"][0]
        prof = DATA["actors"]["actors"][0]
        analyse(prof, sc, engine.evidence_index(DATA["evidence"]), {("st1", "E04"): False})
        self.check("неизменность исходных данных", "build_model + analyse с overrides",
                   True, DATA == before)

    # --- Случай 22: неверный JSON → InputError с именем файла -----------------
    def test_22_invalid_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "evidence.json"
            bad.write_text('{"conditions": [', encoding="utf-8")
            with self.assertRaises(InputError) as ctx:
                load_json(bad)
        self.check("неверный JSON", "evidence.json = '{\"conditions\": ['",
                   (True, "evidence.json"), ("evidence.json" in str(ctx.exception), ctx.exception.file))

    # --- Случай 23: повторный анализ даёт тот же результат --------------------
    def test_23_repeatable(self):
        first = pipeline.build_model(DATA)
        second = pipeline.build_model(DATA)
        keys = ("before", "after", "priorities", "tasks", "conflicts")
        self.check("повторяемость анализа", "два запуска build_model на одних данных",
                   True, all(first[k] == second[k] for k in keys))

    # --- Случай 24: полный экспорт в UTF-8 ------------------------------------
    def test_24_full_export_utf8(self):
        model = pipeline.build_model(DATA)
        with tempfile.TemporaryDirectory() as tmp:
            docs, reps = Path(tmp) / "documents", Path(tmp) / "reports"
            with mock.patch.object(reporting, "DOCUMENTS", docs), mock.patch.object(reporting, "REPORTS", reps):
                paths = reporting.export_all(model, HASHES, "2026-12-01T00:00:00")
            names = sorted(p.name for p in paths)
            texts = [p.read_bytes().decode("utf-8") for p in paths]   # UnicodeDecodeError → тест упадёт
            json_ok = all(isinstance(json.loads(p.read_text(encoding="utf-8")), dict)
                          for p in paths if p.suffix == ".json")
            cyrillic = any("Орбита" in t for t in texts)
        expected = (["actor_model.json", "conflicts.txt", "final_report.txt", "remediation_plan.json",
                     "system_scope.txt", "threat_model.json"], True, True)
        self.check("полный экспорт UTF-8", "export_all во временный каталог",
                   expected, (names, json_ok, cyrillic))


if __name__ == "__main__":
    unittest.main()
