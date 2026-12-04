"""
Тесты мер защиты apply_controls() — случаи 13–18 и 25 раздела 6.

Меры применяются к копии модели: эффект проверенной профилактической
меры — подмена значения условия на конкретном шаге конкретного сценария.
"""

import unittest

from programs import controls as ctl
from programs import engine, pipeline
from programs.engine import BLOCKED, CONFIRMED, UNKNOWN
from programs.loader import load_data
from tests.support import RecordedTestCase, clone

DATA, _ = load_data()


def _paths(data):
    return {s["id"]: s for s in data["scenarios"]["scenarios"] + data["scenarios"]["legitimate"]}


def _ctrl(data, cid):
    return next(c for c in data["controls"]["controls"] if c["id"] == cid)


def _status_with(data, sid, only):
    """Статус сценария sid, если применены только меры из набора only."""
    paths, ev = _paths(data), engine.evidence_index(data["evidence"])
    actors = {a["id"]: a for a in data["actors"]["actors"]}
    effects = ctl.apply_controls(data["controls"]["controls"], paths, ev, only=set(only))
    res = engine.analyse(engine.actor_for(paths[sid], actors), paths[sid], ev, effects["overrides"].get(sid))
    return res["status"], effects


class ControlTests(RecordedTestCase):

    # --- Случай 13: проверенная профилактическая мера блокирует путь --------
    def test_13_verified_prevent(self):
        status, _ = _status_with(DATA, "S02", ["C01"])
        self.check("проверенная профилактическая мера", "S02 + C01 (verified, E02→false)", BLOCKED, status)

    # --- Случай 14: planned-мера не даёт эффекта -----------------------------
    def test_14_planned_no_effect(self):
        status, effects = _status_with(DATA, "S05", ["C07"])
        ignored = [i["id"] for i in effects["ignored"]]
        self.check("planned-мера без эффекта", "S05 + C07 (planned)", (CONFIRMED, ["C07"]), (status, ignored))

    # --- Случай 15: обнаружение не блокирует ---------------------------------
    def test_15_detect_not_block(self):
        status, effects = _status_with(DATA, "S02", ["C02"])
        label = ctl.outcome_label(status, _paths(DATA)["S02"], effects)
        self.check("обнаружение без блокировки", "S02 + C02 (detect)",
                   (CONFIRMED, "confirmed с обнаружением"), (status, label))

    # --- Случай 16: восстановление не блокирует ------------------------------
    def test_16_recover_not_block(self):
        status, effects = _status_with(DATA, "S04", ["C06"])
        confirmed = effects["recoveries"]["S04"][0]["confirmed"]
        self.check("восстановление без блокировки", "S04 + C06 (recover, E13, E14 = true)",
                   (CONFIRMED, True), (status, confirmed))

    # --- Случай 17: мера другого сценария не влияет --------------------------
    def test_17_other_scenario(self):
        status, effects = _status_with(DATA, "S05", ["C01"])
        self.check("мера другого сценария", "S05 + C01 (мера для S02)",
                   (CONFIRMED, False), (status, "S05" in effects["overrides"]))

    # --- Случай 18: конфликт эффектов → диагностика, эффект не применён ------
    def test_18_conflict(self):
        data = clone(DATA)
        twin = clone(_ctrl(data, "C01"))
        twin["id"], twin["new_value"] = "C99", True
        data["controls"]["controls"].append(twin)
        status, effects = _status_with(data, "S02", ["C01", "C99"])
        has_diag = any("конфликт эффектов" in d for d in effects["diagnostics"])
        self.check("конфликт эффектов", "C01: E02→false и C99: E02→true на S02/st2",
                   (CONFIRMED, True), (status, has_diag))

    # --- Случай 25: законная функция сохраняется после исправления -----------
    def test_25_legitimate_function_preserved(self):
        model = pipeline.build_model(DATA)
        got = (model["after"]["S02"]["status"], model["after"]["L01"]["status"], model["conflicts"])
        self.check("сохранение законной функции", "C01 закрывает S02; L01 — студент читает свою запись",
                   (BLOCKED, CONFIRMED, []), got)

    # --- Итоговая раскладка демонстрационного варианта (раздел «Итоговая демонстрация», п. 3)
    def test_26_demo_counts(self):
        model = pipeline.build_model(DATA)
        ids = model["scenarios"]
        got = (pipeline.status_counts(model["before"], ids), pipeline.status_counts(model["after"], ids))
        self.check("раскладка до/после мер", "учебный набор «Орбита»",
                   ({CONFIRMED: 4, UNKNOWN: 2, BLOCKED: 2}, {CONFIRMED: 1, UNKNOWN: 2, BLOCKED: 5}), got)

    # --- Восстановление без подтверждённого основания ------------------------
    def test_27_recovery_unconfirmed(self):
        data = clone(DATA)
        next(c for c in data["evidence"]["conditions"] if c["id"] == "E14")["value"] = None
        _, effects = _status_with(data, "S04", ["C06"])
        self.check("восстановление без замера времени", "E14 = null, C06 (recover)",
                   False, effects["recoveries"]["S04"][0]["confirmed"])


if __name__ == "__main__":
    unittest.main()
