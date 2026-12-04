"""
Общие средства тестов: фиксация «вход / ожидание / факт» и протокол reports/tests.txt.

Каждый тест вызывает self.check(case, вход, ожидание, факт). Запись
сохраняется в RECORDS; при завершении процесса (atexit) и из главной
программы протокол записывается в reports/tests.txt.
"""

import atexit
import copy
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PROTOCOL = ROOT / "reports" / "tests.txt"

RECORDS = {}   # id теста → запись


class RecordedTestCase(unittest.TestCase):
    """Базовый класс: проверка с записью входа, ожидаемого и фактического результата."""

    def check(self, case, given, expected, actual):
        RECORDS[self.id()] = {"case": case, "input": given, "expected": expected, "actual": actual,
                              "result": "OK" if actual == expected else "FAIL"}
        self.assertEqual(actual, expected)


def protocol_text(outcomes=None):
    """
    Текст протокола. outcomes — словарь id → OK/FAIL/ERROR из TestResult
    (если тесты запускались программно); иначе берётся результат check().
    """
    outcomes = outcomes or {}
    ids = sorted(set(RECORDS) | set(outcomes))
    lines = ["ПРОТОКОЛ АВТОМАТИЧЕСКИХ ТЕСТОВ ThreatLab",
             "Запуск: python -m unittest discover -s tests -v", ""]
    passed = 0
    for number, test_id in enumerate(ids, start=1):
        rec = RECORDS.get(test_id, {})
        result = outcomes.get(test_id, rec.get("result", "ERROR"))
        passed += result == "OK"
        lines += [f"{number:>2}. {test_id.split('.')[-1]}  [{result}]",
                  f"    случай:     {rec.get('case', '—')}",
                  f"    вход:       {rec.get('input', '—')}",
                  f"    ожидание:   {rec.get('expected', '—')}",
                  f"    факт:       {rec.get('actual', '—')}"]
    lines += ["", f"Всего тестов: {len(ids)}; успешно: {passed}; неуспешно: {len(ids) - passed}"]
    return "\n".join(lines) + "\n"


def write_protocol(outcomes=None):
    try:
        PROTOCOL.parent.mkdir(parents=True, exist_ok=True)
        PROTOCOL.write_text(protocol_text(outcomes), encoding="utf-8")
    except OSError:
        pass  # протокол — вспомогательный файл; ошибка записи не должна ронять тесты


@atexit.register
def _write_on_exit():
    if RECORDS:
        write_protocol()


def clone(data):
    """Глубокая копия набора для теста (исходные данные не меняются)."""
    return copy.deepcopy(data)


# ---------------------------------------------------------------------------
# Минимальные синтетические данные для тестов движка
# ---------------------------------------------------------------------------
def actor(*caps):
    return {"id": "T-ACT", "role": "тестовый участник", "capabilities": list(caps)}


def step(step_id, requires=(), conditions=(), grants=()):
    return {"id": step_id, "action": f"действие {step_id}", "requires": list(requires),
            "conditions": list(conditions), "grants": list(grants)}


def scenario(*steps, sid="T01"):
    return {"id": sid, "steps": list(steps)}


def evidence(**values):
    return {cid: {"value": value, "description": cid, "basis": "тест"} for cid, value in values.items()}
