"""
Запуск автотестов с протоколом (задание 7.3): python tests/run_tests.py
Протокол: reports/tests.txt — номер случая, описание, результат, время.
"""

import datetime as dt
import sys
import time
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))


class Recorder(unittest.TextTestResult):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.rows = []

    def startTest(self, test):
        self._t0 = time.perf_counter()
        super().startTest(test)

    def _row(self, test, status, detail=""):
        doc = (test._testMethodDoc or "").strip().splitlines()[0]
        self.rows.append((test._testMethodName, doc, status, (time.perf_counter() - self._t0) * 1000, detail))

    def addSuccess(self, test):
        super().addSuccess(test)
        self._row(test, "OK")

    def addFailure(self, test, err):
        super().addFailure(test, err)
        self._row(test, "FAIL", self._exc_info_to_string(err, test).strip().splitlines()[-1])

    def addError(self, test, err):
        super().addError(test, err)
        self._row(test, "ERROR", self._exc_info_to_string(err, test).strip().splitlines()[-1])


def main():
    suite = unittest.defaultTestLoader.discover(str(HERE), pattern="test_*.py")
    runner = unittest.TextTestRunner(resultclass=Recorder, verbosity=1)
    result = runner.run(suite)
    lines = ["Протокол автоматических тестов ArchLab (задание 7.3)",
             f"Дата запуска: {dt.datetime.now().isoformat(timespec='seconds')}   Python {sys.version.split()[0]}",
             f"Всего: {result.testsRun}; успешно: {sum(1 for r in result.rows if r[2] == 'OK')}; "
             f"ошибок: {len(result.failures) + len(result.errors)}", ""]
    for name, doc, status, ms, detail in sorted(result.rows):
        lines.append(f"[{status:5}] {name:42} {ms:7.1f} мс  {doc}")
        if detail:
            lines.append(f"         {detail}")
    out = HERE.parent / "reports" / "tests.txt"
    out.parent.mkdir(exist_ok=True)
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"Протокол: {out}")
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())
