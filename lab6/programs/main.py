"""
Задания 5.1–5.3. Главный симулятор ThreatLab.

Запуск из корня проекта (lab6):
    python -m programs.main --mode all

Режимы:
    validate  — загрузка и проверка структуры и ссылок;
    actors    — модель нарушителя (documents/actor_model.json);
    scenarios — анализ исходных путей (без мер);
    controls  — меры, повторный анализ, сравнение S02 (задание 3.3);
    audit     — контрольные дефекты и опыты (reports/audit.txt);
    report    — все документы модели;
    all       — весь конвейер + тесты + аудит + документы.

Коды завершения: 0 — анализ выполнен (unknown — допустимый результат);
                 2 — ошибка входных данных; 3 — ошибка записи.
"""

import argparse
import atexit
import datetime as dt
import sys
import unittest

from programs import audit as audit_mod
from programs import pipeline, reporting
from programs.loader import ROOT, InputError, load_data
from programs.reporting import REPORTS, WriteError
from programs.validation import format_errors, validate_data

EXIT_OK, EXIT_INPUT, EXIT_WRITE = 0, 2, 3
MODES = ("validate", "actors", "scenarios", "controls", "audit", "report", "all")

# Варианты сравнения мер для S02 (задание 3.3).
S02_VARIANTS = [("без мер", []), ("журналирование (C02)", ["C02"]),
                ("проверка владельца (C01)", ["C01"]), ("резервная копия (C03)", ["C03"])]


class EventLog:
    """Журнал событий запуска: этап и результат (время — только в журнале)."""

    def __init__(self):
        self.lines = []

    def add(self, stage, message):
        self.lines.append(f"{dt.datetime.now().isoformat(timespec='seconds')} [{stage}] {message}")

    def save(self):
        try:
            reporting.write_text(REPORTS / "events.log", "\n".join(self.lines) + "\n")
        except WriteError:
            pass  # журнал не должен скрывать основную ошибку


def run_tests():
    """Запускает tests/ программно; возвращает сводку и пишет reports/tests.txt."""
    from tests import support
    suite = unittest.defaultTestLoader.discover(str(ROOT / "tests"), top_level_dir=str(ROOT))
    ids = [t.id() for t in _flatten(suite)]
    result = unittest.TextTestRunner(stream=_Null(), verbosity=0).run(suite)
    outcomes = {i: "OK" for i in ids}
    outcomes.update({t.id(): "FAIL" for t, _ in result.failures})
    outcomes.update({t.id(): "ERROR" for t, _ in result.errors})
    support.write_protocol(outcomes)
    # Протокол уже записан с итогами TestResult (включая ERROR); отключаем
    # повторную запись при выходе, чтобы она не перезаписала его неполной версией.
    atexit.unregister(support._write_on_exit)
    return {"total": result.testsRun, "passed": result.testsRun - len(result.failures) - len(result.errors),
            "failed": len(result.failures), "errors": len(result.errors)}


def _flatten(suite):
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            yield from _flatten(item)
        else:
            yield item


class _Null:
    def write(self, _):
        pass

    def flush(self):
        pass


def _print_statuses(title, results, scenarios):
    print(title)
    for sid in sorted(scenarios):
        r = results[sid]
        print(f"  {sid} {r['status']:<9} — {r['reason']}")


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8")
        except (AttributeError, ValueError):
            pass
    parser = argparse.ArgumentParser(prog="python -m programs.main",
                                     description="ThreatLab: модель угроз и нарушителя портала «Орбита»")
    parser.add_argument("--mode", choices=MODES, default="all", help="режим работы (по умолчанию all)")
    parser.add_argument("--data-dir", default=str(ROOT / "data"), help="каталог входных JSON (для опытов с копиями)")
    args = parser.parse_args(argv)   # неизвестный режим → подсказка argparse и код 2

    log = EventLog()
    generated_at = dt.datetime.now().isoformat(timespec="seconds")
    try:
        # 1. Загрузка.
        data, hashes = load_data(args.data_dir)
        log.add("load", "загружено файлов: " + ", ".join(sorted(hashes)))

        # 2. Валидация: при ошибках успешная модель не создаётся.
        errors = validate_data(data)
        if errors:
            print(format_errors(errors))
            log.add("validate", f"ошибок: {len(errors)} — экспорт модели прерван")
            log.save()
            return EXIT_INPUT
        log.add("validate", "ошибок нет")
        if args.mode == "validate":
            print("Валидация пройдена: ошибок нет.")
            log.save()
            return EXIT_OK

        # 3–6. Анализ → меры → повторный анализ → приоритеты → противоречия.
        model = pipeline.build_model(data)
        scen = model["scenarios"]
        log.add("analyse", f"сценариев: {len(scen)}; до мер: {pipeline.status_counts(model['before'], scen)}")
        log.add("controls", f"применены: {model['effects']['applied']}; не применены: "
                            f"{[i['id'] for i in model['effects']['ignored']]}")
        log.add("analyse", f"после мер: {pipeline.status_counts(model['after'], scen)}")
        log.add("conflicts", "; ".join(model["conflicts"]) or "конфликты не обнаружены")
        comparison = pipeline.compare_controls(data, "S02", S02_VARIANTS)

        if args.mode == "actors":
            am = reporting.build_actor_model(model, hashes, generated_at)
            for p in am["analysis"]["profiles"]:
                print(f"{p['id']:<8} {p['role']:<40} {p['position']:<9} возможности: "
                      + ", ".join(c["id"] for c in p["capabilities"]))
            reporting.write_json(reporting.DOCUMENTS / "actor_model.json", am)
            print("Записано: documents/actor_model.json")
        elif args.mode == "scenarios":
            _print_statuses("Исходные пути (без мер):", model["before"], scen)
            reporting.write_json(reporting.DOCUMENTS / "threat_model.json",
                                 reporting.build_threat_model(model, hashes, generated_at))
            print("Записано: documents/threat_model.json")
        elif args.mode == "controls":
            _print_statuses("До мер:", model["before"], scen)
            _print_statuses("После мер:", model["after"], scen)
            print("Не применены:", ", ".join(f"{i['id']} ({i['reason']})" for i in model["effects"]["ignored"]) or "нет")
            print("Сравнение мер для S02:")
            for row in comparison:
                print(f"  {row['variant']:<28} {row['outcome']}")
            print("Законная функция L01 после мер:", model["after"]["L01"]["status"])
        elif args.mode == "audit":
            audit = {"defects": audit_mod.run_defects(data), "experiments": audit_mod.run_experiments(data)}
            reporting.write_text(REPORTS / "audit.txt", reporting.audit_text(audit))
            log.add("audit", "протокол дефектов и опытов записан")
            print(reporting.audit_text(audit))
        else:   # report / all
            tests = audit = None
            audit = {"defects": audit_mod.run_defects(data), "experiments": audit_mod.run_experiments(data)}
            reporting.write_text(REPORTS / "audit.txt", reporting.audit_text(audit))
            log.add("audit", "протокол дефектов и опытов записан")
            if args.mode == "all":
                tests = run_tests()
                log.add("tests", f"тестов: {tests['total']}, успешно: {tests['passed']}")
            paths = reporting.export_all(model, hashes, generated_at, tests, audit, comparison)
            log.add("export", "записано: " + ", ".join(p.relative_to(ROOT).as_posix() for p in paths))
            counts_b = pipeline.status_counts(model["before"], scen)
            counts_a = pipeline.status_counts(model["after"], scen)
            print(f"Модель {data['system']['id']} v{data['system']['version']}: сценариев {len(scen)}")
            print(f"  до мер:    {counts_b}")
            print(f"  после мер: {counts_a}")
            for p in model["priorities"]:
                print(f"  {p['scenario_id']} {p['status']:<9} {p['action']}")
            if tests:
                print(f"Тесты: {tests['passed']}/{tests['total']} успешно (reports/tests.txt)")
            print("Конфликты:", "; ".join(model["conflicts"]) or "конфликты не обнаружены")
            print("Документы:", ", ".join(p.relative_to(ROOT).as_posix() for p in paths))
        log.save()
        return EXIT_OK
    except InputError as error:
        print(f"Ошибка входных данных: {error}")
        log.add("load", f"ошибка: {error}")
        log.save()
        return EXIT_INPUT
    except WriteError as error:
        print(f"Ошибка записи: {error}")
        log.add("export", f"ошибка записи: {error}")
        log.save()
        return EXIT_WRITE


if __name__ == "__main__":
    sys.exit(main())
