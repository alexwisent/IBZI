"""
Тесты проверки входных данных validate_data() — случаи 7–12 раздела 6.

Каждый тест портит ОДНО поле в копии учебного набора и проверяет, что
валидатор вернул ошибку с нужным файлом, полем и кодом. Исходный набор
при этом не меняется (deepcopy в support.clone).
"""

import unittest

from programs.loader import load_data
from programs.validation import format_errors, validate_data
from tests.support import RecordedTestCase, clone

DATA, _ = load_data()


def _codes(errors):
    """Ошибки в компактном виде (файл, поле, код) — для сравнения с ожиданием."""
    return {(e["file"], e["field"], e["code"]) for e in errors}


def _cond(data, cid):
    return next(c for c in data["evidence"]["conditions"] if c["id"] == cid)


class ValidationTests(RecordedTestCase):

    # --- Базовая проверка: исходный набор корректен -------------------------
    def test_00_clean_data_valid(self):
        self.check("исходный набор без ошибок", "data/*.json", [], validate_data(DATA))

    # --- Случай 7: отсутствует обязательное поле -----------------------------
    def test_07_missing_field(self):
        data = clone(DATA)
        del data["scenarios"]["scenarios"][0]["consequence"]
        got = ("scenarios.json", "consequence", "missing_field") in _codes(validate_data(data))
        self.check("отсутствующее поле", "у S01 удалено consequence", True, got)

    # --- Случай 8: дубликат идентификатора -----------------------------------
    def test_08_duplicate_id(self):
        data = clone(DATA)
        data["actors"]["actors"][1]["id"] = data["actors"]["actors"][0]["id"]
        got = sorted({e["code"] for e in validate_data(data) if e["file"] == "actors.json"})
        self.check("дубликат id", "второй профиль получил id первого", True, "duplicate_id" in got)

    # --- Случай 9: ссылка на отсутствующий актив -----------------------------
    def test_09_missing_asset(self):
        data = clone(DATA)
        data["scenarios"]["scenarios"][1]["asset_id"] = "A99"
        got = ("scenarios.json", "asset_id", "bad_reference") in _codes(validate_data(data))
        self.check("отсутствующий актив", "S02.asset_id = A99", True, got)

    # --- Случай 10: шаг ссылается на неизвестное условие ---------------------
    def test_10_unknown_condition(self):
        data = clone(DATA)
        data["scenarios"]["scenarios"][1]["steps"][0]["conditions"].append("E99")
        errors = validate_data(data)
        got = any(e["code"] == "bad_reference" and "E99" in e["message"] for e in errors)
        self.check("неизвестное условие", "в S02/st1 добавлено условие E99", True, got)

    # --- Случай 11: строка "false" вместо логического false ------------------
    def test_11_string_instead_of_bool(self):
        data = clone(DATA)
        _cond(data, "E12")["value"] = "false"
        got = ("evidence.json", "value", "wrong_type") in _codes(validate_data(data))
        self.check("строка вместо bool", 'E12.value = "false"', True, got)

    # --- Случай 11б: 0/1 тоже не считаются bool ------------------------------
    def test_11b_int_instead_of_bool(self):
        data = clone(DATA)
        _cond(data, "E12")["value"] = 0
        got = ("evidence.json", "value", "wrong_type") in _codes(validate_data(data))
        self.check("число вместо bool", "E12.value = 0", True, got)

    # --- Случай 12: факт без основания --------------------------------------
    def test_12_empty_basis(self):
        data = clone(DATA)
        _cond(data, "E01")["basis"] = "  "
        got = ("evidence.json", "basis", "empty_basis") in _codes(validate_data(data))
        self.check("пустое основание факта", "E01.basis = пробелы", True, got)

    # --- Формат сообщения: заголовок и имя файла -----------------------------
    def test_12b_error_text_format(self):
        data = clone(DATA)
        _cond(data, "E01")["basis"] = ""
        text = format_errors(validate_data(data))
        self.check("текст ошибок валидации", "E01.basis пустое",
                   (True, True), (text.startswith("Ошибки валидации:"), "[evidence.json] E01.basis" in text))


if __name__ == "__main__":
    unittest.main()
