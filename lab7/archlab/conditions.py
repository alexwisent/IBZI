"""
Условия появления вопросов и применимости правил.

Используется трёхзначная логика:
    True  — условие выполнено;
    False — не выполнено (в том числе вопрос неприменим в текущей ветке);
    None  — неизвестно (ответ «не знаю» или вопрос ещё не отвечен).

Неизвестность НЕ превращается в «безопасное» значение: правило с None
либо применяется как явное допущение, либо не применяется с задачей
уточнения (решает генератор, а не эта функция).

Формат условия (JSON):
    {"q": "id", "eq": значение}            — равенство (строгое по типу);
    {"q": "id", "in": [..]}                — значение из списка;
    {"q": "id", "has": x}                  — список-ответ содержит x;
    {"q": "id", "has_any": [..]}           — содержит хотя бы один из;
    {"q": "id", "answered": true}          — на вопрос ответили (в т. ч. «не знаю»);
    {"fact": "имя"}                        — производный факт из questions.json;
    {"all": [..]}, {"any": [..]}, {"not": {..}}.
"""

# Состояние ответа, которое возвращает функция lookup(qid).
NA = "na"            # вопрос неприменим (скрыт условием) — ответ не используется
PENDING = "pending"  # вопрос показан, но не отвечен
UNKNOWN = "unknown"  # ответ «не знаю»
VALUE = "value"      # есть действующий ответ


def _same(a, b):
    """Строгое равенство: строка "false" не равна логическому False, 1 не равно True."""
    return type(a) is type(b) and a == b


def evaluate(cond, lookup, facts):
    """
    cond   — условие (dict) или None (нет условия → True);
    lookup — функция qid → (состояние, значение);
    facts  — словарь имя → условие для производных фактов.
    """
    if cond is None:
        return True
    if "all" in cond:
        values = [evaluate(c, lookup, facts) for c in cond["all"]]
        if False in values:
            return False
        return None if None in values else True
    if "any" in cond:
        values = [evaluate(c, lookup, facts) for c in cond["any"]]
        if True in values:
            return True
        return None if None in values else False
    if "not" in cond:
        value = evaluate(cond["not"], lookup, facts)
        return None if value is None else not value
    if "fact" in cond:
        return evaluate(facts[cond["fact"]], lookup, facts)

    state, value = lookup(cond["q"])
    if "answered" in cond:
        return (state in (VALUE, UNKNOWN)) == cond["answered"]
    if state == NA:
        return False                      # неприменимый вопрос не может «включить» решение
    if state in (PENDING, UNKNOWN):
        return None
    if "eq" in cond:
        return _same(value, cond["eq"])
    if "in" in cond:
        return any(_same(value, v) for v in cond["in"])
    if "has" in cond:
        return isinstance(value, list) and cond["has"] in value
    if "has_any" in cond:
        return isinstance(value, list) and any(v in value for v in cond["has_any"])
    raise ValueError(f"неизвестный оператор условия: {cond}")


def referenced_questions(cond, facts, acc=None):
    """Множество вопросов, на которые ссылается условие (для проверки порядка вопросов)."""
    acc = set() if acc is None else acc
    if not cond:
        return acc
    for key in ("all", "any"):
        for c in cond.get(key, []):
            referenced_questions(c, facts, acc)
    if "not" in cond:
        referenced_questions(cond["not"], facts, acc)
    if "fact" in cond:
        referenced_questions(facts[cond["fact"]], facts, acc)
    if "q" in cond:
        acc.add(cond["q"])
    return acc


def describe(cond, facts, titles):
    """Человекочитаемое описание условия — для пояснения «почему появился вопрос»."""
    if cond is None:
        return "всегда"
    if "all" in cond:
        return " и ".join(describe(c, facts, titles) for c in cond["all"])
    if "any" in cond:
        return "(" + " или ".join(describe(c, facts, titles) for c in cond["any"]) + ")"
    if "not" in cond:
        return "не " + describe(cond["not"], facts, titles)
    if "fact" in cond:
        return describe(facts[cond["fact"]], facts, titles)
    q = titles.get(cond["q"], cond["q"])
    if "answered" in cond:
        return f"получен ответ «{q}»"
    if "eq" in cond:
        v = cond["eq"]
        v = {True: "да", False: "нет"}.get(v, v) if isinstance(v, bool) else v
        return f"«{q}» = {v}"
    if "in" in cond:
        return f"«{q}» ∈ {{{', '.join(map(str, cond['in']))}}}"
    if "has" in cond:
        return f"«{q}» содержит {cond['has']}"
    if "has_any" in cond:
        return f"«{q}» содержит одно из {{{', '.join(cond['has_any'])}}}"
    return str(cond)
