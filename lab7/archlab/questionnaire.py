"""
Раздел 2. Адаптивный опрос.

Вопросы и условия их появления лежат в data/questions.json. Модуль:
    * вычисляет, какие вопросы сейчас применимы (по уже полученным ответам);
    * выбирает следующий вопрос;
    * принимает ответ или «не знаю», проверяя тип;
    * при изменении ответа пересчитывает ветки: ответ на ставший
      неприменимым вопрос помечается inactive и больше не используется
      (нет скрытого использования ответа из прежней ветки);
    * ведёт журнал ответов и причин появления вопросов;
    * формирует задачи уточнения для неизвестных критичных условий.

Ответ в проекте: answers[qid] = {value, unknown, status, seq, at}.
status: active — действует; inactive — вопрос стал неприменим или ответ
требует повторного подтверждения.
"""

from archlab import catalog
from archlab.conditions import NA, PENDING, UNKNOWN, VALUE, describe, evaluate, referenced_questions
from archlab.models import now_iso


class AnswerError(ValueError):
    """Ответ не соответствует типу вопроса (например, строка «false» вместо логического false)."""


def questions():
    return catalog.questions_data()["questions"]


def facts():
    return catalog.questions_data()["facts"]


def question(qid):
    for q in questions():
        if q["id"] == qid:
            return q
    raise KeyError(f"неизвестный вопрос {qid}")


def titles():
    return {q["id"]: q["topic"] for q in questions()}


def affects_map():
    """Перечень решений, на которые влияет вопрос: вычисляется из inputs правил и конфликтов."""
    result = {q["id"]: [] for q in questions()}
    data = catalog.rules_data()
    for rule in data["rules"] + data.get("conflicts", []):
        for qid in rule.get("inputs", []):
            result.setdefault(qid, []).append(rule["id"])
    return result


# ---------------------------------------------------------------------------
# Вычисление состояния опроса
# ---------------------------------------------------------------------------
def evaluate_state(answers):
    """
    Возвращает (visible, lookup):
        visible — словарь qid → True/False (применим ли вопрос сейчас);
        lookup  — функция qid → (состояние, значение) для условий правил.
    Вопросы обходятся по порядку: условие вопроса видит только ответы
    вопросов выше по списку, которые применимы и действуют.
    """
    visible, states = {}, {}

    def lookup(qid):
        return states.get(qid, (NA, None))

    for q in questions():
        shown = evaluate(q.get("show_if"), lookup, facts()) is True
        visible[q["id"]] = shown
        answer = answers.get(q["id"])
        if not shown:
            states[q["id"]] = (NA, None)
        elif answer is None or answer.get("status") != "active":
            states[q["id"]] = (PENDING, None)
        elif answer.get("unknown"):
            states[q["id"]] = (UNKNOWN, None)
        else:
            states[q["id"]] = (VALUE, answer.get("value"))
    return visible, lookup


def lookup_for(project):
    return evaluate_state(project.get("answers", {}))[1]


def status_of(q, answers, visible):
    if not visible[q["id"]]:
        return "hidden"
    a = answers.get(q["id"])
    if a is None:
        return "pending"
    if a.get("status") != "active":
        return "inactive"
    return "unknown" if a.get("unknown") else "answered"


def overview(project):
    """Полное состояние опроса для интерфейса: вопросы, следующий вопрос, журнал, задачи."""
    answers = project.get("answers", {})
    visible, _ = evaluate_state(answers)
    t = titles()
    aff = affects_map()
    items = []
    for q in questions():
        status = status_of(q, answers, visible)
        a = answers.get(q["id"], {})
        items.append({
            "id": q["id"], "topic": q["topic"], "text": q["text"], "type": q["type"],
            "options": q.get("options", []), "required": q.get("required", False),
            "allow_unknown": q.get("allow_unknown", False), "critical": q.get("critical", False),
            "why": q.get("why", ""), "affects": aff.get(q["id"], []),
            "shown_because": describe(q.get("show_if"), facts(), t),
            "visible": visible[q["id"]], "status": status,
            "value": a.get("value"), "unknown": a.get("unknown", False),
        })
    nxt = next_question(project)
    return {"questions": items, "next": nxt, "log": project.get("answer_log", []),
            "tasks": tasks(project), "progress": progress(project)}


def next_question(project):
    """Первый применимый неотвеченный обязательный вопрос, затем необязательный."""
    answers = project.get("answers", {})
    visible, _ = evaluate_state(answers)
    pending = [q for q in questions() if status_of(q, answers, visible) in ("pending", "inactive")]
    for q in pending:
        if q.get("required"):
            return q["id"]
    return pending[0]["id"] if pending else None


def progress(project):
    answers = project.get("answers", {})
    visible, _ = evaluate_state(answers)
    shown = [q for q in questions() if visible[q["id"]]]
    done = [q for q in shown if status_of(q, answers, visible) in ("answered", "unknown")]
    return {"visible": len(shown), "answered": len(done),
            "complete": all(status_of(q, answers, visible) in ("answered", "unknown")
                            for q in shown if q.get("required"))}


# ---------------------------------------------------------------------------
# Приём ответа
# ---------------------------------------------------------------------------
def check_value(q, value):
    """Строгая проверка типа ответа. Возвращает нормализованное значение или AnswerError."""
    kind = q["type"]
    options = [o["value"] for o in q.get("options", [])]
    if kind == "bool":
        if type(value) is not bool:
            raise AnswerError(f"{q['id']}: ожидается логическое значение true/false, получено {value!r}")
    elif kind == "choice":
        if value not in options:
            raise AnswerError(f"{q['id']}: значение {value!r} не входит в варианты {options}")
    elif kind == "multi":
        if type(value) is not list or not value or any(v not in options for v in value):
            raise AnswerError(f"{q['id']}: ожидается непустой список из вариантов {options}")
        value = [o for o in options if o in value]          # порядок вариантов, без дублей
    elif kind == "text":
        if type(value) is not str or not value.strip():
            raise AnswerError(f"{q['id']}: ожидается непустой текст")
        value = value.strip()
    elif kind == "number":
        if type(value) not in (int, float) or value < 0:
            raise AnswerError(f"{q['id']}: ожидается неотрицательное число, получено {value!r}")
    return value


def _log(project, qid, action, value=None, reason=""):
    log = project.setdefault("answer_log", [])
    log.append({"seq": len(log) + 1, "qid": qid, "action": action, "value": value, "reason": reason, "at": now_iso()})


def answer(project, qid, value=None, unknown=False):
    """
    Записывает ответ (или «не знаю») и пересчитывает зависимые вопросы.
    Возвращает сводку изменений: какие вопросы появились и какие ответы
    стали неприменимыми.
    """
    q = question(qid)
    answers = project.setdefault("answers", {})
    visible_before, _ = evaluate_state(answers)
    if not visible_before[qid]:
        raise AnswerError(f"{qid}: вопрос сейчас неприменим (условие появления не выполнено)")
    if unknown:
        if not q.get("allow_unknown"):
            raise AnswerError(f"{qid}: для этого вопроса ответ «не знаю» не предусмотрен")
        value = None
    else:
        value = check_value(q, value)

    old = answers.get(qid)
    action = "set" if old is None else ("changed" if old.get("status") == "active" else "reconfirmed")
    answers[qid] = {"value": value, "unknown": bool(unknown), "status": "active",
                    "seq": len(project.get("answer_log", [])) + 1, "at": now_iso()}
    _log(project, qid, "unknown" if unknown else action, value,
         "ответ «не знаю»" if unknown else ("изменён прежний ответ" if action == "changed" else ""))
    return recompute(project, qid, visible_before)


def recompute(project, changed_qid=None, visible_before=None):
    """
    Пересчёт веток после изменения ответа: ответы на вопросы, ставшие
    неприменимыми, помечаются inactive с записью в журнале. Повторяем,
    пока состояние не стабилизируется (деактивация может скрыть следующие ветки).
    """
    answers = project.setdefault("answers", {})
    if visible_before is None:
        visible_before, _ = evaluate_state(answers)
    deactivated = []
    while True:
        visible, _ = evaluate_state(answers)
        changed = False
        for qid, a in answers.items():
            if a.get("status") == "active" and not visible.get(qid, False):
                a["status"] = "inactive"
                deactivated.append(qid)
                _log(project, qid, "deactivated", a.get("value"),
                     f"вопрос стал неприменим после изменения ответа «{changed_qid}»" if changed_qid else "вопрос неприменим")
                changed = True
        if not changed:
            break
    appeared = [q["id"] for q in questions() if visible[q["id"]] and not visible_before.get(q["id"])]
    for qid in appeared:
        _log(project, qid, "appeared", None,
             "условие появления выполнено: " + describe(question(qid).get("show_if"), facts(), titles()))
    _mark_stale(project)
    return {"appeared": appeared, "deactivated": deactivated, "next": next_question(project)}


def _mark_stale(project):
    """После изменения ответа прежние результаты генерации и карточка помечаются устаревшими."""
    for label in ("proposed", "final"):
        arch = project.get("versions", {}).get(label)
        if arch is not None:
            arch["stale"] = True


# ---------------------------------------------------------------------------
# Задачи уточнения
# ---------------------------------------------------------------------------
def tasks(project):
    """Неизвестные критичные условия → задачи: что выяснить, у кого, почему, что заблокировано."""
    answers = project.get("answers", {})
    visible, _ = evaluate_state(answers)
    aff = affects_map()
    result = []
    for q in questions():
        if not (q.get("critical") and visible[q["id"]]):
            continue
        a = answers.get(q["id"])
        if a and a.get("status") == "active" and a.get("unknown"):
            task = q.get("task", {})
            result.append({"id": f"T-{q['id']}", "question": q["id"], "topic": q["topic"],
                           "what": task.get("what", q["text"]), "who": task.get("who", "владелец проекта"),
                           "why": q.get("why", ""), "blocks": task.get("blocks", ""),
                           "decisions": aff.get(q["id"], [])})
    return result


def check_order():
    """Проверка справочника: условие вопроса ссылается только на вопросы выше по списку."""
    seen, problems = set(), []
    for q in questions():
        for ref in referenced_questions(q.get("show_if"), facts()):
            if ref not in seen:
                problems.append(f"{q['id']} ссылается на {ref}, который стоит ниже или не существует")
        seen.add(q["id"])
    return problems


def answer_label(qid, value, unknown=False):
    """Подпись ответа для объяснений: варианты выводятся названиями."""
    if unknown:
        return "не знаю"
    q = question(qid)
    labels = {o["value"]: o["label"] for o in q.get("options", [])}
    if isinstance(value, bool):
        return "да" if value else "нет"
    if isinstance(value, list):
        return ", ".join(labels.get(v, v) for v in value)
    return labels.get(value, str(value))
