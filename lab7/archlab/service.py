"""
Сервисный слой: сценарии использования, общие для веб-интерфейса,
тестов и генерации отчётов. Каждая изменяющая операция повышает
ревизию проекта и помечает устаревшие результаты.

Путь пользователя (0.3): открыть проект → ввести сведения → ответить на
уточнения → собрать черновую схему → получить предложение → изучить
причины → изменить решение → проверить → экспортировать карточку.
"""

import copy

from archlab import analysis, questionnaire, rules, storage, validation, versions
from archlab.models import input_hash, new_project, touch

STATUS_DRAFT = "черновик"
STATUS_UNCLEAR = "требует уточнения"
STATUS_VIOLATIONS = "есть нарушения"
STATUS_VERIFIED = "проверен по реализованным правилам"


class ServiceError(ValueError):
    def __init__(self, message, issues=None):
        super().__init__(message)
        self.issues = issues or []


# ---------------------------------------------------------------------------
# Проекты
# ---------------------------------------------------------------------------
def create_project(name, example=None, base=None):
    """Новый проект: пустой или из примера data/examples (пример копируется, исходник не меняется)."""
    if example:
        project = copy.deepcopy(storage.load_example(example))
        project["name"] = name or project["name"]
    else:
        project = new_project(name)
    project["id"] = storage.unique_id(project["id"], base)
    touch(project)
    storage.save(project, base)
    return project


def set_inputs(project, purpose=None, users=None, assets=None, constraints=None):
    """Стартовая форма (2.1): частично заполненный проект допустим."""
    if purpose is not None:
        project["purpose"] = purpose
        if purpose.strip():
            questionnaire.answer(project, "purpose", purpose)
    if users is not None:
        project["users"] = users
    if assets is not None:
        project["assets"] = assets
    if constraints is not None:
        project["constraints"] = constraints
    _after_change(project)
    return project


def answer(project, qid, value=None, unknown=False):
    try:
        result = questionnaire.answer(project, qid, value, unknown)
    except questionnaire.AnswerError as error:
        raise ServiceError(str(error)) from None
    _after_change(project)
    return result


def save_version(project, label, arch):
    """Сохранение версии из конструктора (draft или final) после валидации."""
    if label not in ("draft", "final"):
        raise ServiceError("редактировать можно только draft и final")
    candidate = copy.deepcopy(project)
    candidate["versions"][label] = copy.deepcopy(arch)
    candidate["versions"][label]["label"] = label
    issues = validation.validate_project(candidate)
    if issues:
        raise ServiceError(validation.format_issues(issues), issues)
    project["versions"][label] = candidate["versions"][label]
    _after_change(project)
    return project


def _after_change(project):
    touch(project)
    current = input_hash(project)
    for label in ("proposed", "final"):
        arch = project["versions"].get(label)
        if arch is not None:
            arch["stale"] = arch.get("based_on") != current


# ---------------------------------------------------------------------------
# Генерация, сравнение, принятие
# ---------------------------------------------------------------------------
def generate(project):
    result = rules.generate(project)
    project["versions"]["proposed"] = result["arch"]
    project["decisions"] = result["decisions"]
    project["conflicts"] = result["conflicts"]
    touch(project)
    return {"diff": versions.diff(project["versions"]["draft"], result["arch"]),
            "decisions": result["decisions"], "conflicts": result["conflicts"]}


def compare(project):
    proposed = project["versions"].get("proposed")
    if proposed is None:
        raise ServiceError("предложение ещё не сформировано — запустите генерацию")
    return versions.diff(project["versions"]["draft"], proposed)


def accept(project, change_ids="all"):
    proposed = project["versions"].get("proposed")
    if proposed is None:
        raise ServiceError("предложение ещё не сформировано")
    changes = versions.diff(project["versions"]["draft"], proposed)
    rejected = {r["change_id"] for r in project["review"]["rejected"]}
    ids = [c["id"] for c in changes if c["id"] not in rejected] if change_ids == "all" else list(change_ids)
    final, skipped = versions.apply_changes(project["versions"]["draft"], proposed, ids)
    project["versions"]["final"] = final
    project["review"]["accepted"] = ids
    touch(project)
    return {"accepted": ids, "skipped": skipped}


def reject(project, change_id, reason, residual=""):
    """Отказ от рекомендации: причина обязательна, остаточное ограничение берётся из правила."""
    if not (reason or "").strip():
        raise ServiceError("укажите причину отказа от рекомендации")
    change = next((c for c in compare(project) if c["id"] == change_id), None)
    if change is None:
        raise ServiceError(f"изменение {change_id} не найдено")
    if not residual:
        limits = [d["limitation"] for d in project.get("decisions", []) if d["rule"] in change.get("rules", [])]
        residual = "; ".join(limits) or "рекомендация не выполнена: риск, который она закрывала, сохраняется"
    project["review"]["rejected"] = [r for r in project["review"]["rejected"] if r["change_id"] != change_id]
    project["review"]["rejected"].append({"change_id": change_id, "title": change["title"], "reason": reason.strip(),
                                          "residual": residual, "rules": change.get("rules", [])})
    project["review"]["accepted"] = [a for a in project["review"]["accepted"] if a != change_id]
    touch(project)
    return project["review"]["rejected"][-1]


def resolve_conflict(project, conflict_id, option):
    conflict = next((c for c in project.get("conflicts", []) if c["id"] == conflict_id), None)
    if conflict is None or option not in conflict["options"]:
        raise ServiceError("конфликт или вариант решения не найден")
    project.setdefault("conflict_resolutions", {})[conflict_id] = option
    conflict["resolution"] = option
    _after_change(project)
    return conflict


# ---------------------------------------------------------------------------
# Проверки и статус
# ---------------------------------------------------------------------------
def analyze(project, label="final"):
    arch = project["versions"].get(label)
    if arch is None:
        raise ServiceError(f"версия {label} ещё не создана")
    findings = analysis.run_checks(project, arch)
    return {"version": label, "findings": findings, "summary": analysis.summary(findings),
            "legit": analysis.legit_operations(project, arch), "dangerous": analysis.dangerous_paths(project, arch),
            "stale": bool(arch.get("stale"))}


def status(project):
    """Статус карточки (6.4). Неизвестные критичные сведения или ошибки исключают «проверен»."""
    final = project["versions"].get("final")
    if final is None or final.get("stale"):
        return STATUS_DRAFT
    result = analyze(project, "final")
    if result["summary"]["error"]:
        return STATUS_VIOLATIONS
    assumptions = [d for d in project.get("decisions", []) if d["status"] in ("assumption", "unknown")]
    if result["summary"]["unknown"] or questionnaire.tasks(project) or assumptions \
            or any(op["status"] != analysis.REACHABLE for op in result["legit"]) \
            or not questionnaire.progress(project)["complete"]:
        return STATUS_UNCLEAR
    return STATUS_VERIFIED
