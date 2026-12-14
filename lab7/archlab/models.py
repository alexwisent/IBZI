"""
Единая модель проекта (задания 1.1–1.2).

Один JSON-документ используется опросом, конструктором, генератором,
анализатором и карточкой. Логика не зависит от экранных координат:
координаты лежат отдельно, в arch["layout"].

Структура проекта:
    id, name, revision        — стабильный id и номер ревизии (растёт при каждом изменении);
    purpose, constraints      — назначение и ограничения;
    users, assets             — пользователи и активы (входные данные);
    answers, answer_log       — ответы опроса и журнал изменений;
    versions                  — draft (ручная), proposed (генератор), final (принятая);
    decisions, conflicts      — реестр решений и конфликтов генератора;
    review                    — принятые и отклонённые изменения с причинами;
    meta                      — время создания/изменения (не входит в хеш анализа).

Архитектура (версия):
    components   — {id, type, name, zone, subzone, props, managed_by, origin};
    connections  — {id, src, dst, via, transport, protocol, port, purpose, kind,
                    data, tls, tls_termination, identity, basis};
    flows        — смысловые потоки данных {id, name, data, path, purpose, protection};
    identities   — {id, name, kind, component, mfa, expires};
    permissions  — права на операции и объекты {id, identity, operation, object, scope, note};
    settings     — организационные настройки (MFA, политика исходящих связей…);
    layout       — координаты узлов на холсте конструктора.
"""

import copy
import datetime as dt
import hashlib
import json
import re

SCHEMA = "archlab.project/1"
VERSION_LABELS = ("draft", "proposed", "final")

KINDS = ("user", "service", "data", "admin", "log", "event", "backup", "callback")
KIND_NAMES = {"user": "пользовательская", "service": "служебная", "data": "доступ к данным", "admin": "административная",
              "log": "журнал", "event": "событие", "backup": "копирование", "callback": "обратный вызов"}
TRANSPORTS = ("tcp", "udp")
OPERATIONS = ("read", "write", "read_write", "delete", "admin")
SCOPES = ("own", "role", "all", "app_tables")
IDENTITY_KINDS = ("user", "service", "admin", "contractor")
ASSET_FIELDS = ("owner", "value", "category", "properties", "storage", "readers", "retention", "impact")


def now_iso():
    return dt.datetime.now().isoformat(timespec="seconds")


def slug(text, prefix="PRJ"):
    """Стабильный id из названия: латиница/цифры, остальное — дефисы."""
    translit = str.maketrans("абвгдеёжзийклмнопрстуфхцчшщъыьэюя",
                             "abvgdeejziiklmnoprstufhccss_y_eua")
    base = re.sub(r"[^A-Za-z0-9]+", "-", text.lower().translate(translit)).strip("-").upper()
    return f"{prefix}-{base[:24] or 'NEW'}"


def empty_arch(label="draft"):
    return {"label": label, "based_on": None, "stale": False, "components": [], "connections": [], "flows": [],
            "identities": [], "permissions": [], "settings": [], "layout": {}}


def new_project(name, pid=None, case=""):
    stamp = now_iso()
    return {
        "schema": SCHEMA, "id": pid or slug(name), "name": name, "revision": 1, "case": case,
        "purpose": "", "constraints": [], "users": [], "assets": [],
        "answers": {}, "answer_log": [],
        "versions": {"draft": empty_arch("draft"), "proposed": None, "final": None},
        "decisions": [], "conflicts": [], "conflict_resolutions": {},
        "review": {"accepted": [], "rejected": []},
        "meta": {"created_at": stamp, "updated_at": stamp},
    }


def touch(project):
    """Новая ревизия проекта: номер растёт, время изменения — отдельно от анализа."""
    project["revision"] = int(project.get("revision", 0)) + 1
    project.setdefault("meta", {})["updated_at"] = now_iso()


def canonical(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def sha256(obj):
    return hashlib.sha256(canonical(obj).encode("utf-8")).hexdigest()


def analytic_part(project):
    """Воспроизводимая часть проекта: без времени, журналов UI и номера ревизии."""
    p = copy.deepcopy(project)
    p.pop("meta", None)
    p.pop("revision", None)
    for entry in p.get("answer_log", []):
        entry.pop("at", None)
    for answer in p.get("answers", {}).values():
        answer.pop("at", None)
    return p


def input_hash(project):
    """Хеш входа генератора: ответы, активы и draft (по нему определяется устаревание)."""
    answers = {k: {"value": v.get("value"), "unknown": v.get("unknown", False), "status": v.get("status")}
               for k, v in sorted(project.get("answers", {}).items())}
    draft = copy.deepcopy(project["versions"]["draft"])
    draft.pop("layout", None)
    return sha256({"answers": answers, "assets": project.get("assets", []), "draft": draft,
                   "resolutions": project.get("conflict_resolutions", {})})


def index(items):
    return {item["id"]: item for item in items}


def arch_of(project, label):
    arch = project["versions"].get(label)
    if arch is None:
        raise KeyError(f"версия {label} ещё не создана")
    return arch
