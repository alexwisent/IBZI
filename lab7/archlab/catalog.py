"""
Каталог типов элементов, учебных областей, вопросов и правил.

Все справочники лежат в data/*.json и читаются отсюда: правила и каталог
можно изучать и менять без переписывания интерфейса и логики.
"""

import json
from functools import lru_cache
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"

# Категории элементов каталога (для проверок по свойствам, а не по именам).
DATA_TYPES = {"database", "backup_storage", "file_storage", "secrets_vault"}
ACTOR_TYPES = {"external_user", "admin_user", "contractor"}
PROVIDER_TYPES = {"payment_gateway", "email_service", "saas_app", "cdn"}


@lru_cache(maxsize=None)
def _load(name):
    with open(DATA / name, encoding="utf-8") as fh:
        return json.load(fh)


def catalog():
    return _load("catalog.json")


def types():
    """Словарь id типа → описание."""
    return {t["id"]: t for t in catalog()["types"]}


def type_info(type_id):
    return types().get(type_id)


def zones():
    return _load("zones.json")


def zone_ids():
    return [z["id"] for z in zones()["zones"]]


def zone_name(zone_id):
    return next((z["name"] for z in zones()["zones"] if z["id"] == zone_id), zone_id)


def subzone_ids():
    internal = next(z for z in zones()["zones"] if z["id"] == "internal")
    return [s["id"] for s in internal["subzones"]]


def questions_data():
    return _load("questions.json")


def rules_data():
    return _load("rules.json")


def rules_version():
    return rules_data()["version"]


def category_labels():
    """Подписи категорий данных (из вариантов вопроса data_categories)."""
    q = next(q for q in questions_data()["questions"] if q["id"] == "data_categories")
    labels = {o["value"]: o["label"] for o in q["options"]}
    labels.update({"content": "Файлы и медиаконтент", "config": "Конфигурация"})
    return labels


SENSITIVE = {"pii", "payment", "medical", "credentials", "secrets"}
