"""
Локальный веб-сервис ArchLab (задание 6.1): стандартный http.server + JSON API.

Интерфейс (web/index.html, app.js) обращается только к API; вся логика
остаётся в модулях archlab. Каждое изменяющее действие загружает проект,
выполняет операцию сервисного слоя, валидирует и атомарно сохраняет.
Ошибочный ввод возвращается с кодом 400 и списком ошибок; файл проекта
при этом не меняется.
"""

import json
import mimetypes
import traceback
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlparse

import copy

from archlab import analysis, catalog, diagram, editor, layout, project_card, questionnaire, service, storage
from archlab.catalog import ROOT
from archlab.models import KIND_NAMES, KINDS, OPERATIONS, SCOPES, TRANSPORTS

WEB = ROOT / "web"


class ApiError(Exception):
    def __init__(self, message, status=400, issues=None):
        super().__init__(message)
        self.status, self.issues = status, issues or []


def _issues(error):
    return list(getattr(error, "issues", []) or [])


# ---------------------------------------------------------------------------
# Обработчики API
# ---------------------------------------------------------------------------
def meta():
    return {"types": list(catalog.types().values()), "zones": catalog.zones(), "geometry": layout.geometry(),
            "categories": {"actor": "Участники", "network": "Сеть", "control": "Средства контроля", "service": "Сервисы", "data": "Данные и хранилища", "monitor": "Наблюдение", "external": "Внешние сервисы"}, "data_categories": catalog.category_labels(), "kinds": KINDS, "kind_names": KIND_NAMES,
            "transports": TRANSPORTS, "operations": OPERATIONS, "scopes": SCOPES,
            "rules": [{k: r.get(k) for k in ("id", "title", "requirement", "explanation", "limitation", "check", "source", "owner", "inputs")}
                      for r in catalog.rules_data()["rules"]],
            "rules_version": catalog.rules_version(), "examples": storage.list_examples(),
            "statuses": [service.STATUS_DRAFT, service.STATUS_UNCLEAR, service.STATUS_VIOLATIONS, service.STATUS_VERIFIED]}


def project_view(project):
    return {"project": project, "status": service.status(project), "progress": questionnaire.progress(project),
            "tasks": questionnaire.tasks(project)}


def edit(project, body):
    """Операция конструктора над draft или final; сохраняется только валидная версия."""
    label = body.get("label", "draft")
    if label not in ("draft", "final"):
        raise ApiError("редактировать можно только draft и final")
    arch = project["versions"].get(label)
    if arch is None:
        raise ApiError(f"версия {label} ещё не создана")
    arch = copy.deepcopy(arch)
    op = body.get("op")
    result = None
    try:
        if op == "add":
            result = editor.add_component(arch, body["type"], body.get("zone"), body.get("subzone"), body.get("name"),
                                          body.get("x"), body.get("y"))
        elif op == "move":
            result = editor.move_component(arch, body["id"], body["x"], body["y"])
        elif op == "delete":
            result = editor.delete_component(arch, body["id"])
        elif op == "update":
            fields = {k: body[k] for k in ("name", "props", "managed_by") if k in body}
            result = editor.update_component(arch, body["id"], **fields)
        elif op == "connect":
            result = editor.connect(arch, body["src"], body["dst"], body.get("protocol", "HTTPS"), body.get("port", 443),
                                    body.get("transport", "tcp"), body.get("purpose", ""), body.get("kind", "service"),
                                    body.get("data"), body.get("tls"), body.get("tls_termination"), body.get("identity"),
                                    body.get("via"))
        elif op == "update_connection":
            conn = next((c for c in arch["connections"] if c["id"] == body["id"]), None)
            if conn is None:
                raise editor.EditError(f"связь {body['id']} не найдена")
            for k in ("protocol", "port", "transport", "purpose", "kind", "data", "tls", "tls_termination", "identity", "via"):
                if k in body:
                    conn[k] = body[k]
            if conn.get("purpose") and not conn.get("basis"):
                conn["basis"] = "manual"
            result = conn
        elif op == "disconnect":
            editor.disconnect(arch, body["id"])
        elif op == "permission":
            perm = {"id": body.get("id") or f"P{len(arch['permissions']) + 1}", "identity": body["identity"],
                    "operation": body["operation"], "object": body["object"], "scope": body["scope"], "note": body.get("note", "")}
            arch["permissions"] = [p for p in arch["permissions"] if p["id"] != perm["id"]] + [perm]
            result = perm
        elif op == "remove_permission":
            arch["permissions"] = [p for p in arch["permissions"] if p["id"] != body["id"]]
        else:
            raise ApiError(f"неизвестная операция «{op}»")
    except (KeyError, TypeError) as error:
        raise ApiError(f"не хватает параметра операции: {error}")
    except editor.EditError as error:
        raise ApiError(str(error))
    service.save_version(project, label, arch)
    hint = None
    if op in ("add", "move"):
        comp = result
        hint = editor.placement_hint(comp["type"], comp["zone"])
    return {"result": result, "hint": hint}


def export_all(project, label):
    """Экспорт 6.5: JSON, SVG трёх представлений и автономная карточка в exports/<id>/."""
    out = storage.EXPORTS / project["id"]
    out.mkdir(parents=True, exist_ok=True)
    (out / f"{project['id']}.json").write_text(storage.export_json(project), encoding="utf-8")
    files = [f"{project['id']}.json"]
    if project["versions"].get(label):
        for view in ("context", "deployment", "dataflow"):
            name = f"{project['id']}_{label}_{view}.svg"
            (out / name).write_text(diagram.render(project, label, view), encoding="utf-8")
            files.append(name)
        name = f"{project['id']}_card.html"
        (out / name).write_text(project_card.to_html(project_card.build(project, label)), encoding="utf-8")
        files.append(name)
    return {"dir": str(out.relative_to(ROOT)), "files": files}


def route(method, path, query, body):
    parts = [unquote(p) for p in path.strip("/").split("/")]
    q = lambda k, d=None: query.get(k, [d])[0]
    if parts[:2] != ["api"] and parts[0] != "api":
        raise ApiError("not found", 404)
    rest = parts[1:]
    if rest == ["meta"] and method == "GET":
        return meta()
    if rest == ["projects"]:
        if method == "GET":
            return {"projects": storage.list_projects()}
        if method == "POST":
            project = service.create_project(body.get("name") or "Новый проект", body.get("example") or None)
            return project_view(project)
    if rest == ["import"] and method == "POST":
        project = storage.import_json(body.get("text", ""))
        return project_view(project)
    if len(rest) >= 2 and rest[0] == "projects":
        pid, action = rest[1], (rest[2] if len(rest) > 2 else "")
        project = storage.load(pid)
        label = q("label") or body.get("label") or "final"
        if action == "" and method == "GET":
            return project_view(project)
        if action == "copy" and method == "POST":
            return project_view(storage.copy_project(pid, body.get("name")))
        if action == "export.json":
            return ("application/json", storage.export_json(project), f"{pid}.json")
        if action == "inputs" and method == "POST":
            service.set_inputs(project, body.get("purpose"), body.get("users"), body.get("assets"), body.get("constraints"))
        elif action == "questionnaire" and method == "GET":
            return questionnaire.overview(project)
        elif action == "answer" and method == "POST":
            result = service.answer(project, body["qid"], body.get("value"), bool(body.get("unknown")))
            storage.save(project)
            return {**project_view(project), "change": result, "questionnaire": questionnaire.overview(project)}
        elif action == "edit" and method == "POST":
            result = edit(project, body)
            storage.save(project)
            return {**project_view(project), **result}
        elif action == "generate" and method == "POST":
            service.generate(project)
            storage.save(project)
            return {**project_view(project), "diff": service.compare(project)}
        elif action == "diff" and method == "GET":
            return {"diff": service.compare(project), "decisions": project["decisions"], "conflicts": project["conflicts"],
                    "rejected": project["review"]["rejected"]}
        elif action == "accept" and method == "POST":
            result = service.accept(project, body.get("ids", "all"))
            storage.save(project)
            return {**project_view(project), "accept": result}
        elif action == "reject" and method == "POST":
            result = service.reject(project, body.get("change_id"), body.get("reason", ""), body.get("residual", ""))
            storage.save(project)
            return {**project_view(project), "reject": result}
        elif action == "resolve" and method == "POST":
            service.resolve_conflict(project, body["conflict"], body["option"])
            service.generate(project)
            storage.save(project)
            return project_view(project)
        elif action == "analysis" and method == "GET":
            return service.analyze(project, label)
        elif action == "details" and method == "GET":
            arch = project["versions"].get(label)
            if arch is None:
                raise ApiError(f"версия {label} ещё не создана")
            try:
                return analysis.details(project, arch, q("id"))
            except KeyError as error:
                raise ApiError(str(error), 404)
        elif action == "diagram.svg" and method == "GET":
            layers = [x for x in (q("layers") or "").split(",") if x] or None
            try:
                return ("image/svg+xml", diagram.render(project, label, q("view", "deployment"), layers), None)
            except KeyError as error:
                raise ApiError(str(error), 404)
        elif action == "card.html" and method == "GET":
            if project["versions"].get(label) is None:
                raise ApiError(f"версия {label} ещё не создана")
            return ("text/html", project_card.to_html(project_card.build(project, label)), None)
        elif action == "card" and method == "GET":
            card = project_card.build(project, label if project["versions"].get(label) else None)
            card.pop("diagrams")
            return card
        elif action == "export" and method == "POST":
            return export_all(project, label)
        else:
            raise ApiError("неизвестный метод API", 404)
        storage.save(project)
        return project_view(project)
    raise ApiError("неизвестный метод API", 404)


# ---------------------------------------------------------------------------
# HTTP
# ---------------------------------------------------------------------------
class Handler(BaseHTTPRequestHandler):
    server_version = "ArchLab/1.0"

    def log_message(self, fmt, *args):  # тихий журнал: только ошибки
        if args and str(args[1]).startswith(("4", "5")):
            super().log_message(fmt, *args)

    def _send(self, status, ctype, payload, filename=None):
        data = payload.encode("utf-8") if isinstance(payload, str) else payload
        self.send_response(status)
        self.send_header("Content-Type", ctype + ("; charset=utf-8" if ctype.startswith(("text", "application/json", "image/svg")) else ""))
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        if filename:
            self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        self.end_headers()
        self.wfile.write(data)

    def _json(self, status, obj):
        self._send(status, "application/json", json.dumps(obj, ensure_ascii=False))

    def _handle(self, method):
        url = urlparse(self.path)
        if not url.path.startswith("/api/"):
            return self._static(url.path)
        body = {}
        if method == "POST":
            raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8")
            if raw:
                try:
                    body = json.loads(raw)
                except ValueError as error:
                    return self._json(400, {"error": f"тело запроса не JSON: {error}"})
        try:
            result = route(method, url.path, parse_qs(url.query), body)
        except ApiError as error:
            return self._json(error.status, {"error": str(error), "issues": error.issues})
        except (service.ServiceError, storage.StorageError, questionnaire.AnswerError) as error:
            return self._json(400, {"error": str(error), "issues": _issues(error)})
        except KeyError as error:
            return self._json(400, {"error": f"не хватает параметра запроса: {error}"})
        except Exception as error:  # непредвиденная ошибка: сервис продолжает работать
            traceback.print_exc()
            return self._json(500, {"error": f"внутренняя ошибка: {error}"})
        if isinstance(result, tuple):
            ctype, payload, filename = result
            return self._send(200, ctype, payload, filename)
        return self._json(200, result)

    def _static(self, path):
        name = "index.html" if path in ("", "/") else path.lstrip("/")
        target = (WEB / name).resolve()
        if WEB.resolve() not in target.parents or not target.is_file():
            return self._send(404, "text/plain", "not found")
        ctype = mimetypes.guess_type(target.name)[0] or "application/octet-stream"
        return self._send(200, ctype, target.read_bytes())

    def do_GET(self):
        self._handle("GET")

    def do_POST(self):
        self._handle("POST")


def make_server(host="127.0.0.1", port=8077):
    return ThreadingHTTPServer((host, port), Handler)
