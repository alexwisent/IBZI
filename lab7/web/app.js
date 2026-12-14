/* ArchLab — клиент. Вся логика (опрос, правила, проверки) выполняется на сервере;
   здесь только отображение и отправка действий пользователя в JSON API. */
"use strict";

const S = { meta: null, project: null, status: "", label: "draft", sel: null, connectFrom: null, connectMode: false };
const $ = (id) => document.getElementById(id);
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const NS = "http://www.w3.org/2000/svg";
const KIND_COLOR = { user: "#1f5fbf", service: "#4a4a4a", data: "#222", admin: "#c0392b", log: "#2e7d32", event: "#6a1b9a", backup: "#e67e22", callback: "#00796b" };
const KIND_DASH = { user: "", service: "", data: "10 3", admin: "8 4", log: "2 4", event: "2 4", backup: "12 4 2 4", callback: "6 3" };
const LAYER_OF = { user: "net", service: "net", data: "net", callback: "net", admin: "admin", log: "mon", event: "mon", backup: "mon" };
const CAT_FILL = { actor: "#fff8e1", network: "#eceff1", control: "#fde0dc", service: "#e3f2fd", data: "#e8f5e9", monitor: "#f3e5f5", external: "#fffde7" };

function toast(msg, err) {
  const t = $("toast"); t.textContent = msg; t.className = "toast" + (err ? " err" : "");
  clearTimeout(toast.timer); toast.timer = setTimeout(() => t.classList.add("hidden"), err ? 9000 : 3500);
}

async function api(method, path, body) {
  const res = await fetch("/api/" + path, { method, headers: { "Content-Type": "application/json" }, body: body ? JSON.stringify(body) : undefined });
  const type = res.headers.get("Content-Type") || "";
  const data = type.includes("json") ? await res.json() : await res.text();
  if (!res.ok) {
    const issues = (data.issues || []).map((i) => `• [${i.section}] ${i.object_id}.${i.field || "-"}: ${i.message}`).join("\n");
    const msg = data.error || res.statusText;
    const e = new Error(msg.includes("\n") || !issues ? msg : msg + "\n" + issues);
    e.data = data; throw e;
  }
  return data;
}
const pid = () => S.project && S.project.id;
const typeInfo = (id) => S.meta.types.find((t) => t.id === id) || { name: id, icon: "?", category: "service", allowed_zones: [] };
const zoneName = (id) => (S.meta.zones.zones.find((z) => z.id === id) || { name: id }).name;

function setProject(view) {
  S.project = view.project; S.status = view.status;
  const p = S.project, cls = view.status.split(" ")[0];
  const stale = ["proposed", "final"].filter((l) => p.versions[l] && p.versions[l].stale);
  $("project-badge").innerHTML = `<b>${esc(p.name)}</b> · ${esc(p.id)} · ревизия ${p.revision} · ` +
    `<span class="status-pill s-${esc(cls)}">${esc(view.status)}</span>` +
    (stale.length ? ` · <span class="stale">устарело: ${stale.join(", ")}</span>` : "");
}

// ---------------------------------------------------------------- вкладки
document.querySelectorAll("#tabs button").forEach((b) => b.addEventListener("click", () => openTab(b.dataset.tab)));
function openTab(name) {
  if (name !== "projects" && !S.project) { toast("Сначала откройте или создайте проект", true); return; }
  document.querySelectorAll("#tabs button").forEach((b) => b.classList.toggle("active", b.dataset.tab === name));
  document.querySelectorAll(".tab").forEach((t) => t.classList.toggle("active", t.id === "tab-" + name));
  ({ projects: loadProjects, input: renderInput, editor: renderEditor, proposal: renderProposal, scheme: renderScheme,
     checks: runChecks, card: () => {} })[name]();
}

// ---------------------------------------------------------------- 1. проекты
async function loadProjects() {
  const data = await api("GET", "projects");
  $("projects-table").innerHTML = "<tr><th>id</th><th>Название</th><th>Ревизия</th><th>Изменён</th><th></th></tr>" +
    data.projects.map((p) => `<tr><td>${esc(p.id)}</td><td>${esc(p.name)}</td><td>${p.revision ?? "—"}</td><td class="muted">${esc(p.updated_at || "")}</td>
      <td><button data-open="${esc(p.id)}">Открыть</button> <button data-copy="${esc(p.id)}">Копия</button></td></tr>`).join("");
  $("projects-table").querySelectorAll("[data-open]").forEach((b) => b.onclick = () => openProject(b.dataset.open));
  $("projects-table").querySelectorAll("[data-copy]").forEach((b) => b.onclick = async () => {
    try { setProject(await api("POST", `projects/${b.dataset.copy}/copy`, {})); toast("Создана копия " + S.project.id); loadProjects(); }
    catch (e) { toast(e.message, true); }
  });
}
async function openProject(id) {
  try { setProject(await api("GET", "projects/" + encodeURIComponent(id))); toast("Открыт проект " + id); openTab("input"); }
  catch (e) { toast(e.message, true); }
}
$("btn-create").onclick = async () => {
  try {
    setProject(await api("POST", "projects", { name: $("new-name").value.trim(), example: $("new-example").value }));
    toast("Проект создан: " + S.project.id); openTab("input");
  } catch (e) { toast(e.message, true); }
};
$("import-file").onchange = async (ev) => { const f = ev.target.files[0]; if (f) $("import-text").value = await f.text(); };
$("btn-import").onclick = async () => {
  $("import-errors").textContent = "";
  try { setProject(await api("POST", "import", { text: $("import-text").value })); toast("Импортирован проект " + S.project.id); loadProjects(); }
  catch (e) { $("import-errors").textContent = e.message; toast("Импорт отклонён, сохранённые проекты не изменены", true); }
};

// ---------------------------------------------------------------- 2. ввод и опрос
async function renderInput() {
  const p = S.project;
  $("in-purpose").value = p.purpose || "";
  $("in-constraints").value = (p.constraints || []).join("\n");
  $("in-users").value = JSON.stringify(p.users || [], null, 1);
  $("in-assets").value = JSON.stringify(p.assets || [], null, 1);
  const q = await api("GET", `projects/${pid()}/questionnaire`);
  renderQuestionnaire(q);
}
$("btn-inputs").onclick = async () => {
  $("inputs-errors").textContent = "";
  try {
    const body = { purpose: $("in-purpose").value, constraints: $("in-constraints").value.split("\n").map((s) => s.trim()).filter(Boolean),
                   users: JSON.parse($("in-users").value || "[]"), assets: JSON.parse($("in-assets").value || "[]") };
    setProject(await api("POST", `projects/${pid()}/inputs`, body)); toast("Сведения сохранены"); renderInput();
  } catch (e) { $("inputs-errors").textContent = e.message; }
};
$("q-show-hidden").onchange = renderInput;

function answerWidget(q, prefix) {
  const name = prefix + q.id;
  if (q.type === "bool") return `<label class="inline"><input type="radio" name="${name}" value="true" ${q.value === true ? "checked" : ""}> да</label>
    <label class="inline"><input type="radio" name="${name}" value="false" ${q.value === false ? "checked" : ""}> нет</label>`;
  if (q.type === "choice") return q.options.map((o) => `<label><input type="radio" name="${name}" value="${esc(o.value)}" ${q.value === o.value ? "checked" : ""}> ${esc(o.label)}</label>`).join("");
  if (q.type === "multi") return q.options.map((o) => `<label><input type="checkbox" name="${name}" value="${esc(o.value)}" ${(q.value || []).includes(o.value) ? "checked" : ""}> ${esc(o.label)}</label>`).join("");
  if (q.type === "number") return `<input type="number" min="0" name="${name}" value="${q.value ?? ""}">`;
  return `<textarea name="${name}" rows="2">${esc(q.value ?? "")}</textarea>`;
}
function readWidget(q, prefix, root) {
  const name = prefix + q.id, els = [...root.querySelectorAll(`[name="${name}"]`)];
  if (q.type === "bool") { const c = els.find((e) => e.checked); if (!c) throw new Error("выберите да или нет"); return c.value === "true"; }
  if (q.type === "choice") { const c = els.find((e) => e.checked); if (!c) throw new Error("выберите вариант"); return c.value; }
  if (q.type === "multi") return els.filter((e) => e.checked).map((e) => e.value);
  if (q.type === "number") { if (els[0].value === "") throw new Error("введите число"); return Number(els[0].value); }
  return els[0].value;
}
function questionBlock(q, prefix) {
  return `<div><b>${esc(q.text)}</b> ${q.critical ? '<span class="crit">критичный</span>' : ""} ${q.required ? "" : '<span class="muted">(необязательный)</span>'}
    <div class="ans">${answerWidget(q, prefix)}</div>
    <button class="primary" data-answer="${q.id}" data-prefix="${prefix}">Ответить</button>
    ${q.allow_unknown ? `<button data-unknown="${q.id}">Не знаю</button>` : ""}
    <div class="why">Зачем: ${esc(q.why)}<br>Почему появился: ${esc(q.shown_because)}<br>Влияет на решения: ${esc(q.affects.join(", ") || "—")}</div></div>`;
}
function renderQuestionnaire(q) {
  S.q = q;
  $("q-progress").textContent = `отвечено ${q.progress.answered} из ${q.progress.visible} применимых` + (q.progress.complete ? " · обязательные закрыты" : "");
  const next = q.questions.find((x) => x.id === q.next);
  $("q-next").innerHTML = next ? `<div class="muted">Следующий вопрос · ${esc(next.topic)} · ${esc(next.id)}</div>` + questionBlock(next, "n_")
                               : "<b>Все применимые вопросы отвечены.</b> Можно изменить любой ответ ниже — зависимые ветки пересчитаются.";
  const showHidden = $("q-show-hidden").checked;
  $("q-list").innerHTML = q.questions.filter((x) => x.visible || showHidden).map((x) =>
    `<details class="q ${x.visible ? "" : "hidden-branch"}"><summary>${esc(x.id)} — ${esc(x.topic)}
      <span class="st st-${x.status}">${{ answered: "отвечен", pending: "ждёт ответа", unknown: "не знаю", inactive: "неактивен", hidden: "скрыт" }[x.status]}</span>
      ${x.critical ? '<span class="crit">крит.</span>' : ""} ${x.status === "answered" ? `<span class="muted">${esc(fmtValue(x))}</span>` : ""}</summary>
      ${x.visible ? questionBlock(x, "l_") : `<p class="muted">Скрыт: ${esc(x.shown_because)}</p>`}</details>`).join("");
  $("tasks").innerHTML = q.tasks.length ? q.tasks.map((t) => `<div class="task"><b>${esc(t.id)}</b>: ${esc(t.what)}<br>У кого: ${esc(t.who)}<br>
    Почему важно: ${esc(t.why)}<br>Заблокировано: ${esc(t.blocks)} (${esc(t.decisions.join(", "))})</div>`).join("") : '<p class="muted">Открытых задач нет.</p>';
  $("answer-log").innerHTML = q.log.slice().reverse().map((e) => `<div>#${e.seq} ${esc(e.action)} <b>${esc(e.qid)}</b> = ${esc(JSON.stringify(e.value))} ${e.reason ? "— " + esc(e.reason) : ""}</div>`).join("");
  document.querySelectorAll("[data-answer]").forEach((b) => b.onclick = () => {
    const qq = q.questions.find((x) => x.id === b.dataset.answer);
    try { sendAnswer(qq.id, readWidget(qq, b.dataset.prefix, b.parentElement), false); } catch (e) { toast(e.message, true); }
  });
  document.querySelectorAll("[data-unknown]").forEach((b) => b.onclick = () => sendAnswer(b.dataset.unknown, null, true));
}
function fmtValue(x) {
  const label = (v) => (x.options.find((o) => o.value === v) || { label: v }).label;
  if (x.type === "bool") return x.value ? "да" : "нет";
  if (Array.isArray(x.value)) return x.value.map(label).join(", ");
  return String(label(x.value)).slice(0, 60);
}
async function sendAnswer(qid, value, unknown) {
  try {
    const r = await api("POST", `projects/${pid()}/answer`, { qid, value, unknown });
    setProject(r); renderQuestionnaire(r.questionnaire);
    const c = r.change, box = $("q-change");
    box.classList.remove("hidden");
    box.innerHTML = `Ответ <b>${esc(qid)}</b> записан. ` + (c.appeared.length ? `Появились вопросы: <b>${esc(c.appeared.join(", "))}</b>. ` : "") +
      (c.deactivated.length ? `Стали неприменимы (ответы помечены неактивными): <b>${esc(c.deactivated.join(", "))}</b>. ` : "") +
      (S.project.versions.proposed ? "Предложение и итоговая версия помечены устаревшими — сформируйте предложение заново." : "");
  } catch (e) { toast(e.message, true); }
}

// ---------------------------------------------------------------- 3. конструктор
$("ed-label").onchange = () => { S.label = $("ed-label").value; S.sel = null; renderEditor(); };
document.querySelectorAll(".layer").forEach((c) => c.onchange = drawCanvas);
$("btn-connect-mode").onclick = () => {
  S.connectMode = !S.connectMode; S.connectFrom = null;
  $("btn-connect-mode").classList.toggle("active-mode", S.connectMode);
  $("ed-status").textContent = S.connectMode ? "Режим связи: щёлкните отправителя, затем получателя" : "";
};

function renderEditor() {
  S.label = $("ed-label").value;
  const cats = S.meta.categories;
  const groups = {};
  S.meta.types.forEach((t) => (groups[t.category] = groups[t.category] || []).push(t));
  $("palette").innerHTML = "<b>Палитра каталога</b>" + Object.keys(groups).map((c) => `<div class="cat">${esc(cats[c] || c)}</div>` +
    groups[c].map((t) => `<div class="ptype" draggable="true" data-type="${t.id}" title="${esc(t.function)}">${esc(t.icon)} ${esc(t.name)}</div>`).join("")).join("");
  $("palette").querySelectorAll(".ptype").forEach((el) => {
    el.ondragstart = (ev) => ev.dataTransfer.setData("text/plain", el.dataset.type);
    el.onclick = () => showTypeInfo(el.dataset.type);
  });
  drawCanvas();
  if (!S.sel) showArchSummary();
}
function arch() { return S.project.versions[S.label]; }
function svgEl(tag, attrs, parent) {
  const e = document.createElementNS(NS, tag);
  for (const k in attrs) e.setAttribute(k, attrs[k]);
  if (parent) parent.appendChild(e);
  return e;
}
function svgPoint(svg, ev) {
  const pt = svg.createSVGPoint(); pt.x = ev.clientX; pt.y = ev.clientY;
  return pt.matrixTransform(svg.getScreenCTM().inverse());
}
function drawCanvas() {
  const svg = $("canvas"), g = S.meta.geometry, a = arch();
  svg.innerHTML = "";
  svg.setAttribute("viewBox", `0 0 ${g.width} ${g.height}`); svg.setAttribute("width", "100%"); svg.style.minWidth = "900px";
  if (!a) { svgEl("text", { x: 40, y: 60, "font-size": 16 }, svg).textContent = `Версия ${S.label} ещё не создана (примите предложение на вкладке 4).`; return; }
  const defs = svgEl("defs", {}, svg);
  Object.entries(KIND_COLOR).forEach(([k, c]) => {
    const m = svgEl("marker", { id: "m-" + k, viewBox: "0 0 10 10", refX: 9, refY: 5, markerWidth: 7, markerHeight: 7, orient: "auto-start-reverse" }, defs);
    svgEl("path", { d: "M0,0 L10,5 L0,10 z", fill: c }, m);
  });
  S.meta.zones.zones.forEach((z) => {
    const [x1, x2] = g.columns[z.id];
    svgEl("rect", { x: x1, y: 4, width: x2 - x1, height: g.height - 8, fill: { internet: "#fafafa", dmz: "#fffbe6", internal: "#f1f8f4" }[z.id] || "#fff3f0",
      stroke: "#90a4ae", "stroke-dasharray": z.kind === "control" ? "6 4" : "" }, svg);
    svgEl("text", { x: (x1 + x2) / 2, y: 24, "text-anchor": "middle", "font-size": 13, "font-weight": "bold" }, svg).textContent = z.name;
    (z.subzones || []).forEach((s) => {
      const [y1, y2] = g.bands[s.id];
      svgEl("rect", { x: x1 + 6, y: y1 + 20, width: x2 - x1 - 12, height: y2 - y1 - 22, fill: "none", stroke: "#a5d6a7", "stroke-dasharray": "4 3" }, svg);
      svgEl("text", { x: x1 + 14, y: y1 + 34, "font-size": 11, fill: "#2e7d32" }, svg).textContent = s.name;
    });
  });
  const layers = new Set([...document.querySelectorAll(".layer")].filter((c) => c.checked).map((c) => c.value));
  const pos = a.layout || {};
  const W = g.node_w, H = g.node_h;
  const edge = (p, q) => {
    const dx = q.x - p.x, dy = q.y - p.y; if (!dx && !dy) return p;
    const s = Math.min(dx ? W / 2 / Math.abs(dx) : Infinity, dy ? H / 2 / Math.abs(dy) : Infinity);
    return { x: p.x + dx * s, y: p.y + dy * s };
  };
  const centers = {};
  a.connections.forEach((c) => {
    if (!layers.has(LAYER_OF[c.kind]) || !pos[c.src] || !pos[c.dst]) return;
    const chain = [c.src, ...(c.via || []).filter((v) => pos[v]), c.dst].map((id) => pos[id]);
    const pts = [edge(chain[0], chain[1]), ...chain.slice(1, -1), edge(chain[chain.length - 1], chain[chain.length - 2])];
    const d = pts.map((p, i) => (i ? "L" : "M") + p.x.toFixed(0) + "," + p.y.toFixed(0)).join(" ");
    const path = svgEl("path", { d, fill: "none", stroke: KIND_COLOR[c.kind], "stroke-width": 2, "stroke-dasharray": KIND_DASH[c.kind],
      "marker-end": `url(#m-${c.kind})`, class: "conn" + (S.sel && S.sel.id === c.id ? " sel" : ""), "data-id": c.id }, svg);
    svgEl("title", {}, path).textContent = `${c.id}: ${c.protocol} ${c.transport}/${c.port} — ${c.purpose || "назначение не указано"}`;
    const a2 = pts[pts.length - 2], b2 = pts[pts.length - 1];
    const mid = { x: (a2.x + b2.x) / 2, y: (a2.y + b2.y) / 2 }; centers[c.id] = mid;
    const label = `${c.id} ${c.port}${c.tls === true ? " TLS" : c.tls === false ? " без TLS" : " TLS?"}`;
    svgEl("rect", { x: mid.x - label.length * 3.1, y: mid.y - 9, width: label.length * 6.2, height: 13, fill: c.tls === true ? "#fff" : "#ffebee", opacity: .9 }, svg);
    svgEl("text", { x: mid.x, y: mid.y + 1, "text-anchor": "middle", "font-size": 10, fill: KIND_COLOR[c.kind] }, svg).textContent = label;
    path.onclick = (ev) => { ev.stopPropagation(); selectConn(c.id); };
  });
  if (layers.has("flows")) {
    (a.flows || []).forEach((f, fi) => {
      f.path.forEach((cid, i) => {
        const m = centers[cid]; if (!m) return;
        svgEl("circle", { cx: m.x, cy: m.y - 16, r: 10, fill: ["#7b1fa2", "#00838f", "#ef6c00"][fi % 3] }, svg);
        svgEl("text", { x: m.x, y: m.y - 12, "text-anchor": "middle", "font-size": 11, fill: "#fff", "font-weight": "bold" }, svg).textContent = i + 1;
      });
      svgEl("text", { x: 20, y: g.height - 12 - fi * 16, "font-size": 12, fill: ["#7b1fa2", "#00838f", "#ef6c00"][fi % 3] }, svg)
        .textContent = `Поток ${f.id}: ${f.name} — ${f.path.length} соединения (${f.path.join(" → ")})`;
    });
  }
  a.components.forEach((c) => {
    const p = pos[c.id]; if (!p) return;
    const info = typeInfo(c.type);
    const grp = svgEl("g", { class: "node" + (S.sel && S.sel.id === c.id ? " sel" : ""), "data-id": c.id, transform: `translate(${p.x},${p.y})` }, svg);
    const bad = !info.allowed_zones.includes(c.zone);
    svgEl("rect", { x: -W / 2, y: -H / 2, width: W, height: H, rx: 7, fill: CAT_FILL[info.category] || "#fff",
      stroke: bad ? "#c62828" : "#37474f", "stroke-width": bad ? 2.5 : 1.4, "stroke-dasharray": c.managed_by === "provider" ? "5 3" : "" }, grp);
    svgEl("text", { y: -3, "text-anchor": "middle", "font-size": 12, "font-weight": 600 }, grp).textContent = `${info.icon} ${c.name.slice(0, 20)}`;
    svgEl("text", { y: 13, "text-anchor": "middle", "font-size": 10, fill: bad ? "#c62828" : "#546e7a" }, grp).textContent = c.id + (bad ? " · ⚠ размещение" : " · " + info.name.slice(0, 18));
    if (S.connectFrom === c.id) svgEl("rect", { x: -W / 2 - 4, y: -H / 2 - 4, width: W + 8, height: H + 8, rx: 9, fill: "none", stroke: "#ff6f00", "stroke-width": 2, "stroke-dasharray": "4 2" }, grp);
    nodeDrag(grp, c);
  });
  svg.ondragover = (ev) => ev.preventDefault();
  svg.ondrop = async (ev) => {
    ev.preventDefault();
    const type = ev.dataTransfer.getData("text/plain"); if (!type) return;
    const p = svgPoint(svg, ev);
    await edit({ op: "add", type, x: Math.round(p.x), y: Math.round(p.y) });
  };
  svg.onclick = () => { if (!S.connectMode) { S.sel = null; drawCanvas(); showArchSummary(); } };
}
function nodeDrag(grp, c) {
  let start = null, moved = false;
  grp.addEventListener("mousedown", (ev) => {
    ev.stopPropagation();
    if (S.connectMode) return;
    start = svgPoint($("canvas"), ev); moved = false;
    const base = { ...arch().layout[c.id] };
    const onMove = (e) => {
      const p = svgPoint($("canvas"), e);
      if (Math.abs(p.x - start.x) + Math.abs(p.y - start.y) > 3) moved = true;
      grp.setAttribute("transform", `translate(${base.x + p.x - start.x},${base.y + p.y - start.y})`);
    };
    const onUp = async (e) => {
      window.removeEventListener("mousemove", onMove); window.removeEventListener("mouseup", onUp);
      if (!moved) return;
      const p = svgPoint($("canvas"), e);
      await edit({ op: "move", id: c.id, x: Math.round(base.x + p.x - start.x), y: Math.round(base.y + p.y - start.y) });
    };
    window.addEventListener("mousemove", onMove); window.addEventListener("mouseup", onUp);
  });
  grp.addEventListener("click", (ev) => {
    ev.stopPropagation();
    if (S.connectMode) {
      if (!S.connectFrom) { S.connectFrom = c.id; $("ed-status").textContent = `Отправитель ${c.id}; выберите получателя`; drawCanvas(); }
      else if (S.connectFrom !== c.id) { showConnForm({ src: S.connectFrom, dst: c.id }); S.connectFrom = null; drawCanvas(); }
      return;
    }
    S.sel = { kind: "node", id: c.id }; drawCanvas(); showNode(c.id);
  });
}
async function edit(body, keepSel) {
  try {
    const r = await api("POST", `projects/${pid()}/edit`, { label: S.label, ...body });
    setProject(r);
    if (r.hint && r.hint.problem) toast("⚠ " + r.hint.problem, true);
    else if (body.op === "add" || body.op === "move") toast(`${body.op === "add" ? "Добавлен" : "Перенесён"} узел; версия ${S.label} сохранена (ревизия ${r.project.revision})`);
    else toast(`Версия ${S.label} сохранена (ревизия ${r.project.revision})`);
    if (body.op === "add") S.sel = { kind: "node", id: r.result.id };
    if (body.op === "delete" || body.op === "disconnect") S.sel = null;
    drawCanvas();
    if (S.sel && S.sel.kind === "node") showNode(S.sel.id); else if (S.sel && S.sel.kind === "conn") selectConn(S.sel.id); else showArchSummary();
    return r;
  } catch (e) { toast(e.message, true); drawCanvas(); }
}
function showTypeInfo(typeId) {
  const t = typeInfo(typeId);
  $("props").innerHTML = `<h3>${esc(t.icon)} ${esc(t.name)}</h3><dl><dt>Назначение</dt><dd>${esc(t.function)}</dd><dt>Принцип / теория</dt><dd>${esc(t.theory)}</dd>
    <dt>Когда нужен</dt><dd>${esc(t.needed_when)}</dd><dt>Ограничения</dt><dd>${esc(t.limitations)}</dd><dt>Где размещать</dt><dd>${esc(t.placement_advice)}</dd>
    <dt>Допустимые области</dt><dd>${esc(t.allowed_zones.map(zoneName).join(", "))}</dd></dl><p class="muted">Перетащите тип на холст.</p>`;
}
function showNode(id) {
  const c = arch().components.find((x) => x.id === id); if (!c) return showArchSummary();
  const t = typeInfo(c.type), ok = t.allowed_zones.includes(c.zone);
  const conns = arch().connections.filter((x) => x.src === id || x.dst === id);
  $("props").innerHTML = `<h3>${esc(t.icon)} ${esc(c.id)}</h3>
    <label>Подпись <input id="pn-name" value="${esc(c.name)}"></label>
    <label>Управляет <select id="pn-managed"><option value="client" ${c.managed_by === "client" ? "selected" : ""}>организация</option>
      <option value="provider" ${c.managed_by === "provider" ? "selected" : ""}>поставщик</option></select></label>
    <label>Свойства (JSON) <textarea id="pn-props" rows="3" class="mono">${esc(JSON.stringify(c.props || {}))}</textarea></label>
    <button class="primary" id="pn-save">Сохранить</button> <button class="danger" id="pn-del">Удалить (со связями)</button>
    <div class="${ok ? "ok" : "warn"}">${esc(zoneName(c.zone))}${c.subzone ? " / " + esc(c.subzone) : ""}: ${ok ? "размещение соответствует каталогу" :
      "нетипичное размещение. " + esc(t.placement_advice) + " Ограничение: " + esc(t.limitations)}</div>
    <dl><dt>Тип</dt><dd>${esc(t.name)}</dd><dt>Назначение</dt><dd>${esc(t.function)}</dd><dt>Принцип</dt><dd>${esc(t.theory)}</dd>
    <dt>Ограничения</dt><dd>${esc(t.limitations)}</dd><dt>Основание</dt><dd>${esc((c.origin || []).join(", "))}</dd>
    <dt>Связи (${conns.length})</dt><dd>${conns.map((x) => esc(`${x.id}: ${x.src} → ${x.dst} :${x.port}`)).join("<br>") || "нет"}</dd></dl>`;
  $("pn-save").onclick = () => { let props; try { props = JSON.parse($("pn-props").value || "{}"); } catch (e) { return toast("Свойства: неверный JSON", true); }
    edit({ op: "update", id, name: $("pn-name").value, managed_by: $("pn-managed").value, props }); };
  $("pn-del").onclick = () => { if (confirm(`Удалить ${id} и все его связи, права и потоки?`)) edit({ op: "delete", id }); };
}
function connFields(c) {
  const kinds = S.meta.kinds.map((k) => `<option value="${k}" ${c.kind === k ? "selected" : ""}>${esc(S.meta.kind_names[k])}</option>`).join("");
  const ids = arch().components.map((x) => x.id);
  return `<label>Протокол <input id="cf-proto" value="${esc(c.protocol || "HTTPS")}"></label>
    <label>Транспорт <select id="cf-tr">${S.meta.transports.map((t) => `<option ${c.transport === t ? "selected" : ""}>${t}</option>`).join("")}</select></label>
    <label>Порт назначения <input id="cf-port" value="${esc(c.port ?? 443)}"></label>
    <label>Тип связи <select id="cf-kind">${kinds}</select></label>
    <label>Назначение (основание разрешения) <input id="cf-purpose" value="${esc(c.purpose || "")}"></label>
    <label>Данные (через запятую) <input id="cf-data" value="${esc((c.data || []).join(", "))}"></label>
    <label>TLS <select id="cf-tls"><option value="null" ${c.tls == null ? "selected" : ""}>неизвестно</option><option value="true" ${c.tls === true ? "selected" : ""}>да</option>
      <option value="false" ${c.tls === false ? "selected" : ""}>нет</option></select></label>
    <label>TLS завершается на <select id="cf-term"><option value="">—</option>${ids.map((i) => `<option ${c.tls_termination === i ? "selected" : ""}>${i}</option>`).join("")}</select></label>
    <label>Через (id через запятую) <input id="cf-via" value="${esc((c.via || []).join(", "))}"></label>
    <label>Идентичность <select id="cf-ident"><option value="">—</option>${arch().identities.map((i) => `<option value="${i.id}" ${c.identity === i.id ? "selected" : ""}>${esc(i.id + " " + i.name)}</option>`).join("")}</select></label>`;
}
function readConnFields() {
  const port = $("cf-port").value.trim();
  return { protocol: $("cf-proto").value, transport: $("cf-tr").value, port: /^-?\d+$/.test(port) ? Number(port) : port,
    kind: $("cf-kind").value, purpose: $("cf-purpose").value, data: $("cf-data").value.split(",").map((s) => s.trim()).filter(Boolean),
    tls: JSON.parse($("cf-tls").value), tls_termination: $("cf-term").value || null,
    via: $("cf-via").value.split(",").map((s) => s.trim()).filter(Boolean), identity: $("cf-ident").value || null };
}
function showConnForm(c) {
  $("props").innerHTML = `<h3>Новая связь ${esc(c.src)} → ${esc(c.dst)}</h3>${connFields({ kind: "service" })}<button class="primary" id="cf-add">Создать связь</button>`;
  $("cf-add").onclick = () => edit({ op: "connect", src: c.src, dst: c.dst, ...readConnFields() });
}
function selectConn(id) {
  const c = arch().connections.find((x) => x.id === id); if (!c) return;
  S.sel = { kind: "conn", id }; drawCanvas();
  $("props").innerHTML = `<h3>Связь ${esc(id)}: ${esc(c.src)} → ${esc(c.dst)}</h3><p class="muted">Основание: ${esc(c.basis || "не указано")}</p>${connFields(c)}
    <button class="primary" id="cf-save">Сохранить</button> <button class="danger" id="cf-del">Удалить связь</button>`;
  $("cf-save").onclick = () => edit({ op: "update_connection", id, ...readConnFields() });
  $("cf-del").onclick = () => edit({ op: "disconnect", id });
}
function showArchSummary() {
  const a = arch(); if (!a) { $("props").innerHTML = ""; return; }
  const idOpts = a.identities.map((i) => `<option value="${i.id}">${esc(i.id + " " + i.name)}</option>`).join("");
  const objOpts = a.components.map((c) => `<option value="${c.id}">${esc(c.id + " " + c.name)}</option>`).join("");
  $("props").innerHTML = `<h3>Версия ${esc(S.label)}</h3><p class="muted">Узлов: ${a.components.length}, связей: ${a.connections.length}, потоков: ${a.flows.length}.
    Изменения сохраняются сразу; черновую ошибку размещения можно сохранить — она попадёт в замечания.</p>
    <h3>Идентичности</h3>${a.identities.map((i) => `<div>${esc(i.id)} — ${esc(i.name)} (${esc(i.kind)}, MFA: ${i.mfa === true ? "да" : i.mfa === false ? "нет" : "?"})</div>`).join("") || '<p class="muted">нет</p>'}
    <h3>Права</h3><table class="t">${a.permissions.map((p) => `<tr><td>${esc(p.id)}</td><td>${esc(p.identity)}</td><td>${esc(p.operation)}</td><td>${esc(p.object)}</td><td>${esc(p.scope)}</td>
      <td><button data-rmperm="${esc(p.id)}">×</button></td></tr>`).join("")}</table>
    <details><summary>Добавить право</summary><select id="pp-id">${idOpts}</select>
      <select id="pp-op">${S.meta.operations.map((o) => `<option>${o}</option>`).join("")}</select>
      <select id="pp-obj">${objOpts}</select><select id="pp-scope">${S.meta.scopes.map((o) => `<option>${o}</option>`).join("")}</select>
      <button id="pp-add">Добавить</button></details>`;
  document.querySelectorAll("[data-rmperm]").forEach((b) => b.onclick = () => edit({ op: "remove_permission", id: b.dataset.rmperm }));
  const add = $("pp-add"); if (add) add.onclick = () => edit({ op: "permission", identity: $("pp-id").value, operation: $("pp-op").value, object: $("pp-obj").value, scope: $("pp-scope").value });
}

// ---------------------------------------------------------------- 4. предложение
async function renderProposal() {
  const p = S.project;
  $("prop-status").innerHTML = p.versions.proposed ? (p.versions.proposed.stale ? '<span class="stale">Предложение устарело: входные данные изменились</span>' : "Предложение актуально")
    : "Предложение ещё не сформировано";
  if (!p.versions.proposed) { $("diff").innerHTML = $("decisions").innerHTML = $("conflicts").innerHTML = $("rejected").innerHTML = ""; return; }
  const d = await api("GET", `projects/${pid()}/diff`);
  const rejected = new Set(d.rejected.map((r) => r.change_id));
  $("diff").innerHTML = d.diff.length ? d.diff.map((c) => `<div class="change"><label class="inline"><input type="checkbox" class="chg" value="${esc(c.id)}" ${rejected.has(c.id) ? "" : "checked"}>
      <b>${esc(c.id)}</b></label> ${esc(c.title)} <span class="rules">${esc((c.rules || []).filter(Boolean).join(", "))}</span>
      ${rejected.has(c.id) ? '<span class="sev-unknown">отклонено</span>' : `<button data-reject="${esc(c.id)}">Отклонить…</button>`}</div>`).join("")
    : "<p>Различий нет.</p>";
  const st = { applied: "применено", assumption: "допущение", unknown: "неизвестно", excluded: "исключено" };
  $("decisions").innerHTML = d.decisions.map((x) => `<details class="dec ${x.status}"><summary><b>${esc(x.id)}</b> [${st[x.status]}] ${esc(x.title)}</summary>
    <div><b>Ответы:</b> ${esc(x.answers.map((a) => a.topic + ": " + a.answer).join("; "))}</div>
    <div><b>Требование:</b> ${esc(x.requirement)}</div><div><b>Правило:</b> ${esc(x.rule)} · ${esc(x.source)} · отвечает: ${esc(x.owner || "")}</div>
    <div><b>Элементы:</b> ${esc(x.elements.join(", ") || "—")}</div><div><b>${x.status === "excluded" ? "Почему не нужно" : "Эффект"}:</b> ${esc(x.status === "excluded" ? x.reason : x.effect)}</div>
    <div><b>Ограничение:</b> ${esc(x.limitation)}</div><div><b>Чем проверить:</b> ${esc(x.check)}</div>${x.reason && x.status !== "excluded" ? `<div class="sev-unknown">${esc(x.reason)}</div>` : ""}</details>`).join("");
  $("conflicts").innerHTML = d.conflicts.map((c) => `<div class="conflict"><b>Конфликт ${esc(c.id)}: ${esc(c.title)}</b><p>${esc(c.problem)}</p>
    ${c.options.map((o, i) => `<label><input type="radio" name="cf-${esc(c.id)}" value="${i}" ${c.resolution === o ? "checked" : ""}> ${esc(o)}</label>`).join("")}
    <button data-resolve="${esc(c.id)}">Принять решение</button> ${c.resolution ? `<span class="muted">Выбрано: ${esc(c.resolution)}</span>` : '<span class="sev-unknown">не решён</span>'}</div>`).join("");
  $("rejected").innerHTML = d.rejected.length ? "<table class='t'><tr><th>Изменение</th><th>Причина</th><th>Остаточное ограничение</th></tr>" +
    d.rejected.map((r) => `<tr><td>${esc(r.change_id)} ${esc(r.title)}</td><td>${esc(r.reason)}</td><td>${esc(r.residual)}</td></tr>`).join("") + "</table>" : '<p class="muted">Отказов нет.</p>';
  document.querySelectorAll("[data-reject]").forEach((b) => b.onclick = async () => {
    const reason = prompt(`Причина отказа от изменения ${b.dataset.reject} (обязательно):`); if (reason === null) return;
    try { setProject(await api("POST", `projects/${pid()}/reject`, { change_id: b.dataset.reject, reason })); toast("Отказ записан с остаточным ограничением"); renderProposal(); }
    catch (e) { toast(e.message, true); }
  });
  document.querySelectorAll("[data-resolve]").forEach((b) => b.onclick = async () => {
    const c = d.conflicts.find((x) => x.id === b.dataset.resolve);
    const r = document.querySelector(`input[name="cf-${c.id}"]:checked`); if (!r) return toast("Выберите вариант", true);
    try { setProject(await api("POST", `projects/${pid()}/resolve`, { conflict: c.id, option: c.options[Number(r.value)] })); toast("Решение по конфликту записано, предложение пересчитано"); renderProposal(); }
    catch (e) { toast(e.message, true); }
  });
}
$("btn-generate").onclick = async () => {
  try { const r = await api("POST", `projects/${pid()}/generate`); setProject(r); toast(`Сформировано предложение: ${r.diff.length} изменений`); renderProposal(); }
  catch (e) { toast(e.message, true); }
};
async function accept(ids) {
  try { const r = await api("POST", `projects/${pid()}/accept`, { ids }); setProject(r);
    toast(`Принято изменений: ${r.accept.accepted.length}` + (r.accept.skipped.length ? `; пропущено: ${r.accept.skipped.join(", ")}` : "") + ". Создана версия final."); renderProposal(); }
  catch (e) { toast(e.message, true); }
}
$("btn-accept-all").onclick = () => accept("all");
$("btn-accept-sel").onclick = () => accept([...document.querySelectorAll(".chg:checked")].map((c) => c.value));

// ---------------------------------------------------------------- 5. схема
$("sc-label").onchange = $("sc-view").onchange = renderScheme;
async function renderScheme() {
  const label = $("sc-label").value;
  if (!S.project.versions[label]) { $("scheme-svg").innerHTML = `<p class="muted" style="padding:12px">Версия ${label} ещё не создана.</p>`; return; }
  const svg = await api("GET", `projects/${pid()}/diagram.svg?label=${label}&view=${$("sc-view").value}`);
  $("scheme-svg").innerHTML = svg;
  $("scheme-svg").querySelectorAll("[data-id]").forEach((el) => el.addEventListener("click", () => showDetails(label, el.dataset.id)));
}
async function showDetails(label, id) {
  try {
    const d = await api("GET", `projects/${pid()}/details?label=${label}&id=${encodeURIComponent(id)}`);
    const row = (t, v) => `<dt>${t}</dt><dd>${esc(Array.isArray(v) ? v.join("; ") : v)}</dd>`;
    $("scheme-details").innerHTML = `<h3>${esc(d.id)} — ${esc(d.name)}</h3><dl>` +
      (d.kind === "component" ? row("Тип и область", d.type + ", " + d.zone) : row("Канал", d.channel + (d.via.length ? " через " + d.via.join(", ") : "")) + row("TLS", d.tls)) +
      row("Что происходит", d.what) + row("Кто действует", d.who) + row("Какие данные", d.data.length ? d.data : "—") +
      row("Как проверяется идентичность и право", d.identity_check) + row("Какое правило разрешает", d.allowed_by) + row("Что журналируется", d.logged) +
      row("Что будет при захвате / сбое", d.if_compromised) + row("Остаточный риск", d.residual) +
      (d.theory ? row("Теория", d.theory) + `<dd class="muted">${esc(d.source)}</dd>` : "") + "</dl>";
  } catch (e) { toast(e.message, true); }
}

// ---------------------------------------------------------------- 6. проверки
$("btn-check").onclick = runChecks;
$("ch-label").onchange = runChecks;
async function runChecks() {
  const label = $("ch-label").value;
  if (!S.project.versions[label]) { $("findings").innerHTML = `<p class="muted">Версия ${label} ещё не создана.</p>`; $("legit").innerHTML = $("dangerous").innerHTML = ""; return; }
  try {
    const r = await api("GET", `projects/${pid()}/analysis?label=${label}`);
    $("ch-summary").innerHTML = `ошибок <span class="sev-error">${r.summary.error}</span> · неизвестностей <span class="sev-unknown">${r.summary.unknown}</span> · замечаний ${r.summary.warning}` +
      (r.stale ? ' · <span class="stale">версия устарела</span>' : "") + ` · статус проекта: <b>${esc(S.status)}</b>`;
    $("findings").innerHTML = r.findings.length ? "<table class='t'><tr><th>Проверка</th><th>Важность</th><th>Элемент</th><th>Основание</th><th>Последствие</th><th>Исправление</th></tr>" +
      r.findings.map((f) => `<tr><td>${esc(f.check)} ${esc(f.title)}</td><td class="sev-${f.severity}">${f.severity}</td><td>${esc(f.element)}</td><td>${esc(f.basis)}</td><td>${esc(f.consequence)}</td><td>${esc(f.fix)}</td></tr>`).join("") + "</table>"
      : "<p class='ok'>Замечаний нет по реализованному набору проверок (это не сертификация).</p>";
    $("legit").innerHTML = r.legit.map((o) => `<div class="change"><b>${esc(o.id)}</b> ${esc(o.title)} — <span class="${o.status}">${o.status}</span>
      <div class="muted">${o.checks.map((c) => esc(`${c[0]}: ${c[1] === true ? "да" : c[1] === false ? "нет" : "?"} (${c[2]})`)).join("<br>")}</div></div>`).join("");
    $("dangerous").innerHTML = r.dangerous.map((o) => `<div class="change"><b>${esc(o.id)}</b> ${esc(o.title)} — <span class="${o.status}">${o.status}</span><div class="muted">${esc(o.reason)}</div></div>`).join("");
  } catch (e) { toast(e.message, true); }
}

// ---------------------------------------------------------------- 7. карточка и экспорт
$("btn-card").onclick = () => {
  const label = S.project.versions.final ? "final" : S.project.versions.proposed ? "proposed" : "draft";
  const url = `/api/projects/${pid()}/card.html?label=${label}`;
  $("card-frame").src = url; $("lnk-card").href = url; $("lnk-json").href = `/api/projects/${pid()}/export.json`;
};
$("btn-export").onclick = async () => {
  try { const r = await api("POST", `projects/${pid()}/export`, { label: S.project.versions.final ? "final" : "draft" });
    $("export-result").textContent = `Сохранено в ${r.dir}: ${r.files.join(", ")}`; toast("Экспорт выполнен"); $("btn-card").onclick(); }
  catch (e) { toast(e.message, true); }
};

// ---------------------------------------------------------------- старт
(async function init() {
  S.meta = await api("GET", "meta");
  $("new-example").innerHTML += S.meta.examples.map((e) => `<option value="${esc(e.file)}">Пример: ${esc(e.name)}</option>`).join("");
  loadProjects();
})();
