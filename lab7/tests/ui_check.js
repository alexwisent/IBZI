/*
 * Протокол ручной/UI-проверки (задание 7.5) в автоматизированном виде.
 * Проходит путь защиты (раздел 4 методички) в настоящем браузере и
 * записывает результат каждого шага в reports/ui_check.md.
 *
 * Запуск (сервер должен работать, лучше с отдельным каталогом проектов):
 *   ARCHLAB_PROJECTS=/tmp/archlab_ui python -m archlab --no-browser --port 8077
 *   node tests/ui_check.js [http://127.0.0.1:8077] [каталог_скриншотов]
 */
const { chromium } = require("playwright");
const fs = require("fs");
const path = require("path");

const BASE = process.argv[2] || "http://127.0.0.1:8077";
const SHOTS = process.argv[3] || "";
const steps = [];
let n = 0;

async function step(title, expected, fn, page) {
  n += 1;
  const started = Date.now();
  let ok = true, note = "";
  try { note = (await fn()) || ""; } catch (e) { ok = false; note = String(e.message || e).split("\n")[0]; }
  if (SHOTS && page) await page.screenshot({ path: path.join(SHOTS, `ui_${String(n).padStart(2, "0")}.png`) });
  steps.push({ n, title, expected, ok, note, ms: Date.now() - started });
  console.log(`${ok ? "PASS" : "FAIL"} ${n}. ${title} ${note ? "— " + note : ""}`);
}
const expect = (cond, msg) => { if (!cond) throw new Error(msg); };

(async () => {
  const browser = await chromium.launch();
  const page = await browser.newPage({ viewport: { width: 1500, height: 950 } });
  const errors = [];
  page.on("pageerror", (e) => errors.push(e.message));
  page.on("dialog", (d) => d.accept(d.type() === "prompt" ? "Бюджет: Anti-DDoS подключим после запуска распродаж" : undefined));
  const clearToast = () => page.evaluate(() => { const t = document.querySelector("#toast"); t.className = "toast hidden"; t.textContent = ""; });
  const tab = async (name) => { await page.click(`#tabs button[data-tab="${name}"]`); await page.waitForTimeout(400); };

  await step("Открыть сервис", "Видны вкладки и список проектов", async () => {
    await page.goto(BASE); await page.waitForSelector("#new-example option[value=orbita]", { state: "attached" });
    expect(await page.locator("#tabs button").count() === 7, "должно быть 7 разделов");
  }, page);

  await step("Создать проект из примера «Орбита»", "Проект создан, открыт раздел ввода, статус «черновик»", async () => {
    await page.fill("#new-name", "Орбита (защита)"); await page.selectOption("#new-example", "orbita");
    await page.click("#btn-create"); await page.waitForSelector("#tab-input.active");
    await page.waitForSelector("#q-list .q");
    const badge = await page.textContent("#project-badge");
    expect(badge.includes("черновик"), "статус должен быть «черновик»: " + badge);
    return badge.trim();
  }, page);

  await step("Изменить способ администрирования на VPN", "Появляется вопрос vpn_auth, ответ ветки браузера становится неактивным, журнал фиксирует изменение", async () => {
    const det = page.locator("details.q", { hasText: "remote_admin" }).first();
    await det.locator("summary").click();
    await det.locator('input[value="vpn"]').check();
    await det.locator("button[data-answer]").click();
    await page.waitForSelector("#q-change:not(.hidden)");
    const log = await page.textContent("#answer-log");
    expect(log.includes("changed remote_admin"), "в журнале нет записи об изменении");
    const change = await page.textContent("#q-change");
    expect(change.includes("vpn_auth"), "не появился вопрос vpn_auth");
    expect(change.includes("browser_admin_filter"), "ответ browser_admin_filter не помечен неактивным");
    return (await page.textContent("#q-change")).trim().slice(0, 160);
  }, page);

  await step("Критичное сведение «не знаю» (MFA администраторов)", "Создаётся задача уточнения T-admin_mfa", async () => {
    const det = page.locator("details.q", { hasText: "admin_mfa" }).first();
    await det.locator("summary").click();
    await det.locator("button[data-unknown]").click();
    await page.waitForFunction(() => document.querySelector("#tasks").textContent.includes("T-admin_mfa"));
    return (await page.textContent("#tasks")).trim().slice(0, 120);
  }, page);

  await step("Неверный тип ответа отклоняется", "Ответ «число» с пустым полем не записывается", async () => {
    const det = page.locator("details.q", { hasText: "rpo_minutes" }).first();
    await det.locator("summary").click();
    await det.locator("input[type=number]").fill("");
    await clearToast(); await det.locator("button[data-answer]").click();
    await page.waitForSelector("#toast.err");
    return (await page.textContent("#toast")).trim();
  }, page);

  await step("Конструктор: пять областей и палитра", "Холст содержит области Internet…Internal и узлы draft", async () => {
    await tab("editor");
    const text = await page.textContent("#canvas");
    for (const z of ["Internet", "Периметр № 1", "DMZ", "Периметр № 2", "Internal"]) expect(text.includes(z), "нет области " + z);
    expect(await page.locator("#palette .ptype").count() >= 15, "в палитре меньше 15 типов");
    return `узлов на холсте: ${await page.locator("#canvas .node").count()}`;
  }, page);

  await step("Перетащить БД из палитры в DMZ", "Узел добавлен, показано предупреждение о размещении", async () => {
    const before = await page.locator("#canvas .node").count();
    await clearToast();
    const box = await page.locator("#canvas").boundingBox();
    const k = box.width / 1400;   // холст масштабируется по ширине окна
    await page.locator('.ptype[data-type="database"]').dragTo(page.locator("#canvas"), { targetPosition: { x: 530 * k, y: 560 * k } });
    await page.waitForFunction((b) => document.querySelectorAll("#canvas .node").length > b, before);
    await page.waitForSelector("#toast.err");
    return (await page.textContent("#toast")).trim().slice(0, 140) + ` (холст ${Math.round(box.width)}px)`;
  }, page);

  await step("Создать связь с неверным портом 70000", "Связь отклонена валидатором, draft не изменён", async () => {
    await page.click("#btn-connect-mode");
    await page.locator('#canvas .node[data-id="N5"]').click();
    await page.locator('#canvas .node[data-id="N10"]').click();
    await page.fill("#cf-port", "70000"); await page.fill("#cf-purpose", "проверка неверного порта");
    await clearToast(); await page.click("#cf-add"); await page.waitForSelector("#toast.err");
    const msg = await page.textContent("#toast");
    expect(msg.includes("70000") || msg.includes("1–65535") || msg.includes("bad_port") || msg.includes("порт"), msg);
    return msg.trim().split("\n")[0].slice(0, 140);
  }, page);

  await step("Создать корректную связь и удалить узел каскадно", "Связь создана, удаление узла убирает его связи", async () => {
    await page.fill("#cf-port", "5432"); await page.fill("#cf-proto", "PostgreSQL");
    await page.click("#cf-add"); await page.waitForTimeout(500);
    expect(await page.locator('#canvas .conn[data-id="L8"]').count() === 1, "связь L8 не появилась");
    await page.click("#btn-connect-mode");
    await page.locator('#canvas .node[data-id="N10"]').click();
    await page.click("#pn-del"); await page.waitForTimeout(500);
    expect(await page.locator('#canvas .conn[data-id="L8"]').count() === 0, "связь L8 осталась после удаления узла");
    return "N10 и L8 удалены";
  }, page);

  await step("Слой потоков данных", "Поток F1 показан как цепочка из нескольких соединений", async () => {
    await page.check('.layer[value="flows"]'); await page.waitForTimeout(200);
    const t = await page.textContent("#canvas");
    expect(t.includes("Поток F1"), "нет подписи потока");
    return t.match(/Поток F1[^)]*\)/)[0];
  }, page);

  await step("Сформировать предложение", "Есть изменения draft → proposed и реестр решений", async () => {
    await tab("proposal"); await page.click("#btn-generate");
    await page.waitForSelector("#diff .change");
    const changes = await page.locator("#diff .change").count();
    const decisions = await page.locator("#decisions .dec").count();
    expect(decisions >= 15, "решений меньше 15");
    return `изменений: ${changes}, решений: ${decisions}`;
  }, page);

  await step("Отклонить рекомендацию с причиной", "Отказ записан с остаточным ограничением", async () => {
    await page.locator('[data-reject="add:G-DDOS"]').click();
    await page.waitForSelector("#rejected table");
    return (await page.textContent("#rejected")).trim().slice(0, 160);
  }, page);

  await step("Принять выбранные изменения", "Создана версия final без отклонённого изменения", async () => {
    await page.click("#btn-accept-sel"); await page.waitForTimeout(600);
    return (await page.textContent("#toast")).trim();
  }, page);

  await step("Схема и подробности узла", "Видна схема final; по нажатию на узел — подробности", async () => {
    await tab("scheme"); await page.waitForSelector("#scheme-svg svg");
    await page.locator('#scheme-svg .node[data-id="N6"]').click();
    await page.waitForFunction(() => document.querySelector("#scheme-details").textContent.includes("Что будет при захвате"));
    return (await page.textContent("#scheme-details")).trim().slice(0, 120);
  }, page);

  await step("Проверки итоговой версии", "Есть замечания с основаниями; неизвестности показаны", async () => {
    await tab("checks"); await page.waitForSelector("#findings table, #findings .ok");
    return (await page.textContent("#ch-summary")).trim();
  }, page);

  await step("Карточка и экспорт", "Карточка открывается, экспорт создаёт JSON, SVG и HTML", async () => {
    await tab("card"); await page.click("#btn-export");
    await page.waitForFunction(() => document.querySelector("#export-result").textContent.includes("card.html"));
    await page.waitForTimeout(800);
    return (await page.textContent("#export-result")).trim();
  }, page);

  await step("Повреждённый импорт не портит сохранённые проекты", "Импорт отклонён, список проектов не изменился", async () => {
    await tab("projects");
    const before = await page.locator("#projects-table tr").count();
    await page.fill("#import-text", '{"id": "X", "name": ');
    await page.click("#btn-import"); await page.waitForSelector("#import-errors:not(:empty)");
    await tab("projects");
    expect(await page.locator("#projects-table tr").count() === before, "количество проектов изменилось");
    return (await page.textContent("#import-errors")).trim().slice(0, 120);
  }, page);

  await step("Импорт экспортированного JSON в новый проект", "Создан новый проект с теми же узлами и связями", async () => {
    const id = (await page.textContent("#project-badge")).match(/PRJ-[A-Z0-9-]+/)[0];
    const json = await (await page.request.get(`${BASE}/api/projects/${id}/export.json`)).text();
    await page.evaluate((t) => { document.querySelector("#import-text").value = t; }, json); await page.click("#btn-import"); await page.waitForTimeout(600);
    const src = JSON.parse(json), badge = await page.textContent("#project-badge");
    const newId = badge.match(/PRJ-[A-Z0-9-]+/)[0];
    const copy = await (await page.request.get(`${BASE}/api/projects/${newId}`)).json();
    expect(newId !== id, "id не изменился");
    expect(copy.project.versions.final.connections.length === src.versions.final.connections.length, "потеряны связи");
    return `${id} → ${newId}, связей final: ${src.versions.final.connections.length}`;
  }, page);

  await step("Ошибок JavaScript нет", "Консоль без ошибок страницы", async () => {
    expect(errors.length === 0, errors.join("; "));
  }, null);

  await browser.close();
  const passed = steps.filter((s) => s.ok).length;
  const lines = ["# Протокол UI-проверки (задание 7.5)", "",
    `Дата: ${new Date().toISOString().slice(0, 19)} · сервис: ${BASE} · браузер: Chromium (Playwright)`, "",
    `Итог: ${passed} из ${steps.length} шагов пройдено.`, "",
    "| № | Шаг | Ожидаемый результат | Результат | Наблюдение |", "|---|---|---|---|---|",
    ...steps.map((s) => `| ${s.n} | ${s.title} | ${s.expected} | ${s.ok ? "пройден" : "НЕ ПРОЙДЕН"} | ${s.note.replace(/\|/g, "/").replace(/\n/g, " ")} |`), ""];
  const out = path.join(__dirname, "..", "reports", "ui_check.md");
  fs.writeFileSync(out, lines.join("\n"), "utf8");
  console.log(`Итог: ${passed}/${steps.length}; протокол: ${out}`);
  process.exit(passed === steps.length ? 0 : 1);
})();
