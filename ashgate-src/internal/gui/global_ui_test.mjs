import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import vm from "node:vm";

const source = name => readFileSync(new URL("./ui/" + name, import.meta.url), "utf8");
const app = source("app.js");
const scripts = source("apps.js") + "\n" + app.slice(0, app.lastIndexOf("main();"));
const snapshot = (globalProxy = "", names = ["P1", "P2"], running = true) => ({
  running, config: { globalProxy, proxies: names.map(name => ({ name, type: "socks5" })), rules: [], dns: {} },
  checks: { P1: { ok: true, ms: 42 }, P2: { ok: true, ms: 351 } },
});

// Retain references to the individual counters and rows across real SSE handlers.
function element(parts = {}) {
  return {
    children: [], inert: false, dataset: {}, innerHTML: "", textContent: "", attrs: {},
    classList: { toggle(key, on) { this[key] = on; } }, setAttribute(key, value) { this.attrs[key] = value; },
    querySelector: s => parts[s] || null, querySelectorAll: () => [],
    replaceChildren(...children) { this.children = children; },
    insertBefore(child, before) {
      if (child.parent) child.remove();
      this.children.splice(before ? this.children.indexOf(before) : this.children.length, 0, child);
      child.parent = this;
    },
    appendChild(child) { this.children.push(child); child.parent = this; },
    remove() { this.parent.children.splice(this.parent.children.indexOf(this), 1); },
  };
}
const counters = () => element({ ".dn": element(), ".up": element(), ".global-total": element() });
function ui(initial, storage = new Map()) {
  const calls = [], summary = counters(), list = element(), detail = element(), count = element();
  list.matches = selector => selector === ":hover" && !!list.hover;
  list.querySelector = selector => selector === ".system" ? list.children.find(row => row.system) || null : null;
  const toggle = element({ span: count });
  const card = element({ ".global-summary": summary, ".global-selector": element(), ".global-status": element(), ".global-toggle": toggle,
    "#global-detail": detail, "#global-list": list, ".global-system": element(), ".global-empty": element() });
  const divider = element(), buttons = [element(), element()];
  buttons[0].dataset.value = "global";
  buttons[1].dataset.value = "apps";
  divider.querySelectorAll = selector => selector === "button" ? buttons : [];
  const ids = { "ap-shield": element(), "ap-global": card, "global-list": list, "ap-routing": divider, "ap-body": element(),
    page: element(), app: element(), tray: element(), modal: element(), menu: element(), "side-card": element(),
    "sysdns-banner": element(), "ru-banners": element(), toast: element() };
  const ctx = vm.createContext({
    URL, URLSearchParams, AbortController, AbortSignal, location: {}, FLUENT: {}, window: { addEventListener() {} },
    setInterval() {}, setTimeout() {}, clearTimeout() {},
    document: { body: element(), getElementById: id => ids[id] || null, createElement: counters,
      querySelector: () => null, querySelectorAll: () => [], addEventListener() {} },
    localStorage: { getItem: key => storage.get(key), setItem: (key, value) => storage.set(key, value) },
    fetch: async (url, opts) => {
      calls.push({ url, body: opts.body && JSON.parse(opts.body) });
      return { ok: true, json: async () => ({}) };
    },
  });
  vm.runInContext(scripts, ctx);
  const event = (name, data) => ctx.handleSSEEvent(name, JSON.stringify(data));
  event("init", { state: initial, subId: "first" });
  return {
    ctx, ids, buttons, divider, summary, count, toggle, card, detail, list, calls, event,
    view: () => calls.filter(c => c.url === "/api/events/view").at(-1).body,
    saves: () => calls.filter(c => c.url === "/api/config").map(c => c.body.config.globalProxy),
    press: (act, extra = {}) => ctx.onClick({ target: { closest: s => s === "[data-act]" ? { dataset: { act, ...extra } } : null } }),
  };
}

test("Apps and sidebar switch the same route, prompt on first use and remember a renamed choice", async () => {
  const storage = new Map();
  const { ctx, ids, press, saves, card } = ui(snapshot(), storage);
  assert.match(ids.page.innerHTML, /<h1>Приложения.*?id="ap-shield".*?id="ap-global".*?id="ap-routing".*?id="ap-body"/s);
  assert.match(ids.page.innerHTML, /id="ap-routing".*Весь ПК.*⇄.*По приложениям.*ap-rules-zone/s);
  assert.doesNotMatch(ids.page.innerHTML, /Исключения и правила приложений/);
  assert.doesNotMatch(ctx.settingsHTML(), /route-mode|global-proxy/);
  await press("seg", { key: "route-mode", value: "global" });
  assert.match(ids.modal.innerHTML, /Выберите прокси.*P1.*42 мс.*P2.*351 мс/s);
  assert.deepEqual(saves(), []);
  await press("global-set", { name: "P2" });
  assert.equal(card.inert, false);
  assert.match(ids["side-card"].innerHTML, /global-toggle.*Весь компьютер · P2.*side-power/s);
  assert.match(card.querySelector(".global-selector").innerHTML, /P2.*медленно · 351 мс/);
  assert.match(ids["ap-body"].innerHTML, /Отдельных правил пока нет/);
  ctx.applySettings(ctx.cfg(), { dnsMode: "proxy" });
  assert.equal(ctx.cfg().globalProxy, "P2");
  await press("global-toggle");
  assert.equal(card.inert, false);
  assert.equal(card.querySelector(".global-toggle").disabled, true);
  assert.match(card.querySelector(".global-selector").innerHTML, /P2/);
  ctx.cfg().proxies[1].name = "New";
  ctx.renameProxyRefs("P2", "New");
  await press("global-toggle");
  ctx.deleteProxy(1);
  assert.match(ids.modal.innerHTML, /Прокси используется/);
  await press("cancel");
  await press("seg", { key: "route-mode", value: "apps" });
  assert.deepEqual(saves(), ["P2", "", "New", ""]);
  const again = ui(snapshot("", ["P1", "New"]), storage);
  await again.press("global-toggle");
  assert.deepEqual(again.saves(), ["New"]);
});

test("no proxy offers quick add, a sole proxy activates directly, stale choices require explicit replacement", async () => {
  const empty = ui(snapshot("", []));
  await empty.press("global-toggle");
  assert.match(empty.ids.modal.innerHTML, /Сначала добавьте прокси.*start-empty-proxy/s);
  assert.deepEqual(empty.saves(), []);
  const single = ui(snapshot("", ["P1"], false));
  await single.press("global-toggle");
  assert.deepEqual(single.saves(), ["P1"]);
  assert.equal(single.card.inert, false);
  assert.equal(single.toggle.disabled, true);
  assert.equal(single.card.querySelector(".global-status").textContent, "Остановлен");
  assert.equal(single.summary.querySelector(".dn").textContent, "↓ —");
  assert.match(single.card.querySelector(".global-selector").innerHTML, /P1/);
  assert.ok(!single.calls.some(c => c.url === "/api/start"));
  await single.press("global-toggle");
  single.event("state", snapshot("", ["P2"]));
  await single.press("global-toggle");
  assert.match(single.ids.modal.innerHTML, /P1.*недоступен.*P2/s);
  assert.deepEqual(single.saves(), ["P1", ""]);
  const missing = ui(snapshot("Lost", ["P2"]));
  await missing.press("global-toggle");
  assert.match(missing.ids.modal.innerHTML, /Lost.*недоступен.*P2/s);
  assert.equal(missing.ctx.cfg().globalProxy, "Lost");
  missing.event("state", snapshot("Lost", ["P1"]));
  await missing.press("global-set", { name: "P2" });
  assert.deepEqual(missing.saves(), []);
  await missing.press("global-set", { name: "P1" });
  assert.deepEqual(missing.saves(), ["P1"]);
});

test("rejected route changes restore the active proxy and keep the last saved choice even while offline", async () => {
  const storage = new Map();
  const { ctx, ids, press, card } = ui(snapshot("P1"), storage);
  ctx.fetch = async () => ({ ok: false, json: async () => ({ error: "Не сохранено" }) });
  await press("global-pick");
  await press("global-set", { name: "P2" });
  assert.equal(ids.toast.textContent, "Не сохранено");
  assert.equal(ctx.cfg().globalProxy, "P1");
  assert.match(card.querySelector(".global-selector").innerHTML, /class="global-name">P1</);
  const again = ui(snapshot(), storage);
  await again.press("global-toggle");
  assert.deepEqual(again.saves(), ["P1"]);
});

const proc = { app: "c:/test/a & b.exe", pid: 7, name: "A & B.exe", path: "C:\\Test\\A & B.exe", flows: 2, up: 512, down: 512, upRate: 256, downRate: 2048 };
const other = { ...proc, app: "z.exe", name: "Z.exe", path: "", pid: 9 };
const global = { proxy: "P1", apps: 2, count: 2, up: 100, down: 200, upRate: 4096, downRate: 1024, flows: 3 };
test("global deltas preserve process rows and order, replace full sets, ignore missing and mismatched summaries", () => {
  const { event, summary, list, toggle, count, press, calls, view } = ui(snapshot("P1"));
  const traffic = data => event("rule_traffic", { global: { ...global, ...data } });
  assert.equal(view().globalProcs, false);
  traffic({ procs: { "7:1": proc } });
  assert.equal(list.children.length, 0);
  assert.equal(count.textContent, "2 приложения");
  assert.equal(summary.querySelector(".up").textContent, "↑ 4 КБ/с");
  assert.equal(summary.querySelector(".global-total").textContent, "3 потока · 300 Б всего");
  press("ap-global-procs");
  assert.equal(toggle.attrs["aria-expanded"], "true");
  assert.equal(view().globalProcs, true);
  traffic({ full: true, procs: { "7:1": proc, "9:2": other } });
  const [a, b] = list.children;
  assert.match(a.innerHTML, /A &amp; B.exe/);
  assert.ok(calls.some(c => c.url === "/api/icon?path=" + encodeURIComponent(proc.path)));
  assert.equal(a.querySelector(".global-total").textContent, "2 потока · 1,0 КБ всего");
  traffic({ procs: { "9:2": { ...other, downRate: 8192 } } });
  assert.equal(list.children[0], a);
  assert.equal(list.children[1], b);
  assert.equal(b.querySelector(".dn").textContent, "↓ 8 КБ/с");
  event("state", snapshot("P1"));
  event("rule_traffic", { rules: {} });
  traffic({ proxy: "P2", count: 0, full: true });
  assert.equal(count.textContent, "2 приложения");
  assert.equal(list.children[1], b);
  traffic({ removed: ["7:1"], procs: { "7:3": proc } });
  assert.equal(list.children[0], a);
  assert.equal(list.children[1], b);
  traffic({ full: true, apps: 1, count: 1, procs: { "9:2": other } });
  assert.equal(list.children.length, 1);
  assert.equal(list.children[0], b);
  traffic({ full: true, apps: 0, count: 0 });
  assert.equal(list.children.length, 0);
  press("ap-global-procs");
  assert.equal(view().globalProcs, false);
  assert.equal(toggle.attrs["aria-expanded"], "false");
});

test("expanded subscription follows view and reconnect, cleared on stop, mode or proxy change", async () => {
  const { ctx, event, press, view, calls, card, detail, list, count } = ui(snapshot("P1"));
  press("ap-global-procs");
  press("goto", { page: "proxies" });
  assert.deepEqual(view(), { id: "first", view: "proxies", unmatched: false, globalProcs: false });
  press("goto", { page: "rules" });
  assert.equal(view().globalProcs, true);
  await ctx.startEventStream();
  assert.ok(calls.some(c => c.url === "/api/events?view=rules&globalProcs=1"));
  event("init", { state: snapshot("P1"), subId: "second" });
  assert.deepEqual(view(), { id: "second", view: "rules", unmatched: false, globalProcs: true });
  for (const next of [snapshot("P2"), snapshot(""), snapshot("P1", ["P1"], false)]) {
    event("rule_traffic", { global: { ...global, procs: { "7:1": proc } } });
    assert.equal(list.children.length, 1);
    event("state", next);
    assert.equal(view().globalProcs, false);
    assert.equal(card.inert, false);
    assert.equal(card.querySelector(".global-toggle").disabled, !next.running || !next.config.globalProxy);
    event("rule_traffic", { global });
    event("state", snapshot("P1"));
    assert.equal(detail.inert, true);
    assert.equal(list.children.length, 0);
    assert.equal(count.textContent, "0 приложений");
    press("ap-global-procs");
  }
});

test("divider and sidebar share pressed state and restart the wave only on direction changes", async () => {
  const { ctx, press, divider, buttons, ids, card, event } = ui(snapshot("", ["P1"]));
  assert.equal(divider.dataset.wave, undefined);
  const timers = new Map();
  ctx.setTimeout = (fn, delay) => { if (delay === 1100) timers.set(fn, delay); return fn; };
  ctx.clearTimeout = fn => timers.delete(fn);
  const check = mode => {
    assert.equal(divider.dataset.mode, mode);
    assert.equal(card.dataset.mode, mode);
    assert.equal(card.classList.live, undefined); // .live belongs to the event toolbar.
    assert.equal(divider.dataset.wave, mode);
    assert.equal(timers.size, 1);
    for (const button of buttons) {
      assert.equal(button.attrs["aria-pressed"], String(button.dataset.value === mode));
      assert.equal(button.classList.on, button.dataset.value === mode);
    }
    assert.ok(ids["side-card"].innerHTML.includes(`data-act="global-toggle" aria-pressed="${mode === "global"}"`));
  };
  await press("global-toggle");
  check("global");
  await press("seg", { key: "route-mode", value: "apps" });
  check("apps");
  await press("seg", { key: "route-mode", value: "global" });
  check("global");
  const [finish] = timers.keys();
  event("state", snapshot("P1", ["P1"]));
  assert.ok(timers.has(finish));
  finish();
  assert.equal(divider.dataset.wave, undefined);
  const css = source("app.css");
  assert.match(css, /prefers-reduced-motion: no-preference[^}]*data-wave="global"[^}]*data-wave="apps"[^}]*animation: ap-wave 880ms 60ms/);
  assert.match(css, /@keyframes ap-wave[^@]*translateY[^@]*scaleX/);
});

test("disabled rule uses a text description independently of the add form route", () => {
  for (const proxy of ["", "P1"]) {
    const { ctx } = ui(snapshot(proxy));
    const status = ctx.apStatus({ enabled: false, process: "off.exe", action: "proxy", proxy: "P1" });
    assert.equal(status.sub, proxy ? "По общему маршруту" : "Напрямую, в обход правила");
    assert.match(ctx.apTelemetry(status), /Отключено/);
    assert.doesNotMatch(ctx.apTelemetry(status), /\[object Object\]/);
    assert.equal(ctx.apDefaultRoute().proxy, "P1");
  }
});

test("shield count stays in the heading, empty selector offers add", () => {
  const { ids, card } = ui({ ...snapshot("", []), ruStats: { protectedCount: 17 } });
  assert.match(ids["ap-shield"].innerHTML, /Защищено .+17.*РФ напрямую · 17/);
  assert.doesNotMatch(ids["ru-banners"].innerHTML, /ru-shield-pill/);
  assert.match(card.querySelector(".global-selector").innerHTML, /start-empty-proxy.*Добавить прокси/);
});

test("compact header and process pill keep name space on narrow pages", () => {
  const css = source("app.css");
  assert.match(css, /apps-head > div[^}]*flex-wrap: nowrap/);
  assert.match(css, /ap-search input:focus[^}]*position: absolute/);
  assert.match(css, /@container page \(max-width: 939px\)\s*\{\s*\.ap-name \.nm:has\(\.ap-sub-pill\)[^}]*flex-direction: column/);
  assert.match(source("apps.js"), /class="ap-sub-pill/);
});

test("automatic checks pause when hidden, bound concurrency and update global latency", async () => {
  const { ctx, card } = ui(snapshot("P1", ["P1","P2","P3","P4"]));
  let calls = 0, active = 0, peak = 0;
  ctx.fetch = async (path, opts) => {
    assert.equal(path, "/api/probe");
    assert.ok(opts.signal);
    calls++;
    peak = Math.max(peak, ++active);
    await Promise.resolve();
    active--;
    return { ok: true, json: async () => ({ ok: true, ms: 73 }) };
  };
  ctx.document.hidden = true;
  await ctx.autoProbe();
  assert.equal(calls, 0);
  ctx.document.hidden = false;
  const batch = ctx.autoProbe();
  assert.match(card.querySelector(".global-selector").innerHTML, /проверка…/);
  await ctx.autoProbe();
  await batch;
  await ctx.autoProbe();
  assert.equal(calls, 4);
  assert.equal(peak, 3);
  assert.match(card.querySelector(".global-selector").innerHTML, /73 мс/);
  assert.match(ctx.globalProxyDialog(), /73 мс/);
});

test("global mode ignores stale app counters and keeps explicit exceptions", () => {
  const {ctx, event} = ui(snapshot("P1"));
  const r = { process: "curl.exe", action: "proxy", enabled: true, proxy: "P2" };
  event("rule_traffic", {rules: {"curl.exe": {flows: 3, up: 456}}});
  assert.equal(ctx.apStatus(r).line, "Весь ПК");
  assert.equal(ctx.apStat(r), null);
  assert.equal(ctx.apStatus({...r, action:"block"}).line, "Блокируется");
  assert.equal(ctx.apStatus({...r, action:"direct"}).line, "Напрямую");
});
test("rule rows show the binary while search and the menu retain the full path", () => {
  const { ctx } = ui(snapshot());
  const rules = ctx.cfg().rules;
  for (const [process, file] of [
    ["C:\\Apps & Tools\\Discord\\app-*\\Discord.exe", "Discord.exe"],
    ["D:/Browsers/Opera/opera.exe", "opera.exe"],
    ["tool.exe", "tool.exe"],
  ]) {
    rules[0] = { process, action: "proxy", proxy: "P1", enabled: false };
    const row = ctx.apRuleBodyHTML(0, false);
    assert.ok(row.includes('class="path" title="' + ctx.esc(process) + '">' + file + '</span>'));
    assert.match(row, /class="ap-card dim"/);
    assert.ok(ctx.apRuleMenu(0, false).includes('class="sub rule-path">' + ctx.esc(process) + '</span>'));
  }
  vm.runInContext('apQuery = "browsers"', ctx);
  assert.equal(ctx.apMatches({ process: "D:/Browsers/Opera/opera.exe" }), true);
  assert.equal(ctx.apMatches({ process: "opera.exe" }), false);
});

test("only active rules have a heading and the resolver hint follows the rules frame", () => {
  const { ctx } = ui(snapshot());
  const skeleton = ctx.apSkeletonHTML();
  assert.match(skeleton, /Активные правила.*data-ap-list="active".*data-ap-list="inactive"/s);
  assert.equal(skeleton.match(/data-ap-count/g).length, 1);
  assert.doesNotMatch(skeleton, /Отключённые и неактивные|Все правила включены|data-ap-hint/);
  assert.match(ctx.appsHTML(), /id="ap-body"><\/div>\s*<\/div>\s*<p class="hint" data-ap-hint>.*svchost\.exe/);
  const css = source("app.css");
  assert.match(css, /:has\(\[data-ap-list="active"\]:not\(:empty\)\) \+ \[data-ap-list="inactive"\]:not\(:empty\)\s*\{[^}]*border-top: 1px/);
  assert.match(css, /\.ap-routecell \{ width: 190px/);
  assert.match(css, /@container page \(max-width: 519\.98px\)\s*\{\s*\.ap-routecell \{ width: 40px/);
});

test("global rows aggregate PID deltas and filter system apps without changing traffic", async () => {
  const { event, list, card, summary, count, press } = ui(snapshot("P1"));
  const traffic = data => event("rule_traffic", { global: { ...global, systemApps: 1, ...data } });
  traffic({});
  assert.equal(count.textContent, "1 приложение");
  await press("ap-global-procs");
  const system = { ...other, name: "System", app: "system", system: true };
  traffic({ full: true, count: 3, procs: { a: proc, b: { ...proc, pid: 8 }, c: system } });
  assert.equal(list.children.length, 1);
  const [row] = list.children;
  assert.ok(row.title.includes(proc.path));
  assert.match(row.title, /PID 7, 8/);
  assert.doesNotMatch(row.innerHTML, /PID|×|<button/);
  assert.equal(row.querySelector(".dn").textContent, "↓ 4 КБ/с");
  assert.equal(row.querySelector(".up").textContent, "↑ 512 Б/с");
  assert.equal(row.querySelector(".global-total").textContent, "4 потока · 2,0 КБ всего");
  traffic({ procs: { b: { ...proc, pid: 8, downRate: 8192 } } });
  assert.equal(row.querySelector(".dn").textContent, "↓ 10 КБ/с");
  await press("ap-global-system");
  assert.equal(count.textContent, "2 приложения");
  assert.equal(list.children.length, 2);
  assert.match(card.querySelector(".global-system").textContent, /Скрыть системные/);
  assert.equal(summary.querySelector(".global-total").textContent, "3 потока · 300 Б всего");
  await press("ap-global-system");
  traffic({ removed: ["a"] });
  assert.deepEqual(list.children, [row]);
  assert.match(row.title, /PID 8$/);
  assert.equal(row.querySelector(".dn").textContent, "↓ 8 КБ/с");
  assert.equal(summary.querySelector(".global-total").textContent, "3 потока · 300 Б всего");
});

test("global traffic sorts by bytes at ten-second intervals and waits for mouseleave", async () => {
  const { ctx, event, press, list } = ui(snapshot("P1"));
  let now = 100, settle, deadline;
  ctx.Date = { now: () => now };
  ctx.setTimeout = (fn, delay) => { settle = fn; deadline = now + delay; return 1; };
  await press("ap-global-procs");
  const send = procs => event("rule_traffic", { global: { ...global, procs } });
  send({ a: proc, z: { ...other, down: 5000, downRate: 0, upRate: 0 } });
  const [z, a] = list.children;
  assert.equal(z.dataset.name, "Z.exe");
  for (let i = 1; i < 20; i++) {
    now += 500;
    send({ a: { ...proc, up: 10000 + i, downRate: 1024 * i } });
    assert.equal(a.querySelector(".dn").textContent, "↓ " + i + " КБ/с");
    assert.equal(list.children[0], z);
    assert.equal(deadline, 10100);
  }
  list.hover = true;
  now = deadline;
  settle();
  now += 500;
  send({ a: { ...proc, up: 15000 } });
  assert.equal(list.children[0], z);
  list.hover = false;
  list.onmouseleave();
  assert.equal(list.children[0], a);
  send({ z: { ...other, down: 20000 } });
  assert.equal(deadline, now + 10000);
  assert.equal(list.children[0], a);
  now = deadline;
  settle();
  assert.equal(list.children[0], z);
});

test("system rows stay below ordinary apps even with more traffic and late arrivals", async () => {
  const { event, list, press } = ui(snapshot("P1"));
  await press("ap-global-procs");
  await press("ap-global-system");
  const send = procs => event("rule_traffic", { global: { ...global, procs } });
  const system = { ...other, system: true, up: 90000, name: "System", app: "system" };
  send({ s: system, a: proc, t: { ...system, pid: 3, app: "svc", name: "Svc.exe", up: 99000 } });
  send({ z: other });
  assert.deepEqual(Array.from(list.children, r => r.dataset.name), ["A & B.exe", "Z.exe", "Svc.exe", "System"]);
  for (const [i, row] of list.children.entries()) {
    assert.equal(row.innerHTML.includes("Системное"), i >= 2);
    assert.equal(row.className.includes("system"), i >= 2);
  }
  assert.match(source("app.css"), /\.global-process:not\(\.system\) \+ \.global-process\.system[^}]*border-top: 1px/);
});

test("free card clicks and native keyboard button share selection without replacing the card", () => {
  const { ctx, ids } = ui(snapshot());
  ctx.cfg().rules.push({ process: "opera.exe", enabled: true, action: "proxy", proxy: "P1" });
  const button = element(), card = element({ ".ap-select": button }), bar = element();
  button.dataset = { act: "ap-select", i: "0" };
  button.parentElement = card;
  const unit = element({ ".ap-select": button });
  const update = () => ctx.apUpdateUnit(unit, { index: 0 }, 0);
  ids["ap-body"].querySelector = s => s === "[data-ap-selection]" ? bar : null;
  update();
  const initial = unit._sig;
  assert.match(initial, /<button class="ap-select" type="button"[^>]+aria-pressed="false"/);
  assert.doesNotMatch(initial, /ap-check|ap-slot/);
  assert.doesNotMatch(ctx.apRuleBodyHTML(0, true), /data-act="ap-select"/);
  const click = (control, action) => ctx.onClick({ target: { closest: s =>
    s === "[data-act]" ? action : s === ".ap-card" ? card : s.startsWith("button,") ? control : null } });
  click(null, null);
  update();
  assert.equal(unit._sig, initial);
  assert.equal(button.attrs["aria-pressed"], "true");
  assert.equal(card.classList.picked, true);
  assert.match(bar.innerHTML, /Выбрано правил: 1/);
  click({}, null);
  click({}, { dataset: { act: "ap-sub-toggle", i: "0" } });
  assert.match(bar.innerHTML, /Выбрано правил: 1/);
  click(button, button);
  update();
  assert.equal(button.attrs["aria-pressed"], "false");
  assert.equal(card.classList.picked, false);
  assert.equal(bar.innerHTML, "");
});
