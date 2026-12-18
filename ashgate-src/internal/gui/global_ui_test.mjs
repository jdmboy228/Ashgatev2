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
    children: [], dataset: {}, innerHTML: "", textContent: "", attrs: {},
    classList: { toggle() {} }, setAttribute(key, value) { this.attrs[key] = value; },
    querySelector: s => parts[s] || null, querySelectorAll: () => [],
    replaceChildren(...children) { this.children = children; },
    appendChild(child) { this.children.push(child); child.parent = this; },
    remove() { this.parent.children.splice(this.parent.children.indexOf(this), 1); },
  };
}
const counters = () => element({ ".dn": element(), ".up": element(), ".global-total": element() });
function ui(initial, storage = new Map()) {
  const calls = [], summary = counters(), list = element(), detail = element(), count = element();
  const toggle = element({ span: count });
  const card = element({ ".global-summary": summary, ".global-name": element(), ".global-toggle": toggle,
    "#global-detail": detail, "#global-list": list, ".global-empty": element() });
  const ids = { "ap-global": card, "global-list": list, "ap-routing": element(), "ap-body": element(),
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
    ctx, ids, summary, count, toggle, card, detail, list, calls, event,
    view: () => calls.filter(c => c.url === "/api/events/view").at(-1).body,
    saves: () => calls.filter(c => c.url === "/api/config").map(c => c.body.config.globalProxy),
    press: (act, extra = {}) => ctx.onClick({ target: { closest: s => s === "[data-act]" ? { dataset: { act, ...extra } } : null } }),
  };
}

test("Apps and sidebar switch the same route, prompt on first use and remember a renamed choice", async () => {
  const storage = new Map();
  const { ctx, ids, press, saves, card } = ui(snapshot(), storage);
  assert.match(ids.page.innerHTML, /<h1>Приложения.*?id="ap-routing".*?id="ap-global".*?id="ap-body"/s);
  assert.match(ids["ap-routing"].innerHTML, /По приложениям.*Весь ПК/);
  assert.doesNotMatch(ctx.settingsHTML(), /route-mode|global-proxy/);
  await press("seg", { key: "route-mode", value: "global" });
  assert.match(ids.modal.innerHTML, /Выберите прокси.*P1.*42 мс.*P2.*351 мс/s);
  assert.deepEqual(saves(), []);
  await press("global-set", { name: "P2" });
  assert.equal(card.inert, false);
  assert.match(ids["side-card"].innerHTML, /global-toggle.*Весь компьютер · P2.*side-power/s);
  assert.match(ids["ap-routing"].innerHTML, /P2.*медленно · 351 мс/);
  assert.match(ids["ap-body"].innerHTML, /Отдельных правил пока нет/);
  ctx.applySettings(ctx.cfg(), { dnsMode: "proxy" });
  assert.equal(ctx.cfg().globalProxy, "P2");
  await press("global-toggle");
  assert.equal(card.inert, true);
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
  assert.equal(single.card.inert, true);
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
  assert.equal(card.querySelector(".global-name").textContent, "P1");
  const again = ui(snapshot(), storage);
  await again.press("global-toggle");
  assert.deepEqual(again.saves(), ["P1"]);
});

const proc = { pid: 7, name: "A & B.exe", path: "C:\\Test\\A & B.exe", flows: 2, up: 512, down: 512, upRate: 256, downRate: 2048 };
const global = { proxy: "P1", count: 2, up: 100, down: 200, upRate: 4096, downRate: 1024, flows: 3 };
test("global deltas preserve process rows and order, replace full sets, ignore missing and mismatched summaries", () => {
  const { event, summary, list, toggle, count, press, calls, view } = ui(snapshot("P1"));
  const traffic = data => event("rule_traffic", { global: { ...global, ...data } });
  assert.equal(view().globalProcs, false);
  traffic({ procs: { "7:1": proc } });
  assert.equal(list.children.length, 0);
  assert.equal(count.textContent, "2 процесса");
  assert.equal(summary.querySelector(".up").textContent, "↑ 4 КБ/с");
  assert.equal(summary.querySelector(".global-total").textContent, "3 потока · 300 Б всего");
  press("ap-global-procs");
  assert.equal(toggle.attrs["aria-expanded"], "true");
  assert.equal(view().globalProcs, true);
  traffic({ full: true, procs: { "7:1": proc, "9:2": { ...proc, pid: 9 } } });
  const [a, b] = list.children;
  assert.match(a.innerHTML, /A &amp; B.exe/);
  assert.ok(calls.some(c => c.url === "/api/icon?path=" + encodeURIComponent(proc.path)));
  assert.equal(a.querySelector(".global-total").textContent, "2 потока · 1,0 КБ всего");
  traffic({ procs: { "9:2": { ...proc, pid: 9, downRate: 8192 } } });
  assert.equal(list.children[0], a);
  assert.equal(list.children[1], b);
  assert.equal(b.querySelector(".dn").textContent, "↓ 8 КБ/с");
  event("state", snapshot("P1"));
  event("rule_traffic", { rules: {} });
  traffic({ proxy: "P2", count: 0, full: true });
  assert.equal(count.textContent, "2 процесса");
  assert.equal(list.children[1], b);
  traffic({ removed: ["7:1"], procs: { "7:3": proc } });
  assert.equal(list.children[0], b);
  assert.notEqual(list.children[1], a);
  traffic({ full: true, count: 1, procs: { "9:2": { ...proc, pid: 9 } } });
  assert.equal(list.children.length, 1);
  assert.equal(list.children[0], b);
  traffic({ full: true, count: 0 });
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
    assert.equal(card.inert, !next.running || !next.config.globalProxy);
    event("rule_traffic", { global });
    event("state", snapshot("P1"));
    assert.equal(detail.inert, true);
    assert.equal(list.children.length, 0);
    assert.equal(count.textContent, "0 процессов");
    press("ap-global-procs");
  }
});
