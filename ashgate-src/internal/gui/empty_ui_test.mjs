import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import vm from "node:vm";

const uiDir = new URL("./ui/", import.meta.url);
const appsSrc = readFileSync(new URL("apps.js", uiDir), "utf8");
const appSrc = readFileSync(new URL("app.js", uiDir), "utf8");
const appNoMain = appSrc.slice(0, appSrc.lastIndexOf("main();"));
const P = { name: "P1", type: "socks5", address: "127.0.0.1:1080" };
const R = { process: "Notes.exe", action: "direct", enabled: true };
const flush = () => new Promise((r) => setImmediate(r));

function el(init) {
  return Object.assign({
    innerHTML: "", textContent: "", hidden: false, value: "", dataset: {}, style: {}, className: "", id: "",
    classList: { add() {}, remove() {}, toggle() {}, contains: () => false },
    addEventListener() {}, removeEventListener() {}, querySelector: () => null, querySelectorAll: () => [], contains: () => false, focus() {},
  }, init || {});
}
const btn = (act, cls, text) => el({ dataset: { act }, className: cls, textContent: text || "" });

function createUi() {
  const calls = [], mounted = { tab: null }, bodyListeners = {};
  const search = el({ id: "ap-q" }), searchWrap = el();
  const apWindows = btn("ap-windows", "btn secondary", "Из окон");
  const apAdd = btn("ap-add", "btn pri", "Добавить");
  const apMore = btn("head-more", "iconbtn head-more", "Ещё");
  const apHead = el({ id: "ap-head" });
  apHead.querySelector = (s) => (s === ".ap-search" ? searchWrap : null);
  apHead.querySelectorAll = () => [apWindows, apAdd, apMore];
  const probe = btn("probe-all", "btn secondary", "Проверить все");
  const paste = btn("paste-vless", "btn secondary", "Вставить ссылку");
  const proxyAdd = btn("proxy-add", "btn pri", "Добавить");
  const proxyHead = el({ id: "proxy-head" });
  proxyHead.querySelector = (s) => (s === '[data-act="proxy-add"]' ? proxyAdd : null);
  const apBody = el(), proxyBody = el(), modalEl = el(), body = el();
  body.addEventListener = (t, fn) => { (bodyListeners[t] ||= []).push(fn); };
  const ids = { modal: modalEl, page: el(), app: el(), tray: el(), toast: el(), menu: el(), "ap-portal": el(), offline: el(), nav: el(), "nav-foot": el(), "side-card": el() };
  const doc = {
    body, activeElement: null, hidden: false,
    getElementById(id) {
      const map = {
        "proxy-table": mounted.tab === "proxies" && proxyBody, "ap-body": mounted.tab === "rules" && apBody,
        "ap-head": mounted.tab === "rules" && apHead, "proxy-head": mounted.tab === "proxies" && proxyHead,
        "ap-q": mounted.tab === "rules" && search,
      };
      return id in map ? (map[id] || null) : (ids[id] || (ids[id] = el()));
    },
    querySelector(sel) {
      if (sel === "#page .head-actions") return mounted.tab === "rules" ? apHead : mounted.tab === "proxies" ? proxyHead : null;
      if (sel === '[data-act="probe-all"]') return mounted.tab === "proxies" ? probe : null;
      return null;
    },
    querySelectorAll(sel) {
      if (sel !== ".head-actions .btn.secondary") return [];
      return mounted.tab === "rules" ? [apWindows] : mounted.tab === "proxies" ? [probe, paste] : [];
    },
    addEventListener() {}, removeEventListener() {}, createElement: () => el(), execCommand() {},
  };
  const ctx = vm.createContext({
    console, URL, URLSearchParams, Intl, location: { search: "", hash: "" },
    window: { __ashgateToken: "", addEventListener() {}, removeEventListener() {}, innerWidth: 1100, innerHeight: 720 },
    navigator: { clipboard: { readText: async () => "" } }, FLUENT: {}, document: doc,
    setInterval: () => 0, clearInterval() {}, setTimeout: () => 0, clearTimeout() {},
    requestAnimationFrame: () => 0, fetch: async () => ({ ok: true, json: async () => ({}) }),
    __calls: calls, __mounted: mounted,
    __dom: { apHead, apWindows, apAdd, apMore, searchWrap, search, proxyAdd, proxyHead, probe, paste, apBody, proxyBody, modal: modalEl },
  });
  vm.runInContext(appsSrc, ctx);
  vm.runInContext(appNoMain, ctx);
  vm.runInContext(`
    let __menu = [], __renders = 0;
    const __apBody = __dom.apBody, __proxyBody = __dom.proxyBody;
    post = async (p) => { __calls.push(p); return {}; };
    saveConfig = async () => ({}); notifyView = () => {}; refresh = async () => {}; getJSON = async () => []; showToast = () => {};
    openMenu = (anchor, items) => { __menu = items; };
    render = () => { __renders++; if (page === "rules") fillApps(); else if (page === "proxies") fillProxies(); };
    __api = {
      state(proxies, rules, running) {
        state = { running: !!running, config: { proxies: (proxies || []).slice(), rules: (rules || []).slice(), groups: [], dns: {} }, checks: {}, subs: {}, bridges: {}, events: [], killSwitch: { on: false } };
      },
      mount(tab) {
        __mounted.tab = tab; page = tab; built = ""; __menu = []; document.activeElement = null;
        for (const b of [__apBody, __proxyBody, __dom.modal]) { b.innerHTML = ""; b._html = undefined; b._apMode = undefined; }
        if (tab === "rules") fillApps(); else fillProxies();
      },
      get modal() { return modal; },
      get page() { return page; },
      get apQuery() { return apQuery; },
      get menu() { return __menu; },
      get config() { return state.config; },
      visible() { return (cfg().rules || []).filter((r) => apMatches(r)).map((r) => r.process); },
      render() { render(); },
      startStop, onClick, appsInput, appsClick, apAddRule, fillProxies, fillApps, bootChrome, deleteProxy, proxiesHTML, routingHTML, renameProxyRefs, proxyInUse,
    };
  `, ctx);
  return { api: ctx.__api, doc, dom: ctx.__dom, calls, bodyListeners };
}

const make = (proxies, rules, tab = "rules", running = false) => {
  const ui = createUi();
  ui.api.state(proxies, rules, running);
  ui.api.mount(tab);
  return ui;
};
function press(api, act, extra) {
  const target = { dataset: Object.assign({ act }, extra || {}) };
  api.onClick({ detail: 0, target: { classList: { contains: () => false }, closest: (s) => (s === "[data-act]" ? target : null) } });
}
const appFlags = (ui) => [ui.dom.searchWrap.hidden, ui.dom.apWindows.hidden, ui.dom.apAdd.hidden, ui.dom.apMore.hidden];

test("пустой запуск: окно, действия, закрытие, без /api/start", async () => {
  const ui = make([], [], "proxies");
  ui.api.startStop();
  assert.equal(ui.api.modal.kind, "start-empty");
  assert.deepEqual(ui.calls, []);
  for (const s of ["Нет активных прокси и приложений", "Добавить прокси", "Добавить приложение", "Закрыть"]) {
    assert.ok(ui.dom.modal.innerHTML.includes(s), s);
  }
  press(ui.api, "cancel");
  assert.equal(ui.api.modal, null);

  const proxyUi = make([], [], "rules");
  proxyUi.api.startStop();
  press(proxyUi.api, "start-empty-proxy");
  assert.equal(proxyUi.api.modal.kind, "proxy");
  assert.equal(proxyUi.api.page, "proxies");

  const appUi = make([], [], "proxies");
  appUi.api.startStop();
  press(appUi.api, "start-empty-app");
  await flush();
  assert.equal(appUi.api.modal.kind, "ap-add");
  assert.equal(appUi.api.page, "rules");
});

test("старт с непустой коллекцией, остановка и обе UI-точки старта", async () => {
  for (const [proxies, rules] of [[[P], []], [[], [R]], [[P], [R]]]) {
    const ui = make(proxies, rules, "proxies");
    ui.api.startStop();
    assert.deepEqual(ui.calls, ["/api/start"]);
    assert.equal(ui.api.modal, null);
    await flush();
  }
  const stopUi = make([], [], "proxies", true);
  stopUi.api.startStop();
  assert.deepEqual(stopUi.calls, ["/api/stop"]);
  await flush();

  const ks = make([], [], "rules");
  press(ks.api, "ks-start");
  assert.equal(ks.api.modal.kind, "start-empty");
  assert.deepEqual(ks.calls, []);

  for (const running of [false, true]) {
    const side = make([], [], "rules", running);
    side.api.bootChrome();
    side.bodyListeners.click.at(-1)({ target: { closest: (s) => (s === "#side-power" ? {} : null) } });
    assert.equal(side.api.modal && side.api.modal.kind, running ? null : "start-empty");
    assert.deepEqual(side.calls, running ? ["/api/stop"] : []);
    await flush();
  }
});

test("шапка, центр, поиск и узкое меню для всех комбинаций коллекций", () => {
  for (const [proxies, rules] of [[[], []], [[P], []], [[], [R]], [[P], [R]]]) {
    const empty = !proxies.length && !rules.length, noApps = !rules.length;
    const ui = make(proxies, rules);
    assert.deepEqual(appFlags(ui), [noApps, empty, empty, empty]);
    if (noApps) {
      assert.equal(ui.dom.apBody.innerHTML.includes('data-act="ap-add"'), empty);
      assert.equal(ui.dom.apBody.innerHTML.includes('data-act="ap-windows"'), empty);
    } else assert.ok(!ui.dom.apBody.innerHTML.includes('data-act="ap-add"'));
    press(ui.api, "head-more");
    assert.deepEqual([...ui.api.menu].map((x) => x.id), empty ? [] : ["ap-windows"]);

    const pui = make(proxies, rules, "proxies");
    assert.equal(pui.dom.proxyAdd.hidden, empty);
    assert.ok(pui.api.proxiesHTML().includes('data-act="paste-vless"'));
    assert.equal(pui.dom.proxyBody.innerHTML.includes('data-act="proxy-add"'), !proxies.length && empty);
    press(pui.api, "head-more");
    assert.deepEqual([...pui.api.menu].map((x) => x.id), ["probe-all", "paste-vless"]);
  }
});

test("изменения без навигации, удаление последнего объекта и сброс фильтра", async () => {
  const ui = make([], []);
  ui.api.apAddRule({ process: "Notes.exe", action: "direct" });
  assert.equal(ui.api.page, "rules");
  assert.deepEqual(appFlags(ui), [false, false, false, false]);
  assert.deepEqual(ui.api.visible(), ["Notes.exe"]);
  await flush();

  ui.doc.activeElement = ui.dom.search;
  ui.api.appsInput({ target: { id: "ap-q", value: "zzz" } });
  assert.equal(ui.api.apQuery, "zzz");
  assert.deepEqual(appFlags(ui), [false, false, false, false]);
  assert.equal(ui.doc.activeElement, ui.dom.search);
  assert.deepEqual(ui.api.visible(), []);
  await flush();

  ui.api.appsClick("ap-del", { dataset: { i: "0" } });
  assert.equal(ui.api.apQuery, "");
  assert.equal(ui.dom.search.value, "");
  assert.deepEqual(appFlags(ui), [true, true, true, true]);
  assert.ok(ui.dom.apBody.innerHTML.includes('data-act="ap-add"'));
  await flush();

  ui.api.apAddRule({ process: "Fresh.exe", action: "direct" });
  assert.equal(ui.api.apQuery, "");
  assert.deepEqual(ui.api.visible(), ["Fresh.exe"]);
  assert.deepEqual(appFlags(ui), [false, false, false, false]);
  await flush();

  const mix = make([P], [R]);
  mix.api.appsInput({ target: { id: "ap-q", value: "zzz" } });
  mix.api.appsClick("ap-del", { dataset: { i: "0" } });
  assert.equal(mix.api.apQuery, "");
  assert.deepEqual(appFlags(mix), [true, false, false, false]);
  assert.ok(!mix.dom.apBody.innerHTML.includes('data-act="ap-add"'));
  mix.api.apAddRule({ process: "Fresh.exe", action: "direct" });
  assert.deepEqual(mix.api.visible(), ["Fresh.exe"]);
  assert.deepEqual(appFlags(mix), [false, false, false, false]);
  await flush();
});

test("прокси: удаление последнего и отложенный fillProxies на чужой вкладке", () => {
  const ui = make([], [], "proxies");
  assert.equal(ui.dom.proxyAdd.hidden, true);
  assert.ok(ui.dom.proxyBody.innerHTML.includes('data-act="proxy-add"'));
  ui.api.config.proxies.push(P);
  ui.api.render();
  assert.equal(ui.dom.proxyAdd.hidden, false);
  assert.ok(!ui.dom.proxyBody.innerHTML.includes('data-act="proxy-add"'));
  ui.api.deleteProxy(0);
  assert.equal(ui.api.modal.kind, "confirm");
  ui.api.modal.run();
  assert.equal(ui.dom.proxyAdd.hidden, true);
  assert.ok(ui.dom.proxyBody.innerHTML.includes('data-act="proxy-add"'));

  const other = make([P], []);
  other.dom.apHead.innerHTML = "APPS";
  const before = appFlags(other);
  other.api.fillProxies();
  assert.equal(other.dom.apHead.innerHTML, "APPS");
  assert.deepEqual(appFlags(other), before);

  const other2 = make([], [R], "proxies");
  other2.dom.proxyHead.innerHTML = "PROXIES";
  other2.api.fillApps();
  assert.equal(other2.dom.proxyHead.innerHTML, "PROXIES");
  assert.equal(other2.dom.proxyAdd.hidden, false);
});

test("global routing handles empty lists, proxy renames and deletion", () => {
  const { api } = createUi();
  api.state([], []);
  assert.match(api.routingHTML(api.config, []), /Сначала добавьте прокси/);
  api.state([P], []);
  api.config.globalProxy = "P1";
  assert.ok(api.proxyInUse("P1"));
  api.renameProxyRefs("P1", "New");
  assert.equal(api.config.globalProxy, "New");
  assert.match(api.routingHTML(api.config, ["New"]), /Весь компьютер · New/);
  assert.match(api.routingHTML(api.config, []), /Прокси недоступен/);
});
