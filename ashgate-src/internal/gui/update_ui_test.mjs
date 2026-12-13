import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const uiDir = path.join(__dirname, "ui");
const require = createRequire(import.meta.url);
const { createUpdateController, normalizeStatus } = require(path.join(uiDir, "update.js"));

function createFakeTimers() {
  let nextId = 1;
  const tasks = new Map();
  return {
    setTimeout(fn, ms) {
      const id = nextId++;
      tasks.set(id, { fn, ms });
      return id;
    },
    clearTimeout(id) {
      tasks.delete(id);
    },
    pendingCount() {
      return tasks.size;
    },
    async flushOne() {
      const first = tasks.entries().next();
      if (first.done) return false;
      const [id, task] = first.value;
      tasks.delete(id);
      await task.fn();
      return true;
    },
  };
}

function createFakeRowDOM() {
  let descText = "";
  let descClass = "d";
  let progHTML = "";
  let ctlHTML = "";
  let progWrites = 0;
  let ctlWrites = 0;
  let phaseAttr = "idle";

  const descEl = {
    get textContent() { return descText; },
    set textContent(v) { descText = String(v); },
    get className() { return descClass; },
    set className(v) { descClass = String(v); },
  };
  const progEl = {
    get innerHTML() { return progHTML; },
    set innerHTML(v) { progWrites++; progHTML = String(v); },
  };
  const ctlEl = {
    get innerHTML() { return ctlHTML; },
    set innerHTML(v) { ctlWrites++; ctlHTML = String(v); },
  };
  const rowEl = {
    setAttribute(name, val) {
      if (name === "data-phase") phaseAttr = String(val);
    },
    getAttribute(name) {
      return name === "data-phase" ? phaseAttr : null;
    },
    querySelector(sel) {
      if (sel === "[data-upd-desc]") return descEl;
      if (sel === "[data-upd-prog]") return progEl;
      if (sel === "[data-upd-ctl]") return ctlEl;
      return null;
    },
  };
  const pageEl = {
    _html: "",
    get innerHTML() {
      return `<div id="update-row" data-phase="${phaseAttr}">${descText}|${progHTML}|${ctlHTML}</div>`;
    },
  };
  const doc = {
    getElementById(id) {
      if (id === "update-row") return rowEl;
      if (id === "page") return pageEl;
      return null;
    },
  };
  return {
    doc,
    pageEl,
    rowEl,
    get descText() { return descText; },
    get descClass() { return descClass; },
    get progHTML() { return progHTML; },
    get ctlHTML() { return ctlHTML; },
    get progWrites() { return progWrites; },
    get ctlWrites() { return ctlWrites; },
    get phase() { return phaseAttr; },
  };
}

function deferred() {
  let resolve, reject;
  const promise = new Promise((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

test("index.html, app.js and app.css wire the separate update module cleanly", () => {
  const html = fs.readFileSync(path.join(uiDir, "index.html"), "utf8");
  const appJs = fs.readFileSync(path.join(uiDir, "app.js"), "utf8");
  const appCss = fs.readFileSync(path.join(uiDir, "app.css"), "utf8");

  const updPos = html.indexOf('<script src="update.js"></script>');
  const appPos = html.indexOf('<script src="app.js"></script>');
  assert.ok(updPos > 0, "index.html must include update.js");
  assert.ok(appPos > updPos, "update.js must load before app.js");

  assert.match(appJs, /window\.ashgateUpdate\.row\(\)/);
  assert.match(appJs, /window\.ashgateUpdate\.handleAction\(id\)/);
  assert.equal(appJs.includes("/api/update/"), false, "app.js must delegate update API calls to update.js");

  for (const sel of [".upd-ctl", ".upd-prog", ".upd-bar", ".upd-fill", "@keyframes upd-indet"]) {
    assert.ok(appCss.includes(sel), `app.css missing ${sel}`);
  }
});

test("update.js loads in a browser-like global lexical environment", async () => {
  const src = fs.readFileSync(path.join(uiDir, "update.js"), "utf8");
  const calls = [];
  const ctx = vm.createContext({
    setTimeout,
    clearTimeout,
    document: null,
    console,
  });
  ctx.window = ctx;
  vm.runInContext(
    `const DEMO = false;
     let state = { version: "0.9.34" };
     let page = "settings";
     function esc(s) { return String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;" }[c])); }
     function icon(name) { return "<svg data-ic='" + name + "'></svg>"; }
     function bytes(n) { return n + " Б"; }
     function showToast(msg) { globalThis.__lastToast = msg; }
     async function post(path) { globalThis.__calls.push(path); return { current: "0.9.34", latest: "0.9.35", available: true, installable: true }; }`,
    ctx
  );
  ctx.__calls = calls;
  vm.runInContext(src, ctx);

  assert.ok(ctx.window.ashgateUpdate, "window.ashgateUpdate should be defined");
  await ctx.window.ashgateUpdate.check();
  assert.deepEqual(calls, ["/api/update/check"]);
  const html = ctx.window.ashgateUpdate.row();
  assert.match(html, /data-act="update-download"/);
  assert.match(html, /data-act="update-open"/);
  assert.match(html, /Доступна версия 0\.9\.35/);
});

test("preserves existing check and open fallback when installable is false or omitted", async () => {
  const calls = [];
  const toasts = [];
  const ctrl = createUpdateController({
    post: async (p, ...rest) => {
      calls.push([p, ...rest]);
      if (p === "/api/update/check") {
        return {
          current: "0.9.34",
          latest: "0.9.35",
          available: true,
          notes: "Исправлены ошибки",
          url: "https://github.com/example/Ashgatev2/releases/tag/v0.9.35",
          installable: false,
        };
      }
      if (p === "/api/update/open") {
        return { ok: true };
      }
      throw new Error("unexpected " + p);
    },
    showToast: (m) => toasts.push(m),
  });

  // Initial idle state.
  let html = ctrl.row();
  assert.match(html, /Сравнить с последней версией на GitHub/);
  assert.match(html, /data-act="update-check"/);
  assert.doesNotMatch(html, /data-act="update-download"/);

  await ctrl.check();
  html = ctrl.row();
  assert.match(html, /Доступна версия 0\.9\.35\. Исправлены ошибки/);
  assert.match(html, /<button class="btn sm pri" type="button" data-act="update-open">Скачать<\/button>/);
  assert.match(html, /data-act="update-check"/);
  assert.doesNotMatch(html, /data-act="update-download"/);
  // Client never stores or renders the URL.
  assert.doesNotMatch(html, /github\.com\/example/);
  assert.equal("url" in ctrl.getState().checkRes, false);

  await ctrl.open();
  assert.deepEqual(calls, [
    ["/api/update/check"],
    ["/api/update/open"],
  ]);
  assert.deepEqual(toasts, []);
});

test("check up-to-date and check error states match existing Russian style", async () => {
  let fail = false;
  const ctrl = createUpdateController({
    post: async () => {
      if (fail) throw new Error("нет связи с GitHub");
      return { current: "0.9.34", latest: "0.9.34", available: false, installable: false };
    },
  });

  await ctrl.check();
  assert.match(ctrl.row(), /У вас последняя версия, 0\.9\.34/);
  assert.doesNotMatch(ctrl.row(), /class="d warn"/);

  fail = true;
  await ctrl.check();
  const errHtml = ctrl.row();
  assert.match(errHtml, /Не удалось проверить: нет связи с GitHub/);
  assert.match(errHtml, /class="d warn"/);
});

// GitHub answers 404 while the repository has no published release. The
// server reports that as a normal no-update result, so the UI must show the
// usual up-to-date status instead of turning it into an error.
test("no published release shows the normal up-to-date status", async () => {
  const ctrl = createUpdateController({
    getVersion: () => "0.9.30",
    post: async () => ({ current: "0.9.30", latest: "0.9.30", available: false, installable: false }),
  });

  await ctrl.check();
  const html = ctrl.row();
  assert.match(html, /У вас последняя версия, 0\.9\.30/);
  assert.doesNotMatch(html, /Не удалось проверить/);
  assert.doesNotMatch(html, /class="d warn"/);
});

test("one-click update happy path: check -> download -> status polls -> ready -> automatic apply", async () => {
  const timers = createFakeTimers();
  const dom = createFakeRowDOM();
  const calls = [];
  const statusQueue = [
    { version: "0.9.35", phase: "downloading", received: 0, total: 0 },
    { version: "0.9.35", phase: "downloading", received: 5 * 1024 * 1024, total: 10 * 1024 * 1024 },
    { version: "0.9.35", phase: "downloading", received: 10 * 1024 * 1024, total: 10 * 1024 * 1024 },
    { version: "0.9.35", phase: "ready", received: 10 * 1024 * 1024, total: 10 * 1024 * 1024 },
  ];

  const ctrl = createUpdateController({
    document: dom.doc,
    getPage: () => "settings",
    pollMs: 250,
    setTimeout: timers.setTimeout,
    clearTimeout: timers.clearTimeout,
    post: async (p, ...rest) => {
      // Only the displayed version can be echoed, never a URL or a path.
      const pinned = p === "/api/update/download" || p === "/api/update/apply";
      assert.deepEqual(rest, pinned ? [{ version: "0.9.35" }] : []);
      calls.push(p);
      if (p === "/api/update/check") {
        return {
          current: "0.9.34",
          latest: "0.9.35",
          available: true,
          notes: "Обновление в один клик",
          url: "https://github.com/example/release",
          installable: true,
        };
      }
      if (p === "/api/update/download") {
        return { version: "0.9.35", phase: "downloading", received: 0, total: 10 * 1024 * 1024 };
      }
      if (p === "/api/update/status") {
        return statusQueue.shift();
      }
      if (p === "/api/update/apply") {
        return { version: "0.9.35", phase: "applying", received: 10 * 1024 * 1024, total: 10 * 1024 * 1024 };
      }
      throw new Error("unexpected " + p);
    },
  });

  await ctrl.check();
  assert.match(dom.ctlHTML, /data-act="update-download">Обновить/);
  assert.match(dom.ctlHTML, /data-act="update-open">Скачать вручную/);
  assert.match(dom.ctlHTML, /data-act="update-check"/);

  await ctrl.download();
  assert.equal(dom.phase, "downloading");
  assert.match(dom.descText, /Загружаю обновление 0\.9\.35/);
  assert.match(dom.ctlHTML, /data-act="update-cancel">Отмена/);
  assert.equal(timers.pendingCount(), 1);
  const ctlWritesAfterStart = dom.ctlWrites;

  // Tick 1: total === 0 -> indeterminate progress bar; cancel button is NOT rebuilt.
  await timers.flushOne();
  assert.match(dom.progHTML, /upd-bar indet/);
  assert.match(dom.progHTML, /Подготовка загрузки/);
  assert.equal(dom.ctlWrites, ctlWritesAfterStart, "cancel button must stay stable during polling");

  // Tick 2: 50% determinate progress.
  await timers.flushOne();
  assert.match(dom.progHTML, /aria-valuenow="50"/);
  assert.match(dom.progHTML, /width:50%/);
  assert.match(dom.progHTML, /5,0 МБ из 10,0 МБ \(50%\)/);
  assert.equal(dom.ctlWrites, ctlWritesAfterStart, "cancel button must stay stable during polling");
  assert.equal(dom.pageEl._html, dom.pageEl.innerHTML, "#page cache stays synced");

  // Tick 3: 100% still downloading.
  await timers.flushOne();
  assert.match(dom.progHTML, /aria-valuenow="100"/);

  // Tick 4: ready -> automatically calls /api/update/apply -> transitions to applying.
  await timers.flushOne();
  assert.equal(dom.phase, "applying");
  assert.match(dom.descText, /Устанавливаю обновление/);
  assert.match(dom.ctlHTML, /disabled>Установка…/);
  assert.equal(timers.pendingCount(), 0, "no further polls after applying");

  assert.deepEqual(calls, [
    "/api/update/check",
    "/api/update/download",
    "/api/update/status",
    "/api/update/status",
    "/api/update/status",
    "/api/update/status",
    "/api/update/apply",
  ]);
});

test("download returning ready immediately triggers automatic apply without status poll", async () => {
  const timers = createFakeTimers();
  const calls = [];
  const ctrl = createUpdateController({
    setTimeout: timers.setTimeout,
    clearTimeout: timers.clearTimeout,
    post: async (p) => {
      if (p === "/api/update/check") return { latest: "0.9.35", available: true, installable: true };
      calls.push(p);
      if (p === "/api/update/download") return { version: "0.9.35", phase: "ready", received: 1024, total: 1024 };
      if (p === "/api/update/apply") return { version: "0.9.35", phase: "applying", received: 1024, total: 1024 };
      throw new Error("unexpected " + p);
    },
  });

  await ctrl.check();
  await ctrl.download();
  assert.deepEqual(calls, ["/api/update/download", "/api/update/apply"]);
  assert.equal(ctrl.getState().job.phase, "applying");
  assert.equal(timers.pendingCount(), 0);
});

test("stale ready status cannot install a different version", async () => {
  const calls = [];
  const ctrl = createUpdateController({
    post: async (path) => {
      calls.push(path);
      if (path === "/api/update/check") return { latest: "0.9.36", available: true, installable: true };
      return { version: "0.9.35", phase: "ready" };
    },
  });
  await ctrl.check();
  await ctrl.download();
  assert.equal(ctrl.getState().job.phase, "error");
  assert.deepEqual(calls, ["/api/update/check", "/api/update/download"]);
});

test("cancel stops polling and ignores stale in-flight ready response (never auto-applies)", async () => {
  const timers = createFakeTimers();
  const dom = createFakeRowDOM();
  const calls = [];
  const inflightStatus = deferred();
  const inflightCancel = deferred();

  const ctrl = createUpdateController({
    document: dom.doc,
    setTimeout: timers.setTimeout,
    clearTimeout: timers.clearTimeout,
    post: (p) => {
      calls.push(p);
      if (p === "/api/update/check") {
        return Promise.resolve({ current: "0.9.34", latest: "0.9.35", available: true, installable: true });
      }
      if (p === "/api/update/download") {
        return Promise.resolve({ version: "0.9.35", phase: "downloading", received: 100, total: 1000 });
      }
      if (p === "/api/update/status") {
        return inflightStatus.promise;
      }
      if (p === "/api/update/cancel") {
        return inflightCancel.promise;
      }
      throw new Error("unexpected " + p);
    },
  });

  await ctrl.check();
  await ctrl.download();
  // Fire poll so /api/update/status is in flight.
  const pollPromise = timers.flushOne();
  assert.deepEqual(calls, ["/api/update/check", "/api/update/download", "/api/update/status"]);

  // User clicks cancel while status poll is still in flight.
  const cancelPromise = ctrl.cancel();
  assert.match(dom.ctlHTML, /disabled>Отменяю…/);
  assert.equal(timers.pendingCount(), 0);

  // Stale status resolves with "ready" — MUST be ignored and MUST NOT call /api/update/apply!
  inflightStatus.resolve({ version: "0.9.35", phase: "ready", received: 1000, total: 1000 });
  await pollPromise;
  assert.equal(calls.includes("/api/update/apply"), false, "cancelled download must never auto-apply");

  // Cancel completes.
  inflightCancel.resolve({ phase: "cancelled", received: 100, total: 1000 });
  await cancelPromise;

  assert.equal(dom.phase, "cancelled");
  assert.match(dom.descText, /Загрузка обновления 0\.9\.35 отменена/);
  assert.match(dom.ctlHTML, /data-act="update-download">Обновить/);
  assert.match(dom.ctlHTML, /data-act="update-open">Скачать вручную/);
  assert.equal(timers.pendingCount(), 0);
});

test("error phase offers retry and manual open fallback, and retry recovers cleanly", async () => {
  const timers = createFakeTimers();
  const dom = createFakeRowDOM();
  let attempt = 0;
  const calls = [];

  const ctrl = createUpdateController({
    document: dom.doc,
    setTimeout: timers.setTimeout,
    clearTimeout: timers.clearTimeout,
    post: async (p) => {
      calls.push(p);
      if (p === "/api/update/check") {
        return { current: "0.9.34", latest: "0.9.35", available: true, installable: true };
      }
      if (p === "/api/update/download") {
        attempt++;
        return { version: "0.9.35", phase: "downloading", received: 0, total: 2048 };
      }
      if (p === "/api/update/status") {
        if (attempt === 1) {
          return { phase: "error", received: 512, total: 2048, error: "контрольная сумма не совпала" };
        }
        return { version: "0.9.35", phase: "ready", received: 2048, total: 2048 };
      }
      if (p === "/api/update/apply") {
        return { version: "0.9.35", phase: "applying", received: 2048, total: 2048 };
      }
      throw new Error("unexpected " + p);
    },
  });

  await ctrl.check();
  await ctrl.download();
  await timers.flushOne();

  assert.equal(dom.phase, "error");
  assert.equal(dom.descClass, "d warn");
  assert.match(dom.descText, /Ошибка обновления: контрольная сумма не совпала/);
  assert.match(dom.ctlHTML, /data-act="update-download">Повторить/);
  assert.match(dom.ctlHTML, /data-act="update-open">Скачать вручную/);
  assert.equal(timers.pendingCount(), 0);

  // Retry succeeds and auto-applies.
  await ctrl.download();
  await timers.flushOne();
  assert.equal(dom.phase, "applying");
  assert.equal(calls.filter((c) => c === "/api/update/apply").length, 1);
});

test("apply error transitions cleanly to error state with retry and manual fallback", async () => {
  const ctrl = createUpdateController({
    post: async (p) => {
      if (p === "/api/update/check") {
        return { current: "0.9.34", latest: "0.9.35", available: true, installable: true };
      }
      if (p === "/api/update/download") {
        return { version: "0.9.35", phase: "ready", received: 1024, total: 1024 };
      }
      if (p === "/api/update/apply") {
        throw new Error("установка отменена пользователем");
      }
      throw new Error("unexpected " + p);
    },
  });

  await ctrl.check();
  await ctrl.download();

  const st = ctrl.getState();
  assert.equal(st.job.phase, "error");
  assert.equal(st.job.error, "установка отменена пользователем");
  const html = ctrl.row();
  assert.match(html, /class="d warn"/);
  assert.match(html, /Повторить/);
  assert.match(html, /Скачать вручную/);
});

test("escapes untrusted strings in notes, version and error messages", async () => {
  const ctrl = createUpdateController({
    post: async (p) => {
      if (p === "/api/update/check") {
        return {
          current: "0.9.34",
          latest: '0.9.35"><img src=x onerror=1>',
          available: true,
          notes: "<script>alert(1)</script>",
          installable: true,
        };
      }
      if (p === "/api/update/download") {
        throw new Error("<b>bad</b>");
      }
      throw new Error("unexpected " + p);
    },
  });

  await ctrl.check();
  let html = ctrl.row();
  assert.doesNotMatch(html, /<script>/);
  assert.doesNotMatch(html, /<img /);
  assert.match(html, /&lt;script&gt;alert\(1\)&lt;\/script&gt;/);

  await ctrl.download();
  html = ctrl.row();
  assert.doesNotMatch(html, /<b>bad<\/b>/);
  assert.match(html, /&lt;b&gt;bad&lt;\/b&gt;/);
});

test("DEMO mode never sends update API requests", async () => {
  const calls = [];
  const toasts = [];
  const ctrl = createUpdateController({
    isDemo: () => true,
    getVersion: () => "0.9.34",
    post: async (p) => { calls.push(p); return {}; },
    showToast: (m) => toasts.push(m),
  });

  await ctrl.check();
  await ctrl.open();
  await ctrl.download();
  await ctrl.cancel();

  assert.deepEqual(calls, []);
  assert.match(ctrl.row(), /У вас последняя версия, 0\.9\.34/);
  assert.deepEqual(toasts, ["Демонстрация: обновление выключено"]);
});

test("normalizeStatus handles malformed values safely", () => {
  assert.deepEqual(normalizeStatus(null), { phase: "idle", received: 0, total: 0, error: "" });
  assert.deepEqual(normalizeStatus({ phase: "DOWNLOADING", received: -5, total: "NaN" }), {
    phase: "downloading",
    received: 0,
    total: 0,
    error: "",
  });
  assert.deepEqual(normalizeStatus({ phase: "bogus", error: "boom" }), {
    phase: "error",
    received: 0,
    total: 0,
    error: "boom",
  });
});

test("handleAction dispatches known update actions and ignores unknown ones", async () => {
  const calls = [];
  const ctrl = createUpdateController({
    post: async (p) => {
      calls.push(p);
      if (p === "/api/update/check") return { current: "1.0.0", latest: "1.0.1", available: true, installable: true };
      if (p === "/api/update/download") return { version: "1.0.1", phase: "downloading", received: 0, total: 10 };
      if (p === "/api/update/cancel") return { phase: "cancelled", received: 0, total: 10 };
      if (p === "/api/update/open") return { ok: true };
      return { phase: "idle", received: 0, total: 0 };
    },
  });

  assert.equal(ctrl.handleAction("update-unknown"), false);
  assert.equal(ctrl.handleAction("update-check"), true);
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(ctrl.handleAction("update-open"), true);
  assert.equal(ctrl.handleAction("update-download"), true);
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(ctrl.handleAction("update-cancel"), true);
  await new Promise((r) => setTimeout(r, 10));
  ctrl.destroy();

  assert.deepEqual(calls, [
    "/api/update/check",
    "/api/update/open",
    "/api/update/download",
    "/api/update/cancel",
  ]);
});
