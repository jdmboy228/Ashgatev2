import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { fileURLToPath } from "node:url";

const uiDir = path.join(path.dirname(fileURLToPath(import.meta.url)), "ui");
const appJs = fs.readFileSync(path.join(uiDir, "app.js"), "utf8");

const setStart = appJs.indexOf("function setHTML(el, html) {");
const setEnd = appJs.indexOf("\n// Fluent icons", setStart);
const compatStart = appJs.indexOf("let compatState =");
const compatEnd = appJs.indexOf("function aboutRow()");
assert.ok(setStart > 0 && setEnd > setStart, "setHTML not found in app.js");
assert.ok(compatStart > 0 && compatEnd > compatStart, "compat section not found in app.js");
const setSrc = appJs.slice(setStart, setEnd);
const compatSrc = appJs.slice(compatStart, compatEnd);
const TITLE = "Конфликтующие сетевые программы";

function deferred() {
  let resolve, reject;
  const promise = new Promise((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

function createCompat() {
  const calls = [];
  const queue = [];
  const rows = {};
  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const ctx = {
    DEMO: false,
    page: "settings",
    document: {
      getElementById(id) {
        if (id === "page") return { _html: "", innerHTML: "" };
        if (id === "compat-group") return { _html: "", innerHTML: "" };
        return null;
      },
    },
    esc,
    icon: () => "",
    badge: (label) => esc(label),
    row: (ic, title, desc, ctl, warn) => {
      rows[title] = { desc, ctl, warn };
      return "";
    },
    group: (title, list) => list.join(""),
    fillSettings() {},
    getJSON(p, opts) {
      calls.push({ p, opts });
      const next = queue.shift();
      if (!next) throw new Error("unexpected request " + p);
      return next.promise;
    },
  };
  vm.createContext(ctx);
  vm.runInContext(setSrc + "\n" + compatSrc, ctx);
  return {
    ctx,
    calls,
    conflict: () => rows[TITLE] || {},
    enqueue() {
      const d = deferred();
      queue.push(d);
      return d;
    },
  };
}

const flush = () => new Promise((resolve) => setImmediate(resolve));

function assertButton(ctl, loading) {
  const start = ctl.indexOf("<button");
  const end = ctl.indexOf("</button>", start);
  assert.ok(start >= 0 && end > start, "recheck button must be rendered");
  const btn = ctl.slice(start, end);
  assert.ok(btn.includes(">Проверить снова"), "button label must stay constant");
  assert.equal(btn.includes("disabled"), loading);
  assert.equal(btn.includes("is-loading"), loading);
  assert.equal(btn.includes(`aria-busy="${loading}"`), true);
}

test("recheck keeps the previous success result, indicator and disabled button while pending", async () => {
  const h = createCompat();
  const first = h.enqueue();
  h.ctx.loadCompat(false);
  first.resolve({ conflicts: [{ label: "v2rayN", name: "v2rayN.exe", pid: 10 }], antiCheats: [], hvciEnabled: false });
  await flush();

  const before = h.conflict();
  assert.ok(before.desc.includes("Обнаружены программы"));
  assert.ok(before.ctl.includes("1 обнаружено"));
  assertButton(before.ctl, false);

  const second = h.enqueue();
  h.ctx.loadCompat(true);
  h.ctx.loadCompat(true);
  assert.equal(h.calls.length, 2, "second click while loading must not send another request");

  const during = h.conflict();
  assert.equal(during.desc, before.desc);
  assert.ok(during.ctl.includes("1 обнаружено"));
  assertButton(during.ctl, true);

  second.resolve({ conflicts: [], antiCheats: [], hvciEnabled: false });
  await flush();
  const after = h.conflict();
  assert.ok(after.desc.includes("Конфликтующих сетевых программ не обнаружено"));
  assert.ok(after.ctl.includes("конфликтов не найдено"));
  assertButton(after.ctl, false);
});

test("recheck keeps the previous error result until the new answer arrives", async () => {
  const h = createCompat();
  const first = h.enqueue();
  h.ctx.loadCompat(false);
  first.reject(new Error("нет связи"));
  await flush();

  const before = h.conflict();
  assert.ok(before.desc.includes("Не удалось выполнить проверку: нет связи"));
  assert.ok(before.ctl.includes("ошибка"));
  assertButton(before.ctl, false);

  const second = h.enqueue();
  h.ctx.loadCompat(true);
  assert.equal(h.calls.length, 2);

  const during = h.conflict();
  assert.equal(during.desc, before.desc);
  assert.ok(during.ctl.includes("ошибка"));
  assertButton(during.ctl, true);

  second.resolve({ conflicts: [], antiCheats: [], hvciEnabled: false });
  await flush();
  const after = h.conflict();
  assert.ok(after.desc.includes("Конфликтующих сетевых программ не обнаружено"));
  assert.ok(after.ctl.includes("конфликтов не найдено"));
  assertButton(after.ctl, false);
});
