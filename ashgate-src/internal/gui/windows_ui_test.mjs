import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import vm from "node:vm";

const source = readFileSync(new URL("./ui/apps.js", import.meta.url), "utf8");
const user = {
  name: "Notes.exe",
  displayName: "Example Notes",
  title: "Draft 1 — Private Tab",
  path: "D:/Apps/Notes.exe",
  pid: 11,
  window: true,
};
const system = {
  name: "Panel.exe",
  displayName: "System Panel",
  title: "Control Panel",
  path: "D:/WinRoot/Panel.exe",
  pid: 12,
  window: true,
  system: true,
};

function picker(apps) {
  const rules = [];
  const ui = vm.createContext({
    document: { addEventListener() {} },
    DEMO: false, modal: null, cfg: () => ({ rules }), getJSON: async () => apps,
    esc: String, icon: () => "", appIconHTML: () => "", baseName: (s) => s.split(/[\\/]/).pop(),
    renderModal: () => { ui.html = ui.apWindowsHTML(); },
  });
  vm.runInContext(source, ui);
  ui.apSave = () => {};
  return ui;
}

test("service windows are separate, selectable and hidden again on reopen", async () => {
  const ui = picker([system, user, { ...user, name: "Hidden.exe", displayName: "Hidden App", window: false }]);
  ui.apOpenWindows();
  assert.match(ui.html, /Загружаю окна/);
  await Promise.resolve();
  assert.match(ui.html, /Example Notes/);
  assert.doesNotMatch(ui.html, /System Panel|Hidden App/);
  assert.match(ui.html, /Показать служебные \(1\)/);
  ui.appsModalClick("ap-win-system");
  assert.match(ui.html, /Скрыть служебные/);
  assert.match(ui.html, /Example Notes/);
  assert.doesNotMatch(ui.html, /Hidden App/);
  const [, label, path] = ui.html.match(/data-name="Panel.exe" data-label="([^"]+)" data-path="([^"]+)"/);
  ui.appsModalClick("ap-win-add", { dataset: { name: "Panel.exe", label, path } });
  assert.equal(ui.cfg().rules[0].process, system.path);
  assert.equal(ui.cfg().rules[0].name, "System Panel");
  assert.match(ui.html, /Уже в правилах/);
  ui.appsModalClick("ap-win-system");
  assert.doesNotMatch(ui.html, /System Panel/);
  ui.appsModalClick("ap-win-system");
  ui.apOpenWindows();
  await Promise.resolve();
  assert.doesNotMatch(ui.html, /System Panel/);
});

test("window row shows program name and full path without PID, exe prefix or window title", async () => {
  const uwp = {
    name: "WidgetApp.exe",
    title: "Widget — Unread Chat",
    path: "C:/Program Files/WindowsApps/Example.Widget/WidgetApp.exe",
    pid: 24501,
    window: true,
  };
  const ui = picker([user, uwp]);
  ui.apOpenWindows();
  await Promise.resolve();

  // First line: program displayName (or filename without .exe), never window title.
  assert.match(ui.html, /<span class="nm">Example Notes<\/span>/);
  assert.match(ui.html, /<span class="nm">WidgetApp<\/span>/);
  assert.doesNotMatch(ui.html, /Draft 1 — Private Tab/);
  assert.doesNotMatch(ui.html, /Widget — Unread Chat/);

  // Second line: ONLY full path, no PID and no "exe · " prefix.
  assert.match(ui.html, /<span class="sub">D:\/Apps\/Notes\.exe<\/span>/);
  assert.match(ui.html, /<span class="sub">C:\/Program Files\/WindowsApps\/Example\.Widget\/WidgetApp\.exe<\/span>/);
  assert.doesNotMatch(ui.html, /PID\s+\d+/);
  assert.doesNotMatch(ui.html, /Notes\.exe\s*·/);
  assert.doesNotMatch(ui.html, /WidgetApp\.exe\s*·/);

  // Adding a rule from the window picker stores program name (not window title) and path.
  const [, label, path] = ui.html.match(/data-name="Notes\.exe" data-label="([^"]+)" data-path="([^"]+)"/);
  ui.appsModalClick("ap-win-add", { dataset: { name: "Notes.exe", label, path } });
  const rule = ui.cfg().rules[0];
  assert.equal(rule.process, "D:/Apps/Notes.exe");
  assert.equal(rule.name, "Example Notes");
  assert.equal(ui.apRuleName(rule), "Example Notes");

  // Search matches both the new program name and the exe filename.
  vm.runInContext('apQuery = "example notes"', ui);
  assert.equal(ui.apMatches(rule), true);
  vm.runInContext('apQuery = "notes.exe"', ui);
  assert.equal(ui.apMatches(rule), true);
  vm.runInContext('apQuery = "unrelated"', ui);
  assert.equal(ui.apMatches(rule), false);
});

test("only service windows and no windows have distinct empty states", async () => {
  const ui = picker([system]);
  ui.apOpenWindows();
  await Promise.resolve();
  assert.match(ui.html, /Открыты только служебные окна/);
  assert.match(ui.html, /Показать служебные/);
  ui.appsModalClick("ap-win-system");
  assert.match(ui.html, /System Panel/);
  const empty = picker([{ ...system, window: false }]);
  empty.apOpenWindows();
  await Promise.resolve();
  assert.match(empty.html, /Открытых окон не найдено/);
  assert.doesNotMatch(empty.html, /ap-win-system/);
});
