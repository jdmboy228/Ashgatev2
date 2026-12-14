import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import vm from "node:vm";

const source = readFileSync(new URL("./ui/apps.js", import.meta.url), "utf8");
const user = { name: "Notes.exe", path: "D:/Apps/Notes.exe", pid: 11, window: true };
const system = { name: "Panel.exe", path: "D:/WinRoot/Panel.exe", pid: 12, window: true, system: true };

function picker(apps) {
  const rules = [];
  const ui = vm.createContext({
    document: { addEventListener() {} },
    DEMO: false, modal: null, cfg: () => ({ rules }), getJSON: async () => apps,
    esc: String, icon: () => "", appIconHTML: () => "", baseName: (s) => s.split("/").pop(),
    renderModal: () => { ui.html = ui.apWindowsHTML(); },
  });
  vm.runInContext(source, ui);
  ui.apSave = () => {};
  return ui;
}

test("service windows are separate, selectable and hidden again on reopen", async () => {
  const ui = picker([system, user, { ...user, name: "Hidden.exe", window: false }]);
  ui.apOpenWindows();
  assert.match(ui.html, /Загружаю окна/);
  await Promise.resolve();
  assert.match(ui.html, /Notes.exe/);
  assert.doesNotMatch(ui.html, /Panel.exe|Hidden.exe/);
  assert.match(ui.html, /Показать служебные \(1\)/);
  ui.appsModalClick("ap-win-system");
  assert.match(ui.html, /Скрыть служебные/);
  assert.match(ui.html, /Notes.exe/);
  assert.doesNotMatch(ui.html, /Hidden.exe/);
  const [, path] = ui.html.match(/data-name="Panel.exe" data-path="([^"]+)"/);
  ui.appsModalClick("ap-win-add", { dataset: { path } });
  assert.equal(ui.cfg().rules[0].process, system.path);
  assert.match(ui.html, /Уже в правилах/);
  ui.appsModalClick("ap-win-system");
  assert.doesNotMatch(ui.html, /Panel.exe/);
  ui.appsModalClick("ap-win-system");
  ui.apOpenWindows();
  await Promise.resolve();
  assert.doesNotMatch(ui.html, /Panel.exe/);
});

test("only service windows and no windows have distinct empty states", async () => {
  const ui = picker([system]);
  ui.apOpenWindows();
  await Promise.resolve();
  assert.match(ui.html, /Открыты только служебные окна/);
  assert.match(ui.html, /Показать служебные/);
  ui.appsModalClick("ap-win-system");
  assert.match(ui.html, /Panel.exe/);
  const empty = picker([{ ...system, window: false }]);
  empty.apOpenWindows();
  await Promise.resolve();
  assert.match(empty.html, /Открытых окон не найдено/);
  assert.doesNotMatch(empty.html, /ap-win-system/);
});
