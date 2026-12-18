const DEMO = new URLSearchParams(location.search).get("demo") === "1";
const MASKED_SECRET = "••••••••";
// The window host injects this before the page loads; every API call must carry it.
const TOKEN = window.__ashgateToken || "";
// uiLog/uiBeginOp wrap logbridge.js so a missing bridge (an older cached page)
// never breaks an interaction.
function uiLog(event, msg, extra, opId) {
  try { if (window.ashgateLog) window.ashgateLog.emit(event, msg, extra, opId); } catch (e) { /* ignore */ }
}
function uiBeginOp() {
  try { return window.ashgateLog ? window.ashgateLog.beginOp() : ""; } catch (e) { return ""; }
}
function uiCurrentOp() {
  try { return window.ashgateLog ? window.ashgateLog.currentOpId() : ""; } catch (e) { return ""; }
}
function apiFetch(path, opts) {
  opts = opts || {};
  opts.headers = Object.assign({ "X-Ashgate-Token": TOKEN }, opts.headers || {});
  const method = String(opts.method || "GET").toUpperCase();
  // A user action's op_id rides every request it causes; a mutating call
  // outside a tracked action still gets one so the Go side is correlatable.
  let op = uiCurrentOp();
  if (!op && method !== "GET" && method !== "HEAD") op = uiBeginOp();
  if (op) opts.headers["X-Ashgate-Op-ID"] = op;
  return fetch(path, opts);
}
// setHTML replaces el's markup only when it changed. Rebuilding unchanged
// markup on every poll swallowed clicks that landed mid-rebuild, cleared
// text selections and broke drag and drop.
function setHTML(el, html) {
  if (!el || el._html === html) return false;
  el.innerHTML = html;
  el._html = html;
  return true;
}
// Fluent icons live in icons.js (FLUENT). These few are drawn here.
const ICONS = {
  checkbox: '<rect x="4" y="4" width="16" height="16" rx="4" fill="currentColor" stroke="none"/><path d="m8 12 3 3 5-6" stroke="var(--acc-tx)"/>',
  square: '<rect x="4" y="4" width="16" height="16" rx="4"/>',
};
// [page, label, icon]. Settings sit at the bottom of the rail.
const NAV = [
  ["rules", "Приложения", "rules"],
  ["proxies", "Прокси", "server"],
  ["log", "Журнал", "activity"],
];
const NAV_FOOT = [["settings", "Настройки", "sliders"]];
const STATUS = {
  open: ["открыто", "ok"],
  closed: ["закрыто", "neu"],
  direct: ["напрямую", "info"],
  unmatched: ["без правила", "info"],
  blocked: ["блокировано", "warn"],
  error: ["ошибка", "err"],
};

let state = null;
let page = "rules";
let modal = null;
let paused = false;
let frozen = null;
let logFilter = "";
let logProto = "all";
// logUnmatched shows the feed of programs whose traffic bypassed the rules;
// directState caches that feed so its own generation check works.
let logUnmatched = false;
let directState = { procs: [], events: [], gen: 0 };
let sel = { proxy: 0, rule: -1, log: "" };
let built = "";
let lastBridge = "";
let errorsOnly = false;
// ruLeakOnly narrows the Connections feed to flows the RU protection sent
// through a proxy, the ones that can expose the bridge's IP.
let ruLeakOnly = false;
let openErr = "";
// probing tracks the latest in-flight check token per proxy name.
let probing = {};
let probeSeq = 0;
const editedProxies = new Set();
let probeAllBusy = false;
// powerBusy is set while a Start or Stop request runs.
let powerBusy = false;
let settingsTimer = null;
// uiModalKind is the dialog kind last reported to the log, so open and close
// are logged once each no matter how often the dialog redraws.
let uiModalKind = "";
// uiDebounceTimers holds one timer per debounced UI log source.
const uiDebounceTimers = {};
function uiDebounced(key, fn, ms) {
  clearTimeout(uiDebounceTimers[key]);
  uiDebounceTimers[key] = setTimeout(fn, ms);
}

function icon(name, size) {
  size = size || 16;
  const f = (size >= 18 && FLUENT[name + "20"]) || FLUENT[name] || FLUENT[name + "20"];
  if (f) return `<svg width="${size}" height="${size}" viewBox="0 0 ${f[0]} ${f[0]}" fill="currentColor" aria-hidden="true"><path d="${f[1]}"/></svg>`;
  return `<svg width="${size}" height="${size}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round">${ICONS[name] || ""}</svg>`;
}
function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}
function plural(n, one, few, many) {
  const m10 = n % 10;
  const m100 = n % 100;
  if (m10 === 1 && m100 !== 11) return one;
  if (m10 >= 2 && m10 <= 4 && (m100 < 12 || m100 > 14)) return few;
  return many;
}
function bytes(n) {
  n = Math.abs(Number(n) || 0);
  const units = ["Б", "КБ", "МБ", "ГБ"];
  let i = 0;
  while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
  const text = i === 0 ? String(Math.round(n)) : n.toFixed(1).replace(".", ",");
  return text + " " + units[i];
}
function viaText(e) {
  const v = typeof e === "string" ? e : (e && e.via);
  const st = e && typeof e === "object" ? e.status : "";
  if (v === "direct" || st === "direct" || st === "unmatched") return "напрямую";
  if (!v || v === "block" || v === "relay") return "—";
  return v;
}
function badge(label, kind, dot, title) {
  const tip = title ? ` title="${esc(title)}"` : "";
  return `<span class="badge ${kind}${dot === false ? " plain" : ""}"${tip}>${dot === false ? "" : "<i></i>"}${esc(label)}</span>`;
}
function statusBadge(st) {
  const m = STATUS[st] || [st || "—", "neu"];
  return badge(m[0], m[1], true);
}

// ---- Защита РФ: counters, banners, the rule-dialog warning ----
function ruStats() { return (state && state.ruStats) || {}; }
function ruViaProxyCount() { return Number(ruStats().ruViaProxy) || 0; }
function ruProtectionOn() { return !cfg() || cfg().ruProtection !== false; }
function ruProtectPublishedOn() { return !cfg() || cfg().ruProtectPublished !== false; }
// ruHostOf strips the port from a destination: 127.0.0.1:443 → 127.0.0.1,
// [::1]:443 → ::1. Used for «Добавить в исключения».
function ruHostOf(dest) {
  const s = String(dest || "").trim();
  if (s.startsWith("[")) {
    const end = s.indexOf("]");
    return end > 1 ? s.slice(1, end) : s;
  }
  return s.replace(/:\d+$/, "");
}
// ruExcludeValue is the newest leak as an exclusion: its domain, else its
// destination host without the port.
function ruExcludeValue(leak) {
  if (!leak) return "";
  return String(leak.domain || "").trim() || ruHostOf(leak.dest);
}
function ruExcluded(value) {
  const v = String(value || "").trim().toLowerCase();
  return v !== "" && (cfg().ruBypassExclude || []).some((x) => String(x).trim().toLowerCase() === v);
}
// cleanLines keeps domains, IPs and CIDRs as typed: trimmed, one per line,
// no duplicates and no empty lines. Unlike cleanDomains it keeps '/' and ':'
// (CIDRs and IPv6).
function cleanLines(text) {
  const out = [];
  for (const raw of String(text || "").split(/\r?\n/)) {
    const v = raw.trim();
    if (v && !out.includes(v)) out.push(v);
  }
  return out;
}
// RU fast lists mirror rubypass (the server's answer refines them). They
// only smooth the first paint of the rule dialog.
const RU_EXACT_APPS = new Set(["avp.exe", "avpui.exe", "dwservice.exe", "msedgewebview2.exe"]);
const RU_APP_PREFIXES = ["yandex", "vk", "sber", "tbank", "tinkoff", "cryptopro", "cpverify", "cades", "gosuslugi", "kaspersky", "drweb", "2gis", "ozon", "wildberries", "mailru", "mygames"];
const RU_BROWSERS = new Set(["chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe", "opera_gx.exe", "vivaldi.exe", "chromium.exe", "waterfox.exe", "librewolf.exe", "zen.exe", "yandex.exe"]);
const ruClassifyCache = new Map();
const ruClassifyInflight = new Set();
// ruClassifyVerified holds the keys the server has answered; a redraw never
// asks again, and typing does not turn into a request per keystroke.
const ruClassifyVerified = new Set();
function ruNormPath(process) {
  return String(process || "").trim().replace(/^"+|"+$/g, "").replace(/\//g, "\\").toLowerCase();
}
function ruFastClassify(process) {
  const norm = ruNormPath(process);
  const i = norm.lastIndexOf("\\");
  const base = i >= 0 ? norm.slice(i + 1) : norm;
  const out = { russianApp: false, webView2: false, browser: false };
  if (base === "msedgewebview2.exe") { out.russianApp = true; out.webView2 = true; }
  if (RU_EXACT_APPS.has(base)) out.russianApp = true;
  if (base.endsWith(".exe") && RU_APP_PREFIXES.some((p) => base.startsWith(p))) out.russianApp = true;
  if (base === "browser.exe" && norm.includes("\\yandex\\")) { out.russianApp = true; out.browser = true; }
  if (base === "max.exe" && (norm.includes("\\vk\\") || norm.includes("\\max\\"))) out.russianApp = true;
  if (RU_BROWSERS.has(base)) out.browser = true;
  return out;
}
// ruClassify answers at once from the local lists. With ask it also queries
// the server (the same rubypass code the engine uses), cached by the
// lowercased path; the server's answer repaints the open dialog in place.
function ruClassify(process, ask) {
  const raw = String(process || "").trim();
  const key = raw.toLowerCase();
  if (key === "") return { russianApp: false, webView2: false, browser: false };
  const hit = ruClassifyCache.get(key);
  const res = hit || ruFastClassify(raw);
  if (!hit) ruClassifyCache.set(key, res);
  if (ask && !DEMO && !ruClassifyVerified.has(key) && !ruClassifyInflight.has(key)) {
    ruClassifyInflight.add(key);
    getJSON("/api/ru/classify?process=" + encodeURIComponent(raw)).then((ans) => {
      ans = ans || {};
      ruClassifyCache.set(key, {
        russianApp: !!ans.russianApp || res.russianApp,
        webView2: !!ans.webView2 || res.webView2,
        browser: !!ans.browser || res.browser,
      });
      ruClassifyVerified.add(key);
    }).catch(() => { ruClassifyVerified.add(key); /* keep the local answer */ })
      .finally(() => { ruClassifyInflight.delete(key); ruFillDialogWarning(); });
  }
  return res;
}
// ruDialogTarget is what the open rule dialog would proxy: the typed path
// (or name) and the rule's action.
function ruDialogTarget() {
  if (!modal) return null;
  if (modal.kind === "ap-add") {
    // Mirror appsSubmit: a bare name becomes name.exe.
    let process = String(modal.path || "").trim().replace(/^"+|"+$/g, "");
    if (!process) {
      process = String(modal.q || "").trim();
      if (process && !/\.[A-Za-z0-9]+$/.test(process)) process = process.replace(/\s+/g, "") + ".exe";
    }
    return { process, action: modal.action, proxy: modal.proxy };
  }
  if (modal.kind === "ap-edit") {
    const r = (cfg().rules || [])[modal.index] || {};
    return { process: String(modal.value !== undefined ? modal.value : r.process || "").trim(), action: r.action, proxy: r.proxy };
  }
  return null;
}
function ruWarnInner(t, ask) {
  if (!t || t.action !== "proxy" || !t.process) return "";
  const c = ruClassify(t.process, ask);
  const name = esc(appLabel(t.process));
  const proxy = esc(t.proxy || "");
  if (c.russianApp || c.webView2) {
    const wv = c.webView2
      ? `<p class="ru-wv">msedgewebview2.exe — это WebView2, его часто встраивают российские десктоп-приложения (Яндекс, VK, Госуслуги).</p>`
      : "";
    return `<div class="ru-dlg-warn danger">${icon("alert", 16)}<div class="txt"><strong>Это российское приложение — проксирование раскроет IP вашего сервера</strong><p>Трафик «${name}»${proxy ? " через " + proxy : ""} уйдёт с IP моста. Российский сервис увидит этот IP и сможет связать его с вами.</p>${wv}</div></div>`;
  }
  if (c.browser) {
    return `<div class="ru-dlg-warn info">${icon("info", 16)}<div class="txt"><p>В браузере рекомендуется отключить встроенный DoH / ECH, чтобы российские сайты не обходили доменную защиту (российские IP при этом всё равно идут напрямую).</p></div></div>`;
  }
  return "";
}
// ruMountDialogWarning adds the warning host to a rule dialog's body; the
// warning itself is filled by ruFillDialogWarning, also after the server
// answers or while a route is changed.
function ruMountDialogWarning(root) {
  if (!modal) return;
  const t = ruDialogTarget();
  if (!t || (modal.kind !== "ap-add" && modal.kind !== "ap-edit")) return;
  const body = root.querySelector(".dialog .body");
  if (!body) return;
  let el = body.querySelector("#ru-dlg-warn");
  if (!el) {
    el = document.createElement("div");
    el.id = "ru-dlg-warn";
    body.appendChild(el);
  }
  // Paint the local answer now; the debounced call asks the server once the
  // path (or picked app) settles, so typing is not a request per keystroke.
  ruFillDialogWarning(root);
  ruDialogTyped();
}
function ruFillDialogWarning(root, ask) {
  const t = ruDialogTarget();
  const el = (root || document.getElementById("modal") || document).querySelector("#ru-dlg-warn");
  if (!el) return;
  const html = t && (modal.kind === "ap-add" || modal.kind === "ap-edit") ? ruWarnInner(t, ask) : "";
  if (el.innerHTML !== html) el.innerHTML = html;
  el.hidden = !html;
}
// ruDialogTyped repaints the warning after a keystroke or a route change
// without rebuilding the dialog, so focus and caret stay put. Only the
// settled value is sent to the server.
function ruDialogTyped() {
  uiDebounced("ru-dlg-warn", () => ruFillDialogWarning(null, true), 250);
}
// ruPresetText is the read-only built-in database sentence of Settings.
function ruPresetText() {
  const rp = (state && state.ruPreset) || {};
  const domains = Number(rp.domains) || 0;
  const ranges = (Number(rp.v4Ranges) || 0) + (Number(rp.v6Ranges) || 0);
  return `Встроенная база: ${domains} ${plural(domains, "домен", "домена", "доменов")} и ${ranges} ${plural(ranges, "RU-подсеть", "RU-подсети", "RU-подсетей")} — её нельзя случайно стереть.`;
}
// ruShieldPill is the protected-traffic counter of the Apps tab.
function ruShieldPill(n) {
  return `<div class="ru-shield-pill" title="Соединения к российским адресам, которые защита РФ отправила напрямую, мимо моста">${icon("shield", 14)}<span>Защищено (РФ напрямую): ${n}</span><span class="ru-short">РФ напрямую · ${n}</span></div>`;
}
function ruLeakBanner(st) {
  const n = Number(st.ruViaProxy) || 0;
  const last = st.lastLeak || null;
  const acts = [];
  if (cfg().ruProtection === false) {
    acts.push(`<button class="btn pri sm" type="button" data-act="ru-enable">${icon("shield", 14)}Включить защиту РФ</button>`);
  }
  const ex = ruExcludeValue(last);
  if (ex && !ruExcluded(ex)) {
    acts.push(`<button class="btn sm" type="button" data-act="ru-exclude-last">${icon("plus", 14)}Добавить в исключения</button>`);
  }
  acts.push(`<button class="btn sm" type="button" data-act="ru-open-log">${icon("activity", 14)}Открыть в журнале</button>`);
  let detail = "";
  if (last) {
    const where = last.domain || last.dest || "";
    detail = `<p class="ru-last">Последнее: ${esc(appLabel(last.process || ""))} → ${esc(where)}${last.proxy ? " через " + esc(last.proxy) : ""}</p>`;
  }
  return `<div class="ks-banner warn ru-leak">${icon("alert", 18)}<div class="txt"><strong>РФ через мост: ${n}</strong><p>Российский трафик ушёл через прокси. Это раскрывает IP вашего сервера российским сервисам.</p>${detail}<div class="ru-acts">${acts.join("")}</div></div></div>`;
}
function ruDoHBanner() {
  return `<div class="ks-banner warn ru-doh">${icon("globe", 18)}<div class="txt"><p>Системный Яндекс DNS (DoH) заблокирован через мост для защиты IP сервера. Рекомендуем отключить Яндекс DoH в настройках DNS Windows или выбрать 1.1.1.1.</p></div></div>`;
}
// paintRUBanners draws the Apps tab's RU notices. Called every poll; setHTML
// leaves the markup (and any click mid-rebuild) alone when nothing changed.
function paintRUBanners() {
  const host = document.getElementById("ru-banners");
  if (!host || !state) return;
  const st = ruStats();
  const parts = [];
  if (ruViaProxyCount() > 0) parts.push(ruLeakBanner(st));
  if (st.yandexDoHBlocked) parts.push(ruDoHBanner());
  const count = Number(st.protectedCount) || 0;
  setHTML(document.getElementById("ap-shield"), ruProtectionOn() && count > 0 ? ruShieldPill(count) : "");
  setHTML(host, parts.join(""));
}
function sysDNSBannerHTML() {
  if (!state || !state.running || !state.systemDNS || !state.systemDNS.enabled || !state.systemDNS.degraded) return "";
  const proxyName = state.systemDNS.proxy ? " (" + state.systemDNS.proxy + ")" : "";
  const errDetail = state.systemDNS.lastError ? `<p class="miss">${esc(state.systemDNS.lastError)}</p>` : "";
  return `<div class="ks-banner warn sysdns-warn">${icon("alert", 18)}<div class="txt"><strong>Туннель для DNS Windows${esc(proxyName)} недоступен</strong><p>Туннель для системного DNS${esc(proxyName)} сейчас не работает, поэтому системные DNS-запросы (кроме исключений) приостановлены во избежание утечки DNS. Приложения с правилами прокси продолжают работать под защитой.</p>${errDetail}<div class="ru-acts"><button class="btn sm" type="button" data-act="goto-proxies">${icon("server", 14)}Открыть Прокси</button><button class="btn pri sm" type="button" data-act="sysdns-direct">${icon("globe", 14)}DNS Windows напрямую</button></div></div></div>`;
}
function ensureSysDNSBanner() {
  if (page === "tray") return;
  const host = document.getElementById("page");
  if (!host) return;
  let el = document.getElementById("sysdns-banner");
  if (!el) {
    const head = host.querySelector(".head");
    if (!head) return;
    el = document.createElement("div");
    el.id = "sysdns-banner";
    head.insertAdjacentElement("afterend", el);
  }
  setHTML(el, sysDNSBannerHTML());
}
// ensureRUBanners keeps the Apps tab's banner host just under its header. The
// page markup is rebuilt on a tab switch, so the host is recreated as needed;
// its content is repainted every poll.
function ensureRUBanners() {
  if (page !== "rules") return;
  const host = document.getElementById("page");
  if (!host) return;
  let el = document.getElementById("ru-banners");
  if (!el) {
    const anchor = document.getElementById("sysdns-banner") || host.querySelector(".head");
    if (!anchor) return;
    el = document.createElement("div");
    el.id = "ru-banners";
    anchor.insertAdjacentElement("afterend", el);
  }
  paintRUBanners();
}

function demoState() {
  const on = true;
  const off = false;
  return {
    version: "0.7.3",
    build: { version: "0.7.3", commit: "912208e", time: "2026-10-26T18:40:00Z" },
    path: "C:\\ProgramData\\Ashgate\\config.json",
    running: true,
    active: 12,
    tcp: 10,
    udp: 2,
    bytesUp: Math.round(1.2 * 1024 * 1024),
    bytesDown: Math.round(17.2 * 1024 * 1024),
    admin: true,
    driver: true,
    error: "",
    theme: "dark",
    autostart: false,
    bridges: {
      aeza: { published: "127.0.0.1:10808", http: "127.0.0.1:10809", up: true },
    },
    checks: {
      aeza: { ok: true, udp: true, ms: 38, label: "38 мс", detail: "TCP и UDP" },
      local: { ok: true, udp: true, ms: 42, label: "42 мс", detail: "TCP и UDP" },
      "work-http": { ok: true, udp: false, ms: 412, label: "412 мс", detail: "только TCP" },
      backup: { ok: false, ms: 5000, label: "нет ответа", detail: "таймаут 5 с" },
    },
    config: {
      version: 1,
      relay: { tcp4: "127.0.0.1:34010", tcp6: "[::1]:34010" },
      dns: { mode: "proxy", servers: ["1.1.1.1:53", "8.8.8.8:53"], systemResolver: "tunnel", systemResolverProxy: "" },
      bypassPrivate: true,
      killSwitch: true,
      ruProtection: true,
      ruProtectPublished: true,
      ruBypassExclude: ["77.88.8.8"],
      udpUnsupported: "block",
      log: { level: "info" },
      ui: { theme: "dark" },
      proxies: [
        { name: "local", type: "socks5", address: "127.0.0.1:1080" },
        { name: "work-http", type: "http", address: "10.0.0.5:3128", username: "user" },
        { name: "backup", type: "socks5", address: "proxy.example.com:1080", username: "alice" },
        { name: "tor", type: "socks5", address: "127.0.0.1:9050" },
        {
          name: "aeza", type: "vless", address: "203.0.113.10:443", socksPort: 10808,
          link: "vless://b7e2c1a0-4f3a-4c2b-9a11-111111111111@203.0.113.10:443?encryption=none&security=reality&type=xhttp&path=%2Fxhttp&host=www.microsoft.com&mode=auto&sni=www.microsoft.com&fp=chrome&pbk=AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8&sid=ab12#aeza",
          vless: { uuid: "b7e2c1a0-4f3a-4c2b-9a11-111111111111", network: "xhttp", security: "reality", sni: "www.microsoft.com", fp: "chrome", pbk: "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8", sid: "ab12", path: "/xhttp", host: "www.microsoft.com", mode: "auto" },
        },
      ],
      rules: [
        { enabled: on, process: "*\\Discord\\app-*\\Discord.exe", action: "proxy", proxy: "aeza", group: "Связь и звонки", companions: ["C:\\Users\\user\\AppData\\Local\\Discord\\app-1.0.9187\\Discord Helper.exe"] },
        { enabled: on, process: "C:\\Users\\user\\AppData\\Roaming\\Telegram Desktop\\Telegram.exe", action: "proxy", proxy: "aeza", group: "Связь и звонки", children: false },
        { enabled: on, process: "Cursor.exe", action: "proxy", proxy: "aeza" },
        { enabled: on, process: "Spotify.exe", action: "proxy", proxy: "backup", killSwitch: true },
        { enabled: on, process: "curl.exe", action: "proxy", proxy: "local", tcpOnly: true },
        { enabled: on, process: "obs64.exe", action: "proxy", proxy: "aeza" },
        { enabled: on, process: "telemetry.exe", action: "block" },
        { enabled: off, process: "chrome.exe", action: "proxy", proxy: "work-http" },
        { enabled: off, process: "steam.exe", action: "direct" },
      ],
      groups: [{ name: "Связь и звонки", enabled: on, action: "proxy", proxy: "aeza", collapsed: false }],
    },
    // Three tiers in the demo: traffic now (Discord, Telegram), running and
    // waiting (Cursor, curl), not running (obs64), plus an error and a block.
    alive: { "curl.exe": true, "spotify.exe": true, "cursor.exe": true, "obs64.exe": false, "telemetry.exe": false, "*\\discord\\app-*\\discord.exe": true, "c:\\users\\user\\appdata\\roaming\\telegram desktop\\telegram.exe": true },
    ruleStats: {
      "*\\discord\\app-*\\discord.exe": { flows: 18, up: 9200000, down: 842000000, upRate: 122880, downRate: 2516582 },
      "c:\\users\\user\\appdata\\roaming\\telegram desktop\\telegram.exe": { flows: 6, up: 31000000, down: 1150000000, upRate: 12288, downRate: 184320 },
      "cursor.exe": { flows: 0, up: 4100000, down: 210000000, upRate: 0, downRate: 0 },
      "spotify.exe": { flows: 0, up: 120000, down: 14200000, upRate: 0, downRate: 0, error: "SOCKS5: нет ответа от proxy.example.com:1080 (таймаут)" },
      "curl.exe": { flows: 0, up: 800, down: 4100, upRate: 0, downRate: 0 },
    },
    // The Discord tree has a nested child (cmd.exe) with its own console,
    // plus two dormant shells that fold into one summary line.
    ruleMembers: {
      "*\\discord\\app-*\\discord.exe": [
        { name: "Discord.exe", path: "C:\\Users\\user\\AppData\\Local\\Discord\\app-1.0.9187\\Discord.exe", pid: 8120, ppid: 0, parentPid: 0, parentKey: "", kind: "child", alive: true, flows: 12, up: 820000, down: 39000000, count: 1 },
        { name: "Discord Helper.exe", path: "C:\\Users\\user\\AppData\\Local\\Discord\\app-1.0.9187\\Discord Helper.exe", pattern: "C:\\Users\\user\\AppData\\Local\\Discord\\app-1.0.9187\\Discord Helper.exe", pid: 8200, ppid: 8120, parentPid: 8120, parentKey: "C:\\Users\\user\\AppData\\Local\\Discord\\app-1.0.9187\\Discord.exe", kind: "companion", alive: true, flows: 4, up: 90000, down: 4000000, count: 1, mask: "C:\\Users\\user\\AppData\\Local\\Discord\\app-*\\Discord Helper.exe" },
        { name: "Discord Overlay.exe", pid: 8220, ppid: 8120, parentPid: 8120, parentKey: "C:\\Users\\user\\AppData\\Local\\Discord\\app-1.0.9187\\Discord.exe", kind: "child", alive: true, flows: 2, up: 15000, down: 430000, count: 1 },
        { name: "cmd.exe", path: "C:\\Windows\\System32\\cmd.exe", pid: 9100, ppid: 8220, parentPid: 8220, parentKey: "discord overlay.exe", kind: "child", alive: true, flows: 0, up: 0, down: 0, count: 1 },
        { name: "conhost.exe", path: "C:\\Windows\\System32\\conhost.exe", pid: 9102, ppid: 9100, parentPid: 9100, parentKey: "C:\\Windows\\System32\\cmd.exe", kind: "child", alive: true, flows: 0, up: 0, down: 0, count: 1 },
        { name: "powershell.exe", path: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", pid: 9104, ppid: 8220, parentPid: 8220, parentKey: "discord overlay.exe", kind: "child", alive: true, flows: 0, up: 0, down: 0, count: 2 },
      ],
      "c:\\users\\user\\appdata\\roaming\\telegram desktop\\telegram.exe": [
        { name: "Telegram.exe", path: "C:\\Users\\user\\AppData\\Roaming\\Telegram Desktop\\Telegram.exe", pid: 7788, ppid: 0, parentPid: 0, parentKey: "", kind: "child", alive: true, flows: 6, up: 31000000, down: 1150000000, count: 1 },
        { name: "Updater.exe", pid: 7790, ppid: 7788, parentPid: 7788, parentKey: "C:\\Users\\user\\AppData\\Roaming\\Telegram Desktop\\Telegram.exe", kind: "child", alive: true, flows: 1, up: 1200, down: 3400, count: 2 },
      ],
    },
    ruleHints: {
      "spotify.exe": { topCandidate: { name: "SpotifyHelper.exe", path: "C:\\Users\\user\\AppData\\Roaming\\Spotify\\SpotifyHelper.exe", conns: 3, bytes: 24576, score: 60, reasons: ["Активный трафик напрямую"], running: true } },
    },
    directCount: 3,
    events: [
      { time: "12:04:31", process: "curl.exe", pid: 9012, proto: "TCP", dest: "api.ipify.org:443", via: "local", status: "open", bytesUp: 800, bytesDown: 4100 },
      { time: "12:04:30", process: "chrome.exe", pid: 4120, proto: "TCP", dest: "www.example.com:443", via: "work-http", status: "open", bytesUp: 12000, bytesDown: 284000 },
      { time: "12:04:29", process: "chrome.exe", pid: 4120, proto: "UDP", dest: "142.250.74.46:443", via: "work-http", status: "blocked", bytesUp: 1300, bytesDown: 0 },
      { time: "12:04:28", process: "telegram.exe", pid: 7788, proto: "TCP", dest: "149.154.167.51:443", via: "local", status: "open", bytesUp: 3200, bytesDown: 61000 },
      { time: "12:04:28", process: "Yandex.exe", pid: 6644, proto: "TCP", dest: "77.88.55.77:443", domain: "yandex.ru", via: "aeza", status: "open", bytesUp: 2400, bytesDown: 88000, ruViaProxy: true },
      { time: "12:04:26", process: "vk.exe", pid: 7120, proto: "TCP", dest: "87.250.250.242:443", domain: "vk.com", via: "direct", status: "direct", bytesUp: 1800, bytesDown: 54000, ruBypassed: true },
      { time: "12:04:27", process: "telegram.exe", pid: 7788, proto: "UDP", dest: "1.1.1.1:53", via: "local", status: "closed", bytesUp: 64, bytesDown: 112 },
      { time: "12:04:25", process: "steam.exe", pid: 6120, proto: "TCP", dest: "store.example.net:443", via: "direct", status: "direct", bytesUp: 2400, bytesDown: 96000 },
      { time: "12:04:22", process: "firefox.exe", pid: 5532, proto: "TCP", dest: "example.org:443", via: "backup", status: "error", bytesUp: 0, bytesDown: 0, error: "SOCKS5: соединение отклонено прокси backup" },
      { time: "12:04:20", process: "curl.exe", pid: 9012, proto: "TCP", dest: "example.com:80", via: "local", status: "closed", bytesUp: 100, bytesDown: 1600 },
    ],
    generation: 8,
    killSwitch: { on: true, blocked: [], missing: [] },
    systemDNS: { enabled: true, proxy: "aeza", degraded: false, consecutiveFailures: 0 },
    ruPreset: { domains: 12480, v4Ranges: 3410, v6Ranges: 920 },
    ruStats: {
      protectedCount: 128,
      ruViaProxy: 3,
      ruViaProxyByProcess: { "yandex.exe": 2, "vk.exe": 1 },
      ruViaProxyByProxy: { aeza: 3 },
      lastLeak: { process: "yandex.exe", dest: "77.88.55.77:443", domain: "yandex.ru", proxy: "aeza", reason: "browser DoH", time: "2026-12-01T12:04:28Z" },
      yandexDoHBlocked: true,
    },
  };
}

function cfg() { return state.config; }

function paintSideTraffic() {
  if (!state) return;
  const running = !!state.running;
  const sideName = running ? "Работает" : "Остановлен";
  const traffic = bytes((state.bytesUp || 0) + (state.bytesDown || 0));
  const ksBlocked = state.killSwitch && state.killSwitch.on && (state.killSwitch.blocked || []).length;
  const sideSub = running ? (state.active || 0) + " потоков · " + traffic : (ksBlocked ? "kill switch: приложения без сети" : "перехват выключен");
  const btn = document.getElementById("side-power");
  const tip = sideName + " · " + sideSub;
  if (btn && btn.title !== tip) btn.title = tip;
  const upEl = document.getElementById("side-up");
  if (upEl) upEl.textContent = bytes(state.bytesUp || 0);
  const dnEl = document.getElementById("side-down");
  if (dnEl) dnEl.textContent = bytes(state.bytesDown || 0);
  const flEl = document.getElementById("side-flows");
  if (flEl) flEl.textContent = String(state.active || 0);
}

function paintChrome() {
  const running = !!(state && state.running);
  // The window is dark only.
  document.body.dataset.theme = "dark";
  const item = ([id, label, ic]) => `<button class="nav-item${page === id ? " active" : ""}" data-nav="${id}" type="button" title="${esc(label)}" aria-label="${esc(label)}">${icon(ic, 20)}<span>${label}</span></button>`;
  setHTML(document.getElementById("nav"), NAV.map(item).join(""));
  setHTML(document.getElementById("nav-foot"), NAV_FOOT.map(item).join(""));
  const side = document.getElementById("side-card");
  if (!side) return;
  const powerLabel = running ? "Стоп" : "Запустить";
  side.className = "side-card" + (running ? " run" : "");
  // The button is rebuilt only when the state flips; the live details go
  // into its tooltip in place, so clicks on it are not lost.
  const proxy = cfg().globalProxy;
  const routeTip = proxy ? "Весь компьютер · " + proxy : "Весь ПК" + (lastGlobalProxy ? " · " + lastGlobalProxy : "");
  setHTML(side, `<button class="side-route" type="button" data-act="global-toggle" aria-pressed="${!!proxy}" title="${esc(routeTip)}" aria-label="${esc(routeTip)}">${icon("globe", 20)}Весь ПК</button>
    <button class="side-power" id="side-power" type="button" aria-label="${powerLabel}"${powerBusy ? " disabled" : ""}>${icon("power", 20)}</button>
    <div class="side-state"><i class="dot"></i><span>${powerLabel}</span></div>`);
  paintSideTraffic();
}

function pageHTML() {
  if (page === "proxies") return proxiesHTML();
  if (page === "rules") return appsHTML();
  if (page === "log") return logHTML();
  if (page === "settings") return settingsHTML();
  return "";
}

function headMore(hidden) {
  return `<button class="iconbtn head-more" data-act="head-more" type="button" aria-label="Ещё" title="Ещё"${hidden ? " hidden" : ""}>${icon("more")}</button>`;
}
function nothingConfigured() {
  const c = cfg();
  return !((c.proxies || []).length) && !((c.rules || []).length);
}
function proxiesHTML() {
  return `<div class="head"><div><h1>Прокси</h1><p class="sub">SOCKS5, HTTP и VLESS. Через них идёт трафик приложений.</p></div>
  <div class="head-actions" id="proxy-head"><button class="btn secondary" data-act="probe-all" type="button">${icon("refresh")}Проверить все</button><button class="btn secondary" data-act="paste-vless" type="button">${icon("paste")}Вставить ссылку</button><button class="btn pri" data-act="proxy-add" type="button"${nothingConfigured() ? " hidden" : ""}>${icon("plus")}Добавить</button>${headMore()}</div></div>
  <div id="proxy-table"></div>`;
}
function logHTML() {
  const onlyOn = errorsOnly ? " on" : "";
  const dc = (state && state.directCount) || 0;
  const cn = logUnmatched ? " on" : "";
  const rn = ruViaProxyCount();
  const rl = ruLeakOnly ? " on" : "";
  return `<div class="head"><div><h1>Подключения</h1><p class="sub">Живой журнал перехваченных соединений. Также пишется в ashgate.log.</p></div>
  <div class="head-actions"><button class="btn secondary" data-act="export-logs" type="button">${icon("doc")}Экспорт логов</button><button class="btn secondary" id="pause-btn" data-act="pause" type="button">${icon("pause")}Пауза</button><button class="btn ghost secondary" data-act="clear" type="button">${icon("trash")}${logUnmatched ? "Очистить ленту" : "Очистить экран"}</button>${headMore()}</div></div>
  <div class="tools"><label class="field search" style="width:268px">${icon("search")}<input id="log-filter" placeholder="Процесс, адрес или прокси" value="${esc(logFilter)}"></label>
  <div class="seg" id="log-seg">${["Все", "TCP", "UDP"].map((n, i) => `<button type="button" data-act="proto" data-value="${["all", "TCP", "UDP"][i]}" class="${logProto === ["all", "TCP", "UDP"][i] ? "on" : ""}">${n}</button>`).join("")}</div>
  <span class="onlyerr">Только ошибки <button class="toggle${onlyOn}" type="button" data-act="errors-only" aria-pressed="${errorsOnly ? "true" : "false"}" aria-label="Только ошибки"><i></i></button></span>
  <button class="btn secondary log-unmatched log-ru-filter${rl}" id="ru-leak-btn" data-act="ru-leak-only" type="button" aria-pressed="${ruLeakOnly ? "true" : "false"}" title="Соединения к российским адресам, ушедшие через прокси">${icon("alert", 14)}<span>РФ через мост</span><span class="cnt" id="ru-leak-count"${rn ? "" : " hidden"}>${rn}</span></button>
  <button class="btn secondary log-unmatched${cn}" id="log-unmatched-btn" data-act="log-unmatched" type="button" title="Показать программы, чей трафик идёт в сеть без правила">${icon("ban", 14)}<span>Без правила</span><span class="cnt" id="log-unmatched-count"${dc ? "" : " hidden"}>${dc}</span></button>
  <div class="live" id="live"><i></i><span></span></div></div>
  <div class="pause-banner" id="pause-banner" hidden></div>
  <div id="log-direct-strip"></div>
  <div id="log-table"></div>`;
}
const GLOBAL_PROXY_KEY = "ashgate.lastGlobalProxy";
let lastGlobalProxy = "";
try { if (!DEMO) lastGlobalProxy = localStorage.getItem(GLOBAL_PROXY_KEY) || ""; } catch (e) { /* storage disabled */ }
function rememberGlobalProxy(name) {
  if (!name || name === lastGlobalProxy) return;
  lastGlobalProxy = name;
  try { if (!DEMO) localStorage.setItem(GLOBAL_PROXY_KEY, name); } catch (e) { /* keep in memory */ }
}
function globalProxyLabel(name, missing) {
  return `<span class="global-name">${esc(name)}</span>${globalCheckBadge(name, missing)}`;
}
function globalCheckBadge(name, missing) {
  const bridge = state.bridges?.[name];
  const check = state.checks?.[name];
  const v = probeView({ name });
  if (missing || (bridge?.error && !bridge.up)) {
    v.kind = "err";
    v.label = "Прокси недоступен · выберите другой";
  } else if (check?.ok && check.ms != null && !probing[name]) {
    v.label = (v.kind === "warn" ? "медленно · " : "") + check.ms + " мс";
  }
  return badge(v.label, v.kind);
}
function routingHTML(c, names) {
  if (!names.length && !c.globalProxy) return `<button type="button" class="global-choice" data-act="start-empty-proxy" title="Сначала добавьте прокси">${icon("plus")}Добавить прокси</button>`;
  const name = c.globalProxy || lastGlobalProxy || (names.length === 1 ? names[0] : "");
  return `<button type="button" class="global-choice" data-act="global-pick" aria-haspopup="dialog" title="Весь компьютер · ${esc(name || "Выберите прокси")}">
    ${name ? globalProxyLabel(name, !names.includes(name)) : "Выберите прокси"}${icon("chev", 12)}</button>`;
}
function globalProxyDialog() {
  const proxies = cfg().proxies || [];
  const selected = cfg().globalProxy || lastGlobalProxy;
  const missing = selected && !proxies.some((p) => p.name === selected);
  return `<div class="scrim"><div class="dialog" id="dlg" aria-labelledby="global-title">
    <h2 id="global-title">Выберите прокси для всего ПК</h2>
    <p class="dsub">Приложения будут использовать выбранный прокси. Правила «Напрямую» и «Блокировать» сохранятся.</p>
    <div class="body global-choices">
      ${missing ? `<p class="confirm-text">Прокси «${esc(selected)}» недоступен. Выберите другой.</p>` : ""}
      ${proxies.length ? proxies.map((p, i) => `<button type="button" class="global-choice" data-act="global-set" data-name="${esc(p.name)}"${i ? "" : " autofocus"}>
        ${apRouteIcon("proxy", p)}${globalProxyLabel(p.name)}${cfg().globalProxy === p.name ? icon("check") : ""}</button>`).join("") : "Сначала добавьте прокси."}
    </div>
    <div class="footer"><button type="button" class="btn" data-act="start-empty-proxy">${icon("plus")}Добавить прокси</button><button type="button" class="btn" data-act="cancel">Отмена</button></div>
  </div></div>`;
}
function pickGlobalProxy() {
  modal = { kind: "global-proxy" };
  renderModal();
}
function toggleGlobalProxy(enable) {
  const proxies = cfg().proxies || [];
  const current = cfg().globalProxy;
  const has = (name) => proxies.some((p) => p.name === name);
  // An absent selection needs an explicit replacement, even with one candidate.
  if (enable === false) return setGlobalProxy("");
  if (current && !has(current)) return pickGlobalProxy();
  if (current) {
    if (!enable) return setGlobalProxy("");
    return;
  }
  if (lastGlobalProxy && has(lastGlobalProxy)) return setGlobalProxy(lastGlobalProxy);
  if (!lastGlobalProxy && proxies.length === 1) return setGlobalProxy(proxies[0].name);
  pickGlobalProxy();
}
async function setGlobalProxy(name) {
  if (name && !(cfg().proxies || []).some((p) => p.name === name)) return pickGlobalProxy();
  const prev = cfg().globalProxy || "";
  if (prev === name) return;
  if (settingsPending) flushSettings();
  if (!name) rememberGlobalProxy(prev);
  cfg().globalProxy = name;
  render();
  try {
    if (!DEMO) await saveConfig({ quiet: true });
    if (cfg().globalProxy === name) rememberGlobalProxy(name);
  } catch (err) {
    if (cfg().globalProxy === name) {
      cfg().globalProxy = prev;
      render();
    }
    showToast(err.message);
    await refresh();
  }
}

function settingsHTML() {
  const c = cfg();
  const dnsOn = c.dns.mode !== "original";
  const sys = c.dns.systemResolver !== "direct";
  const udp = c.udpUnsupported === "direct" ? 1 : 0;
  const names = (c.proxies || []).map((p) => p.name);
  const selProxy = c.dns.systemResolverProxy || "";
  return `<div class="head"><div><h1>Настройки</h1><p class="sub">Применяются сразу · ${esc(state.path || "config.json")}</p></div>
  <div class="head-actions"><button class="btn ghost" data-act="open-folder" type="button">${icon("folder")}Открыть папку</button></div></div>
  ${group(c.globalProxy ? "DNS · настройки для выбранных приложений" : "DNS", [
    row("globe", "DNS приложений через прокси", "Порт 53 выбранных приложений уходит через прокси их правила", toggle("dns", dnsOn, "DNS приложений через прокси")),
    row("server", "DNS-серверы", "Куда отправлять эти запросы", `<input class="mono" id="dns-servers" aria-label="DNS-серверы" value="${esc((c.dns.servers || []).join(", "))}" ${dnsOn ? "" : "disabled"}>`),
    row("sliders", "DNS Windows через туннель", "Имена, которые программы спрашивают у Windows (svchost.exe), идут через прокси, кроме исключений. Пока туннель не работает, они не разрешаются", `${select("sys-proxy", names, selProxy, !sys, "Авто", "Прокси для DNS Windows")}${toggle("sys", sys, "DNS Windows через туннель")}`),
  ])}
  ${group("Защита от утечек", [
    row("shield", "Kill switch", c.globalProxy ? "При сбое перехвата блокирует сеть для всего компьютера. После штатной остановки остаётся защита отдельных приложений." : "Приложения с правилом «прокси» и их дочерние процессы никогда не выходят в сеть напрямую. Пока перехват выключен или Ashgate закрыт, Брандмауэр Windows отключает их от сети", toggle("kill", !!c.killSwitch, "Kill switch"), true),
  ])}
  ${group(c.globalProxy ? "UDP и сеть · настройки для выбранных приложений" : "UDP и сеть", [
    row("swap", "UDP, который прокси не умеет", "Для HTTP-прокси: QUIC и игры. «Блокировать» не даёт обойти прокси", segCtrl("udp", ["Блокировать", "Напрямую"], ["block", "direct"], udp)),
    row("link", "Не проксировать частные сети", "10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, fc00::/7 — напрямую", toggle("bypass", !!c.bypassPrivate, "Не проксировать частные сети")),
  ])}
  ${group("Защита РФ", [
    row("shield", "Российские сервисы всегда напрямую", "Защищает IP зарубежного моста от утечки в российские сервисы: их домены и адреса идут напрямую, минуя прокси. " + ruPresetText(), toggle("ru-prot", ruProtectionOn(), "Российские сервисы всегда напрямую"), false, "ru-prot-row"),
    row("globe", "Применять защиту РФ к локальному порту SOCKS5", "Трафик, который приходит на локальный SOCKS5/HTTP-порт VLESS, тоже проверяется: российские адреса уходят напрямую. Работает вместе с защитой РФ", toggle("ru-prot-pub", ruProtectPublishedOn(), "Применять защиту РФ к локальному порту SOCKS5", !ruProtectionOn())),
    row("link", "Исключения защиты РФ (через мост)", "По одному домену, IP или CIDR в строке, например example.ru или 77.88.8.8. Эти адреса всё равно идут через прокси", `<div class="field" style="width:240px"><textarea class="mono" id="ru-exclude" aria-label="Исключения защиты РФ" rows="4" spellcheck="false">${esc((c.ruBypassExclude || []).join("\n"))}</textarea></div>`),
  ])}
  ${group("Исключения", [
    row("link", "Свои домены напрямую (дополняют базу РФ)", "По одному домену в строке, поддомены тоже. Дополняют встроенную базу защиты РФ: эти сайты открываются напрямую, даже если правило приложения ведёт через VLESS, и их имена разрешает DNS провайдера", `<div class="field" style="width:240px"><textarea class="mono" id="direct-domains" aria-label="Домены напрямую" rows="6" spellcheck="false">${esc((c.directDomains || []).join("\n"))}</textarea></div>`),
  ])}
  ${group("Запуск и журнал", [
    row("rocket", "Запускать с Windows", "При входе в систему открывается окно и включается перехват", toggle("auto", !!state.autostart, "Запускать с Windows")),
    row("doc", "Подробный журнал", "Уровень debug вместо info в ashgate.log", toggle("verbose", c.log && c.log.level === "debug", "Подробный журнал")),
    row("sliders", "Уровень диагностики", "Применяется сразу, без перезапуска. DEBUG пишет больше всего", logLevelSelect()),
    row("folder", "Экспорт логов", "Соберёт журналы и настройки в ZIP-файл для поддержки", `<button class="btn sm" type="button" data-act="export-logs">Экспорт логов</button>`),
    row("sliders", "Разрешить локальные тесты", "Записывает %ProgramData%\\Ashgate\\test-api.json с адресом и ограниченным токеном для локальных автотестов (доступ только Администраторам и SYSTEM; без доступа к секретам и отключению Kill Switch; удаляется при выключении и выходе)", toggle("local-tests", !!c.allowLocalTests, "Разрешить локальные тесты")),
  ])}
  <div id="compat-group">${compatGroupHTML()}</div>
  ${group("О программе", [aboutRow(), updateRow()])}`;
}
let compatState = { loading: false, loaded: false, data: null, err: "" };
function formatCompatItem(it) {
  if (!it) return "";
  const label = it.label || it.name || "";
  if (it.source === "service") return `${label} (служба ${it.name})`;
  if (it.pid) return `${label} (${it.name}, PID ${it.pid})`;
  return it.name && it.name !== label ? `${label} (${it.name})` : label;
}
function compatRows() {
  const d = compatState.data;
  const conflicts = (d && Array.isArray(d.conflicts) && d.conflicts) || [];
  const antiCheats = (d && Array.isArray(d.antiCheats) && d.antiCheats) || [];
  const hvci = d ? d.hvciEnabled : undefined;

  let conflictDesc = "Конфликтующих сетевых программ не обнаружено (проверяются v2rayN, sing-box, AmneziaVPN, AdGuard, Clash, Proxifier и другие утилиты).";
  let conflictWarn = false;
  let conflictBadge = badge("конфликтов не найдено", "ok");
  if (compatState.loading && !compatState.loaded) {
    conflictDesc = "Проверяю запущенные программы и службы…";
    conflictBadge = badge("проверка…", "neu", true);
  } else if (compatState.err) {
    conflictDesc = "Не удалось выполнить проверку: " + compatState.err;
    conflictWarn = true;
    conflictBadge = badge("ошибка", "err");
  } else if (conflicts.length > 0) {
    conflictDesc = "Обнаружены программы, которые также перехватывают трафик или работают как локальный прокси: " +
      conflicts.map(formatCompatItem).join(", ") +
      ". Одновременная работа с Ashgate может приводить к конфликтам перехвата или обрывам соединений.";
    conflictWarn = true;
    conflictBadge = badge(`${conflicts.length} обнаружено`, "warn");
  }
  const recheckBtn = `<button class="btn sm compat-refresh${compatState.loading ? " is-loading" : ""}" type="button" data-act="compat-refresh" aria-busy="${compatState.loading ? "true" : "false"}"${compatState.loading ? " disabled" : ""}>${icon("refresh")}Проверить снова</button>`;

  let acDesc = "Ashgate — сетевая утилита для маршрутизации трафика по приложениям с использованием драйвера ядра WinDivert64.sys. Он может конфликтовать с античитами уровня ядра (Riot Vanguard, Easy Anti-Cheat, BattlEye). Перед запуском игр с такими античитами останавливайте перехват.";
  if (antiCheats.length > 0) {
    acDesc += " Обнаружены: " + antiCheats.map(formatCompatItem).join(", ") + ".";
  }
  const acBadge = antiCheats.length > 0
    ? badge(`${antiCheats.length} обнаружено`, "warn")
    : badge("не обнаружены", "neu", false);

  const hvciDesc = "При включённой «Целостности памяти» (HVCI) или списке уязвимых драйверов Windows загрузка WinDivert может завершаться ошибкой 1275 или 577 (проверка подписи драйвера). При этих ошибках проверьте параметры Безопасности Windows или используйте совместимую подпись WinDivert (варианты B/C).";
  const hvciBadge = hvci === true
    ? badge("Включена", "warn")
    : hvci === false
      ? badge("Выключена", "ok")
      : badge("Неизвестно", "neu", false);

  return [
    row("shield", "Конфликтующие сетевые программы", conflictDesc, `${conflictBadge}${recheckBtn}`, conflictWarn),
    row("info", "Античиты уровня ядра", acDesc, acBadge, antiCheats.length > 0),
    row("sliders", "Целостность памяти (HVCI) и ошибки драйвера 1275 / 577", hvciDesc, hvciBadge, hvci === true),
  ];
}
function compatGroupHTML() {
  return group("Совместимость", compatRows());
}
function paintCompat() {
  if (page !== "settings") return;
  const host = document.getElementById("page");
  const el = document.getElementById("compat-group");
  if (el) {
    setHTML(el, compatGroupHTML());
    if (host) host._html = host.innerHTML;
    return;
  }
  fillSettings();
}
function loadCompat(force) {
  if (DEMO) {
    compatState = { loading: false, loaded: true, data: { conflicts: [], antiCheats: [], hvciEnabled: false }, err: "" };
    paintCompat();
    return;
  }
  if (compatState.loading || (!force && compatState.loaded)) return;
  compatState.loading = true;
  paintCompat();
  getJSON("/api/diagnostics/compat", { cache: "no-store" }).then((res) => {
    compatState = {
      loading: false,
      loaded: true,
      data: res || { conflicts: [], antiCheats: [] },
      err: "",
    };
  }).catch((err) => {
    compatState = {
      loading: false,
      loaded: true,
      data: null,
      err: (err && err.message) || "Не удалось выполнить проверку",
    };
  }).finally(() => {
    paintCompat();
  });
}
function aboutRow() {
  const b = state.build || { version: state.version };
  const text = buildText(b);
  const desc = "Текущая сборка Ashgate. Проверить выход новой версии на GitHub Releases можно в строке «Обновления» ниже.";
  return row("info", "Версия", desc, `<span class="mono">${esc(text)}</span><button class="iconbtn" type="button" data-act="copy-text" data-text="${esc(text)}" title="Копировать" aria-label="Копировать">${icon("copy", 14)}</button>`);
}
// One-click update UI lives in update.js (loaded before app.js).
function updateRow() {
  return window.ashgateUpdate ? window.ashgateUpdate.row() : "";
}

// exportLogs asks the server for a diagnostic ZIP. The server offers a save
// dialog when it has one; otherwise it writes under the log folder.
async function exportLogs() {
  if (DEMO) { showToast("Демонстрация: экспорт выключен"); return; }
  showToast("Собираю архив журналов…");
  try {
    const res = await post("/api/logs/export", { prompt: true });
    if (res && res.cancelled) { showToast("Экспорт отменён"); return; }
    showToast(res && res.path ? "Сохранено: " + res.path : "Архив сохранён");
  } catch (err) {
    showToast(err.message || "Не удалось сохранить архив");
  }
}

function buildText(b) {
  let t = b.version || "";
  if (b.commit) t += " · " + b.commit;
  if (b.time) {
    const d = new Date(b.time);
    if (!Number.isNaN(d.getTime())) t += " · " + d.toLocaleDateString("ru-RU");
  }
  if (b.modified) t += " · с локальными правками";
  return t;
}
function group(title, rows) {
  return `<div class="group-title">${esc(title)}</div><div class="sgroup">${rows.join("")}</div>`;
}
// Settings icons sit on coloured tiles, as in Windows Settings.
const SET_COLORS = { globe: "blue", server: "teal", sliders: "violet", shield: "green", swap: "pink", link: "teal", rocket: "orange", doc: "yellow", info: "blue" };
function row(ic, title, desc, ctl, warn, id) {
  return `<div class="set"${id ? ` id="${id}"` : ""}><span class="sico c-${SET_COLORS[ic] || "blue"}">${icon(ic, 20)}</span><div class="txt"><div class="t">${esc(title)}</div><div class="d${warn ? " warn" : ""}">${esc(desc)}</div></div><div class="ctl">${ctl}</div></div>`;
}
function toggle(key, on, label, disabled) {
  return `<button class="toggle${on ? " on" : ""}" type="button" id="${key}" data-act="toggle" data-key="${key}" aria-pressed="${on ? "true" : "false"}" aria-label="${esc(label)}"${disabled ? " disabled" : ""}><i></i></button>`;
}
function segCtrl(key, labels, values, active) {
  return `<div class="seg">${labels.map((l, i) => `<button type="button" data-act="seg" data-key="${key}" data-value="${values[i]}" aria-pressed="${i === active}" class="${i === active ? "on" : ""}">${l}</button>`).join("")}</div>`;
}
// select lists proxy names; auto, when given, is a first option with an
// empty value.
function select(id, names, value, disabled, auto, label) {
  let opts = names.map((n) => `<option value="${esc(n)}" ${n === value ? "selected" : ""}>${esc(n)}</option>`).join("");
  if (auto) opts = `<option value="" ${value ? "" : "selected"}>${esc(auto)}</option>` + opts;
  return `<select id="${id}"${label ? ` aria-label="${esc(label)}"` : ""} ${disabled ? "disabled" : ""}>${opts || `<option value="">нет прокси</option>`}</select>`;
}
// currentLogLevel is the live level reported by the server, falling back to
// the saved config before the first state answer arrives.
function currentLogLevel() {
  const live = state && state.logLevel;
  const saved = cfg() && cfg().log && cfg().log.level;
  return String(live || saved || "info").toLowerCase();
}
function logLevelSelect() {
  const cur = currentLogLevel();
  const opts = ["debug", "info", "warn", "error"].map((v) =>
    `<option value="${v}" ${v === cur ? "selected" : ""}>${v.toUpperCase()}</option>`).join("");
  return `<select id="log-level" data-act="log-level" aria-label="Уровень диагностики">${opts}</select>`;
}
// setLogLevel applies a new level at once through the API (no restart) and
// keeps the «Подробный журнал» toggle in step with it.
async function setLogLevel(level) {
  const next = String(level || "").toLowerCase();
  if (!["debug", "info", "warn", "error"].includes(next)) return;
  const prev = currentLogLevel();
  uiBeginOp();
  uiLog("ui.setting.change", "log level " + prev + " → " + next, { target: "log.level", old: prev, new: next, meta: { setting: "log.level" } });
  if (DEMO) return;
  try {
    const res = await post("/api/log/level", { level: next });
    const live = String((res && res.level) || next).toLowerCase();
    if (state) state.logLevel = live.toUpperCase();
    if (cfg().log) cfg().log.level = live;
    syncVerboseToggle(live);
    showToast("Уровень журнала: " + live.toUpperCase());
  } catch (err) {
    showToast(err.message || "Не удалось изменить уровень журнала");
    if (page === "settings") fillPage();
  }
}
// syncVerboseToggle mirrors the log level onto the existing checkbox without
// a full redraw (which fillSettings defers while the select has focus).
function syncVerboseToggle(level) {
  const t = document.querySelector('button.toggle[data-key="verbose"]');
  if (!t) return;
  const on = level === "debug";
  t.classList.toggle("on", on);
  t.setAttribute("aria-pressed", on ? "true" : "false");
}

function fillPage() {
  if (!state) return;
  if (page === "proxies") fillProxies();
  if (page === "rules") fillApps();
  if (page === "log") fillLog();
  if (page === "settings") fillSettings();
}
// fillSettings redraws Settings from the server's config, so a rejected
// save does not leave its values on screen. Never under the user's hands:
// not while an edit waits to be saved or is saving, nor while a field is
// being typed in.
function fillSettings() {
  const host = document.getElementById("page");
  if (!host || built !== "settings" || settingsPending || settingsSaving > 0) return;
  const a = document.activeElement;
  const inside = a && a !== document.body && host.contains(a);
  if (inside && /^(INPUT|TEXTAREA|SELECT)$/.test(a.tagName)) return;
  const html = settingsHTML();
  if (host._html === html) return;
  const key = inside ? focusKey(a) : "";
  host.innerHTML = html;
  host._html = html;
  const back = key && host.querySelector(key);
  if (back) back.focus({ preventScroll: true });
}
// focusKey is a selector that finds an element again after a redraw: its
// id, or its action and data attributes.
function focusKey(el) {
  if (!el || el === document.body) return "";
  if (el.id) return "#" + CSS.escape(el.id);
  if (!el.dataset || !el.dataset.act) return "";
  let s = `[data-act="${CSS.escape(el.dataset.act)}"]`;
  for (const k of ["key", "value", "i", "name", "path", "target", "group"]) {
    if (el.dataset[k] !== undefined) s += `[data-${k}="${CSS.escape(el.dataset[k])}"]`;
  }
  return s;
}

// ksNotice is the kill switch notice at the top of the Apps tab. It shows
// only when something needs attention: apps without network while capture
// is off, an exe that was not found, or a firewall error.
function ksNotice() {
  const ks = (state && state.killSwitch) || {};
  if (!ks.on) return "";
  const need = (!state.running && (ks.blocked || []).length) || (ks.missing || []).length || ks.error || ks.firewallWarning || ks.firewallNote;
  return need ? killBanner(ks) : "";
}
// killBanner tells what the kill switch is doing right now.
function killBanner(ks) {
  if (!ks || !ks.on) return "";
  const blocked = ks.blocked || [];
  const missing = ks.missing || [];
  const fwWarn = ks.firewallWarning || "";
  const fwNote = ks.firewallNote || "";
  let title;
  let text;
  let cls = "ks-banner";
  if (state.running) {
    title = "Kill switch активен";
    text = "Приложения с прокси не выйдут в сеть напрямую. Если перехват остановится или Ashgate закроется, сетевой фильтр Windows (WFP) отключит их от сети.";
  } else if (blocked.length) {
    cls += " warn";
    title = `Kill switch: ${blocked.length} ${plural(blocked.length, "программа", "программы", "программ")} без сети`;
    text = "Перехват выключен, поэтому сетевой фильтр Windows (WFP) блокирует: " + blocked.map((p) => appLabel(p)).join(", ") + ". Нажмите «Старт», чтобы они снова работали через прокси.";
  } else {
    title = "Kill switch включён";
    text = "Блокировать пока нечего: нет включённых правил «прокси» с найденным exe.";
  }
  if ((fwWarn || ks.error) && !cls.includes(" warn")) cls += " warn";
  const fw = fwWarn ? `<p class="fw">${icon("shield", 14)}${esc(fwWarn)}</p>` : "";
  const note = fwNote ? `<p class="miss">${esc(fwNote)}</p>` : "";
  const miss = missing.length ? `<p class="miss">Не найден exe: ${esc(missing.join(", "))}. Пока перехват выключен, эти программы не блокируются — запустите их или укажите полный путь в правиле.</p>` : "";
  const err = ks.error ? `<p class="miss">Сетевой фильтр (WFP): ${esc(ks.error)}</p>` : "";
  const btn = !state.running ? `<button class="btn pri sm" type="button" data-act="ks-start"${powerBusy ? " disabled" : ""}>${icon("power", 14)}Старт</button>` : "";
  return `<div class="${cls}">${icon("shield", 18)}<div class="txt"><strong>${esc(title)}</strong><p>${esc(text)}</p>${fw}${note}${miss}${err}</div>${btn}</div>`;
}
function syncProxiesHead() {
  const head = document.getElementById("proxy-head");
  const add = head && head.querySelector('[data-act="proxy-add"]');
  if (add) add.hidden = nothingConfigured();
}
function fillProxies() {
  const host = document.getElementById("proxy-table");
  if (!host) return;
  syncProxiesHead();
  const all = document.querySelector('[data-act="probe-all"]');
  if (all) all.disabled = probeAllBusy;
  const list = cfg().proxies || [];
  if (!list.length) {
    const add = nothingConfigured() ? `<button class="btn pri" type="button" data-act="proxy-add">${icon("plus")}Добавить прокси</button>` : "";
    setHTML(host, `<div class="empty-card"><h3>Прокси ещё нет</h3><p>Добавьте SOCKS5, HTTP, ссылку vless:// или подписку 3x-ui.</p>${add}</div>`);
    return;
  }
  // One card per proxy. The selected card shows QR, edit and delete; the
  // actions column keeps its width so the other columns stay aligned.
  const rows = list.map((p, i) => {
    const view = probeView(p);
    const why = view.detail ? `<div class="why">${esc(view.detail)}</div>` : "";
    const selected = sel.proxy === i;
    const acts = selected
      ? `<button class="iconbtn row-act" data-act="proxy-qr" data-i="${i}" type="button" aria-label="QR-код" title="QR-код">${icon("qr")}</button><button class="iconbtn row-act" data-act="proxy-edit" data-i="${i}" type="button" aria-label="Изменить" title="Изменить">${icon("edit")}</button><button class="iconbtn danger row-act" data-act="proxy-del" data-i="${i}" type="button" aria-label="Удалить" title="Удалить">${icon("trash")}</button>`
      : "";
    return `<div class="prow${selected ? " sel" : ""}" data-act="sel-proxy" data-i="${i}">
      <span class="ptype k-${esc(p.type || "socks5")}" title="${esc(p.subscription ? "Подписка" : proxyTypeLabel(p.type))}">${icon(p.subscription ? "link" : typeIconName(p.type), 16)}</span>
      <div class="stack"><span class="main">${esc(p.name)}</span><span class="sub">${esc((p.subscription ? "Подписка" : proxyTypeLabel(p.type)) + " · " + proxySub(p))}</span>${p.subscription ? subNarrow(p) : ""}</div>
      <div class="paddr mono">${proxyAddrCell(p)}</div>
      <div class="checkcell">${badge(view.label, view.kind, true, view.detail || view.label)}${why}</div>
      <div class="row-actions">${acts}<button class="iconbtn" data-act="menu-proxy" data-i="${i}" type="button" aria-label="Ещё" title="Ещё">${icon("more")}</button></div>
    </div>`;
  });
  setHTML(host, `<div class="plist">${rows.join("")}</div>`);
}

function baseName(process) {
  const s = String(process).replace(/\//g, "\\");
  const i = s.lastIndexOf("\\");
  return i >= 0 ? s.slice(i + 1) : s;
}
function appLabel(process) {
  return baseName(process).replace(/\.exe$/i, "");
}
const MAX_ICON_CACHE = 256;
const iconCache = new Map();
const iconInflight = new Map();
const iconMisses = new Set();
// Forget misses now and then: a program may be installed meanwhile.
setInterval(() => iconMisses.clear(), 5 * 60 * 1000);
function revokeIconURL(url) {
  if (url && typeof url === "string" && url.startsWith("blob:")) {
    try { URL.revokeObjectURL(url); } catch (e) { /* ignore */ }
  }
}
function setIconCache(key, url) {
  if (iconCache.has(key)) {
    const prev = iconCache.get(key);
    if (prev !== url) revokeIconURL(prev);
    iconCache.delete(key);
  }
  iconCache.set(key, url);
  while (iconCache.size > MAX_ICON_CACHE) {
    const oldestKey = iconCache.keys().next().value;
    const oldestUrl = iconCache.get(oldestKey);
    iconCache.delete(oldestKey);
    revokeIconURL(oldestUrl);
  }
}
function clearIconCache() {
  iconCache.forEach(revokeIconURL);
  iconCache.clear();
}
window.addEventListener("pagehide", clearIconCache);
window.addEventListener("beforeunload", clearIconCache);
function mountAppIcon(span, key, url) {
  const img = document.createElement("img");
  img.alt = "";
  img.draggable = false;
  img.dataset.key = key;
  img.onload = () => span.classList.add("hasimg");
  img.onerror = () => {
    iconMisses.add(key);
    if (iconCache.get(key) === url) iconCache.delete(key);
    revokeIconURL(url);
    img.remove();
  };
  img.src = url;
  span.insertBefore(img, span.firstChild);
  span.removeAttribute("data-icon-key");
}
function loadAppIcon(key, path) {
  if (iconCache.has(key) || iconInflight.has(key) || iconMisses.has(key)) return;
  const p = fetch("/api/icon?path=" + encodeURIComponent(path), { headers: { "X-Ashgate-Token": TOKEN } })
    .then((res) => {
      if (!res.ok) throw new Error("icon");
      return res.blob();
    })
    .then((blob) => {
      const url = URL.createObjectURL(blob);
      setIconCache(key, url);
      document.querySelectorAll(".appicon[data-icon-key]").forEach((span) => {
        if (span.dataset.iconKey === key && !span.querySelector("img")) mountAppIcon(span, key, url);
      });
    })
    .catch(() => { iconMisses.add(key); })
    .finally(() => { iconInflight.delete(key); });
  iconInflight.set(key, p);
}
// appHue gives every app its own tile colour, the same on every redraw.
function appHue(name) {
  let h = 0;
  for (const ch of String(name || "").toLowerCase()) h = (h * 31 + ch.charCodeAt(0)) >>> 0;
  return [210, 265, 330, 150, 185, 45, 290, 100][h % 8];
}
function appIconHTML(process, style) {
  const letter = esc((appLabel(process) || "?").slice(0, 1).toUpperCase());
  const path = String(process || "");
  const st = ` style="--hue:${appHue(appLabel(process))};${style || ""}"`;
  // Names and masks are resolved to an exe by the server; 404 keeps the letter.
  if (DEMO || !path.trim()) return `<span class="appicon"${st}>${letter}</span>`;
  const key = path.toLowerCase();
  // Names without an icon are remembered, so a redraw does not ask again.
  if (iconMisses.has(key)) return `<span class="appicon"${st}>${letter}</span>`;
  const cached = iconCache.get(key);
  if (cached) {
    iconCache.delete(key);
    iconCache.set(key, cached);
    return `<span class="appicon hasimg"${st}><img alt="" draggable="false" src="${esc(cached)}" data-key="${esc(key)}">${letter}</span>`;
  }
  loadAppIcon(key, path);
  return `<span class="appicon"${st} data-icon-key="${esc(key)}">${letter}</span>`;
}

function eventKey(e) {
  return [e.time, e.pid, e.proto, e.dest, e.status, e.error || ""].join("|");
}
function logSource() {
  return logUnmatched ? (directState.events || []) : (state.events || []);
}
function missedCount() {
  if (!paused || !frozen) return 0;
  const seen = new Set(frozen.map(eventKey));
  return logSource().filter((e) => !seen.has(eventKey(e))).length;
}
function logEvents() {
  const src = paused && frozen ? frozen : logSource();
  const q = logFilter.trim().toLowerCase();
  return src.filter((e) => {
    if (errorsOnly && e.status !== "error") return false;
    if (ruLeakOnly && !e.ruViaProxy) return false;
    if (logProto !== "all" && e.proto !== logProto) return false;
    if (!q) return true;
    const blob = ((e.process || "") + " " + (e.path || "") + " " + (e.dest || "") + " " + (e.domain || "") + " " + (e.via || "") + " " + (e.parent || "")).toLowerCase();
    return blob.includes(q);
  });
}
// directStripHTML is the row of programs bypassing the rules, above the
// unmatched feed. Each chip offers to bind it to a rule at once.
function directStripHTML() {
  const now = Date.now();
  const procs = (directState.procs || [])
    .filter((p) => !p.system && ((p.bytes || 0) > 0 || (p.conns || 0) > 0) && (!p.lastSeen || now - p.lastSeen <= 120000))
    .sort((a, b) => (b.bytes || 0) - (a.bytes || 0))
    .slice(0, 8);
  if (!procs.length) return "";
  const chips = procs.map((p) => {
    const name = p.name || appLabel(p.path || "");
    return `<div class="log-direct-chip" title="${esc(p.path || name)}">${appIconHTML(p.path || p.name, "width:18px;height:18px;border-radius:5px;font-size:9px")}<span class="nm">${esc(appLabel(name))}</span><span class="tr">${esc(bytes(p.bytes || 0))} · ${p.conns || 0} соед.</span><button class="log-attach-btn" type="button" data-act="log-attach" data-path="${esc(p.path || "")}" data-name="${esc(p.name || "")}" title="Добавить в правило">${icon("plus", 12)}<span>В правило</span></button></div>`;
  }).join("");
  return `<div class="log-direct-strip"><span class="cap">Активные процессы без правила</span>${chips}</div>`;
}
function paintDirectBadge() {
  const cnt = document.getElementById("log-unmatched-count");
  if (!cnt) return;
  const n = (state && state.directCount) || 0;
  cnt.textContent = n ? String(n) : "";
  cnt.hidden = !n;
}
function paintRULeakBadge() {
  const cnt = document.getElementById("ru-leak-count");
  if (!cnt) return;
  const n = ruViaProxyCount();
  const text = n ? String(n) : "";
  if (cnt.textContent !== text) cnt.textContent = text;
  cnt.hidden = !n;
  const btn = document.getElementById("ru-leak-btn");
  if (btn) {
    btn.classList.toggle("on", ruLeakOnly);
    btn.setAttribute("aria-pressed", ruLeakOnly ? "true" : "false");
  }
}
function fillLog() {
  const host = document.getElementById("log-table");
  if (!host) return;
  paintDirectBadge();
  paintRULeakBadge();
  const strip = document.getElementById("log-direct-strip");
  if (strip) setHTML(strip, logUnmatched ? directStripHTML() : "");
  const live = document.getElementById("live");
  const pause = document.getElementById("pause-btn");
  if (live) {
    live.className = "live" + (paused ? " pause" : "");
    live.querySelector("span").textContent = paused ? "пауза" : "в реальном времени";
  }
  if (pause) setHTML(pause, paused ? `${icon("play")}Продолжить` : `${icon("pause")}Пауза`);
  const banner = document.getElementById("pause-banner");
  if (banner) {
    if (paused) {
      const n = missedCount();
      banner.hidden = false;
      setHTML(banner, `<span>Пауза · ${n} новых соединений не показаны</span><button type="button" data-act="pause">Показать</button>`);
    } else banner.hidden = true;
  }
  const rows = logEvents();
  if (!rows.length) {
    let empty;
    if (logUnmatched) {
      empty = (directState.events || []).length
        ? "Ничего не найдено."
        : "Пока нет трафика без правила. Включите перехват и откройте программу без правила.";
    } else if (ruLeakOnly) {
      empty = (state.events || []).length
        ? "Российский трафик через мост не замечен."
        : "Пока нет перехваченных соединений. Они появятся после «Старт».";
    } else empty = (state.events || []).length ? "Ничего не найдено." : "Пока нет перехваченных соединений. Они появятся после «Старт».";
    setHTML(host, `<div class="table"><div class="empty">${empty}</div></div>`);
    return;
  }
  const head = ["Время", "Процесс", "Протокол", "Назначение", "Через", "Статус", "Трафик"];
  let tbody = host.querySelector("table.table > tbody");
  if (!tbody) {
    host.innerHTML = `<table class="table"><thead><tr>${head.map((h) => `<th>${h}</th>`).join("")}</tr></thead><tbody></tbody></table>`;
    host._html = null;
    tbody = host.querySelector("tbody");
  }
  const existingMain = new Map();
  const existingErr = new Map();
  for (const tr of tbody.children) {
    if (tr.classList.contains("errline")) {
      const ek = tr.dataset.errFor || "";
      if (ek && !existingErr.has(ek)) existingErr.set(ek, tr);
      else tr.remove();
    } else {
      const k = tr.dataset.key || "";
      if (!existingMain.has(k)) existingMain.set(k, []);
      existingMain.get(k).push(tr);
    }
  }
  const tmp = document.createElement("tbody");
  const keep = new Set();
  const desired = [];
  for (const e of rows) {
    const key = eventKey(e);
    const open = e.status === "error" && openErr === key;
    const cls = sel.log === key ? "sel" : "";
    const via = viaText(e);
    const stHtml = statusBadge(e.status);
    const canAttach = logUnmatched || e.via === "direct" || e.status === "direct" || e.status === "unmatched";
    const attach = canAttach && (e.path || e.process)
      ? `<button class="log-attach-btn" type="button" data-act="log-attach" data-path="${esc(e.path || "")}" data-name="${esc(e.process || "")}" title="Добавить процесс в правило">${icon("plus", 12)}<span>В правило</span></button>`
      : "";
    const ruBadge = e.ruViaProxy
      ? badge("РФ через мост", "warn", true, "Российский адрес ушёл через прокси: IP сервера мог попасть в российский сервис")
      : e.ruBypassed
        ? badge("РФ напрямую", "ok", false, "Российский адрес отправлен напрямую, мимо моста")
        : "";
    const stCell = `<div class="log-st">${stHtml}${ruBadge}${attach}</div>`;
    const hasDomain = e.domain && String(e.domain).toLowerCase() !== String(e.dest || "").toLowerCase();
    const destHtml = hasDomain
      ? `<div class="stack"><span class="main mono">${esc(e.dest)}</span><span class="sub mono">${esc(e.domain)}</span></div>`
      : esc(e.dest);
    const bytesHtml = `<div>↑ ${esc(bytes(e.bytesUp))}</div><div>↓ ${esc(bytes(e.bytesDown))}</div>`;
    const pool = existingMain.get(key);
    let tr = pool && pool.length ? pool.shift() : null;
    if (tr) {
      if (tr.className !== cls) tr.className = cls;
      const tds = tr.children;
      if (tds[4] && tds[4].textContent !== via) tds[4].textContent = via;
      if (tds[5] && tds[5]._html !== stCell) { tds[5].innerHTML = stCell; tds[5]._html = stCell; }
      if (tds[6] && tds[6]._html !== bytesHtml) { tds[6].innerHTML = bytesHtml; tds[6]._html = bytesHtml; }
    } else {
      tmp.innerHTML = `<tr class="${cls}" data-act="sel-log" data-key="${esc(key)}">
    <td class="mono">${esc(e.time)}</td>
    <td><div class="stack"><span class="main">${esc(appLabel(e.process))}</span><span class="sub mono">PID ${e.pid || 0}${e.parent ? " · от " + esc(appLabel(e.parent)) : ""}</span></div></td>
    <td><span class="tag ${e.proto === "UDP" ? "udp" : "tcp"}">${esc(e.proto || "")}</span></td>
    <td class="mono" style="color:var(--tx)">${destHtml}</td>
    <td>${esc(via)}</td>
    <td>${stCell}</td>
    <td class="bytes mono">${bytesHtml}</td>
  </tr>`;
      tr = tmp.firstElementChild;
      tr.children[5]._html = stCell;
      tr.children[6]._html = bytesHtml;
    }
    keep.add(tr);
    desired.push(tr);
    if (open) {
      const err = e.error || "ошибка";
      let errTr = existingErr.get(key);
      if (errTr) {
        existingErr.delete(key);
      } else {
        tmp.innerHTML = `<tr class="errline" data-err-for="${esc(key)}"><td colspan="7"><div class="errpanel"><span class="msg">${esc(err)}</span><button class="btn sm" type="button" data-act="copy-text" data-text="${esc(err)}">Копировать</button><button class="btn sm" type="button" data-act="goto-rule" data-proc="${esc(e.process || "")}">К правилу</button></div></td></tr>`;
        errTr = tmp.firstElementChild;
      }
      keep.add(errTr);
      desired.push(errTr);
    }
  }
  for (const tr of Array.from(tbody.children)) {
    if (!keep.has(tr)) tr.remove();
  }
  let cursor = tbody.firstElementChild;
  for (const node of desired) {
    if (cursor === node) cursor = cursor.nextElementSibling;
    else tbody.insertBefore(node, cursor);
  }
}

function render() {
  if (!state) return;
  apSyncGlobalMode();
  // The portal lives outside #page: leaving the Apps tab must close it.
  if (page !== "rules") {
    if (apOpen) apClosePopover();
  }
  if (page === "tray") {
    const appEl = document.getElementById("app");
    appEl.hidden = true;
    appEl.inert = false;
    const tray = document.getElementById("tray");
    tray.hidden = false;
    if (tray.dataset.built !== "1") { tray.innerHTML = trayHTML(); tray.dataset.built = "1"; }
    const root = document.getElementById("modal");
    root.innerHTML = "";
    root.drawnFor = null;
    return;
  }
  document.getElementById("app").hidden = false;
  document.getElementById("tray").hidden = true;
  paintChrome();
  const host = document.getElementById("page");
  if (built !== page) {
    const html = pageHTML();
    host.innerHTML = html;
    host._html = html;
    host.dataset.page = page;
    // The compatibility check runs when Settings opens, not on a timer.
    if (page === "settings") loadCompat(false);
    built = page;
  }
  // The page behind an open dialog stays current. The dialog itself is
  // drawn when it opens or closes, never by a poll: that used to drop what
  // was typed. Only its live SOCKS status is updated in place.
  fillPage();
  ensureSysDNSBanner();
  ensureRUBanners();
  if (document.getElementById("modal").drawnFor !== modal) renderModal();
  else paintSocksPreview();
}

function renderModal() {
  const root = document.getElementById("modal");
  const appEl = document.getElementById("app");
  if (appEl) appEl.inert = !!modal;
  const kind = modal ? String(modal.kind || "") : "";
  if (kind !== uiModalKind) {
    if (uiModalKind) uiLog("ui.dialog.close", "dialog " + uiModalKind, { target: uiModalKind, meta: { dialog: uiModalKind } });
    if (kind) uiLog("ui.dialog.open", "dialog " + kind, { target: kind, meta: { dialog: kind } });
    uiModalKind = kind;
  }
  if (!modal) { root.innerHTML = ""; root.drawnFor = null; return; }
  // Typed text is in the model already (see the input handlers), so a
  // redraw never reads the fields back and values set by code win. A redraw
  // of the same dialog keeps the focused control, caret and scroll and does
  // not replay the opening animation.
  const again = root.drawnFor === modal;
  const el = again && root.contains(document.activeElement) ? document.activeElement : null;
  const key = focusKey(el);
  let range = null;
  try { range = el && typeof el.selectionStart === "number" ? [el.selectionStart, el.selectionEnd] : null; } catch (e) { range = null; }
  const oldBody = again ? root.querySelector(".dialog .body") : null;
  const scroll = oldBody ? oldBody.scrollTop : 0;
  if (modal.kind === "proxy") root.innerHTML = proxyDialog();
  else if (modal.kind === "qr") root.innerHTML = qrDialog();
  else if (AP_MODALS[modal.kind]) root.innerHTML = AP_MODALS[modal.kind]();
  else if (modal.kind === "start-empty") root.innerHTML = startEmptyDialog();
  else if (modal.kind === "global-proxy") root.innerHTML = globalProxyDialog();
  else if (modal.kind === "confirm" || modal.kind === "alert") root.innerHTML = confirmDialog();
  // Adds the RU warning to a rule dialog; harmless for other dialogs.
  ruMountDialogWarning(root);
  const dlgEl = root.querySelector("#dlg");
  if (dlgEl) {
    dlgEl.setAttribute("role", "dialog");
    dlgEl.setAttribute("aria-modal", "true");
  }
  root.drawnFor = modal;
  if (!again) {
    const first = root.querySelector("[autofocus]");
    if (first) first.focus();
    return;
  }
  const dlg = root.querySelector(".dialog");
  if (dlg) dlg.classList.add("steady");
  const body = root.querySelector(".dialog .body");
  if (body) body.scrollTop = scroll;
  const back = key && root.querySelector(key);
  if (back) {
    back.focus({ preventScroll: true });
    if (range) { try { back.setSelectionRange(range[0], range[1]); } catch (e) { /* not a text field */ } }
  }
}
function startEmptyDialog() {
  return `<div class="scrim"><form class="dialog start-empty" id="dlg">
    <h2>Нет активных прокси и приложений</h2>
    <div class="body"><p class="confirm-text selectable">Добавьте прокси или приложение, чтобы запустить перехват.</p></div>
    <div class="footer"><button class="btn pri" type="button" data-act="start-empty-proxy">Добавить прокси</button><button class="btn" type="button" data-act="start-empty-app">Добавить приложение</button><button class="btn" type="button" data-act="cancel">Закрыть</button></div>
  </form></div>`;
}
function confirmDialog() {
  const alert = modal.kind === "alert";
  const okCls = modal.danger ? "btn danger" : "btn pri";
  const buttons = alert
    ? `<button class="btn pri" type="submit" autofocus>Понятно</button>`
    : `<button class="${okCls}" type="submit">${esc(modal.ok || "Удалить")}</button><button class="btn" type="button" data-act="cancel">Отмена</button>`;
  return `<div class="scrim"><form class="dialog narrow" id="dlg"><h2>${esc(modal.title || "")}</h2>
    <div class="body"><p class="confirm-text selectable">${esc(modal.text || "")}</p></div>
    <div class="footer">${buttons}</div></form></div>`;
}
function qrDialog() {
  const m = modal;
  const modeLabels = { subscription: "Подписка", active: "Активный сервер" };
  const seg = m.modes && m.modes.length > 1
    ? `<div class="seg qr-seg">${m.modes.map((v) => `<button type="button" data-act="qr-mode" data-value="${esc(v)}" class="${m.mode === v ? "on" : ""}">${esc(modeLabels[v] || v)}</button>`).join("")}</div>`
    : "";
  const safeImg = /^data:image\//i.test(m.image || "") ? m.image : "";
  let stage = "";
  if (m.loading) {
    stage = `<div class="qr-card qr-loading"><div class="qr-placeholder"><span>Загрузка…</span></div></div>`;
  } else if (m.error) {
    stage = `<div class="qr-err">${icon("alert", 16)}<span>${esc(m.error)}</span></div>`;
  } else if (safeImg) {
    stage = `<div class="qr-card"><img class="qr-img" src="${esc(safeImg)}" alt="QR-код профиля" draggable="false"></div>`;
  }
  const warn = !m.loading && !m.error && m.warning
    ? `<div class="qr-warn">${icon("alert", 16)}<span>${esc(m.warning)}</span></div>`
    : "";
  const note = !m.error
    ? `<div class="qr-note">${icon("shield", 14)}<span>QR-код содержит ключи или пароль профиля</span></div>`
    : "";
  return `<div class="scrim"><form class="dialog narrow qr-dlg" id="dlg">
    <h2>${esc(m.name || "")}</h2>
    <div class="dsub">${esc(m.subtitle || "")}</div>
    <div class="body">
      ${seg}
      <div class="qr-stage">${stage}</div>
      ${warn}
      ${note}
    </div>
    <div class="footer"><button class="btn pri" type="submit" autofocus>Закрыть</button></div>
  </form></div>`;
}
function qrBaseSubtitle(name) {
  const p = (cfg().proxies || []).find((x) => x.name === name);
  if (!p) return "";
  return p.subscription ? "Подписка" : proxyTypeLabel(p.type);
}
function openProxyQR(name, returnModal) {
  if (!name) return;
  const base = qrBaseSubtitle(name);
  const m = {
    kind: "qr",
    proxyName: name,
    name,
    subtitle: base ? base + " · Загрузка…" : "Загрузка…",
    image: "",
    warning: "",
    mode: "",
    modes: [],
    loading: true,
    error: "",
    reqId: 0,
    returnModal: returnModal || null,
  };
  modal = m;
  loadProxyQR(m, "");
}
function loadProxyQR(m, mode) {
  const id = ++m.reqId;
  m.loading = true;
  m.error = "";
  if (mode) m.mode = mode;
  if (DEMO) {
    const res = demoProxyQR(m.proxyName, mode);
    if (modal !== m || m.reqId !== id) return;
    m.loading = false;
    if (res.error) {
      m.subtitle = qrBaseSubtitle(m.proxyName);
      m.error = res.error;
      m.image = "";
      m.warning = "";
    } else {
      m.name = res.name || m.proxyName;
      m.subtitle = res.subtitle || "";
      m.image = res.image || "";
      m.warning = res.warning || "";
      m.mode = res.mode || "";
      m.modes = Array.isArray(res.modes) ? res.modes : [];
    }
    renderModal();
    return;
  }
  renderModal();
  const body = mode ? { name: m.proxyName, mode } : { name: m.proxyName };
  post("/api/proxy/qr", body).then((res) => {
    if (modal !== m || m.reqId !== id) return;
    m.loading = false;
    m.error = "";
    m.name = (res && res.name) || m.proxyName;
    m.subtitle = (res && res.subtitle) || "";
    m.image = (res && res.image) || "";
    m.warning = (res && res.warning) || "";
    m.mode = (res && res.mode) || "";
    m.modes = res && Array.isArray(res.modes) ? res.modes : [];
    renderModal();
  }).catch((err) => {
    if (modal !== m || m.reqId !== id) return;
    m.loading = false;
    m.subtitle = qrBaseSubtitle(m.proxyName);
    m.image = "";
    m.warning = "";
    m.error = (err && err.message) || "Не удалось создать QR-код";
    renderModal();
  });
}
function demoQRHost(addr) {
  const s = String(addr || "").trim();
  if (s.startsWith("[")) {
    const end = s.indexOf("]");
    return end > 1 ? s.slice(1, end) : s;
  }
  return s.replace(/:\d+$/, "");
}
// demoQRImage builds a deterministic QR-like SVG placeholder for DEMO mode.
function demoQRImage(seed) {
  const n = 21;
  const pad = 2;
  const cells = Array.from({ length: n }, () => new Uint8Array(n));
  const finder = (ox, oy) => {
    for (let y = 0; y < 7; y++) {
      for (let x = 0; x < 7; x++) {
        const edge = x === 0 || x === 6 || y === 0 || y === 6;
        const inner = x >= 2 && x <= 4 && y >= 2 && y <= 4;
        cells[oy + y][ox + x] = edge || inner ? 1 : 0;
      }
    }
  };
  finder(0, 0);
  finder(n - 7, 0);
  finder(0, n - 7);
  for (let i = 8; i < n - 8; i++) {
    cells[6][i] = i % 2 === 0 ? 1 : 0;
    cells[i][6] = i % 2 === 0 ? 1 : 0;
  }
  let h = 2166136261;
  for (const ch of String(seed || "ashgate")) {
    h ^= ch.charCodeAt(0);
    h = Math.imul(h, 16777619) >>> 0;
  }
  for (let y = 0; y < n; y++) {
    for (let x = 0; x < n; x++) {
      const inFinder = (x < 8 && y < 8) || (x >= n - 8 && y < 8) || (x < 8 && y >= n - 8);
      if (inFinder || x === 6 || y === 6) continue;
      h = (Math.imul(h, 1664525) + 1013904223) >>> 0;
      cells[y][x] = (h >>> 31) & 1;
    }
  }
  let d = "";
  for (let y = 0; y < n; y++) {
    for (let x = 0; x < n; x++) {
      if (cells[y][x]) d += `M${x + pad} ${y + pad}h1v1h-1z`;
    }
  }
  const size = n + pad * 2;
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${size} ${size}" shape-rendering="crispEdges"><rect width="${size}" height="${size}" fill="#fff"/><path fill="#000" d="${d}"/></svg>`;
  return "data:image/svg+xml;base64," + btoa(svg);
}
function demoProxyQR(name, mode) {
  const p = (cfg().proxies || []).find((x) => x.name === name);
  if (!p) return { error: "прокси не найден" };
  const host = demoQRHost(p.address);
  if (p.subscription) {
    const activeMode = mode || "subscription";
    const subInfo = (state && state.subs && state.subs[p.name]) || {};
    const hasActive = !!subInfo.active;
    const modes = hasActive ? ["subscription", "active"] : ["subscription"];
    const subHost = p.subscription.host || host || "example.com";
    return {
      name: p.name,
      subtitle: activeMode === "active" ? "VLESS · " + subHost : "Подписка · " + subHost,
      image: demoQRImage(p.name + ":" + activeMode),
      warning: "",
      mode: activeMode,
      modes,
    };
  }
  if (p.type === "vless") {
    const v = p.vless || {};
    const ok = v.network === "xhttp" && (v.security === "reality" || v.security === "tls");
    return {
      name: p.name,
      subtitle: "VLESS · " + host,
      image: demoQRImage(p.name),
      warning: ok ? "" : "Ashgate для Android поддерживает только VLESS XHTTP с Reality или TLS. Этот QR подойдёт для других клиентов.",
    };
  }
  return {
    name: p.name,
    subtitle: proxyTypeLabel(p.type) + " · " + (p.address || host),
    image: demoQRImage(p.name),
    warning: "",
  };
}

function proxyTypeLabel(t) {
  if (t === "http") return "HTTP";
  if (t === "vless") return "VLESS";
  return "SOCKS5";
}
function proxyDialog() {
  const p = modal.draft;
  const type = p.subscription ? "sub" : p.type || "socks5";
  // A saved subscription stays one (its button does nothing); the type of
  // other proxies can change.
  const types = p.subscription
    ? [["sub", "Подписка"]]
    : modal.index < 0
      ? [["socks5", "SOCKS5"], ["http", "HTTP"], ["vless", "VLESS"], ["sub", "Подписка"]]
      : [["socks5", "SOCKS5"], ["http", "HTTP"], ["vless", "VLESS"]];
  const vless = type === "vless";
  const savedName = importedProxyName(modal);
  const sub = type === "sub";
  const qrBtn = modal.index >= 0
    ? `<button class="btn sm" type="button" data-act="proxy-dlg-qr">${icon("qr", 14)}QR-код</button>`
    : "";
  // autocomplete="off": WebView2 must not keep typed links, UUIDs, keys,
  // logins or subscription URLs in its form history on disk.
  return `<div class="scrim"><form class="dialog${vless ? "" : " narrow"}" id="dlg" autocomplete="off">
    <div class="dlg-head"><div><h2>Прокси</h2><div class="dsub">${modal.index < 0 ? "Новый прокси" : "Изменение · " + esc(p.name || "")}</div></div>${qrBtn}</div>
    <div class="body">
      <label class="lbl">Имя</label><div class="field${modal.nameError ? " bad" : ""}"><input id="p-name" value="${esc(p.name || "")}" placeholder="Задаётся само, если оставить пустым" autofocus></div>
      ${modal.nameError ? `<div class="field-err">${esc(modal.nameError)}</div>` : ""}
      ${savedName ? `<div class="help" id="p-import-name">Имя при сохранении: ${esc(savedName)}</div>` : ""}
      <div style="height:14px"></div><label class="lbl">Тип</label>
      <div class="seg">${types.map(([v, n]) => `<button type="button" data-act="ptype" data-value="${v}" class="${type === v ? "on" : ""}">${n}</button>`).join("")}</div>
      ${sub ? subFields(p) : vless ? vlessFields(p) : socksFields(p)}
      ${sub ? "" : `<div class="checkline"><button class="btn sm" type="button" data-act="probe-draft">${icon("refresh")}Проверить</button><span id="probe-out">${modal.checking ? badge("проверка…", "neu", true) : (modal.report ? probeBadge(modal.report, type) : "")}</span></div>`}
      ${modal.realityError ? `<div class="field-err">${esc(modal.realityError)}</div>` : ""}
    </div>
    <div class="footer"><button class="btn pri" type="submit"${modal.busy ? " disabled" : ""}>${modal.busy ? "Загружаю подписку…" : modal.index < 0 ? "Добавить" : "Сохранить"}</button><button class="btn" type="button" data-act="cancel">Отмена</button></div>
  </form></div>`;
}
// subFields is the subscription part of the proxy dialog. A saved one shows
// only its host: the full URL carries a token and stays on the server.
function subFields(p) {
  if (p.subscription) {
    const s = p.subscription;
    const count = s.count || 0;
    return `<div style="height:14px"></div><label class="lbl">Подписка</label>
      <div class="help">${esc(s.host || "")} · ${esc(`${count} ${plural(count, "сервер", "сервера", "серверов")}`)} · ${esc(subUpdated(s))}</div>
      <div class="help">Адрес хранится зашифрованным. Чтобы сменить его, удалите подписку и добавьте заново.</div>`;
  }
  return `<div style="height:14px"></div><label class="lbl">Ссылка подписки</label>
      <div class="field${modal.subError ? " bad" : ""}"><input class="mono" id="p-suburl" value="${esc(p.subUrl || "")}" placeholder="https://…/sub/…"></div>
      ${modal.subError ? `<div class="field-err">${esc(modal.subError)}</div>` : ""}
      <div class="help">Подписка 3x-ui. Все серверы из неё — одна группа: XHTTP основной, RAW запасной, переключение само. Обновляется раз в сутки; адрес хранится зашифрованным.</div>`;
}
function subUpdated(s) {
  // Go writes a zero time as 0001-01-01: never updated.
  const d = new Date(s.updatedAt || 0);
  if (!s.updatedAt || Number.isNaN(d.getTime()) || d.getFullYear() < 2000) return "ещё не обновлялась";
  return "обновлена " + d.toLocaleString("ru-RU", { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit" });
}
function refreshSub(name) {
  if (DEMO || !name) return;
  if (state.subs && state.subs[name]) state.subs[name].fetching = true;
  fillProxies();
  post("/api/subscription/refresh", { name }).then(() => { showToast("Подписка обновлена"); if (!sseConnected) return refresh(); })
    .catch((err) => { showToast(err.message); if (!sseConnected) return refresh(); });
}
function secretActionsHTML(field, val, opts) {
  opts = opts || {};
  const isMasked = !!(modal && modal.index >= 0 && val === MASKED_SECRET);
  const busy = !!(modal && modal.revealing && modal.revealing[field]);
  const btns = [];
  if (isMasked && !opts.noReveal) {
    btns.push(`<button class="link secret-act" type="button" data-act="reveal-secret" data-field="${field}"${busy ? " disabled" : ""}>${busy ? "…" : "Показать"}</button>`);
  }
  if (val) {
    btns.push(`<button class="link secret-act" type="button" data-act="copy-secret" data-field="${field}"${busy ? " disabled" : ""}>Копировать</button>`);
  }
  return btns.length ? `<span class="lbl-acts">${btns.join("")}</span>` : "";
}
const PROXY_LINK_ERROR = "Некорректная ссылка на прокси";

// Keep the raw authority: URL silently drops default ports and repairs bad escapes.
function parseProxyLink(raw, allowSub = false) {
  const text = raw.trim();
  if (/^vless:\/\//i.test(text)) return { type: "vless", link: text };
  const bad = () => { throw new Error(PROXY_LINK_ERROR); };
  const decode = (s) => {
    let value;
    try { value = decodeURIComponent(s); } catch { bad(); }
    if (/[\p{Cc}\p{Cs}]/u.test(value)) bad();
    return value;
  };
  const match = /^(socks5h?|socks|https?|tg):\/\/([^/?#]*)([^?#]*)(\?[^#]*)?(?:#(.*))?$/is.exec(text);
  if (!match) bad();
  const [, scheme, authority, path, query, fragment] = match;
  if (authority.includes("\\")) bad();
  const proto = scheme.toLowerCase();
  const name = decode(fragment || "").trim();
  let host, port, username = "", password = "", type = "socks5";
  if (proto === "tg" || (proto === "https" && /^t\.me$/i.test(authority) && /^\/socks$/i.test(path))) {
    if (proto === "tg" && (!/^socks$/i.test(authority) || path)) bad();
    const params = new Map();
    for (const pair of (query || "").slice(1).replace(/\+/g, " ").split("&")) {
      const [key, ...rest] = pair.split("=");
      const k = decode(key), value = decode(rest.join("="));
      if (!["server", "port", "user", "pass"].includes(k)) continue;
      if (params.has(k)) bad();
      params.set(k, value);
    }
    host = params.get("server") || "";
    port = params.get("port");
    username = params.get("user") || "";
    password = params.get("pass") || "";
    if (!username.trim() && (params.has("user") || params.has("pass"))) bad();
    if (host.includes(":") && !host.startsWith("[")) host = "[" + host + "]";
  } else {
    const parts = authority.split("@");
    if (parts.length > 2) bad();
    if (parts.length === 2) {
      const [user, ...pass] = parts.shift().split(":");
      username = decode(user);
      password = decode(pass.join(":"));
      if (!username.trim()) bad();
    }
    const addr = /^(\[[^\]]+\]|[^:]+)(?::(.*))?$/.exec(parts[0]);
    if (!addr) bad();
    host = decode(addr[1]);
    port = addr[2];
    if (/^https?$/.test(proto)) type = "http";
    if (query || (path && path !== "/") || port === undefined) {
      if (!allowSub || username || type !== "http" || /@/.test(path + (query || ""))) bad();
      // Never send a malformed Telegram proxy to the subscription endpoint.
      const subPath = decode(path);
      const subQuery = decode(query || "");
      if (/^t\.me\.?$/i.test(host) && /^\/+socks(?:\/|$)/i.test(subPath)) bad();
      if (/[?&](?:user|pass)=/i.test(subQuery) && (/[?&]server=/i.test(subQuery) || /^t\.me\.?$/i.test(host))) bad();
      type = "sub";
    }
  }
  if (host.startsWith("[")) {
    if (!/^\[[\da-f:.]+\]$/i.test(host)) bad();
    try { new URL("http://" + host); } catch { bad(); }
  } else if (/^[\d.]+$/.test(host)) {
    const octets = host.split(".");
    if (octets.length !== 4 || octets.some(x => !/^(0|[1-9]\d{0,2})$/.test(x) || +x > 255)) bad();
  } else {
    const dns = host.replace(/\.$/, "");
    const label = type === "sub" ? /^[\p{L}\p{N}](?:[\p{L}\p{N}-]{0,61}[\p{L}\p{N}])?$/u
      : /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i;
    if (dns.length > 253 || dns.split(".").some(x => !label.test(x))) bad();
  }
  if (port !== undefined && (!/^\d+$/.test(port) || +port < 1 || +port > 65535)) bad();
  if (type === "sub") return { type, subUrl: text };
  if (!port) bad();
  const address = host + ":" + Number(port);
  return { type, address, username, password, name: name || address, insecure: proto === "https" };
}

function invalidateProxy(m) {
  m.revision = (m.revision || 0) + 1;
  m.checking = false;
  m.report = null;
  m.realityError = "";
}

async function importProxy(m, parsed) {
  invalidateProxy(m);
  const p = m.draft;
  let vless;
  if (parsed.type === "vless") {
    const rev = m.revision;
    try { vless = await parseVLESS(parsed.link); }
    catch (err) {
      if (modal !== m || rev !== m.revision) return;
      m.parseError = linkFail(err.message);
      renderModal();
      return;
    }
    if (modal !== m || rev !== m.revision) return;
  }
  m.parseError = m.subError = m.addrError = m.nameError = "";
  m.pendingLink = "";
  if (p.name === m.importName) p.name = "";
  m.importName = "";
  if (parsed.type === "vless") {
    p.type = "vless";
    p.link = parsed.link;
    applyParsed(m, vless);
  } else if (parsed.type === "sub") {
    p.type = "sub";
    p.subUrl = parsed.subUrl;
  } else {
    const { insecure, ...fields } = parsed;
    m.insecure = insecure;
    m.showPass = false;
    Object.assign(p, fields);
    p.name = m.importName = uniqueProxyName(fields.name, m.index);
    delete p.link;
    delete p.vless;
  }
  renderModal();
}

// Handle a whole URI before the browser splices it into an existing link.
function pasteProxyField(e) {
  if (e.target.id !== "p-link" || modal?.kind !== "proxy") return;
  const text = e.clipboardData?.getData("text/plain");
  if (!text || !/^[a-z][\w+.-]*:\/\//i.test(text.trim())) return;
  e.preventDefault();
  e.target.value = text;
  proxyInput(e.target, false);
}

function importProxyText(m, text) {
  let parsed;
  try { parsed = parseProxyLink(text, m.index < 0 && /^https:\/\//i.test(text.trim())); }
  catch {
    invalidateProxy(m);
    m.parseError = PROXY_LINK_ERROR;
    renderModal();
    return;
  }
  return importProxy(m, parsed);
}

function socksFields(p) {
  const showBtn = p.password === MASKED_SECRET && !(modal && modal.revealed && modal.revealed.password)
    ? `<button class="link secret-act" type="button" data-act="reveal-secret" data-field="password">Показать</button>`
    : "";
  const copyBtn = p.password
    ? `<button class="link secret-act" type="button" data-act="copy-secret" data-field="password">Копировать</button>`
    : "";
  const acts = (showBtn || copyBtn) ? `<span class="lbl-acts">${showBtn}${copyBtn}</span>` : "";
  return `<div style="height:14px"></div><label class="lbl" for="p-link">Вставить ссылку</label>
      <div class="field"><textarea class="mono" id="p-link" spellcheck="false" placeholder="socks5://… · http://… · tg://socks?… · vless://…">${esc(modal.pendingLink || "")}</textarea></div>
      <button class="btn sm" type="button" data-act="parse-link">Разобрать</button>
      ${modal.parseError ? `<div class="field-err">${esc(modal.parseError)}</div>` : ""}
      <div style="height:14px"></div><label class="lbl">Адрес</label><div class="field${modal.addrError ? " bad" : ""}"><input class="mono" id="p-addr" value="${esc(p.address || "")}" placeholder="127.0.0.1:1080"></div>
      ${modal.addrError ? `<div class="field-err">${esc(modal.addrError)}</div>` : `<div class="help">хост:порт, например 127.0.0.1:1080</div>`}
      <div class="grid" style="margin-top:14px">
        <div><label class="lbl">Логин</label><div class="field"><input id="p-user" value="${esc(p.username || "")}" placeholder="необязательно"></div></div>
        <div style="position:relative"><div class="lbl-row"><label class="lbl" for="p-pass">Пароль</label>${acts}</div><div class="field"><input id="p-pass" type="${modal.showPass ? "text" : "password"}" value="${esc(p.password || "")}"></div>
        <button class="eye" type="button" data-act="eye" aria-label="Показать пароль">${icon("eye")}</button></div>
      </div>`;
}
function vlessFields(p) {
  const v = p.vless || {};
  const linkMasked = !!(modal && modal.index >= 0 && p.link === MASKED_SECRET);
  const linkBusy = !!(modal && modal.revealing && modal.revealing.link);
  const linkRevealBtn = linkMasked
    ? `<button class="btn sm" type="button" data-act="reveal-secret" data-field="link"${linkBusy ? " disabled" : ""}>${icon("eye", 14)}${linkBusy ? "Загрузка…" : "Показать"}</button>`
    : "";
  const linkCopyBtn = p.link
    ? `<button class="btn sm" type="button" data-act="copy-secret" data-field="link"${linkBusy ? " disabled" : ""}>${icon("copy", 14)}Копировать</button>`
    : "";
  return `<div style="height:14px"></div><label class="lbl">Вставить ссылку</label>
      <div class="field${modal.parseError ? " bad" : ""}"><textarea class="mono" id="p-link" placeholder="vless://…">${esc(modal.pendingLink || p.link || "")}</textarea></div>
      <div class="help">Ссылка vless:// из 3x-ui или v2rayN. Имя берётся из фрагмента после #, если поле «Имя» пустое.</div>
      <div class="checkline" style="margin-top:8px"><button class="btn sm" type="button" data-act="parse-link">Разобрать</button>${linkRevealBtn}${linkCopyBtn}</div>
      ${modal.parseError ? `<div class="field-err">${esc(modal.parseError)}</div>` : ""}
      ${vlessLocal(p)}
      <div class="vless-grid">
        ${vinput("p-addr", "Адрес", p.address, true)}
        ${vinputSecret("v-uuid", "UUID", v.uuid, true, "uuid")}
        ${vselect("v-net", "Транспорт", v.network || "tcp", ["tcp", "xhttp", "ws", "grpc", "httpupgrade"])}
        ${vselect("v-sec", "Безопасность", v.security || "reality", ["reality", "tls", "none"])}
        ${vinput("v-sni", "SNI", v.sni)}
        ${vinput("v-fp", "Fingerprint", v.fp)}
        ${vinputSecret("v-pbk", "Публичный ключ", v.pbk, true, "pbk")}
        ${vinputSecret("v-sid", "Short ID", v.sid, false, "sid")}
        ${vinput("v-flow", "Flow", v.flow)}
        ${vinput("v-path", "Path", v.path)}
        ${vinput("v-host", "Host", v.host)}
        ${vinput("v-svc", "serviceName", v.serviceName)}
        ${vinput("v-mode", "Режим", v.mode)}
      </div>
      <div id="xhttp-extra-wrap">${xhttpExtraHTML(p)}</div>`;
}
function xhttpExtraHTML(p) {
  const v = (p && p.vless) || {};
  if ((v.network || "tcp") !== "xhttp") return "";
  const xh = ensureXHTTPDraft();
  const st = xh.structured || {};
  const open = !!(modal && (modal.extraOpen || modal.extraError));
  return `<details class="xhttp-extra-box"${open ? " open" : ""}>
      <summary>Параметры XHTTP (extra)</summary>
      <div class="vless-grid">
        ${vinput("v-xmux-maxConcurrency", "Параллельных потоков (maxConcurrency)", st.maxConcurrency, false, "8-16 (авто)")}
        ${vinput("v-xmux-maxConnections", "Макс. соединений (maxConnections)", st.maxConnections, false, "пусто (авто maxConcurrency)")}
        ${vinput("v-xmux-cMaxReuseTimes", "Переиспользований (cMaxReuseTimes)", st.cMaxReuseTimes, false, "256-512 (авто)")}
        ${vinput("v-xmux-hMaxRequestTimes", "Запросов на сокет (hMaxRequestTimes)", st.hMaxRequestTimes, false, "400-800 (авто)")}
        ${vinput("v-xmux-hMaxReusableSecs", "Время жизни, сек (hMaxReusableSecs)", st.hMaxReusableSecs, false, "300-600 (авто)")}
        ${vinput("v-xmux-hKeepAlivePeriod", "Keepalive, сек (hKeepAlivePeriod)", st.hKeepAlivePeriod, false, "0 (авто Xray)")}
        ${vinput("v-xpadding", "Паддинг (xPaddingBytes)", st.xPaddingBytes, true, "авто 100-1000 для профиля")}
      </div>
      <div class="help">Если оставить поля пустыми, используются безопасные автонастройки: паддинг для каждого профиля в диапазоне 100–1000 (совместим со стоковыми серверами). Диапазоны вне 100–1000 или xPaddingObfsMode требуют такой же настройки на сервере; h2Params задаётся только на сервере и клиентом не используется.</div>
      <div style="margin-top:10px">
        <label class="lbl">Дополнительно (JSON extra)</label>
        <div class="field${modal && modal.extraError ? " bad" : ""}" id="v-extra-field"><textarea class="mono" id="v-extra-json" placeholder='{"xPaddingObfsMode": true, "headers": {...}}'>${esc(xh.rawJson || "")}</textarea></div>
        <div id="v-extra-err">${modal && modal.extraError ? `<div class="field-err">${esc(modal.extraError)}</div>` : ""}</div>
      </div>
    </details>`;
}
function vlessLocal(p) {
  const port = modal.socksText !== undefined ? modal.socksText : p.socksPort ? String(p.socksPort) : "";
  const lpassActs = secretActionsHTML("localPass", p.localPass || "");
  return `<div class="socks-box">
      <label class="lbl">Локальный SOCKS5-порт</label>
      <div class="field${modal.portError ? " bad" : ""}"><input class="mono" id="p-socks" inputmode="numeric" placeholder="10808" value="${esc(port)}"></div>
      ${modal.portError ? `<div class="field-err">${esc(modal.portError)}</div>` : ""}
      <div class="help">Пусто — только для правил Ashgate: случайный порт и случайный логин при каждом запуске. Число, например 10808 — SOCKS5 на 127.0.0.1 для Dolphin и других программ, всегда с логином: если поля пусты, Ashgate придумает его при сохранении. Следующий порт — HTTP с тем же логином. Только 127.0.0.1, в локальную сеть не открывается; UDP через SOCKS5 выключен.</div>
      <div class="grid" style="margin-top:10px">
        <div><label class="lbl">Логин SOCKS5</label><div class="field"><input id="p-luser" value="${esc(p.localUser || "")}" placeholder="необязательно"></div></div>
        <div style="position:relative"><div class="lbl-row"><label class="lbl" for="p-lpass">Пароль</label>${lpassActs}</div><div class="field"><input id="p-lpass" type="${modal.showLocalPass ? "text" : "password"}" value="${esc(p.localPass || "")}" placeholder="необязательно"></div>
        <button class="eye" type="button" data-act="eye-lpass" aria-label="Показать пароль SOCKS5">${icon("eye")}</button></div>
      </div>
      ${socksPreviewHTML(p)}
    </div>`;
}
function socksPreviewHTML(p) {
  return `<div id="socks-preview" class="socks-pub">${socksPreviewInner(p)}</div>`;
}
// paintSocksPreview updates the open proxy dialog's SOCKS status in place.
function paintSocksPreview() {
  if (!modal || modal.kind !== "proxy") return;
  setHTML(document.getElementById("socks-preview"), socksPreviewInner(modal.draft));
}
// socksPreviewInner shows the published port and its login. The password
// is masked like its field; «Копировать» still copies it.
function socksPreviewInner(p) {
  const port = Number(p.socksPort) || 0;
  if (!port || port < 1 || port > 65535) return "";
  const socks = "127.0.0.1:" + port;
  const http = port < 65535 ? "127.0.0.1:" + (port + 1) : "";
  const live = (state && state.bridges && state.bridges[p.name]) || {};
  let mark = "wait";
  let text = "откроется после сохранения";
  if (live.up && live.published === socks) { mark = "ok"; text = "слушает"; }
  else if (live.error) { mark = "bad"; text = live.error; }
  const user = p.localUser || live.user || "";
  const pass = p.localUser ? p.localPass || "" : live.pass || "";
  const masked = pass ? "••••••••" : "";
  const loginRow = user ? `<div class="row"><span class="addr">${esc(user)} / ${masked || "—"}</span><button class="btn sm" type="button" data-act="copy-socks-login">Копировать</button><span class="sub">логин / пароль</span></div>` : "";
  const httpRow = http ? `<div class="row"><span class="addr">${esc(http)}</span><button class="btn sm" type="button" data-act="copy-text" data-text="${esc(http)}">Копировать</button><span class="sub">HTTP</span></div>` : "";
  return `<div class="row"><span class="addr">${esc(socks)}</span><button class="btn sm" type="button" data-act="copy-text" data-text="${esc(socks)}">Копировать</button><span class="sockline"><i class="${mark}"></i><span class="sub">${esc(text)}</span></span></div>
      ${httpRow}
      ${loginRow}`;
}
function proxyAddrText(p) {
  if (p.subscription) {
    const v = (state && state.subs && state.subs[p.name]) || {};
    return v.active || "нет серверов";
  }
  if (p.type === "vless" && p.socksPort) return "127.0.0.1:" + p.socksPort;
  return p.address || "";
}
// subAddrCell shows a subscription: the active server and why it was
// chosen, the last update or its error, and the «Обновить» button.
function subAddrCell(p) {
  const s = p.subscription || {};
  const v = (state && state.subs && state.subs[p.name]) || {};
  const err = v.error || s.error || "";
  const status = v.fetching ? "обновляется…" : err ? "Ошибка обновления: " + err : subUpdated(s);
  const why = v.reason ? `<div class="sub" title="${esc(v.reason)}">${esc(v.reason)}</div>` : "";
  return `<div class="sockline" title="${esc(status)}"><i class="${err ? "bad" : v.active ? "ok" : "wait"}"></i><span>${esc(v.active || "нет серверов")}</span>
      <button class="btn sm" type="button" data-act="sub-refresh" data-name="${esc(p.name)}"${v.fetching ? " disabled" : ""}>${icon("refresh", 14)}Обновить</button></div>
    ${why}<div class="sub${err ? " warn" : ""}">${esc(status)}</div>`;
}
// subNarrow repeats a subscription's active server or update error under
// its name when the window is too narrow for the address column.
function subNarrow(p) {
  const s = p.subscription || {};
  const v = (state && state.subs && state.subs[p.name]) || {};
  const err = v.error || s.error || "";
  const text = v.fetching ? "обновляется…" : err ? "Ошибка обновления: " + err : v.active || "нет серверов";
  return `<span class="sub only-narrow${err ? " warn" : ""}">${esc(text)}</span>`;
}
function proxyAddrCell(p) {
  if (p.subscription) return subAddrCell(p);
  if (p.type === "vless" && p.socksPort) {
    const socks = "127.0.0.1:" + p.socksPort;
    const live = (state && state.bridges && state.bridges[p.name]) || {};
    let mark = "wait";
    let text = "не запущен";
    if (live.up && live.published === socks) { mark = "ok"; text = "слушает"; }
    else if (live.error) { mark = "bad"; text = live.error; }
    return `<div class="sockline" title="${esc(text)}"><i class="${mark}"></i><span>${esc(socks)}</span><button class="iconbtn" type="button" data-act="copy-text" data-text="${esc(socks)}" title="Копировать" aria-label="Копировать">${icon("copy", 14)}</button><span class="sub">${esc(text)}</span></div>`;
  }
  if (p.type === "vless") return `${esc(p.address || "")}<div class="sub">Локальный порт не задан — только для правил</div>`;
  return esc(p.address || "");
}
function typeIconName(t) {
  if (t === "http") return "http";
  if (t === "vless") return "vless";
  return "socks";
}
function proxySub(p) {
  const n = (cfg().rules || []).filter((r) => r.proxy === p.name).length;
  const parts = [];
  if (p.subscription) {
    const count = p.subscription.count || 0;
    parts.push(`${count} ${plural(count, "сервер", "сервера", "серверов")}`);
  } else if (p.type === "vless" && p.vless) {
    if (p.vless.network) parts.push(String(p.vless.network).toUpperCase());
    if (p.vless.security) parts.push(String(p.vless.security).toUpperCase());
  } else if (p.username) parts.push(p.username);
  else parts.push("без логина");
  parts.push(n ? `${n} ${plural(n, "правило", "правила", "правил")}` : "не используется");
  if (p.type === "http") parts.push("без UDP");
  else if (p.type !== "vless") parts.push("UDP есть");
  return parts.join(" · ");
}
function probeView(p) {
  if (probing[p.name]) return { kind: "neu", label: "проверка…", detail: "" };
  const check = state.checks && state.checks[p.name];
  if (!check) return { kind: "neu", label: "не проверен", detail: "" };
  if (!check.ok) return { kind: "err", label: "нет ответа", detail: check.detail || "" };
  if ((check.ms || 0) >= 300) return { kind: "warn", label: "медленно", detail: check.label || "" };
  return { kind: "ok", label: check.label || "ок", detail: "" };
}
// copyText copies text; shown, when given, is what the toast says instead
// (a login with its password masked).
async function copyText(text, shown) {
  if (!text) return;
  try {
    await navigator.clipboard.writeText(text);
  } catch (e) {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.style.position = "fixed";
    ta.style.left = "-9999px";
    document.body.appendChild(ta);
    ta.select();
    document.execCommand("copy");
    ta.remove();
  }
  showToast("Скопировано: " + (shown || text));
}
function vinput(id, label, value, span, placeholder) {
  return `<div class="${span ? "span2" : ""}"><label class="lbl">${label}</label><div class="field"><input class="mono" id="${id}" value="${esc(value || "")}"${placeholder ? ` placeholder="${esc(placeholder)}"` : ""}></div></div>`;
}
function vinputSecret(id, label, value, span, field) {
  const acts = secretActionsHTML(field, value || "");
  return `<div class="${span ? "span2" : ""}"><div class="lbl-row"><label class="lbl" for="${id}">${label}</label>${acts}</div><div class="field"><input class="mono" id="${id}" value="${esc(value || "")}"></div></div>`;
}
function vselect(id, label, value, options) {
  const opts = options.slice();
  if (value && opts.indexOf(value) < 0) opts.unshift(value);
  return `<div><label class="lbl">${label}</label><div class="field"><select id="${id}">${opts.map((o) => `<option value="${esc(o)}"${o === value ? " selected" : ""}>${esc(o)}</option>`).join("")}</select></div></div>`;
}
function probeBadge(rep, type) {
  if (!rep) return "";
  if (!rep.ok) return badge("нет ответа", "err", true, rep.detail || "");
  if ((rep.ms || 0) >= 300) return badge("медленно", "warn", true, rep.label || "");
  let text = rep.label || "ок";
  if (type === "http") text += " · только TCP";
  else text += rep.udp ? " · UDP есть" : "";
  return badge(text, "ok", true);
}
function pickMatch(q, name, path) {
  if (!q) return 1;
  const n = String(name || "").toLowerCase();
  const exe = baseName(path || "").toLowerCase();
  if (n.startsWith(q) || exe.startsWith(q)) return 3;
  if (n.includes(q) || exe.includes(q)) return 2;
  return String(path || "").toLowerCase().includes(q) ? 1 : 0;
}
function trayHTML() {
  const menu = (running, top) => `<div class="tray-card" style="top:${top}px;${running ? "right:80px" : "left:340px"}">
    <div class="tray-hd"><img src="logo.svg" alt=""><div><b>Ashgate</b><span><i style="background:${running ? "var(--ok)" : "var(--tx3)"}"></i>${running ? "Работает · потоков: 12" : "Остановлен"}</span></div></div>
    <div class="tray-sep"></div>
    <div class="tray-item">${icon("window")}<span>Открыть</span></div>
    <div class="tray-item on ${running ? "" : "stop"}">${icon("power")}<span>${running ? "Стоп" : "Старт"}</span></div>
    <div class="tray-sep"></div>
    <div class="tray-item">${icon("exit")}<span>Выход</span></div>
  </div>`;
  return `<div class="tray-wrap"><h1>Меню в трее</h1><p class="lead">Правый клик по значку: «Открыть», «Стоп» или «Старт» по состоянию, «Выход». Закрытие окна прячет его в трей.</p>
    <div style="margin-top:36px;font-size:12px;font-weight:500;color:var(--tx3)">Значок в трее</div>
    <div class="glyphs"><div><div class="glyph">${icon("shield")}<em style="background:#3DD68C"></em></div><span>работает</span></div>
    <div><div class="glyph" style="color:#A3A3AE">${icon("shield")}</div><span>остановлен</span></div>
    <div><div class="glyph" style="color:#FF6363">${icon("shield")}<em style="background:#FF6363"></em></div><span>ошибка</span></div></div>
    ${menu(true, 250)}${menu(false, 250)}
    <div class="taskbar"><div class="apps"><i></i><i></i><i></i><i></i></div><span class="clock">12:04<br>22.10.2026</span></div>
  </div>`;
}

async function post(path, body, signal) {
  const r = await apiFetch(path, { signal, method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body || {}) });
  const data = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(data.error || "ошибка");
  return data;
}
// getJSON reads a GET endpoint; an error answer throws with its text.
async function getJSON(path, opts) {
  const r = await apiFetch(path, opts);
  const data = await r.json().catch(() => null);
  if (!r.ok) throw new Error((data && data.error) || "ошибка");
  return data;
}
// cfgSaving counts config saves queued or in flight so optimistic local edits
// are not overwritten by an older SSE state frame arriving mid-save.
let cfgSaving = 0;
// shownErr is the server error last shown (or dismissed) as an alert.
let shownErr = "";

// SSE event-driven transport state.
let sseAbort = null;
let sseSubId = "";
let sseConnected = false;
let sseFails = 0;
let sseBackoff = 100;
let sseRetryTimer = 0;
let sseDisconnectedAt = 0;
let sseInitPromise = null;
let sseInitResolve = null;

function proxyFingerprint(p, subs) {
  if (!p) return "";
  if (p.subscription) {
    const sub = subs && subs[p.name];
    return JSON.stringify([p.name, p.type, p.subscription.host || "", sub ? sub.active || "" : ""]);
  }
  return JSON.stringify(p);
}

function applyFullState(next, preserveNullEvents) {
  if (!next) return;
  if (next.eventsSame || (preserveNullEvents && next.events == null)) {
    next.events = (state && state.events) || [];
  } else if (!Array.isArray(next.events)) {
    next.events = [];
  }
  const err = next.error || "";
  next.error = "";
  const keep = state && cfgSaving > 0 ? state.config : null;
  if (state && Object.keys(probing).length) {
    const prevProxies = (state.config && state.config.proxies) || [];
    const nextProxies = ((keep || next.config) && (keep || next.config).proxies) || [];
    const prevByName = new Map(prevProxies.map((p) => [p.name, p]));
    const nextByName = new Map(nextProxies.map((p) => [p.name, p]));
    Object.keys(probing).forEach((name) => {
      const prevP = prevByName.get(name);
      const nextP = nextByName.get(name);
      if (!nextP || proxyFingerprint(prevP, state.subs) !== proxyFingerprint(nextP, next.subs)) {
        delete probing[name];
      }
    });
  }
  // A state sent before the save may still refer to the previous card.
  if (keep && next.checks) editedProxies.forEach((name) => delete next.checks[name]);
  state = next;
  if (keep) state.config = keep;
  else rememberGlobalProxy(cfg().globalProxy);
  if (!paused) frozen = null;
  render();
  if (next.notice) showToast(next.notice);
  noteError(err);
  noteBridge();
}

function applyDirectPayload(msg) {
  if (!msg) return;
  directState.procs = Array.isArray(msg.procs) ? msg.procs : [];
  directState.gen = Number(msg.generation) || 0;
  if (Array.isArray(msg.events)) {
    directState.events = msg.events;
  } else if (msg.clear) {
    directState.events = Array.isArray(msg.append) ? msg.append : [];
  } else if (Array.isArray(msg.append) && msg.append.length) {
    directState.events = msg.append.concat(directState.events || []).slice(0, 200);
  }
}

function notifyView() {
  if (DEMO || !sseSubId) return;
  post("/api/events/view", {
    id: sseSubId,
    view: page,
    unmatched: page === "log" && !!logUnmatched,
    globalProcs: apWantsGlobalProcs(),
  }).catch(() => {});
}

function handleSSEEvent(name, raw) {
  let msg;
  try {
    msg = JSON.parse(raw);
  } catch (e) {
    return;
  }
  if (!msg || typeof msg !== "object") return;
  switch (name) {
    case "init":
      refreshSeq++;
      sseSubId = msg.subId || "";
      sseConnected = true;
      sseFails = 0;
      sseBackoff = 100;
      sseDisconnectedAt = 0;
      setOffline(false);
      if (msg.direct) applyDirectPayload(msg.direct);
      applyFullState(msg.state, false);
      notifyView();
      if (sseInitResolve) {
        const resolve = sseInitResolve;
        sseInitResolve = null;
        resolve();
      }
      break;
    case "resync":
      refreshSeq++;
      if (msg.subId) sseSubId = msg.subId;
      applyFullState(msg.state, false);
      notifyView();
      break;
    case "state":
      refreshSeq++;
      applyFullState(msg, true);
      break;
    case "log":
      if (!state) break;
      if (msg.generation !== undefined) state.generation = msg.generation;
      if (msg.clear) {
        state.events = Array.isArray(msg.append) ? msg.append : [];
      } else if (Array.isArray(msg.append) && msg.append.length) {
        state.events = msg.append.concat(state.events || []).slice(0, 2000);
      }
      if (page === "log" && !paused && !logUnmatched) fillLog();
      break;
    case "direct":
      applyDirectPayload(msg);
      if (page === "log" && logUnmatched && !paused) fillLog();
      break;
    case "alive":
      if (!state) break;
      if (msg.alive !== undefined) state.alive = msg.alive || {};
      if (msg.ruleMembers !== undefined) state.ruleMembers = msg.ruleMembers || {};
      if (msg.ruleHints !== undefined) state.ruleHints = msg.ruleHints || {};
      if (page === "rules") fillApps();
      break;
    case "rule_traffic":
      if (typeof apApplyTrafficDelta === "function") apApplyTrafficDelta(msg);
      break;
    case "traffic":
      if (!state) break;
      if (msg.active !== undefined) state.active = msg.active;
      if (msg.tcpFlows !== undefined) state.tcpFlows = msg.tcpFlows;
      if (msg.udpFlows !== undefined) state.udpFlows = msg.udpFlows;
      if (msg.bytesUp !== undefined) state.bytesUp = msg.bytesUp;
      if (msg.bytesDown !== undefined) state.bytesDown = msg.bytesDown;
      if (msg.ruStats !== undefined) state.ruStats = msg.ruStats;
      paintSideTraffic();
      if (msg.ruStats !== undefined) {
        if (page === "log") paintRULeakBadge();
        if (page === "rules") paintRUBanners();
      }
      break;
    default:
  }
}

function disconnectEvents() {
  if (sseRetryTimer) {
    clearTimeout(sseRetryTimer);
    sseRetryTimer = 0;
  }
  if (sseAbort) {
    sseAbort.abort();
    sseAbort = null;
  }
  sseConnected = false;
  sseSubId = "";
}

async function startEventStream() {
  if (DEMO) return;
  if (sseRetryTimer) {
    clearTimeout(sseRetryTimer);
    sseRetryTimer = 0;
  }
  if (sseAbort) {
    sseAbort.abort();
    sseAbort = null;
  }
  const ac = new AbortController();
  sseAbort = ac;
  const url = "/api/events?view=" + encodeURIComponent(page) + (page === "log" && logUnmatched ? "&unmatched=1" : "")
    + (apWantsGlobalProcs() ? "&globalProcs=1" : "");
  try {
    const res = await fetch(url, {
      headers: {
        "X-Ashgate-Token": TOKEN,
        "Accept": "text/event-stream",
      },
      signal: ac.signal,
    });
    if (!res.ok || !res.body) throw new Error("HTTP " + res.status);
    const reader = res.body.getReader();
    const decoder = new TextDecoder("utf-8");
    let buf = "";
    let eventName = "";
    let dataLines = [];

    const processLine = (line) => {
      if (line === "") {
        if (dataLines.length > 0) {
          handleSSEEvent(eventName || "message", dataLines.join("\n"));
        }
        eventName = "";
        dataLines = [];
        return;
      }
      if (line.charCodeAt(0) === 58) return; // ':' comment
      const colon = line.indexOf(":");
      let field;
      let val;
      if (colon < 0) {
        field = line;
        val = "";
      } else {
        field = line.slice(0, colon);
        val = line.slice(colon + 1);
        if (val.charCodeAt(0) === 32) val = val.slice(1);
      }
      if (field === "event") eventName = val;
      else if (field === "data") dataLines.push(val);
    };

    const drainLines = (flush) => {
      let pos = 0;
      while (pos < buf.length) {
        let nl = -1;
        let step = 1;
        for (let i = pos; i < buf.length; i++) {
          const ch = buf.charCodeAt(i);
          if (ch === 10) { nl = i; step = 1; break; }
          if (ch === 13) {
            if (i + 1 < buf.length) {
              nl = i;
              step = buf.charCodeAt(i + 1) === 10 ? 2 : 1;
              break;
            }
            // Wait for next chunk to distinguish trailing \r from \r\n unless flushing.
            if (!flush) {
              buf = buf.slice(pos);
              return;
            }
            nl = i;
            step = 1;
            break;
          }
        }
        if (nl < 0) break;
        processLine(buf.slice(pos, nl));
        pos = nl + step;
      }
      buf = buf.slice(pos);
      if (flush && buf.length > 0) {
        processLine(buf);
        buf = "";
      }
    };

    while (true) {
      const { value, done } = await reader.read();
      if (ac.signal.aborted || sseAbort !== ac) return;
      if (done) {
        buf += decoder.decode();
        drainLines(true);
        if (dataLines.length > 0) processLine("");
        break;
      }
      buf += decoder.decode(value, { stream: true });
      drainLines(false);
    }
  } catch (e) {
    if (ac.signal.aborted || sseAbort !== ac) return;
  }

  if (ac.signal.aborted || sseAbort !== ac) return;
  sseAbort = null;
  sseConnected = false;
  sseSubId = "";
  sseFails++;
  if (!sseDisconnectedAt) sseDisconnectedAt = Date.now();
  if (sseFails >= 2 || Date.now() - sseDisconnectedAt >= 1000) setOffline(true);
  const delay = sseBackoff;
  sseBackoff = Math.min(2000, sseBackoff * 2);
  sseRetryTimer = setTimeout(startEventStream, delay);
}

function connectEvents() {
  if (DEMO) { render(); return Promise.resolve(); }
  if (!sseInitPromise) {
    sseInitPromise = new Promise((resolve) => { sseInitResolve = resolve; });
  }
  startEventStream();
  return sseInitPromise;
}

function onWindowShown() {
  if (DEMO) return;
  probeHidden = false;
  autoProbe();
  if (!sseConnected && !sseAbort) {
    sseBackoff = 100;
    startEventStream();
    return;
  }
  notifyView();
}

window.addEventListener("pagehide", () => {
  disconnectEvents();
});
window.addEventListener("beforeunload", () => {
  disconnectEvents();
});

let refreshSeq = 0;
// Single-shot /api/state fallback used for save error rollbacks, confirmed
// probe state updates, or when SSE is not connected.
async function refresh() {
  if (DEMO) { render(); return; }
  const seq = ++refreshSeq;
  try {
    const gen = state && state.events ? state.generation || 0 : 0;
    const signal = AbortSignal.timeout ? AbortSignal.timeout(5000) : undefined;
    const r = await apiFetch("/api/state?gen=" + gen + "&view=" + encodeURIComponent(page), { signal });
    if (!r.ok) throw new Error("HTTP " + r.status);
    const next = await r.json();
    if (seq !== refreshSeq) return;
    applyFullState(next, false);
  } catch (e) { /* SSE handles reconnect and offline banner */ }
}
function setOffline(on) {
  const el = document.getElementById("offline");
  if (el && el.hidden === on) el.hidden = !on;
}
// noteError shows a start or capture error (Start from the tray or at
// logon, a session that failed) until it is dismissed or capture starts.
function noteError(err) {
  if (!err) {
    shownErr = "";
    if (modal && modal.errAlert) { modal = null; renderModal(); }
    return;
  }
  if (err === shownErr || modal || state.hidden) return;
  shownErr = err;
  showStartError(err, "Ошибка");
}
function bridgeNote() {
  const bridges = (state && state.bridges) || {};
  const msgs = [];
  Object.keys(bridges).forEach((name) => {
    const err = bridges[name] && bridges[name].error;
    if (err) msgs.push(name + ": " + err);
  });
  return msgs.join("\n");
}
// quietBridge is set while a save that already warned refreshes, so the
// same bridge error does not pop up again as an alert.
let quietBridge = false;
function noteBridge() {
  const note = bridgeNote();
  if (!note) {
    lastBridge = "";
    return;
  }
  if (note === lastBridge || modal) return;
  lastBridge = note;
  if (quietBridge) return;
  showAlert(/занят/.test(note) ? "Порт занят" : "Локальный мост VLESS", note);
}
// Saves run one at a time, each sending the config as it is when its turn
// comes, so a later save carries the earlier edits too.
let saveChain = Promise.resolve();
let lastWarning = "";
function saveConfig(extra) {
  extra = extra || {};
  cfgSaving++;
  const run = () => saveNow(extra);
  const p = saveChain.then(run, run);
  saveChain = p.catch(() => {});
  return p;
}
let quietBridgeTimer = 0;
async function saveNow(extra) {
  let res;
  try {
    if (DEMO) {
      showToast("Демонстрация: сохранение выключено");
      return {};
    }
    const body = { config: cfg() };
    if ("autostart" in extra) body.autostart = extra.autostart;
    if (extra.renamedProxies) body.renamedProxies = extra.renamedProxies;
    res = await post("/api/config", body);
  } finally {
    cfgSaving--;
    if (!cfgSaving && editedProxies.size) {
      editedProxies.clear();
      refreshSeq++;
    }
  }
  // Saved, but a bridge or the engine did not take it all (a busy port):
  // a warning, not a failure, and not repeated on every later save.
  const warn = (res && res.warning) || "";
  if (warn && warn !== lastWarning) { showToast("Сохранено. " + warn); res.shown = true; }
  else if (!extra.quiet) showToast("Сохранено");
  lastWarning = warn;
  quietBridge = !!warn;
  clearTimeout(quietBridgeTimer);
  if (!sseConnected) {
    try { await refresh(); } finally { quietBridge = false; }
  } else if (quietBridge) {
    quietBridgeTimer = setTimeout(() => { quietBridge = false; }, 500);
  }
  return res;
}
function showToast(text) {
  const t = document.getElementById("toast");
  t.hidden = false;
  t.textContent = text;
  clearTimeout(showToast._t);
  // Long messages (an error with a path in it) stay longer.
  showToast._t = setTimeout(() => { t.hidden = true; }, Math.min(8000, 3200 + String(text || "").length * 30));
}
function closeMenu() { document.getElementById("menu").hidden = true; }
// openMenu opens a menu under its button, also when opened from the
// keyboard (a click without a mouse position used to put it at 0,0).
function openMenu(anchor, items, keyboard) {
  const m = document.getElementById("menu");
  m.innerHTML = items.map((it) => it.sep
    ? `<div class="menu-sep"></div>`
    : `<button type="button" class="${it.danger ? "danger" : ""}" data-menu="${it.id}">${esc(it.label)}</button>`).join("");
  m.hidden = false;
  const r = anchor.getBoundingClientRect();
  const w = m.offsetWidth;
  const h = m.offsetHeight;
  const left = Math.max(8, Math.min(r.right - w, window.innerWidth - w - 8));
  let top = r.bottom + 4;
  if (top + h > window.innerHeight - 8) top = Math.max(8, r.top - h - 4);
  m.style.left = left + "px";
  m.style.top = top + "px";
  m.onclick = (e) => {
    const b = e.target.closest("[data-menu]");
    if (!b) return;
    closeMenu();
    const it = items.find((x) => x.id === b.dataset.menu);
    if (it && it.run) it.run();
  };
  if (keyboard) {
    const first = m.querySelector("button");
    if (first) first.focus();
  }
}
// openAttachMenu offers the rules a log row's process can join; the first
// twelve rules, running ones first, plus a new-rule shortcut.
function openAttachMenu(anchor, procPath, procName) {
  const target = procPath || procName;
  if (!target) return;
  const alive = (state && state.alive) || null;
  const rules = (cfg().rules || []).map((r, idx) => ({ r, idx }));
  const isLive = (r) => !alive || alive[apKey(r.process)] !== false;
  rules.sort((a, b) => (isLive(a.r) === isLive(b.r) ? 0 : isLive(a.r) ? -1 : 1));
  const items = rules.slice(0, 12).map(({ r, idx }) => ({
    id: "r" + idx,
    label: `${apLabel(r.process)}${r.group ? " · " + r.group : ""}`,
    run: () => { apAttachCompanion(idx, target); },
  }));
  items.push({ sep: true });
  items.push({ id: "new", label: "Создать новое правило…", run: () => openAttachNew(target, procName) });
  openMenu(anchor, items, false);
}
// openAttachNew opens the usual add-rule dialog with the process filled in.
function openAttachNew(target, procName) {
  const from = page;
  page = "rules";
  built = "";
  apClosePopover();
  modal = null;
  render();
  if (from !== "rules" && !DEMO) notifyView();
  apOpenAdd();
  const m = modal;
  if (!m || m.kind !== "ap-add") return;
  m.q = apLabel(procName || target);
  m.path = apVersionMask(target) || target;
  m.auto = false;
  apPatchAddModal();
}

function openProxy(index, pendingLink = "") {
  clipboardRequest++;
  const src = index >= 0 ? cfg().proxies[index] : { name: "", type: "socks5", address: "", username: "", password: "" };
  const draft = JSON.parse(JSON.stringify(src));
  modal = {
    kind: "proxy",
    index,
    origName: index >= 0 ? (src.name || "") : "",
    draft,
    showPass: false,
    showLocalPass: false,
    revealed: {},
    revealing: {},
    report: null,
    pendingLink,
    parseError: "",
    extraError: "",
    extraOpen: false,
    socksText: undefined,
  };
  syncXHTTPDraftFromVLESS(modal);
  renderModal();
}
function modalDraftSecretValue(m, field) {
  const d = (m && m.draft) || {};
  const v = d.vless || {};
  switch (field) {
    case "password": return d.password || "";
    case "localPass": return d.localPass || "";
    case "link": return d.link || "";
    case "uuid": return v.uuid || "";
    case "pbk": return v.pbk || "";
    case "sid": return v.sid || "";
    default: return "";
  }
}
function applyRevealedSecret(m, field, res) {
  if (!m || !m.draft || !res) return;
  const d = m.draft;
  if ((field === "password" || field === "all") && res.password !== undefined) {
    d.password = res.password;
    m.revealed.password = true;
  }
  if ((field === "localPass" || field === "all") && res.localPass !== undefined) {
    d.localPass = res.localPass;
    m.revealed.localPass = true;
  }
  if ((field === "link" || field === "all") && res.link !== undefined) {
    d.link = res.link;
    m.revealed.link = true;
  }
  if (res.uuid !== undefined) {
    d.vless = d.vless || {};
    d.vless.uuid = res.uuid;
    m.revealed.uuid = true;
  }
  if (res.pbk !== undefined) {
    d.vless = d.vless || {};
    d.vless.pbk = res.pbk;
    m.revealed.pbk = true;
  }
  if (res.sid !== undefined) {
    d.vless = d.vless || {};
    d.vless.sid = res.sid;
    m.revealed.sid = true;
  }
}
async function fetchProxySecret(m, field) {
  if (DEMO) {
    const d = m.draft || {};
    const v = d.vless || {};
    if (field === "all") {
      return {
        name: m.origName,
        password: d.password || "",
        localPass: d.localPass || "",
        link: d.link || "",
        uuid: v.uuid || "",
        pbk: v.pbk || "",
        sid: v.sid || "",
      };
    }
    return { [field]: modalDraftSecretValue(m, field) };
  }
  return post("/api/proxy/secret", { name: m.origName, field });
}
const SECRET_COPY_LABELS = {
  password: "пароль",
  localPass: "пароль SOCKS5",
  link: "ссылка vless://",
  uuid: "UUID",
  pbk: "публичный ключ",
  sid: "Short ID",
};
async function revealSecretForModal(field, opts) {
  const m = modal;
  if (!m || m.kind !== "proxy" || m.index < 0 || !m.origName) return;
  readProxyDraft();
  if (modalDraftSecretValue(m, field) !== MASKED_SECRET || m.revealed[field]) {
    if (opts && opts.showPass) m.showPass = true;
    if (opts && opts.showLocalPass) m.showLocalPass = true;
    renderModal();
    return;
  }
  m.revealing[field] = true;
  renderModal();
  try {
    const rev = m.revision;
    const res = await fetchProxySecret(m, field);
    if (modal !== m || rev !== m.revision) return;
    applyRevealedSecret(m, field, res);
    if (opts && opts.showPass) m.showPass = true;
    if (opts && opts.showLocalPass) m.showLocalPass = true;
  } catch (err) {
    showToast((err && err.message) || "Не удалось получить секрет");
  } finally {
    if (modal === m) {
      delete m.revealing[field];
      renderModal();
    }
  }
}
async function copySecretForModal(field) {
  const m = modal;
  if (!m || m.kind !== "proxy") return;
  readProxyDraft();
  let val = modalDraftSecretValue(m, field);
  if (m.index >= 0 && m.origName && val === MASKED_SECRET && !m.revealed[field]) {
    m.revealing[field] = true;
    renderModal();
    try {
      const rev = m.revision;
      const res = await fetchProxySecret(m, field);
      if (modal !== m || rev !== m.revision) return;
      applyRevealedSecret(m, field, res);
      val = modalDraftSecretValue(m, field);
    } catch (err) {
      showToast((err && err.message) || "Не удалось получить секрет");
      return;
    } finally {
      if (modal === m) {
        delete m.revealing[field];
        renderModal();
      }
    }
  }
  if (!val || val === MASKED_SECRET) return;
  await copyText(val, SECRET_COPY_LABELS[field] || "••••••••");
}
async function copySocksLoginForModal() {
  const m = modal;
  if (!m || m.kind !== "proxy") return;
  readProxyDraft();
  const p = m.draft || {};
  const port = Number(p.socksPort) || 0;
  if (!port || port < 1 || port > 65535) return;
  const socks = "127.0.0.1:" + port;
  const live = (state && state.bridges && state.bridges[p.name]) || {};
  const user = p.localUser || live.user || "";
  if (!user) return;
  let pass = p.localUser ? p.localPass || "" : live.pass || "";
  if (pass === MASKED_SECRET && m.index >= 0 && m.origName && (!p.localUser || !m.revealed.localPass)) {
    try {
      const rev = m.revision;
      const res = await fetchProxySecret(m, "localPass");
      if (modal !== m || rev !== m.revision) return;
      if (p.localUser) {
        applyRevealedSecret(m, "localPass", res);
        pass = p.localPass || "";
      } else {
        pass = (res && res.localPass) || "";
      }
    } catch (err) {
      showToast((err && err.message) || "Не удалось получить пароль");
      return;
    }
  }
  const masked = pass ? "••••••••" : "";
  await copyText(user + ":" + pass + "@" + socks, user + ":" + masked + "@" + socks);
}
// VLESS_INPUTS maps the VLESS fields of the proxy dialog to draft.vless.
const VLESS_INPUTS = {
  "v-uuid": "uuid", "v-net": "network", "v-sec": "security", "v-sni": "sni", "v-fp": "fp", "v-pbk": "pbk",
  "v-sid": "sid", "v-flow": "flow", "v-path": "path", "v-host": "host", "v-svc": "serviceName", "v-mode": "mode",
};
const XMUX_KEYS = [
  "maxConcurrency", "maxConnections", "cMaxReuseTimes", "hMaxRequestTimes", "hMaxReusableSecs", "hKeepAlivePeriod",
];
const XMUX_INPUTS = {
  "v-xmux-maxConcurrency": "maxConcurrency",
  "v-xmux-maxConnections": "maxConnections",
  "v-xmux-cMaxReuseTimes": "cMaxReuseTimes",
  "v-xmux-hMaxRequestTimes": "hMaxRequestTimes",
  "v-xmux-hMaxReusableSecs": "hMaxReusableSecs",
  "v-xmux-hKeepAlivePeriod": "hKeepAlivePeriod",
};
const PROXY_INPUTS = {
  "p-name": "name", "p-addr": "address", "p-suburl": "subUrl", "p-user": "username",
  "p-pass": "password", "p-luser": "localUser", "p-lpass": "localPass",
};
function emptyXHTTPStructured() {
  return {
    maxConcurrency: "",
    maxConnections: "",
    cMaxReuseTimes: "",
    hMaxRequestTimes: "",
    hMaxReusableSecs: "",
    hKeepAlivePeriod: "",
    xPaddingBytes: "",
  };
}
function splitXHTTPExtra(rawExtra) {
  const structured = emptyXHTTPStructured();
  let obj = rawExtra;
  if (typeof obj === "string") {
    const s = obj.trim();
    if (!s) return { structured, rawJson: "" };
    try { obj = JSON.parse(s); } catch (e) { return { structured, rawJson: s }; }
  }
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) {
    return { structured, rawJson: "" };
  }
  if (obj.xPaddingBytes !== undefined && obj.xPaddingBytes !== null) {
    structured.xPaddingBytes = String(obj.xPaddingBytes);
  }
  if (obj.xmux && typeof obj.xmux === "object" && !Array.isArray(obj.xmux)) {
    for (const k of XMUX_KEYS) {
      if (obj.xmux[k] !== undefined && obj.xmux[k] !== null) {
        structured[k] = String(obj.xmux[k]);
      }
    }
  }
  return {
    structured,
    rawJson: Object.keys(obj).length ? JSON.stringify(obj, null, 2) : "",
  };
}
function buildXHTTPExtra(structured, rawJson) {
  const raw = String(rawJson || "").trim();
  let base = {};
  if (raw) {
    let parsed;
    try {
      parsed = JSON.parse(raw);
    } catch (e) {
      return { error: "Параметры XHTTP (JSON): неверный синтаксис JSON" };
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return { error: "Параметры XHTTP (JSON): ожидается JSON-объект {…}" };
    }
    base = JSON.parse(JSON.stringify(parsed));
  }
  const st = structured || {};
  const pad = String(st.xPaddingBytes || "").trim();
  if (pad !== "") base.xPaddingBytes = pad;
  else delete base.xPaddingBytes;

  const hasRawNonObjectXmux = base.xmux !== undefined && (typeof base.xmux !== "object" || base.xmux === null || Array.isArray(base.xmux));
  const hasAnyStructuredXmux = XMUX_KEYS.some((k) => String(st[k] || "").trim() !== "");
  if (!hasRawNonObjectXmux || hasAnyStructuredXmux) {
    const xmux = (base.xmux && typeof base.xmux === "object" && !Array.isArray(base.xmux))
      ? Object.assign({}, base.xmux)
      : {};
    for (const k of XMUX_KEYS) {
      const val = String(st[k] || "").trim();
      if (val === "") {
        delete xmux[k];
      } else if (k === "hKeepAlivePeriod" && /^-?\d+$/.test(val)) {
        xmux[k] = parseInt(val, 10);
      } else {
        xmux[k] = val;
      }
    }
    if (Object.keys(xmux).length > 0) base.xmux = xmux;
    else delete base.xmux;
  }

  if (Object.keys(base).length === 0) {
    return { extra: undefined, canonicalJson: "" };
  }
  return { extra: base, canonicalJson: JSON.stringify(base, null, 2) };
}
function syncXHTTPDraftFromVLESS(m) {
  if (!m || !m.draft) return;
  const rawExtra = m.draft.vless && m.draft.vless.extra;
  const split = splitXHTTPExtra(rawExtra);
  m.xhttpDraft = { structured: split.structured, rawJson: split.rawJson, rawDirty: false };
  m.extraError = "";
}
function ensureXHTTPDraft() {
  if (!modal) return { structured: emptyXHTTPStructured(), rawJson: "", rawDirty: false };
  if (!modal.xhttpDraft) syncXHTTPDraftFromVLESS(modal);
  return modal.xhttpDraft;
}
function syncStructuredInputsDOM(st) {
  for (const [id, key] of Object.entries(XMUX_INPUTS)) {
    const inp = document.getElementById(id);
    if (inp) inp.value = (st && st[key]) || "";
  }
  const pad = document.getElementById("v-xpadding");
  if (pad) pad.value = (st && st.xPaddingBytes) || "";
}
function setExtraErrorState(msg) {
  if (modal) modal.extraError = msg || "";
  const field = document.getElementById("v-extra-field");
  if (field) field.classList.toggle("bad", !!msg);
  const err = document.getElementById("v-extra-err");
  if (err) {
    setHTML(err, msg ? `<div class="field-err">${esc(msg)}</div>` : "");
  }
}
function paintXHTTPExtra() {
  if (!modal || modal.kind !== "proxy") return;
  setHTML(document.getElementById("xhttp-extra-wrap"), xhttpExtraHTML(modal.draft));
}
// proxyInput keeps the draft in step with every keystroke, as typed, so a
// redraw after a check or a parse never brings back older text. Values are
// trimmed when they are used (readProxyDraft).
function proxyInput(el, validateJson) {
  if (!modal || modal.kind !== "proxy" || !el.id) return;
  if (!validateJson) {
    invalidateProxy(modal);
    if (modal.parseError === PROXY_LINK_ERROR) modal.parseError = "";
  }
  if (el.id === "p-link") {
    if (validateJson) return;
    modal.parseError = "";
    modal.pendingLink = el.value;
    return;
  }
  const d = modal.draft;
  if (PROXY_INPUTS[el.id]) {
    d[PROXY_INPUTS[el.id]] = el.value;
    if (el.id === "p-name" && modal.importName && el.value !== modal.importName) {
      modal.importName = "";
      document.getElementById("p-import-name")?.remove();
    }
  }
  else if (VLESS_INPUTS[el.id]) {
    const key = VLESS_INPUTS[el.id];
    const prev = d.vless && d.vless[key];
    d.vless = d.vless || {};
    d.vless[key] = el.value;
    if (el.id === "v-net" && prev !== el.value) paintXHTTPExtra();
  }
  else if (XMUX_INPUTS[el.id] || el.id === "v-xpadding") {
    const xh = ensureXHTTPDraft();
    const key = el.id === "v-xpadding" ? "xPaddingBytes" : XMUX_INPUTS[el.id];
    xh.structured[key] = el.value;
    const res = buildXHTTPExtra(xh.structured, xh.rawJson);
    if (res.error) {
      setExtraErrorState(res.error);
    } else {
      xh.rawJson = res.canonicalJson;
      xh.rawDirty = false;
      const ta = document.getElementById("v-extra-json");
      if (ta) ta.value = res.canonicalJson;
      d.vless = d.vless || {};
      if (res.extra) d.vless.extra = res.extra;
      else delete d.vless.extra;
      setExtraErrorState("");
    }
  }
  else if (el.id === "v-extra-json") {
    const xh = ensureXHTTPDraft();
    xh.rawJson = el.value;
    const raw = el.value.trim();
    if (!raw) {
      xh.structured = emptyXHTTPStructured();
      xh.rawDirty = false;
      syncStructuredInputsDOM(xh.structured);
      if (d.vless) delete d.vless.extra;
      setExtraErrorState("");
    } else {
      let parsed;
      let errMsg = "";
      try { parsed = JSON.parse(raw); } catch (e) { errMsg = "Параметры XHTTP (JSON): неверный синтаксис JSON"; }
      if (!errMsg && (!parsed || typeof parsed !== "object" || Array.isArray(parsed))) {
        errMsg = "Параметры XHTTP (JSON): ожидается JSON-объект {…}";
      }
      if (errMsg) {
        xh.rawDirty = true;
        if (validateJson) setExtraErrorState(errMsg);
      } else {
        const split = splitXHTTPExtra(parsed);
        xh.structured = split.structured;
        xh.rawDirty = false;
        syncStructuredInputsDOM(xh.structured);
        d.vless = d.vless || {};
        if (Object.keys(parsed).length) d.vless.extra = parsed;
        else delete d.vless.extra;
        setExtraErrorState("");
      }
    }
  }
  else if (el.id === "p-socks") { modal.socksText = el.value; d.socksPort = portValue(el.value); }
  else return;
  paintSocksPreview();
}
function portValue(raw) {
  raw = String(raw || "").trim();
  if (!raw) return 0;
  return /^\d+$/.test(raw) ? Number(raw) : -1;
}
function readProxyDraft() {
  if (!modal || !document.getElementById("p-name")) return;
  modal.draft.name = document.getElementById("p-name").value.trim();
  const addr = document.getElementById("p-addr");
  if (addr) modal.draft.address = addr.value.trim();
  const link = document.getElementById("p-link");
  if (link) {
    const current = modal.draft.type === "vless" ? modal.draft.link || "" : "";
    modal.pendingLink = link.value.trim() === current ? "" : link.value;
    if (!link.value.trim() && current) modal.draft.link = "";
  }
  const subUrl = document.getElementById("p-suburl");
  if (subUrl) modal.draft.subUrl = subUrl.value.trim();
  const user = document.getElementById("p-user");
  if (user) modal.draft.username = user.value;
  const pass = document.getElementById("p-pass");
  if (pass) modal.draft.password = pass.value;
  const socks = document.getElementById("p-socks");
  if (socks) {
    modal.socksText = socks.value;
    modal.draft.socksPort = portValue(socks.value);
  }
  const luser = document.getElementById("p-luser");
  if (luser) modal.draft.localUser = luser.value.trim();
  const lpass = document.getElementById("p-lpass");
  if (lpass) modal.draft.localPass = lpass.value;
  if (modal.draft.type === "vless" && !modal.draft.subscription) readVLESSFields();
}
function readVLESSFields() {
  const v = modal.draft.vless || {};
  const take = (id, key) => {
    const n = document.getElementById(id);
    if (n) v[key] = n.value.trim();
  };
  take("v-uuid", "uuid");
  take("v-net", "network");
  take("v-sec", "security");
  take("v-sni", "sni");
  take("v-fp", "fp");
  take("v-pbk", "pbk");
  take("v-sid", "sid");
  take("v-flow", "flow");
  take("v-path", "path");
  take("v-host", "host");
  take("v-svc", "serviceName");
  take("v-mode", "mode");

  const det = document.querySelector(".xhttp-extra-box");
  if (det) modal.extraOpen = det.open;

  if ((v.network || "tcp") !== "xhttp") {
    delete v.extra;
    modal.extraError = "";
  } else if (document.getElementById("v-extra-json")) {
    const xh = ensureXHTTPDraft();
    xh.rawJson = document.getElementById("v-extra-json").value;
    for (const [id, key] of Object.entries(XMUX_INPUTS)) {
      const inp = document.getElementById(id);
      if (inp) xh.structured[key] = inp.value;
    }
    const padEl = document.getElementById("v-xpadding");
    if (padEl) xh.structured.xPaddingBytes = padEl.value;
    const res = buildXHTTPExtra(xh.structured, xh.rawJson);
    if (res.error) {
      modal.extraError = res.error;
      modal.extraOpen = true;
    } else {
      modal.extraError = "";
      if (res.extra) v.extra = res.extra;
      else delete v.extra;
    }
  }
  modal.draft.vless = v;
}
function applyParsed(m, parsed) {
  const draft = m.draft;
  draft.address = parsed.address || draft.address;
  draft.vless = parsed.vless || {};
  if (!String(draft.name || "").trim() && parsed.name) draft.name = uniqueProxyName(parsed.name, m.index);
  syncXHTTPDraftFromVLESS(m);
}
// proxyPayload is the draft as the server's proxy: only its fields, and
// only those of its type. The server refuses unknown fields; a subscription
// URL left from the «Подписка» type used to fail every save.
const PROXY_KEYS = ["name", "type", "address", "username", "password", "link", "vless", "socksPort", "localUser", "localPass", "subscription"];
function proxyPayload(p) {
  const out = {};
  for (const k of PROXY_KEYS) if (p[k] !== undefined) out[k] = JSON.parse(JSON.stringify(p[k]));
  if (out.type === "vless") {
    delete out.username;
    delete out.password;
  } else if (!out.subscription) {
    for (const k of ["link", "vless", "socksPort", "localUser", "localPass"]) delete out[k];
  }
  return out;
}
async function parseVLESS(link) {
  if (DEMO) return parseVLESSJS(link);
  return post("/api/vless/parse", { link });
}
function parseVLESSJS(raw) {
  raw = (raw || "").trim();
  let u;
  try { u = new URL(raw); } catch (e) { throw new Error("Не удалось разобрать ссылку VLESS"); }
  if (u.protocol !== "vless:") throw new Error("Не удалось разобрать ссылку VLESS");
  const uuid = normalizeUUIDJS(u.username || "");
  const host = u.hostname;
  if (!host) throw new Error("Не удалось разобрать ссылку VLESS: в ссылке нет адреса сервера");
  const port = u.port || "443";
  const q = u.searchParams;
  const network = canonNetJS(q.get("type") || "");
  let security = (q.get("security") || "").toLowerCase();
  const pbk = (q.get("pbk") || q.get("publicKey") || "").trim();
  if (!security && pbk) security = "reality";
  if (!security) security = "none";
  if (!["tcp", "ws", "grpc", "xhttp", "httpupgrade"].includes(network)) {
    throw new Error("Не удалось разобрать ссылку VLESS: транспорт " + (network || "не указан") + " не поддерживается");
  }
  const vless = {
    uuid, encryption: (q.get("encryption") || "none").toLowerCase(), flow: (q.get("flow") || "").trim(),
    network, security, sni: (q.get("sni") || q.get("serverName") || "").trim(),
    fp: (q.get("fp") || "").trim(), pbk, sid: (q.get("sid") || q.get("shortId") || "").trim(),
    spx: (q.get("spx") || q.get("spiderX") || "").trim(), path: (q.get("path") || "").trim(),
    host: (q.get("host") || "").trim(), serviceName: (q.get("serviceName") || q.get("service") || "").trim(),
    mode: (q.get("mode") || "").trim(), authority: (q.get("authority") || "").trim(),
    alpn: (q.get("alpn") || "").trim(), headerType: (q.get("headerType") || "").trim(),
  };
  if (/^randomized/i.test(vless.fp)) vless.fp = "";
  if (!vless.fp && (security === "reality" || security === "tls")) vless.fp = "firefox";
  if (security === "reality" && !vless.spx) vless.spx = "/";
  if (q.get("allowInsecure") === "1" || q.get("insecure") === "1") vless.allowInsecure = true;
  const extra = q.get("extra");
  if (extra) {
    try { vless.extra = JSON.parse(extra); } catch (e) { throw new Error("Не удалось разобрать ссылку VLESS: поле extra не является JSON"); }
  }
  if (vless.encryption !== "none") throw new Error("Не удалось разобрать ссылку VLESS: шифрование должно быть none");
  if (security === "reality" && !pbk) throw new Error("Не удалось разобрать ссылку VLESS: для REALITY нужен публичный ключ (pbk)");
  if (security === "reality" && !vless.sni) throw new Error("Не удалось разобрать ссылку VLESS: для REALITY укажите SNI");
  if (network === "grpc" && !vless.serviceName && vless.path) {
    vless.serviceName = vless.path.replace(/^\/+|\/+$/g, "");
    vless.path = "";
  }
  if (network === "grpc" && !vless.serviceName) throw new Error("Не удалось разобрать ссылку VLESS: для gRPC укажите serviceName");
  let name = "";
  try { name = suggestNameJS(decodeURIComponent(u.hash.replace(/^#/, ""))); } catch (e) { name = suggestNameJS(u.hash.replace(/^#/, "")); }
  const address = host.includes(":") ? "[" + host + "]:" + port : host + ":" + port;
  return { name, address, vless };
}
function canonNetJS(s) {
  s = (s || "").toLowerCase();
  if (!s || s === "tcp" || s === "raw") return "tcp";
  if (s === "ws" || s === "websocket") return "ws";
  if (s === "grpc" || s === "gun") return "grpc";
  if (s === "xhttp" || s === "splithttp") return "xhttp";
  return s;
}
function normalizeUUIDJS(s) {
  const hex = String(s || "").replace(/-/g, "").toLowerCase();
  if (!/^[0-9a-f]{32}$/.test(hex)) throw new Error("Не удалось разобрать ссылку VLESS: неверный UUID");
  return hex.slice(0, 8) + "-" + hex.slice(8, 12) + "-" + hex.slice(12, 16) + "-" + hex.slice(16, 20) + "-" + hex.slice(20);
}
// suggestNameJS mirrors vless.SuggestName (demo mode only).
function suggestNameJS(fragment) {
  let s = "";
  for (const ch of String(fragment || "").trim()) {
    if (/[\p{L}\p{Nd}_.-]/u.test(ch)) s += ch;
    else if (ch === " " || ch === "+") s += " ";
    else if (ch === "/") s += "-";
  }
  s = s.split(/\s+/).filter(Boolean).join(" ").replace(/--+/g, "-");
  return [...s].slice(0, 64).join("").replace(/^[-_. ]+|[-_. ]+$/g, "");
}
// validProxyName mirrors config.validName: letters and digits of any
// script, space, '.', '_' and '-', up to 64 characters, starting with a
// letter or digit, no trailing space.
const NAME_RULE = "Имя прокси: буквы, цифры, пробел, точка, _ или -, до 64 символов; начинается с буквы или цифры.";
function validProxyName(name) {
  return [...name].length <= 64 && name === name.trim() && /^[\p{L}\p{Nd}][\p{L}\p{Nd} _.-]*$/u.test(name);
}
// uniqueProxyName returns base, or base with " 2", " 3"… when another
// proxy (not the one at skip) already has that name.
function uniqueProxyName(base, skip) {
  const taken = new Set((cfg().proxies || []).filter((_, i) => i !== skip).map((x) => x.name));
  if (!taken.has(base)) return base;
  for (let n = 2; ; n++) {
    const tail = " " + n;
    const name = [...base].slice(0, 64 - tail.length).join("").trim() + tail;
    if (!taken.has(name)) return name;
  }
}
// defaultProxyName is used when the name field and the link's #fragment
// give nothing: "VLESS 203.0.113.10", or just the type for an IPv6 host.
function defaultProxyName(p) {
  const label = proxyTypeLabel(p.type);
  const host = String(p.address || "").replace(/:\d+$/, "");
  return validProxyName(label + " " + host) ? label + " " + host : label;
}
// Desktop config forbids colons and brackets even in generated names.
function importedProxyName(m) {
  const p = m.draft;
  if (!p.name || p.name !== m.importName || validProxyName(p.name)) return "";
  return uniqueProxyName(suggestNameJS(p.name.replace(/:/g, "-")) || defaultProxyName(p), m.index);
}
function pendingProxyImport(m) {
  const p = m.draft;
  if (m.pendingLink?.trim()) {
    m.parseError = "Нажмите „Разобрать“";
    renderModal();
    return true;
  }
  if (p.type === "vless" && !p.subscription && !p.link && !p.vless?.uuid) {
    m.parseError = "Вставьте ссылку VLESS";
    renderModal();
    return true;
  }
  if (m.parseError === PROXY_LINK_ERROR) { renderModal(); return true; }
  if (/^[a-z][\w+.-]*:\/\//i.test(m.draft.address || "") && m.draft.type !== "sub") {
    m.addrError = PROXY_LINK_ERROR;
    renderModal();
    return true;
  }
  return false;
}
function confirmPlainHTTP(m, action, run) {
  askConfirm(action + " HTTP без TLS?", "Ashgate не поддерживает TLS до прокси. Логин и пароль могут быть переданы без шифрования.", action + " без TLS", true, () => {
    modal = m;
    run();
  });
  modal.returnModal = m;
}
async function commitProxy(confirmed = false) {
  const m = modal;
  m.nameError = "";
  m.addrError = "";
  m.subError = "";
  m.portError = "";
  m.extraError = "";
  readProxyDraft();
  const p = m.draft;
  if (pendingProxyImport(m)) return;
  invalidateProxy(m);
  if (p.type === "sub" && !p.subscription) return commitSub(m);
  if (p.type === "http" && m.insecure && !confirmed) {
    return confirmPlainHTTP(m, "Сохранить", () => commitProxy(true));
  }
  delete p.subUrl;
  if (p.subscription) {
    // Only the name of a saved subscription changes here.
  } else if (p.type === "vless") {
    if (m.extraError) { m.extraOpen = true; renderModal(); return; }
    if (p.socksPort < 0 || p.socksPort > 65535) { m.portError = "Локальный SOCKS5-порт: число от 1 до 65535 или пусто"; renderModal(); return; }
    delete p.username;
    delete p.password;
    if (!p.socksPort) delete p.socksPort;
    // A published port always has a login: make one up when the fields
    // are empty, so it stays the same after a restart.
    if (p.socksPort && !p.localUser) { p.localUser = "ashgate-" + randomHex(3); p.localPass = randomHex(12); }
    if (!p.localUser) delete p.localUser;
    if (!p.localPass) delete p.localPass;
    if (DEMO) {
      state.bridges = state.bridges || {};
      if (p.socksPort) state.bridges[p.name] = { published: "127.0.0.1:" + p.socksPort, http: p.socksPort < 65535 ? "127.0.0.1:" + (p.socksPort + 1) : "", up: true };
      else delete state.bridges[p.name];
    }
  } else {
    delete p.link;
    delete p.vless;
    delete p.socksPort;
    delete p.localUser;
    delete p.localPass;
  }
  if (!p.address && !p.subscription) {
    if (p.type === "vless") showToast("Вставьте ссылку VLESS");
    else { m.addrError = "Укажите адрес: хост:порт, например 127.0.0.1:1080"; renderModal(); }
    return;
  }
  p.name = importedProxyName(m) || p.name;
  if (!p.name) p.name = uniqueProxyName(defaultProxyName(p), m.index);
  if (!validProxyName(p.name)) { m.nameError = NAME_RULE; renderModal(); return; }
  if (uniqueProxyName(p.name, m.index) !== p.name) { m.nameError = "Прокси с таким именем уже есть."; renderModal(); return; }
  const prevSel = sel.proxy;
  const list = cfg().proxies;
  const oldName = m.index >= 0 ? list[m.index].name : "";
  if (m.index < 0) list.push(proxyPayload(p));
  else list[m.index] = proxyPayload(p);
  if (oldName && oldName !== p.name) renameProxyRefs(oldName, p.name);
  probeForget(oldName);
  probeForget(p.name);
  // Only the name and type: the draft still holds the password, link and
  // VLESS keys, and none of them may reach a log record.
  uiLog("ui.proxy.change", m.index < 0 ? "proxy added" : "proxy changed", {
    target: p.name,
    meta: { kind: p.type, added: m.index < 0 },
  });
  sel.proxy = m.index < 0 ? list.length - 1 : m.index;
  modal = null;
  built = "";
  render();
  // A save that applied with a warning (a busy port) is still saved: the
  // dialog stays closed and saveConfig shows the warning.
  const saveExtra = (oldName && oldName !== p.name)
    ? { renamedProxies: { [p.name]: oldName } }
    : undefined;
  saveConfig(saveExtra).then(() => {
    const fresh = cfg().proxies || [];
    const idx = fresh.findIndex((x) => x.name === p.name);
    sel.proxy = idx >= 0 ? idx : (m.index < 0 ? fresh.length - 1 : Math.min(m.index, fresh.length - 1));
    if (page === "proxies") fillProxies();
  }).catch((e) => {
    const msg = e.message || "";
    sel.proxy = prevSel;
    refresh();
    if (modal) { showToast(msg); return; }
    modal = m;
    if (/^Имя прокси/i.test(msg)) m.nameError = msg;
    else if (/^Адрес прокси/i.test(msg) && m.draft.type !== "vless") m.addrError = msg;
    else if (/порт/i.test(msg)) m.portError = /занят|совпадает/i.test(msg) ? "Порт занят. " + msg : msg;
    else if (/extra|xmux|xPadding|h2Params/i.test(msg)) {
      m.extraError = msg.replace(/^(?:proxies\[\d+\]:\s*)?(?:Не удалось разобрать ссылку VLESS:\s*)?/i, "").trim() || msg;
      m.extraOpen = true;
    }
    else if (/разобрать ссылку/i.test(msg)) m.parseError = linkFail(msg);
    else showToast(msg);
    renderModal();
  });
}
// commitSub adds a subscription: the server downloads it first (up to
// 15 s) and adds nothing when that fails. Its outcome shows even when the
// dialog was cancelled meanwhile.
async function commitSub(m) {
  const p = m.draft;
  if (!p.subUrl) { m.subError = "Вставьте ссылку подписки"; renderModal(); return; }
  if (!/^https?:\/\//i.test(p.subUrl)) { m.subError = "Ссылка должна начинаться с https:// или http://"; renderModal(); return; }
  try {
    const parsed = parseProxyLink(p.subUrl, true);
    if (parsed.type !== "sub") throw new Error(PROXY_LINK_ERROR);
  } catch {
    m.subError = PROXY_LINK_ERROR;
    renderModal();
    return;
  }
  if (!p.name) p.name = uniqueProxyName("Подписка", -1);
  if (!validProxyName(p.name)) { m.nameError = NAME_RULE; renderModal(); return; }
  if (uniqueProxyName(p.name, -1) !== p.name) { m.nameError = "Прокси с таким именем уже есть."; renderModal(); return; }
  if (DEMO) { showToast("Демонстрация: подписки не загружаются"); return; }
  m.busy = true;
  renderModal();
  try {
    const res = await post("/api/subscription", { name: p.name, url: p.subUrl });
    // The state event may already have rendered before the POST returned.
    if (modal === m) { modal = null; renderModal(); }
    built = "";
    if (!sseConnected) await refresh();
    // The subscription URL is never part of the event.
    uiLog("ui.proxy.change", "subscription added", { target: p.name, meta: { kind: "sub", added: true } });
    sel.proxy = (cfg().proxies || []).findIndex((x) => x.name === p.name);
    showToast(res && res.warning ? "Подписка добавлена. " + res.warning : "Подписка добавлена");
  } catch (e) {
    const msg = e.message || "";
    if (modal !== m) { showToast(msg); return; }
    m.busy = false;
    if (/^Имя прокси/i.test(msg)) m.nameError = msg;
    else m.subError = msg;
    renderModal();
  }
}
function randomHex(bytes) {
  const b = new Uint8Array(bytes);
  crypto.getRandomValues(b);
  return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
}
function linkFail(msg) {
  const rest = String(msg || "").replace(/^Не удалось разобрать ссылку VLESS:?\s*/i, "").trim();
  if (!rest || rest === String(msg || "").trim()) return "Ссылка не разобрана";
  return "Ссылка не разобрана. " + rest;
}
// renameProxyRefs points rules, groups and the system resolver at a
// renamed proxy; otherwise the save fails with "unknown proxy".
function renameProxyRefs(from, to) {
  const c = cfg();
  for (const r of c.rules || []) if (r.proxy === from) r.proxy = to;
  for (const g of c.groups || []) if (g.proxy === from) g.proxy = to;
  if (c.globalProxy === from) c.globalProxy = to;
  if (lastGlobalProxy === from) rememberGlobalProxy(to);
  if (c.dns && c.dns.systemResolverProxy === from) c.dns.systemResolverProxy = to;
}
function proxyInUse(name) {
  return cfg().globalProxy === name || (cfg().rules || []).some((r) => r.proxy === name) || (cfg().groups || []).some((g) => g.proxy === name) ||
    (cfg().dns.systemResolver !== "direct" && cfg().dns.systemResolverProxy === name);
}
// dnsServer adds the default port to a bare IP: "1.1.1.1" -> "1.1.1.1:53".
function dnsServer(s) {
  s = String(s || "").trim();
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(s)) return s + ":53";
  if (/^[0-9a-f]*:[0-9a-f:]*:[0-9a-f]*$/i.test(s) && !s.startsWith("[")) return "[" + s + "]:53";
  return s;
}
// cleanDomains turns pasted text into bare domains: "https://www.vk.com/feed"
// and "*.vk.com" become "www.vk.com" and "vk.com"; duplicates go.
function cleanDomains(text) {
  const out = [];
  for (let d of String(text || "").split(/[\s,;]+/)) {
    d = d.trim().toLowerCase().replace(/^[a-z]+:\/\//, "").replace(/[\/?#].*$/, "").replace(/:\d+$/, "");
    d = d.replace(/^\*?\.+/, "").replace(/\.+$/, "");
    // Cyrillic names (госуслуги.рф) stay as typed; the server checks and
    // converts them.
    if (d && !out.includes(d)) out.push(d);
  }
  return out;
}
// readSettings takes the Settings controls as they are on the page.
function readSettings() {
  const on = (k) => document.querySelector(`[data-key="${k}"]`).classList.contains("on");
  const s = {};
  s.dnsMode = on("dns") ? "proxy" : "original";
  const dnsInput = document.getElementById("dns-servers");
  s.servers = dnsInput.value.split(/[,\s]+/).map(dnsServer).filter(Boolean);
  if (s.servers.length) dnsInput.value = s.servers.join(", ");
  s.systemResolver = on("sys") ? "tunnel" : "direct";
  const sp = document.getElementById("sys-proxy");
  s.systemResolverProxy = sp ? sp.value : "";
  const udp = document.querySelector('[data-key="udp"].on');
  s.udpUnsupported = udp ? udp.dataset.value : "block";
  s.bypassPrivate = on("bypass");
  const dd = document.getElementById("direct-domains");
  if (dd) {
    s.directDomains = cleanDomains(dd.value);
    dd.value = s.directDomains.join("\n");
  }
  s.killSwitch = on("kill");
  // RU protection. The published-port toggle keeps its saved value while it
  // is disabled (protection off); the server ignores it in that case too.
  s.ruProtection = on("ru-prot");
  const pub = document.querySelector('[data-key="ru-prot-pub"]');
  s.ruProtectPublished = pub ? pub.classList.contains("on") : ruProtectPublishedOn();
  const rex = document.getElementById("ru-exclude");
  if (rex) {
    s.ruBypassExclude = cleanLines(rex.value);
    rex.value = s.ruBypassExclude.join("\n");
  }
  // The select is the source of truth; the verbose toggle only writes it.
  const lvlSel = document.getElementById("log-level");
  s.logLevel = lvlSel ? lvlSel.value : (on("verbose") ? "debug" : "info");
  const lt = document.querySelector('[data-key="local-tests"]');
  s.allowLocalTests = lt ? lt.classList.contains("on") : !!(cfg() && cfg().allowLocalTests);
  s.auto = on("auto");
  return s;
}
function applySettings(c, s) {
  c.dns = c.dns || {};
  c.dns.mode = s.dnsMode;
  c.dns.servers = s.servers;
  c.dns.systemResolver = s.systemResolver;
  c.dns.systemResolverProxy = s.systemResolverProxy;
  c.udpUnsupported = s.udpUnsupported;
  c.bypassPrivate = s.bypassPrivate;
  if (s.directDomains) c.directDomains = s.directDomains;
  c.killSwitch = s.killSwitch;
  c.allowLocalTests = !!s.allowLocalTests;
  c.ruProtection = s.ruProtection;
  c.ruProtectPublished = s.ruProtectPublished;
  if (s.ruBypassExclude && s.ruBypassExclude.length) c.ruBypassExclude = s.ruBypassExclude;
  else delete c.ruBypassExclude;
  c.log = c.log || {};
  c.log.level = s.logLevel;
}

function onClick(e) {
  // The companions dialog closes by the scrim, like a Windows flyout.
  if (modal && modal.kind === "ap-companions" && e.target.classList && e.target.classList.contains("scrim")) {
    apStopCompTimer();
    modal = null;
    renderModal();
    return;
  }
  const nav = e.target.closest("[data-nav]");
  if (nav) {
    // Settings edits are saved whatever page comes next.
    if (settingsPending) flushSettings();
    const from = page;
    const to = nav.dataset.nav;
    apClosePopover();
    if (from !== to) uiLog("ui.tab.switch", "tab " + from + " → " + to, { level: "debug", target: to, meta: { from: from, to: to } });
    page = to; built = ""; modal = null; closeMenu(); render();
    if (from !== to && !DEMO) notifyView();
    return;
  }
  let act = e.target.closest("[data-act]");
  if (!act && !e.target.closest("button, a, input, select, textarea, label, [role=button], [role=switch]")) {
    act = e.target.closest(".ap-card")?.querySelector(".ap-select");
  }
  if (!act) return;
  const id = act.dataset.act;
  const i = Number(act.dataset.i);
  if (id === "copy-text") { copyText(act.dataset.text || "", act.dataset.shown); return; }
  if (id.startsWith("ap-")) { appsClick(id, act); return; }
  if (id === "global-toggle") return toggleGlobalProxy();
  if (id === "global-pick") return pickGlobalProxy();
  if (id === "global-set") {
    modal = null;
    renderModal();
    return setGlobalProxy(act.dataset.name);
  }
  if (id === "goto") {
    if (settingsPending) flushSettings();
    const from = page;
    apClosePopover(); closeMenu(); page = act.dataset.page; built = ""; render();
    if (from !== page && !DEMO) notifyView();
    return;
  }
  if (id === "sel-proxy") { sel.proxy = i; fillProxies(); return; }
  if (id === "sel-log") {
    const key = act.dataset.key || "";
    const ev = logEvents().find((x) => eventKey(x) === key);
    sel.log = key;
    if (ev && ev.status === "error") openErr = openErr === key ? "" : key;
    fillLog();
    return;
  }
  if (id === "goto-rule") {
    const proc = (act.dataset.proc || "").toLowerCase();
    const from = page;
    apClosePopover();
    closeMenu();
    page = "rules";
    built = "";
    apQuery = appLabel(proc);
    render();
    if (from !== "rules" && !DEMO) notifyView();
    return;
  }
  if (id === "paste-vless") { pasteProxyLink(); return; }
  if (id === "ks-start") { if (!state.running) startStop(); return; }
  if (id === "start-empty-proxy" || id === "start-empty-app") {
    if (settingsPending) flushSettings();
    modal = null;
    const from = page;
    const toProxy = id === "start-empty-proxy";
    page = toProxy ? "proxies" : "rules";
    built = "";
    render();
    if (from !== page) notifyView();
    if (toProxy) openProxy(-1); else apOpenAdd();
    return;
  }
  if (id === "errors-only") {
    const before = errorsOnly;
    errorsOnly = !errorsOnly;
    uiLog("ui.filter.change", "errors only " + errorsOnly, { target: "errorsOnly", old: before, new: errorsOnly, meta: { filter: "errorsOnly" } });
    built = "";
    render();
    return;
  }
  if (id === "ru-leak-only") {
    const before = ruLeakOnly;
    ruLeakOnly = !ruLeakOnly;
    uiLog("ui.filter.change", "ru via proxy " + ruLeakOnly, { target: "ruViaProxy", old: before, new: ruLeakOnly, meta: { filter: "ruViaProxy" } });
    // The RU-leak feed is the normal log; leave the unmatched view so the
    // filter has rows to show.
    const wasUnmatched = logUnmatched;
    if (ruLeakOnly && logUnmatched) {
      logUnmatched = false;
    }
    paused = false;
    frozen = null;
    built = "";
    render();
    if (wasUnmatched && !logUnmatched) notifyView();
    return;
  }
  if (id === "ru-enable") {
    cfg().ruProtection = true;
    uiLog("ui.setting.change", "setting ruProtection", { target: "ruProtection", old: false, new: true, meta: { setting: "ruProtection" } });
    if (DEMO) { render(); return; }
    saveConfig().catch((err) => showToast(err.message));
    return;
  }
  if (id === "ru-exclude-last") {
    const value = ruExcludeValue(ruStats().lastLeak);
    if (!value) return;
    if (!ruExcluded(value)) {
      const list = (cfg().ruBypassExclude || []).slice();
      list.push(value);
      cfg().ruBypassExclude = list;
      uiLog("ui.setting.change", "setting ruBypassExclude", { target: "ruBypassExclude", new: value, meta: { setting: "ruBypassExclude" } });
      if (DEMO) { render(); return; }
      saveConfig().catch((err) => showToast(err.message));
    }
    return;
  }
  if (id === "ru-open-log") {
    const from = page;
    const wasUnmatched = logUnmatched;
    apClosePopover();
    closeMenu();
    page = "log";
    // Show the leaks plainly: other filters could hide every row.
    ruLeakOnly = true;
    errorsOnly = false;
    logProto = "all";
    logFilter = "";
    logUnmatched = false;
    paused = false;
    frozen = null;
    sel.log = "";
    built = "";
    render();
    if (from !== "log" || wasUnmatched) notifyView();
    return;
  }
  if (id === "goto-proxies") {
    const from = page;
    apClosePopover();
    closeMenu();
    page = "proxies";
    built = "";
    render();
    if (from !== "proxies") notifyView();
    return;
  }
  if (id === "sysdns-direct") {
    const prev = (cfg().dns && cfg().dns.systemResolver) || "tunnel";
    cfg().dns = cfg().dns || {};
    cfg().dns.systemResolver = "direct";
    uiLog("ui.setting.change", "setting sys direct", { target: "dns.systemResolver", old: prev, new: "direct", meta: { setting: "dns.systemResolver" } });
    if (DEMO) {
      if (state.systemDNS) { state.systemDNS.enabled = false; state.systemDNS.degraded = false; }
      render();
      return;
    }
    saveConfig().catch((err) => showToast(err.message));
    return;
  }
  if (id === "compat-refresh") { loadCompat(true); return; }
  if (id.startsWith("update-") && window.ashgateUpdate && window.ashgateUpdate.handleAction(id)) return;
  if (id === "export-logs") { exportLogs(); return; }
  if (id === "open-folder") {
    if (DEMO) { showToast(state.path || ""); return; }
    post("/api/reveal").catch((err) => showToast(err.message));
    return;
  }
  if (id === "proxy-add") return openProxy(-1);
  if (id === "sub-refresh") return refreshSub(act.dataset.name || "");
  if (id === "proxy-qr") {
    const p = (cfg().proxies || [])[i];
    if (p) openProxyQR(p.name);
    return;
  }
  if (id === "proxy-dlg-qr") {
    if (modal && modal.kind === "proxy" && modal.index >= 0) {
      readProxyDraft();
      const p = (cfg().proxies || [])[modal.index];
      if (p) openProxyQR(p.name, modal);
    }
    return;
  }
  if (id === "qr-mode") {
    const mode = act.dataset.value || "";
    if (modal && modal.kind === "qr" && mode && mode !== modal.mode) loadProxyQR(modal, mode);
    return;
  }
  if (id === "proxy-edit") return openProxy(i);
  if (id === "proxy-del") return deleteProxy(i);
  if (id === "menu-proxy") {
    const name = cfg().proxies[i].name;
    const items = [
      { id: "edit", label: "Изменить", run: () => openProxy(i) },
      { id: "qr", label: "QR-код", run: () => openProxyQR(name) },
      { id: "probe", label: "Проверить", run: () => probeNamed(name) },
      { id: "del", label: "Удалить", danger: true, run: () => deleteProxy(i) },
    ];
    if (cfg().proxies[i].subscription) items.splice(2, 0, { id: "sub-refresh", label: "Обновить подписку", run: () => refreshSub(name) });
    openMenu(act, items, e.detail === 0);
    return;
  }
  if (id === "probe-all") {
    if (probeAllBusy || Object.keys(probing).length) return;
    nextProbe = Date.now() + probeInterval;
    probeAllBusy = true;
    const runs = (cfg().proxies || []).map((p) => [p.name, probeStart(p.name)]);
    fillProxies();
    const done = () => {
      probeAllBusy = false;
      runs.forEach(([name, runId]) => probeEnd(name, runId));
      fillProxies();
    };
    if (DEMO) { setTimeout(done, 600); return; }
    post("/api/probe-all").then(async () => {
      await refresh();
      done();
    }).catch((err) => { done(); showToast(err.message); });
    return;
  }
  if (id === "head-more") {
    const actions = [...document.querySelectorAll(".head-actions .btn.secondary")].filter((b) => !b.hidden).map((b) => ({
      id: b.dataset.act,
      label: b.textContent.trim(),
      run: () => b.click(),
    }));
    if (actions.length) openMenu(act, actions, e.detail === 0);
    return;
  }
  if (id === "pause") {
    paused = !paused;
    frozen = paused ? logSource().slice() : null;
    fillLog();
    return;
  }
  if (id === "log-unmatched") {
    const before = logUnmatched;
    logUnmatched = !logUnmatched;
    // The two feeds are alternatives; the RU filter only applies to the main log.
    if (logUnmatched) ruLeakOnly = false;
    uiLog("ui.filter.change", "unmatched " + logUnmatched, { target: "unmatched", old: before, new: logUnmatched, meta: { filter: "unmatched" } });
    paused = false;
    frozen = null;
    if (logUnmatched) directState = { procs: [], events: [], gen: 0 };
    built = "";
    render();
    notifyView();
    return;
  }
  if (id === "log-attach") {
    openAttachMenu(act, act.dataset.path || "", act.dataset.name || "");
    return;
  }
  if (id === "clear") {
    if (logUnmatched) {
      askConfirm("Очистить ленту?", "Строки трафика без правила исчезнут с экрана.", "Очистить", true, () => {
        frozen = [];
        if (!DEMO) post("/api/direct/clear").then(() => { directState.events = []; directState.gen = 0; fillLog(); }).catch((err) => showToast(err.message));
        else { directState.events = []; fillLog(); }
      });
      return;
    }
    askConfirm("Очистить экран?", "Строки исчезнут с экрана. Файл ashgate.log останется.", "Очистить", true, () => {
      frozen = [];
      if (!DEMO) post("/api/log/clear").then(() => { state.events = []; fillLog(); if (!sseConnected) return refresh(); }).catch((err) => showToast(err.message));
      else { state.events = []; fillLog(); }
    });
    return;
  }
  if (id === "proto") {
    const before = logProto;
    logProto = act.dataset.value;
    uiLog("ui.filter.change", "proto " + logProto, { target: "proto", old: before, new: logProto, meta: { filter: "proto" } });
    document.querySelectorAll("#log-seg button").forEach((b) => b.classList.toggle("on", b === act));
    fillLog();
    return;
  }
  if (id === "toggle") {
    const prevOn = act.classList.contains("on");
    act.classList.toggle("on");
    const nowOn = act.classList.contains("on");
    act.setAttribute("aria-pressed", nowOn ? "true" : "false");
    const key = act.dataset.key || "";
    uiLog("ui.toggle.change", "toggle " + key, { target: key, old: prevOn, new: nowOn, meta: { toggle: key } });
    if (key === "verbose") {
      uiLog("ui.setting.change", "log level " + (nowOn ? "debug" : "info"), { target: "verbose", old: prevOn ? "debug" : "info", new: nowOn ? "debug" : "info", meta: { setting: "log.level" } });
      const lvlSel = document.getElementById("log-level");
      if (lvlSel) lvlSel.value = nowOn ? "debug" : "info";
    }
    else if (page === "settings") uiLog("ui.setting.change", "setting " + key, { target: key, old: prevOn, new: nowOn, meta: { setting: key } });
    if (key === "dns") {
      const input = document.getElementById("dns-servers");
      if (input) input.disabled = !nowOn;
    }
    if (key === "sys") {
      const s = document.getElementById("sys-proxy");
      if (s) s.disabled = !nowOn;
    }
    if (key === "ru-prot") {
      // The published-port switch only applies with protection on.
      const pub = document.querySelector('[data-key="ru-prot-pub"]');
      if (pub) pub.disabled = !nowOn;
    }
    if (page === "settings") queueSettings(key === "auto", true);
    return;
  }
  if (id === "seg") {
    const key = act.dataset.key || "";
    if (key === "route-mode") return toggleGlobalProxy(act.dataset.value === "global");
    const before = document.querySelector(`[data-key="${key}"].on`);
    const oldVal = before ? before.dataset.value : "";
    act.parentElement.querySelectorAll("button").forEach((b) => {
      b.classList.toggle("on", b === act);
      b.setAttribute("aria-pressed", String(b === act));
    });
    if (page === "settings") {
      uiLog("ui.setting.change", "setting " + key, { target: key, old: oldVal, new: act.dataset.value, meta: { setting: key } });
      queueSettings(false, true);
    }
    return;
  }
  if (id === "cancel") { apStopCompTimer(); modal = modal?.returnModal || null; renderModal(); return; }
  if (id === "eye") {
    readProxyDraft();
    if (!modal.showPass && modal.index >= 0 && modal.draft.password === MASKED_SECRET && !modal.revealed.password) {
      revealSecretForModal("password", { showPass: true });
      return;
    }
    modal.showPass = !modal.showPass;
    renderModal();
    return;
  }
  if (id === "eye-lpass") {
    readProxyDraft();
    if (!modal.showLocalPass && modal.index >= 0 && modal.draft.localPass === MASKED_SECRET && !modal.revealed.localPass) {
      revealSecretForModal("localPass", { showLocalPass: true });
      return;
    }
    modal.showLocalPass = !modal.showLocalPass;
    renderModal();
    return;
  }
  if (id === "reveal-secret") { revealSecretForModal(act.dataset.field || ""); return; }
  if (id === "copy-secret") { copySecretForModal(act.dataset.field || ""); return; }
  if (id === "copy-socks-login") { copySocksLoginForModal(); return; }
  if (id === "ptype") {
    // A saved subscription stays one: its only type button does nothing.
    if (modal.draft.subscription) return;
    readProxyDraft();
    invalidateProxy(modal);
    modal.pendingLink = "";
    modal.draft.type = act.dataset.value;
    modal.parseError = "";
    renderModal();
    return;
  }
  // Results of a parse or a check land only in the dialog that asked:
  // it may be closed, or another one open, by then.
  if (id === "parse-link") {
    readProxyDraft();
    const m = modal;
    return importProxyText(m, m.pendingLink || (m.draft.type === "vless" && m.draft.link) || "");
  }
  if (id === "probe-draft") {
    const m = modal;
    m.extraError = "";
    readProxyDraft();
    if (pendingProxyImport(m) || m.checking) return;
    invalidateProxy(m);
    const rev = m.revision;
    if (m.extraError) { m.extraOpen = true; renderModal(); return; }
    if (DEMO) { m.report = { ok: true, udp: m.draft.type !== "http", label: "42 мс" }; renderModal(); return; }
    const run = () => {
      if (modal !== m || rev !== m.revision) return;
      m.checking = true;
      m.report = null;
      renderModal();
      const body = m.index >= 0 && m.origName
        ? { name: m.origName, proxy: proxyPayload(m.draft) }
        : { proxy: proxyPayload(m.draft) };
      body.proxy.name = importedProxyName(m) || body.proxy.name;
      post("/api/probe", body).then((rep) => {
        if (modal !== m || rev !== m.revision) return;
        m.checking = false;
        m.report = rep;
        m.realityError = realityFail(m.draft, rep);
        renderModal();
      }).catch((err) => {
        if (modal !== m || rev !== m.revision) return;
        m.checking = false;
        renderModal();
        showToast(err.message);
      });
    };
    if (m.draft.type === "http" && m.insecure) confirmPlainHTTP(m, "Проверить", run);
    else run();
    return;
  }
}
function probeStart(name) {
  const id = ++probeSeq;
  probing[name] = id;
  return id;
}
function probeEnd(name, id) {
  if (probing[name] === id) delete probing[name];
}
function probeForget(name) {
  if (!name) return;
  delete probing[name];
  if (state && state.checks) delete state.checks[name];
  editedProxies.add(name);
  refreshSeq++;
}
const probeInterval = 150000;
let nextProbe = 0, probeHidden = false;
function paintChecks() {
  if (page === "proxies") fillProxies();
  if (page === "rules") apPaintGlobal();
  if (modal?.kind === "global-proxy") {
    for (const button of document.querySelectorAll('.global-choices [data-act="global-set"]')) {
      const name = button.dataset.name;
      const label = button.querySelector(".badge");
      if (label) label.outerHTML = globalCheckBadge(name);
    }
  }
}
async function autoProbe() {
  if (DEMO || !state || document.hidden || probeHidden || probeAllBusy || cfgSaving || Date.now() < nextProbe || Object.keys(probing).length) return;
  const queue = (cfg().proxies || []).map(p => p.name);
  if (!queue.length) return;
  nextProbe = Date.now() + probeInterval;
  probeAllBusy = true;
  async function worker() {
    while (queue.length && !document.hidden && !probeHidden) {
      const name = queue.shift();
      const id = probeStart(name);
      paintChecks();
      try {
        const report = await post("/api/probe", { name, auto: true }, AbortSignal.timeout(11000));
        if (report.deferred) {
          probeHidden = true;
          nextProbe = 0;
          return;
        }
        if (probing[name] === id) (state.checks ||= {})[name] = report;
      } catch {
        // Keep the last reading on transport failure. Retry on the next cycle.
      } finally {
        probeEnd(name, id);
        paintChecks();
      }
    }
  }
  try {
    await Promise.all(Array.from({ length: Math.min(3, queue.length) }, worker));
  } finally {
    probeAllBusy = false;
    paintChecks();
  }
}
function probeNamed(name) {
  if (probeAllBusy || probing[name]) return;
  const id = probeStart(name);
  if (page === "proxies") fillProxies();
  if (DEMO) { setTimeout(() => { probeEnd(name, id); fillProxies(); }, 600); return; }
  post("/api/probe", { name }).then(async () => {
    await refresh();
    probeEnd(name, id);
    fillProxies();
  }).catch((err) => { probeEnd(name, id); fillProxies(); showToast(err.message); });
}
// Text settings are read from the page when they change and saved 400 ms later,
// whatever page is open by then: leaving by a tab click (its mousedown ends a
// text edit) flushes them immediately. Instant click/select controls save at once.
let settingsPending = null;
let settingsSaving = 0;
function queueSettings(autoTouched, immediate) {
  if (!document.querySelector('[data-key="dns"]')) return;
  const s = readSettings();
  s.autoTouched = !!autoTouched || !!(settingsPending && settingsPending.autoTouched);
  settingsPending = s;
  clearTimeout(settingsTimer);
  settingsTimer = null;
  if (immediate) flushSettings();
  else settingsTimer = setTimeout(flushSettings, 400);
}
function flushSettings() {
  clearTimeout(settingsTimer);
  settingsTimer = null;
  const s = settingsPending;
  settingsPending = null;
  if (!s || !state) return;
  applySettings(cfg(), s);
  const extra = { quiet: true };
  if (s.autoTouched) extra.autostart = s.auto;
  settingsSaving++;
  // A rejected save: the toast says why and the page shows the saved
  // values again (fillSettings), not the rejected ones.
  saveConfig(extra).catch((err) => { showToast(err.message); return refresh(); })
    .finally(() => { settingsSaving--; if (page === "settings") fillPage(); });
}
let clipboardRequest = 0;
async function pasteProxyLink() {
  const request = ++clipboardRequest;
  const startPage = page;
  const startModal = modal;
  const rev = modal?.revision;
  let text = "";
  try { text = await navigator.clipboard.readText(); } catch (e) {
    if (request === clipboardRequest && modal === startModal && page === startPage && modal?.revision === rev) showToast("Не удалось прочитать буфер обмена");
    return;
  }
  if (request !== clipboardRequest || modal !== startModal || modal?.revision !== rev || page !== startPage) return;
  if (modal?.kind === "proxy" && modal.draft.type !== "sub" && !modal.draft.subscription) {
    proxyInput({ id: "p-link", value: text }, false);
    renderModal();
  } else openProxy(-1, text);
}
// showStartError shows why capture did not start. The server's text is
// already the plain Russian explanation (windivert.FormatError and the
// runtime add the code and the conflicting programs). The alert closes by
// itself when capture starts.
function showStartError(msg, title) {
  showAlert(title || "Перехват не запустился", String(msg || "").trim() || "Не удалось запустить перехват.");
  modal.errAlert = true;
}
function startStop() {
  if (powerBusy) return;
  if (!state.running && nothingConfigured()) {
    modal = { kind: "start-empty" };
    renderModal();
    return;
  }
  const path = state.running ? "/api/stop" : "/api/start";
  if (DEMO) {
    state.running = !state.running;
    state.driver = state.running;
    render();
    return;
  }
  const starting = !state.running;
  powerBusy = true;
  render();
  post(path).then(() => { if (!sseConnected) return refresh(); }).catch((err) => {
    if (starting) { shownErr = err.message; showStartError(err.message); }
    else showToast(err.message);
  }).finally(() => { powerBusy = false; render(); });
}
function askConfirm(title, text, ok, danger, run) {
  modal = { kind: "confirm", title, text, ok, danger, run };
  renderModal();
}
function showAlert(title, text) {
  modal = { kind: "alert", title, text };
  renderModal();
}
function realityFail(draft, rep) {
  if (!rep || rep.ok) return "";
  const sec = draft && draft.vless && draft.vless.security;
  if (sec !== "reality" && !/reality/i.test(rep.detail || "")) return "";
  return "Проверка REALITY не прошла" + (rep.detail ? ". " + rep.detail : "");
}
function deleteProxy(i) {
  const p = (cfg().proxies || [])[i];
  if (!p) return;
  const name = p.name;
  if (proxyInUse(name)) {
    showAlert("Прокси используется", "«" + name + "» выбран для всего компьютера, приложения, группы или системного резолвера. Сначала смените их, потом удаляйте прокси.");
    return;
  }
  askConfirm("Удалить прокси?", "«" + name + "» исчезнет из списка. Это нельзя отменить.", "Удалить", true, () => {
    const list = cfg().proxies || [];
    const idx = list.findIndex((x) => x.name === name);
    if (idx < 0) return;
    list.splice(idx, 1);
    probeForget(name);
    if (sel.proxy >= list.length) sel.proxy = list.length - 1;
    if (page === "proxies") fillProxies();
    saveConfig().catch((err) => { showToast(err.message); refresh(); });
  });
}
function onSubmit(e) {
  const form = e.target.closest("#dlg");
  if (!form) return;
  e.preventDefault();
  if (modal && modal.kind === "proxy" && !modal.busy) commitProxy();
  else if (modal && AP_MODALS[modal.kind]) appsSubmit();
  else if (modal && modal.kind === "confirm") {
    const run = modal.run;
    modal = null;
    renderModal();
    if (run) run();
  } else if (modal && (modal.kind === "alert" || modal.kind === "qr")) {
    modal = (modal.kind === "qr" && modal.returnModal) ? modal.returnModal : null;
    renderModal();
  }
}
function win(op) {
  const fn = window["ashgate" + op];
  if (typeof fn === "function") fn();
  else if (!DEMO) post("/api/window", { op: op.toLowerCase() }).catch(() => {});
}

function bootChrome() {
  document.getElementById("win-min").innerHTML = icon("min", 12);
  document.getElementById("win-max").innerHTML = icon("max", 12);
  document.getElementById("win-close").innerHTML = icon("close", 12);
  // The window has no native top border; these strips resize from the top.
  document.querySelectorAll("#titlebar [data-edge]").forEach((el) => {
    el.addEventListener("mousedown", (e) => {
      if (e.button !== 0) return;
      e.stopPropagation();
      if (typeof window.ashgateResize === "function") window.ashgateResize(el.dataset.edge);
    });
  });
  document.getElementById("titlebar").addEventListener("mousedown", (e) => {
    if (e.button !== 0 || e.target.closest("button") || e.target.closest("[data-edge]")) return;
    win("Drag");
  });
  document.getElementById("titlebar").addEventListener("dblclick", (e) => {
    if (e.target.closest("button") || e.target.closest("[data-edge]")) return;
    win("Max");
  });
  document.getElementById("win-min").onclick = () => win("Min");
  document.getElementById("win-max").onclick = () => win("Max");
  document.getElementById("win-close").onclick = () => win("Close");
  // Capture phase: a fresh op_id is current before any handler issues the
  // request the click causes, so the Go operation and the page event match.
  document.addEventListener("click", (e) => {
    const el = e.target.closest("[data-act], [data-menu], [data-nav], #side-power");
    if (!el) return;
    uiBeginOp();
    const action = el.dataset.act || el.dataset.menu || (el.dataset.nav ? "nav-" + el.dataset.nav : el.id || "button");
    const label = ((el.getAttribute("aria-label") || el.textContent || "").replace(/\s+/g, " ").trim()).slice(0, 80);
    uiLog("ui.button.click", "button " + action, { level: "debug", target: action, meta: { id: action, label: label } });
    if (el.dataset.menu || el.closest("#ap-portal") || el.closest("#menu")) {
      uiLog("ui.menu.click", "menu " + action, { level: "debug", target: action, meta: { id: action } });
    }
  }, true);
  document.body.addEventListener("click", (e) => {
    if (e.target.closest("#side-power")) {
      startStop();
      return;
    }
    onClick(e);
  });
  document.addEventListener("submit", (e) => {
    if (!e.target.closest("#dlg")) return;
    uiBeginOp();
    const kind = modal ? modal.kind : "";
    uiLog("ui.button.click", "submit " + kind, { level: "debug", target: "submit", meta: { id: "submit", dialog: kind } });
    onSubmit(e);
  }, true);
  document.body.addEventListener("paste", pasteProxyField);
  document.body.addEventListener("input", (e) => {
    if (appsInput(e)) {
      if (e.target.closest("#modal")) { ruFillDialogWarning(); ruDialogTyped(); }
      return;
    }
    if (e.target.closest("#modal")) proxyInput(e.target, false);
    if (e.target.id === "log-filter") {
      logFilter = e.target.value;
      fillLog();
      // Typing must not log every keystroke; report the settled filter.
      uiDebounced("log-filter", () => uiLog("ui.filter.change", "log filter", { target: "log", meta: { filter: "log", q: logFilter.slice(0, 200) } }), 300);
    }
  });
  // Text and select settings save when the user finishes editing, not on
  // every keystroke: a half-typed DNS address used to pop an error.
  document.body.addEventListener("change", (e) => {
    if (e.target.closest("#modal")) { apInput(e.target); proxyInput(e.target, true); ruFillDialogWarning(); ruDialogTyped(); return; }
    if (e.target.id === "log-level") { setLogLevel(e.target.value); return; }
    if (page === "settings" && e.target.closest(".page") && (e.target.id === "dns-servers" || e.target.id === "sys-proxy" || e.target.id === "direct-domains" || e.target.id === "ru-exclude")) {
      const setting = e.target.id;
      const saved = setting === "dns-servers"
        ? ((cfg().dns && cfg().dns.servers) || []).join(", ")
        : setting === "direct-domains"
          ? (cfg().directDomains || []).join("\n")
          : setting === "ru-exclude"
            ? (cfg().ruBypassExclude || []).join("\n")
            : (cfg().dns && cfg().dns.systemResolverProxy) || "";
      uiLog("ui.setting.change", "setting " + setting, { target: setting, old: saved, new: e.target.value.slice(0, 500), meta: { setting: setting } });
      queueSettings(false, setting === "sys-proxy");
    }
  });
  document.body.addEventListener("focusout", (e) => {
    if (e.target && e.target.id === "v-extra-json" && e.target.closest("#modal")) proxyInput(e.target, true);
  });
  document.addEventListener("toggle", (e) => {
    if (modal && modal.kind === "proxy" && e.target && e.target.classList && e.target.classList.contains("xhttp-extra-box")) {
      modal.extraOpen = e.target.open;
    }
  }, true);
  // A file or link dropped on the window would open in it, as a page from
  // elsewhere.
  const external = (e) => e.dataTransfer && Array.from(e.dataTransfer.types || []).some((t) => t === "Files" || t === "text/uri-list" || t === "text/html");
  document.addEventListener("dragover", (e) => {
    if (!external(e)) return;
    e.preventDefault();
    e.dataTransfer.dropEffect = "none";
  });
  document.addEventListener("drop", (e) => { if (external(e)) e.preventDefault(); });
  document.body.addEventListener("mouseover", (e) => {
    const el = e.target.closest("td, .nm, .sub, .addr, .main");
    if (el && !el.title && !el.querySelector("button") && el.scrollWidth > el.clientWidth) {
      const text = el.textContent.replace(/\s+/g, " ").trim();
      if (text) el.title = text;
    }
  });
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      const menu = document.getElementById("menu");
      if (menu && !menu.hidden) { closeMenu(); return; }
      if (apOpen) { apClosePopover(); return; }
      if (modal) { apStopCompTimer(); modal = modal.returnModal || null; renderModal(); }
    }
  });
  document.addEventListener("click", (e) => {
    if (!e.target.closest("#menu") && !e.target.closest("[data-act='menu-proxy']") && !e.target.closest("[data-act='log-attach']") && !e.target.closest("[data-act='head-more']")) closeMenu();
  });
}

function applyRoute() {
  const h = (location.hash || "#rules").replace("#", "");
  if (h === "tray") page = "tray";
  else if (h === "empty") {
    page = "proxies";
    if (state) {
      state.running = false;
      state.config.proxies = [];
      state.config.rules = [];
      state.events = [];
      state.checks = {};
      state.bridges = {};
      state.bytesUp = 0;
      state.bytesDown = 0;
      state.active = 0;
    }
  } else if (h === "start-error") page = "rules";
  else if (h === "proxy-dialog" || h === "vless-dialog" || h === "qr-dialog") { page = "proxies"; }
  else if (h === "rule-dialog") { page = "rules"; }
  else if (["proxies", "rules", "log", "settings"].includes(h)) page = h;
  built = "";
}

async function main() {
  bootChrome();
  if (DEMO) {
    state = demoState();
    applyRoute();
    render();
    if (location.hash === "#proxy-dialog") openProxy(0);
    if (location.hash === "#vless-dialog") openProxy(cfg().proxies.findIndex((p) => p.type === "vless"));
    if (location.hash === "#qr-dialog") {
      const p = cfg().proxies.find((x) => x.type === "vless") || cfg().proxies[0];
      if (p) openProxyQR(p.name);
    }
    if (location.hash === "#rule-dialog") apOpenAdd();
    if (location.hash === "#start-error") showStartError("доступ запрещён; запустите Ashgate от имени администратора (код 5)");
    window.addEventListener("hashchange", () => {
      modal = null; applyRoute(); render();
      if (location.hash === "#proxy-dialog") openProxy(0);
      if (location.hash === "#vless-dialog") openProxy(cfg().proxies.findIndex((p) => p.type === "vless"));
      if (location.hash === "#qr-dialog") {
        const p = cfg().proxies.find((x) => x.type === "vless") || cfg().proxies[0];
        if (p) openProxyQR(p.name);
      }
      if (location.hash === "#rule-dialog") apOpenAdd();
    });
    return;
  }
  // The host calls ashgateShown when the window is back on screen.
  window.ashgateShown = onWindowShown;
  document.addEventListener("visibilitychange", () => {
    if (!document.hidden) {
      onWindowShown();
    }
  });
  window.addEventListener("focus", () => {
    if (!sseConnected && !sseAbort) onWindowShown();
  });
  await connectEvents();
  autoProbe();
  setInterval(autoProbe, 15000);
  // Without proxies there is nothing to route yet: start on the Proxies tab.
  if (state && !(cfg().proxies || []).length) { page = "proxies"; built = ""; render(); notifyView(); }
}
main();
