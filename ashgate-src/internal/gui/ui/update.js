// One-click update UI for the Settings page ("Обновления").
// Loaded before app.js; uses app.js globals lazily when called in the browser,
// and exports createUpdateController for synthetic Node tests.
//
// API contract (all POST through existing API conventions, never sending URLs):
//   POST /api/update/check    -> { current, latest, available, notes?, url?, installable? }
//   POST /api/update/open     -> opens server-stored download page (fallback)
//   POST /api/update/download { version } -> starts async download job; returns UpdateStatus
//   POST /api/update/status   -> polls download/apply state; returns UpdateStatus
//   POST /api/update/cancel   -> cancels in-flight download; returns UpdateStatus
//   POST /api/update/apply { version } -> triggered automatically after phase === "ready"; returns UpdateStatus
//
// UpdateStatus:
//   { version?: string, phase: "idle" | "downloading" | "ready" | "applying" | "error" | "cancelled",
//     received: number, total: number, error?: string }

(function (root) {
  "use strict";

  const VALID_PHASES = {
    idle: true,
    downloading: true,
    ready: true,
    applying: true,
    error: true,
    cancelled: true,
  };
  const DEFAULT_POLL_MS = 400;

  function fallbackEsc(s) {
    return String(s ?? "").replace(/[&<>"']/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
    });
  }

  function fallbackBytes(n) {
    n = Math.abs(Number(n) || 0);
    const units = ["Б", "КБ", "МБ", "ГБ"];
    let i = 0;
    while (n >= 1024 && i < units.length - 1) {
      n /= 1024;
      i++;
    }
    const text = i === 0 ? String(Math.round(n)) : n.toFixed(1).replace(".", ",");
    return text + " " + units[i];
  }

  function errMsg(err, fallback) {
    return (err && err.message) ? String(err.message) : fallback;
  }

  function normalizeStatus(raw) {
    if (!raw || typeof raw !== "object") {
      return { phase: "idle", received: 0, total: 0, error: "" };
    }
    const rawPhase = String(raw.phase || "").toLowerCase();
    const error = raw.error ? String(raw.error) : "";
    const phase = VALID_PHASES[rawPhase] ? rawPhase : (error ? "error" : "idle");
    let received = Number(raw.received);
    if (!Number.isFinite(received) || received < 0) received = 0;
    let total = Number(raw.total);
    if (!Number.isFinite(total) || total < 0) total = 0;
    return { phase, received, total, error };
  }

  function isActivePhase(phase) {
    return phase === "downloading" || phase === "ready" || phase === "applying";
  }

  function createUpdateController(deps) {
    deps = deps || {};
    const pollMs = typeof deps.pollMs === "number" && deps.pollMs >= 0 ? deps.pollMs : DEFAULT_POLL_MS;
    const scheduleTimer = deps.setTimeout || function (fn, ms) { return setTimeout(fn, ms); };
    const cancelTimer = deps.clearTimeout || function (id) { clearTimeout(id); };

    function getDoc() {
      if ("document" in deps) return deps.document;
      return typeof document !== "undefined" ? document : null;
    }
    function apiPost(path, ...args) {
      if (deps.post) return deps.post(path, ...args);
      if (typeof post === "function") return post(path, ...args);
      return Promise.reject(new Error("API недоступен"));
    }
    function notify(msg) {
      if (deps.showToast) { deps.showToast(msg); return; }
      if (typeof showToast === "function") showToast(msg);
    }
    function escapeHtml(s) {
      if (deps.esc) return deps.esc(s);
      if (typeof esc === "function") return esc(s);
      return fallbackEsc(s);
    }
    function renderIcon(name, size) {
      if (deps.icon) return deps.icon(name, size);
      if (typeof icon === "function") return icon(name, size);
      return "";
    }
    function fmtBytes(n) {
      if (deps.bytes) return deps.bytes(n);
      if (typeof bytes === "function") return bytes(n);
      return fallbackBytes(n);
    }
    function isDemo() {
      if (deps.isDemo) return !!deps.isDemo();
      return typeof DEMO !== "undefined" ? !!DEMO : false;
    }
    function getVersion() {
      if (deps.getVersion) return String(deps.getVersion() || "");
      return typeof state !== "undefined" && state && state.version ? String(state.version) : "";
    }
    function getPage() {
      if (deps.getPage) return String(deps.getPage() || "");
      return typeof page !== "undefined" ? String(page || "") : "";
    }

    let checking = false;
    // Never stores raw URLs from /api/update/check; the server owns the link.
    let checkRes = null;
    let checkErr = "";
    let job = { phase: "idle", received: 0, total: 0, error: "" };
    let cancelling = false;
    let applyTriggered = false;
    let runSeq = 0;
    let pollTimer = null;

    function clearPoll() {
      if (pollTimer !== null) {
        cancelTimer(pollTimer);
        pollTimer = null;
      }
    }

    function schedulePoll(seq) {
      clearPoll();
      pollTimer = scheduleTimer(function () {
        pollTimer = null;
        pollStatus(seq);
      }, pollMs);
    }

    function progressHTML() {
      const p = job.phase;
      if (p !== "downloading" && p !== "ready" && p !== "applying") return "";
      let determinate = false;
      let pct = 0;
      let meta = "";
      if (p === "downloading") {
        if (job.total > 0) {
          determinate = true;
          pct = Math.max(0, Math.min(100, Math.round((job.received / job.total) * 100)));
          meta = fmtBytes(job.received) + " из " + fmtBytes(job.total) + " (" + pct + "%)";
        } else {
          meta = job.received > 0 ? "Загружено " + fmtBytes(job.received) : "Подготовка загрузки…";
        }
      } else if (p === "ready") {
        determinate = true;
        pct = 100;
        meta = job.total > 0
          ? fmtBytes(job.total) + " · запускаю установку…"
          : "Загрузка завершена · запускаю установку…";
      } else {
        meta = "Установка обновления…";
      }
      const aria = determinate
        ? ' role="progressbar" aria-valuemin="0" aria-valuemax="100" aria-valuenow="' + pct + '"'
        : ' role="progressbar" aria-valuemin="0" aria-valuemax="100"';
      const barCls = determinate ? "upd-bar" : "upd-bar indet";
      const fillStyle = determinate ? ' style="width:' + pct + '%"' : "";
      return (
        '<div class="upd-prog" data-phase="' + escapeHtml(p) + '">' +
          '<div class="' + barCls + '"' + aria + '>' +
            '<div class="upd-fill"' + fillStyle + '></div>' +
          '</div>' +
          '<div class="upd-meta mono">' + escapeHtml(meta) + '</div>' +
        '</div>'
      );
    }

    function renderModel() {
      const p = job.phase;
      const latest = checkRes && checkRes.latest ? checkRes.latest : "";
      const avail = !!(checkRes && checkRes.available);
      const installable = !!(avail && checkRes.installable);
      const checkBtn =
        '<button class="btn sm" type="button" data-act="update-check"' +
        (checking ? " disabled" : "") + ">" +
        renderIcon("refresh") + (checking ? "Проверка…" : "Проверить обновления") + "</button>";
      let desc = "Сравнить с последней версией на GitHub";
      let warn = false;
      let ctl = checkBtn;

      if (p === "downloading") {
        desc = latest ? "Загружаю обновление " + latest + "…" : "Загружаю обновление…";
        ctl = '<button class="btn sm" type="button" data-act="update-cancel"' +
          (cancelling ? " disabled" : "") + ">" +
          (cancelling ? "Отменяю…" : "Отмена") + "</button>";
      } else if (p === "ready") {
        desc = latest
          ? "Обновление " + latest + " загружено. Запускаю установку…"
          : "Обновление загружено. Запускаю установку…";
        ctl = '<button class="btn sm pri" type="button" disabled>Установка…</button>';
      } else if (p === "applying") {
        desc = "Устанавливаю обновление… Приложение скоро перезапустится";
        ctl = '<button class="btn sm pri" type="button" disabled>Установка…</button>';
      } else if (p === "error") {
        desc = "Ошибка обновления: " + (job.error || "неизвестная ошибка");
        warn = true;
        ctl = "";
        if (installable) {
          ctl += '<button class="btn sm pri" type="button" data-act="update-download">Повторить</button>';
          ctl += '<button class="btn sm" type="button" data-act="update-open">Скачать вручную</button>';
        } else if (avail) {
          ctl += '<button class="btn sm pri" type="button" data-act="update-open">Скачать</button>';
        }
        ctl += checkBtn;
      } else if (p === "cancelled") {
        desc = latest
          ? "Загрузка обновления " + latest + " отменена"
          : "Загрузка обновления отменена";
        ctl = "";
        if (installable) {
          ctl += '<button class="btn sm pri" type="button" data-act="update-download">Обновить и перезапустить</button>';
          ctl += '<button class="btn sm" type="button" data-act="update-open">Скачать вручную</button>';
        } else if (avail) {
          ctl += '<button class="btn sm pri" type="button" data-act="update-open">Скачать</button>';
        }
        ctl += checkBtn;
      } else if (checking) {
        desc = "Проверяю…";
      } else if (checkErr) {
        desc = "Не удалось проверить: " + checkErr;
        warn = true;
      } else if (avail) {
        desc = "Доступна версия " + latest + (checkRes.notes ? ". " + checkRes.notes : "");
        if (installable) {
          ctl = '<button class="btn sm pri" type="button" data-act="update-download">Обновить и перезапустить</button>' +
            '<button class="btn sm" type="button" data-act="update-open">Скачать вручную</button>' +
            checkBtn;
        } else {
          ctl = '<button class="btn sm pri" type="button" data-act="update-open">Скачать</button>' + checkBtn;
        }
      } else if (checkRes) {
        desc = "У вас последняя версия, " + checkRes.current;
      }

      return {
        phase: p,
        desc: desc,
        warn: warn,
        progHTML: progressHTML(),
        ctlHTML: ctl,
      };
    }

    function row() {
      const m = renderModel();
      return (
        '<div class="set upd-row" id="update-row" data-phase="' + escapeHtml(m.phase) + '">' +
          '<span class="sico c-blue">' + renderIcon("refresh", 20) + "</span>" +
          '<div class="txt">' +
            '<div class="t">Обновления</div>' +
            '<div class="d' + (m.warn ? " warn" : "") + '" data-upd-desc>' + escapeHtml(m.desc) + "</div>" +
            '<div class="upd-prog-slot" data-upd-prog>' + m.progHTML + "</div>" +
          "</div>" +
          '<div class="ctl upd-ctl" data-upd-ctl>' + m.ctlHTML + "</div>" +
        "</div>"
      );
    }

    function setSlotHTML(slot, html) {
      if (!slot) return;
      if (slot._html !== undefined ? slot._html === html : slot.innerHTML === html) {
        slot._html = html;
        return;
      }
      slot.innerHTML = html;
      slot._html = html;
    }

    function paint() {
      const doc = getDoc();
      if (doc) {
        const el = doc.getElementById("update-row");
        if (el) {
          const m = renderModel();
          const descEl = el.querySelector && el.querySelector("[data-upd-desc]");
          const progEl = el.querySelector && el.querySelector("[data-upd-prog]");
          const ctlEl = el.querySelector && el.querySelector("[data-upd-ctl]");
          if (descEl && progEl && ctlEl) {
            el.setAttribute("data-phase", m.phase);
            if (descEl.textContent !== m.desc) descEl.textContent = m.desc;
            const cls = "d" + (m.warn ? " warn" : "");
            if (descEl.className !== cls) descEl.className = cls;
            setSlotHTML(progEl, m.progHTML);
            setSlotHTML(ctlEl, m.ctlHTML);
          } else {
            el.outerHTML = row();
          }
          const host = doc.getElementById("page");
          if (host && getPage() === "settings") host._html = host.innerHTML;
        }
      }
      if (deps.onPaint) deps.onPaint(getState());
    }

    function handleJobStatus(raw, seq, source) {
      const st = normalizeStatus(raw);
      if (isActivePhase(st.phase) && raw.version !== checkRes.latest) {
        throw new Error("Версия обновления изменилась, повторите проверку");
      }
      if (source === "cancel" && st.phase === "ready") {
        // User explicitly cancelled; never freeze in an unapplied ready state.
        job = { phase: "cancelled", received: st.received, total: st.total, error: "" };
        clearPoll();
        paint();
        return job;
      }
      if (source === "apply" && st.phase === "ready") {
        job = { phase: "error", received: st.received, total: st.total, error: "Установка не запустилась" };
        clearPoll();
        paint();
        return job;
      }
      job = st;
      paint();
      if (st.phase === "downloading") {
        schedulePoll(seq);
      } else if (st.phase === "ready" && (source === "download" || source === "status")) {
        clearPoll();
        if (!applyTriggered) {
          return apply(seq);
        }
      } else {
        clearPoll();
      }
      return st;
    }

    async function check() {
      if (checking || cancelling || isActivePhase(job.phase)) return null;
      checking = true;
      checkErr = "";
      if (job.phase === "error" || job.phase === "cancelled") {
        job = { phase: "idle", received: 0, total: 0, error: "" };
      }
      paint();
      try {
        let res;
        if (isDemo()) {
          const v = getVersion();
          res = { current: v, latest: v, available: false, notes: "", installable: false };
        } else {
          res = await apiPost("/api/update/check");
        }
        checkRes = res ? {
          current: String(res.current || ""),
          latest: String(res.latest || ""),
          available: !!res.available,
          notes: String(res.notes || ""),
          installable: !!res.installable,
        } : null;
        checking = false;
        checkErr = "";
        paint();
        return checkRes;
      } catch (err) {
        checking = false;
        checkRes = null;
        checkErr = errMsg(err, "ошибка");
        paint();
        return null;
      }
    }

    function open() {
      if (isDemo()) return Promise.resolve();
      return apiPost("/api/update/open").catch(function (err) {
        notify(errMsg(err, "ошибка"));
      });
    }

    async function download() {
      if (isDemo()) {
        notify("Демонстрация: обновление выключено");
        return null;
      }
      if (checking || cancelling || isActivePhase(job.phase) || !checkRes || !checkRes.installable) return null;
      clearPoll();
      const seq = ++runSeq;
      applyTriggered = false;
      job = { phase: "downloading", received: 0, total: 0, error: "" };
      paint();
      try {
        const raw = await apiPost("/api/update/download", { version: checkRes.latest });
        if (seq !== runSeq) return null;
        return await handleJobStatus(raw, seq, "download");
      } catch (err) {
        if (seq !== runSeq) return null;
        clearPoll();
        job = {
          phase: "error",
          received: job.received,
          total: job.total,
          error: errMsg(err, "Не удалось начать загрузку"),
        };
        paint();
        return job;
      }
    }

    async function pollStatus(seq) {
      if (seq !== runSeq) return null;
      try {
        const raw = await apiPost("/api/update/status");
        if (seq !== runSeq) return null;
        return await handleJobStatus(raw, seq, "status");
      } catch (err) {
        if (seq !== runSeq) return null;
        clearPoll();
        job = {
          phase: "error",
          received: job.received,
          total: job.total,
          error: errMsg(err, "Не удалось получить статус обновления"),
        };
        paint();
        return job;
      }
    }

    async function apply(seq) {
      if (seq !== runSeq || applyTriggered || cancelling) return null;
      applyTriggered = true;
      clearPoll();
      try {
        const raw = await apiPost("/api/update/apply", { version: checkRes.latest });
        if (seq !== runSeq) return null;
        return await handleJobStatus(raw, seq, "apply");
      } catch (err) {
        if (seq !== runSeq) return null;
        clearPoll();
        job = {
          phase: "error",
          received: job.received,
          total: job.total,
          error: errMsg(err, "Не удалось запустить установку"),
        };
        paint();
        return job;
      }
    }

    async function cancel() {
      if (isDemo()) return null;
      if (cancelling || applyTriggered || job.phase !== "downloading") return null;
      cancelling = true;
      clearPoll();
      const seq = ++runSeq;
      paint();
      try {
        const raw = await apiPost("/api/update/cancel");
        if (seq !== runSeq) return null;
        cancelling = false;
        return await handleJobStatus(raw, seq, "cancel");
      } catch (err) {
        if (seq !== runSeq) return null;
        cancelling = false;
        clearPoll();
        job = {
          phase: "error",
          received: job.received,
          total: job.total,
          error: errMsg(err, "Не удалось отменить загрузку"),
        };
        paint();
        return job;
      }
    }

    function handleAction(id) {
      if (id === "update-check") { check(); return true; }
      if (id === "update-open") { open(); return true; }
      if (id === "update-download") { download(); return true; }
      if (id === "update-cancel") { cancel(); return true; }
      return false;
    }

    function getState() {
      return {
        checking: checking,
        checkRes: checkRes ? Object.assign({}, checkRes) : null,
        checkErr: checkErr,
        job: Object.assign({}, job),
        cancelling: cancelling,
        applyTriggered: applyTriggered,
      };
    }

    function destroy() {
      runSeq++;
      clearPoll();
    }

    return {
      row: row,
      paint: paint,
      check: check,
      open: open,
      download: download,
      cancel: cancel,
      handleAction: handleAction,
      getState: getState,
      destroy: destroy,
    };
  }

  const api = {
    createUpdateController: createUpdateController,
    normalizeStatus: normalizeStatus,
  };

  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  }
  if (root) {
    const controller = createUpdateController();
    root.ashgateUpdate = Object.assign(controller, api);
  }
})(typeof window !== "undefined" ? window : null);
