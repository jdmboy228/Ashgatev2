// Structured logging bridge between the page and the Go backend.
//
// Every user action gets a 12-hex op_id; app.js sends it as X-Ashgate-Op-ID
// on the API calls the action causes, and the same id travels in the payload
// of the ui.* events collected here. One action, its page events and the Go
// work it caused therefore share an op_id in ashgate.jsonl.
//
// Nothing here may throw: a logging failure must never take a click with it.
// Secrets are stripped on the client as well as on the server (the Go logging
// package redacts again), and every send is best effort.
(function () {
  "use strict";

  var demo = false;
  try {
    demo = new URLSearchParams(location.search).get("demo") === "1";
  } catch (e) {
    demo = false;
  }
  var token = window.__ashgateToken || "";
  var currentOp = "";
  var queue = [];
  var timer = null;

  var MAX_QUEUE = 100;
  var BATCH = 20;
  var FLUSH_MS = 250;
  var SECRET_KEY = /^(password|pass|link|uuid|pbk|sid|suburl|token)$/i;

  function newOpId() {
    try {
      var b = new Uint8Array(6);
      (window.crypto || window.msCrypto).getRandomValues(b);
      var s = "";
      for (var i = 0; i < b.length; i++) s += ("0" + b[i].toString(16)).slice(-2);
      return s;
    } catch (e) {
      var out = "";
      for (var j = 0; j < 12; j++) out += Math.floor(Math.random() * 16).toString(16);
      return out;
    }
  }

  // beginOp starts a fresh user-action operation and makes it current.
  function beginOp(opId) {
    currentOp = opId || newOpId();
    return currentOp;
  }

  // withOp runs fn with opId current, restoring the previous operation after.
  function withOp(opId, fn) {
    var prev = currentOp;
    currentOp = opId || newOpId();
    try {
      return fn ? fn(currentOp) : currentOp;
    } finally {
      currentOp = prev;
    }
  }

  function currentOpId() {
    return currentOp;
  }

  // scrub drops credential-looking fields from an event before it leaves the
  // page. The server sanitizes everything again; this keeps secrets out of
  // the request body as well.
  function scrub(v, depth) {
    if (v === null || v === undefined || depth > 8) return v;
    if (Array.isArray(v)) {
      var arr = new Array(v.length);
      for (var i = 0; i < v.length; i++) arr[i] = scrub(v[i], depth + 1);
      return arr;
    }
    if (typeof v === "object") {
      var out = {};
      Object.keys(v).forEach(function (k) {
        if (SECRET_KEY.test(k)) return;
        out[k] = scrub(v[k], depth + 1);
      });
      return out;
    }
    return v;
  }

  function send(batch, keepalive) {
    try {
      var body = JSON.stringify({ events: batch });
      fetch("/api/log/ui", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Ashgate-Token": token },
        body: body,
        keepalive: !!keepalive,
      }).catch(function () {});
    } catch (e) {
      // Offline, shutting down, or a value that cannot be encoded: the
      // events are lost, never the action that produced them.
    }
  }

  function flush(keepalive) {
    if (timer) {
      clearTimeout(timer);
      timer = null;
    }
    if (!queue.length) return;
    var batch = queue.splice(0, MAX_QUEUE);
    send(batch, keepalive);
    if (queue.length) schedule();
  }

  function schedule() {
    if (queue.length >= BATCH) {
      flush(false);
      return;
    }
    if (!timer) timer = setTimeout(function () { flush(false); }, FLUSH_MS);
  }

  // emit queues one event. extra may carry level, target, old, new and meta;
  // opId, when omitted, is the current user action.
  function emit(event, msg, extra, opId) {
    try {
      if (demo || !token) return;
      var ev = {};
      if (extra && typeof extra === "object") {
        for (var k in extra) {
          if (Object.prototype.hasOwnProperty.call(extra, k)) ev[k] = extra[k];
        }
      }
      ev.event = String(event || "ui.button.click");
      ev.msg = String(msg || "").slice(0, 2000);
      var op = opId || currentOp;
      if (op) ev.op_id = op;
      ev = scrub(ev, 0);
      queue.push(ev);
      if (queue.length > 200) queue.splice(0, queue.length - 200);
      schedule();
    } catch (e) {
      // A logging bug must never surface to the user.
    }
  }

  // The page goes away or the window hides: deliver what is queued.
  document.addEventListener("visibilitychange", function () {
    if (document.hidden) flush(true);
  });
  window.addEventListener("pagehide", function () { flush(true); });
  window.addEventListener("beforeunload", function () { flush(true); });

  // Unhandled page errors are part of the diagnostic record.
  window.addEventListener("error", function (e) {
    emit("ui.error.unhandled", (e && e.message) || "unhandled error", {
      level: "error",
      target: (e && e.filename) || "",
      meta: { line: e && e.lineno, column: e && e.colno },
    });
  });
  window.addEventListener("unhandledrejection", function (e) {
    var reason = e && e.reason;
    emit("ui.error.unhandled", "unhandled promise rejection", {
      level: "error",
      meta: { reason: reason && (reason.message || String(reason)) },
    });
  });

  window.ashgateLog = {
    newOpId: newOpId,
    beginOp: beginOp,
    withOp: withOp,
    currentOpId: currentOpId,
    emit: emit,
    flush: flush,
  };
})();
