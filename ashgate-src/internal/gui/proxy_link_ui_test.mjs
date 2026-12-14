import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import vm from "node:vm";

const src = readFileSync(new URL("./ui/app.js", import.meta.url), "utf8");
const error = "Некорректная ссылка на прокси";
function ui() {
  const ctx = vm.createContext({
    setInterval() {}, URL, URLSearchParams, location: {}, window: { addEventListener() {} },
    document: { getElementById: () => null, addEventListener() {} }, navigator: { clipboard: {} },
    proxies: [], logs: [], calls: [], apStopCompTimer() {},
  });
  vm.runInContext(src.slice(0, src.lastIndexOf("main();")) + `
    icon = () => '';
    cfg = () => ({ proxies });
    renderModal = render = fillProxies = notifyView = probeForget = () => {};
    uiLog = (...args) => logs.push(args);
    showToast = msg => logs.push(msg);
    post = async (...args) => { calls.push(args); return {}; };
    saveConfig = async () => {};
    page = "proxies";
    sseConnected = true;
    this.dialog = () => modal;
    this.input = value => proxyInput({id:"p-link", value}, false);
    this.parse = () => this.click("parse-link");
    this.click = (act, value) => onClick({target: {closest: sel =>
      sel === "[data-act]" ? {dataset:{act, value}} : null}});
    let __renders = 0, __notified = 0;
    this.startEmpty = async () => {
      bootChrome = () => {};
      connectEvents = async () => { state = { running: false }; };
      render = () => { __renders++; };
      notifyView = () => { __notified++; };
      await main();
    };
    this.startResult = () => ({ page, modal, renders: __renders, notified: __notified });
  `, ctx);
  return ctx;
}

test("direct links, aliases, UTF-8 and Telegram", () => {
  const { parseProxyLink: parse } = ui();
  for (const scheme of ["SOCKS5", "Socks", "socks5H", "HTTP", "hTTps"]) {
    const p = parse(" " + scheme + "://a+b:p%40%252B@[2001:db8::1]:65535/#%D0%AF+1 ");
    assert.equal(p.type, /^http/i.test(scheme) ? "http" : "socks5");
    assert.equal(p.insecure, scheme === "hTTps");
    assert.equal(p.username, "a+b");
    assert.equal(p.password, "p@%2B");
    assert.equal(p.address, "[2001:db8::1]:65535");
    assert.equal(p.name, "Я+1");
  }
  assert.equal(parse("http://demo@192.0.2.1:80").name, "192.0.2.1:80");
  for (const base of ["TG://socks", "HTTPS://T.ME/socks"]) {
    for (const host of ["2001:db8::1", "%5B2001:db8::1%5D"]) {
      const p = parse(base + "?server=" + host + "&port=1&user=a+b&pass=%2B%26", true);
      assert.equal(p.type, "socks5");
      assert.equal(p.name, "[2001:db8::1]:1");
      assert.equal(p.username, "a b");
      assert.equal(p.password, "+&");
    }
  }
  for (const url of ["https://example.test", "https://example.test:443/sub", "https://example.test:443?q=1"])
    assert.equal(parse(url, true).subUrl, url);
});

test("bad input never falls through to subscriptions or changes fields", async () => {
  const c = ui();
  c.openProxy(-1);
  c.input("socks://demo:fake@example.test:1");
  await c.parse();
  const before = JSON.stringify(c.dialog().draft);
  for (const part of ["x", "x:0", "x:65536", "x:+1", "x:２", "x:1?q", "x:1/path",
    "a b:1", "999.1.1.1:1", "-x:1", "a..b:1", "::1:1", "[bad]:1", "user@@x:1",
    "@x:1", ":p@x:1", "%ff@x:1", "a:%ZZ@x:1", "x:1#%00", "x:1#%C2%85"]) {
    c.input("socks5://" + part);
    assert.equal(c.dialog().parseError, "");
    await c.parse();
    assert.equal(c.dialog().pendingLink, "socks5://" + part);
    assert.equal(c.dialog().parseError, error, part);
    assert.equal(JSON.stringify(c.dialog().draft), before);
  }
  for (const url of ["https://demo:fake@example.test/sub", "https://a@x", "https://t.me/socks?server=x",
    ...["pass=p", "user=", "user=a&user=b", "port=2", "server=y", "user=a&pass=p&pass=q",
      "user=%C0%AF"].map(q => "tg://socks?server=x&port=1&" + q)]) {
    assert.throws(() => c.parseProxyLink(url, true), { message: error });
  }
  await c.commitProxy();
  assert.equal(c.proxies.length + c.calls.length + c.logs.length, 0);
});

test("startup without proxies never reads clipboard or opens a dialog", async () => {
  const c = ui();
  let reads = 0;
  c.navigator.clipboard.readText = async () => {
    reads++;
    return "socks5://demo:fake@example.test:1080#FromClipboard";
  };
  await c.startEmpty();
  await new Promise(setImmediate);
  const started = c.startResult();
  assert.equal(reads, 0);
  assert.equal(started.modal, null);
  assert.equal(started.page, "proxies");
  assert.equal(started.renders, 1);
  assert.equal(started.notified, 1);
});

test("clipboard, type switches, cancellation and credential reset", async () => {
  const c = ui();
  c.navigator.clipboard.readText = async () => "socks://demo:fake@example.test:1";
  await c.pasteProxyLink();
  assert.equal(c.dialog().draft.password, "");
  assert.equal(c.dialog().pendingLink, await c.navigator.clipboard.readText());
  assert.equal(c.calls.length, 0);
  await c.parse();
  assert.equal(c.dialog().draft.password, "fake");
  c.click("ptype", "vless");
  c.input("https://example.test:443");
  assert.equal(c.dialog().draft.type, "vless");
  await c.parse();
  const m = c.dialog();
  assert.equal(m.draft.username + m.draft.password, "");
  c.click("ptype", "socks5");
  c.click("ptype", "http");
  await c.commitProxy();
  assert.equal(c.dialog().kind, "confirm");
  c.click("cancel");
  assert.equal(c.proxies.length, 0);
  assert.equal(c.dialog(), m);
  await c.commitProxy();
  c.dialog().run();
  assert.equal(c.proxies[0].address, "example.test:443");
  assert.ok(c.validProxyName(c.proxies[0].name));
  assert.doesNotMatch(JSON.stringify([c.logs, c.proxies]), /fake|demo|:\/\//);
});

test("stale VLESS and clipboard responses are ignored", async () => {
  const c = ui();
  const clip = Promise.withResolvers(), parse = Promise.withResolvers();
  c.navigator.clipboard.readText = () => clip.promise;
  const old = c.pasteProxyLink();
  c.openProxy(-1);
  c.parseVLESS = () => parse.promise;
  c.input("vless://fake@example.test:443");
  const pending = c.parse();
  c.click("ptype", "http");
  c.input("http://new.test:80");
  await c.parse();
  clip.resolve("socks://old.test:1");
  parse.resolve({address:"old.test:2", vless:{uuid:"fake"}});
  await Promise.all([old, pending]);
  assert.equal(c.dialog().draft.address, "new.test:80");
  assert.equal(c.dialog().draft.vless, undefined);
});

test("subscription routing and invalid clipboard do not disclose input", async () => {
  const c = ui();
  const url = "https://example.test/sub?id=1";
  c.navigator.clipboard.readText = async () => "https://demo:fake@example.test/sub";
  await c.pasteProxyLink();
  assert.equal(c.dialog().parseError, "");
  await c.parse();
  assert.equal(c.dialog().parseError, error);
  assert.equal(c.dialog().pendingLink, await c.navigator.clipboard.readText());
  assert.equal(c.logs.length + c.calls.length, 0);
  const m = c.dialog();
  c.proxyInput({id:"p-name", value:"Manual"});
  c.navigator.clipboard.readText = async () => url;
  assert.match(c.proxiesHTML(), /data-act="paste-vless"/);
  c.click("paste-vless");
  await new Promise(setImmediate);
  assert.equal(c.dialog(), m);
  assert.equal(m.draft.name, "Manual");
  assert.equal(c.dialog().pendingLink, url);
  assert.equal(c.dialog().draft.type, "socks5");
  await c.parse();
  assert.equal(c.dialog().draft.subUrl, url);
  c.dialog().draft.subUrl = "https://demo:fake@example.test:80?q";
  await c.commitProxy();
  assert.equal(c.dialog().subError, error);
  assert.equal(c.calls.length, 0);
});

test("editing, manual entry and probe payload", async () => {
  const c = ui();
  c.proxies.push({type:"socks5", name:"Old", address:"example.test:1"});
  c.openProxy(0);
  c.input("https://demo:fake@example.test:443#Edited");
  await c.parse();
  c.click("probe-draft");
  assert.equal(c.calls.length, 0);
  c.dialog().run();
  assert.equal(c.calls[0][0], "/api/probe");
  assert.equal(c.calls[0][1].proxy.password, "fake");
  assert.doesNotMatch(JSON.stringify(c.calls), /https:|insecure/);
  c.input("socks5://example.test:1#Edited");
  await c.parse();
  c.proxyInput({id:"p-addr", value:"manual.test:80"});
  await c.commitProxy();
  assert.equal(c.proxies.length, 1);
  assert.equal(c.proxies[0].address, "manual.test:80");
  assert.doesNotMatch(JSON.stringify(c.logs), /demo|fake/);
});

test("VLESS keeps the manual name, stale results cannot replace a newer link", async () => {
  const c = ui(), old = Promise.withResolvers();
  c.openProxy(-1);
  c.dialog().draft.name = "Manual";
  c.parseVLESS = link => link.endsWith("1") ? old.promise :
    { name:"New", address:"example.test:2", vless:{uuid:"fake"} };
  c.input("vless://fake@example.test:1");
  const pending = c.parse();
  c.input("vless://fake@example.test:2");
  await c.parse();
  old.reject(new Error("stale"));
  await pending;
  assert.equal(c.dialog().draft.name, "Manual");
  assert.equal(c.dialog().draft.address, "example.test:2");
  assert.equal(c.dialog().parseError, "");
});

test("proxy DNS limits, numeric hosts and authority escapes", () => {
  const { parseProxyLink: parse } = ui();
  const label = "a".repeat(63), max = [label, label, label, "a".repeat(61)].join(".");
  for (const host of [max, max + ".", "xn--e1afmkfd.xn--p1ai", "0.255.0.1"])
    assert.equal(parse("http://" + host + ":80").address, host + ":80");
  for (const host of [max + "a", max + "a.", label + "a.test", "пример.рф", "01.2.3.4", "1.2.3", "123"])
    assert.throws(() => parse("https://" + host + ":443", true), { message: error });
  assert.equal(parse("https://пример.рф/sub", true).type, "sub");
  assert.throws(() => parse("https://demo:p\\q@example.test:1", true), { message: error });
  assert.equal(parse("http://demo:p%5Cq@example.test:1").password, "p\\q");
});

test("whole-link paste replaces VLESS only on success", async () => {
  const c = ui();
  c.proxies.push({type:"vless", link:"vless://old@example.test:1", name:"Old", address:"example.test:1"});
  c.openProxy(0);
  const draft = c.dialog().draft, before = JSON.stringify(draft);
  let prevented = 0;
  const paste = text => c.pasteProxyField({target:{id:"p-link", value:draft.link},
    clipboardData:{getData: () => text}, preventDefault: () => prevented++});
  let attempts = 0;
  c.parseVLESS = async () => { attempts++; throw new Error("invalid"); };
  paste("vless://invalid");
  assert.equal(attempts, 0);
  assert.equal(c.dialog().parseError, "");
  await c.parse();
  assert.equal(attempts, 1);
  assert.equal(c.dialog().parseError, "Ссылка не разобрана");
  assert.equal(c.dialog().pendingLink, "vless://invalid");
  assert.equal(JSON.stringify(draft), before);
  paste("https://demo:fake@example.test/sub");
  assert.equal(c.dialog().parseError, "");
  await c.parse();
  assert.equal(c.dialog().parseError, error);
  assert.equal(JSON.stringify(draft), before);
  paste(" socks://new.test:80 ");
  assert.equal(prevented, 3);
  assert.equal(c.dialog().pendingLink, " socks://new.test:80 ");
  assert.equal(JSON.stringify(draft), before);
  await c.parse();
  assert.equal(draft.address, "new.test:80");
  assert.equal(draft.link, undefined);
});

test("manual subscription edits reject malformed proxy URLs locally", async () => {
  const c = ui(), query = "?server=x&port=1&user=demo&pass=fake";
  c.openProxy(-1);
  c.click("ptype", "sub");
  for (const bad of ["https://t.me/socks/", "https://t.me:443/socks"])
    assert.throws(() => c.parseProxyLink(bad + "?server=x&port=1", true), { message: error });
  for (const prefix of ["https://t.me/socks/", "https://t.me:443/socks", "https://t.me./socks",
    "http://t.me/socks", "https://t.me/%73ocks", "https://demo:fake@example.test/sub",
    "https://demo:fake@example.test:443", "https://example.test\\@x/sub"]) {
    c.proxyInput({id:"p-suburl", value:prefix + query});
    await c.commitProxy();
    assert.equal(c.dialog().subError, error);
    assert.equal(c.dialog().draft.subUrl, prefix + query);
  }
  assert.equal(c.calls.length + c.logs.length, 0);
});

test("unparsed links block save and probe without parsing or changing fields", async () => {
  for (const link of ["http://new.test:80", "vless://fake@new.test:443", "invalid"]) {
    const c = ui();
    c.openProxy(-1);
    c.proxyInput({id:"p-addr", value:"manual.test:80"});
    const before = JSON.stringify(c.dialog().draft);
    let parses = 0;
    const parse = c.parseProxyLink;
    c.parseProxyLink = (...args) => { parses++; return parse(...args); };
    c.input(link);
    assert.equal(c.dialog().parseError, "");
    await c.commitProxy();
    assert.equal(c.dialog().parseError, "Нажмите „Разобрать“");
    c.input(link);
    c.click("probe-draft");
    assert.equal(c.dialog().parseError, "Нажмите „Разобрать“");
    assert.equal(c.dialog().pendingLink, link);
    assert.equal(JSON.stringify(c.dialog().draft), before);
    assert.equal(parses + c.calls.length + c.proxies.length + c.logs.length, 0);
  }
});

test("saved VLESS probes and saves without reparsing", async () => {
  const c = ui();
  c.proxies.push({type:"vless", link:"vless://old@example.test:1", name:"Old",
    address:"example.test:1", vless:{uuid:"fake"}});
  c.openProxy(0);
  c.click("probe-draft");
  await c.commitProxy();
  assert.deepEqual(c.calls.map(([path]) => path), ["/api/probe"]);
  assert.equal(c.proxies[0].vless.uuid, "fake");
});

test("subscription tab rejects direct proxies and accepts a subscription", async () => {
  const c = ui();
  c.openProxy(-1);
  c.click("ptype", "sub");
  for (const value of ["https://example.test:443", "https://t.me/socks?server=x&port=1"]) {
    c.proxyInput({id:"p-suburl", value});
    await c.commitProxy();
    assert.equal(c.dialog().draft.type, "sub");
    assert.equal(c.dialog().subError, error);
    assert.equal(c.calls.length, 0);
  }
  c.proxyInput({id:"p-suburl", value:"https://example.test/sub"});
  await c.commitProxy();
  assert.deepEqual(c.calls.map(([path]) => path), ["/api/subscription"]);
});
