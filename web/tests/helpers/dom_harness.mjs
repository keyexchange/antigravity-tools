// SPDX-License-Identifier: Apache-2.0
// Author: Professor Ash (ash@keyexchange.org)
// Lightweight browser-API test harness for node:test (DOM, SVG, 2D Canvas,
// ResizeObserver, matchMedia, rAF, fetch, EventSource, localStorage, Audio, Notification).

export class FakeEvent {
  constructor(type, init = {}) {
    this.type = type;
    this.bubbles = Boolean(init.bubbles);
    this.defaultPrevented = false;
    this.propagationStopped = false;
    this.immediatePropagationStopped = false;
    this.target = null;
    this.currentTarget = null;
    Object.assign(this, init);
  }
  preventDefault() {
    this.defaultPrevented = true;
  }
  stopPropagation() {
    this.propagationStopped = true;
  }
  stopImmediatePropagation() {
    this.immediatePropagationStopped = true;
    this.propagationStopped = true;
  }
}

class FakeStyle {
  constructor() {
    this._map = new Map();
  }
  setProperty(k, v) {
    this._map.set(k, String(v));
  }
  getPropertyValue(k) {
    return this._map.get(k) ?? "";
  }
  removeProperty(k) {
    this._map.delete(k);
  }
}

class FakeClassList {
  constructor(el) {
    this._el = el;
  }
  _tokens() {
    return this._el.className ? this._el.className.split(/\s+/).filter(Boolean) : [];
  }
  _write(tokens) {
    this._el.className = Array.from(new Set(tokens)).join(" ");
  }
  contains(cls) {
    return this._tokens().includes(cls);
  }
  add(...names) {
    this._write([...this._tokens(), ...names]);
  }
  remove(...names) {
    this._write(this._tokens().filter((t) => !names.includes(t)));
  }
  toggle(cls, force) {
    const has = this.contains(cls);
    const shouldHave = force === undefined ? !has : Boolean(force);
    if (shouldHave) this.add(cls);
    else this.remove(cls);
    return shouldHave;
  }
}

export class FakeCanvasContext2D {
  constructor() {
    this.ops = [];
    this.fillStyle = "";
    this.strokeStyle = "";
    this.lineWidth = 1;
    this.lineCap = "butt";
    this.lineJoin = "miter";
    this.font = "";
    this.textAlign = "left";
    this.textBaseline = "alphabetic";
    this.texts = [];
  }
  _rec(name, ...args) {
    this.ops.push([name, ...args]);
  }
  setTransform(...a) { this._rec("setTransform", ...a); }
  clearRect(...a) { this._rec("clearRect", ...a); }
  save() { this._rec("save"); }
  restore() { this._rec("restore"); }
  translate(...a) { this._rec("translate", ...a); }
  rotate(...a) { this._rec("rotate", ...a); }
  beginPath() { this._rec("beginPath"); }
  closePath() { this._rec("closePath"); }
  moveTo(...a) { this._rec("moveTo", ...a); }
  lineTo(...a) { this._rec("lineTo", ...a); }
  bezierCurveTo(...a) { this._rec("bezierCurveTo", ...a); }
  arc(...a) { this._rec("arc", ...a); }
  stroke() { this._rec("stroke"); }
  fill() { this._rec("fill"); }
  fillRect(...a) { this._rec("fillRect", ...a); }
  strokeRect(...a) { this._rec("strokeRect", ...a); }
  setLineDash(...a) { this._rec("setLineDash", ...a); }
  fillText(text, x, y) {
    this.texts.push(String(text));
    this._rec("fillText", text, x, y);
  }
  measureText(text) {
    return { width: String(text).length * 6.5 };
  }
  createLinearGradient(...a) {
    this._rec("createLinearGradient", ...a);
    return { addColorStop() {} };
  }
}

class FakeTextNode {
  constructor(text) {
    this.nodeType = 3;
    this.textContent = String(text);
    this.parentNode = null;
  }
  remove() {
    this.parentNode?.removeChild(this);
  }
}

function matchesSimple(el, sel) {
  if (el.nodeType !== 1) return false;
  let rest = sel.trim();
  if (!rest) return false;
  // Extract :not(...)
  const nots = [];
  rest = rest.replace(/:not\(([^)]+)\)/g, (_m, inner) => {
    nots.push(inner);
    return "";
  });
  for (const n of nots) {
    if (matchesSimple(el, n)) return false;
  }
  // Extract [attr] / [attr="val"]
  const attrs = [];
  rest = rest.replace(/\[([^\]=]+)(?:=(?:"([^"]*)"|'([^']*)'|([^\]]*)))?\]/g, (_m, k, v1, v2, v3) => {
    attrs.push([k.trim(), v1 ?? v2 ?? v3]);
    return "";
  });
  for (const [k, v] of attrs) {
    if (k === "disabled" && v === undefined) {
      if (!el.disabled && !el.hasAttribute("disabled")) return false;
      continue;
    }
    if (!el.hasAttribute(k)) return false;
    if (v !== undefined && el.getAttribute(k) !== v) return false;
  }
  // Extract #id
  const ids = [];
  rest = rest.replace(/#([A-Za-z0-9_-]+)/g, (_m, id) => {
    ids.push(id);
    return "";
  });
  for (const id of ids) {
    if (el.id !== id) return false;
  }
  // Extract .class
  const classes = [];
  rest = rest.replace(/\.([A-Za-z0-9_-]+)/g, (_m, c) => {
    classes.push(c);
    return "";
  });
  for (const c of classes) {
    if (!el.classList.contains(c)) return false;
  }
  rest = rest.trim();
  if (rest && rest !== "*") {
    if (el.tagName.toLowerCase() !== rest.toLowerCase()) return false;
  }
  return true;
}

function splitOutsideBrackets(str, sep) {
  const out = [];
  let cur = "";
  let depth = 0;
  let quote = "";
  for (let i = 0; i < str.length; i += 1) {
    const ch = str[i];
    if (quote) {
      cur += ch;
      if (ch === quote) quote = "";
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      cur += ch;
      continue;
    }
    if (ch === "[" || ch === "(") depth += 1;
    else if (ch === "]" || ch === ")") depth = Math.max(0, depth - 1);
    if (depth === 0 && (sep === "ws" ? /\s/.test(ch) : ch === sep)) {
      if (cur.trim()) out.push(cur.trim());
      cur = "";
    } else {
      cur += ch;
    }
  }
  if (cur.trim()) out.push(cur.trim());
  return out;
}

function matchesSelector(el, selector) {
  const parts = splitOutsideBrackets(selector, ",");
  for (const raw of parts) {
    const chain = splitOutsideBrackets(raw, "ws");
    if (chain.length === 0) continue;
    if (!matchesSimple(el, chain[chain.length - 1])) continue;
    let cur = el.parentNode;
    let ok = true;
    for (let i = chain.length - 2; i >= 0; i -= 1) {
      let found = false;
      while (cur && cur.nodeType === 1) {
        if (matchesSimple(cur, chain[i])) {
          found = true;
          cur = cur.parentNode;
          break;
        }
        cur = cur.parentNode;
      }
      if (!found) {
        ok = false;
        break;
      }
    }
    if (ok) return true;
  }
  return false;
}

export class FakeElement {
  constructor(tag, doc, ns = null) {
    this.nodeType = 1;
    this.tagName = ns ? tag : String(tag).toUpperCase();
    this.namespaceURI = ns;
    this.ownerDocument = doc;
    this.parentNode = null;
    this.childNodes = [];
    this._attrs = new Map();
    this._listeners = new Map();
    this.style = new FakeStyle();
    this.className = "";
    this.classList = new FakeClassList(this);
    this.id = "";
    this.title = "";
    this.value = "";
    this.checked = false;
    this.selected = false;
    this.readOnly = false;
    this.open = false;
    this.selectionStart = null;
    this.selectionEnd = null;
    this._disabled = false;
    this.isContentEditable = false;
    this.width = 0;
    this.height = 0;
    this.clientWidth = 480;
    this.clientHeight = 220;
    this._rect = null;
    this._ctx = null;
    this._nullCtx = false;
  }

  get isConnected() {
    let cur = this;
    const root = this.ownerDocument?.documentElement;
    while (cur) {
      if (cur === root) return true;
      cur = cur.parentNode;
    }
    return false;
  }

  setSelectionRange(start, end) {
    this.selectionStart = start;
    this.selectionEnd = end;
  }

  get disabled() {
    return this._disabled;
  }
  set disabled(v) {
    this._disabled = Boolean(v);
    if (this._disabled) this._attrs.set("disabled", "");
    else this._attrs.delete("disabled");
  }

  get children() {
    return this.childNodes.filter((n) => n.nodeType === 1);
  }
  get firstElementChild() {
    return this.children[0] ?? null;
  }
  get lastElementChild() {
    const ch = this.children;
    return ch[ch.length - 1] ?? null;
  }

  get textContent() {
    return this.childNodes.map((n) => n.textContent).join("");
  }
  set textContent(val) {
    this.childNodes = [];
    if (val !== "" && val !== null && val !== undefined) {
      const t = new FakeTextNode(String(val));
      t.parentNode = this;
      this.childNodes.push(t);
    }
  }

  appendChild(node) {
    if (node.parentNode) node.parentNode.removeChild(node);
    node.parentNode = this;
    this.childNodes.push(node);
    return node;
  }
  removeChild(node) {
    const idx = this.childNodes.indexOf(node);
    if (idx >= 0) {
      this.childNodes.splice(idx, 1);
      node.parentNode = null;
    }
    return node;
  }
  remove() {
    this.parentNode?.removeChild(this);
  }
  replaceChildren(...nodes) {
    for (const n of this.childNodes) n.parentNode = null;
    this.childNodes = [];
    for (const n of nodes) {
      this.appendChild(typeof n === "string" ? new FakeTextNode(n) : n);
    }
  }
  contains(other) {
    let cur = other;
    while (cur) {
      if (cur === this) return true;
      cur = cur.parentNode;
    }
    return false;
  }

  setAttribute(k, v) {
    const key = String(k);
    const val = String(v);
    this._attrs.set(key, val);
    if (key === "id") this.id = val;
    if (key === "class") this.className = val;
    if (key === "title") this.title = val;
    if (key === "disabled") this._disabled = true;
    if (key === "readonly") this.readOnly = true;
    if (key === "open") this.open = true;
    if (key === "value" && this.tagName === "OPTION") this.value = val;
  }
  getAttribute(k) {
    return this._attrs.has(k) ? this._attrs.get(k) : null;
  }
  hasAttribute(k) {
    return this._attrs.has(k);
  }
  removeAttribute(k) {
    this._attrs.delete(k);
    if (k === "disabled") this._disabled = false;
    if (k === "readonly") this.readOnly = false;
    if (k === "open") this.open = false;
  }

  addEventListener(type, fn) {
    const list = this._listeners.get(type) ?? [];
    list.push(fn);
    this._listeners.set(type, list);
  }
  removeEventListener(type, fn) {
    const list = this._listeners.get(type);
    if (!list) return;
    const idx = list.indexOf(fn);
    if (idx >= 0) list.splice(idx, 1);
  }
  dispatchEvent(ev) {
    if (!ev.target) ev.target = this;
    ev.currentTarget = this;
    const list = [...(this._listeners.get(ev.type) ?? [])];
    for (const fn of list) {
      if (ev.immediatePropagationStopped) break;
      fn(ev);
    }
    if (ev.bubbles && !ev.propagationStopped && this.parentNode?.dispatchEvent) {
      this.parentNode.dispatchEvent(ev);
    }
    return !ev.defaultPrevented;
  }

  click() {
    if (this.disabled) return;
    this.dispatchEvent(new FakeEvent("click", { bubbles: true }));
  }
  focus() {
    if (this.ownerDocument) this.ownerDocument.activeElement = this;
  }
  blur() {
    if (this.ownerDocument?.activeElement === this) {
      this.ownerDocument.activeElement = this.ownerDocument.body;
    }
  }

  getBoundingClientRect() {
    if (this._rect) return this._rect;
    const w = this.ownerDocument?._defaultRect?.width ?? this.clientWidth;
    const h = this.ownerDocument?._defaultRect?.height ?? this.clientHeight;
    return { left: 0, top: 0, width: w, height: h, right: w, bottom: h };
  }

  getContext(kind) {
    if (kind !== "2d" || this._nullCtx || this.ownerDocument?._nullCanvasCtx) return null;
    if (!this._ctx) this._ctx = new FakeCanvasContext2D();
    return this._ctx;
  }

  querySelectorAll(selector) {
    const out = [];
    const walk = (node) => {
      for (const ch of node.children ?? []) {
        if (matchesSelector(ch, selector)) out.push(ch);
        walk(ch);
      }
    };
    walk(this);
    return out;
  }
  querySelector(selector) {
    return this.querySelectorAll(selector)[0] ?? null;
  }
}

export class FakeDocument {
  constructor() {
    this.documentElement = new FakeElement("html", this);
    this.head = new FakeElement("head", this);
    this.body = new FakeElement("body", this);
    this.documentElement.appendChild(this.head);
    this.documentElement.appendChild(this.body);
    this.activeElement = this.body;
    this.hidden = false;
    this._listeners = new Map();
    this._defaultRect = { width: 480, height: 220 };
    this._nullCanvasCtx = false;
  }
  createElement(tag) {
    return new FakeElement(tag, this);
  }
  createElementNS(ns, tag) {
    return new FakeElement(tag, this, ns);
  }
  createTextNode(text) {
    return new FakeTextNode(text);
  }
  getElementById(id) {
    return this.documentElement.querySelector(`#${id}`);
  }
  querySelector(sel) {
    return this.documentElement.querySelector(sel);
  }
  querySelectorAll(sel) {
    return this.documentElement.querySelectorAll(sel);
  }
  addEventListener(type, fn) {
    const list = this._listeners.get(type) ?? [];
    list.push(fn);
    this._listeners.set(type, list);
  }
  removeEventListener(type, fn) {
    const list = this._listeners.get(type);
    if (!list) return;
    const idx = list.indexOf(fn);
    if (idx >= 0) list.splice(idx, 1);
  }
  dispatchEvent(ev) {
    if (!ev.target) ev.target = this.body;
    const list = [...(this._listeners.get(ev.type) ?? [])];
    for (const fn of list) {
      if (ev.immediatePropagationStopped) break;
      fn(ev);
    }
    return !ev.defaultPrevented;
  }
}

export class FakeStorage {
  constructor() {
    this._map = new Map();
    this.throwOnGet = false;
    this.throwOnSet = false;
  }
  getItem(k) {
    if (this.throwOnGet) throw new Error("storage blocked");
    return this._map.has(k) ? this._map.get(k) : null;
  }
  setItem(k, v) {
    if (this.throwOnSet) throw new Error("quota exceeded");
    this._map.set(k, String(v));
  }
  removeItem(k) {
    this._map.delete(k);
  }
  clear() {
    this._map.clear();
  }
}

export function jsonResponse(body, status = 200, headers = {}) {
  const hMap = new Map(Object.entries(headers).map(([k, v]) => [k.toLowerCase(), String(v)]));
  return {
    ok: status >= 200 && status < 300,
    status,
    headers: { get: (k) => hMap.get(k.toLowerCase()) ?? null },
    async json() { return body; },
    async text() { return typeof body === "string" ? body : JSON.stringify(body); },
  };
}

export function textResponse(body, status = 200, headers = {}) {
  const hMap = new Map(Object.entries(headers).map(([k, v]) => [k.toLowerCase(), String(v)]));
  return {
    ok: status >= 200 && status < 300,
    status,
    headers: { get: (k) => hMap.get(k.toLowerCase()) ?? null },
    async json() { throw new SyntaxError("not json"); },
    async text() { return body; },
  };
}

export function findByText(root, text, tag = null) {
  const all = root.querySelectorAll(tag ?? "*");
  return all.find((n) => n.textContent.trim() === text) ?? null;
}

export function findByTextContains(root, needle, tag = "button") {
  return root.querySelectorAll(tag).find((n) => n.textContent.includes(needle)) ?? null;
}

export async function flush(turns = 4) {
  for (let i = 0; i < turns; i += 1) {
    await new Promise((r) => setImmediate(r));
  }
}

export function installHarness(opts = {}) {
  const doc = new FakeDocument();
  const appRoot = doc.createElement("div");
  appRoot.id = "app";
  doc.body.appendChild(appRoot);

  const storage = new FakeStorage();
  const eventSources = [];
  const resizeObservers = [];
  const requests = [];
  const notifications = [];
  const audioCalls = [];
  const clipboard = {
    text: null,
    shouldFail: false,
    async writeText(t) {
      if (this.shouldFail) throw new Error("denied");
      this.text = t;
    },
  };
  const downloads = [];
  const revokedUrls = [];
  const mediaState = new Map();
  const mediaListeners = new Map();
  const winListeners = new Map();
  const rafQueue = new Map();
  let rafSeq = 1;
  let reloadCount = 0;
  let cssVars = new Map(Object.entries(opts.cssVars ?? {}));

  class FakeEventSource {
    constructor(url, init) {
      this.url = url;
      this.withCredentials = Boolean(init?.withCredentials);
      this.closed = false;
      this.onopen = null;
      this.onerror = null;
      this._listeners = new Map();
      eventSources.push(this);
    }
    addEventListener(type, fn) {
      const list = this._listeners.get(type) ?? [];
      list.push(fn);
      this._listeners.set(type, list);
    }
    emitOpen() {
      this.onopen?.(new FakeEvent("open"));
    }
    emit(type, data) {
      const raw = typeof data === "string" ? data : JSON.stringify(data);
      for (const fn of this._listeners.get(type) ?? []) {
        fn({ type, data: raw });
      }
    }
    emitError() {
      this.onerror?.(new FakeEvent("error"));
    }
    close() {
      this.closed = true;
    }
  }

  class FakeResizeObserver {
    constructor(cb) {
      this.cb = cb;
      this.targets = [];
      this.disconnected = false;
      resizeObservers.push(this);
    }
    observe(t) { this.targets.push(t); }
    disconnect() { this.disconnected = true; }
    trigger() { if (!this.disconnected) this.cb([]); }
  }

  class FakeAudioContext {
    constructor() {
      this.currentTime = 0;
      this.destination = {};
      this.closed = false;
      audioCalls.push(this);
    }
    createOscillator() {
      return {
        type: "sine",
        frequency: { setValueAtTime() {}, exponentialRampToValueAtTime() {} },
        connect() {},
        start() {},
        stop() {},
      };
    }
    createGain() {
      return {
        gain: { setValueAtTime() {}, exponentialRampToValueAtTime() {} },
        connect() {},
      };
    }
    async close() { this.closed = true; }
  }

  class FakeNotification {
    static permission = "default";
    static nextPermission = "granted";
    static throwOnRequest = false;
    static throwOnCreate = false;
    static async requestPermission() {
      if (FakeNotification.throwOnRequest) throw new Error("blocked");
      FakeNotification.permission = FakeNotification.nextPermission;
      return FakeNotification.permission;
    }
    constructor(title, init) {
      if (FakeNotification.throwOnCreate) throw new Error("blocked");
      notifications.push({ title, ...init });
    }
  }

  const location = {
    origin: "http://127.0.0.1:8765",
    hash: opts.hash ?? "",
    reload() { reloadCount += 1; },
  };

  const matchMedia = (query) => ({
    media: query,
    get matches() { return Boolean(mediaState.get(query)); },
    addEventListener(type, fn) {
      if (type !== "change") return;
      const list = mediaListeners.get(query) ?? [];
      list.push(fn);
      mediaListeners.set(query, list);
    },
    removeEventListener(type, fn) {
      if (type !== "change") return;
      const list = mediaListeners.get(query) ?? [];
      const idx = list.indexOf(fn);
      if (idx >= 0) list.splice(idx, 1);
    },
  });

  const fakeWindow = {
    devicePixelRatio: 2,
    location,
    matchMedia,
    addEventListener(type, fn) {
      const list = winListeners.get(type) ?? [];
      list.push(fn);
      winListeners.set(type, list);
    },
    removeEventListener(type, fn) {
      const list = winListeners.get(type) ?? [];
      const idx = list.indexOf(fn);
      if (idx >= 0) list.splice(idx, 1);
    },
    dispatchEvent(ev) {
      for (const fn of [...(winListeners.get(ev.type) ?? [])]) fn(ev);
    },
  };

  let fetchHandler = opts.fetchHandler ?? (async () => jsonResponse({}));
  const fakeFetch = async (url, init = {}) => {
    const req = { url: String(url), method: init.method ?? "GET", headers: init.headers ?? {}, body: init.body };
    requests.push(req);
    return fetchHandler(req);
  };

  const orig = {
    document: globalThis.document,
    window: globalThis.window,
    localStorageDesc: Object.getOwnPropertyDescriptor(globalThis, "localStorage"),
    EventSource: globalThis.EventSource,
    ResizeObserver: globalThis.ResizeObserver,
    AudioContext: globalThis.AudioContext,
    Notification: globalThis.Notification,
    matchMedia: globalThis.matchMedia,
    getComputedStyle: globalThis.getComputedStyle,
    requestAnimationFrame: globalThis.requestAnimationFrame,
    cancelAnimationFrame: globalThis.cancelAnimationFrame,
    fetch: globalThis.fetch,
    navigatorDesc: Object.getOwnPropertyDescriptor(globalThis, "navigator"),
    createObjectURL: URL.createObjectURL,
    revokeObjectURL: URL.revokeObjectURL,
  };

  globalThis.document = doc;
  globalThis.window = fakeWindow;
  Object.defineProperty(globalThis, "localStorage", {
    value: storage,
    configurable: true,
    writable: true,
  });
  globalThis.EventSource = FakeEventSource;
  globalThis.ResizeObserver = FakeResizeObserver;
  globalThis.AudioContext = FakeAudioContext;
  globalThis.Notification = FakeNotification;
  globalThis.matchMedia = matchMedia;
  globalThis.getComputedStyle = () => ({ getPropertyValue: (k) => cssVars.get(k) ?? "" });
  globalThis.requestAnimationFrame = (cb) => {
    const id = rafSeq++;
    rafQueue.set(id, cb);
    return id;
  };
  globalThis.cancelAnimationFrame = (id) => {
    rafQueue.delete(id);
  };
  globalThis.fetch = fakeFetch;
  Object.defineProperty(globalThis, "navigator", {
    value: { clipboard },
    configurable: true,
    writable: true,
  });
  URL.createObjectURL = (blob) => {
    const u = `blob:test-${downloads.length + 1}`;
    downloads.push({ url: u, blob });
    return u;
  };
  URL.revokeObjectURL = (u) => {
    revokedUrls.push(u);
  };

  return {
    doc,
    appRoot,
    storage,
    eventSources,
    resizeObservers,
    requests,
    notifications,
    audioCalls,
    clipboard,
    downloads,
    revokedUrls,
    location,
    window: fakeWindow,
    FakeNotification,
    setFetch(fn) { fetchHandler = fn; },
    setCssVars(map) { cssVars = new Map(Object.entries(map)); },
    setMedia(query, matches) {
      mediaState.set(query, matches);
      for (const fn of [...(mediaListeners.get(query) ?? [])]) fn({ matches, media: query });
    },
    flushRaf(ts = 1000) {
      const entries = Array.from(rafQueue.entries());
      rafQueue.clear();
      for (const [, cb] of entries) cb(ts);
    },
    getReloadCount: () => reloadCount,
    restore() {
      const setOrDel = (k, v) => {
        if (v === undefined) delete globalThis[k];
        else globalThis[k] = v;
      };
      setOrDel("document", orig.document);
      setOrDel("window", orig.window);
      if (orig.localStorageDesc) Object.defineProperty(globalThis, "localStorage", orig.localStorageDesc);
      else delete globalThis.localStorage;
      setOrDel("EventSource", orig.EventSource);
      setOrDel("ResizeObserver", orig.ResizeObserver);
      setOrDel("AudioContext", orig.AudioContext);
      setOrDel("Notification", orig.Notification);
      setOrDel("matchMedia", orig.matchMedia);
      setOrDel("getComputedStyle", orig.getComputedStyle);
      setOrDel("requestAnimationFrame", orig.requestAnimationFrame);
      setOrDel("cancelAnimationFrame", orig.cancelAnimationFrame);
      setOrDel("fetch", orig.fetch);
      if (orig.navigatorDesc) Object.defineProperty(globalThis, "navigator", orig.navigatorDesc);
      URL.createObjectURL = orig.createObjectURL;
      URL.revokeObjectURL = orig.revokeObjectURL;
    },
  };
}
