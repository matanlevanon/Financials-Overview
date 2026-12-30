// Just enough DOM to run the dashboard's own page script under node --test.
// It has no layout, so widths and real focus rings are checked in a browser.
import vm from "node:vm";

const VOID = new Set(["area", "br", "col", "hr", "img", "input", "link", "meta", "path", "circle", "rect", "source"]);
const RAW = new Set(["script", "style"]);
const ENT = { amp: "&", lt: "<", gt: ">", quot: '"', nbsp: " " };
const decode = (s) => s.replace(/&#(\d+);/g, (_, n) => String.fromCodePoint(Number(n))).replace(/&(amp|lt|gt|quot|nbsp);/g, (_, k) => ENT[k]);
const encode = (s) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
const camel = (s) => s.replace(/-([a-z])/g, (_, c) => c.toUpperCase());
const kebab = (s) => s.replace(/[A-Z]/g, (c) => "-" + c.toLowerCase());

class Text { constructor(t, doc) { this.data = t; this.ownerDocument = doc; this.parentNode = null; } get textContent() { return this.data; } }

function parseInto(parent, src, doc) {
  const re = /<!--[\s\S]*?-->|<!doctype[^>]*>|<\/([a-zA-Z0-9]+)\s*>|<([a-zA-Z0-9]+)((?:\s+[^\s=>\/]+(?:\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+))?)*)\s*(\/?)>/gi;
  let cur = parent, last = 0, m;
  const text = (s) => { if (s) cur.appendChild(new Text(decode(s), doc)); };
  while ((m = re.exec(src))) {
    text(src.slice(last, m.index)); last = re.lastIndex;
    if (m[1]) {
      const tag = m[1].toUpperCase();
      for (let p = cur; p && p !== parent; p = p.parentNode) if (p.tagName === tag) { cur = p.parentNode; break; }
    } else if (m[2]) {
      const el = new Element(m[2], doc);
      for (const a of m[3].matchAll(/([^\s=]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+)))?/g)) el.setAttribute(a[1], decode(a[2] ?? a[3] ?? a[4] ?? ""));
      cur.appendChild(el);
      const t = m[2].toLowerCase();
      if (RAW.has(t)) {
        const end = src.toLowerCase().indexOf("</" + t, last);
        el.childNodes = [new Text(src.slice(last, end), doc)];
        last = re.lastIndex = src.indexOf(">", end) + 1;
      } else if (!VOID.has(t) && !m[4]) cur = el;
    }
  }
  text(src.slice(last));
}

const PART = /^(?:([a-zA-Z0-9*]+)|#([\w-]+)|\.([\w-]+)|\[([\w-]+)(?:=(?:"([^"]*)"|'([^']*)'|([^\]]*)))?\]|:not\(([^)]*)\)|:(checked|disabled))/;
function matchOne(el, sel) {
  let s = sel;
  while (s) {
    const m = PART.exec(s);
    if (!m) throw new Error("selector not supported: " + sel);
    s = s.slice(m[0].length);
    if (m[1] && m[1] !== "*" && el.tagName !== m[1].toUpperCase()) return false;
    if (m[2] && el.id !== m[2]) return false;
    if (m[3] && !el.classList.contains(m[3])) return false;
    if (m[4]) { const v = el.getAttribute(m[4]); if (v === null) return false; const w = m[5] ?? m[6] ?? m[7]; if (w !== undefined && v !== w) return false; }
    if (m[8] && matchOne(el, m[8])) return false;
    if (m[9] && !el[m[9]]) return false;
  }
  return true;
}
function matchSel(el, sel) {
  return sel.split(",").some((one) => {
    const parts = one.trim().split(/\s+(?![^[]*\])/);
    if (!matchOne(el, parts.pop())) return false;
    let p = el.parentNode;
    while (parts.length) {
      const want = parts.pop();
      while (p && !(p instanceof Element && matchOne(p, want))) p = p.parentNode;
      if (!p) return false;
      p = p.parentNode;
    }
    return true;
  });
}

export class Event {
  constructor(type, init = {}) { Object.assign(this, { bubbles: false, cancelable: true }, init); this.type = type; this.defaultPrevented = false; }
  preventDefault() { this.defaultPrevented = true; }
  stopPropagation() { this.stopped = true; }
}
class Target {
  constructor() { this.listeners = {}; }
  addEventListener(t, fn) { (this.listeners[t] ||= []).push(fn); }
  removeEventListener(t, fn) { this.listeners[t] = (this.listeners[t] || []).filter((f) => f !== fn); }
  fire(ev) {
    ev.currentTarget = this;
    const on = this["on" + ev.type];
    if (typeof on === "function") on.call(this, ev);
    for (const fn of [...(this.listeners[ev.type] || [])]) fn.call(this, ev);
  }
  dispatchEvent(ev) {
    ev.target = this;
    for (let n = this; n && !ev.stopped; n = ev.bubbles ? (n.parentNode || (n === this.ownerDocument ? null : n.up)) : null) n.fire(ev);
    return !ev.defaultPrevented;
  }
}
export class Element extends Target {
  constructor(tag, doc) {
    super();
    this.tagName = tag.toUpperCase(); this.ownerDocument = doc; this.parentNode = null; this.attrs = new Map(); this.childNodes = [];
    const el = this;
    this.classList = {
      list: () => (el.getAttribute("class") || "").split(/\s+/).filter(Boolean),
      contains(c) { return this.list().includes(c); },
      add(c) { if (!this.contains(c)) el.setAttribute("class", [...this.list(), c].join(" ")); },
      remove(c) { el.setAttribute("class", this.list().filter((x) => x !== c).join(" ")); },
      toggle(c, f) { const on = f === undefined ? !this.contains(c) : !!f; on ? this.add(c) : this.remove(c); return on; }
    };
    this.dataset = new Proxy({}, {
      get: (_, k) => el.getAttribute("data-" + kebab(String(k))) ?? undefined,
      has: (_, k) => el.hasAttribute("data-" + kebab(String(k))),
      set: (_, k, v) => { el.setAttribute("data-" + kebab(k), String(v)); return true; },
      deleteProperty: (_, k) => { el.removeAttribute("data-" + kebab(k)); return true; }
    });
    this.style = { setProperty(k, v) { this[k] = v; } };
    this.scrollTop = 0;
  }
  getAttribute(k) { return this.attrs.has(k) ? this.attrs.get(k) : null; }
  setAttribute(k, v) { this.attrs.set(k, String(v)); }
  hasAttribute(k) { return this.attrs.has(k); }
  removeAttribute(k) { this.attrs.delete(k); }
  get id() { return this.getAttribute("id") || ""; }
  set id(v) { this.setAttribute("id", v); }
  get className() { return this.getAttribute("class") || ""; }
  set className(v) { this.setAttribute("class", v); }
  get children() { return this.childNodes.filter((n) => n instanceof Element); }
  get options() { return this.querySelectorAll("option"); }
  get isConnected() { for (let n = this; n; n = n.parentNode) if (n === this.ownerDocument.root) return true; return false; }
  appendChild(n) { if (n.parentNode) n.remove?.(); n.parentNode = this; this.childNodes.push(n); this.ownerDocument.touched(this); return n; }
  append(...ns) { for (const n of ns) this.appendChild(typeof n === "string" ? new Text(n, this.ownerDocument) : n); }
  remove() { const p = this.parentNode; if (p) { p.childNodes = p.childNodes.filter((n) => n !== this); this.parentNode = null; } }
  contains(n) { for (; n; n = n.parentNode) if (n === this) return true; return false; }
  get textContent() { return this.childNodes.map((n) => n.textContent).join(""); }
  set textContent(v) { this.childNodes = []; if (String(v ?? "") !== "") this.appendChild(new Text(String(v), this.ownerDocument)); else this.ownerDocument.touched(this); }
  get innerHTML() { return this.childNodes.map((n) => (n instanceof Text ? encode(n.data) : n.outerHTML)).join(""); }
  set innerHTML(v) { for (const c of this.childNodes) c.parentNode = null; this.childNodes = []; parseInto(this, String(v), this.ownerDocument); }
  get outerHTML() { const t = this.tagName.toLowerCase(); return `<${t}${[...this.attrs].map(([k, v]) => ` ${k}="${encode(v).replace(/"/g, "&quot;")}"`).join("")}>` + (VOID.has(t) ? "" : this.innerHTML + `</${t}>`); }
  insertAdjacentHTML(pos, h) {
    const tmp = new Element("div", this.ownerDocument); parseInto(tmp, h, this.ownerDocument);
    const at = { afterend: [this.parentNode, 1], beforebegin: [this.parentNode, 0] }[pos];
    const kids = tmp.childNodes;
    if (at) { const i = at[0].childNodes.indexOf(this) + at[1]; at[0].childNodes.splice(i, 0, ...kids); kids.forEach((k) => (k.parentNode = at[0])); }
    else kids.forEach((k) => this.appendChild(k));
  }
  querySelectorAll(sel) { const out = []; const walk = (n) => { for (const c of n.children) { if (matchSel(c, sel)) out.push(c); walk(c); } }; walk(this); return out; }
  querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
  matches(sel) { return matchSel(this, sel); }
  closest(sel) { for (let n = this; n instanceof Element; n = n.parentNode) if (matchSel(n, sel)) return n; return null; }
  get type() { return (this.getAttribute("type") || (this.tagName === "INPUT" ? "text" : "")).toLowerCase(); }
  get value() {
    if (this._v !== undefined) return this._v;
    if (this.tagName === "SELECT") { const o = this.options; const s = o.find((x) => x.hasAttribute("selected")) || o[0]; return s ? s.value : ""; }
    if (this.tagName === "OPTION" && !this.hasAttribute("value")) return this.textContent;
    return this.getAttribute("value") || "";
  }
  set value(v) { this._v = String(v); }
  get checked() { return this._c ?? this.hasAttribute("checked"); }
  set checked(v) { this._c = !!v; }
  click() { if (!this.disabled) this.dispatchEvent(new Event("click", { bubbles: true })); }
  focus() { this.ownerDocument.activeElement = this; }
  blur() { this.ownerDocument.activeElement = this.ownerDocument.body; }
  select() {} scrollIntoView() { this.ownerDocument.scrolledTo = this; }
  showPopover() { this.popoverOpen = true; const f = this.querySelector("[autofocus]"); if (f) f.focus(); }
  hidePopover() { this.popoverOpen = false; }
  getBoundingClientRect() { return { left: 0, right: 100, top: 0, bottom: 20, width: 100, height: 20 }; }
  get offsetHeight() { return 0; } get offsetWidth() { return 0; }
  showModal() { if (this.open) throw new Error("already open"); this.open = true; const f = this.querySelector("[autofocus]"); if (f) f.focus(); }
  close() { if (!this.open) return; this.open = false; this.dispatchEvent(new Event("close")); }
}
for (const p of ["hidden", "disabled", "open"]) Object.defineProperty(Element.prototype, p, {
  get() { return this.hasAttribute(p); }, set(v) { v ? this.setAttribute(p, "") : this.removeAttribute(p); } });

class Document extends Target {
  constructor(html) {
    super(); this.observers = []; this.ownerDocument = this;
    this.root = new Element("root", this); parseInto(this.root, html, this);
    this.root.up = this; this.documentElement = this.root.querySelector("html"); this.body = this.root.querySelector("body"); this.activeElement = this.body;
  }
  touched(el) { for (const o of this.observers || []) if (o.el === el || o.el.contains(el)) queueMicrotask(o.fn); }
  getElementById(id) { return this.root.querySelector("#" + id); }
  querySelector(s) { return this.root.querySelector(s); }
  querySelectorAll(s) { return this.root.querySelectorAll(s); }
  createElement(t) { return new Element(t, this); }
}

// Loads a page and runs its inline scripts. eval(code) reads the script's own names.
export function openPage(html, { now, hash = "", fetch = async () => { throw new Error("no network"); }, storage = {}, globals = {} } = {}) {
  const document = new Document(html);
  const pinned = now;
  class PageDate extends Date {
    constructor(...a) { a.length ? super(...a) : super(pinned ?? Date.now()); }
    static now() { return pinned ?? Date.now(); }
  }
  const calls = [], win = new Target();
  const ctx = {
    document, console, innerWidth: 1440, innerHeight: 900, URLSearchParams, queueMicrotask, Date: PageDate, Event,
    setTimeout: (f, ms) => { const t = setTimeout(f, ms); t.unref?.(); return t; }, clearTimeout,
    localStorage: { getItem: (k) => storage[k] ?? null, setItem: (k, v) => { storage[k] = String(v); } },
    location: { hash, reloads: 0, reload() { this.reloads++; } },
    history: { replaceState(_, __, h) { ctx.location.hash = h; } },
    matchMedia: () => ({ matches: false, addEventListener() {} }),
    MutationObserver: class { constructor(fn) { this.fn = fn; } observe(el) { document.observers.push({ el, fn: this.fn }); } },
    fetch: async (url, init = {}) => { calls.push({ url: String(url), method: init.method || "GET", body: init.body }); return fetch(String(url), init); },
    addEventListener: win.addEventListener.bind(win), ...globals
  };
  ctx.window = ctx;
  vm.createContext(ctx);
  for (const s of document.querySelectorAll("script")) {
    if (s.hasAttribute("src") || s.getAttribute("type") === "application/json") continue;
    vm.runInContext(s.textContent, ctx);
  }
  const $ = (id) => document.getElementById(id);
  return {
    document, $, calls, ctx, location: ctx.location, eval: (code) => vm.runInContext(code, ctx),
    key: (key, el = document.activeElement) => el.dispatchEvent(new Event("keydown", { key, bubbles: true })),
    input(el, v) { if (typeof v === "boolean") el.checked = v; else el.value = v; for (const t of ["input", "change"]) el.dispatchEvent(new Event(t, { bubbles: true })); }
  };
}
export const tick = (ms = 0) => new Promise((r) => setTimeout(r, ms));
