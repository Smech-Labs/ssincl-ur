// The slice of the DOM bundle.js uses, enough to render every view in
// node. Not a browser: no layout, no CSS, events only by dispatchEvent.

class Node {
  constructor(doc) {
    this.ownerDocument = doc;
    this.parentNode = null;
    this.childNodes = [];
    this.listeners = new Map();
  }
  get firstChild() { return this.childNodes[0] || null; }
  get lastChild() { return this.childNodes[this.childNodes.length - 1] || null; }
  get children() { return this.childNodes.filter((n) => n.nodeType === 1); }
  get firstElementChild() { return this.children[0] || null; }
  get nextSibling() { return this.sibling(1); }
  get previousSibling() { return this.sibling(-1); }
  get parentElement() { return this.parentNode && this.parentNode.nodeType === 1 ? this.parentNode : null; }
  sibling(d) {
    if (!this.parentNode) return null;
    const kids = this.parentNode.childNodes;
    return kids[kids.indexOf(this) + d] || null;
  }
  get isConnected() {
    let n = this;
    while (n.parentNode) n = n.parentNode;
    return n === this.ownerDocument;
  }
  get textContent() { return this.childNodes.map((c) => c.textContent).join(""); }
  set textContent(v) {
    for (const c of this.childNodes) c.parentNode = null;
    this.childNodes = [];
    if (v != null && v !== "") this.appendChild(this.ownerDocument.createTextNode(String(v)));
  }
  appendChild(n) { return this.insertBefore(n, null); }
  append(...ns) { for (const n of ns) this.appendChild(typeof n === "string" ? this.ownerDocument.createTextNode(n) : n); }
  insertBefore(n, ref) {
    if (n.nodeType === 11) {
      for (const c of [...n.childNodes]) this.insertBefore(c, ref);
      return n;
    }
    if (n.parentNode) n.parentNode.removeChild(n);
    const at = ref ? this.childNodes.indexOf(ref) : -1;
    if (at < 0) this.childNodes.push(n);
    else this.childNodes.splice(at, 0, n);
    n.parentNode = this;
    return n;
  }
  removeChild(n) {
    const at = this.childNodes.indexOf(n);
    if (at < 0) throw new Error("removeChild: not a child");
    this.childNodes.splice(at, 1);
    n.parentNode = null;
    return n;
  }
  remove() { if (this.parentNode) this.parentNode.removeChild(this); }
  replaceWith(n) {
    if (!this.parentNode) return;
    const p = this.parentNode;
    p.insertBefore(n, this);
    p.removeChild(this);
  }
  before(n) { if (this.parentNode) this.parentNode.insertBefore(n, this); }
  replaceChildren(...ns) { this.textContent = ""; this.append(...ns); }
  contains(n) {
    for (; n; n = n.parentNode) if (n === this) return true;
    return false;
  }
  addEventListener(type, fn) {
    if (!this.listeners.has(type)) this.listeners.set(type, []);
    this.listeners.get(type).push(fn);
  }
  removeEventListener(type, fn) {
    const l = this.listeners.get(type);
    if (l) this.listeners.set(type, l.filter((f) => f !== fn));
  }
  dispatchEvent(ev) {
    ev.target = ev.target || this;
    for (let n = this; n; n = n.parentNode) {
      ev.currentTarget = n;
      for (const fn of [...(n.listeners.get(ev.type) || [])]) fn(ev);
      if (!ev.bubbles) break;
    }
    return !ev.defaultPrevented;
  }
  querySelectorAll(sel) {
    const groups = parseSelector(sel);
    const out = [];
    const walk = (n) => {
      for (const c of n.children) {
        if (groups.some((g) => matchChain(c, g, this))) out.push(c);
        walk(c);
      }
    };
    walk(this);
    return out;
  }
  querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
}

class Text extends Node {
  constructor(doc, data) {
    super(doc);
    this.nodeType = 3;
    this.data = data;
  }
  get textContent() { return this.data; }
  set textContent(v) { this.data = String(v); }
}

class Fragment extends Node {
  constructor(doc) {
    super(doc);
    this.nodeType = 11;
  }
}

class Element extends Node {
  constructor(doc, tag) {
    super(doc);
    this.nodeType = 1;
    this.tagName = tag.toUpperCase();
    this.attrs = new Map();
    this.style = { setProperty() {}, removeProperty() {} };
    if (tag === "input" || tag === "textarea") this.value = "";
    const el = this;
    this.classList = {
      list: () => (el.attrs.get("class") || "").split(/\s+/).filter(Boolean),
      contains: (c) => el.classList.list().includes(c),
      add: (...cs) => el.setAttribute("class", [...new Set([...el.classList.list(), ...cs])].join(" ")),
      remove: (...cs) => el.setAttribute("class", el.classList.list().filter((x) => !cs.includes(x)).join(" ")),
      toggle: (c, on) => {
        const want = on === undefined ? !el.classList.contains(c) : !!on;
        if (want) el.classList.add(c);
        else el.classList.remove(c);
        return want;
      },
    };
    this.dataset = new Proxy({}, {
      get: (_t, k) => el.getAttribute(`data-${String(k).replace(/[A-Z]/g, (m) => `-${m.toLowerCase()}`)}`) ?? undefined,
      set: (_t, k, v) => {
        el.setAttribute(`data-${String(k).replace(/[A-Z]/g, (m) => `-${m.toLowerCase()}`)}`, v);
        return true;
      },
      deleteProperty: (_t, k) => {
        el.removeAttribute(`data-${String(k).replace(/[A-Z]/g, (m) => `-${m.toLowerCase()}`)}`);
        return true;
      },
    });
  }
  setAttribute(k, v) { this.attrs.set(String(k).toLowerCase(), String(v)); }
  getAttribute(k) { return this.attrs.has(k) ? this.attrs.get(k) : null; }
  hasAttribute(k) { return this.attrs.has(k); }
  removeAttribute(k) { this.attrs.delete(k); }
  get className() { return this.attrs.get("class") || ""; }
  set className(v) { this.setAttribute("class", v); }
  get id() { return this.attrs.get("id") || ""; }
  set id(v) { this.setAttribute("id", v); }
  get hidden() { return this.attrs.has("hidden"); }
  set hidden(v) { if (v) this.setAttribute("hidden", ""); else this.removeAttribute("hidden"); }
  get href() { return this.attrs.get("href") || ""; }
  get title() { return this.attrs.get("title") || ""; }
  set title(v) { this.setAttribute("title", v); }
  get tHead() { return this.children.find((c) => c.tagName === "THEAD") || null; }
  get colSpan() { return Number(this.getAttribute("colspan")) || 1; }
  get tBodies() { return this.children.filter((c) => c.tagName === "TBODY"); }
  get rows() {
    const own = this.children.filter((c) => c.tagName === "TR");
    return own.concat(...this.children.filter((c) => /^T(HEAD|BODY|FOOT)$/.test(c.tagName)).map((s) => s.rows));
  }
  get cells() { return this.children.filter((c) => c.tagName === "TD" || c.tagName === "TH"); }
  set href(v) { this.setAttribute("href", v); }
  get innerText() { return this.textContent; }
  set innerText(v) { this.textContent = v; }
  matches(sel) { return parseSelector(sel).some((g) => matchChain(this, g, null)); }
  closest(sel) {
    for (let n = this; n && n.nodeType === 1; n = n.parentNode) if (n.matches(sel)) return n;
    return null;
  }
  click() { this.dispatchEvent(new Event("click", { bubbles: true })); }
  focus() {}
  blur() {}
  select() {}
  scrollIntoView() {}
  scrollTo() {}
  setPointerCapture() {}
  setSelectionRange() {}
  getBoundingClientRect() { return { top: 0, left: 0, right: 0, bottom: 0, width: 0, height: 0, x: 0, y: 0 }; }
}

// Selectors as bundle.js writes them: comma groups of compound parts
// (tag, #id, .class, [attr], [attr="v"]) joined by descendant spaces.
function parseSelector(sel) {
  return sel.split(",").map((g) => g.trim().split(/\s+/).map((part) => {
    const c = { tag: null, id: null, classes: [], attrs: [] };
    const re = /([a-zA-Z][a-zA-Z0-9-]*)|#([\w-]+)|\.([\w-]+)|\[([\w-]+)(?:="((?:[^"\\]|\\.)*)")?\]/g;
    let m;
    let seen = 0;
    while ((m = re.exec(part))) {
      if (m.index !== seen) throw new Error(`dom shim: unsupported selector ${sel}`);
      seen = re.lastIndex;
      if (m[1]) c.tag = m[1].toUpperCase();
      else if (m[2]) c.id = m[2];
      else if (m[3]) c.classes.push(m[3]);
      else c.attrs.push([m[4], m[5] === undefined ? null : m[5].replace(/\\(.)/g, "$1")]);
    }
    if (seen !== part.length) throw new Error(`dom shim: unsupported selector ${sel}`);
    return c;
  }));
}

function matchOne(el, c) {
  if (c.tag && el.tagName !== c.tag) return false;
  if (c.id && el.id !== c.id) return false;
  if (!c.classes.every((x) => el.classList.contains(x))) return false;
  return c.attrs.every(([k, v]) => el.hasAttribute(k) && (v === null || el.getAttribute(k) === v));
}

function matchChain(el, chain, scope) {
  if (!matchOne(el, chain[chain.length - 1])) return false;
  let i = chain.length - 2;
  for (let n = el.parentNode; i >= 0 && n && n !== scope; n = n.parentNode) {
    if (n.nodeType === 1 && matchOne(n, chain[i])) i -= 1;
  }
  return i < 0;
}

class Document extends Node {
  constructor() {
    super(null);
    this.ownerDocument = this;
    this.nodeType = 9;
    this.readyState = "loading";
    this.hidden = false;
    const html = this.createElement("html");
    this.head = this.createElement("head");
    this.body = this.createElement("body");
    html.append(this.head, this.body);
    this.appendChild(html);
  }
  createElement(tag) { return new Element(this, tag); }
  createElementNS(_ns, tag) { return new Element(this, tag); }
  createTextNode(s) { return new Text(this, String(s)); }
  createDocumentFragment() { return new Fragment(this); }
  getElementById(id) { return this.querySelector(`#${id}`); }
}

class Event {
  constructor(type, opts) {
    this.type = type;
    this.bubbles = !!(opts && opts.bubbles);
    this.defaultPrevented = false;
  }
  preventDefault() { this.defaultPrevented = true; }
  stopPropagation() {}
}

export { Document, Element, Event, Node, Text };
