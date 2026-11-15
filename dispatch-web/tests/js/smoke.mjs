// Renders every top-level route of bundle.js in node against recorded
// responses and fails on an error body, a throw, or a fetch with no
// fixture. Wire-shape bugs (a view reading the wrong envelope) show up
// here the first time the route renders.
//
//   node tests/js/smoke.mjs                         replay the fixtures
//   node tests/js/smoke.mjs --record http://127.0.0.1:8081
//                                                   re-record them from a live dispatch-web
//
// Recording reads as the proxy's viewer; the token-gated cve, license and
// malware reads need DW_TOKEN set to an operator token. Without it their
// hand-written fixtures ("hand": true) are kept.

import { readFileSync, writeFileSync, mkdirSync, readdirSync, rmSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import vm from "node:vm";
import { Document, Event, Node } from "./dom.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const fixtures = join(here, "fixtures");
const recordBase = process.argv[2] === "--record" ? process.argv[3] : null;

const ROUTES = [
  "#/", "#/builds", "#/registries", "#/registries/base/recipes", "#/candidates", "#/catalog",
  "#/closures", "#/designer", "#/convergence", "#/audit", "#/packages", "#/repos", "#/runs",
  "#/stages", "#/trust", "#/upstreams", "#/search?q=zlib", "#/sets", "#/tests",
  "#/compositions", "#/compositions/generic-iso", "#/images", "#/images/generic-iso",
  "#/reproducibility", "#/supply-chain",
  "#/topology", "#/license", "#/cve", "#/malware", "#/reference", "#/recipes/new",
  "#/closures/common-bumps", "#/closures/common-bumps/images/live-usb/01M51CLOSUREIMG000000000",
  "#/cve/identities", "#/cve/groups/01M51CVEV2GROUP0000000000A", "#/cve/groups/01M51CVEV1GROUP0000000000B",
  "#/cve/packages/zlib", "#/cve/keys/cpe/zlib%3Azlib",
  "#/cve/vulns/CVE-2026-7000?source=zlib&group=01M51CVEV2GROUP0000000000A",
  "#/test-runs", "#/test-runs?kind=package&result=failing",
  "#/test-runs/package/01M6M1GXJJVF2P1KP1T73N3ZZY", "#/test-runs/image/01M6KYR1P9CHZ5R50HMPMHM3B8",
  "#/test-runs/repro/01M6M1FV4P8MZZHVR2E4BC52NK",
];

const fixtureName = (path) => `${path.replace(/[^A-Za-z0-9._-]/g, "_").slice(0, 150)}.json`;

// Recorded bodies are cut to a few rows each so the fixtures stay small;
// a view renders five rows the same way it renders five thousand.
function trim(v) {
  if (Array.isArray(v)) return v.slice(0, 5).map(trim);
  if (v && typeof v === "object") return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, trim(x)]));
  if (typeof v === "string" && v.length > 4000) return v.slice(0, 4000);
  return v;
}

function response(status, rec) {
  return {
    ok: status >= 200 && status < 300,
    status,
    statusText: String(status),
    headers: { get: () => null },
    json: async () => (rec.json !== undefined ? rec.json : JSON.parse(rec.text)),
    text: async () => (rec.text !== undefined ? rec.text : JSON.stringify(rec.json)),
  };
}

const missing = new Set();
const sent = []; // non-GET requests, refused
let gate = null; // (path) -> Promise | null: holds a response back for the race case

async function fetchStub(path, init) {
  const method = (init && init.method) || "GET";
  if (method !== "GET") {
    sent.push(`${method} ${path}`);
    throw new Error(`a render sent ${method} ${path}`);
  }
  const held = gate && gate(path);
  if (held) await held;
  const file = join(fixtures, fixtureName(path));
  if (recordBase) {
    const r = await fetch(recordBase + path, { headers: (init && init.headers) || {} });
    const body = await r.text();
    if (r.status === 401 || r.status === 403) {
      try {
        const kept = JSON.parse(readFileSync(file, "utf8"));
        if (kept.hand) return response(kept.status, kept);
      } catch (_) {
        // no hand-written fixture: record the refusal
      }
    }
    let rec;
    try {
      rec = { status: r.status, json: trim(JSON.parse(body)) };
    } catch (_) {
      rec = { status: r.status, text: body.slice(0, 4000) };
    }
    const ascii = JSON.stringify({ path, ...rec }, null, 1)
      .replace(/[\u0080-\uffff]/g, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`);
    writeFileSync(file, `${ascii}\n`);
    return response(rec.status, rec);
  }
  let rec;
  try {
    rec = JSON.parse(readFileSync(file, "utf8"));
  } catch (_) {
    missing.add(path);
    return response(599, { json: { error: "fixture", reason: `no fixture for ${path}` } });
  }
  return response(rec.status, rec);
}

function makeWindow() {
  const document = new Document();
  const main = document.createElement("main");
  main.id = "main";
  for (const id of ["convbox", "slotbox", "tokenbox", "diskfree"]) {
    const s = document.createElement("span");
    s.id = id;
    document.body.appendChild(s);
  }
  document.body.appendChild(main);
  const store = new Map();
  const listeners = new Map();
  const w = {
    document,
    Node,
    Event,
    console,
    URL,
    URLSearchParams,
    Promise,
    fetch: fetchStub,
    location: { hash: "", href: "http://dispatch.test/", origin: "http://dispatch.test" },
    localStorage: {
      getItem: (k) => (store.has(k) ? store.get(k) : null),
      setItem: (k, v) => store.set(k, String(v)),
      removeItem: (k) => store.delete(k),
    },
    navigator: { clipboard: { writeText: async () => {} } },
    history: { replaceState() {}, pushState() {} },
    EventSource: class {
      constructor(url) { this.url = url; }
      addEventListener() {}
      close() {}
    },
    setTimeout: (fn, ms) => { const t = setTimeout(fn, ms); t.unref(); return t; },
    clearTimeout,
    setInterval: (fn, ms) => { const t = setInterval(fn, ms); t.unref(); return t; },
    clearInterval,
    requestAnimationFrame: (fn) => setImmediate(fn),
    getComputedStyle: () => ({ getPropertyValue: () => "" }),
    matchMedia: () => ({ matches: false, addEventListener() {} }),
    innerWidth: 1280,
    innerHeight: 800,
    scrollY: 0,
    scrollTo() {},
    addEventListener: (t, fn) => { if (!listeners.has(t)) listeners.set(t, []); listeners.get(t).push(fn); },
    removeEventListener: (t, fn) => { listeners.set(t, (listeners.get(t) || []).filter((f) => f !== fn)); },
    alert() {},
    confirm: () => false,
    prompt: () => null,
  };
  w.window = w;
  w.globalThis = w;
  return w;
}

function load() {
  const win = makeWindow();
  const src = readFileSync(join(here, "../../static/bundle.js"), "utf8");
  const anchor = '  if (document.readyState === "loading") {';
  const at = src.lastIndexOf(anchor);
  if (at < 0) throw new Error("bundle.js boot block moved; update the smoke hook");
  const hook =
    "  globalThis.__dw = { route, safeUrl, auditTarget, recipeRefFromSourceKey, localGet, parseActionError, explainSpec, parseGateRefusal, cveUrlFacts, cveSourceRepoKey, cveKeySuggestions, cveBasisSuggestions, pageModalLink, flattenBuilds, cvePinMap, cvePinState, cveExposedPins, descriptorPackages, renderCveGroups, cveIdLink, cveAdvisoryLinks, sortTableBy, targetCreditRows, buildActionPanel, actRefresh, h };\n";
  vm.createContext(win);
  vm.runInContext(src.slice(0, at) + hook + src.slice(at), win, { filename: "bundle.js" });
  return win;
}

const failures = [];
const check = (ok, what) => { if (!ok) failures.push(what); };

// div.err is renderError's block; a bare .err also styles counts.
const errorText = (main) =>
  main.querySelectorAll("div.err").map((e) => e.textContent).filter(Boolean);

// Lets panels that fill after the route returns finish their fetches.
async function settle() {
  for (let i = 0; i < 5; i++) await new Promise((r) => setImmediate(r));
}

async function render(win, hash) {
  win.location.hash = hash;
  await win.__dw.route();
  return win.document.getElementById("main");
}

async function main() {
  if (recordBase) {
    mkdirSync(fixtures, { recursive: true });
    for (const f of readdirSync(fixtures)) {
      if (!JSON.parse(readFileSync(join(fixtures, f), "utf8")).hand) rmSync(join(fixtures, f));
    }
  }
  const win = load();
  if (recordBase && process.env.DW_TOKEN) win.localStorage.setItem("ur.designer.token", process.env.DW_TOKEN);
  for (const hash of ROUTES) {
    try {
      const m = await render(win, hash);
      const errs = errorText(m);
      check(!errs.length, `${hash}: error body: ${errs.join(" | ")}`);
      check(m.textContent.trim() !== "loading...", `${hash}: never painted`);
    } catch (e) {
      check(false, `${hash}: threw: ${(e && e.stack) || e}`);
    }
  }
  if (recordBase) {
    console.log(`recorded ${readdirSync(fixtures).length} fixtures`);
    if (failures.length) console.error(`while recording:\n${failures.join("\n")}`);
    return;
  }

  // A slow older route must not paint over a newer one.
  const alone = (await render(win, "#/registries")).textContent;
  let release;
  const held = new Promise((r) => { release = r; });
  gate = (p) => (p.startsWith("/api/v1/jobs") ? held : null);
  win.location.hash = "#/builds";
  const slow = win.__dw.route();
  await new Promise((r) => setImmediate(r));
  gate = null;
  const fast = render(win, "#/registries");
  await fast;
  release();
  await slow;
  check(win.document.getElementById("main").textContent === alone, "race: the older #/builds painted over #/registries");

  // CVE views read both group shapes: the identity matcher's and schema 6.
  const has = (text, want, what) => check(text.includes(want), `${what}: missing ${JSON.stringify(want)}`);
  const cvePage = await render(win, "#/cve");
  let t = cvePage.textContent;
  has(t, "no CVE data 1", "#/cve stats: an unmapped clean group is not counted clean");
  check(cvePage.querySelectorAll(".cve-coverage-mapped").length > 0, "#/cve coverage column");
  has(t, "advice", "#/cve recommendation badge");
  has(t, "identity queue", "#/cve link to the queue");
  has(t, "CVE-2026-7000", "#/cve exposure vuln_id");
  has(t, "requested", "#/cve exposure bump state");
  const tests = await render(win, "#/tests");
  t = tests.textContent;
  check(!t.includes("functional"), "#/tests is the check phase alone");
  const nm = tests.querySelectorAll("tr").find((r) => r.textContent.includes("NetworkManager-1.51.4-2"));
  check(nm && nm.children.length === 9, `#/tests row has only check-phase cells: ${nm && nm.children.length}`);
  const ptests = await render(win, "#/package-tests");
  const prow = ptests.querySelectorAll("tbody tr").filter((r) => r.textContent.includes("NetworkManager-1.51.4-2"));
  check(prow.length === 2, `#/package-tests has one row per host, not a sum: ${prow.length}`);
  check(prow[0] && prow[0].children[5].textContent === "7" && prow[0].children[6].textContent === "2", "#/package-tests lab-1 counts");
  check(prow[1] && prow[1].children[5].textContent === "9", "#/package-tests lab-2 counts are its own");
  check(prow[0] && prow[0].children[3].querySelector(".host-chip"), "#/package-tests labels the host with the host chip");
  const regs = await render(win, "#/registries");
  check(regs.querySelectorAll(".facet-chip .id-registry").length > 0, "#/registries chips carry the registry colour");
  check(regs.querySelector("input.facet-q"), "#/registries has the q: box");
  const srch = await render(win, "#/search?q=zlib");
  check(srch.querySelector(".filter-rows") && srch.querySelector("input.facet-q"), "#/search results have the q: box");
  check(srch.querySelectorAll("a.facet-chip").length > 0, "#/search kind facets are facet chips");
  const pq = await render(win, "#/package-tests?filter=lab-2");
  const pvis = pq.querySelectorAll("tbody tr").filter((r) => r.style.display !== "none");
  check(pvis.length === 1 && pvis[0].textContent.includes("lab-2"), `#/package-tests ?filter= hides the other rows: ${pvis.length}`);
  check((pq.querySelector(".facet-count") || {}).textContent === "1 of 2", "#/package-tests filter counts what it shows");
  check(pq.querySelectorAll(".facet-chip .host-chip").length > 0, "#/package-tests host chips are decorated");
  const pfail = await render(win, "#/package-tests?result=failing");
  const prows = pfail.querySelectorAll("tbody tr");
  check(prows.length === 1 && prows[0].textContent.includes("lab-1"), `#/package-tests filters to failing results: ${prows.length}`);
  const runs = await render(win, "#/test-runs");
  t = runs.textContent;
  has(t, "perl-File-Which", "#/test-runs lists package runs");
  has(t, "live-usb/01M6KYKDFBPQGY76GW6946DD4N", "#/test-runs lists image runs");
  has(t, "build(s)", "#/test-runs lists repro runs");
  check(runs.querySelectorAll("a").some((a) => a.getAttribute("href") === "#/test-runs/package/01M6M1HEAQWVE3E8F5HF7AC6R9"), "#/test-runs links a run");
  t = (await render(win, "#/test-runs?kind=package&result=failing")).textContent;
  check(t.includes("perl-File-Which") && !t.includes("ntfs-3g"), "#/test-runs filters to failing package runs");
  const prun = await render(win, "#/test-runs/package/01M6M1GXJJVF2P1KP1T73N3ZZY");
  t = prun.textContent;
  has(t, "derived.python-imports", "package run page lists its checks");
  has(t, "Installed with it", "package run page lists its inputs");
  has(t, "tests digest", "package run page shows the library it ran");
  check(!prun.querySelectorAll("iframe").length, "package run page leaves its report to the modal");
  {
    const runsView = await render(win, "#/test-runs");
    const link = runsView.querySelectorAll("a.id-test-run").find((a) => a.getAttribute("href") === "#/test-runs/package/01M6M1GXJJVF2P1KP1T73N3ZZY");
    check(link, "#/test-runs links the package run with the test-run colour");
    if (link) {
      link.click();
      await settle();
      const dlg = win.document.querySelectorAll(".modal-itest-report");
      check(dlg.length === 1, `test run modal: ${dlg.length} dialogs open, want 1`);
      const frames = dlg.length ? dlg[0].querySelectorAll("iframe") : [];
      check(frames.length === 1 && frames[0].getAttribute("sandbox") === "" && String(frames[0].getAttribute("src")).endsWith("/artifacts/report.html"), "test run modal frames the report sandboxed");
      const tab = dlg.length ? dlg[0].querySelectorAll("a").find((a) => a.textContent === "open in a tab") : null;
      check(tab && tab.getAttribute("target") === "_blank" && String(tab.getAttribute("href")).endsWith("/artifacts/report.html"), "test run modal: open in a tab");
      win.document.dispatchEvent(Object.assign(new win.Event("keydown"), { key: "Escape" }));
      check(!win.document.querySelectorAll(".modal-itest-report").length, "test run modal: Escape closes it");
    }
  }
  t = (await render(win, "#/test-runs/image/01M6KYR1P9CHZ5R50HMPMHM3B8")).textContent;
  has(t, "manifest.shape", "image run page lists its checks");
  t = (await render(win, "#/test-runs/repro/01M6M1FV4P8MZZHVR2E4BC52NK")).textContent;
  has(t, "matched", "repro run page lists its builds");
  const audit = await render(win, "#/audit");
  check(audit.querySelectorAll("a").some((a) => a.getAttribute("href") === "#/test-runs/package/01M6M1HEAQWVE3E8F5HF7AC6R9"), "#/audit links a package test upload to its run");
  check(audit.querySelectorAll("a").some((a) => a.getAttribute("href") === "#/test-runs/image/01M6KYR1P9CHZ5R50HMPMHM3B8"), "#/audit links an image test upload to its run");
  const act = await render(win, "#/");
  await settle();
  check(act.querySelectorAll("a.activity-id").some((a) => a.getAttribute("href") === "#/test-runs/repro/01M6M1FV4P8MZZHVR2E4BC52NK"), "activity: a test upload's id opens its run");
  check(act.querySelectorAll("a.facet-chip").some((a) => /^test \([1-9]/.test(a.textContent)), "activity: the kind facet counts test uploads");
  check(act.querySelectorAll(".host-chip").length > 0, "activity: a test upload is labelled with the host chip");
  {
    const cve = await render(win, "#/cve");
    await settle();
    const tabs = cve.querySelectorAll(".subnav a").map((a) => a.textContent);
    check(tabs.length >= 4 && tabs.includes("identity review") && tabs.includes("identity queue"), `#/cve is split with the identity pages in its bar: ${tabs.join(" | ")}`);
    check(cve.querySelectorAll(".subnav a.subnav-active").length === 1, "#/cve shows one part");
    const idq = await render(win, "#/cve/identities");
    const on = idq.querySelector(".subnav a.subnav-active");
    check(on && on.textContent === "identity queue", "#/cve/identities carries the CVE bar");
    const mal = await render(win, "#/malware");
    const mtabs = mal.querySelectorAll(".subnav a").map((a) => a.textContent);
    check(mtabs.length === 2 && mtabs[0].startsWith("needs review") && mtabs[1] === "rules", `#/malware bar: ${mtabs.join(" | ")}`);
  }
  const des = await render(win, "#/designer");
  check(des.querySelectorAll(".subnav a").length === 3, `#/designer splits into three parts: ${des.querySelectorAll(".subnav a").length}`);
  const planRow = des.querySelector(".designer-plans tbody tr");
  check(planRow && planRow.textContent.includes("approve 1") && planRow.textContent.includes("1/3") && planRow.textContent.includes("rust-ring"),
    `#/designer offers one approve per rust_plan group: ${planRow && planRow.textContent}`);
  const blocks = await render(win, "#/designer?part=open-blocks");
  const on = blocks.querySelector(".subnav a.subnav-active");
  check(on && on.textContent.startsWith("open blocks"), "#/designer?part=open-blocks shows the blocks part");
  check(!(await render(win, "#/runs")).textContent.includes("signed"), "#/runs has no constant signed column");
  t = (await render(win, "#/reproducibility")).textContent;
  has(t, "1 open, 3 cleared", "#/reproducibility findings heading");
  has(t, "2.62.0.1-3", "#/reproducibility superseding N-V-R");
  has(t, "removed from pins", "#/reproducibility unpinned clearing");
  has(t, "own rebuild (harness miss)", "#/reproducibility harness-miss clearing");
  has(t, "dropped", "#/reproducibility unpinned verdict");
  t = (await render(win, "#/closures/common-bumps")).textContent;
  has(
    t,
    "state: active -- 579 targets: 38 proposed, 378 promoted, 163 abandoned",
    "#/closures/<name> target tally",
  );
  {
    // Without a token the local list stands in and says what it cannot show.
    let cl = await render(win, "#/closures/common-bumps");
    await settle();
    has(cl.textContent, "set a designer token to see which of these the closure has moved past", "closure images: tokenless note");
    check(!cl.querySelectorAll(".image-stale").length, "closure images: tokenless list flags nothing");
    check(cl.querySelectorAll(".closure-images button").some((b) => b.textContent === "drop"), "closure images: a drop button per build");
    win.localStorage.setItem("ur.designer.token", "smoke-token");
    cl = await render(win, "#/closures/common-bumps");
    await settle();
    const rows = cl.querySelectorAll(".closure-images table.image-builds tbody tr");
    check(rows.length === 2 && rows[1].className === "stale" && rows[0].className !== "stale", `closure images: designer's stale flag marks the row: ${rows.map((r) => r.className)}`);
    check(cl.querySelectorAll(".closure-images h2 .image-stale").some((x) => x.textContent.includes("1 stale")), "closure images: the heading counts stale builds");
    check(!cl.textContent.includes("set a designer token to see which"), "closure images: no tokenless note with a token");
    const det = await render(win, "#/closures/common-bumps/images/live-usb/01M51CLOSUREIMG000000000");
    await settle();
    check(det.querySelectorAll("button").some((b) => b.textContent === "drop"), "closure image page: drop button");
    has(det.textContent, "yes -- the closure has moved past this image", "closure image page: stale row");
    win.localStorage.removeItem("ur.designer.token");
  }
  {
    // A file vendored into many paths is one row and one waiver, and
    // "waive all shown" waives what the filter leaves, one post per blob.
    const page = await render(win, "#/malware/scans/01M51MALWARESCAN00000000A");
    await settle();
    const rows = page.querySelectorAll("table.malware-findings tbody tr");
    check(rows.length === 3, `malware scan: one row per blob: ${rows.length}`);
    has(page.textContent, "(+2 identical)", "malware scan: identical copies folded");
    has(page.textContent, "(3 files, 5 paths)", "malware scan: rule header counts files and paths");
    const box = page.querySelector("input");
    if (box) {
      box.value = "brotli";
      box.dispatchEvent(new win.Event("input"));
      await new Promise((r) => setTimeout(r, 400));
    }
    const posted = [];
    const realFetch = win.fetch;
    win.fetch = async (path, init) => {
      if (init && init.method === "POST") {
        posted.push(JSON.parse(init.body).blob_sha256[0]);
        return response(200, { json: { id: "w" } });
      }
      if (path === "/malware/v1/waivers") return response(200, { json: [] });
      return realFetch(path, init);
    };
    const all = page.querySelectorAll("button").find((b) => b.textContent === "waive all shown");
    check(all, "malware scan: waive all shown");
    if (all) {
      all.click();
      await settle();
      const dlg = win.document.querySelectorAll(".modal-dialog").find((m) => m.textContent.includes("on 2 files"));
      check(dlg, "malware scan: waive-all dialog names the shown files");
      const ta = dlg && dlg.querySelector("textarea");
      if (ta) {
        ta.value = "brotli test data";
        ta.dispatchEvent(new win.Event("input"));
      }
      const go = dlg && dlg.querySelectorAll("button").find((b) => b.textContent === "waive");
      if (go) go.click();
      await settle();
    }
    win.fetch = realFetch;
    check(posted.join("") === "ab", `malware waive all posts the shown blobs once each: ${posted.join(",")}`);
    for (const m of win.document.querySelectorAll(".modal-backdrop")) m.remove();
  }
  {
    // compose image: an empty skeleton, and one appending every package the
    // closure published that the picked composition does not already name.
    win.localStorage.setItem("ur.designer.token", "smoke-token");
    const realFetch = win.fetch;
    win.fetch = async (path, init) => {
      if (path === "/local/designer/closures/common-bumps/packages") {
        return response(200, { json: { closure: "common-bumps", names: ["bash", "gnome-weather", "mutter", "openssh", "zsh"] } });
      }
      if (/^\/api\/v1\/compositions\/[^/]+$/.test(path)) {
        return response(200, {
          json: { composition_toml: '[packages]\nneeded = [\n  "bash", # shell\n  "+gnome",\n  "openssh/server",\n]\nexcluded = ["zsh"]\n' },
        });
      }
      return realFetch(path, init);
    };
    const page = await render(win, "#/closures/common-bumps");
    await settle();
    const btn = page.querySelectorAll("button").find((b) => b.textContent === "compose image");
    check(btn, "closure page: compose image button");
    if (btn) {
      btn.click();
      await settle();
      const dlg = win.document.querySelectorAll(".modal-dialog").find((m) => m.textContent.includes("compose an image from common-bumps"));
      const chips = dlg ? dlg.querySelectorAll("button.chip").map((b) => b.textContent) : [];
      check(chips.join("|") === "skeleton: empty|skeleton: everything (2)", `compose chips: ${chips.join("|")}`);
      const every = dlg && dlg.querySelectorAll("button.chip").find((b) => b.textContent.startsWith("skeleton: everything"));
      if (every) every.click();
      const ta = dlg && dlg.querySelector("textarea");
      check(
        ta && ta.value.includes('needed = [\n    "gnome-weather",\n    "mutter",\n]'),
        `everything skeleton appends the unnamed packages: ${ta && ta.value}`,
      );
    }
    win.fetch = realFetch;
    for (const m of win.document.querySelectorAll(".modal-backdrop")) m.remove();
    win.localStorage.removeItem("ur.designer.token");
  }
  {
    // Abandoned from its own page, a closure is done with: back to the list.
    const page = await render(win, "#/closures/common-bumps");
    await settle();
    const abandon = page.querySelectorAll(".recipe-actions button").find((b) => b.textContent === "abandon");
    check(abandon, "closure page: an abandon button");
    const posted = [];
    const realFetch = win.fetch;
    win.fetch = async (path, init) => {
      if (init && init.method === "POST") {
        posted.push(path);
        return response(200, { json: { state: "abandoned" } });
      }
      return realFetch(path, init);
    };
    if (abandon) {
      abandon.click();
      await settle();
      const dlg = win.document.querySelectorAll(".modal-dialog").find((m) => m.textContent.includes("abandon common-bumps"));
      const chip = dlg && dlg.querySelectorAll("button").find((b) => b.textContent === "superseded");
      if (chip) chip.click();
      const go = dlg && dlg.querySelectorAll("button").find((b) => b.textContent === "abandon");
      if (go) go.click();
      await settle();
    }
    win.fetch = realFetch;
    check(posted.join() === "/designer/v1/closures/common-bumps/abandon", `closure page abandon posts once: ${posted.join(", ")}`);
    check(win.location.hash === "#/closures", `closure page abandon returns to the list: ${win.location.hash}`);
    for (const m of win.document.querySelectorAll(".modal-backdrop")) m.remove();
  }
  const v2 = await render(win, "#/cve/groups/01M51CVEV2GROUP0000000000A");
  await settle();
  t = v2.textContent;
  has(t, "identity decision needed", "v2 detail: decision panel for a derived-only package");
  has(t, "madler/zlib", "v2 detail: candidate");
  has(t, "same project 90%", "v2 detail: candidate opinion");
  has(t, "conflicting", "v2 detail tier");
  has(t, "1 unversioned, not KEV-listed (not blocking)", "v2 detail: non-blocking unversioned held back");
  has(t, "recommended: ", "v2 detail recommendation");
  has(t, "verdicts on the same vulnerabilities in other versions (1)", "v2 detail prior verdicts");
  has(t, "zlib:minizip", "v2 detail identities");
  check(
    v2.querySelectorAll("a.cve-key").some((a) => String(a.getAttribute("href")).startsWith("#/cve/keys/cpe/")),
    "v2 detail: identity keys are not key links",
  );
  check(!v2.querySelectorAll("th").some((th) => th.textContent === "refs"), "v2 detail: refs still a column");
  has(t, "ruled not affected (1)", "v2 detail: ruled vulnerabilities");
  has(t, "fixed by a local patch (1)", "v2 detail: locally patched vulnerabilities");
  has(t, "0002-CVE-2026-7003.patch", "v2 detail: the patch file");
  check(v2.querySelectorAll("a").some((a) => a.getAttribute("href") === "#/registries/base/recipes/zlib"), "v2 detail: links its recipe");
  check(v2.querySelectorAll("a").some((a) => a.getAttribute("href") === "#/cve/packages/zlib"), "v2 detail: links the package's CVE page");
  has(t, "record changed", "v2 detail: a ruling whose record changed after it");
  check(v2.querySelectorAll("button").some((b) => b.textContent === "not affected"), "v2 detail: no not-affected disposition");
  // A verdict is per vulnerability: the decided row shows its verdict and
  // undo, the undecided one its own three buttons, and nothing decides the
  // whole group.
  has(t, "1 of 2 vulnerabilities decided", "v2 detail: per-vulnerability decision summary");
  const rowOf = (id) => v2.querySelectorAll("tr").find((tr) => tr.textContent.includes(id) && tr.children[0].classList.contains("actions"));
  const btnsOf = (tr) => (tr ? tr.children[0].querySelectorAll("button").map((b) => b.textContent) : []);
  check(btnsOf(rowOf("CVE-2026-7000")).includes("undo"), "v2 detail: a decided CVE has no undo");
  check(!btnsOf(rowOf("CVE-2026-7000")).includes("accept"), "v2 detail: a decided CVE still offers accept");
  check(["accept", "waive", "reject"].every((b) => btnsOf(rowOf("CVE-2026-7001")).includes(b)), "v2 detail: an undecided CVE lacks its verdict buttons");
  check(
    v2.querySelectorAll("button").filter((b) => b.textContent === "accept").length === 1,
    "v2 detail: an accept button outside the undecided CVE's row",
  );
  has(t, "1.3.0: waived", "v2 detail: an earlier version's verdict suggested on the row");
  check(!t.includes("osv aliases"), "v2 detail still shows the alias editor");
  const chips = v2.querySelectorAll("span.cve-stmt-unaffected");
  check(chips.length === 1, `v2 detail: ${chips.length} unaffected source chips, want 1`);
  check(v2.querySelectorAll("span.cve-unconfirmed").length >= 2, "v2 detail: derived identity not marked unconfirmed");
  check(
    !v2.querySelectorAll("a").some((a) => String(a.getAttribute("href")).startsWith("javascript:")),
    "v2 detail linked a javascript: ref",
  );
  t = (await render(win, "#/cve/groups/01M51CVEV1GROUP0000000000B")).textContent;
  has(t, "osv aliases", "v1 detail keeps the alias editor");
  has(t, "affected", "v1 detail applicability tier");
  const idq = await render(win, "#/cve/identities");
  await settle();
  t = idq.textContent;
  has(t, "unmapped packages (2+)", "identity queue: unmapped page with more");
  has(t, "proposed (not matching) (1)", "identity queue: proposed");
  has(t, "derived (matching, unconfirmed) (1)", "identity queue: derived");
  has(t, "find a package", "identity queue: package filter");
  has(t, "exact keys (1)", "identity queue: exact keys");
  has(t, "confirm this page (1)", "identity queue: exact-key page confirm");
  check(!t.includes("confirm all"), "identity queue: a whole-list confirm is back");
  has(t, "gate queue (3)", "identity queue: gate queue");
  has(t, "first-party opinions (1)", "identity queue: first-party opinions");
  check(
    idq.querySelectorAll("button").filter((b) => b.textContent === "first party (97%)").length === 2,
    "identity queue: one-click first party in the gate queue and the first-party list",
  );
  check(!t.includes("untrack"), "identity queue: still says untrack");
  {
    const fp = idq.querySelectorAll("button").find((b) => b.textContent.startsWith("first party, this page"));
    fp.click();
    await settle();
    const dlg = win.document.querySelectorAll(".modal-dialog");
    check(dlg.length === 1 && dlg[0].textContent.includes("first party") && !sent.length, `first party, this page: no confirm before posting (${sent.join(", ")})`);
    const cancel = dlg.length && dlg[0].querySelectorAll("button").find((b) => b.textContent === "cancel");
    if (cancel) cancel.click();
    await settle();
    check(!sent.length && !fp.disabled, `first party, this page: a declined confirm still posted (${sent.join(", ")})`);
    for (const m of win.document.querySelectorAll(".modal-backdrop")) m.remove();
  }
  has(t, "same project 95%", "gate queue: the best row's opinion");
  has(t, "no pending row", "gate queue: an unmapped package");
  has(t, "opinion-backed keys (1)", "identity queue: opinion-backed keys");
  const pkgView = await render(win, "#/cve/packages/zlib");
  await settle();
  t = pkgView.textContent;
  has(t, "identity decision needed", "package view: decision panel");
  has(t, "zlib:zlib", "package view: identities");
  has(t, "add identity", "package view: add identity");
  has(t, "groups (1)", "package view: groups");
  {
    pkgView.querySelectorAll("button").find((b) => b.textContent === "add identity").click();
    await settle();
    const dlg = win.document.querySelectorAll(".modal-dialog").find((m) => m.textContent.includes("identity for zlib"));
    const note = dlg && dlg.querySelectorAll("textarea")[0];
    check(note && note.value === "", `add identity: the basis is pre-filled: ${note && JSON.stringify(note.value)}`);
    if (dlg) dlg.querySelectorAll("button").find((b) => b.textContent === "confirm").click();
    await settle();
    check(!sent.length && win.document.querySelectorAll(".modal-dialog").includes(dlg), `add identity: confirmed with no basis typed (${sent.join(", ")})`);
    for (const m of win.document.querySelectorAll(".modal-backdrop")) m.remove();
  }
  t = (await render(win, "#/cve/keys/cpe/zlib%3Azlib")).textContent;
  has(t, "held by (1)", "key page: holders");
  has(t, "records (2)", "key page: record count");
  has(t, "newest 1 of 2 shown", "key page: records cut");
  has(t, "nvd: affected < 1.3.2", "key page: what the record says");

  // Every CVE table keeps its dispositions in the first column, and no
  // other cell carries a button: a row's decision never scrolls off.
  for (const hash of ["#/cve/groups/01M51CVEV2GROUP0000000000A", "#/cve/identities", "#/cve/packages/zlib", "#/cve/keys/cpe/zlib%3Azlib"]) {
    const page = await render(win, hash);
    await settle();
    check(page.querySelectorAll("section.cve-page").length + (page.matches && page.matches("section.cve-page") ? 1 : 0) > 0, `${hash}: no cve-page root`);
    for (const tr of page.querySelectorAll("tr")) {
      const cells = tr.children.filter((c) => c.tagName === "TD");
      cells.forEach((td, i) => {
        if (td.classList.contains("actions")) check(i === 0, `${hash}: an actions cell in column ${i + 1}: ${tr.textContent.slice(0, 80)}`);
        else if (!td.getAttribute("colspan")) check(!td.querySelectorAll("button").length, `${hash}: a button outside the actions cell: ${tr.textContent.slice(0, 80)}`);
      });
    }
  }

  const d = win.__dw;
  {
    let builds = 0;
    const link = d.pageModalLink("group", "CVE group: zlib 1.3.1", "#/cve/groups/X", async () => win.document.createElement("p").appendChild(win.document.createTextNode(`built ${++builds}`)).parentNode);
    win.document.body.appendChild(link);
    link.click();
    await settle();
    const dlg = win.document.querySelectorAll(".modal-page");
    check(dlg.length === 1, `page modal: ${dlg.length} dialogs open, want 1`);
    check(dlg.length && dlg[0].textContent.includes("built 1"), "page modal: the content was not built");
    check(dlg.length && dlg[0].querySelectorAll("a").some((a) => a.getAttribute("href") === "#/cve/groups/X"), "page modal: no open-as-a-page link");
    await d.route({ keepScroll: true });
    await settle();
    check(win.document.querySelectorAll(".modal-page").some((m) => m.textContent.includes("built 2")), "page modal: a re-render did not refresh it");
    win.document.dispatchEvent(Object.assign(new win.Event("keydown"), { key: "Escape" }));
    check(!win.document.querySelectorAll(".modal-page").length, "page modal: Escape did not close it");
    link.remove();
  }
  const noid = d.explainSpec(
    d.parseGateRefusal({
      field: "cve_groups",
      reason:
        "promote: 'curl' 8.2 (a change from 8.1) has no decided CVE identity (coverage Derived). Confirm one of its candidates, or mark it first party if it is ours, on its CVE group page (#/cve/groups/01M51CVEV2GROUP0000000000A) before this candidate can be approved.",
    }),
    new Map(),
  );
  const uf = (u) => JSON.stringify(d.cveUrlFacts(u));
  check(uf("https://github.com/NLnetLabs/unbound/archive/x.tar.gz") === '{"repo":"github.com/nlnetlabs/unbound","owner":"nlnetlabs","name":"unbound"}', `forge url: ${uf("https://github.com/NLnetLabs/unbound/archive/x.tar.gz")}`);
  check(uf("https://cpan.metacpan.org/authors/id/H/HM/HMBRAND/DBI-1.656.tgz") === '{"osv":"CPAN/DBI"}', "cpan url");
  check(uf("https://files.pythonhosted.org/packages/ab/cd/Zope.Interface-7.2.tar.gz") === '{"osv":"PyPI/Zope.Interface"}', "pypi url");
  check(uf("https://proxy.golang.org/github.com/!burnt!sushi/toml/@v/v1.4.0.zip") === '{"osv":"Go/github.com/BurntSushi/toml"}', "go url");
  check(uf("https://download.gnome.org/sources/glib/2.86/glib-2.86.0.tar.xz") === '{"repo":"gitlab.gnome.org/gnome/glib","owner":"gnome","name":"glib"}', "gnome url");
  check(uf("https://zlib.net/zlib-1.3.2.tar.gz") === "{}", "plain url");
  const pinMap = new Map();
  pinMap.pins = new Map([["zlib", new Map([["1.3.2", ["Sandcastle/Common"]]])], ["openssl", new Map([["3.0.7", ["Sandcastle/Base"]]])]]);
  check(d.cvePinState("zlib", "1.3.1", pinMap) === "old" && d.cvePinState("openssl", "3.0.7", pinMap) === "pinned", "pin state");
  check(d.cvePinState("ourtool", "0.1", pinMap) === null, "an unpinned name has no pin state");
  pinMap.pins.nvrs = new Set(["openssl|3.0.7|4"]);
  check(d.cvePinState("openssl", "3.0.7", pinMap, "4") === "pinned" && d.cvePinState("openssl", "3.0.7", pinMap, "3") === "old", "only the pinned release of the pinned version is pinned");
  {
    const dp = d.descriptorPackages(
      '[[repos]]\nname = "a"\n[packages]\nneeded = ["x", "y/z"] # "q"\n[disk]\nneeded = ["no"]\n',
    );
    check(JSON.stringify(dp) === '{"needed":["x","y/z"],"excluded":[]}', `descriptorPackages: ${JSON.stringify(dp)}`);
    const ex = d.cveExposedPins([
      { source_name: "openssl", version: "3.0.7", release: 4 },
      { source_name: "openssl", version: "3.0.7", release: 4 },
      { source_name: "openssl", version: "3.0.7", release: 3 },
      { source_name: "zlib", version: "1.3.1", release: 2 },
      { source_name: "ourtool", version: "0.1", release: 1 },
    ], pinMap);
    check(JSON.stringify([...ex]) === '[["openssl-3.0.7-4",2]]', `exposures count only the pinned build: ${JSON.stringify([...ex])}`);
  }
  const brPins = d.cvePinMap([
    { name: "libxml2", version: "2.15.4", pinnedIn: ["Sandcastle/Common"] },
    { name: "libxml2", version: "2.15.3", pinnedIn: ["Buildroot-2.5"] },
    { name: "gcc", version: "15.2", pinnedIn: ["Buildroot-7.4"] },
  ]);
  const brMap = Object.assign(new Map(), { pins: brPins });
  check(d.cvePinState("libxml2", "2.15.4", brMap) === "pinned" && d.cvePinState("libxml2", "2.15.3", brMap) === "old", "a buildroot pin is not a current version");
  check(d.cvePinState("gcc", "15.2", brMap) === null, "a buildroot-only pin has no pin state");
  // The wire key is VersionView.pinned (packages.rs asserts "pinned":true).
  const wireMap = Object.assign(new Map(), { pins: d.cvePinMap(d.flattenBuilds([
    { name: "zlib", subpackages: [{ name: "lib", versions: [
      { repo: "Sandcastle/Common", version: "1.3.2", release: "1", arch: "x86_64", pinned: true },
      { repo: "Sandcastle/Common", version: "1.3.1", release: "4", arch: "x86_64" },
    ] }] },
  ])) });
  const twoRel = d.cvePinMap([
    { name: "zlib", version: "1.3.1", release: "2", pinnedIn: ["Sandcastle/Common"] },
    { name: "zlib", version: "1.3.1", release: "1", pinnedIn: ["Sandcastle/Base"] },
  ]);
  check(twoRel.get("zlib").get("1.3.1").join(",") === "Sandcastle/Base,Sandcastle/Common", `two releases of one version keep every pinning repo: ${twoRel.get("zlib").get("1.3.1")}`);
  check(d.cvePinState("zlib", "1.3.2", wireMap) === "pinned" && d.cvePinState("zlib", "1.3.1", wireMap) === "old", "a /local/packages pinned row reaches the pin map");
  check(d.cveIdLink("CVE-2026-1234", { source: "zlib", group: "G1" }).getAttribute("href") === "#/cve/vulns/CVE-2026-1234?source=zlib&group=G1", "a CVE id opens its record");
  const adv = d.cveAdvisoryLinks("CVE-2026-1234", ["GHSA-abcd-efgh-ijkl", "RUSTSEC-2026-0001"]).map(([, u]) => u);
  check(adv[0] === "https://nvd.nist.gov/vuln/detail/CVE-2026-1234" && adv.includes("https://github.com/advisories/GHSA-abcd-efgh-ijkl") && adv.includes("https://rustsec.org/advisories/RUSTSEC-2026-0001.html"), `advisory links: ${adv.join(" ")}`);
  {
    const t = (await render(win, "#/cve/vulns/CVE-2026-7000?source=zlib&group=01M51CVEV2GROUP0000000000A"));
    const tx = t.textContent;
    for (const want of ["the whole text shown unclamped", "in zlib 1.3.1", "statements (2)", "what the sources say", "references (2)"]) check(tx.includes(want), `vuln page lacks ${want}: ${tx.slice(400, 1400)}`);
    const btns = t.querySelectorAll("button").map((b) => b.textContent);
    for (const want of ["1.3.1 and newer not affected", "not affected from ...", "not affected, every version", "undo"]) check(btns.includes(want), `vuln page lacks button ${want}: ${btns.join(" | ")}`);
    check(tx.includes("verdict on CVE-2026-7000 here: waived"), `vuln page: the group's verdict on this record: ${tx.slice(0, 600)}`);
    check(!btns.includes("accept"), "vuln page: a decided record offers accept");
    check(tx.includes("packages it names (1)"), "vuln page: the packages it names");
    check(t.querySelectorAll("a").some((a) => a.getAttribute("href") === "https://nvd.nist.gov/vuln/detail/CVE-2026-7000"), "vuln page: NVD link");
  }
  {
    const u = await render(win, "#/cve/vulns/CVE-2026-7001?source=zlib&group=01M51CVEV2GROUP0000000000A");
    const ub = u.querySelectorAll("button").map((b) => b.textContent);
    check(["accept", "waive", "reject"].every((b) => ub.includes(b)), `vuln page: an undecided record lacks its verdict buttons: ${ub.join(" | ")}`);
  }
  {
    // Sorting: ages, counts behind a glyph, empties last, colspans, a
    // spanning detail row travelling with its row, and back to the start.
    const { h } = d;
    const row = (name, age, n, ver) => h("tr", null, h("td", null, name), h("td", null, age), h("td", null, n), h("td", null, ver));
    const t = h(
      "table",
      null,
      h("thead", null, h("tr", null, h("th", { colspan: "2" }, "name"), h("th", null, "n"), h("th", null, "ver"))),
      h(
        "tbody",
        null,
        row("b", "3h ago", "\u25cb 53", "1.10.0"),
        h("tr", null, h("td", { colspan: "4" }, "detail of b")),
        row("a", "16w", "--", "1.9.2"),
        row("c", "59m30s", "\u25cf 7", "1.2"),
      ),
    );
    const names = () => t.tBodies[0].rows.map((r) => (r.cells[0] ? r.cells[0].textContent : "_")).join(",");
    const ths = t.tHead.rows[0].cells;
    d.sortTableBy(ths[0]);
    check(names() === "a,b,detail of b,c", `sort by name, detail row follows: ${names()}`);
    d.sortTableBy(ths[1]);
    check(names() === "c,b,detail of b,a", `sort by count past the glyph, empty last: ${names()}`);
    d.sortTableBy(ths[1]);
    check(names() === "b,detail of b,c,a", `descending, empty still last: ${names()}`);
    d.sortTableBy(ths[1]);
    check(names() === "b,detail of b,a,c" && !ths[1].getAttribute("data-sorted"), `third click restores the order: ${names()}`);
    d.sortTableBy(ths[2]);
    check(names() === "c,a,b,detail of b", `versions sort numerically: ${names()}`);
    // A closed detail slot (no cells yet) stays under its row, and a cell
    // changed in place (a live build) sorts by its new value.
    const slot = h("tr");
    t.tBodies[0].insertBefore(slot, t.tBodies[0].rows[1]);
    t.tBodies[0].rows[0].cells[3].textContent = "9.9";
    d.sortTableBy(ths[1]);
    d.sortTableBy(ths[2]);
    const at = t.tBodies[0].rows.indexOf(slot);
    check(at > 0 && t.tBodies[0].rows[at - 1].cells[0].textContent === "c", `empty detail slot follows its row: ${at}`);
    check(names() === "a,b,detail of b,c,_", `in-place change re-read: ${names()}`);
  }
  {
    // An outside contribution names its author at the top of the target page.
    check(d.targetCreditRows(null) === null, "no credit, no author row");
    const rows = d.targetCreditRows({ contributor_name: "Dan P", contributor_email: "dp@example.org", pull_request: "https://code.example/o/r/pulls/3" });
    const box = d.h("dl", null, rows);
    const a = box.querySelectorAll("a");
    check(box.textContent.includes("external author") && box.textContent.includes("Dan P <dp@example.org>"), `credit row: ${box.textContent}`);
    check(a.length === 1 && a[0].getAttribute("href") === "https://code.example/o/r/pulls/3", "credit row links the pull request");
    const bad = d.h("dl", null, d.targetCreditRows({ contributor_name: null, contributor_email: null, pull_request: "javascript:alert(1)" }));
    check(bad.querySelectorAll("a").length === 0 && bad.textContent.includes("(not named)"), "a non-http pull request is not linked");
  }
  const cveFix = JSON.parse(readFileSync(join(fixtures, "_cve_v1_groups_limit_500.json"), "utf8")).json;
  const parts = d.renderCveGroups(cveFix, pinMap);
  const rt = parts.review.textContent;
  check(rt.includes("needs review (1)") && rt.includes("old versions (1)") && rt.includes("(+1 old)"), `old versions split out: ${rt.slice(0, 300)}`);
  {
    // Each table builds its own header: one node shared by two tables
    // leaves the first with an empty cell.
    const heads = parts.review.querySelectorAll("table.cve-review-groups").map((t) => t.querySelectorAll("th").map((x) => x.textContent).join("|"));
    check(heads.length === 2 && heads.every((x) => x === "|package|coverage|matches|sev|epss|kev|fixed|advice|scanned"), `cve review headers: ${JSON.stringify(heads)}`);
  }
  {
    // An empty part keeps its heading, so the split bar never loses a tab.
    const none = d.renderCveGroups([], pinMap);
    const heads = [...none.review.querySelectorAll("h3"), ...none.audit.querySelectorAll("h3")].map((x) => x.textContent).join("|");
    check(heads === "needs review (0)|old versions (0)|fixed on branch (0)|settled (0)", `empty cve parts keep their headings: ${heads}`);
  }
  check(rt.includes("openssl-3.0.7 pinned") && rt.includes("zlib-1.3.1 old"), "pin tags on the rows");
  const rk = (u) => d.cveSourceRepoKey(u);
  check(rk("https://download.qt.io/official_releases/QtForPython/pyside6/PySide6-6.11.3-src/pyside-setup-everywhere-src-6.11.3.tar.xz") === "download.qt.io/official_releases/qtforpython/pyside6", `source repo key: ${rk("https://download.qt.io/official_releases/QtForPython/pyside6/PySide6-6.11.3-src/x-6.11.3.tar.xz")}`);
  check(rk("https://code.qt.io/pyside/pyside-setup.git") === "code.qt.io/pyside/pyside-setup", "git url repo key");
  check(rk("https://zlib.net/zlib-1.3.2.tar.gz") === null, "a file at the host root has no repo key");
  const sg = d.cveKeySuggestions("perl-DBD-MariaDB", ["https://cpan.metacpan.org/authors/id/D/DV/DVEEDEN/DBD-MariaDB-1.24.tar.gz"], [
    { kind: "Cpe", key: "mariadb:mariadb", records: 430, why: ["the product name spells mariadb"] },
  ]);
  check(sg.osv[0].key === "CPAN/DBD-MariaDB", `osv suggestion: ${JSON.stringify(sg.osv)}`);
  check(sg.cpe[0].key === "mariadb:mariadb" && sg.cpe.some((x) => x.key === "dbd-mariadb:dbd-mariadb"), `cpe suggestions: ${JSON.stringify(sg.cpe)}`);
  check(sg.distro[0].key === "redhat/perl-dbd-mariadb", "distro suggestion");
  const bs = d.cveBasisSuggestions("osv", "CPAN/DBD-MariaDB", sg, []);
  check(bs[0].startsWith("osv CPAN/DBD-MariaDB: recipe source https://cpan.metacpan.org/"), `basis: ${bs[0]}`);
  check(noid.goto && noid.goto.querySelector("a").getAttribute("href") === "#/cve/groups/01M51CVEV2GROUP0000000000A", "a NoIdentity refusal links its group");
  check(d.safeUrl("javascript:alert(1)") === null, "safeUrl let javascript: through");
  check(d.safeUrl("data:text/html,x") === null, "safeUrl let data: through");
  check(d.safeUrl("https://nvd.nist.gov/x") === "https://nvd.nist.gov/x", "safeUrl refused https");
  check(d.safeUrl(42) === null, "safeUrl took a non-string");
  const at = (t) => JSON.stringify(d.auditTarget(t));
  check(at("dev//registries/dev/recipes/zlib") === '{"kind":"recipe","recipe":"zlib","registry":"dev"}', `auditTarget recipe: ${at("dev//registries/dev/recipes/zlib")}`);
  check(at("scratch//x/recipes/zlib/") === '{"kind":"recipe","recipe":"zlib","registry":null}', "auditTarget scratch recipe");
  check(at("/candidates/zlib/01J00000000000000000000000") === '{"kind":"candidate","recipe":"zlib"}', "auditTarget candidate");
  check(at("image-test/01J00000000000000000000000") === '{"kind":"image-test","id":"01J00000000000000000000000"}', "auditTarget image-test");
  check(at("/api/v1/jobs/J-1?x") === '{"kind":"job","id":"J-1"}', "auditTarget job");
  check(d.auditTarget("nonsense") === null && d.auditTarget(null) === null, "auditTarget took junk");
  const ref = d.recipeRefFromSourceKey("git/dev/recipes/a+b/recipe.toml");
  check(ref && ref.registry === "dev" && ref.name === "a+b" && ref.href === "#/registries/dev/recipes/a%2Bb", "recipeRefFromSourceKey");
  check(d.recipeRefFromSourceKey("dev/recipes/zlib/other.toml") === null, "recipeRefFromSourceKey took a non-recipe path");

  // The action list: one line per source with something in it, linked to
  // its table; a token-gated read that 401s is named, not counted.
  const panel = d.buildActionPanel();
  win.document.body.appendChild(panel);
  await d.actRefresh();
  const actLines = () => panel.querySelectorAll(".act-item").map((li) => ({
    cls: li.className,
    text: li.children[0].textContent,
    href: li.children[0].tagName === "A" ? li.children[0].getAttribute("href") : null,
    subs: li.querySelectorAll(".act-sub a").map((a) => a.getAttribute("href")),
  }));
  const actLine = (want) => actLines().find((l) => l.text.includes(want));
  let line = actLine("DIVERGED");
  check(line && line.text.startsWith("1 ") && line.cls.includes("act-red") && line.href === "#/reproducibility?part=not-reproduced&find=aa", `action list repro: ${JSON.stringify(line)}`);
  check(!actLine("exposed pinned build"), "action list counted an exposure on a build no repo pins");
  line = actLine("image test failure");
  check(line && line.text.startsWith("1 ") && line.href === "#/images/live-usb/01M78XK2KM2565WKR7SEJTDJ61?reports", `action list images judge the newest tested build: ${JSON.stringify(line)}`);
  {
    await render(win, "#/images/live-usb/01M78XK2KM2565WKR7SEJTDJ61?reports");
    await settle();
    const dlg = win.document.querySelectorAll(".modal-itest-report");
    check(dlg.length === 1 && dlg[0].textContent.includes("live-usb 01M78XK2KM2565WKR7SEJTDJ61 -- test reports"), `?reports opens the build's test reports: ${dlg.length} dialogs`);
    const runs = dlg.length ? dlg[0].querySelectorAll(".itest-runs button") : [];
    check(runs.length === 1 && runs[0].textContent.includes("fail") && runs[0].textContent.includes("ur-xeon"), `?reports lists the build's runs: ${runs.length}`);
    win.document.dispatchEvent(Object.assign(new win.Event("keydown"), { key: "Escape" }));
  }
  line = actLine("low-disk");
  check(line && line.text.startsWith("1 ") && line.href === null, `action list disk links nowhere: ${JSON.stringify(line)}`);
  line = actLine("blocked target");
  check(line && line.href === "#/designer?part=open-blocks&find=id%3D01M4CR76MGCSC6SGHDEM512D6B%7Cid%3D01KZ9JPQCW292XARGF01RJ1PFF", `action list blocks narrow to their targets: ${JSON.stringify(line)}`);
  line = actLine("license review");
  check(line && line.cls.includes("act-yellow") && line.href === "#/license?part=scans-needing-review", `action list license: ${JSON.stringify(line)}`);
  line = actLine("identity queue");
  check(line && line.text.startsWith("3 ") && line.href === "#/cve/identities", `action list identity queue: ${JSON.stringify(line)}`);
  check(!actLine("infra failure"), "action list counted a weeks-old infrastructure failure");
  check(!actLine("malware"), "action list counted an empty malware queue");
  check(panel.textContent.includes("needs a token: proposal gates"), "action list names the token-gated source it could not read");
  check(panel.querySelector(".act-tab").className.includes("act-red"), "action list tab is red with failures listed");
  const tabCounts = (lv) => [...panel.querySelectorAll(".act-tab .act-total-" + lv)].map((x) => x.textContent);
  const sumLines = (lv) => [...panel.querySelectorAll(".act-list li")].filter((li) => li.parentNode.className === "act-list" && li.className.includes("act-" + lv)).reduce((s, li) => s + parseInt(li.children[0].textContent, 10), 0);
  check(panel.querySelectorAll(".act-tab .act-dot-red").length === 1 && tabCounts("red").join() === String(sumLines("red")), `action list tab red count: ${tabCounts("red")}`);
  check(panel.querySelectorAll(".act-tab .act-dot-yellow").length === 1 && tabCounts("yellow").join() === String(sumLines("yellow")), `action list tab yellow count: ${tabCounts("yellow")}`);
  const realFetch = win.fetch;
  win.fetch = async (path, init) => path.startsWith("/api/v1/jobs?state=failed")
    ? response(200, { json: [{ id: "J-1", failure_kind: "post_publish", finished_at: new Date().toISOString() }, { id: "J-2", failure_kind: "compile", finished_at: new Date().toISOString() }] })
    : realFetch(path, init);
  await d.actRefresh();
  line = actLine("infra failure");
  check(line && line.text.startsWith("1 ") && line.href === "#/jobs/J-1", `action list infra job: ${JSON.stringify(line)}`);
  win.fetch = async (path, init) => path.startsWith("/api/v1/jobs?state=failed")
    ? response(200, { json: ["J-1", "J-2"].map((id) => ({ id, recipe: id.toLowerCase(), failure_kind: "interrupted", finished_at: new Date().toISOString() })) })
    : realFetch(path, init);
  await d.actRefresh();
  line = actLine("infra failure");
  check(line && line.href === null && line.subs.join(" ") === "#/jobs/J-1 #/jobs/J-2", `action list infra jobs get a sub-link each: ${JSON.stringify(line)}`);
  win.fetch = realFetch;

  // find= lands in the shown part's filter box; "|" keeps either term.
  const found = await render(win, "#/designer?part=open-blocks&find=id%3D01M4CR76MGCSC6SGHDEM512D6B");
  await new Promise((r) => setTimeout(r, 200));
  const brows = found.querySelectorAll("table.designer-blocks tbody tr");
  check(brows.filter((r) => r.style.display !== "none").length === 1, `find= narrows the blocks table: ${brows.map((r) => r.style.display).join(",")}`);
  const either = await render(win, "#/designer?part=open-blocks&find=blktrace%7Cpython");
  await new Promise((r) => setTimeout(r, 200));
  check(either.querySelectorAll("table.designer-blocks tbody tr").filter((r) => r.style.display !== "none").length === 2, "find= a|b keeps both");

  const stubbed = (status, json) => async () => response(status, { json });
  win.fetch = stubbed(404, {});
  let r = await d.localGet("/local/x");
  check(!r.ok && r.status === 404 && r.reason === "not configured", `localGet 404: ${JSON.stringify(r)}`);
  r = await d.localGet("/local/x", "not found");
  check(r.reason === "not found", "localGet 404 with notFound");
  win.fetch = stubbed(500, { error: "io", reason: "disk on fire" });
  r = await d.localGet("/local/x");
  check(!r.ok && r.status === 500 && r.reason === "disk on fire" && r.body.error === "io", `localGet 500: ${JSON.stringify(r)}`);
  win.fetch = async () => { throw new Error("offline"); };
  r = await d.localGet("/local/x");
  check(!r.ok && r.status === 0 && r.reason === "offline", "localGet network failure");
  win.fetch = fetchStub;

  for (const p of missing) failures.push(`no fixture for ${p}; re-record with --record`);
  if (failures.length) {
    console.error(`smoke: ${failures.length} failure(s)\n${failures.join("\n")}`);
    process.exit(1);
  }
  console.log(`smoke: ${ROUTES.length} routes, race and helper checks passed`);
}

main().then(() => process.exit(0), (e) => {
  console.error(e);
  process.exit(1);
});
