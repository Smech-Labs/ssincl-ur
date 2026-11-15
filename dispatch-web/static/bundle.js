// dispatch-web SPA -- hand-rolled, no toolchain.
//
// One file. Four views: runs / run / job / registries. Hash-based
// router so the proxy never sees client routes. All HTTP goes
// through fetch + EventSource against same-origin /api/v1/*; the
// reverse-proxy in src/proxy.rs forwards to the dispatcher's UDS.
//
// Wire shapes mirror the Ur Project's autobuilder-api crate (types.rs).
// Hand-reviewed; if drift gets painful, generate from the
// dispatcher's OpenAPI later -- see docs/components/dispatch-web.md.

(() => {
  "use strict";

  // -- Tiny DOM helpers ----------------------------------------------

  // h("tag", {attr:val, onclick:fn}, child, child, ...)
  // children may be Node, string, number, false/null/undefined (skipped),
  // or an array (flattened).
  function h(tag, attrs, ...children) {
    const el = document.createElement(tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (v == null || v === false) continue;
        if (k === "class") el.className = v;
        else if (k.startsWith("on")) {
          // A string would become an inline handler: script from text.
          if (typeof v !== "function") throw new Error(`h(): ${k} must be a function`);
          el.addEventListener(k.slice(2), v);
        } else {
          el.setAttribute(k, v);
        }
      }
    }
    appendChildren(el, children);
    return el;
  }
  function appendChildren(el, list) {
    for (const c of list) {
      if (c == null || c === false) continue;
      if (Array.isArray(c)) appendChildren(el, c);
      else if (c instanceof Node) el.appendChild(c);
      else el.appendChild(document.createTextNode(String(c)));
    }
  }
  function hostChip(name, href) {
    const label = name || "?";
    return href
      ? h("a", { class: "host-chip", href, title: `test host ${label}` }, label)
      : h("span", { class: "host-chip", title: `test host ${label}` }, label);
  }

  function hostEnv(host, env) {
    return [hostChip(host), env ? h("span", { class: "muted" }, ` ${env}`) : null];
  }

  function clear(el) {
    while (el.firstChild) el.removeChild(el.firstChild);
  }
  // A URL from data (a CVE feed's reference, a federated repo) as an href
  // only when it is http(s); a javascript: one would run in this origin.
  function safeUrl(u) {
    if (typeof u !== "string") return null;
    try {
      const p = new URL(u, location.href).protocol;
      return p === "http:" || p === "https:" ? u : null;
    } catch (_) {
      return null;
    }
  }
  // SVG sibling of h(): elements must live in the SVG namespace or the
  // browser renders an inert <svg> with no geometry.
  const SVG_NS = "http://www.w3.org/2000/svg";
  function svg(tag, attrs, ...children) {
    const el = document.createElementNS(SVG_NS, tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (v == null || v === false) continue;
        if (k === "class") el.setAttribute("class", v);
        else el.setAttribute(k, v);
      }
    }
    appendChildren(el, children);
    return el;
  }

  // -- API helpers ---------------------------------------------------

  // GET a /local/* read as {ok, status, reason, data}; an error also
  // carries its parsed `body`. A 404 means the backing service is not
  // configured unless `notFound` names what is missing instead; status
  // 0 is a network failure.
  async function localGet(path, notFound) {
    try {
      const r = await fetch(path, { headers: { Accept: "application/json" } });
      if (r.ok) return { ok: true, status: r.status, data: await r.json() };
      const body = await r.json().catch(() => null);
      const fallback = r.status === 404 ? notFound || "not configured" : r.statusText;
      return { ok: false, status: r.status, reason: (body && body.reason) || fallback, body };
    } catch (e) {
      return { ok: false, status: 0, reason: String((e && e.message) || e) };
    }
  }

  // localGet for a read a view can do without: the data, or null.
  async function localOrNull(path) {
    const res = await localGet(path);
    return res.ok ? res.data : null;
  }

  // localGet for a view that renders a thrown error: the data, or an
  // Error whose notConfigured marks a 404.
  async function localData(path) {
    const res = await localGet(path);
    if (res.ok) return res.data;
    const err = new Error(res.reason);
    err.notConfigured = res.status === 404;
    throw err;
  }

  // One request envelope: JSON in and out, the operator's token as the
  // bearer unless `tokenless`, and one error shape, `<status>: <reason>`,
  // which parseActionError reads. designer-api says `error`, the
  // dispatcher API `message`: both are read, or one of them surfaces as a
  // wall of raw JSON.
  async function apiFetch(method, path, body, tokenless) {
    const headers = { Accept: "application/json" };
    if (body !== undefined) headers["Content-Type"] = "application/json";
    const tok = tokenless ? "" : getDesignerToken();
    if (tok) headers.Authorization = `Bearer ${tok}`;
    const init = { method, headers };
    if (body !== undefined) init.body = JSON.stringify(body || {});
    const r = await fetch(path, init);
    if (r.status === 204) return null;
    const text = await r.text().catch(() => "");
    let json = null;
    try {
      json = text ? JSON.parse(text) : null;
    } catch (_e) {
      /* non-JSON body (e.g. a proxy 502) -- fall back to raw text */
    }
    if (!r.ok) {
      const reason = json && (json.error || json.message);
      throw new Error(`${r.status}: ${reason || text || r.statusText}`);
    }
    return json;
  }

  // A read; the proxy injects its viewer token when the browser sends none.
  function api(path) {
    return apiFetch("GET", path, undefined, true);
  }

  // The operator's per-user designer approval token (PASETO v4
  // public), pasted into the SPA and kept in localStorage. Sent as
  // the bearer on /designer/v1 requests; dispatch-web forwards it
  // unchanged to designer-api, which stamps the decision actor from
  // its `sub`. Read endpoints don't need it. See docs/design/rbac.md.
  const DESIGNER_TOKEN_KEY = "ur.designer.token";
  // Pre-rename key. Read once and migrated on first access so an
  // operator who pasted a token before the rename is not silently
  // logged out; drop both this and the migration after a release.
  const DESIGNER_TOKEN_KEY_LEGACY = "urlinux.designer.token";
  function getDesignerToken() {
    try {
      const t = window.localStorage.getItem(DESIGNER_TOKEN_KEY);
      if (t) return t;
      const legacy = window.localStorage.getItem(DESIGNER_TOKEN_KEY_LEGACY);
      if (!legacy) return "";
      window.localStorage.setItem(DESIGNER_TOKEN_KEY, legacy);
      window.localStorage.removeItem(DESIGNER_TOKEN_KEY_LEGACY);
      return legacy;
    } catch (_e) {
      return "";
    }
  }
  function setDesignerToken(t) {
    try {
      if (t) window.localStorage.setItem(DESIGNER_TOKEN_KEY, t);
      else window.localStorage.removeItem(DESIGNER_TOKEN_KEY);
      window.localStorage.removeItem(DESIGNER_TOKEN_KEY_LEGACY);
    } catch (_e) {
      /* localStorage unavailable (private mode) -- token just won't persist */
    }
  }

  // POST a JSON body to a /designer/v1 decision endpoint. The pasted
  // approval token (when set) rides as the bearer; dispatch-web
  // forwards it unchanged, and designer-api enforces role + scope and
  // stamps the actor from the token. A missing/insufficient token
  // surfaces here as 401/403 with the server's reason in the JSON
  // `error` field.
  function apiPost(path, body) {
    return apiFetch("POST", path, body || {});
  }

  // PATCH with the operator's bearer. The topology layout endpoints are
  // Admin-gated and sparse: an absent field is left alone, so every caller
  // sends only what it is changing. Same envelope handling as apiPost.
  function apiPatch(path, body) {
    return apiFetch("PATCH", path, body || {});
  }

  // GET a /designer/v1 read endpoint with the operator's bearer. The
  // review-diff endpoints are Viewer-gated, so unlike the tokenless
  // /local/* reads these carry the pasted approval token; a missing
  // token reads back as 401 here and the panel shows the reason.
  function apiGet(path) {
    return apiFetch("GET", path);
  }

  // The set of federated (synced remote) repo names, from
  // /local/federated-repos. Loaded once and cached: a view that renders repo
  // names awaits `ensureFederated()` before painting, then `isFederated(name)`
  // decides whether the name gets the cyan `remote` id-repo colour. A repo
  // that is not federated (or an instance consuming none) stays local-green.
  let _fedRepos = null;
  async function ensureFederated() {
    if (_fedRepos) return _fedRepos;
    try {
      const d = await apiGet("/local/federated-repos");
      _fedRepos = new Set((d && d.names) || []);
    } catch (_e) {
      _fedRepos = new Set();
    }
    return _fedRepos;
  }
  function isFederated(name) {
    return !!_fedRepos && _fedRepos.has(name);
  }
  // The id-repo class for a repo name, cyan `remote` when federated.
  function repoIdClass(name) {
    return isFederated(name) ? "id-repo remote" : "id-repo";
  }

  // DELETE a dispatcher endpoint, carrying the operator's pasted token
  // as the bearer. Unlike the tokenless /local/* reads, the proxy only
  // injects its read-only viewer token when the browser sends none --
  // so a mutating call (DELETE /api/v1/jobs/{id}, Operator-gated) must
  // supply the operator token itself, which overrides the viewer one.
  // A missing/insufficient token reads back as 401/403; a finished run
  // as 409. Success is 204 No Content (empty body).
  function apiDelete(path) {
    return apiFetch("DELETE", path);
  }

  // -- Modal dialogs ---------------------------------------------------
  //
  // Promise-based replacements for window.prompt/confirm/alert. They
  // and every review modal build on one shell: backdrop + dialog +
  // header; Esc (to the topmost dialog only), backdrop-click, and the
  // [x] dismiss, as does a hashchange (the router is about to replace
  // the page). Dismissal resolves with the
  // cancel value so a pending decideBtn run() aborts quietly.

  // Dialogs open over the spot that was clicked (clamped to the
  // viewport), not viewport-center -- the operator's eyes and pointer
  // are already there. Tracked document-wide on capture so it works
  // regardless of which handler opens the dialog; keyboard activation
  // falls back to wherever the pointer last was.
  //
  // Clicks landing while a dialog is already open (e.g. a confirm
  // button) do NOT move lastPointer: a chained sequence -- reap's
  // confirm-then-info, say -- must keep every dialog anchored to the
  // original click, not jump to wherever the previous one's button sat.
  let lastPointer = null;
  // Open backdrops, oldest first: only the topmost one takes keys, so
  // one Esc closes a form opened over a review modal and not both.
  const openDialogs = [];
  document.addEventListener(
    "mousedown",
    (ev) => {
      if (openDialogs.length > 0) return;
      lastPointer = { x: ev.clientX, y: ev.clientY };
    },
    true,
  );

  // opts.cls: the dialog's size class (default the action dialog).
  // opts.bare: no .modal-body; the caller appends its own parts to
  // `dialog`. opts.anchored: false centres a large dialog instead of
  // opening it at the pointer. opts.onKey: keys other than Esc.
  function dialogShell(title, onDismiss, opts) {
    const o = opts || {};
    let settled = false;
    const teardown = () => {
      document.removeEventListener("keydown", onKey);
      window.removeEventListener("hashchange", dismiss);
    };
    // Marks the dialog settled and removes it; returns false when it
    // already was (so a submit racing a dismiss resolves only once).
    const finish = () => {
      if (settled) return false;
      settled = true;
      teardown();
      backdrop.remove();
      openDialogs.splice(openDialogs.indexOf(backdrop), 1);
      return true;
    };
    const dismiss = () => {
      if (finish() && onDismiss) onDismiss();
    };
    const onKey = (ev) => {
      if (openDialogs[openDialogs.length - 1] !== backdrop) return;
      if (ev.key === "Escape") {
        ev.preventDefault();
        dismiss();
      } else if (o.onKey) {
        o.onKey(ev);
      }
    };
    const backdrop = h("div", {
      class: "modal-backdrop",
      onclick: (ev) => {
        if (ev.target === ev.currentTarget) dismiss();
      },
    });
    const body = o.bare ? null : h("div", { class: "modal-body" });
    const dialog = h(
      "div",
      { class: `modal-dialog ${o.cls || "modal-action"}`, role: "dialog" },
      h(
        "div",
        { class: "modal-header" },
        h("h2", null, title),
        h(
          "a",
          {
            class: "modal-close",
            href: "#",
            title: "close",
            "aria-label": "close",
            onclick: (ev) => {
              ev.preventDefault();
              dismiss();
            },
          },
          "x",
        ),
      ),
      body,
    );
    backdrop.appendChild(dialog);
    document.addEventListener("keydown", onKey);
    window.addEventListener("hashchange", dismiss);
    document.body.appendChild(backdrop);
    openDialogs.push(backdrop);
    if (lastPointer && o.anchored !== false) {
      const place = () => {
        const r = dialog.getBoundingClientRect();
        const pad = 8;
        const x = Math.max(
          pad,
          Math.min(lastPointer.x - 24, window.innerWidth - r.width - pad),
        );
        const y = Math.max(
          pad,
          Math.min(lastPointer.y - 16, window.innerHeight - r.height - pad),
        );
        dialog.style.position = "fixed";
        // Fixed, its max-height: 100% is the whole viewport, so a tall
        // dialog clamped to `pad` ran off the bottom with its buttons.
        dialog.style.maxHeight = `${window.innerHeight - 2 * pad}px`;
        dialog.style.left = `${x}px`;
        dialog.style.top = `${y}px`;
      };
      place();
      // The caller appends the form fields AFTER this shell
      // returns, so the first clamp measured a header-only dialog;
      // re-clamp next frame against the real size or a pointer
      // near the viewport edge leaves half the form off-screen.
      requestAnimationFrame(place);
    }
    return { body, dialog, finish, dismiss };
  }

  // modalForm({title, submitLabel, danger, fields}) resolves to a
  // {key: value} object on submit, or null on cancel. Field spec:
  // {key, label, hint, kind: "text"|"textarea"|"choice", required,
  // placeholder, value, mono, rows, options, canned, autofill, when,
  // derive}. `hint` is a node, or a function of the values when what the
  // field means depends on a knob above it.
  //
  // `kind: "choice"` is a knob: `options` is [[value, label, hint]] and the
  // pick reads back like any other value, so `when` / `canned` / `derive`
  // can branch on it. One form then carries two shapes instead of asking
  // for the union of both and leaving the operator to work out which half
  // applies.
  // `when(values)` drops a field the picked shape does not use. A hidden
  // field is not validated and is absent from the result -- not blank.
  // `canned` entries render as chips that fill the input -- pick one
  // verbatim or edit it before submitting. As a function `(values) =>
  // entries` they are recomputed as the form is filled in, so a suggestion
  // can name what was just typed into another field.
  // `autofill` keeps the field on its chip (the first, or the last one
  // clicked) until it is typed into by hand. A suggestion you can read,
  // copy and edit beats a placeholder, which is invisible the moment there
  // is anything in the box and cannot be copied at all.
  // `derive(values)` makes a field read-only and recomputed from the other
  // fields on every keystroke: for a value that is not the operator's to
  // choose, showing it live beats asking for it and beats hiding it.
  // `live(values, fill)` is an async check shown under the field, re-run
  // (debounced) as the form changes; it resolves to a node, a string, or
  // null for nothing. Only the newest call's answer is painted. `fill(key,
  // value)` sets another field as if picked, so a search result can fill
  // the fields it answers.
  // Enter submits from a text input; required fields block submit
  // until non-blank.
  function modalForm(opts) {
    return new Promise((resolve) => {
      const shell = dialogShell(opts.title, () => resolve(null));
      const entries = [];
      const chipText = (item) => (typeof item === "string" ? item : item.text);
      const fill = (key, value) => {
        const target = entries.find((x) => x.field.key === key);
        if (!target) return;
        target.set(value);
        target.touched = true;
        if (target.input) target.input.classList.remove("invalid");
        recompute();
      };
      // Refresh visibility, chips and derived values from the current values
      // of the rest. Each result feeds forward, so a field may build on
      // another as long as it is declared after it.
      const recompute = () => {
        const values = {};
        entries.forEach((e) => (values[e.field.key] = e.get()));
        // Visibility first, and in its own pass: a field the picked shape
        // dropped is not part of the answer, so nothing below may suggest
        // from it or validate it.
        entries.forEach((e) => {
          e.shown = !e.field.when || !!e.field.when(values);
          e.wrap.hidden = !e.shown;
        });
        entries.forEach((e) => {
          const { field } = e;
          if (e.hintEl) e.hintEl.textContent = field.hint(values);
          if (e.chipRow) {
            const list =
              (typeof field.canned === "function" ? field.canned(values) : field.canned) || [];
            e.paintChips(list);
            // The suggestion follows the rest of the form until the operator
            // types their own answer -- and once they pick a different chip,
            // it follows THAT one rather than snapping back to the first.
            if (field.autofill && !e.touched && list.length) {
              e.set(chipText(list[Math.min(e.choice, list.length - 1)]));
            }
          }
          if (e.liveEl && e.shown) {
            clearTimeout(e.liveTimer);
            const seq = ++e.liveSeq;
            const snapshot = Object.assign({}, values, { [field.key]: e.get() });
            e.liveTimer = setTimeout(async () => {
              let out;
              try {
                out = await field.live(snapshot, fill);
              } catch (err) {
                out = h("span", { class: "s-failed" }, String(err.message || err));
              }
              if (seq !== e.liveSeq) return;
              clear(e.liveEl);
              if (out) e.liveEl.appendChild(typeof out === "string" ? document.createTextNode(out) : out);
            }, 250);
          }
          if (field.derive) {
            const next = field.derive(values);
            // `null` means no convention covers the shape the other fields
            // describe -- hand the field back to the user rather than locking
            // them out behind a read-only box we cannot fill. A derive may
            // switch between the two as the form is filled in; losing ownership
            // also CLEARS the box, since a value derived under the old shape is
            // stale and would otherwise read as the user's own answer.
            const owned = next !== null;
            if (owned) e.set(next);
            else if (e.owned) e.set("");
            e.owned = owned;
            e.input.readOnly = owned;
            e.input.classList.toggle("derived", owned);
          }
          values[field.key] = e.get();
        });
      };
      const submit = () => {
        const values = {};
        for (const e of entries) {
          if (!e.shown) continue;
          if (e.field.required && !e.get().trim()) {
            if (e.input) {
              e.input.classList.add("invalid");
              e.input.focus();
            }
            return;
          }
          if (e.input) e.input.classList.remove("invalid");
          values[e.field.key] = e.get();
        }
        if (shell.finish()) resolve(values);
      };
      for (const field of opts.fields) {
        const wrap = h("div", { class: "modal-field" });
        const entry = { field, shown: true, wrap, owned: false, touched: false, choice: 0, liveSeq: 0 };
        if (field.label) wrap.appendChild(h("label", null, field.label));
        // A hint may be a fixed node or, when what the field means depends on
        // a knob above it, a function of the form's values.
        if (typeof field.hint === "function") {
          entry.hintEl = h("div", { class: "field-hint" });
          wrap.appendChild(entry.hintEl);
        } else if (field.hint) {
          wrap.appendChild(field.hint);
        }
        if (field.kind === "choice") {
          // A knob, not a dropdown: both answers stay on screen with the
          // consequence of each spelled out, because the pick is the thing
          // the operator is least sure about.
          let picked = field.value || (field.options[0] && field.options[0][0]) || "";
          const why = h("div", { class: "field-hint" });
          const row = h("div", { class: "choice" });
          const paint = () => {
            clear(row);
            field.options.forEach(([val, label]) => {
              row.appendChild(
                h(
                  "button",
                  {
                    type: "button",
                    class: val === picked ? "on" : null,
                    "aria-pressed": val === picked ? "true" : "false",
                    onclick: () => {
                      picked = val;
                      paint();
                      recompute();
                    },
                  },
                  label,
                ),
              );
            });
            const opt = field.options.find(([val]) => val === picked);
            why.textContent = (opt && opt[2]) || "";
          };
          wrap.appendChild(row);
          wrap.appendChild(why);
          entry.get = () => picked;
          entry.set = (v) => {
            picked = v;
            paint();
          };
          paint();
        } else {
          const input =
            field.kind === "textarea"
              ? h("textarea", {
                  rows: String(field.rows || 6),
                  placeholder: field.placeholder || "",
                  class: field.mono ? "mono" : null,
                })
              : h("input", {
                  type: "text",
                  placeholder: field.placeholder || "",
                  class: field.mono ? "mono" : null,
                  onkeydown: (ev) => {
                    if (ev.key === "Enter") {
                      ev.preventDefault();
                      submit();
                    }
                  },
                });
          if (field.value) input.value = field.value;
          entry.input = input;
          entry.get = () => input.value;
          entry.set = (v) => {
            input.value = v;
          };
          if (field.canned) {
            const chipRow = h("div", { class: "canned" });
            entry.chipRow = chipRow;
            entry.paintChips = (list) => {
              clear(chipRow);
              list.forEach((item, i) => {
                chipRow.appendChild(
                  h(
                    "button",
                    {
                      type: "button",
                      class: field.mono ? "chip mono" : "chip",
                      title: typeof item === "string" ? null : item.title || null,
                      onclick: () => {
                        // A chip is a choice, not a keystroke: it leaves the
                        // field free to keep tracking the rest of the form.
                        entry.choice = i;
                        input.value = chipText(item);
                        input.classList.remove("invalid");
                        input.focus();
                        recompute();
                      },
                    },
                    typeof item === "string" ? item : item.node,
                  ),
                );
              });
            };
            wrap.appendChild(chipRow);
          }
          // Typing is what ends a suggestion's ownership of the box -- only a
          // real edit fires this, never a programmatic fill from recompute.
          input.addEventListener("input", () => {
            entry.touched = true;
            recompute();
          });
          wrap.appendChild(input);
          if (field.live) {
            entry.liveEl = h("div", { class: "field-hint live" });
            wrap.appendChild(entry.liveEl);
          }
        }
        entries.push(entry);
        shell.body.appendChild(wrap);
      }
      recompute();
      shell.body.appendChild(
        h(
          "div",
          { class: "modal-foot" },
          h("button", { class: "act", type: "button", onclick: shell.dismiss }, "cancel"),
          h(
            "button",
            { class: opts.danger ? "act no" : "act ok", type: "button", onclick: submit },
            opts.submitLabel || "ok",
          ),
        ),
      );
      const first = entries.find((e) => e.shown && e.input);
      if (first) first.input.focus();
    });
  }

  // modalConfirm({title, message, confirmLabel, danger}) resolves
  // true on confirm, false on any dismissal.
  function modalConfirm(opts) {
    return new Promise((resolve) => {
      const shell = dialogShell(opts.title, () => resolve(false));
      const okBtn = h(
        "button",
        {
          class: opts.danger ? "act no" : "act ok",
          type: "button",
          onclick: () => {
            if (shell.finish()) resolve(true);
          },
        },
        opts.confirmLabel || "confirm",
      );
      // A string message is a paragraph; a caller that built its own
      // node (e.g. a confirm listing every affected recipe) keeps its
      // structure rather than being nested inside a <p>.
      shell.body.appendChild(
        opts.message instanceof Node
          ? opts.message
          : h("p", { class: "modal-msg" }, opts.message),
      );
      shell.body.appendChild(
        h(
          "div",
          { class: "modal-foot" },
          h("button", { class: "act", type: "button", onclick: shell.dismiss }, "cancel"),
          okBtn,
        ),
      );
      okBtn.focus();
    });
  }

  // modalInfo(title, message) -- alert replacement; resolves on dismiss.
  // A caller that built its own node (explainActionError) keeps its
  // structure instead of being flattened into one <p>, same rule as
  // modalConfirm.
  function modalInfo(title, message) {
    return new Promise((resolve) => {
      const shell = dialogShell(title, () => resolve());
      const okBtn = h(
        "button",
        {
          class: "act",
          type: "button",
          onclick: () => {
            if (shell.finish()) resolve();
          },
        },
        "ok",
      );
      shell.body.appendChild(
        message instanceof Node ? message : h("p", { class: "modal-msg" }, message),
      );
      shell.body.appendChild(h("div", { class: "modal-foot" }, okBtn));
      okBtn.focus();
    });
  }

  // -- Action-error explanation --------------------------------------
  //
  // A designer-api refusal arrives as one long correct sentence: HTTP
  // status, typed-error envelope, then a paragraph of dense prose. That
  // is the right shape for a log line and the wrong shape for a dialog
  // -- the operator has to read to the end to find out what they are
  // supposed to DO, and the recipe names it mentions are dead text.
  // These recognizers split a refusal into reason / facts / next step,
  // link every name they can resolve to its target page, and offer a
  // direct jump to the one target that unblocks the action. The raw
  // message is always kept (collapsed), and an error no recognizer
  // claims falls back to it whole -- an unparsed refusal must never be
  // a swallowed refusal.

  // "500: promote: config field "soname-abi" is missing or invalid:
  // accept refused: <detail>" -> {status, field, detail, raw}. Every
  // part is optional; a bare string parses to itself as `detail`.
  function parseActionError(raw) {
    const text = String(raw == null ? "" : raw);
    let rest = text;
    let status = null;
    const st = /^(\d{3}):\s*/.exec(rest);
    if (st) {
      status = Number(st[1]);
      rest = rest.slice(st[0].length);
    }
    let field = null;
    const fd = /config field "([^"]+)" is (?:missing or invalid|invalid):\s*/.exec(rest);
    if (fd) {
      field = fd[1];
      rest = rest.slice(fd.index + fd[0].length);
    }
    return { status, field, detail: stripRefusalPrefix(rest), raw: text };
  }

  // "accept refused" repeats the dialog's own title and "promote" names
  // the phase the operator is already in; neither survives into the
  // explanation. One place, because the same reason string arrives two
  // ways -- thrown by a decision, and previewed by a gate row.
  function stripRefusalPrefix(s) {
    return String(s == null ? "" : s)
      .replace(/^(?:accept refused|promote):\s*/, "")
      .trim();
  }

  // A /designer/v1/proposal-gates row in parseActionError's shape. The
  // gate carries the reason the accept would have thrown, minus the HTTP
  // status and the `config field "..."` wrapper -- the field is its own
  // column here, so it is threaded in rather than parsed out.
  function parseGateRefusal(gate) {
    const reason = String((gate && gate.reason) || "");
    return {
      status: null,
      field: (gate && gate.field) || null,
      detail: stripRefusalPrefix(reason),
      raw: reason,
    };
  }

  // Recipe names a soname might plausibly be built by, most specific
  // first: libgeocode-glib-2.so.0 -> geocode-glib-2, geocode-glib.
  // Only ever used to look up an EXACT match in the designer journal --
  // a guess that hits nothing renders no link, which is the right
  // outcome. Sending an operator to the wrong target would be worse
  // than sending them nowhere.
  function sonameStems(soname) {
    const out = [];
    const push = (v) => {
      if (v && !out.includes(v)) out.push(v);
    };
    const base = String(soname || "").replace(/\.so(\.\d+)*$/, "");
    push(base);
    push(base.replace(/-[\d.]+$/, ""));
    const noLib = base.replace(/^lib/, "");
    push(noLib);
    push(noLib.replace(/-[\d.]+$/, ""));
    push(noLib.replace(/[-.]?[\d.]+$/, ""));
    return out.filter(Boolean);
  }

  // One pass over /local/designer, keyed both ways every caller needs:
  // `names` is name -> {id, name, state, proposal, closure, stage_mode}
  // for turning a name in a refusal into somewhere to go, `closureOf` is
  // target id -> closure name, for deciding which closures' provider
  // maps are worth fetching. A journal we cannot read resolves to two
  // empty maps: the dialog still renders, just without links. Never
  // throws -- an explanation must not fail louder than the error it is
  // explaining.
  function indexDesigner(data) {
    const names = new Map();
    const closureOf = new Map();
    for (const c of (data && data.closures) || []) {
      for (const t of c.targets || []) {
        if (!t || !t.id) continue;
        closureOf.set(t.id, c.name);
        // First closure wins: a name in two closures is rare, and the
        // ordering here is the view's own (active work first).
        if (!t.name || names.has(t.name)) continue;
        names.set(t.name, {
          id: t.id,
          name: t.name,
          state: t.state,
          proposal: t.pending_proposal_id || null,
          closure: c.name,
          stage_mode: !!c.stage_mode,
        });
      }
    }
    return { names, closureOf };
  }

  // `res` is an already-fetched /local/designer response, or the promise
  // of one still in flight -- /local/designer is the most expensive read
  // in the app, and the pages that draw gated buttons are the pages that
  // were already fetching it.
  async function designerIndex(res) {
    try {
      const r = await (res || fetchDesigner());
      if (r && r.ok && r.data) return indexDesigner(r.data);
    } catch (_e) {
      /* fall through to the empty index */
    }
    return { names: new Map(), closureOf: new Map() };
  }

  async function designerNameIndex() {
    return (await designerIndex()).names;
  }

  // A recipe name rendered in target purple, linked to its target page
  // when the journal knows it. Unknown names stay plain mono -- the
  // absence of a link is itself information ("this is not in a closure
  // I can see").
  function errName(name, index) {
    const hit = index && index.get(name);
    if (!hit) return h("span", { class: "mono" }, name);
    const title = [
      `state: ${hit.state}`,
      `closure: ${hit.closure}`,
      hit.proposal ? "has a pending proposal" : null,
    ]
      .filter(Boolean)
      .join(" -- ");
    return h("a", { class: "id-target", href: targetHref(hit.id), title }, name);
  }

  // Interleave linked names into a sentence: errText(index, "'", name,
  // "' needs ...") where a bare string is literal and {name} is looked
  // up. Keeps the recognizers readable.
  function errText(index, parts) {
    return parts.map((p) =>
      p && typeof p === "object" && p.name !== undefined ? errName(p.name, index) : p,
    );
  }

  // Renders the spec every recognizer returns. `facts` is a list of
  // [label, value-nodes] rows; `next` the imperative step; `note` the
  // muted why-this-is-happening footnote; `goto` an optional jump.
  // Everything except `reason` may be omitted. A recognizer also sets
  // `tip`: the step in one short sentence, for the hover card, which
  // has no room for the full `next` and cannot be clicked through.
  function errExplain(spec) {
    const box = h("div", { class: "err-explain" });
    box.appendChild(
      h("p", { class: "err-reason" }, h("span", { class: "err-lbl" }, "Reason"), spec.reason),
    );
    if (spec.facts && spec.facts.length) {
      box.appendChild(
        h(
          "dl",
          { class: "err-facts" },
          spec.facts.map(([label, value]) =>
            h("div", null, h("dt", null, label), h("dd", null, value)),
          ),
        ),
      );
    }
    if (spec.paras) {
      for (const para of spec.paras) box.appendChild(h("p", { class: "err-para" }, para));
    }
    if (spec.next) {
      box.appendChild(
        h("p", { class: "err-next" }, h("span", { class: "err-lbl" }, "What to do"), spec.next),
      );
    }
    if (spec.goto) box.appendChild(spec.goto);
    if (spec.note) box.appendChild(h("p", { class: "err-note" }, spec.note));
    if (spec.raw) {
      box.appendChild(
        h(
          "details",
          { class: "err-raw" },
          h("summary", null, "server message"),
          h("pre", null, spec.raw),
        ),
      );
    }
    return box;
  }

  // The one-click escape hatch. Navigating the hash fires the
  // dialogShell's own hashchange dismiss, so the anchor needs no
  // onclick -- following it closes the dialog and lands on the target.
  function errGoto(hit, why) {
    return h(
      "div",
      { class: "err-goto" },
      h("a", { class: "act ok", href: targetHref(hit.id) }, `take me to ${hit.name}`),
      h(
        "span",
        { class: "err-goto-note" },
        hit.proposal
          ? `proposal waiting for review in ${hit.closure}`
          : `state ${hit.state} in ${hit.closure}`,
        why ? ` -- ${why}` : null,
      ),
    );
  }

  // soname-abi: the candidate links an interface no repo in the
  // promotion path offers yet. `unmet` entries read
  // "libgeocode-glib-2.so.0 >= 0.0 (Common+Base offers no provider)".
  function explainSonameAbi(p, index) {
    const m =
      /^'([^']+)' links a newer library interface than the (.+?) stage repo provides:\s*(.+?)\.\s*The soname major/s.exec(
        p.detail,
      );
    if (!m) return null;
    const [, name, repo, listed] = m;
    const unmet = listed.split("; ").map((entry) => {
      const e = /^(\S+)\s*>=\s*(\S+)\s*\((?:.+?) offers (.+?)\)$/.exec(entry.trim());
      return e
        ? { soname: e[1], floor: e[2], have: e[3] }
        : { soname: entry.trim(), floor: null, have: null };
    });
    const missing = unmet.filter((u) => u.have === "no provider");
    const reason =
      unmet.length === 1
        ? errText(index, [
            " ",
            { name },
            ` needs ${unmet[0].soname}, and nothing in ${repo} provides `,
            missing.length ? "it" : "a new enough version of it",
            " yet.",
          ])
        : errText(index, [
            " ",
            { name },
            ` needs ${unmet.length} library interfaces that ${repo} does not provide yet.`,
          ]);
    // Who ships each unmet soname, read off the closure's candidate
    // manifests. This is the whole shortcut: the answer to "what has to
    // land first" is a name the refusal does not contain and the soname
    // does not imply (libKF6ConfigCore.so.6 ships in kconfig), so it is
    // looked up rather than guessed. Ordered so a member with a proposal
    // waiting -- the one an operator can act on now -- comes first.
    const provs = sonameProvidersFor((index.get(name) || {}).closure);
    const providersOf = (soname) => {
      const who = (provs && provs.get(soname)) || [];
      return who
        .map((n) => index.get(n))
        .filter(Boolean)
        .sort((a, b) => (b.proposal ? 1 : 0) - (a.proposal ? 1 : 0));
    };
    const blockers = [];
    for (const u of unmet) {
      u.providers = providersOf(u.soname);
      for (const hitp of u.providers) {
        if (!blockers.some((b) => b.id === hitp.id)) blockers.push(hitp);
      }
    }
    // The jump. A resolved provider beats the name guess below it, which
    // hits 1 candidate in 48 on a live closure -- kept only as the answer
    // for an instance whose provider map could not be read.
    let hit = blockers.find((b) => b.proposal) || blockers[0] || null;
    if (!hit && unmet.length) {
      for (const stem of sonameStems(unmet[0].soname)) {
        if (index.has(stem)) {
          hit = index.get(stem);
          break;
        }
      }
    }
    // A floor against a missing provider is noise -- ">= 0.0" tells the
    // operator nothing, and the floor only becomes a fact worth reading
    // once something is there to compare it against.
    const facts = unmet.map((u) => [
      u.soname,
      [
        !u.floor || u.have === "no provider"
          ? `no provider in ${repo}`
          : `needs interface >= ${u.floor}, ${repo} has ${u.have}`,
        u.providers.length ? " -- ships in " : null,
        u.providers.map((x, i) => [i ? ", " : null, errName(x.name, index)]),
      ],
    ]);
    // Naming them is the point, so the step names them. Without a
    // provider map it falls back to the shape it had: what to do, minus
    // who to do it to.
    const nameList = (nodes) =>
      nodes.map((x, i) => [i ? (i === nodes.length - 1 ? " and " : ", ") : null, x]);
    const gotoWhy = (target) => {
      const u = unmet.find((x) => x.providers.includes(target));
      return u ? `ships ${u.soname}` : `likely provider of ${unmet[0].soname}`;
    };
    const next = blockers.length
      ? [
          "Accept ",
          nameList(blockers.map((b) => errName(b.name, index))),
          " in this closure first, then accept ",
          errName(name, index),
          " again -- the batch flushes together, so a provider accepted here never has to reach ",
          repo,
          " on its own.",
        ]
      : [
          "Promote the package that provides ",
          unmet.length === 1 ? unmet[0].soname : "each of these",
          " first, then accept ",
          errName(name, index),
          " again. In a staged closure it is enough to accept the provider's proposal into this same closure -- the batch flushes together, so the provider never has to reach ",
          repo,
          " on its own.",
        ];
    return {
      reason,
      facts,
      next,
      tip: blockers.length
        ? [
            "Accept ",
            nameList(blockers.map((b) => errName(b.name, index))),
            " in this closure first, then accept ",
            errName(name, index),
            " again.",
          ]
        : unmet.length === 1
          ? `Promote a package that provides ${unmet[0].soname} into ${repo} or into this closure, then accept again.`
          : `Promote the providers of these ${unmet.length} interfaces first, then accept again.`,
      goto: hit ? errGoto(hit, gotoWhy(hit)) : null,
      note: "The soname major is unchanged, so the dependency graph cannot see this gap on its own -- that is why the refusal comes at accept time rather than at build time.",
      raw: p.raw,
    };
  }

  // abi-cascade: this candidate bumps an ABI, so every in-closure
  // dependent has to clear review before it can land.
  function explainAbiCascade(p, index) {
    const m =
      /^'([^']+)' bumps an ABI and (\d+) dependent\(s\) have not been accepted yet:\s*(.+?)\.\s*Review/s.exec(
        p.detail,
      );
    if (!m) return null;
    const [, name, , listed] = m;
    const deps = listed
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    // Send them to the first dependent that actually has something to
    // review; a dependent still building has nothing to click yet.
    const ready = deps.map((d) => index.get(d)).filter((x) => x && x.proposal);
    const hit = ready[0] || deps.map((d) => index.get(d)).find(Boolean) || null;
    return {
      reason: errText(index, [
        " ",
        { name },
        ` bumps an ABI, and ${deps.length} package${deps.length === 1 ? "" : "s"} that depend`,
        deps.length === 1 ? "s" : "",
        " on it ",
        deps.length === 1 ? "has" : "have",
        " not been accepted yet.",
      ]),
      facts: [
        [
          "waiting on",
          h(
            "span",
            { class: "err-names" },
            deps.map((d, i) => [i ? ", " : null, errName(d, index)]),
          ),
        ],
      ],
      next: [
        "Review and accept each dependent's rebuild first, then accept ",
        errName(name, index),
        " -- the whole set promotes atomically.",
      ],
      tip: `Accept ${deps.length === 1 ? "the dependent's" : "each dependent's"} rebuild first -- the whole set promotes atomically.`,
      goto: hit
        ? errGoto(hit, hit.proposal ? "waiting on your review" : "not reviewable yet")
        : null,
      note: "To strand a dependent deliberately, use approve anyway below; the reason you give is recorded on the decision note.",
      raw: p.raw,
    };
  }

  // rustlib-abi: the mirror image -- not "what does this need" but
  // "what does promoting this break".
  function explainRustlibAbi(p, index) {
    const m =
      /^'([^']+)' publishes (.+?), and (\d+) package\(s\) in (.+?) were compiled against a different hash of it:\s*(.+?)\.\s*A rustlib/s.exec(
        p.detail,
      );
    if (!m) return null;
    const [, name, hashes, count, repo, listed] = m;
    const more = /\s+and (\d+) more$/.exec(listed);
    const consumers = listed
      .replace(/\s+and \d+ more$/, "")
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    const hit = consumers.map((c) => index.get(c)).find(Boolean) || null;
    return {
      reason: errText(index, [
        " Promoting ",
        { name },
        ` would republish a crate at a new hash, and ${count} package${count === "1" ? "" : "s"} in ${repo} ${count === "1" ? "was" : "were"} compiled against the old one.`,
      ]),
      facts: [
        ["publishes", h("span", { class: "mono" }, hashes)],
        [
          "would strand",
          h(
            "span",
            { class: "err-names" },
            consumers.map((c, i) => [i ? ", " : null, errName(c, index)]),
            more ? ` and ${more[1]} more` : null,
          ),
        ],
      ],
      next: [
        "Re-plan the lock closure (rust_plan) so those consumers rebuild against the new hash, then accept them into this closure before ",
        errName(name, index),
        " -- the set flushes atomically.",
      ],
      tip: "Re-plan the lock closure (rust_plan) so those consumers rebuild, then accept them into this closure first.",
      goto: hit ? errGoto(hit, "one of the affected consumers") : null,
      note: "A rustlib require is an exact hash match, so there is no slack here: the moment the provider republishes, every consumer of the old hash has no provider at all.",
      raw: p.raw,
    };
  }

  // license_scans: the scanner ran but would not commit to an answer, so
  // the SPDX expression is a curator's to settle. Two shapes -- an
  // ambiguous scan, and no scan matching the current sources at all.
  function explainLicenseScan(p, index) {
    if (p.field !== "license_scans") return null;
    const nr =
      /^the license scan for '([^']+)' needs review \(reason: ([^;]+); computed aggregate: "([^"]*)"\)/s.exec(
        p.detail,
      );
    if (nr) {
      const [, name, why, aggregate] = nr;
      const scan = (/\/license-scans\/([^/]+)\/resolve/.exec(p.detail) || [])[1] || null;
      return {
        reason: errText(index, [
          " The license scan for ",
          { name },
          " came back ambiguous, so its SPDX expression has to be settled by hand before it can be promoted.",
        ]),
        facts: [
          ["needs review", why],
          ["scanner read", h("span", { class: "mono" }, aggregate)],
        ],
        next: [
          "Resolve the final expression in the ",
          h("a", { href: "#/license" }, "License view"),
          scan ? [" (scan ", h("span", { class: "mono" }, scan), ")"] : null,
          ", then accept ",
          errName(name, index),
          " again.",
        ],
        tip: "Resolve the final SPDX expression in the License view, then accept again.",
        raw: p.raw,
      };
    }
    const miss = /^no completed license scan recorded for '([^']+)'[^;]*;\s*([^.]+)\./s.exec(p.detail);
    if (!miss) return null;
    const [, name, hint] = miss;
    return {
      reason: errText(index, [
        " No completed license scan matches ",
        { name },
        "'s current sources, so there is no verdict to promote against.",
      ]),
      facts: [["why", hint]],
      next: [
        "Run `designer license-gaps --scan` to scan the recipe as it is built now, then accept ",
        errName(name, index),
        " again. A recipe dispatched after `license_api_socket` was configured is scanned before its first build and never reaches this.",
      ],
      tip: "Run `designer license-gaps --scan`, then accept again.",
      raw: p.raw,
    };
  }

  // malware_scans: same shape of gate as the license one, but its
  // rejection is terminal -- worth saying so on the card rather than
  // sending an operator to a queue that has nothing for them to do.
  function explainMalwareScan(p, index) {
    if (p.field !== "malware_scans") return null;
    const scanHref = (id) => `#/malware/scans/${encodeURIComponent(id)}`;
    const nr =
      /^the malware scan for '([^']+)' needs review \((\d+) gating finding\(s\), max severity ([^)]+)\)\..*?\(scan ([^)]+)\)/s.exec(
        p.detail,
      );
    if (nr) {
      const [, name, count, severity, scan] = nr;
      return {
        reason: errText(index, [
          " The malware scan for ",
          { name },
          ` flagged ${count} gating finding${count === "1" ? "" : "s"}, and a curator has to decide them before it can be promoted.`,
        ]),
        facts: [
          ["gating findings", count],
          ["max severity", severity],
        ],
        next: [
          "Decide the findings on ",
          h("a", { href: scanHref(scan) }, "the scan"),
          ", then accept ",
          errName(name, index),
          " again.",
        ],
        tip: "Decide the findings on the scan in the malware queue, then accept again.",
        goto: h(
          "div",
          { class: "err-goto" },
          h("a", { class: "act ok", href: scanHref(scan) }, "take me to the scan"),
          h("span", { class: "err-goto-note" }, `${count} finding(s), max severity ${severity}`),
        ),
        raw: p.raw,
      };
    }
    const rejected = /^the malware scan for '([^']+)' was REJECTED \(scan ([^)]+)\):\s*(.*?)\.\s*Rejection/s.exec(
      p.detail,
    );
    if (rejected) {
      const [, name, scan, rationale] = rejected;
      return {
        reason: errText(index, [" The malware scan for ", { name }, " was rejected, so this candidate cannot be promoted at all."]),
        facts: [["rationale", rationale]],
        next: [
          "Nothing here can lift this. The rejection is permanent for this sha-set -- only a new upstream artifact gets a fresh verdict. Withdraw the proposal and bump the source, or read ",
          h("a", { href: scanHref(scan) }, "the scan"),
          " for the rationale in full.",
        ],
        tip: "Permanent for these sources: only a new upstream artifact gets a fresh verdict.",
        note: "A rejected sha-set stays rejected however many times it is rebuilt, which is the point -- the verdict is about the bytes, not about the build.",
        raw: p.raw,
      };
    }
    const noscan = /^no malware scan recorded for '([^']+)' at version "([^"]*)"/s.exec(p.detail);
    if (noscan) {
      const [, name, version] = noscan;
      return {
        reason: errText(index, [" No malware scan was ever recorded for ", { name }, ", and a promotion will not proceed without a verdict."]),
        facts: [["version", h("span", { class: "mono" }, version || "(unset)")]],
        next: "Designer's runner scans sources before the first build, so a missing row means the scan never ran -- check that the malware journal and the scanner are reachable, then re-dispatch the build.",
        tip: "The scan never ran: check the scanner, then re-dispatch the build.",
        raw: p.raw,
      };
    }
    return null;
  }

  function explainCveGroups(p) {
    if (p.field !== "cve_groups") return null;
    const goto = (id, note) =>
      h("div", { class: "err-goto" }, h("a", { class: "act ok", href: `#/cve/groups/${encodeURIComponent(id)}` }, "take me to the CVE group"), h("span", { class: "err-goto-note" }, note));
    const noid = /^'([^']+)' (\S+) \(([^)]*)\) has no decided CVE identity \(coverage (\w+)\).*?#\/cve\/groups\/([0-9A-Za-z]+)/s.exec(p.detail);
    if (noid) {
      const [, name, version, was, coverage, group] = noid;
      return {
        reason: ` ${name} ${version} has no decided CVE identity, so nothing says which vulnerability records are about it.`,
        facts: [
          ["coverage", coverage],
          ["version", `${version} (${was})`],
        ],
        next: ["Confirm one of its candidates, or mark it first party if it is ours, on ", h("a", { href: `#/cve/groups/${encodeURIComponent(group)}` }, "its CVE group"), ", then accept again."],
        tip: "Confirm an identity, or mark the package first party, on its CVE group, then accept again.",
        goto: goto(group, `coverage ${coverage}`),
        raw: p.raw,
      };
    }
    const nr = /^'([^']+)' (\S+) \(([^)]*)\) has (\d+) unreviewed CVE\(s\), max severity (\w+)\. Decide group (\S+) /s.exec(p.detail);
    if (nr) {
      const [, name, version, , count, severity, group] = nr;
      return {
        reason: ` ${name} ${version} has ${count} unreviewed CVE${count === "1" ? "" : "s"}, and a curator has to decide its group first.`,
        facts: [
          ["unreviewed", count],
          ["max severity", severity],
        ],
        next: ["Decide ", h("a", { href: `#/cve/groups/${encodeURIComponent(group)}` }, "the CVE group"), ", then accept again."],
        tip: "Decide the CVE group, then accept again.",
        goto: goto(group, `${count} CVE(s), max severity ${severity}`),
        raw: p.raw,
      };
    }
    return null;
  }

  // Auth is the other refusal an operator hits routinely, and the
  // server's wording ("forbidden") does not say what to do about it.
  function explainAuth(p) {
    if (p.status !== 401 && p.status !== 403) return null;
    return {
      reason:
        p.status === 401
          ? " No designer token was sent with this request, so the server could not tell who is asking."
          : " The designer token in the header does not carry the role this action needs (decisions are Curator-gated).",
      next: "Paste a token with the right role into the token box in the page header, then try the action again.",
      tip: "Paste a token with the right role into the header token box.",
      raw: p.raw,
    };
  }

  // Fallback: no recognizer claimed it. Still worth breaking the prose
  // into sentences -- the first one is almost always the reason, and
  // one sentence per line beats one paragraph of forty words.
  function explainGeneric(p) {
    const body = p.detail || p.raw;
    const sentences = body
      .split(/(?<=\.)\s+(?=[A-Z(])/)
      .map((s) => s.trim())
      .filter(Boolean);
    const [first, ...rest] = sentences.length ? sentences : [body];
    return {
      reason: ` ${first}`,
      paras: rest.length ? rest : null,
      // No `tip`: an unrecognized refusal has no step this code knows,
      // and inventing one would be worse than the card saying nothing.
      raw: sentences.length > 1 ? p.raw : null,
    };
  }

  // The recognizer chain, shared by the thrown-refusal dialog and by the
  // gated approve button's hover card. An empty `index` is a valid call:
  // every recognizer degrades to unlinked names, which is exactly what
  // an inert card wants. A recognizer that throws on unexpected prose is
  // skipped rather than allowed to swallow the refusal.
  function explainSpec(p, index) {
    const auth = explainAuth(p);
    if (auth) return auth;
    for (const rec of [
      explainSonameAbi,
      explainAbiCascade,
      explainRustlibAbi,
      explainLicenseScan,
      explainMalwareScan,
      explainCveGroups,
    ]) {
      let spec = null;
      try {
        spec = rec(p, index);
      } catch (_e) {
        spec = null;
      }
      if (spec) return spec;
    }
    return explainGeneric(p);
  }

  // Turn a thrown Error (or any string) into a dialog body. Async
  // because the linking needs the designer journal; a recognizer that
  // needs no names still pays only one cached-ish fetch, and only when
  // something actually failed.
  async function explainActionError(raw) {
    const p = parseActionError(raw);
    // Auth needs no names, and an index fetch that is about to fail the
    // same way would only stack a second error on the first.
    const auth = explainAuth(p);
    if (auth) return errExplain(auth);
    let index = new Map();
    if (p.field) index = await designerNameIndex();
    return errExplain(explainSpec(p, index));
  }

  // The same explanation for a refusal that has not been thrown yet: the
  // gate preview says the accept would fail, so the operator gets the
  // dialog they would have got by clicking it -- links, jump and all --
  // without the pointless round trip.
  async function explainGateRefusal(gate) {
    // The dialog can wait for the names; the card cannot.
    await ensureGateContext();
    return errExplain(explainSpec(parseGateRefusal(gate), designerNames));
  }

  // A decision-action button. On click it runs `run()` (which POSTs
  // to designer-api), then re-renders the current view -- or runs
  // `after()` instead when given (e.g. navigate elsewhere). `run()`
  // may resolve to the sentinel `false` to abort quietly (e.g. the
  // operator cancelled a dialog). Errors are shown in a modal with the
  // server's message -- a viewer token hitting a curator endpoint
  // reads back as a 403 here.
  function decideBtn(label, cls, run, after, title) {
    return h(
      "button",
      {
        class: cls ? `act ${cls}` : "act",
        title: title || null,
        onclick: (ev) => runDecision(ev.currentTarget, run, after),
      },
      label,
    );
  }

  async function runDecision(btn, run, after) {
    btn.disabled = true;
    try {
      const did = await run();
      if (did === false) {
        btn.disabled = false;
        return;
      }
      if (after) {
        after();
      } else {
        await route({ keepScroll: true });
      }
    } catch (e) {
      await modalInfo(
        "action failed",
        await explainActionError((e && e.message) || e),
      );
      btn.disabled = false;
      // A multi-step action can fail after its first step landed
      // (abandoned but not reaped, paused but not resumed): show
      // what the server holds now, not the page from before.
      await route({ keepScroll: true, soft: true });
    }
  }

  const PROPOSAL_DECIDE_TITLES = {
    approve:
      "Approve the candidate: the recipe and its build outputs are promoted into the closure (becomes canonical).",
    withdraw:
      "Withdraw: drop this option. The recipe leaves the review list and the closure stops pinning its build, so members that need it fall back to the base pointer. In-closure dependents rebuild -- including staged ones, whose acceptance is taken back. No verdict is recorded.",
    reject:
      "Reject the candidate: it is not promoted and the recipe is sent back to be rebuilt / re-proposed.",
  };

  // The same titles for a surface that advances afterwards. Only the
  // target detail page does; saying so on the closure table's inline
  // buttons, which stay put, would be a lie.
  const REVIEW_RUN_SUFFIX =
    " Then continues to the next proposal waiting in this closure.";
  const PROPOSAL_REVIEW_RUN_TITLES = Object.fromEntries(
    Object.entries(PROPOSAL_DECIDE_TITLES).map(([k, v]) => [k, v + REVIEW_RUN_SUFFIX]),
  );

  // The proposal decision triplet, in one canonical order everywhere it
  // appears (designer overview, target detail, closure detail):
  // approve / withdraw / reject -- destructive last. `titles` supplies
  // the long-form hover text where there's room for it.
  // Which pending proposals the promotion gate would refuse if approved
  // right now, keyed by proposal id. Refreshed by the views that draw
  // approve buttons, read by `proposalDecideButtons` -- so every surface
  // that offers the button greys it on the same answer, and none of them
  // has to thread it through.
  //
  // The answer comes from designer running its real gate chain
  // (GET /designer/v1/proposal-gates), never from re-deriving the gates
  // here: a preview that disagrees with the accept is worse than none,
  // because it greys the wrong rows and green-lights the ones that fail.
  //
  // `null` while a refresh is in flight: the views no longer wait for it
  // (on a big staged closure the sweep is seconds), so a button drawn in
  // that window is a placeholder that `whenGatesKnown` swaps for the real
  // one -- neither a grey nor a green can be drawn on an unknown.
  let proposalGates = new Map();
  let proposalGatesLoad = Promise.resolve();
  let proposalGatesSeq = 0;

  // What the soname-abi explanation needs to turn the soname a refusal
  // names into the closure member that ships it: closure -> soname ->
  // recipe names, from dispatch-web's own walk of the candidate
  // manifests. Module-scoped for the same reason `proposalGates` is --
  // the hover card is built synchronously on hover, so anything it needs
  // has to already be here.
  let sonameProviders = new Map();

  // Names, for the same reason. A thrown refusal can still fetch its own
  // index (any page can throw); a card cannot, so the views that draw
  // gated buttons fill this first.
  let designerNames = new Map();

  function sonameProvidersFor(closureName) {
    return (closureName && sonameProviders.get(closureName)) || null;
  }

  // Empty map on any failure -- no token, designer down, old build
  // without the route. Unknown must render as "not known to be blocked":
  // a wrong grey blocks work that would have succeeded, while a missing
  // grey costs one click and the error that was already there.
  function refreshProposalGates(closureName, designerRes) {
    const q = closureName ? `?closure=${encodeURIComponent(closureName)}` : "";
    const seq = ++proposalGatesSeq;
    proposalGates = null;
    // Armed, not loaded. See `ensureGateContext`.
    gateContextLoad = null;
    gateContextRes = designerRes || null;
    designerNames = new Map();
    sonameProviders = new Map();
    proposalGatesLoad = (async () => {
      let m = new Map();
      try {
        const r = await apiGet(`/designer/v1/proposal-gates${q}`);
        for (const g of (r && r.gates) || []) m.set(g.proposal_id, g);
      } catch (_e) {
        m = new Map();
      }
      // A newer refresh owns the map; this answer is for a page left behind.
      if (seq === proposalGatesSeq) proposalGates = m;
    })();
    return proposalGatesLoad;
  }

  // Run `fn` once the in-flight refresh (and any that superseded it) has
  // landed.
  function whenGatesKnown(fn) {
    const wait = proposalGatesLoad;
    wait.then(() => (proposalGates ? fn() : whenGatesKnown(fn)));
  }

  // The context is loaded only when a gated button is actually drawn.
  // A page with none draws no card and needs no names, and the target
  // page -- unlike the two list views, which share the read they were
  // already making -- has no /local/designer read of its own, which is
  // the most expensive read in the app. Its gates are closure-scoped, so
  // deciding on `proposalGates` being non-empty would charge every member
  // of a gated closure for a button its own row does not draw.
  //
  // `gatedBtn` asks during render, which is a human's reaction time
  // before any hover. If it lands after a card was already built, the
  // generation counter below makes the next hover rebuild it.
  let gateContextGen = 0;
  let gateContextLoad = null;
  let gateContextRes = null;

  function ensureGateContext() {
    if (!gateContextLoad) gateContextLoad = loadGateContext(gateContextRes);
    return gateContextLoad;
  }

  // Only the closures that actually hold a gated proposal get a provider
  // map: each one is a store walk, and on a live instance that is one
  // closure, not the hundred on disk. Every failure degrades to an empty
  // map, which renders as the unlinked prose this replaced.
  async function loadGateContext(designerRes) {
    const { names, closureOf } = await designerIndex(designerRes);
    designerNames = names;
    const want = new Set();
    for (const g of (proposalGates || new Map()).values()) {
      const c = closureOf.get(g.target_id);
      if (c) want.add(c);
    }
    const maps = new Map();
    await Promise.all(
      [...want].map(async (c) => {
        try {
          const r = await apiGet(
            `/local/designer/soname-providers?closure=${encodeURIComponent(c)}`,
          );
          maps.set(c, new Map(Object.entries((r && r.providers) || {})));
        } catch (_e) {
          /* no map for this closure -- the explanation stays unlinked */
        }
      }),
    );
    sonameProviders = maps;
    gateContextGen += 1;
  }

  // The hover card on a gated approve: the dialog's spine -- what is
  // wrong, the facts, the step -- trimmed to what can sit over a dense
  // table. A native `title` cannot do this: the gate reasons are three
  // to five sentences of prose, and the browser renders them as one
  // unbroken block with no way to mark the part that matters.
  //
  // The card is reachable, not inert: the whole value of naming the
  // member that has to land first is being able to go there, and making
  // that cost a click into the dialog first is the loop this shortens.
  // Reachable means it must survive the pointer crossing the gap between
  // button and card, hence the grace period below rather than a plain
  // mouseleave.
  const GATE_TIP_FACTS = 3;

  // Long enough to cross a 6px gap with a normal hand, short enough
  // that a card left behind does not read as stuck.
  const GATE_TIP_GRACE_MS = 240;

  // A pointer only passing over a dense table should not flash cards.
  // Once one is up, the next shows at once, like native tooltips.
  const GATE_TIP_DELAY_MS = 500;

  function gateTipNode(gate) {
    const spec = explainSpec(parseGateRefusal(gate), designerNames);
    const all = spec.facts || [];
    const shown = all.slice(0, GATE_TIP_FACTS);
    const hidden = all.length - shown.length;
    return h(
      "div",
      { class: "gate-tip", role: "tooltip" },
      h(
        "div",
        { class: "gate-tip-head" },
        h("span", { class: "gate-tip-title" }, "approve is blocked"),
        h("span", { class: "gate-tip-field" }, gate.field),
      ),
      h("p", { class: "gate-tip-reason" }, spec.reason),
      shown.length
        ? h(
            "dl",
            { class: "err-facts gate-tip-facts" },
            shown.map(([label, value]) =>
              h("div", null, h("dt", null, label), h("dd", null, value)),
            ),
            hidden > 0
              ? h("div", null, h("dt", { class: "gate-tip-more" }, `+${hidden} more`), h("dd", null))
              : null,
          )
        : null,
      spec.tip
        ? h("p", { class: "gate-tip-next" }, h("span", { class: "err-lbl" }, "What to do"), spec.tip)
        : null,
    );
  }

  // One card at a time, parented to <body> rather than to the button:
  // the action cell it sits in is inside a table that clips its own
  // overflow, so an absolutely-positioned card would be cut off at the
  // cell edge. Fixed-positioned from the button's rect instead -- above
  // it when there is room, below it when there is not, clamped into the
  // viewport either way.
  let gateTip = null;

  let gateTipTimer = null;

  function hideGateTip() {
    clearTimeout(gateTipTimer);
    gateTipTimer = null;
    if (!gateTip) return;
    gateTip.node.remove();
    gateTip.btn.removeAttribute("aria-describedby");
    gateTip = null;
  }

  // Leaving the button does not close the card -- the pointer is usually
  // on its way into it. Entering either one cancels the close.
  function scheduleHideGateTip() {
    clearTimeout(gateTipTimer);
    gateTipTimer = setTimeout(hideGateTip, GATE_TIP_GRACE_MS);
  }

  function scheduleShowGateTip(show) {
    if (gateTip) return show();
    clearTimeout(gateTipTimer);
    gateTipTimer = setTimeout(() => {
      gateTipTimer = null;
      show();
    }, GATE_TIP_DELAY_MS);
  }

  function keepGateTip() {
    clearTimeout(gateTipTimer);
    gateTipTimer = null;
  }

  function showGateTip(btn, node) {
    hideGateTip();
    document.body.appendChild(node);
    btn.setAttribute("aria-describedby", node.id);
    gateTip = { node, btn };
    const gap = 6;
    const r = btn.getBoundingClientRect();
    // Measure from a known corner. A fixed card with auto insets is laid
    // out at its static position -- the end of <body>, which may be off
    // screen -- and a shrink-to-fit width measured there is not the width
    // it will have once placed. Nothing paints between here and the two
    // assignments below, so there is no flash at the corner.
    node.style.top = "0";
    node.style.left = "0";
    node.style.maxHeight = "";
    const box = node.getBoundingClientRect();
    // Never over the button: a card taller than the viewport used to clamp
    // to the top edge and cover it, so the click hit the card and the
    // dialog never opened. A card that fits neither side scrolls in the
    // larger one.
    const above = r.top - 2 * gap;
    const below = window.innerHeight - r.bottom - 2 * gap;
    const up = box.height <= above || (box.height > below && above > below);
    if (box.height > (up ? above : below)) node.style.maxHeight = `${Math.max(0, up ? above : below)}px`;
    const height = Math.min(box.height, up ? above : below);
    const top = up ? r.top - gap - height : r.bottom + gap;
    const left = Math.min(Math.max(gap, r.left), Math.max(gap, window.innerWidth - box.width - gap));
    node.style.top = `${top}px`;
    node.style.left = `${left}px`;
  }

  let gateTipSeq = 0;

  // An approve the promotion gate would refuse. Greying IS the whole
  // indicator: these tables are dense, and a column would cost every row
  // to explain a few.
  //
  // Inert but not `disabled`: a natively disabled button swallows mouse
  // events in some browsers, which takes the hover card with it, and a
  // dead control that cannot say why it is dead is the thing this change
  // exists to remove. Clicking explains instead of acting.
  // The gates designer lets an operator bypass with a recorded reason:
  // each strands consumers rather than shipping something that cannot
  // work. soname-abi is deliberately absent -- a consumer it catches
  // cannot run at all.
  const ABI_OVERRIDABLE_GATES = new Set(["abi-cascade", "rustlib-abi", "soname-drop"]);

  // `override(reason)` approves past an overridable gate; without it the
  // dialog only explains.
  function gatedBtn(label, cls, gate, override, after) {
    const btn = h(
      "button",
      {
        class: cls ? `act ${cls} gated` : "act gated",
        "aria-disabled": "true",
        onclick: async () => {
          hideGateTip();
          const why = await explainGateRefusal(gate);
          if (!override || !ABI_OVERRIDABLE_GATES.has(gate.field)) {
            return modalInfo("approve is gated", why);
          }
          const strand = await modalConfirm({
            title: "approve is gated",
            message: why,
            confirmLabel: "approve anyway...",
            danger: true,
          });
          if (!strand) return;
          await runDecision(
            btn,
            async () => {
              const v = await modalForm({
                title: "approve and strand dependents",
                submitLabel: "approve",
                danger: true,
                fields: [
                  {
                    key: "reason",
                    label: "why strand them (recorded on the decision note)",
                    required: true,
                  },
                ],
              });
              if (!v) return false;
              return override(v.reason.trim());
            },
            after,
          );
        },
      },
      label,
    );
    // Drawing one is what makes the names worth fetching.
    ensureGateContext();
    // Lazily: a closure page draws dozens of these and almost none get
    // hovered, so the parse and the DOM are built on first approach and
    // then kept for the life of the button -- until the context lands,
    // which is what the generation check rebuilds for.
    let node = null;
    let nodeGen = -1;
    const show = () => {
      if (!node || nodeGen !== gateContextGen) {
        node = gateTipNode(gate);
        nodeGen = gateContextGen;
        node.id = `gate-tip-${++gateTipSeq}`;
        node.addEventListener("mouseenter", keepGateTip);
        node.addEventListener("mouseleave", scheduleHideGateTip);
      }
      showGateTip(btn, node);
    };
    btn.addEventListener("mouseenter", () => scheduleShowGateTip(show));
    btn.addEventListener("focus", show);
    btn.addEventListener("mouseleave", scheduleHideGateTip);
    // Keyboard focus leaving the button closes it outright: there is no
    // pointer in flight to wait for, and tabbing into the card's links
    // is what `focusout` on the card would have to allow -- the dialog
    // is the keyboard path, and it is one Enter away.
    btn.addEventListener("blur", hideGateTip);
    return btn;
  }

  // `afterDecide` is handed the decision that landed.
  function proposalDecideButtons(proposalId, afterDecide, titles) {
    const t = titles || {};
    const decide = (body) =>
      apiPost(`/designer/v1/proposals/${encodeURIComponent(proposalId)}/decide`, body);
    const after = (d) => afterDecide && (() => afterDecide(d));
    const approve = () => {
      const gate = proposalGates.get(proposalId) || null;
      return gate
        ? gatedBtn(
            "approve",
            "ok",
            gate,
            (reason) => decide({ decision: "approve", abi_override: reason }),
            after("approve"),
          )
        : decideBtn("approve", "ok", () => decide({ decision: "approve" }), after("approve"), t.approve);
    };
    let approveEl;
    if (proposalGates) {
      approveEl = approve();
    } else {
      approveEl = h(
        "button",
        { class: "act ok gated gate-pending", "aria-disabled": "true", title: "checking promotion gates..." },
        "approve",
      );
      const placeholder = approveEl;
      whenGatesKnown(() => {
        if (placeholder.parentNode) placeholder.replaceWith(approve());
      });
    }
    return [
      // withdraw and reject stay live: neither writes to the canonical
      // tree, so a gated candidate is still one an operator may drop.
      approveEl,
      decideBtn("withdraw", "mid", () => decide({ decision: "withdraw" }), after("withdraw"), t.withdraw),
      decideBtn("reject", "no", async () => {
        const v = await modalForm({
          title: "reject proposal",
          submitLabel: "reject",
          danger: true,
          fields: [
            {
              key: "note",
              label: "reason (optional)",
              canned: ["not needed", "wrong approach", "duplicate"],
            },
          ],
        });
        if (!v) return false;
        return decide({ decision: "reject", note: v.note || null });
      }, after("reject"), t.reject),
    ];
  }

  // The next target in a closure that still has a proposal waiting,
  // given the one just decided. `targets` is the closure view's own
  // target list, which is ordered by state band then name -- and every
  // reviewable target sits in the proposed band -- so name order IS the
  // order the operator saw on the closure page. Past the last one it
  // wraps, so a run started mid-list still covers the whole queue.
  // Returns null when nothing is left to review.
  //
  // The list is read AFTER a decision lands, so the target just decided
  // has already dropped out of it; the name filter is belt-and-braces
  // against a stale read handing back the target we came from.
  function nextReviewTarget(targets, decidedName) {
    const queue = (targets || []).filter(
      (t) => t && t.pending_proposal_id && t.name !== decidedName,
    );
    return queue.find((t) => t.name > decidedName) || queue[0] || null;
  }

  // Continue a review run. Reviewing a closure means walking its
  // proposed targets one detail page at a time; once a proposal has a
  // verdict -- any verdict -- there is nothing left to do on that page,
  // so land on the next one waiting instead of leaving the operator on
  // a target they just decided. With the queue empty, fall back to the
  // closure page so an empty queue reads as an empty queue.
  //
  // Never throws: a decision that succeeded must not report failure
  // because the follow-up navigation could not resolve. Any problem
  // degrades to landing on the closure page.
  function advanceReviewRun(closureName, decidedName) {
    (async () => {
      let want = closureHref(closureName);
      try {
        const dz = await fetchDesigner();
        const c =
          dz && dz.ok && (dz.data.closures || []).find((x) => x.name === closureName);
        const next = c ? nextReviewTarget(c.targets, decidedName) : null;
        if (next) want = targetHref(next.id);
      } catch (_e) {
        /* fall through to the closure page */
      }
      // Assigning an unchanged hash fires no hashchange, so nothing
      // would re-render; compare and route by hand in that case.
      const before = location.hash;
      location.hash = want;
      if (location.hash === before) await route({ keepScroll: true });
    })();
  }

  // The block-resolution actions, in one canonical order everywhere a
  // block is actionable: retry / mutate / abandon, destructive last.
  // `opts.after` replaces the default in-place re-render.
  function blockResolveButtons(blockId, opts) {
    const o = opts || {};
    const after = o.after;
    const resolve = (body) =>
      apiPost(`/designer/v1/blocks/${encodeURIComponent(blockId)}/resolve`, body);
    const btns = [
      decideBtn("retry", "ok", () => resolve({ instruction: "retry" }), after),
      decideBtn("mutate", null, async () => {
        const v = await modalForm({
          title: "resolve block -- try_mutation",
          submitLabel: "mutate",
          fields: [
            {
              key: "mutation",
              label: "TOML mutation body",
              kind: "textarea",
              required: true,
              mono: true,
            },
          ],
        });
        if (!v) return false;
        return resolve({ instruction: "try_mutation", mutation: v.mutation });
      }, after),
      decideBtn("abandon", "no", async () => {
        const v = await modalForm({
          title: "abandon target",
          submitLabel: "abandon",
          danger: true,
          fields: [
            {
              key: "reason",
              label: "reason",
              required: true,
              canned: ["completed work", "not needed", "superseded"],
            },
          ],
        });
        if (!v) return false;
        return resolve({ instruction: "abandon", reason: v.reason });
      }, after),
    ];
    return btns;
  }

  // True for job states a build can still be cancelled from. Terminal
  // states (succeeded/failed/cancelled/skipped) have nothing to stop.
  function isCancellableState(s) {
    return s === "pending" || s === "running";
  }

  // A "cancel build" button. DELETE /api/v1/jobs/{id} cancels the
  // job's *parent run* -- every still-pending job in the build is
  // marked cancelled and the in-flight worker is signalled to stop --
  // so the label says "build", not "job", even on the job page. Wraps
  // decideBtn: confirm first, then DELETE, then the current view
  // re-renders and the new states show. `jobId` is any job in the
  // build; they all resolve to the same run.
  function cancelBuildBtn(jobId) {
    return decideBtn(
      "cancel build",
      "no",
      async () => {
        const go = await modalConfirm({
          title: "cancel build?",
          message:
            "Cancel this build? Every still-pending job in it is marked " +
            "cancelled and the in-flight job is signalled to stop. This " +
            "cannot be undone.",
          confirmLabel: "cancel build",
          danger: true,
        });
        if (!go) return false;
        await apiDelete(`/api/v1/jobs/${encodeURIComponent(jobId)}`);
      },
      null,
      "Cancel this build (requires an operator token)",
    );
  }

  // Event ids are rising cursors. A reconnect against a server that
  // ignores Last-Event-ID replays from the top; drop what was seen.
  function freshEvents() {
    let seen = -1;
    return (ev) => {
      if (ev.lastEventId === "") return true;
      const id = Number(ev.lastEventId);
      if (!Number.isFinite(id)) return true;
      if (id <= seen) return false;
      seen = id;
      return true;
    };
  }

  // Open an SSE stream. Returns the EventSource so the caller can close it.
  function sse(path, onJson, onError) {
    const es = new EventSource(path);
    const fresh = freshEvents();
    es.onmessage = (ev) => {
      if (!fresh(ev)) return;
      try {
        onJson(JSON.parse(ev.data));
      } catch (e) {
        // Non-JSON data frame -- pass through raw.
        onJson(ev.data);
      }
    };
    if (onError) es.onerror = onError;
    return es;
  }

  // -- Formatting ----------------------------------------------------

  function fmtDuration(s) {
    if (s == null) return "--";
    if (s < 60) return `${s}s`;
    if (s < 3600) return `${Math.floor(s / 60)}m${s % 60}s`;
    const h = Math.floor(s / 3600);
    const m = Math.floor((s % 3600) / 60);
    return `${h}h${m}m`;
  }
  function fmtAgo(iso) {
    if (!iso) return "--";
    const then = Date.parse(iso);
    if (isNaN(then)) return iso;
    const ds = Math.floor((Date.now() - then) / 1000);
    if (ds < 60) return `${ds}s ago`;
    if (ds < 3600) return `${Math.floor(ds / 60)}m ago`;
    if (ds < 86400) return `${Math.floor(ds / 3600)}h ago`;
    return `${Math.floor(ds / 86400)}d ago`;
  }
  function stateClass(s) {
    return `s-${s}`;
  }

  // Pull n-v-r for a job. Prefer the job's own artifacts (the
  // actual published version) and fall back to the recipe's
  // declared n-v-r from the registry map. Within a single job all
  // ArtifactRefs share the same parent build name + version +
  // release (only the subpkg and arch vary), so any artifact is
  // representative. The registry-map fallback covers jobs that
  // never published artifacts -- the dispatcher today returns
  // artifacts:[] on every Job, so without this fallback every
  // job would render as just its recipe name.
  function jobNvrParts(j, recipeMap) {
    if (!j) return null;
    if (Array.isArray(j.artifacts) && j.artifacts.length > 0) {
      const a = j.artifacts[0];
      if (a && a.version && a.release != null) {
        return { name: a.name || j.recipe, version: a.version, release: a.release };
      }
    }
    // The Job carries the n-v-r it was actually built at; prefer it
    // over the registry recipe-map so a scratch build whose name
    // collides with a registry recipe at a different release (gcc
    // 15.2.0-7 in scratch vs -5 in the dev registry) reports the
    // version that ran, not whatever the registry currently holds.
    if (j.recipe && j.version && j.release != null) {
      return { name: j.recipe, version: j.version, release: j.release };
    }
    if (recipeMap && j.recipe) {
      const r = recipeMap.get(j.recipe);
      if (r && r.version && r.release != null) {
        return { name: j.recipe, version: r.version, release: r.release };
      }
    }
    return null;
  }
  // Display label: "name-version-release" when n-v-r is known,
  // otherwise the bare recipe name.
  function jobNvrLabel(j, recipeMap) {
    const p = jobNvrParts(j, recipeMap);
    return p ? `${p.name}-${p.version}-${p.release}` : (j ? j.recipe : "");
  }

  // Walk every registry to build a {recipe-name -> {version,
  // release, registries}} map; `registries` names every registry
  // carrying the recipe. Failures degrade to an empty map rather than
  // breaking the page -- callers handle null v/r gracefully. The walk
  // is held for 30 s (activity polls it every 15 s); each caller gets
  // its own copy because the build page adds to it.
  let nvrMapMemo = null;
  async function fetchRecipeNvrMap() {
    const now = Date.now();
    if (!nvrMapMemo || now - nvrMapMemo.at > 30000) {
      nvrMapMemo = { at: now, map: walkRecipeNvrs() };
      nvrMapMemo.map.then((m) => {
        if (!m.size && nvrMapMemo && nvrMapMemo.at === now) nvrMapMemo = null;
      });
    }
    return new Map(await nvrMapMemo.map);
  }
  async function walkRecipeNvrs() {
    const map = new Map();
    let registries;
    try {
      registries = await api("/api/v1/registries");
    } catch (_e) {
      return map;
    }
    if (!Array.isArray(registries)) return map;
    await Promise.all(
      registries.map(async (reg) => {
        try {
          const listing = await api(
            `/api/v1/registries/${encodeURIComponent(reg.name)}/recipes`,
          );
          const recipes = listing && listing.recipes;
          if (!Array.isArray(recipes)) return;
          for (const r of recipes) {
            if (r && r.name && r.version && r.release != null) {
              const prev = map.get(r.name);
              const registries = prev && prev.registries ? prev.registries : new Set();
              registries.add(reg.name);
              map.set(r.name, { version: r.version, release: r.release, registries });
            }
          }
        } catch (_e) {
          // skip this registry
        }
      }),
    );
    return map;
  }

  // -- View: error / loading -----------------------------------------

  function renderError(e) {
    return h("div", { class: "err" }, `error: ${e.message || e}`);
  }
  function renderLoading() {
    return h("div", { class: "loading" }, "loading...");
  }

  // -- View: activity (cross-source feed) ----------------------------

  // ULID timestamp prefix: first 10 chars, Crockford base32, ms epoch.
  const ULID_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
  function ulidTimestamp(id) {
    if (typeof id !== "string" || id.length < 10) return null;
    const head = id.slice(0, 10).toUpperCase();
    let n = 0;
    for (const c of head) {
      const v = ULID_ALPHABET.indexOf(c);
      if (v < 0) return null;
      n = n * 32 + v;
    }
    return new Date(n).toISOString();
  }

  const ACTIVITY_POLL_MS = 15000;
  const ACTIVITY_LIMIT = 1000;

  // Facet definitions: which values exist, in display order. Kinds
  // include the dotted sub-tags (block.*) prefixed on their top-level
  // verb at filter time so picking 'block' includes all sub-kinds. The
  // filter logic does a prefix match for these.
  const FACETS = [
    {
      key: "source",
      label: "source",
      values: ["job", "audit", "designer", "sync"],
      match: (e, v) => e.source === v,
    },
    {
      key: "outcome",
      label: "outcome",
      values: ["ok", "fail", "run", "wait", "warn", "discard", "none"],
      match: (e, v) => (v === "none" ? !e.outcome : e.outcome === v),
    },
    {
      key: "kind",
      label: "kind",
      // Top-level verbs. The match is a prefix-or-equal so
      // 'block' covers 'block.missing_dep', etc.
      // `build` is a package build and `compose` a composition build --
      // two pipelines, one feed, and the pair is the whole reason this
      // facet distinguishes them (see eventsFromJobs).
      values: ["build", "compose", "test", "dispatch", "cancel", "attempt", "proposal", "block", "repo-sync"],
      match: (e, v) =>
        v === "test"
          ? !!e.testHost || /(^|-)test(-|$)/.test(e.kind || "")
          : e.kind === v || (e.kind || "").startsWith(v + "."),
    },
  ];

  function readFilters(query) {
    const f = {};
    for (const facet of FACETS) {
      const raw = query.get(facet.key);
      f[facet.key] = raw ? new Set(raw.split(",").filter(Boolean)) : new Set();
    }
    f.q = (query.get("q") || "").trim().toLowerCase();
    return f;
  }

  function filterEvents(events, filters) {
    return events.filter((e) => {
      for (const facet of FACETS) {
        const sel = filters[facet.key];
        if (sel.size && ![...sel].some((v) => facet.match(e, v))) return false;
      }
      if (filters.q) {
        const hay = `${e.entity ? e.entity.label || "" : ""} ${e.kind || ""} ${e.tooltip || ""}`.toLowerCase();
        if (!hay.includes(filters.q)) return false;
      }
      return true;
    });
  }

  function activityHash(filters) {
    const params = new URLSearchParams();
    for (const facet of FACETS) {
      if (filters[facet.key].size) params.set(facet.key, [...filters[facet.key]].join(","));
    }
    if (filters.q) params.set("q", filters.q);
    const qs = params.toString();
    return qs ? `#/?${qs}` : "#/";
  }

  function renderActivityFilters(filters, counts) {
    const toggled = (key, v) => {
      const sel = new Set(filters[key]);
      if (sel.has(v)) sel.delete(v);
      else sel.add(v);
      return activityHash({ ...filters, [key]: sel });
    };
    return facetBar(
      FACETS.map((facet) => ({
        label: facet.label,
        chips: facet.values.map((v) => ({
          text: v,
          count: counts[facet.key].get(v) || 0,
          active: filters[facet.key].has(v),
          href: toggled(facet.key, v),
          deco: facetDeco[facet.key],
        })),
      })),
      {
        value: filters.q,
        placeholder: "match entity / kind / tooltip",
        onq: (q) => {
          window.location.hash = activityHash({ ...filters, q: q.toLowerCase() });
        },
        clearHref: hasAny(filters) ? "#/" : null,
      },
    );
  }

  // How a facet's values look as chips: the colour or badge the value
  // has in the tables it filters.
  const facetDeco = {
    registry: (v) => h("span", { class: "id-registry" }, v),
    repo: (v) => h("span", { class: "id-repo" }, v),
    host: (v) => h("span", { class: "host-chip" }, v),
    source: (v) => h("span", { class: `activity-source activity-source-${v}` }, v),
    outcome: (v) => h("span", { class: v === "none" ? "fg-mute" : `activity-outcome-${v}` }, v),
    bad: (v) => h("span", { class: "itest-fail" }, v),
    muted: (v) => h("span", { class: "fg-mute" }, v),
  };

  // One filter panel for every list page: a labelled row of chips per
  // facet, then the q: box. A chip is a link ({text, href, active, count,
  // deco} or {text, active, onclick} for a chip that re-renders in place).
  // `search` filters a rendered list's rows ({list, placeholder}) or data
  // held in the page ({run(q) -> [shown, total], placeholder}), both as you
  // type, or data behind a route ({value, placeholder, onq}) on change.
  function facetBar(groups, search) {
    const wrap = h("div", { class: "activity-filters" });
    for (const g of groups) {
      if (!g.chips.length) continue;
      wrap.appendChild(
        h(
          "div",
          { class: "facet-group" },
          h("span", { class: "facet-label" }, `${g.label}:`),
          g.chips.map((c) =>
            h(
              "a",
              {
                class: `facet-chip${c.active ? " active" : ""}`,
                href: c.href || "#",
                title: c.title || null,
                onclick: c.onclick
                  ? (ev) => {
                      ev.preventDefault();
                      c.onclick();
                    }
                  : null,
              },
              c.deco ? c.deco(c.text) : c.text,
              c.count == null ? null : ` (${c.count})`,
            ),
          ),
        ),
      );
    }
    if (search) {
      const box = h("input", { class: "facet-q", type: "search", placeholder: search.placeholder || "" });
      const group = h("div", { class: "facet-group" }, h("span", { class: "facet-label" }, "q:"), box);
      if (search.list || search.run) {
        const count = h("span", { class: "facet-count" });
        group.appendChild(count);
        if (search.list) bindRowFilter(search.list, box, count);
        else bindFilter(box, count, search.run);
      } else {
        box.value = search.value || "";
        box.addEventListener("change", () => search.onq(box.value.trim()));
      }
      if (search.clearHref) group.appendChild(h("a", { class: "facet-chip", href: search.clearHref }, "clear"));
      wrap.appendChild(group);
    }
    return wrap;
  }

  // The panel for a list: its chips, plus the q: box when `node` is the
  // rendered list -- a table, a ul/ol, or a .filter-rows box of them (an
  // empty-state paragraph gets the chips alone).
  function filterBar(groups, node, placeholder, clearHref) {
    const list = node && (/^(TABLE|UL|OL)$/.test(node.tagName) || node.classList.contains("filter-rows")) ? node : null;
    if (!list && !groups.some((g) => g.chips.length)) return null;
    return facetBar(groups, list ? { list, placeholder: placeholder || "filter rows", clearHref } : null);
  }

  // For a renderer that built its list straight into `wrap`: the panel
  // goes in front of the last table there.
  function filterTableIn(wrap, placeholder) {
    const tables = wrap.children ? [...wrap.children].filter((c) => c.tagName === "TABLE") : [];
    const t = tables[tables.length - 1];
    const bar = t && filterBar([], t, placeholder);
    if (bar) wrap.insertBefore(bar, t);
    return wrap;
  }

  // Every list table a view built inline gets its panel; key/value tables
  // and lists of `min` rows or fewer do not.
  function filterEachTable(container, placeholder, min) {
    for (const t of [...container.querySelectorAll("table")]) {
      if (t.classList.contains("meta") || t.parentElement.closest("table")) continue;
      const rows = [...t.tBodies].reduce((n, b) => n + b.rows.length, 0);
      if (min && rows <= min) continue;
      const at = t.parentElement.classList.contains("table-scroll") ? t.parentElement : t;
      const bar = filterBar([], t, placeholder);
      if (bar) at.parentNode.insertBefore(bar, at);
    }
    return container;
  }

  // filterPanel in one node, for a renderer that returns a single element.
  function filtered(node, placeholder, groups) {
    const isList = /^(TABLE|UL|OL)$/.test(node.tagName) || node.classList.contains("filter-rows");
    if (!isList && !groups) return filterTableIn(node, placeholder);
    const parts = filterPanel(node, placeholder, groups);
    return parts.length > 1 ? h("div", { class: "filtered" }, parts) : node;
  }

  // The panel, then the list.
  function filterPanel(node, placeholder, groups, clearHref) {
    return [filterBar(groups || [], node, placeholder, clearHref), node].filter(Boolean);
  }

  function hashParam(key) {
    const hash = window.location.hash || "";
    const at = hash.indexOf("?");
    return new URLSearchParams(at < 0 ? "" : hash.slice(at + 1)).get(key) || "";
  }

  // Rewrites one query parameter of the hash without a hashchange, so the
  // page is not rebuilt and a reload or a shared link keeps the value.
  function setHashParam(key, value) {
    const hash = window.location.hash || "#/";
    const at = hash.indexOf("?");
    const path = at < 0 ? hash : hash.slice(0, at);
    const q = new URLSearchParams(at < 0 ? "" : hash.slice(at + 1));
    if (value) q.set(key, value);
    else q.delete(key);
    const qs = q.toString();
    const next = qs ? `${path}?${qs}` : path;
    if (next !== hash) history.replaceState(null, "", next);
  }

  // Each filtered list on a page keeps its own ?filter=, ?filter2=, ...
  // in render order; route() starts the count again.
  let filterSeq = 0;

  function filterRows(node) {
    const tables = node.tagName === "TABLE" ? [node] : [...node.querySelectorAll("table")];
    if (tables.length) return tables.flatMap((t) => [...t.tBodies].flatMap((b) => [...b.rows]));
    return [...node.querySelectorAll("li")];
  }

  // The q: box's plumbing: its own ?filter= key, a debounce, and the
  // "shown of total" count. `run(q)` does the filtering.
  function bindFilter(box, count, run) {
    const key = filterSeq++ ? `filter${filterSeq}` : "filter";
    const apply = () => {
      const q = box.value.trim().toLowerCase();
      const [shown, total] = run(q);
      count.textContent = q ? `${shown} of ${total}` : `${total}`;
      return q;
    };
    let timer = 0;
    box.addEventListener("input", () => {
      clearTimeout(timer);
      timer = setTimeout(() => setHashParam(key, apply()), 120);
    });
    box.value = hashParam(key);
    apply();
    return apply;
  }

  // Rows match on their text and every title inside them, so a value that
  // only shows on hover (a record hash, a full path) still finds its row.
  function rowMatchText(r) {
    return [r.textContent, r.title || "", ...[...r.querySelectorAll("[title]")].map((e) => e.title)]
      .join(" ")
      .toLowerCase();
  }

  function bindRowFilter(node, box, count) {
    const text = new WeakMap();
    const apply = bindFilter(box, count, (q) => {
      let shown = 0;
      // "a|b" keeps a row matching either: how a link names several rows.
      const terms = q.split("|").map((x) => x.trim()).filter(Boolean);
      const rows = filterRows(node);
      for (const r of rows) {
        let t = text.get(r);
        if (t === undefined) text.set(r, (t = rowMatchText(r)));
        const ok = !q || terms.some((x) => t.includes(x));
        r.style.display = ok ? "" : "none";
        if (ok) shown++;
      }
      return [shown, rows.length];
    });
    if (typeof MutationObserver !== "undefined") {
      const watch = node.tagName === "TABLE" ? [...node.tBodies] : [node];
      for (const w of watch) new MutationObserver(() => apply()).observe(w, { childList: true, subtree: w === node });
    }
  }

  // A page that would stack several long tables shows one at a time: the
  // headings matching `selector` each start a part, everything before the
  // first stays on every part, and ?part=<slug> picks the one shown.
  function tabSplit(container, selector, dflt, extra) {
    const heads = [...container.querySelectorAll(selector)];
    if (heads.length < 2) return container;
    const slug = (t) => t.replace(/\s*\(.*$/, "").trim().toLowerCase().replace(/[^a-z0-9]+/g, "-");
    const parts = heads.map((hd) => ({ key: hd.dataset.part || slug(hd.textContent), label: hd.textContent.trim() }));
    const hash = window.location.hash || "#/";
    const qAt = hash.indexOf("?");
    const path = qAt < 0 ? hash : hash.slice(0, qAt);
    const params = new URLSearchParams(qAt < 0 ? "" : hash.slice(qAt + 1));
    let idx = parts.findIndex((x) => x.key === (params.get("part") || dflt));
    if (idx < 0) idx = 0;
    let cur = -1;
    let first = null;
    const walk = (node) => {
      for (const c of [...node.children]) {
        const hi = heads.indexOf(c);
        if (hi >= 0) {
          if (!first) first = c;
          cur = hi;
          c.style.display = "none";
        } else if (heads.some((hd) => c.contains(hd))) {
          if (!first) first = c;
          walk(c);
        } else if (cur >= 0 && cur !== idx) {
          c.style.display = "none";
        }
      }
    };
    walk(container);
    const tabs = parts.map((x) => {
      const q = new URLSearchParams(params);
      q.set("part", x.key);
      return { key: x.key, label: x.label, href: `${path}?${q.toString()}` };
    });
    first.parentNode.insertBefore(routeTabs(tabs.concat(extra || []), parts[idx].key), first);
    return container;
  }

  // The one page-split bar: a row of tabs, the active one underlined. A
  // "name (count)" label shows its count muted. `tabs` are {key, label,
  // href}; a tab's href may be another route.
  function routeTabs(tabs, active) {
    const label = (t) => {
      const m = /^(.*) \((\d+)\)$/.exec(t);
      return m ? [m[1], h("span", { class: "subnav-count" }, m[2])] : t;
    };
    return h(
      "div",
      { class: "subnav" },
      tabs.map((t) => h("a", { href: t.href, class: t.key === active ? "subnav-active" : null }, label(t.label))),
    );
  }

  function hasAny(filters) {
    if (filters.q) return true;
    for (const facet of FACETS) if (filters[facet.key].size) return true;
    return false;
  }

  function facetCounts(events) {
    const counts = {};
    for (const facet of FACETS) {
      const m = new Map();
      for (const v of facet.values) m.set(v, 0);
      counts[facet.key] = m;
    }
    for (const e of events) {
      for (const facet of FACETS) {
        for (const v of facet.values) {
          if (facet.match(e, v)) counts[facet.key].set(v, counts[facet.key].get(v) + 1);
        }
      }
    }
    return counts;
  }

  async function viewActivity(query) {
    const filters = readFilters(query || new URLSearchParams());
    const root = h("section");
    root.appendChild(h("h1", null, "Activity"));
    const filterSlot = h("div");
    root.appendChild(filterSlot);
    const status = h("p", { class: "activity-status" }, "loading...");
    root.appendChild(status);
    const slot = h("div", { class: "activity-feed" });
    root.appendChild(slot);

    async function refresh() {
      const events = await collectActivity();
      const counts = facetCounts(events);
      const matched = filterEvents(events, filters);
      const shown = matched.slice(0, ACTIVITY_LIMIT);
      clear(filterSlot);
      filterSlot.appendChild(renderActivityFilters(filters, counts));
      clear(slot);
      if (!shown.length) {
        slot.appendChild(
          h("p", { class: "empty" },
            events.length ? "(no events match the current filters)" : "(no events yet)"),
        );
      } else {
        slot.appendChild(renderActivityList(shown));
      }
      const total = events.length;
      // Three numbers, only when they differ: what is on screen, what
      // the filters matched, what was collected.
      let note;
      if (matched.length === total) {
        note = shown.length === total
          ? `${total} events`
          : `newest ${shown.length} of ${total} events`;
      } else {
        note = shown.length === matched.length
          ? `${matched.length} of ${total} events`
          : `newest ${shown.length} of ${matched.length} matching, ${total} events`;
      }
      status.textContent = `${note} -- updated ${new Date().toLocaleTimeString()}`;
    }
    try {
      await refresh();
    } catch (e) {
      clear(slot);
      slot.appendChild(renderError(e));
    }
    // Re-arms only while the page is on screen; a hidden tab skips the
    // reads, which are the heaviest in the app, until it is shown again.
    const tick = () => {
      const handle = setTimeout(async () => {
        if (!root.isConnected) return;
        if (!document.hidden) {
          try {
            await refresh();
          } catch (e) {
            status.textContent = `poll failed: ${e.message || e}`;
          }
        }
        tick();
      }, ACTIVITY_POLL_MS);
      trackTimer(handle, root);
    };
    tick();
    return root;
  }

  async function collectActivity() {
    const [jobs, audit, designer, registries, packages, recipeMap, federation] = await Promise.all([
      api("/api/v1/jobs").catch(() => []),
      api("/api/v1/audit?limit=200").catch(() => []),
      localOrNull("/local/designer"),
      api("/api/v1/registries").catch(() => []),
      localOrNull("/local/packages"),
      fetchRecipeNvrMap(),
      localOrNull("/local/federation"),
    ]);
    const ctx = buildLinkContext(registries, packages);
    ctx.recipeMap = recipeMap;
    const events = [];
    eventsFromJobs(jobs, events, ctx);
    eventsFromAudit(audit, events, ctx);
    eventsFromDesigner(designer, events, ctx);
    eventsFromFederation(federation, events);
    events.sort((a, b) => (a.ts < b.ts ? 1 : a.ts > b.ts ? -1 : 0));
    // Everything collected, uncapped. ACTIVITY_LIMIT is a RENDERING cap
    // and is applied after filtering -- slicing here filtered a window
    // instead of the feed, so a rare kind (three compose jobs in a
    // thousand) fell off the end and its chip read "compose (0)" while
    // the runs existed.
    return events;
  }

  // Build a name -> link resolver. Recipe names resolve to the
  // first registry that lists them (today the dev tree has just
  // one, but the lookup is general). Package names resolve to
  // their latest n-v-r build if /local/packages has them.
  function buildLinkContext(registries, packages) {
    const firstRegistry = Array.isArray(registries) && registries.length
      ? registries[0].name
      : "dev";
    const latestPkg = new Map(); // name -> {name, version, release}
    for (const p of (packages && packages.packages) || []) {
      let best = null;
      for (const sub of p.subpackages || []) {
        for (const v of sub.versions || []) {
          if (!best || cmpNvr(v.version, v.release, best.version, best.release) > 0) {
            best = { version: v.version, release: v.release };
          }
        }
      }
      if (best) latestPkg.set(p.name, { name: p.name, ...best });
    }
    return { firstRegistry, latestPkg };
  }

  // A composition, linked to its descriptor page. Its images are one hop
  // further at #/images/<name>; the descriptor is the right landing spot
  // from an activity row, which is about the job that ran.
  function compositionEntity(name) {
    if (!name) return null;
    return {
      kind: "composition",
      label: name,
      href: `#/compositions/${encodeURIComponent(name)}`,
    };
  }

  function recipeEntity(name, ctx) {
    if (!name) return null;
    return {
      kind: "recipe",
      label: name,
      href: `#/registries/${encodeURIComponent(ctx.firstRegistry)}/recipes/${encodeURIComponent(name)}`,
    };
  }

  // Try a package first (n-v-r from /local/packages -- whatever has
  // actually been published), then the recipe's declared n-v-r from
  // the registry walk, then a bare recipe link as the final
  // fallback.
  function recipeOrPackageEntity(name, ctx) {
    if (!name) return null;
    const pkg = ctx.latestPkg.get(name);
    if (pkg) {
      return {
        kind: "package",
        label: `${pkg.name}-${pkg.version}-${pkg.release}`,
        href: nvrHref(pkg.name, pkg.version, pkg.release),
      };
    }
    const decl = ctx.recipeMap && ctx.recipeMap.get(name);
    if (decl) {
      return {
        kind: "package",
        label: `${name}-${decl.version}-${decl.release}`,
        href: nvrHref(name, decl.version, decl.release),
      };
    }
    return recipeEntity(name, ctx);
  }

  function buildEntity(buildId) {
    if (!buildId) return null;
    return {
      kind: "build",
      label: buildId,
      href: `#/builds/${encodeURIComponent(buildId)}`,
    };
  }

  function jobEntity(jobId) {
    if (!jobId) return null;
    return {
      kind: "job",
      label: jobId,
      href: `#/jobs/${encodeURIComponent(jobId)}`,
    };
  }

  // What an audit target names. Live shapes: "<registry>//<path>/recipes/
  // <name>" (a recipe dispatch), "scratch//<data>/designer/candidates/<name>/
  // <ulid>" (a scratch build of a candidate), "image-test/<ulid>",
  // "repro-test/<ulid>", and a dispatcher job path.
  function auditTarget(t) {
    if (typeof t !== "string") return null;
    const reg = t.includes("//") ? t.slice(0, t.indexOf("//")) : null;
    let m = t.match(/\/recipes\/([^/]+)\/?$/);
    if (m) return { kind: "recipe", recipe: m[1], registry: reg && reg !== "scratch" ? reg : null };
    m = t.match(/\/candidates\/([^/]+)\/[0-9A-Z]{26}\/?$/);
    if (m) return { kind: "candidate", recipe: m[1] };
    m = t.match(/^(image-test|repro-test|package-test)\/([0-9A-Z]{26})$/);
    if (m) return { kind: m[1], id: m[2] };
    m = t.match(/\/api\/v1\/jobs\/([^/?#]+)/);
    if (m) return { kind: "job", id: m[1] };
    return null;
  }

  // The recipe an audit target dispatched, or null.
  function recipeFromAuditTarget(t) {
    const a = auditTarget(t);
    return a && a.recipe ? a.recipe : null;
  }

  // Map a job/state value (or designer verdict) to one of the five
  // outcome buckets. Returns null for events with no outcome (audit
  // entries are informational; nothing succeeded or failed).
  function outcomeFromState(s) {
    switch (s) {
      case "succeeded": case "success": case "pass": case "ok":
        return "ok";
      case "failed": case "fail": case "error":
        return "fail";
      case "running": case "in_flight":
        return "run";
      case "pending": case "queued":
        return "wait";
      case "cancelled": case "canceled": case "skipped":
        return "fail";
      default:
        return null;
    }
  }

  function eventsFromJobs(jobs, out, ctx) {
    if (!Array.isArray(jobs)) return;
    for (const j of jobs) {
      const ts = ulidTimestamp(j.id);
      if (!ts) continue;
      // A compose job's `recipe` holds a COMPOSITION name, not a recipe --
      // the column is "what this job is for", shared by both pipelines.
      // Without this branch it went to recipeOrPackageEntity and linked to
      // #/registries/<reg>/recipes/<composition>: a recipe page for
      // something that is not a recipe, under a registry it is not in.
      const compose = j.kind === "compose";
      // Its version/release are deliberately empty (a composition has no
      // N-V-R), so the n-v-r path would render "name--0".
      const nvr = compose ? null : jobNvrParts(j, ctx && ctx.recipeMap);
      const entity = compose
        ? compositionEntity(j.recipe) || jobEntity(j.id)
        : nvr
          ? {
              kind: "package",
              label: `${nvr.name}-${nvr.version}-${nvr.release}`,
              href: nvrHref(nvr.name, nvr.version, nvr.release),
            }
          : recipeOrPackageEntity(j.recipe, ctx) || jobEntity(j.id);
      out.push({
        ts,
        source: "job",
        outcome: outcomeFromState(j.state),
        // The kind column is a filter; calling a compose "build" hides it
        // from anyone narrowing to one pipeline or the other.
        kind: compose ? "compose" : "build",
        entity,
        href: `#/jobs/${encodeURIComponent(j.id)}`,
        // ID column points at the owning build -- that's the
        // navigational anchor for "what's this work part of".
        // The entity slot already gives the per-job nav (composition,
        // package detail, or job page).
        //
        // Jobs in the feed carry no registry, so a SCRATCH run cannot be
        // told apart here and keeps the default colour until the
        // build-detail page recolours it on arrival. A compose run is
        // different: `kind` is on the job itself, so the feed can and does
        // colour it, and a compose no longer reads as an ordinary build.
        id: j.run_id
          ? {
              text: j.run_id,
              href: `#/builds/${encodeURIComponent(j.run_id)}`,
              cls: compose ? "id-build-compose" : "id-build",
            }
          : null,
        tooltip: `job ${j.id} -- state ${j.state} -- build ${j.run_id || "?"}`,
      });
    }
  }

  function eventsFromAudit(rows, out, ctx) {
    if (!Array.isArray(rows)) return;
    for (const r of rows) {
      if (!r.ts) continue;
      const recipe = recipeFromAuditTarget(r.target);
      const at = auditTarget(r.target);
      // A test host's upload names its run; the run page is where it
      // lands, and the id column carries the run id like a job's.
      const testKind = at && /-test$/.test(at.kind) ? at.kind.replace(/-test$/, "") : null;
      const entity = recipe
        ? recipeOrPackageEntity(recipe, ctx)
        : testKind
          ? { kind: "raw", label: `${testKind} test run`, href: testRunHref(testKind, at.id) }
          : at && at.kind === "job"
            ? jobEntity(at.id)
            : { kind: "raw", label: r.target || "(no target)" };
      out.push({
        ts: r.ts,
        source: "audit",
        // Subject tells you *who* held the token for this hit
        // (dev = CLI, designer = autonomous loop, mcp = future
        // MCP-server-held token).
        subject: r.subject || "unknown",
        testHost: !!testKind,
        // Audit rows are informational -- the row records that an
        // action was logged, not whether the action's downstream
        // work passed or failed. Outcome stays blank.
        outcome: null,
        kind: r.action || "?",
        entity,
        href: "#/audit",
        // An operator action has no id of its own; a test upload has its
        // run's, and a job operation its job's.
        id: testKind
          ? { text: at.id, href: testRunHref(testKind, at.id), cls: "id-test-run", open: () => openTestRunReport(testKind, at.id) }
          : at && at.kind === "job"
            ? { text: at.id, href: `#/jobs/${encodeURIComponent(at.id)}`, cls: "id-job" }
            : null,
        tooltip: r.target || "",
      });
    }
  }

  // A federated base sync running right now. A completed one is already in
  // the feed as the daemon's `upstream-fetch` audit row; this is the part
  // that used to be invisible -- a fresh install's first sync, which holds
  // every build until it finishes.
  function eventsFromFederation(fed, out) {
    for (const b of (fed && fed.bases) || []) {
      const s = b.syncing;
      if (!s || !s.started_at) continue;
      out.push({
        ts: s.started_at,
        source: "sync",
        outcome: "run",
        kind: "repo-sync",
        entity: {
          kind: "raw",
          label: `${b.name} v${s.timestamp_version}: ${s.done}/${s.total} manifests`,
        },
        href: "#/topology?tab=federation",
        id: null,
        tooltip: b.synced
          ? `${b.name}: syncing a newer upstream version`
          : `${b.name}: first sync -- builds wait until it completes`,
      });
    }
  }

  // Audit chips break out by subject (dev / designer / mcp / ...);
  // other sources stay one chip per source.
  function activityChip(e) {
    if (e.source === "audit" && e.testHost) {
      return { text: e.subject, cls: "activity-source host-chip" };
    }
    if (e.source === "audit") {
      const subj = e.subject || "unknown";
      const slug = subj.toLowerCase().replace(/[^a-z0-9-]+/g, "-") || "unknown";
      return {
        text: subj,
        cls: `activity-source activity-source-audit activity-source-audit-${slug}`,
      };
    }
    return {
      text: e.source,
      cls: `activity-source activity-source-${e.source}`,
    };
  }

  function eventsFromDesigner(d, out, ctx) {
    if (!d) return;
    for (const a of d.recent_attempts || []) {
      const ts = a.finished_at || a.started_at || a.created_at;
      if (!ts) continue;
      const outcome = a.verdict
        ? outcomeFromState(a.verdict)
        : a.started_at ? "run" : "wait";
      // Prefer the joined target NVR / name for the entity slot
      // so the row reads "tar-1.35-1" rather than the opaque
      // target_id. The run_id (when present) is the scratch
      // build ULID and goes in the dedicated ID column.
      const targetLabel = a.target_name
        ? (a.target_version != null && a.target_release != null
            ? `${a.target_name}-${a.target_version}-${a.target_release}`
            : a.target_name)
        : shortHash(a.target_id);
      const entity = {
        kind: "target",
        label: targetLabel,
        href: a.target_id ? targetHref(a.target_id) : undefined,
      };
      out.push({
        ts,
        source: "designer",
        outcome,
        kind: "attempt",
        entity,
        href: a.run_id ? `#/builds/${encodeURIComponent(a.run_id)}` : "#/designer?part=recent-attempts",
        // Scratch build ULID -- the navigational anchor for the
        // attempt. Amber so it visually matches the build-detail
        // page and the attempts table.
        id: a.run_id
          ? { text: a.run_id, href: `#/builds/${encodeURIComponent(a.run_id)}`, cls: "id-build-scratch" }
          : null,
        tooltip: `target ${a.target_id || "?"} verdict=${a.verdict || "(none)"} budget=${a.budget_class || "?"}`,
      });
    }
    // Proposals: file at created_at, decide at decided_at. Pending
    // rows only produce the filed event.
    // Helper: prefer joined target NVR / name for the entity
    // slot. Same fallback chain as the designer attempts table
    // and the activity-attempts case above.
    const proposalLabel = (p) => p.target_name
      ? (p.target_version != null && p.target_release != null
          ? `${p.target_name}-${p.target_version}-${p.target_release}`
          : p.target_name)
      : shortHash(p.target_id);
    // Activity-feed ID cell: link the ULID to the target detail
    // page (#/designer/targets/<id>) so the operator can pivot
    // from "saw this id float by" to the per-target rollup in one
    // click. Same id-target colour class is preserved for visual
    // continuity with the designer tables.
    const targetIdInfo = (target_id) => target_id
      ? { text: target_id, cls: "id-target", href: targetHref(target_id) }
      : null;
    for (const p of [...(d.pending_proposals || []),
                     ...(d.recent_proposal_decisions || [])]) {
      if (!p.created_at) continue;
      out.push({
        ts: p.created_at,
        source: "designer",
        outcome: "wait",
        kind: "proposal",
        entity: {
          kind: "target",
          label: proposalLabel(p),
          href: p.target_id ? targetHref(p.target_id) : undefined,
        },
        href: "#/designer",
        id: targetIdInfo(p.target_id),
        tooltip: p.rationale || "",
      });
    }
    for (const p of d.recent_proposal_decisions || []) {
      if (!p.decided_at) continue;
      // Operator-rejected promotion: editorial, not a build
      // failure -- see seed rejection above.
      const outcome = p.state === "approved" ? "ok"
        : p.state === "rejected" ? "discard"
        : "warn"; // withdrawn -- soft revoke
      out.push({
        ts: p.decided_at,
        source: "designer",
        outcome,
        kind: `proposal.${p.state || "?"}`,
        actor: p.decided_by,
        entity: {
          kind: "target",
          label: proposalLabel(p),
          href: p.target_id ? targetHref(p.target_id) : undefined,
        },
        href: "#/designer",
        id: targetIdInfo(p.target_id),
        tooltip: p.decision_note
          ? `${p.state} by ${p.decided_by || "?"}: ${p.decision_note}`
          : `${p.state} by ${p.decided_by || "?"}`,
      });
    }
    for (const b of d.open_blocks || []) {
      if (!b.created_at) continue;
      const label = b.target_name
        ? (b.target_version != null && b.target_release != null
            ? `${b.target_name}-${b.target_version}-${b.target_release}`
            : b.target_name)
        : shortHash(b.target_id || b.closure_id);
      out.push({
        ts: b.created_at,
        source: "designer",
        outcome: "warn",
        // Block-kind (missing_dep, test_failure, etc.) is real type
        // info, kept as a sub-tag for filtering.
        kind: `block.${b.kind || "?"}`,
        entity: {
          kind: "target",
          label,
          href: b.target_id ? targetHref(b.target_id) : undefined,
        },
        href: "#/designer?part=open-blocks",
        id: targetIdInfo(b.target_id || b.closure_id),
        tooltip: b.summary || "",
      });
    }
  }

  function shortHash(s) {
    if (!s) return "?";
    return s.length <= 12 ? s : s.slice(0, 12);
  }

  // Designer target detail page URL. Centralized so the activity feed,
  // the closure / proposals / blocks / attempts tables, and the
  // detail view itself all agree on the canonical href shape.
  function targetHref(id) {
    return `#/designer/targets/${encodeURIComponent(id)}`;
  }

  function closureHref(name) {
    return `#/closures/${encodeURIComponent(name)}`;
  }

  // Outcome glyph: geometric shape + color. Project rule forbids
  // checkmarks; these are all neutral shapes (color carries the
  // semantic, shape gives a backup signal for colorblind viewers).
  const OUTCOME_GLYPH = {
    ok:      "\u25CF",  // BLACK CIRCLE             -- pass
    fail:    "\u25A0",  // BLACK SQUARE             -- fail / cancelled
    run:     "\u25D0",  // CIRCLE LEFT HALF         -- in flight
    wait:    "\u25CB",  // WHITE CIRCLE             -- pending
    warn:    "\u25B2",  // BLACK UP TRIANGLE        -- open block / alert
    discard: "\u25BD",  // WHITE DOWN TRIANGLE      -- operator-discarded
  };

  function renderOutcome(o) {
    if (!o || !OUTCOME_GLYPH[o]) {
      return h("span", { class: "activity-outcome activity-outcome-none" }, "");
    }
    return h(
      "span",
      { class: `activity-outcome activity-outcome-${o}`, title: o },
      OUTCOME_GLYPH[o],
    );
  }

  // Minimal progress strip: done/total drawn as a fixed-width block
  // bar (filled vs remaining). Geometric glyphs, same carve-out as
  // OUTCOME_GLYPH. The title carries the raw fraction so a predicted
  // ETA can join it in the tooltip later. A started-but-barely build
  // keeps at least one filled cell, and an unfinished one keeps at
  // least one empty cell, so the glyph never lies about done-ness.
  const PROGRESS_WIDTH = 10;
  const PROGRESS_FILL = "\u2588"; // FULL BLOCK    -- completed
  const PROGRESS_VOID = "\u2591"; // LIGHT SHADE   -- remaining
  function renderProgressBar(done, total, opts) {
    const t = Math.max(0, Math.trunc(total) || 0);
    if (t === 0) return h("span", { class: "fg-mute" }, "--");
    const d = Math.max(0, Math.min(t, Math.trunc(done) || 0));
    const width = (opts && opts.width) || PROGRESS_WIDTH;
    let filled = Math.round((d / t) * width);
    if (filled === 0 && d > 0) filled = 1;
    if (filled === width && d < t) filled = width - 1;
    const title = (opts && opts.title) || `${d}/${t}`;
    return h(
      "span",
      { class: "progress-bar", title, "data-sort": String(d / t) },
      PROGRESS_FILL.repeat(filled) + PROGRESS_VOID.repeat(width - filled),
    );
  }

  // Coarse build phases the worker emits as PhaseStart/PhaseEnd, in
  // order. One bar cell per phase; the in-flight phase counts as
  // filled so the bar and label agree (build in flight -> "build
  // (2/4)" -> two filled cells, two empty). `repro` is the reproducibility re-build -- a
  // full second pass -- so it gets its own cell, not folded into
  // "build". `started`/`ended` are Sets of phase names seen so far.
  const BUILD_PHASES = [
    "sysroot",
    "configure1",
    "build1",
    "install1",
    "configure2",
    "build2",
    "install2",
    "repocompare",
    "publish",
    "check",
  ];
  // Short rotated-label text for the job-detail phase diagram. The
  // `1`/`2` suffixes are the first build pass and the reproducibility
  // re-build; repocompare is the byte-equality gate between them. A
  // probe with no configure phase never fires that label, so the node
  // stays hollow and the line passes straight through it.
  const PHASE_LABELS = {
    sysroot: "sysroot",
    configure1: "configure 1",
    build1: "build 1",
    install1: "install 1",
    configure2: "configure 2",
    build2: "build 2",
    install2: "install 2",
    repocompare: "repro cmp",
    publish: "publish",
    check: "check",
  };
  // Sub-phases the worker runs inside `sysroot` on a cold federated base:
  // waiting out the base's first sync, then downloading on-demand
  // payloads. Either can take many minutes with an otherwise silent log,
  // so the in-flight one is named instead of a bare "sysroot".
  const SYSROOT_SUBPHASES = [
    ["repo-sync", "waiting for repo sync"],
    ["repo-fetch", "fetching repo cache"],
  ];
  function sysrootSubPhase(started, ended) {
    for (const [id, text] of SYSROOT_SUBPHASES) {
      if (started.has(id) && !ended.has(id)) return text;
    }
    return null;
  }
  // The compact builds-list bar is a fixed width regardless of phase
  // count, so the jobs-done and per-phase bars line up in the column.
  const COMPACT_BAR_WIDTH = 10;
  function renderPhaseStrip(started, ended, opts) {
    const compact = !!(opts && opts.compact);
    let last = -1;
    for (let i = 0; i < BUILD_PHASES.length; i++) {
      if (started.has(BUILD_PHASES[i]) || ended.has(BUILD_PHASES[i])) last = i;
    }
    const allDone = BUILD_PHASES.every((p) => ended.has(p));
    if (last < 0 && !allDone && !compact) {
      return h("span", { class: "fg-mute" }, "no build phase yet");
    }
    const total = BUILD_PHASES.length;
    const filled = allDone ? total : Math.max(0, last + 1);
    const sub = sysrootSubPhase(started, ended);
    const label = allDone
      ? `done (${total}/${total})`
      : last < 0
        ? `queued (0/${total})`
        : `${BUILD_PHASES[last]}${sub ? ": " + sub : ""} (${last + 1}/${total})`;
    // Compact: a bare bar sized to sit beside the jobs-done bar in the
    // builds list -- two cells per phase, the phase/progress text
    // demoted to the hover title so the column stays narrow.
    if (compact) {
      return renderProgressBar(filled, total, { width: COMPACT_BAR_WIDTH, title: label });
    }
    return h(
      "span",
      { class: "phase-strip" },
      renderProgressBar(filled, total, { width: total, title: BUILD_PHASES.join(" -> ") }),
      h("span", { class: "phase-strip-label" }, " " + label),
    );
  }

  // A job whose state landed here stopped at its in-flight phase. The
  // wire uses lowercase JobState names (see autobuilder-api types.rs).
  function isJobFailure(state) {
    const s = String(state || "").toLowerCase();
    return s === "failed" || s === "cancelled";
  }

  // Job-detail phase diagram: a fixed-size linear track, one node per
  // BUILD_PHASE. Node states:
  //   done    -- phase-end seen        -> solid green disc
  //   active  -- current, in flight    -> half-filled green ring
  //   failed  -- the failure point     -> half-filled red ring
  //   skipped -- passed but never ran  -> green ring, open
  //   todo    -- not reached yet        -> grey ring, open
  // Segments fill blue up to the furthest-reached node; the rest stay
  // grey. Geometry is constant regardless of progress, so the panel
  // never reflows. Labels sit top-right, angled -30deg, so all ten fit.
  // opts.failed marks the in-flight phase as the failure locus.
  const PD = { W: 800, H: 104, padX: 70, nodeY: 82, r: 7 };
  function renderPhaseDiagram(started, ended, opts) {
    const failed = !!(opts && opts.failed);
    const note = opts && opts.note;
    const ids = BUILD_PHASES;
    const n = ids.length;
    const step = n > 1 ? (PD.W - 2 * PD.padX) / (n - 1) : 0;
    const cx = (i) => PD.padX + i * step;
    const cy = PD.nodeY;
    const r = PD.r;
    let last = -1;
    for (let i = 0; i < n; i++) {
      if (started.has(ids[i]) || ended.has(ids[i])) last = i;
    }
    const allDone = ids.every((p) => ended.has(p));
    const activeId = ids.find((id) => started.has(id) && !ended.has(id)) || null;
    const failedId = failed ? activeId : null;
    // Segments stop short of each node (gap = r + 3) so the track never
    // runs through a node interior. That keeps open rings genuinely
    // transparent -- no opaque backing fill that Dark Reader would leave
    // light -- and gives the dashed @--@--O look.
    const gap = r + 3;
    const kids = [];
    for (let i = 0; i < n - 1; i++) {
      const done = allDone || i < last;
      kids.push(
        svg("line", {
          x1: cx(i) + gap,
          y1: cy,
          x2: cx(i + 1) - gap,
          y2: cy,
          class: "pd-seg" + (done ? " pd-seg-done" : ""),
        }),
      );
    }
    const half = (i, cls) =>
      svg("path", {
        d: `M ${cx(i)} ${cy} L ${cx(i)} ${cy - r} A ${r} ${r} 0 0 0 ${cx(i)} ${cy + r} Z`,
        class: cls,
      });
    for (let i = 0; i < n; i++) {
      const id = ids[i];
      let state;
      if (ended.has(id)) state = "done";
      else if (failedId === id) state = "failed";
      else if (started.has(id)) state = "active";
      else if (i < last) state = "skipped";
      else state = "todo";
      if (state === "active") kids.push(half(i, "pd-half pd-half-active"));
      else if (state === "failed") kids.push(half(i, "pd-half pd-half-failed"));
      kids.push(svg("circle", { cx: cx(i), cy, r, class: `pd-node pd-node-${state}` }));
      const ly = cy - r - 6;
      kids.push(
        svg(
          "text",
          {
            x: cx(i),
            y: ly,
            transform: `rotate(-30 ${cx(i)} ${ly})`,
            "text-anchor": "start",
            class: `pd-label pd-label-${state}`,
          },
          PHASE_LABELS[id] || id,
        ),
      );
    }
    const reached = last < 0 ? 0 : allDone ? n : last + 1;
    let status;
    if (failedId) status = `failed at ${PHASE_LABELS[failedId] || failedId}`;
    else if (allDone) status = "done";
    else if (last < 0) status = "queued";
    else status = PHASE_LABELS[ids[last]] || ids[last];
    const sub = !failedId && !allDone ? sysrootSubPhase(started, ended) : null;
    if (sub) status += ` -- ${note || sub}`;
    return h(
      "div",
      { class: "phase-diagram" },
      svg(
        "svg",
        {
          class: "pd-svg",
          viewBox: `0 0 ${PD.W} ${PD.H}`,
          preserveAspectRatio: "xMidYMid meet",
          role: "img",
        },
        kids,
      ),
      h(
        "div",
        { class: "pd-status" + (failedId ? " pd-status-failed" : "") },
        `${reached}/${n} -- ${status}`,
      ),
    );
  }

  function renderActivityList(events) {
    return h(
      "ul",
      { class: "activity-list" },
      events.map((e) => {
        const chip = activityChip(e);
        return h(
          "li",
          { class: `activity-item activity-${e.source}`, title: e.tooltip || "" },
          renderOutcome(e.outcome),
          renderActivityId(e.id),
          h("span", { class: chip.cls, title: e.source }, chip.text),
          renderActor(e.actor),
          h("span", { class: "activity-kind" }, e.kind || ""),
          renderEntity(e.entity, e.href),
          h("span", { class: "activity-when", title: e.ts }, fmtAgo(e.ts)),
        );
      }),
    );
  }

  // Who performed the action, when it was a person (or named
  // autonomous loop) rather than the subsystem itself. The source
  // chip names the subsystem the event belongs to ("designer"); this
  // names the actor who decided, so a web approval reads as the
  // operator's name, not "designer". Empty slot when an event has no
  // distinct actor, matching the always-present id column.
  function renderActor(actor) {
    if (!actor) {
      return h("span", { class: "activity-actor activity-actor-empty" }, "");
    }
    return h("span", { class: "activity-actor", title: `by ${actor}` }, actor);
  }

  // Every row gets an id slot, even if empty -- keeps the grid
  // column at a stable x position. When the row has an ID, link
  // it to the relevant detail page and use the same id-* colour
  // class as the rest of the SPA so the activity feed agrees
  // with the builds list / build detail / designer view at a
  // glance.
  function renderActivityId(idInfo) {
    if (!idInfo || !idInfo.text) {
      return h("span", { class: "activity-id activity-id-empty" }, "");
    }
    const cls = `activity-id ${idInfo.cls || ""}`.trim();
    if (idInfo.href) {
      const a = h("a", { class: cls, href: idInfo.href, title: idInfo.text }, idInfo.text);
      // An id that opens in place (a test run's report modal) still keeps
      // its href for modifier-clicks and copied links.
      if (idInfo.open) a.addEventListener("click", plainClick(idInfo.open));
      return a;
    }
    return h("span", { class: cls, title: idInfo.text }, idInfo.text);
  }

  function renderEntity(entity, fallbackHref) {
    if (!entity) {
      return h("span", { class: "activity-entity activity-entity-empty" }, "--");
    }
    const cls = `activity-entity activity-entity-${entity.kind}`;
    const linkable = entity.href || fallbackHref;
    if (linkable) {
      return h("a", { class: cls, href: entity.href || fallbackHref }, entity.label);
    }
    return h("span", { class: cls }, entity.label);
  }

  // -- View: runs list -----------------------------------------------

  async function viewBuildsList() {
    const root = h("section");
    root.appendChild(h("h1", null, "Builds"));
    const slot = h("div");
    root.appendChild(slot);
    slot.appendChild(renderLoading());
    try {
      const [jobs, recipeMap, runs, runIndex] = await Promise.all([
        api("/api/v1/jobs"),
        fetchRecipeNvrMap(),
        api("/api/v1/runs").catch(() => []),
        localOrNull("/local/designer/run-index"),
      ]);
      const builds = groupBuilds(
        jobs,
        recipeMap,
        runMetaMap(runs),
        runClosureMap(runIndex),
      );
      clear(slot);
      slot.appendChild(filtered(renderBuildsTable(builds), "build, package, target"));
    } catch (e) {
      clear(slot);
      slot.appendChild(renderError(e));
    }
    return root;
  }

  // A build = a single dispatcher invocation (a run_id in the
  // wire shape) and the jobs it ran. The internal
  // field names stay run_id / byRun to mirror /api/v1/jobs; only
  // the user-facing terminology and URLs use "build".
  // run-id -> Run record (registry / stage_repo / recipe_path) from
  // GET /api/v1/runs. The authoritative source for a build's target.
  function runMetaMap(runs) {
    const m = new Map();
    for (const r of runs || []) m.set(r.id, r);
    return m;
  }

  // run-id -> closure/target back-link from /local/designer/run-index
  // (complete, not capped at the recent-attempts limit). Present only
  // for designer-dispatched closure builds.
  function runClosureMap(runIndex) {
    const m = new Map();
    for (const r of (runIndex && runIndex.runs) || []) m.set(r.run_id, r);
    // A closure compose has no target: it is the closure's image store.
    for (const c of (runIndex && runIndex.composes) || []) {
      m.set(c.run_id, Object.assign({ compose: true }, c));
    }
    return m;
  }

  // Classify a build's target into a {kind, label, href, title} chip.
  // A run is a closure iteration when the designer run-index names it;
  // a non-designer scratch dispatch (registry "_scratch" / recipe_path
  // set) reads as bare "scratch"; everything else is the dev-registry
  // convergence, labelled with its stage repo and linked to that repo.
  function classifyBuildTarget(r, runMeta, closureMap) {
    const run = runMeta.get(r.run_id);
    const closure = closureMap.get(r.run_id);
    // A closure compose publishes into the closure's own image store, so
    // its destination is the closure (whose page lists the images), not
    // the main image store. kind "image" keeps the composition link in the
    // packages column.
    if (closure && closure.compose) {
      return {
        kind: "image",
        label: closure.closure_name,
        href: `#/closures/${encodeURIComponent(closure.closure_name)}`,
        title: `closure ${closure.closure_name} -> ${closure.composition} image`,
      };
    }
    if (closure) {
      return {
        kind: "closure",
        label: closure.closure_name,
        href: `#/closures/${encodeURIComponent(closure.closure_name)}`,
        title: `closure ${closure.closure_name} -> ${closure.target_name}`,
        target_id: closure.target_id,
      };
    }
    if (run && (run.registry === "_scratch" || run.recipe_path)) {
      return { kind: "scratch", label: "scratch", href: null };
    }
    // Before the stage-repo branch: a compose run carries the `_images`
    // sentinel there, which fell through to it and rendered as an
    // unrecognisable label linking to #/repos/_images -- a repo that does
    // not exist. Its real target is the composition's images.
    if (isComposeRun(run)) {
      // "images", not the composition's name: for a build this column is
      // the DESTINATION (the stage repo), while the packages column is the
      // subject. Naming the composition here would have said the same word
      // twice on one row and lost the destination entirely.
      const name = composeName(r.jobs);
      return {
        kind: "image",
        label: "images",
        href: name ? `#/images/${encodeURIComponent(name)}` : "#/images",
        title: name ? `image store -- ${name}` : "image store",
      };
    }
    if (run && run.stage_repo) {
      return {
        kind: "repo",
        label: run.stage_repo,
        href: `#/repos/${encodeURIComponent(run.stage_repo)}`,
        title: run.registry ? `registry ${run.registry}` : undefined,
      };
    }
    // No run record (e.g. a job whose run was swept) -- show the
    // kind without a link rather than guess a repo.
    return { kind: "convergence", label: "convergence", href: null };
  }

  function groupBuilds(jobs, recipeMap, runMeta, closureMap) {
    const byRun = new Map();
    for (const j of jobs) {
      const r = byRun.get(j.run_id) || {
        run_id: j.run_id,
        jobs: [],
        states: { pending: 0, running: 0, succeeded: 0, failed: 0, skipped: 0, cancelled: 0 },
        started_at: null,
        finished_at: null,
        last_event_at: null,
        any_unfinished: false,
        recipes: [],
        recipe_parts: [],
        recipe_seen: new Set(),
        registry: null,
      };
      r.jobs.push(j);
      if (r.states[j.state] != null) r.states[j.state]++;
      if (j.started_at && (!r.started_at || j.started_at < r.started_at)) {
        r.started_at = j.started_at;
      }
      if (j.finished_at && (!r.finished_at || j.finished_at > r.finished_at)) {
        r.finished_at = j.finished_at;
      }
      // Most recent moment this build did anything -- the latest
      // start or finish across its jobs. Drives the list ordering
      // so a long-running job that started early still sorts by its
      // freshest activity, not its (old) anchor.
      for (const t of [j.started_at, j.finished_at]) {
        if (t && (!r.last_event_at || t > r.last_event_at)) r.last_event_at = t;
      }
      if (j.state === "pending" || j.state === "running") {
        r.any_unfinished = true;
      }
      // Prefer the artifact-derived "name-version-release" label
      // so the builds list mirrors how the package shows up in the
      // packages view. Falls back to the recipe-map (declared
      // n-v-r), then to the bare recipe name.
      const label = jobNvrLabel(j, recipeMap);
      if (label && !r.recipe_seen.has(label)) {
        r.recipe_seen.add(label);
        r.recipes.push(label);
        const parts = jobNvrParts(j, recipeMap);
        r.recipe_parts.push(parts ? { ...parts, label } : { label });
      }
      byRun.set(j.run_id, r);
    }
    const builds = Array.from(byRun.values());
    for (const r of builds) {
      // run_id is a ULID; its embedded timestamp is the build
      // anchor (set when the dispatcher minted the run), used as
      // a stable fallback whenever no job has reported start yet.
      r.anchor_at = r.started_at || ulidTimestamp(r.run_id) || "";
      // Latest-activity key: the freshest job event, falling back to
      // the start anchor for a build no job has touched yet.
      r.activity_at = r.last_event_at || r.anchor_at;
      r.target = classifyBuildTarget(r, runMeta, closureMap);
    }
    // Ongoing builds float to the top (they are active right now);
    // within each group, most-recent activity first.
    builds.sort((a, b) => {
      if (a.any_unfinished !== b.any_unfinished) return a.any_unfinished ? -1 : 1;
      return b.activity_at.localeCompare(a.activity_at);
    });
    return builds;
  }

  // Build status strip: one glyph per non-zero bucket with a count.
  // Replaces the per-state column-per-bucket layout (most cells were
  // zero on most rows). Color carries the semantic; the glyph is a
  // backup signal for colorblind viewers, same convention as the
  // activity-feed outcome column.
  const BUILD_STATUS_BUCKETS = [
    { key: "succeeded", outcome: "ok" },
    { key: "failed",    outcome: "fail" },
    { key: "cancelled", outcome: "fail" },
    { key: "running",   outcome: "run" },
    { key: "pending",   outcome: "wait" },
    { key: "skipped",   outcome: "wait" },
  ];
  // Per-build completion: jobs that have left the queue (anything not
  // pending or running) over the build's total job count. The status
  // strip beside it carries the ok/fail/skip breakdown; this bar just
  // answers "how far along".
  function renderBuildProgress(r) {
    const total = r.jobs.length;
    const done = total - (r.states.pending || 0) - (r.states.running || 0);
    // Width matches the compact phase strip (two cells per phase) so
    // the jobs-done and per-phase bars line up in the progress column.
    return renderProgressBar(done, total, {
      width: COMPACT_BAR_WIDTH,
      title: `${done}/${total} jobs done`,
    });
  }

  // For a single-job build still in flight the jobs-done bar is a
  // useless 0/1 -> 1/1 toggle. Show the live per-phase strip instead,
  // fed by the same events SSE the job-detail view uses (replay +
  // tail), so the list reads as real-time progress for the scratch /
  // closure-member redos you actually sit and watch. The stream is
  // registered in openStreams, so the next navigation or 120s soft
  // refresh closes it (and a fresh render re-subscribes). Multi-job
  // convergence builds keep the jobs-done bar, where "7/20 done" stays
  // the meaningful summary.
  function renderLivePhaseCell(job) {
    const slot = h("span", { class: "build-phase-live" });
    const started = new Set();
    const ended = new Set();
    const update = () => {
      clear(slot);
      slot.appendChild(renderPhaseStrip(started, ended, { compact: true }));
    };
    update();
    const es = sse(
      `/api/v1/jobs/${encodeURIComponent(job.id)}/events`,
      (ev) => {
        if (ev && ev.kind === "phase-start" && ev.phase) {
          started.add(ev.phase);
          update();
        } else if (ev && ev.kind === "phase-end" && ev.phase) {
          ended.add(ev.phase);
          update();
        }
      },
      null,
    );
    trackStream(es, slot);
    return slot;
  }

  // One EventSource per live row. Plain HTTP/1.1 caps a browser at ~6
  // connections per host, so bound the live-phase rows and let the
  // overflow fall back to the jobs-done bar. Unfinished builds already
  // sort to the top, so the cap spends its budget on the freshest
  // in-flight work -- exactly what's on screen when monitoring.
  const MAX_LIVE_PHASE_ROWS = 6;

  function renderBuildStatusStrip(states) {
    const parts = [];
    for (const b of BUILD_STATUS_BUCKETS) {
      const n = states[b.key] || 0;
      if (n === 0) continue;
      parts.push(h(
        "span",
        { class: `build-status-cell activity-outcome-${b.outcome}`, title: b.key },
        OUTCOME_GLYPH[b.outcome],
        " ",
        String(n),
      ));
    }
    if (parts.length === 0) return h("span", { class: "fg-mute" }, "--");
    return h("span", { class: "build-status-strip" }, parts);
  }

  // Brief recipe hint for the builds list. Single-package runs show
  // just the seed; larger runs show up to three names plus a +N tail.
  // A closure build's packages are its proposal, so each links to the
  // designer target and reads proposal-purple; a repo/convergence
  // build's packages are published N-V-Rs, linked to their repo
  // package target.
  function renderBuildPackages(r) {
    const parts = r.recipe_parts || [];
    if (parts.length === 0) {
      return h("span", { class: "fg-mute" }, "--");
    }
    const isClosure = r.target && r.target.kind === "closure";
    // A compose run's "packages" are one composition. It reached here as a
    // bare id-package span -- package blue, unlinked -- because
    // recipe_parts carries only a label when there is no n-v-r, and a
    // composition has none.
    const isImage = r.target && r.target.kind === "image";
    const proposalHref =
      isClosure && r.target.target_id
        ? `#/designer/targets/${encodeURIComponent(r.target.target_id)}`
        : null;
    const pkg = (p) => {
      if (isImage) {
        return h(
          "a",
          {
            class: "id-composition",
            href: `#/compositions/${encodeURIComponent(p.label)}`,
          },
          p.label,
        );
      }
      if (isClosure) {
        return proposalHref
          ? h("a", { class: "id-target", href: proposalHref }, p.label)
          : h("span", { class: "id-target" }, p.label);
      }
      if (p.name && p.version != null && p.release != null) {
        return h(
          "a",
          { class: "id-package", href: nvrHref(p.name, p.version, p.release) },
          p.label,
        );
      }
      return h("span", { class: "id-package" }, p.label);
    };
    const joinPkgs = (ps) =>
      ps.flatMap((p, i) => (i === 0 ? [pkg(p)] : [", ", pkg(p)]));
    if (parts.length <= 3) {
      return h("span", null, ...joinPkgs(parts));
    }
    return h(
      "span",
      { title: parts.map((p) => p.label).join(", ") },
      ...joinPkgs(parts.slice(0, 3)),
      ` +${parts.length - 3}`,
    );
  }

  // Target chip. closure links to the designer target it built;
  // convergence links to the stage repo its artefacts land in. closure
  // and scratch share the scratch-amber convention used for ULIDs
  // across the page; a convergence link reads in the normal link
  // colour, an unlinked fallback reads muted.
  function renderBuildTarget(t) {
    if (!t) return h("span", { class: "fg-mute" }, "--");
    const attrs = { class: `build-target build-target-${t.kind}` };
    if (t.title) attrs.title = t.title;
    if (t.href) {
      attrs.href = t.href;
      return h("a", attrs, t.label);
    }
    return h("span", attrs, t.label);
  }

  function buildDurationSeconds(r) {
    if (!r.started_at) return null;
    const start = Date.parse(r.started_at);
    if (isNaN(start)) return null;
    const endIso = r.any_unfinished ? null : r.finished_at;
    const end = endIso ? Date.parse(endIso) : Date.now();
    if (isNaN(end) || end < start) return null;
    return Math.floor((end - start) / 1000);
  }

  function renderBuildsTable(builds) {
    if (builds.length === 0) {
      return h("p", { class: "empty" }, "no builds yet");
    }
    return h(
      "table",
      { class: "builds" },
      h(
        "thead",
        null,
        h(
          "tr",
          null,
          h("th", null, "build"),
          h("th", null, "packages"),
          h("th", null, "target"),
          h("th", null, "status"),
          h("th", null, "jobs"),
          h("th", null, "progress"),
          h("th", null, "started"),
          h("th", null, "duration"),
        ),
      ),
      h(
        "tbody",
        null,
        (() => {
          let liveBudget = MAX_LIVE_PHASE_ROWS;
          return builds.map((r) => {
          const dur = buildDurationSeconds(r);
          // Only a running job has phases to stream; a queued one would
          // spend a slot ahead of older running rows, since its fresh
          // run ULID sorts it to the top.
          const live = r.jobs.length === 1 && r.jobs[0].kind !== "compose" &&
            r.jobs[0].state === "running" && liveBudget > 0;
          if (live) liveBudget--;
          return h(
            "tr",
            null,
            h(
              "td",
              null,
              h("a", { class: "id-build", href: `#/builds/${encodeURIComponent(r.run_id)}` }, r.run_id),
            ),
            h("td", { class: "build-packages" }, renderBuildPackages(r)),
            h("td", null, renderBuildTarget(r.target)),
            h("td", null, renderBuildStatusStrip(r.states)),
            h("td", null, String(r.jobs.length)),
            h("td", null, live ? renderLivePhaseCell(r.jobs[0]) : renderBuildProgress(r)),
            h("td", null, fmtAgo(r.anchor_at)),
            h("td", null, dur != null ? fmtDuration(dur) : "--"),
          );
        });
        })(),
      ),
    );
  }

  // -- View: build detail (jobs table) --------------------------------

  // Run.registry sentinel for scratch dispatches -- matches the
  // dispatcher's scheduler_local.rs constant. Detection key for
  // colouring scratch ULIDs amber across the page.
  const SCRATCH_REGISTRY = "_scratch";
  function isScratchRun(run) {
    return !!(run && (run.registry === SCRATCH_REGISTRY || run.recipe_path));
  }

  // Run.registry / Run.stage_repo sentinels for a compose run -- they match
  // the dispatcher's scheduler_local.rs constants. A compose publishes to
  // the image store, so it has no registry and no stage repo, and both
  // columns would otherwise show a sentinel no human recognises.
  const COMPOSITION_REGISTRY = "_composition";
  function isComposeRun(run) {
    // `kind` is the authoritative discriminant; the registry sentinel is
    // the fallback for a run recorded before the column existed.
    return !!(run && (run.kind === "compose" || run.registry === COMPOSITION_REGISTRY));
  }
  // A compose run has exactly one job, and its `recipe` is the
  // composition's directory name -- the identity used by the job, the
  // image-store subtree and both #/compositions and #/images.
  function composeName(jobs) {
    return jobs && jobs.length ? jobs[0].recipe : null;
  }
  function buildIdClass(run) {
    if (isComposeRun(run)) return "id-build-compose";
    return isScratchRun(run) ? "id-build-scratch" : "id-build";
  }

  async function viewBuildDetail(buildId) {
    // A build runs one job now, so its page is that job's page -- the
    // job view carries the run's registry/stage/mode/trigger rows too.
    const runJobs = await api(`/api/v1/jobs?run_id=${encodeURIComponent(buildId)}`)
      .catch(() => null);
    if (Array.isArray(runJobs) && runJobs.length === 1) {
      return viewJobDetail(runJobs[0].id);
    }
    const root = h("section");
    const titleSlot = h(
      "h1",
      null,
      h("a", { class: "id-build", href: "#/builds" }, "builds"),
      " / ",
      h("span", { class: "id-build" }, buildId),
    );
    root.appendChild(titleSlot);
    const slot = h("div");
    root.appendChild(slot);
    slot.appendChild(renderLoading());
    try {
      const [jobs, recipeMap, run, runIndex] = await Promise.all([
        runJobs || api(`/api/v1/jobs?run_id=${encodeURIComponent(buildId)}`),
        fetchRecipeNvrMap(),
        api(`/api/v1/runs/${encodeURIComponent(buildId)}`).catch(() => null),
        localOrNull("/local/designer/run-index"),
      ]);
      // A designer-dispatched scratch build back-links to its target.
      const closure = runClosureMap(runIndex).get(buildId) || null;
      // Once we know whether this is a scratch dispatch, recolour
      // the ULID in the title from the default id-build to
      // id-build-scratch so the operator sees scratch-amber
      // consistently across the page.
      const idSpan = titleSlot.querySelector("span.id-build, span.id-build-scratch");
      if (idSpan) idSpan.className = buildIdClass(run);
      // Scratch-dispatch fallback: if any job didn't pick up
      // n-v-r from artifacts or the registry recipeMap (typical
      // for scratch builds where the recipe lives outside any
      // registry), resolve recipe.toml under the Run's
      // recipe_path via the dispatch-web /local/recipe-nvr
      // helper. Mutates the recipeMap so the same fallback
      // chain (jobNvrLabel) covers header, failures, and the
      // jobs table uniformly.
      if (run && run.recipe_path && jobs.some((j) => jobNvrParts(j, recipeMap) == null)) {
        await augmentRecipeMapFromRecipePath(run.recipe_path, recipeMap);
      }
      clear(slot);
      slot.appendChild(renderBuildHeader(buildId, jobs, recipeMap, run, closure));
      const failed = jobs.filter((j) => j.state === "failed" || j.state === "cancelled");
      if (failed.length > 0) {
        slot.appendChild(filtered(renderBuildFailures(failed, recipeMap), "package, error"));
      }
      slot.appendChild(filtered(renderBuildJobs(jobs, recipeMap), "job, package, state"));
    } catch (e) {
      clear(slot);
      slot.appendChild(renderError(e));
    }
    return root;
  }

  // Resolve a scratch-recipe's NVR via dispatch-web's
  // /local/recipe-nvr helper and graft it into the recipeMap so
  // jobNvrLabel reports name-v-r for those jobs. Best-effort:
  // every step degrades to a no-op on miss, because the worst
  // outcome is just the existing "bare recipe name" rendering
  // -- no information lost.
  async function augmentRecipeMapFromRecipePath(recipePath, recipeMap) {
    try {
      const nvr = await localOrNull(`/local/recipe-nvr?path=${encodeURIComponent(recipePath)}`);
      if (nvr && nvr.name && nvr.version && nvr.release != null) {
        recipeMap.set(nvr.name, { version: nvr.version, release: nvr.release });
      }
    } catch (_e) {
      // ignore -- bare-name fallback still works.
    }
  }

  // Build-detail header. Pulls together everything the operator
  // needs to triage the build at a glance: status mix, real
  // start/finish times (from the Run record when reachable;
  // ULID-derived fallback otherwise), elapsed, registry +
  // stage_repo + trigger, the scratch recipe_path when present,
  // and the n-v-r list of attempted packages. Per-job
  // started/finished are still not populated by the dispatcher
  // (existing FIXME) -- when they land, the jobs table is the
  // natural consumer.
  function renderBuildHeader(buildId, jobs, recipeMap, run, closure) {
    const states = {
      pending: 0, running: 0, succeeded: 0, failed: 0, skipped: 0, cancelled: 0,
    };
    const recipes = [];
    const seen = new Set();
    for (const j of jobs) {
      if (states[j.state] != null) states[j.state]++;
      const label = jobNvrLabel(j, recipeMap);
      if (label && !seen.has(label)) {
        seen.add(label);
        recipes.push(label);
      }
    }
    const startedIso = (run && run.started_at) || ulidTimestamp(buildId);
    const finishedIso = run ? run.finished_at : null;
    const elapsed = computeElapsedSeconds(startedIso, finishedIso);
    let rows = [
      metaRow("status", renderBuildStatusStrip(states)),
      metaRow("started", startedIso ? `${fmtAgo(startedIso)} (${startedIso})` : "--"),
      finishedIso && metaRow("finished", `${fmtAgo(finishedIso)} (${finishedIso})`),
      elapsed != null && metaRow("elapsed", fmtDuration(elapsed)),
      metaRow("jobs", String(jobs.length)),
      metaRow(
        "packages",
        recipes.length > 0
          ? h("span", { title: recipes.join(", ") }, recipes.join(", "))
          : "--",
      ),
      run && isComposeRun(run) && metaRow(
        "composition",
        composeName(jobs)
          ? h(
              "a",
              {
                class: "id-composition",
                href: `#/compositions/${encodeURIComponent(composeName(jobs))}`,
              },
              composeName(jobs),
            )
          : "--",
      ),
      ...runMetaRows(run, closure, composeName(jobs)),
    ];
    // Cancel is offered while any job is still pending or running --
    // a terminal build has nothing left to stop. Any active job's id
    // targets the parent run.
    const active = jobs.find((j) => isCancellableState(j.state));
    if (active) {
      rows.push(metaRow("actions", cancelBuildBtn(active.id)));
    }
    rows = rows.filter(Boolean);
    const table = h(
      "table",
      { class: "meta build-meta" },
      h("tbody", null, rows),
    );
    if (!(run && run.recipe_path)) return table;
    return h("div", null, table, renderRecipeInspector(run.recipe_path));
  }

  // The Run-level rows shared by the build header and the job view:
  // designer target, where the build publishes, mode, trigger, and the
  // scratch recipe_path. `composition` is the compose job's subject.
  function runMetaRows(run, closure, composition) {
    const trigger = run && run.trigger ? formatTrigger(run.trigger) : null;
    const closureImages = closure && closure.compose;
    return [
      closure && !closureImages && metaRow(
        "target",
        h(
          "a",
          {
            class: "id-target",
            href: `#/designer/targets/${encodeURIComponent(closure.target_id)}`,
          },
          `${closure.target_name} (${closure.closure_name})`,
        ),
      ),
      run && !isComposeRun(run) && metaRow(
        "registry",
        run.registry
          ? h("span", { class: "id-registry" }, String(run.registry))
          : "--",
      ),
      run &&
        (isComposeRun(run)
          ? metaRow(
              "published to",
              closureImages
                ? h(
                    "a",
                    {
                      class: "id-closure",
                      href: `#/closures/${encodeURIComponent(closure.closure_name)}`,
                    },
                    `closure ${closure.closure_name}`,
                  )
                : composition
                ? h(
                    "a",
                    {
                      class: "id-image",
                      href: `#/images/${encodeURIComponent(composition)}`,
                    },
                    "image store",
                  )
                : "image store",
            )
          : metaRow(
              "stage",
              run.stage_repo
                ? h("span", { class: "id-repo" }, String(run.stage_repo))
                : "--",
            )),
      run && metaRow("mode", String(run.mode || "--")),
      trigger && metaRow("trigger", trigger),
      run && run.recipe_path && metaRow(
        "recipe path",
        h("span", { class: "sha", title: run.recipe_path }, run.recipe_path),
      ),
    ];
  }

  // Lazy recipe.toml inspector for scratch / designer dispatches.
  // The Run carries only a recipe_path (a directory on the dispatch
  // host); dispatch-web's /local/recipe-toml reads recipe.toml under
  // it and returns the raw text. Fetched on first expand, then left
  // in place. A read failure is shown inline and re-armed so a retry
  // expand tries again.
  function renderRecipeInspector(recipePath) {
    const body = h("pre", { class: "toml" });
    let loaded = false;
    const details = h(
      "details",
      { class: "recipe-inspect" },
      h("summary", null, "recipe.toml"),
      body,
    );
    details.addEventListener("toggle", async () => {
      if (!details.open || loaded) return;
      loaded = true;
      body.textContent = "loading...";
      try {
        const r = await fetch(
          `/local/recipe-toml?path=${encodeURIComponent(recipePath)}`,
          { headers: { Accept: "text/plain" } },
        );
        const text = await r.text();
        if (!r.ok) {
          loaded = false;
          body.textContent = `read failed: ${text}`;
          return;
        }
        body.textContent = text;
      } catch (e) {
        loaded = false;
        body.textContent = `read failed: ${e}`;
      }
    });
    return details;
  }

  // Trigger shapes (per autobuilder-api types.rs):
  //   { kind: "registry-push", git_sha: "..." }
  //   { kind: "scheduled" }
  //   { kind: "manual", operator: "..." }
  function formatTrigger(t) {
    if (!t || typeof t !== "object" || !t.kind) return null;
    switch (t.kind) {
      case "manual":     return `manual (${t.operator || "?"})`;
      case "scheduled":  return "scheduled";
      case "registry-push": return `registry-push (${(t.git_sha || "").slice(0, 10)})`;
      default:           return t.kind;
    }
  }

  function computeElapsedSeconds(startedIso, finishedIso) {
    if (!startedIso) return null;
    const start = Date.parse(startedIso);
    if (isNaN(start)) return null;
    const end = finishedIso ? Date.parse(finishedIso) : Date.now();
    if (isNaN(end) || end < start) return null;
    return Math.floor((end - start) / 1000);
  }

  // Failed-job call-out. The jobs table still shows every job
  // including failures, but a build with a few hundred jobs and
  // one red brick buries the actionable detail. This block
  // hoists the failures with their full n-v-r, job link, and
  // log_path (the worker's combined stdout+stderr file on the
  // dispatcher host).
  function renderBuildFailures(failed, recipeMap) {
    return h(
      "div",
      { class: "build-failures" },
      h("h2", null, `failures (${failed.length})`),
      h(
        "table",
        { class: "build-failures-table" },
        h("thead", null,
          h("tr", null,
            h("th", null, "job"),
            h("th", null, "package"),
            h("th", null, "state"),
            h("th", null, "log"),
          ),
        ),
        h("tbody", null,
          failed.map((j) =>
            h("tr", null,
              h("td", null,
                h("a", { class: "id-job", href: `#/jobs/${encodeURIComponent(j.id)}` }, j.id),
              ),
              h("td", null,
                jobSubjectCell(j, recipeMap, `#/jobs/${encodeURIComponent(j.id)}`),
              ),
              h("td", { class: stateClass(j.state) }, j.state),
              h("td", { class: "log-path", title: j.log_path || "" },
                j.log_path || "--",
              ),
            ),
          ),
        ),
      ),
    );
  }

  function renderBuildJobs(jobs, recipeMap) {
    if (jobs.length === 0) {
      return h("p", { class: "empty" }, "no jobs in this build");
    }
    const items = jobs.slice().sort((a, b) =>
      jobNvrLabel(a, recipeMap).localeCompare(jobNvrLabel(b, recipeMap)),
    );
    return h(
      "div",
      { class: "build-jobs" },
      h("h2", null, `jobs (${items.length})`),
      h(
        "table",
        { class: "build-jobs-table" },
        h("thead", null,
          h("tr", null,
            h("th", null, "job"),
            h("th", null, "package"),
            h("th", null, "state"),
            h("th", null, "duration"),
          ),
        ),
        h("tbody", null,
          items.map((j) =>
            h("tr", { class: stateClass(j.state) },
              h("td", { title: j.id },
                h("a", { class: "id-job", href: `#/jobs/${encodeURIComponent(j.id)}` }, j.id),
              ),
              h("td", null,
                jobSubjectCell(j, recipeMap, `#/jobs/${encodeURIComponent(j.id)}`),
              ),
              h("td", { class: stateClass(j.state) }, j.state),
              h("td", null,
                j.duration_s != null ? fmtDuration(j.duration_s) : "--",
              ),
            ),
          ),
        ),
      ),
    );
  }

  // -- View: job detail (live events + log) --------------------------

  // Track open SSE handles + polling timers so navigation cancels
  // both. The name is historical: it predates the activity feed.
  let openStreams = [];
  let pollTimers = [];
  function closeStreams() {
    for (const es of openStreams) {
      try {
        es.close();
      } catch (_) {
        // ignore
      }
    }
    openStreams = [];
    for (const t of pollTimers) clearTimeout(t.handle);
    pollTimers = [];
  }
  // Each stream and poll is registered with the element it paints into.
  // A view that resolves after a newer one is never attached, so what it
  // opened is found by its owner being detached (see route()).
  function trackStream(es, owner) {
    es._owner = owner;
    openStreams.push(es);
  }
  function trackTimer(handle, owner) {
    pollTimers.push({ handle, owner });
  }
  function sweepDetached() {
    openStreams = openStreams.filter((es) => {
      if (!es._owner || es._owner.isConnected) return true;
      try {
        es.close();
      } catch (_) {
        // ignore
      }
      return false;
    });
    pollTimers = pollTimers.filter((t) => {
      if (!t.owner || t.owner.isConnected) return true;
      clearTimeout(t.handle);
      return false;
    });
  }

  async function viewJobDetail(jobId) {
    const root = h("section");
    // Breadcrumb is rebuilt below once we have the Job's run_id,
    // so the trail reads "builds / <buildId> / job <jobId>"
    // rather than skipping the owning build.
    const titleSlot = h(
      "h1",
      null,
      h("a", { class: "id-build", href: "#/builds" }, "builds"),
      " / job ",
      h("span", { class: "id-job" }, jobId),
    );
    root.appendChild(titleSlot);
    const metaSlot = h("div", { class: "job-meta" });
    const outputsSlot = h("div", { class: "outputs-pane" });
    const phaseStarted = new Set();
    const phaseEnded = new Set();
    // The worker's latest "repo sync:" / "repo cache:" progress line, shown
    // beside the diagram while a sysroot sub-phase is in flight.
    let phaseNote = null;
    let jobFailed = false;
    let jobState = null;
    let ended = false;
    const phaseSlot = h("div", { class: "phase-pane" }, h("h2", null, "build phase"));
    const phaseStripSlot = h("div");
    phaseSlot.appendChild(phaseStripSlot);
    function updatePhaseStrip() {
      clear(phaseStripSlot);
      phaseStripSlot.appendChild(
        renderPhaseDiagram(phaseStarted, phaseEnded, { failed: jobFailed, note: phaseNote }),
      );
    }
    updatePhaseStrip();
    // Events fold into a collapsed <details>: the new diagram carries
    // the phase narrative, so the raw event list is on-demand backup
    // (state changes, reproduce-fail, diagnostics) that no longer eats
    // vertical space the taller log wants.
    const eventsList = h("ul", { class: "events" });
    const eventsSlot = h(
      "details",
      { class: "events-pane" },
      h("summary", null, "events"),
      eventsList,
    );
    const logSlot = h("div", { class: "log-pane" }, h("h2", null, "log"));
    const logBox = h("pre", { class: "log" });
    logSlot.appendChild(logBox);
    // Stick-to-bottom state. The scroll event is the source of
    // truth: any time the user (or our own programmatic scroll)
    // settles, we recompute "at bottom" and update `follow`.
    // Programmatic scrolls always land at bottom -> follow stays
    // true; user scroll-up flips it false; user scroll-back-to-
    // bottom flips it true again. No per-append heuristics; the
    // browser's own scroll position is the only thing we trust.
    let follow = true;
    logBox.addEventListener("scroll", () => {
      const slack = logBox.scrollHeight - logBox.scrollTop - logBox.clientHeight;
      follow = slack < 4;
    });
    root.appendChild(metaSlot);
    root.appendChild(outputsSlot);
    root.appendChild(phaseSlot);
    root.appendChild(eventsSlot);
    root.appendChild(logSlot);

    try {
      const jobP = api(`/api/v1/jobs/${encodeURIComponent(jobId)}`);
      const [job, recipeMap, run, scratchAttempt, runIndex] = await Promise.all([
        jobP,
        fetchRecipeNvrMap(),
        // Fetch the Run to learn if this job's build is a scratch
        // dispatch (so the breadcrumb ULID renders amber, matching
        // every other view that exposes the same build).
        // Best-effort -- breadcrumb degrades to default-blue
        // id-build on any error rather than blocking the job view.
        jobP
          .then((j) => j && j.run_id
            ? api(`/api/v1/runs/${encodeURIComponent(j.run_id)}`).catch(() => null)
            : null)
          .catch(() => null),
        // The Job's artifacts carry sha256 but no sizes; the matching
        // scratch attempt carries compressed/uncompressed. Join them
        // so the outputs table shows the same columns as the package
        // and designer-target views. Best-effort -- sizes degrade to
        // "--" when the scratch dir was swept.
        jobP.then((j) => fetchScratchAttempt(jobId, j)).catch(() => null),
        // Designer run-index: a scratch job's recipe link should land
        // on its designer target (the view with the recipe, attempts,
        // and contents), not the unrelated published-package page.
        localOrNull("/local/designer/run-index"),
      ]);
      // A job loaded in a terminal failure state marks its in-flight
      // phase red straight away (replay of a finished failed build).
      if (job && isJobFailure(job.state)) {
        jobFailed = true;
        updatePhaseStrip();
      }
      jobState = job && job.state ? String(job.state).toLowerCase() : null;
      // A compose emits no build phases, so its diagram never moves.
      if (job && job.kind === "compose") phaseSlot.remove();
      const closure = runClosureMap(runIndex).get(job.run_id) || null;
      // Rebuild the title now that we know the owning build id +
      // whether the run is scratch: "builds / <buildId> / job <jobId>".
      clear(titleSlot);
      titleSlot.appendChild(
        h("a", { class: "id-build", href: "#/builds" }, "builds"),
      );
      titleSlot.appendChild(document.createTextNode(" / "));
      // #/builds/<run_id> lands on this same view, so the id is not a link.
      titleSlot.appendChild(h("span", { class: buildIdClass(run) }, job.run_id));
      titleSlot.appendChild(document.createTextNode(" / job "));
      titleSlot.appendChild(h("span", { class: "id-job" }, jobId));
      metaSlot.appendChild(renderJobMeta(job, recipeMap, run, closure));
      // In-place contents modal for this job's outputs, matching the
      // package-detail and designer-target views. A left-click opens the
      // listing with no hash navigation; contents read from this job's
      // scratch publish when present, else the stage repo. Null n-v-r
      // (pre-migration job with no artifacts and no recipe map hit)
      // leaves the outputs unlinked.
      const nvr = jobNvrParts(job, recipeMap);
      let openContents = null;
      if (nvr) {
        openContents = makeContentsModalOpener({
          slot: outputsSlot,
          name: nvr.name,
          version: nvr.version,
          release: nvr.release,
          titleEl: null,
          fetchText: (subpkg) =>
            fetchPackageContents(
              nvr.name,
              nvr.version,
              nvr.release,
              null,
              subpkg,
              // Scratch-class runs (bare scratch + designer closure
              // members) publish outside any stage repo; route contents
              // through ?scratch=<job_id> so the server reads the per-job
              // scratch dir or the per-closure store. A closure member
              // has no per-job scratch dir, so don't gate on
              // scratchAttempt -- gate on the run being scratch-class.
              isScratchRun(run) ? jobId : null,
            ),
        });
      }
      // A stage-repo build has no scratch attempt; its sizes come from
      // the repo listing of the same n-v-r.
      const repoSizes = scratchAttempt || isScratchRun(run)
        ? null
        : await fetchRepoSizes(job, run);
      const outputs = renderJobOutputs(job, scratchAttempt, repoSizes, openContents);
      if (outputs) outputsSlot.appendChild(outputs);
    } catch (e) {
      metaSlot.appendChild(renderError(e));
      return root;
    }

    // Subscribe to events SSE (replay + live tail).
    const evES = sse(
      `/api/v1/jobs/${encodeURIComponent(jobId)}/events`,
      (ev) => {
        eventsList.appendChild(renderEvent(ev));
        if (ev && ev.kind === "phase-start" && ev.phase) {
          phaseStarted.add(ev.phase);
          updatePhaseStrip();
        } else if (ev && ev.kind === "phase-end" && ev.phase) {
          phaseEnded.add(ev.phase);
          updatePhaseStrip();
        } else if (ev && ev.kind === "diagnostic" && /^repo (sync|cache): /.test(ev.message || "")) {
          phaseNote = ev.message;
          updatePhaseStrip();
        } else if (ev && ev.kind === "state-change" && ev.to) {
          const failedNow = isJobFailure(ev.to);
          if (failedNow !== jobFailed) {
            jobFailed = failedNow;
            updatePhaseStrip();
          }
          // The meta table and the cancel button were drawn for a live
          // job: redraw once it ends, or cancel offers itself and then
          // 409s. Only from a page drawn while the job ran, so the
          // redrawn page's own replay of this event does not loop.
          const to = String(ev.to).toLowerCase();
          if (!ended && isCancellableState(jobState || "") && !isCancellableState(to) && root.isConnected) {
            ended = true;
            route({ keepScroll: true, soft: true });
          }
        }
      },
      (_e) => {
        eventsList.appendChild(
          h("li", { class: "ev-err" }, "[events stream closed]"),
        );
      },
    );
    trackStream(evES, root);

    // Log subscription. Two defences against huge build logs hanging
    // the page: (1) incoming lines are coalesced and flushed once per
    // animation frame into a single DocumentFragment, with one scroll
    // write per flush -- never a reflow per line; (2) the DOM is capped
    // at MAX_LOG_LINES, trimming the oldest lines and counting them in
    // a header marker. The server already tails the replay to its last
    // N lines and sends a `meta` event with the byte size of the head it
    // dropped; the marker says that too.
    const MAX_LOG_LINES = 5000;
    let liveLines = 0;
    let hiddenCount = 0;
    let hiddenBytes = 0;
    let trimMarker = null;
    let pending = [];
    let flushScheduled = false;

    function updateTrimMarker() {
      if (hiddenCount <= 0 && hiddenBytes <= 0) return;
      if (!trimMarker) {
        trimMarker = h("span", { class: "log-trim" }, "");
        logBox.insertBefore(trimMarker, logBox.firstChild);
      }
      const parts = [];
      if (hiddenBytes > 0) parts.push(`${fmtBytes(hiddenBytes)} of earlier output`);
      if (hiddenCount > 0) {
        parts.push(
          `${hiddenCount.toLocaleString()} earlier line` +
            `${hiddenCount === 1 ? "" : "s"}`,
        );
      }
      trimMarker.textContent = `[${parts.join(" + ")} hidden]\n`;
    }

    function trimHead(n) {
      let node = logBox.firstChild;
      if (node === trimMarker) node = node.nextSibling;
      while (n-- > 0 && node) {
        const next = node.nextSibling;
        logBox.removeChild(node);
        node = next;
      }
    }

    function flushLog() {
      flushScheduled = false;
      if (pending.length === 0) return;
      const frag = document.createDocumentFragment();
      for (const s of pending) {
        frag.appendChild(document.createTextNode(s + "\n"));
      }
      liveLines += pending.length;
      pending = [];
      logBox.appendChild(frag);
      const over = liveLines - MAX_LOG_LINES;
      if (over > 0) {
        trimHead(over);
        liveLines -= over;
        hiddenCount += over;
        updateTrimMarker();
      }
      if (follow) {
        logBox.scrollTop = logBox.scrollHeight;
      }
    }

    function scheduleFlush() {
      if (flushScheduled) return;
      flushScheduled = true;
      requestAnimationFrame(flushLog);
    }

    // Live-tail only while the job can still produce output. A terminal
    // job (succeeded/failed/cancelled/skipped) gets a one-shot replay
    // that closes, rather than a connection that polls the file forever.
    const live = isCancellableState(jobState || "");
    const logURL =
      `/api/v1/jobs/${encodeURIComponent(jobId)}/log` +
      (live ? "?live=true" : "");
    const logES = new EventSource(logURL);
    logES.addEventListener("meta", (ev) => {
      try {
        const m = JSON.parse(ev.data);
        if (m && m.skipped_bytes > 0) {
          hiddenBytes += m.skipped_bytes;
          updateTrimMarker();
        }
      } catch (_e) {
        // ignore malformed meta
      }
    });
    const freshLine = freshEvents();
    logES.onmessage = (ev) => {
      if (!freshLine(ev)) return;
      pending.push(ev.data);
      scheduleFlush();
    };
    logES.onerror = (_e) => {
      // A non-live stream is a one-shot replay: the server closes it
      // when the snapshot is exhausted, which EventSource would treat
      // as a dropped connection and retry (re-replaying the tail in a
      // loop). Close it ourselves so the replay happens exactly once.
      if (!live) {
        logES.close();
        return;
      }
      pending.push("[log stream closed]");
      scheduleFlush();
    };
    trackStream(logES, root);

    return root;
  }

  // The cell naming what a job is FOR.
  //
  // `jobs.recipe` is shared by both pipelines -- it holds a recipe name for
  // a build and a COMPOSITION name for a compose -- so every view that
  // rendered it as a package got the compose case wrong twice over: the
  // wrong colour (package blue), and a link to the job itself or to a
  // recipe page under a registry the composition is not in.
  function jobSubjectCell(j, recipeMap, href) {
    if (j.kind === "compose") {
      return h(
        "a",
        {
          class: "id-composition",
          href: `#/compositions/${encodeURIComponent(j.recipe)}`,
        },
        j.recipe,
      );
    }
    return h("a", { class: "id-package", href }, jobNvrLabel(j, recipeMap));
  }

  function renderJobMeta(j, recipeMap, run, closure) {
    const nvr = jobNvrParts(j, recipeMap);
    const label = nvr ? `${nvr.name}-${nvr.version}-${nvr.release}` : j.recipe;
    // A designer-dispatched scratch job links to its target -- the
    // view that carries the actual scratch recipe + contents. A
    // non-designer scratch job has no published package to point at,
    // so it renders as plain text rather than a dead/unrelated
    // package-detail link. Convergence builds keep the package link.
    let recipeCell;
    if (j.kind === "compose") {
      recipeCell = jobSubjectCell(j, recipeMap, `#/jobs/${encodeURIComponent(j.id)}`);
    } else if (closure) {
      recipeCell = h(
        "a",
        {
          class: "id-target",
          href: `#/designer/targets/${encodeURIComponent(closure.target_id)}`,
        },
        label,
      );
    } else if (nvr && !isScratchRun(run)) {
      recipeCell = h(
        "a",
        { class: "id-package", href: nvrHref(nvr.name, nvr.version, nvr.release) },
        label,
      );
    } else {
      recipeCell = label;
    }
    return h(
      "table",
      { class: "meta" },
      h("tbody", null,
        metaRow(j.kind === "compose" ? "composition" : "recipe", recipeCell),
        nvr && metaRow("version", nvr.version),
        nvr && metaRow("release", String(nvr.release)),
        metaRow("build", h("span", { class: buildIdClass(run) }, j.run_id)),
        metaRow("state", h("span", { class: stateClass(j.state) }, j.state)),
        metaRow("started", j.started_at ? `${fmtAgo(j.started_at)} (${j.started_at})` : "--"),
        metaRow("finished", j.finished_at ? `${fmtAgo(j.finished_at)} (${j.finished_at})` : "--"),
        metaRow("duration", fmtDuration(j.duration_s)),
        ...runMetaRows(run, closure, j.kind === "compose" ? j.recipe : null),
        registryRecipeRow(j, recipeMap, run, closure),
        // Cancel acts on the parent run, so it stops the whole build,
        // not just this job -- the button + its confirm say so.
        isCancellableState(j.state) && metaRow("actions", cancelBuildBtn(j.id)),
      ),
    );
  }

  // Link to the recipe as its registry carries it today. The closure's
  // registry wins (a designer run's own registry is `_scratch`), then
  // the run's, then any registry that has it. A recipe no registry
  // carries yet -- a brand-new package -- gets no row.
  function registryRecipeRow(j, recipeMap, run, closure) {
    if (j.kind === "compose") return null;
    const entry = recipeMap && recipeMap.get(j.recipe);
    const have = entry && entry.registries;
    if (!have || have.size === 0) return null;
    const prefer = [closure && closure.registry, run && run.registry];
    const reg = prefer.find((r) => r && have.has(r)) || Array.from(have).sort()[0];
    return metaRow(
      "registry recipe",
      h(
        "a",
        {
          class: "id-registry",
          href: `#/registries/${encodeURIComponent(reg)}/recipes/${encodeURIComponent(j.recipe)}`,
        },
        `${reg} / ${j.recipe}`,
      ),
    );
  }
  function metaRow(k, v) {
    return h("tr", null, h("th", null, k), h("td", null, v));
  }

  // Best-effort lookup of one scratch attempt by job-id. Returns the
  // attempt (with its packages + sizes) or null when scratch is not
  // configured, the read fails, or the job's outputs were swept.
  // ?job= keeps the server walk to that one attempt's directory
  // instead of the whole scratch tree.
  // The job's n-v-r lets the server fall back to the per-closure store:
  // a closure member never has a per-job scratch dir.
  function fetchScratchAttempt(jobId, job) {
    const nvr = job && job.recipe && job.version && job.release != null
      ? `&name=${encodeURIComponent(job.recipe)}` +
        `&version=${encodeURIComponent(job.version)}` +
        `&release=${encodeURIComponent(job.release)}`
      : "";
    return localOrNull(`/local/scratch?job=${encodeURIComponent(jobId)}${nvr}`)
      .then((d) => ((d && d.attempts) || []).find((a) => a.job_id === jobId) || null);
  }

  // Per-job outputs table. Prefers the Job's own artifacts (they
  // carry sha256) and fills compressed/uncompressed by joining the
  // matching scratch attempt on (subpkg, arch). When the dispatcher
  // returns no artifacts, falls back to the scratch packages alone
  // (no sha256). Returns null when neither source has rows.
  // Sizes of a job's outputs as the repo listing carries them, keyed
  // subpkg|arch, for the job's own n-v-r. The stage repo wins when
  // several repos carry it. Null on any miss.
  async function fetchRepoSizes(j, run) {
    if (!j || !j.recipe || !j.version) return null;
    try {
      const d = await localOrNull(`/local/packages?name=${encodeURIComponent(j.recipe)}`);
      if (!d) return null;
      const pkg = (d.packages || []).find((p) => p.name === j.recipe);
      if (!pkg) return null;
      // Repo names nest ("Sandcastle/Common"); a run's stage_repo dashes them.
      const stage = run && run.stage_repo;
      const sizes = new Map();
      for (const sub of pkg.subpackages || []) {
        for (const v of sub.versions || []) {
          if (v.version !== j.version || String(v.release) !== String(j.release)) continue;
          const key = `${sub.name}|${v.arch}`;
          const isStage = stage && v.repo.replace(/\//g, "-") === stage;
          if (!sizes.has(key) || isStage) sizes.set(key, v);
        }
      }
      return sizes.size ? sizes : null;
    } catch (_e) {
      return null;
    }
  }

  function renderJobOutputs(j, scratchAttempt, repoSizes, onSubpkgClick) {
    const artifacts = j && Array.isArray(j.artifacts) ? j.artifacts : [];
    const sizes = new Map(repoSizes || []);
    if (scratchAttempt && Array.isArray(scratchAttempt.packages)) {
      for (const p of scratchAttempt.packages) {
        sizes.set(`${p.subpkg}|${p.arch}`, p);
      }
    }
    let rows;
    if (artifacts.length) {
      rows = artifacts.map((a) => {
        const s = sizes.get(`${a.subpkg}|${a.arch}`);
        const linkable = a.subpkg && a.name && a.version && a.release != null;
        return {
          subpkg: a.subpkg,
          arch: a.arch,
          version: a.version,
          release: a.release,
          compressed: s ? s.compressed : undefined,
          uncompressed: s ? s.uncompressed : undefined,
          href: linkable
            ? nvrHref(a.name, a.version, a.release, null, a.subpkg)
            : null,
        };
      });
    } else if (scratchAttempt && (scratchAttempt.packages || []).length) {
      rows = scratchAttempt.packages.map((p) => ({
        subpkg: p.subpkg,
        arch: p.arch,
        version: p.version,
        release: p.release,
        compressed: p.compressed,
        uncompressed: p.uncompressed,
        sha256: "",
        href: null,
      }));
    } else {
      return null;
    }
    return h(
      "div",
      null,
      h("h2", null, `outputs (${rows.length})`),
      renderSubpkgOutputsTable(rows, null, onSubpkgClick),
    );
  }

  // Unified subpackage-outputs table shared by the job-detail,
  // designer-target, and package-detail views. One row per
  // (subpkg, arch) shard; the subpackage cell collapses on repeats
  // so a multi-arch subpackage reads as one block. Columns are
  // subpackage | arch | v-r | compressed | uncompressed | sha256; the
  // sha256 column folds away when no row carries one, and any other
  // field the source lacks renders "--". `activeSubpkg`,
  // when set, highlights matching rows (the package-detail page uses
  // it to mark the row whose contents modal is open).
  function renderSubpkgOutputsTable(rows, activeSubpkg, onSubpkgClick) {
    const sorted = rows.slice().sort(
      (a, b) =>
        compareSubpkgNames(a.subpkg, b.subpkg) ||
        (a.arch || "").localeCompare(b.arch || ""),
    );
    const nonLang = sorted.filter((r) => !isLangSubpkg(r.subpkg));
    const lang = sorted.filter((r) => isLangSubpkg(r.subpkg));
    const wrap = h("div", { class: "subpkg-outputs" });
    if (nonLang.length) {
      wrap.appendChild(filtered(outputsTable(nonLang, activeSubpkg, onSubpkgClick), "subpackage, arch"));
    }
    if (lang.length) {
      const count = new Set(lang.map((r) => r.subpkg)).size;
      // Default closed; auto-open only when the active subpackage is a
      // lang one (so a deep-link to e.g. lang/fr lands open).
      const open = activeSubpkg && isLangSubpkg(activeSubpkg);
      wrap.appendChild(
        h(
          "details",
          { class: "lang-section", open: open ? "open" : null },
          h("summary", null, `lang/* (${count} subpackage${count === 1 ? "" : "s"})`),
          filtered(outputsTable(lang, activeSubpkg, onSubpkgClick), "subpackage, language"),
        ),
      );
    }
    if (!nonLang.length && !lang.length) {
      wrap.appendChild(h("p", { class: "empty" }, "(no subpackages)"));
    }
    return wrap;
  }

  // One subpackage-outputs <table> for an already-sorted row list.
  // When `onSubpkgClick` is supplied, a plain left-click on a subpackage
  // cell calls it (the package-detail page opens its contents modal in
  // place) instead of following the href; modifier-clicks still fall
  // through so open-in-new-tab / bookmark of the deep link keeps working.
  function outputsTable(list, activeSubpkg, onSubpkgClick) {
    // The package-detail view tags each row with the stage repo it
    // came from (the same N-V-R can sit in several repos); job-detail
    // and designer-target rows have no repo, so the column folds away.
    const showRepo = list.some((r) => r.repo);
    const showSha = list.some((r) => r.sha256);
    const trs = [];
    let lastSub = null;
    for (const r of list) {
      const showSub = r.subpkg !== lastSub;
      lastSub = r.subpkg;
      const isActive = activeSubpkg && r.subpkg === activeSubpkg;
      let subCell = "";
      if (showSub) {
        // Clickable when there's a navigable href OR an in-place opener.
        // With an opener, a plain left-click opens the contents modal in
        // place; modifier-clicks fall through to the href (open-in-new-
        // tab / bookmark of the deep link) when one exists. Rows with no
        // href but an opener still open in place (job-detail scratch-only
        // outputs have nowhere to navigate, but their contents are
        // inspectable).
        subCell = (r.href || onSubpkgClick)
          ? h(
              "a",
              {
                class: isActive ? "id-subpkg active" : "id-subpkg",
                href: r.href || "#",
                onclick: onSubpkgClick
                  ? (ev) => {
                      if (
                        ev.button !== 0 ||
                        ev.metaKey ||
                        ev.ctrlKey ||
                        ev.shiftKey ||
                        ev.altKey
                      ) {
                        return;
                      }
                      ev.preventDefault();
                      onSubpkgClick(r.subpkg);
                    }
                  : null,
              },
              r.subpkg,
            )
          : r.subpkg;
      }
      trs.push(
        h(
          "tr",
          { class: isActive ? "active" : null, "data-subpkg": r.subpkg },
          h("td", { class: "subpkg" }, subCell),
          h("td", null, r.arch || "--"),
          showRepo
            ? h(
                "td",
                null,
                r.repo
                  ? h("a", { class: "id-repo", href: repoHref(r.repo) }, r.repo)
                  : "--",
              )
            : null,
          h(
            "td",
            null,
            r.version != null && r.release != null
              ? `${r.version}-${r.release}`
              : "--",
          ),
          h("td", null, fmtBytes(r.compressed)),
          h("td", null, fmtBytes(r.uncompressed)),
          showSha
            ? h(
                "td",
                { class: "sha", title: r.sha256 || "" },
                r.sha256 ? r.sha256.slice(0, 12) : "--",
              )
            : null,
        ),
      );
    }
    return h(
      "table",
      { class: "packages" },
      h(
        "thead",
        null,
        h(
          "tr",
          null,
          h("th", null, "subpackage"),
          h("th", null, "arch"),
          showRepo ? h("th", null, "repo") : null,
          h("th", null, "v-r"),
          h("th", null, "compressed"),
          h("th", null, "uncompressed"),
          showSha ? h("th", null, "sha256") : null,
        ),
      ),
      h("tbody", null, trs),
    );
  }

  function renderEvent(ev) {
    const ts = ev.ts || "";
    let body;
    switch (ev.kind) {
      case "state-change":
        body = `${ev.from} -> ${ev.to}`;
        break;
      case "phase-start":
        body = `phase start: ${ev.phase}`;
        break;
      case "phase-end":
        body = `phase end: ${ev.phase} (${fmtDuration(ev.duration_s)})`;
        break;
      case "artifact-published":
        body = `published ${ev.artifact?.name || "?"} ${ev.artifact?.version || ""}-${ev.artifact?.release || ""}.${ev.artifact?.arch || ""}`;
        break;
      case "reproduce-fail":
        body = `reproducibility FAIL: ${ev.file} (${ev.sha_a} vs ${ev.sha_b})`;
        break;
      case "diagnostic":
        body = `diagnostic: ${ev.message}`;
        break;
      default:
        body = JSON.stringify(ev);
    }
    return h(
      "li",
      { class: `ev ev-${ev.kind || "unknown"}` },
      h("span", { class: "ts" }, ts),
      " ",
      h("span", { class: "body" }, body),
    );
  }

  // -- View: registries ----------------------------------------------

  // Land directly on recipe content with a registry selector, mirroring
  // #/packages. Defaults to the merged "all" view (recipes from every
  // registry, with a registry column); ?reg=<name> narrows to one and
  // surfaces that registry's metadata (stage repo, git sha) as a caption.
  async function viewRegistries(query) {
    const root = h("section");
    root.appendChild(h("h1", null, "Registries"));
    root.appendChild(
      h(
        "div",
        { class: "recipe-actions" },
        h("a", { class: "btn", href: "#/recipes/new" }, "new recipe"),
      ),
    );
    const slot = h("div");
    root.appendChild(slot);
    slot.appendChild(renderLoading());
    try {
      // Hide registries with no recipes (0 recipes) -- e.g. federated
      // remote bases wired as consumable overlays have no recipes to show.
      // But only when something else has recipes to show instead: on a
      // fresh node the one configured registry is legitimately empty, and
      // filtering it out rendered "no registries configured", which says
      // the node is misconfigured when it is merely new.
      const allRegs = await api("/api/v1/registries");
      const withRecipes = (allRegs || []).filter((r) => (r.recipes_total || 0) > 0);
      const regs = withRecipes.length ? withRecipes : allRegs || [];
      const names = (regs || []).map((r) => r.name);
      const want = (query && query.get("reg")) || "";
      const active = names.includes(want) ? want : "";
      const targets = active ? [active] : names;
      // A recipe.toml that will not parse comes back as a problem row
      // beside the good recipes rather than failing the registry.
      const lists = await Promise.all(
        targets.map((n) =>
          api(`/api/v1/registries/${encodeURIComponent(n)}/recipes`)
            .then((l) => ({
              recipes: ((l && l.recipes) || []).map((r) => ({ ...r, _registry: n })),
              problems: ((l && l.problems) || []).map((p) => ({ ...p, _registry: n })),
            }))
            // A registry that failed to answer is not an empty one.
            .catch((e) => ({ recipes: [], problems: [], failed: { name: n, why: String((e && e.message) || e) } })),
        ),
      );
      const recipes = lists.flatMap((l) => l.recipes);
      const problems = lists.flatMap((l) => l.problems);
      const failed = lists.map((l) => l.failed).filter(Boolean);
      clear(slot);
      if (!regs || regs.length === 0) {
        slot.appendChild(h("p", { class: "empty" }, "no registries configured"));
        return root;
      }
      const table = renderRecipesTable(active, recipes, { showRegistry: !active });
      const bar = filterBar([registryFacet(regs, active)], table, "name, version, description, license");
      if (bar) slot.appendChild(bar);
      const meta = active && regs.find((r) => r.name === active);
      if (meta) slot.appendChild(renderRegistryMeta(meta));
      if (failed.length) {
        slot.appendChild(
          h(
            "div",
            { class: "err" },
            h("p", null, `${failed.length} registr${failed.length === 1 ? "y" : "ies"} could not be read:`),
            h("ul", null, ...failed.map((f) => h("li", null, `${f.name}: ${f.why}`))),
          ),
        );
      }
      if (problems.length) slot.appendChild(renderRecipeProblems(problems, !active));
      slot.appendChild(table);
    } catch (e) {
      clear(slot);
      slot.appendChild(renderError(e));
    }
    return root;
  }

  /** Recipes whose recipe.toml would not parse, listed beside the good ones. */
  function renderRecipeProblems(problems, showRegistry) {
    return h(
      "div",
      { class: "err" },
      h("p", null, `${problems.length} recipe${problems.length === 1 ? "" : "s"} failed to parse:`),
      h(
        "ul",
        null,
        ...problems.map((p) =>
          h("li", null, `${showRegistry ? `${p._registry}/` : ""}${p.recipe}: ${p.error}`),
        ),
      ),
    );
  }

  function registryFacet(regs, active) {
    return {
      label: "registry",
      chips: regs.map((r) => ({
        text: r.name,
        count: r.recipes_total,
        active: r.name === active,
        deco: facetDeco.registry,
        href: `#/registries${r.name === active ? "" : `?reg=${encodeURIComponent(r.name)}`}`,
      })),
    };
  }

  function renderRegistryMeta(r) {
    return h(
      "p",
      { class: "registry-meta" },
      h("span", { class: "id-repo" }, r.stage_repo),
      `  ${r.recipes_total} recipes  `,
      h("span", { class: "sha" }, "sha " + (r.git_sha || "--").slice(0, 12)),
    );
  }

  // -- View: recipes (per-registry list + detail) --------------------

  async function viewRecipesList(registryName) {
    const root = h("section");
    root.appendChild(
      h(
        "h1",
        null,
        h("a", { href: "#/registries" }, "registries"),
        " / ",
        registryName,
        " / recipes",
      ),
    );
    root.appendChild(
      h(
        "div",
        { class: "recipe-actions" },
        h("a", { class: "btn", href: "#/recipes/new" }, "new recipe"),
      ),
    );
    const slot = h("div");
    root.appendChild(slot);
    slot.appendChild(renderLoading());
    try {
      // {recipes, problems}: the bare list this once took is long gone.
      const l = await api(
        `/api/v1/registries/${encodeURIComponent(registryName)}/recipes`,
      );
      clear(slot);
      const problems = (l && l.problems) || [];
      if (problems.length) slot.appendChild(renderRecipeProblems(problems, false));
      slot.append(...filterPanel(renderRecipesTable(registryName, (l && l.recipes) || []), "name, version, description, license"));
    } catch (e) {
      clear(slot);
      slot.appendChild(renderError(e));
    }
    return root;
  }

  function renderRecipesTable(registryName, recipes, opts) {
    const showRegistry = !!(opts && opts.showRegistry);
    if (!recipes || recipes.length === 0) {
      return h("p", { class: "empty" }, "no recipes in this registry");
    }
    return h(
      "table",
      { class: "recipes" },
      h(
        "thead",
        null,
        h(
          "tr",
          null,
          h("th", null, "name"),
          h("th", null, "version"),
          h("th", null, "release"),
          showRegistry ? h("th", null, "registry") : null,
          h("th", null, "license"),
          h("th", null, "build deps"),
          h("th", null, "patches"),
          h("th", null, "description"),
        ),
      ),
      h(
        "tbody",
        null,
        recipes.map((r) => {
          const reg = r._registry || registryName;
          return h(
            "tr",
            null,
            h(
              "td",
              null,
              h(
                "a",
                {
                  class: "id-recipe",
                  href: `#/registries/${encodeURIComponent(reg)}/recipes/${encodeURIComponent(r.name)}`,
                },
                r.name,
              ),
            ),
            h("td", null, r.version || "--"),
            h("td", null, r.release != null ? String(r.release) : "--"),
            showRegistry
              ? h("td", null, h("span", { class: "id-registry" }, reg))
              : null,
            h("td", null, r.license_hint || ""),
            h("td", null, String(r.build_deps_count || 0)),
            h("td", null, r.has_patches ? "yes" : ""),
            h("td", { class: "desc", title: r.description || "" }, r.description || ""),
          );
        }),
      ),
    );
  }

  async function viewRecipeDetail(registryName, recipeName) {
    const root = h("section");
    root.appendChild(
      h(
        "h1",
        null,
        h("a", { href: "#/registries" }, "registries"),
        " / ",
        h(
          "a",
          { href: `#/registries/${encodeURIComponent(registryName)}/recipes` },
          registryName,
        ),
        " / ",
        recipeName,
      ),
    );
    root.appendChild(
      h(
        "div",
        { class: "recipe-actions" },
        h(
          "a",
          {
            class: "btn",
            href: `#/registries/${encodeURIComponent(registryName)}/recipes/${encodeURIComponent(recipeName)}/edit`,
          },
          "edit",
        ),
        h(
          "button",
          {
            class: "btn",
            type: "button",
            onclick: async () => {
              const closure = await pickClosure(registryName, recipeName);
              if (!closure) return;
              location.hash = `#/registries/${encodeURIComponent(registryName)}/recipes/${encodeURIComponent(recipeName)}/edit?closure=${encodeURIComponent(closure)}`;
            },
          },
          "edit in closure...",
        ),
        h("a", { class: "btn", href: `#/cve/packages/${encodeURIComponent(recipeName)}`, title: "CVE coverage and identities of this package" }, "CVE identities"),
      ),
    );
    const slot = h("div");
    root.appendChild(slot);
    slot.appendChild(renderLoading());
    try {
      const d = await api(
        `/api/v1/registries/${encodeURIComponent(registryName)}/recipes/${encodeURIComponent(recipeName)}`,
      );
      clear(slot);
      slot.appendChild(renderRecipeDetail(d, registryName));
    } catch (e) {
      clear(slot);
      slot.appendChild(renderError(e));
    }
    return root;
  }

  // The stage repos that realize a registry, primary first, as
  // [{registry, repo}] with repo named as /local/repos and ?repo= name
  // it. The topology knows a repo by its root, /local/repos by its
  // metadata dir; the two meet there.
  async function registryRepos() {
    const [layout, repos] = await Promise.all([
      api("/api/v1/layout").catch(() => null),
      fetchRepos(),
    ]);
    if (!layout || !repos.ok) return [];
    const byMeta = new Map((repos.data.repos || []).map((r) => [r.metadata_dir, r.name]));
    return (layout.repos || [])
      .filter((r) => r.realizes && byMeta.has(`${r.root}/metadata`))
      .sort((a, b) => Number(!!b.primary) - Number(!!a.primary))
      .map((r) => ({ registry: r.realizes, repo: byMeta.get(`${r.root}/metadata`) }));
  }

  // A table cell filled in once `promise` yields a node, or "--".
  function laterCell(promise) {
    const el = h("span", { class: "fg-mute" }, "...");
    promise
      .then((node) => el.replaceWith(node || h("span", { class: "fg-mute" }, "--")))
      .catch(() => el.replaceWith(h("span", { class: "fg-mute" }, "--")));
    return el;
  }

  function renderRecipeDetail(d, registryName) {
    const wrap = h("div", { class: "recipe-detail" });
    const nvr = `${d.name}-${d.version}-${d.release}`;
    const pkgLink = registryRepos().then((pairs) => {
      const hit = pairs.find((p) => p.registry === registryName);
      return h(
        "a",
        { class: "id-package", href: nvrHref(d.name, d.version, d.release, hit && hit.repo) },
        hit ? `${nvr} (${hit.repo})` : nvr,
      );
    });
    wrap.appendChild(
      h(
        "table",
        { class: "meta" },
        h(
          "tbody",
          null,
          metaRow("name", d.name),
          metaRow("version", d.version),
          metaRow("release", String(d.release)),
          metaRow("package", laterCell(pkgLink)),
          metaRow("patches", d.patches.length ? d.patches.join(", ") : "--"),
        ),
      ),
    );
    wrap.appendChild(h("h2", null, "recipe.toml"));
    wrap.appendChild(h("pre", { class: "toml" }, d.recipe_toml));
    if (d.files && d.files.length) {
      wrap.appendChild(h("h2", null, "files"));
      for (const f of d.files) {
        wrap.appendChild(recipeFileDetails(f, f.name.startsWith("patches/")));
      }
    }
    return wrap;
  }

  // One recipe-tree file as a <details>: name and size, then its text
  // or the server's note on why it is not shown.
  function recipeFileDetails(f, open) {
    return h(
      "details",
      { class: "recipe-file", open },
      h(
        "summary",
        null,
        h("span", { class: "recipe-file-name" }, f.name),
        " ",
        h("span", { class: "recipe-file-size" }, `(${f.bytes} B)`),
      ),
      f.text != null
        ? h("pre", { class: "toml" }, f.text)
        : h("p", { class: "note" }, f.note || "not shown"),
    );
  }

  // -- Recipe editor (CodeMirror via static/editor.js) ----------------
  // The editor bundle is lazy-loaded only on the edit route so CodeMirror
  // stays off the main page weight. It attaches window.RecipeEditor.
  let editorScriptPromise = null;
  function loadEditorScript() {
    if (window.RecipeEditor) return Promise.resolve();
    if (editorScriptPromise) return editorScriptPromise;
    editorScriptPromise = new Promise((resolve, reject) => {
      const s = document.createElement("script");
      s.src = "/editor.js";
      s.onload = () => resolve();
      s.onerror = () => {
        editorScriptPromise = null;
        reject(new Error("failed to load /editor.js"));
      };
      document.head.appendChild(s);
    });
    return editorScriptPromise;
  }

  // The recipe.toml section/key catalog, derived from autobuilder-core's
  // parser structs and served as a static asset (no token needed). Fetched
  // and parsed once, then handed to every editor mount for the glossary
  // panel and schema-fed hover.
  let recipeSchemaPromise = null;
  function loadRecipeSchema() {
    if (recipeSchemaPromise) return recipeSchemaPromise;
    recipeSchemaPromise = fetch("/recipe-schema.json")
      .then((r) => {
        if (!r.ok) throw new Error(`recipe-schema.json: ${r.status}`);
        return r.json();
      })
      .then(parseRecipeSchema)
      .catch((e) => {
        recipeSchemaPromise = null;
        // The glossary is an enhancement; the editor still works without it.
        console.warn("recipe schema unavailable:", e);
        return [];
      });
    return recipeSchemaPromise;
  }

  // One JSON Schema property -> a short human type label.
  function schemaTypeLabel(prop) {
    if (prop.allOf || (prop.additionalProperties && !prop.type)) return "table";
    let t = prop.type;
    if (Array.isArray(t)) t = t.filter((x) => x !== "null")[0] || "any";
    if (t === "array") {
      const it = prop.items || {};
      const inner = it.$ref ? "table" : it.type || "";
      return inner ? `${inner}[]` : "array";
    }
    if (t === "integer") return "int";
    return t || "any";
  }

  // Flatten the draft-07 recipe schema into [{name, array, map, required,
  // doc, keys:[{name,type,required,doc}]}], in recipe.toml's spec order.
  function parseRecipeSchema(schema) {
    const defs = schema.definitions || {};
    const props = schema.properties || {};
    const reqTop = new Set(schema.required || []);
    const deref = (ref) => defs[String(ref).replace("#/definitions/", "")];
    const sections = [];
    for (const name of Object.keys(props)) {
      const p = props[name];
      let def = null;
      let array = false;
      let map = false;
      if (p.items && p.items.$ref) {
        array = true;
        def = deref(p.items.$ref);
      } else if (p.allOf && p.allOf[0] && p.allOf[0].$ref) {
        def = deref(p.allOf[0].$ref);
      } else if (p.additionalProperties) {
        map = true;
      }
      const keys = [];
      if (def && def.properties) {
        const reqK = new Set(def.required || []);
        for (const kn of Object.keys(def.properties)) {
          const kp = def.properties[kn];
          keys.push({
            name: kn,
            type: schemaTypeLabel(kp),
            required: reqK.has(kn),
            doc: kp.description || "",
          });
        }
      }
      sections.push({
        name,
        array,
        map,
        required: reqTop.has(name),
        doc: p.description || "",
        keys,
      });
    }
    const order = [
      "recipe", "source", "patch", "build_deps", "deps",
      "probes", "probe_args", "build", "check", "classify", "env", "package",
    ];
    sections.sort((a, b) => order.indexOf(a.name) - order.indexOf(b.name));
    return sections;
  }

  // Section headers present in the document (e.g. {"recipe","source"}).
  function presentSections(doc) {
    const out = new Set();
    for (const line of doc.split("\n")) {
      const m = line.match(/^\s*\[\[?([a-z_]+)/);
      if (m) out.add(m[1]);
    }
    return out;
  }

  // Key names set under any block of the named section. Loose for
  // repeated `[[source]]` blocks (present in at least one), which is what
  // the "missing a key" hint wants.
  function presentKeys(doc, section) {
    const out = new Set();
    let inSection = false;
    for (const line of doc.split("\n")) {
      const hm = line.match(/^\s*\[\[?([a-z_]+)/);
      if (hm) {
        inSection = hm[1] === section;
        continue;
      }
      if (!inSection) continue;
      const km = line.match(/^\s*([a-z_]+)\s*=/);
      if (km) out.add(km[1]);
    }
    return out;
  }

  // Paint the context glossary: the section the cursor is in (its keys with
  // type / required / present markers, click to insert), plus the full
  // section list. `onKey`/`onSection` insert at the cursor.
  function renderGlossary(panel, sections, section, doc, onKey, onSection) {
    clear(panel);
    if (!sections.length) return;

    const cur = section && sections.find((s) => s.name === section);
    const keyBox = h("div", { class: "glossary-keys" });
    if (cur) {
      const have = presentKeys(doc, cur.name);
      const label = cur.array ? `[[${cur.name}]]` : `[${cur.name}]`;
      keyBox.appendChild(h("div", { class: "glossary-section-head" }, label));
      if (cur.doc) keyBox.appendChild(h("div", { class: "glossary-doc" }, cur.doc));
      if (cur.map) {
        keyBox.appendChild(
          h("div", { class: "glossary-doc" }, "Free-form keys (see hover on existing entries)."),
        );
      }
      for (const k of cur.keys) {
        const present = have.has(k.name);
        const row = h(
          "button",
          {
            class:
              "glossary-key" +
              (present ? " present" : "") +
              (k.required ? " required" : ""),
            title: k.doc + (present ? " (already set)" : ""),
            onclick: () => onKey(k.name),
          },
          h("span", { class: "glossary-key-name" }, k.name),
          h("span", { class: "glossary-key-type" }, k.type),
          k.required ? h("span", { class: "glossary-key-req" }, "required") : null,
          present ? h("span", { class: "glossary-key-set" }, "set") : null,
        );
        keyBox.appendChild(row);
      }
    } else {
      keyBox.appendChild(
        h("div", { class: "glossary-doc" }, "Place the cursor in a section to see its keys."),
      );
    }
    panel.appendChild(keyBox);

    const have = presentSections(doc);
    const list = h("div", { class: "glossary-sections" });
    list.appendChild(h("div", { class: "glossary-section-head" }, "sections"));
    for (const s of sections) {
      const present = have.has(s.name);
      list.appendChild(
        h(
          "button",
          {
            class:
              "glossary-sec" +
              (s.name === section ? " active" : "") +
              (present ? " present" : "") +
              (s.required ? " required" : ""),
            title: s.doc,
            onclick: () => onSection(s),
          },
          s.array ? `[[${s.name}]]` : `[${s.name}]`,
        ),
      );
    }
    panel.appendChild(list);
  }

  // Mount the CodeMirror editor into `host` and wire its actions
  // (format / save / build & preview) into `actions`. Shared by the
  // canonical-edit and candidate-edit views. `session` carries the
  // candidate the edits land in: a null closure means "create one on
  // first save via redo" (canonical edit); a preset closure means the
  // candidate already exists (new-from-URL / re-edit) and save writes
  // straight to it. `registryName` is only consulted on the redo path.
  function wireRecipeEditor(host, actions, opts) {
    const { recipeName, registryName, session, files, saveLabel } = opts;
    // When set, the first-save redo files the recipe into this named
    // closure instead of the auto-derived `web-edit-<name>` one.
    const redoClosure = opts.redoClosure || null;
    const schema = opts.schema || [];
    // Wrap the host in a split row so the context glossary panel sits to
    // the right of the editor. fileBar (host.before) lands inside the
    // editor column, above the editor.
    const glossary = h("aside", { class: "editor-glossary" });
    // The title sits in the column above the box (level with the editor's
    // tab strip), not inside the box, so the bordered box top lines up with
    // the editor host.
    const glossaryCol = h(
      "div",
      { class: "editor-glossary-col" },
      h("div", { class: "glossary-title" }, "recipe glossary"),
      glossary,
    );
    const split = h("div", { class: "editor-split" });
    const editorCol = h("div", { class: "editor-col" });
    host.replaceWith(split);
    editorCol.appendChild(host);
    split.appendChild(editorCol);
    split.appendChild(glossaryCol);
    // The full editable file set (recipe.toml + patch blobs + any other
    // text files), held in memory; recipe.toml is always present.
    const model = (files || [])
      .filter((f) => f.text != null)
      .map((f) => ({ name: f.name, text: f.text }));
    if (!model.some((f) => f.name === "recipe.toml")) {
      model.unshift({ name: "recipe.toml", text: "" });
    }
    const removed = [];
    let active = "recipe.toml";

    const fileBar = h("div", { class: "editor-filebar" });
    host.before(fileBar);

    // Sibling (non-recipe) files for the lint endpoint, live for the
    // currently-edited buffer.
    const siblingFiles = () =>
      model
        .filter((f) => f.name !== "recipe.toml")
        .map((f) => ({
          name: f.name,
          text: f.name === active ? handle.getDoc() : f.text,
        }));

    let curSection = null;
    const refreshGlossary = () => {
      if (active !== "recipe.toml") {
        clear(glossary);
        glossary.appendChild(
          h("div", { class: "glossary-doc" }, "Glossary applies to recipe.toml."),
        );
        return;
      }
      renderGlossary(
        glossary,
        schema,
        curSection,
        handle ? handle.getDoc() : "",
        (key) => handle && handle.insertAtCursor(`${key} = `),
        (sec) =>
          handle &&
          handle.insertAtCursor((sec.array ? `[[${sec.name}]]` : `[${sec.name}]`) + "\n"),
      );
    };

    // Declared before mount: mount() fires the seed onContext synchronously,
    // so the callback must read an initialized (null) handle, not a `let` in
    // its temporal dead zone.
    let handle = null;
    handle = window.RecipeEditor.mount(host, {
      doc: model.find((f) => f.name === "recipe.toml").text,
      readOnly: false,
      schema,
      onContext: (sec) => {
        curSection = sec;
        if (handle) refreshGlossary();
      },
      onChange: () => {
        if (active === "recipe.toml") refreshGlossary();
      },
      // Lint and completions apply to recipe.toml only; on a patch blob
      // the hooks return nothing.
      lint: async (text) => {
        if (active !== "recipe.toml") return [];
        const res = await apiPost("/designer/v1/recipes/lint", {
          toml: text,
          files: siblingFiles(),
        });
        return res.diagnostics || [];
      },
      complete: async (text, line, col) => {
        if (active !== "recipe.toml") return [];
        const res = await apiPost("/designer/v1/recipes/complete", {
          toml: text,
          line,
          col,
        });
        return res.items || [];
      },
      format: async (text) => {
        const res = await apiPost("/designer/v1/recipes/format", { toml: text });
        return res.toml;
      },
    });

    const persist = () => {
      const f = model.find((x) => x.name === active);
      if (f) f.text = handle.getDoc();
    };
    const updateModeButtons = () => {
      formatBtn.disabled = active !== "recipe.toml";
      deleteBtn.disabled = active === "recipe.toml";
    };
    const switchTo = (name) => {
      persist();
      active = name;
      const f = model.find((x) => x.name === name);
      handle.setMode(name === "recipe.toml" ? "recipe" : "text");
      handle.setDoc(f ? f.text : "");
      curSection = name === "recipe.toml" ? handle.currentSection() : null;
      renderFileBar();
      updateModeButtons();
      refreshGlossary();
    };
    const renderFileBar = () => {
      clear(fileBar);
      for (const f of model) {
        fileBar.appendChild(
          h(
            "button",
            {
              class: "editor-filetab" + (f.name === active ? " active" : ""),
              onclick: () => switchTo(f.name),
            },
            f.name,
          ),
        );
      }
      fileBar.appendChild(
        h(
          "button",
          {
            class: "editor-fileadd",
            title: "add a patch blob",
            onclick: async () => {
              const v = await modalForm({
                title: "new patch file",
                submitLabel: "create",
                fields: [{ key: "name", label: "filename", required: true }],
              });
              if (!v) return;
              let name = v.name.trim();
              if (!name) return;
              if (!name.startsWith("patches/")) name = "patches/" + name;
              if (model.some((f) => f.name === name)) {
                await modalInfo("exists", `${name} already exists`);
                return;
              }
              const ri = removed.indexOf(name);
              if (ri >= 0) removed.splice(ri, 1);
              model.push({ name, text: "" });
              switchTo(name);
            },
          },
          "+ patch",
        ),
      );
    };
    renderFileBar();
    curSection = handle.currentSection();
    refreshGlossary();

    const status = h("span", { class: "editor-status" });
    const formatBtn = h(
      "button",
      {
        class: "act",
        onclick: async (ev) => {
          if (active !== "recipe.toml") return;
          const btn = ev.currentTarget;
          btn.disabled = true;
          try {
            const res = await apiPost("/designer/v1/recipes/format", {
              toml: handle.getDoc(),
            });
            handle.setDoc(res.toml);
          } catch (e) {
            await modalInfo("format failed", String((e && e.message) || e));
          }
          btn.disabled = false;
        },
      },
      "format",
    );
    const deleteBtn = h(
      "button",
      {
        class: "act no",
        onclick: async () => {
          if (active === "recipe.toml") return;
          const name = active;
          const go = await modalConfirm({
            title: `delete ${name}?`,
            message: "Removed from the candidate on the next save.",
            confirmLabel: "delete",
            danger: true,
          });
          if (!go) return;
          if (!removed.includes(name)) removed.push(name);
          const idx = model.findIndex((f) => f.name === name);
          if (idx >= 0) model.splice(idx, 1);
          switchTo("recipe.toml");
        },
      },
      "delete file",
    );
    const buildBtn = h(
      "button",
      {
        class: "act ok",
        onclick: async (ev) => {
          const btn = ev.currentTarget;
          btn.disabled = true;
          try {
            // Reopen the target (resolves a block / returns it to the
            // queue) so an edited candidate rebuilds, then make sure the
            // closure is active. A plain resume 409s on an already-active
            // closure -- tolerate that.
            await apiPost(
              `/designer/v1/targets/${encodeURIComponent(session.targetId)}/retry`,
              {},
            );
            try {
              await apiPost(
                `/designer/v1/closures/${encodeURIComponent(session.closure)}/resume`,
                {},
              );
            } catch (e) {
              if (!String((e && e.message) || e).startsWith("409")) throw e;
            }
            window.location.hash = `#/designer/targets/${encodeURIComponent(session.targetId)}`;
          } catch (e) {
            await modalInfo("build failed to start", String((e && e.message) || e));
            btn.disabled = false;
          }
        },
      },
      "build & preview",
    );
    // Canonical edit has no candidate until the first save; a preset
    // session (candidate edit) can build immediately.
    buildBtn.disabled = !session.closure;
    const saveBtn = h(
      "button",
      {
        class: "act",
        onclick: async (ev) => {
          const btn = ev.currentTarget;
          btn.disabled = true;
          let created = false;
          try {
            persist();
            if (!session.closure) {
              const r = await apiPost("/designer/v1/recipes/redo", {
                name: recipeName,
                registry: registryName,
                ...(redoClosure ? { closure: redoClosure } : {}),
              });
              session.closure = r.closure;
              session.targetId = r.target_id;
              created = true;
            }
            await apiPost(
              `/designer/v1/candidates/${encodeURIComponent(session.closure)}/${encodeURIComponent(recipeName)}/save`,
              {
                files: model.map((f) => ({ name: f.name, text: f.text })),
                remove: removed.slice(),
              },
            );
            removed.length = 0;
            clear(status);
            status.appendChild(
              document.createTextNode(`saved to candidate in ${session.closure}`),
            );
            buildBtn.disabled = false;
          } catch (e) {
            // The redo already filed a clone of the unedited recipe into
            // the closure, which may build and propose it; say so.
            const why = String((e && e.message) || e);
            if (created) {
              clear(status);
              status.appendChild(
                document.createTextNode(`candidate created in ${session.closure}, edits not saved`),
              );
              await modalInfo(
                "save failed",
                `A candidate was created in ${session.closure} from the unedited recipe, but the edits were not saved to it: ${why}`,
              );
            } else {
              await modalInfo("save failed", why);
            }
          }
          btn.disabled = false;
        },
      },
      saveLabel,
    );
    actions.appendChild(formatBtn);
    actions.appendChild(deleteBtn);
    actions.appendChild(saveBtn);
    actions.appendChild(buildBtn);
    actions.appendChild(status);
    updateModeButtons();
  }

  // Closure picker for "edit in closure...". Resolves to a chosen closure
  // name -- an existing repo-correct one, or a new name typed by the
  // operator -- or null on cancel. Repo-correct = the closure's registry
  // matches the recipe's registry, or is unscoped (the first-save redo
  // scopes an unscoped closure to this registry). Reaped and terminal
  // (completed/abandoned) closures are excluded; redo cannot reopen them.
  async function pickClosure(registryName, recipeName) {
    const res = await fetchDesigner();
    const editable = ((res.ok && res.data && res.data.closures) || [])
      .filter((c) => !c.reaped_at)
      .filter((c) => c.state === "active" || c.state === "paused")
      .filter((c) => c.registry == null || c.registry === registryName)
      .sort((a, b) => {
        const rank = (c) => (c.registry === registryName ? 0 : 1);
        return rank(a) - rank(b) || a.name.localeCompare(b.name);
      });
    return new Promise((resolve) => {
      const shell = dialogShell(`edit ${recipeName} in closure`, () => resolve(null));
      const input = h("input", {
        type: "text",
        class: "mono",
        placeholder: `web-edit-${recipeName}`,
        onkeydown: (ev) => {
          if (ev.key === "Enter") {
            ev.preventDefault();
            submitNew();
          }
        },
      });
      const submitNew = () => {
        const name = input.value.trim();
        if (!name) {
          input.classList.add("invalid");
          input.focus();
          return;
        }
        if (shell.finish()) resolve(name);
      };
      const choose = (name) => {
        if (shell.finish()) resolve(name);
      };
      const newWrap = h("div", { class: "modal-field" });
      newWrap.appendChild(h("label", null, "new closure"));
      newWrap.appendChild(input);
      newWrap.appendChild(
        h(
          "div",
          { class: "modal-foot" },
          h(
            "button",
            { class: "act ok", type: "button", onclick: submitNew },
            "create & edit",
          ),
        ),
      );
      shell.body.appendChild(newWrap);
      shell.body.appendChild(
        h("label", { class: "picker-label" }, "or edit in an existing closure"),
      );
      if (!res.ok) {
        shell.body.appendChild(
          h("p", { class: "modal-msg" }, `closures unavailable: ${res.reason || "read failed"}`),
        );
      } else if (!editable.length) {
        shell.body.appendChild(
          h("p", { class: "modal-msg" }, "no repo-correct closures yet"),
        );
      } else {
        const list = h("div", { class: "closure-picker-list" });
        for (const c of editable) {
          list.appendChild(
            h(
              "button",
              {
                class: "closure-picker-row",
                type: "button",
                onclick: () => choose(c.name),
              },
              h("span", { class: "closure-picker-name mono" }, c.name),
              h("span", { class: stateClass(c.state) }, c.state),
              c.registry
                ? h("span", { class: "id-registry" }, c.registry)
                : h("span", { class: "picker-unscoped" }, "unscoped"),
              h(
                "span",
                { class: "closure-picker-count" },
                `${(c.target_counts && c.target_counts.total) || 0} targets`,
              ),
            ),
          );
        }
        shell.body.appendChild(list);
      }
      shell.body.appendChild(
        h(
          "div",
          { class: "modal-foot" },
          h("button", { class: "act", type: "button", onclick: shell.dismiss }, "cancel"),
        ),
      );
      input.focus();
    });
  }

  async function viewRecipeEditor(registryName, recipeName, presetClosure) {
    const root = h("section", { class: "recipe-editor" });
    root.appendChild(
      h(
        "h1",
        null,
        h("a", { href: "#/registries" }, "registries"),
        " / ",
        h(
          "a",
          { href: `#/registries/${encodeURIComponent(registryName)}/recipes` },
          registryName,
        ),
        " / ",
        h(
          "a",
          {
            href: `#/registries/${encodeURIComponent(registryName)}/recipes/${encodeURIComponent(recipeName)}`,
          },
          recipeName,
        ),
        " / ",
        "edit",
      ),
    );
    const actions = h("div", { class: "recipe-actions" });
    root.appendChild(actions);
    if (presetClosure) root.appendChild(h("p", { class: "note" }, `saves into closure ${presetClosure}`));
    const host = h("div", { class: "editor-host" });
    root.appendChild(host);
    host.appendChild(renderLoading());
    try {
      const [d, , schema] = await Promise.all([
        api(
          `/api/v1/registries/${encodeURIComponent(registryName)}/recipes/${encodeURIComponent(recipeName)}`,
        ),
        loadEditorScript(),
        loadRecipeSchema(),
      ]);
      clear(host);
      // The full editable set: recipe.toml plus its patch series / other
      // text blobs (the detail API returns them alongside recipe_toml).
      const files = [
        { name: "recipe.toml", text: d.recipe_toml || "" },
        ...(d.files || [])
          .filter((f) => f.text != null)
          .map((f) => ({ name: f.name, text: f.text })),
      ];
      wireRecipeEditor(host, actions, {
        recipeName,
        registryName,
        session: { closure: null, targetId: null },
        redoClosure: presetClosure || null,
        files,
        saveLabel: "save as candidate",
        schema,
      });
    } catch (e) {
      clear(host);
      host.appendChild(renderError(e));
    }
    return root;
  }

  // Edit an existing candidate (e.g. one just seeded from a URL). The
  // candidate already exists, so save writes straight to it -- no redo.
  async function viewCandidateEditor(closureName, recipeName) {
    const root = h("section", { class: "recipe-editor" });
    root.appendChild(
      h(
        "h1",
        null,
        h("a", { href: "#/closures" }, "closures"),
        " / ",
        closureName,
        " / ",
        recipeName,
        " / ",
        "edit",
      ),
    );
    const actions = h("div", { class: "recipe-actions" });
    root.appendChild(actions);
    const host = h("div", { class: "editor-host" });
    root.appendChild(host);
    host.appendChild(renderLoading());
    try {
      const [data, , schema] = await Promise.all([
        apiGet(
          `/designer/v1/candidates/${encodeURIComponent(closureName)}/${encodeURIComponent(recipeName)}/files`,
        ),
        loadEditorScript(),
        loadRecipeSchema(),
      ]);
      clear(host);
      wireRecipeEditor(host, actions, {
        recipeName,
        registryName: undefined,
        session: { closure: closureName, targetId: data.target_id },
        files: data.files || [],
        saveLabel: "save",
        schema,
      });
    } catch (e) {
      clear(host);
      host.appendChild(renderError(e));
    }
    return root;
  }

  // New-recipe ("from scratch") flow: fetch + verify an upstream
  // tarball, which the backend turns into an editable candidate; on
  // success jump straight into the candidate editor.
  async function viewRecipeNew(query) {
    const presetClosure = (query && query.get("closure")) || "";
    const root = h("section", { class: "recipe-editor" });
    root.appendChild(
      h("h1", null, h("a", { href: "#/registries" }, "registries"), " / new recipe"),
    );
    const nameI = h("input", { type: "text", placeholder: "package name" });
    const urlI = h("input", {
      type: "text",
      placeholder: "https://.../foo-1.2.3.tar.gz",
    });
    const licI = h("input", { type: "text", placeholder: "SPDX, e.g. MIT" });
    const homeI = h("input", {
      type: "text",
      placeholder: "upstream project URL (optional)",
    });
    // An explicit pin for upstreams that publish no sibling checksum at
    // all (crates.io, most GitHub tag tarballs) -- "verify: auto" has
    // nothing to find there and fails closed. Supplied hex outranks
    // auto; a gpg signature still outranks both.
    const shaI = h("input", {
      type: "text",
      placeholder: "64-hex pin (optional; needed when auto finds no checksum)",
    });
    const verI = h(
      "select",
      null,
      h("option", { value: "auto" }, "verify: auto"),
      h("option", { value: "none" }, "verify: none"),
      h("option", { value: "gpg" }, "verify: gpg signature"),
    );
    const pubkeyI = h("textarea", {
      rows: "8",
      placeholder:
        "-----BEGIN PGP PUBLIC KEY BLOCK-----\n...armored upstream signing key...",
    });
    const sigUrlI = h("input", {
      type: "text",
      placeholder: "signature URL (optional; default = <url>.sig)",
    });
    const closureI = h("input", {
      type: "text",
      placeholder: "blank = new web-new-<name>",
      list: "closure-list",
    });
    closureI.value = presetClosure;
    // Best-effort autocomplete of existing closure names.
    const closureList = h("datalist", { id: "closure-list" });
    fetchDesigner()
      .then((dz) => {
        if (dz && dz.ok) {
          for (const c of dz.data.closures || []) {
            closureList.appendChild(h("option", { value: c.name }));
          }
        }
      })
      .catch(() => {});
    const descI = h("input", {
      type: "text",
      placeholder: "one-line description (optional)",
    });
    const status = h("span", { class: "editor-status" });
    const row = (label, input) =>
      h("div", { class: "form-row" }, h("label", null, label), input);
    // GPG mode needs the armored key (and an optional sig URL); hide those
    // rows unless the operator actually picks "verify: gpg signature".
    const pubkeyRow = row("pubkey", pubkeyI);
    const sigUrlRow = row("sig url", sigUrlI);
    const syncVerifyRows = () => {
      const show = verI.value === "gpg" ? "" : "none";
      pubkeyRow.style.display = show;
      sigUrlRow.style.display = show;
    };
    verI.addEventListener("change", syncVerifyRows);
    const submit = h(
      "button",
      {
        class: "act ok",
        onclick: async (ev) => {
          const btn = ev.currentTarget;
          btn.disabled = true;
          clear(status);
          status.appendChild(document.createTextNode("fetching..."));
          try {
            const r = await apiPost("/designer/v1/recipes/seed-from-url", {
              name: nameI.value.trim(),
              url: urlI.value.trim(),
              license_hint: licI.value.trim(),
              sha256: shaI.value.trim() || undefined,
              verify: verI.value,
              pubkey: verI.value === "gpg" ? pubkeyI.value.trim() : undefined,
              sig_url:
                verI.value === "gpg"
                  ? sigUrlI.value.trim() || undefined
                  : undefined,
              closure: closureI.value.trim() || undefined,
              homepage: homeI.value.trim() || undefined,
              description: descI.value.trim() || undefined,
            });
            window.location.hash = `#/candidates/${encodeURIComponent(r.closure)}/${encodeURIComponent(r.name)}`;
          } catch (e) {
            clear(status);
            await modalInfo("submit failed", String((e && e.message) || e));
            btn.disabled = false;
          }
        },
      },
      "fetch & open",
    );
    root.appendChild(
      h(
        "div",
        { class: "recipe-new-form" },
        row("name", nameI),
        row("url", urlI),
        row("license", licI),
        row("homepage", homeI),
        row("sha256", shaI),
        row("verify", verI),
        pubkeyRow,
        sigUrlRow,
        row("closure", closureI),
        row("description", descI),
        closureList,
        h("div", { class: "recipe-actions" }, submit, status),
      ),
    );
    syncVerifyRows();
    return root;
  }

  // Top-level index of every editable candidate (a target carrying a
  // recipe_path), from /local/candidates. Each row opens the candidate
  // editor. Lets an operator find and reopen an in-flight recipe without
  // hand-typing its closure URL.
  async function viewCandidates() {
    const root = h("section");
    root.appendChild(h("h1", null, "Candidates"));
    const slot = h("div");
    root.appendChild(slot);
    slot.appendChild(renderLoading());
    try {
      const res = await localGet("/local/candidates");
      clear(slot);
      if (!res.ok) {
        slot.appendChild(h("p", { class: "empty" }, `no candidates: ${res.reason}`));
        return root;
      }
      const rows = (res.data.candidates || []).filter(
        (c) => c.state !== "promoted" && c.state !== "abandoned",
      );
      if (!rows.length) {
        slot.appendChild(h("p", { class: "empty" }, "no candidates"));
        return root;
      }
      slot.appendChild(filtered(renderCandidatesTable(rows), "target, closure, recipe, version"));
    } catch (e) {
      clear(slot);
      slot.appendChild(renderError(e));
    }
    return root;
  }

  function renderCandidatesTable(rows) {
    return h(
      "table",
      { class: "recipes" },
      h(
        "thead",
        null,
        h(
          "tr",
          null,
          h("th", null, "target"),
          h("th", null, "recipe"),
          h("th", null, "version"),
          h("th", null, "closure"),
          h("th", null, "registry"),
          h("th", null, "state"),
        ),
      ),
      h(
        "tbody",
        null,
        rows.map((c) => {
          const vr =
            c.version != null
              ? c.release != null
                ? `${c.version}-${c.release}`
                : c.version
              : "--";
          const nvr = vr === "--" ? c.name : `${c.name}-${vr}`;
          return h(
            "tr",
            null,
            h(
              "td",
              null,
              c.target_id
                ? h(
                    "a",
                    { class: "id-target", href: targetHref(c.target_id) },
                    nvr,
                  )
                : h("span", { class: "id-target" }, nvr),
            ),
            h(
              "td",
              null,
              h(
                "a",
                {
                  class: "id-recipe",
                  href: `#/candidates/${encodeURIComponent(c.closure)}/${encodeURIComponent(c.name)}`,
                },
                c.name,
              ),
            ),
            h("td", null, vr),
            h(
              "td",
              null,
              h("a", { class: "id-closure", href: closureHref(c.closure) }, c.closure),
            ),
            h(
              "td",
              null,
              h("span", { class: "id-registry" }, c.registry || "(default)"),
            ),
            c.state === "proposed"
              ? h(
                  "td",
                  null,
                  h(
                    "a",
                    {
                      class: stateClass(c.state),
                      href: `#/designer/targets/${encodeURIComponent(c.target_id)}`,
                    },
                    c.state,
                  ),
                )
              : h("td", { class: stateClass(c.state) }, c.state),
          );
        }),
      ),
    );
  }

  // -- View: catalog (dispatch-web local read) -----------------------

  async function viewCatalog() {
    const root = h("section");
    root.appendChild(h("h1", null, "Catalog"));
    const slot = h("div");
    root.appendChild(slot);
    slot.appendChild(renderLoading());
    try {
      const res = await localGet("/local/catalog");
      if (!res.ok) {
        clear(slot);
        slot.appendChild(res.status === 404
          ? h("p", { class: "empty" }, `no local catalog: ${res.reason}`)
          : h("div", { class: "err" }, `catalog validation failed: ${res.reason}`));
        return root;
      }
      const cat = res.data;
      const [blessed, layout] = await Promise.all([
        fetchBlessed(),
        api("/api/v1/layout").catch(() => null),
      ]);
      clear(slot);
      slot.appendChild(renderCatalog(cat, blessed, layout));
    } catch (e) {
      clear(slot);
      slot.appendChild(renderError(e));
    }
    return root;
  }

  // The catalog is signed once and sits still; routing moved to the live
  // topology and roots rotate past it, so every place it disagrees with the
  // layout is marked rather than shown as current.
  function renderCatalog(c, blessed, layout) {
    const wrap = h("div", { class: "catalog-detail" });
    const live = layout ? new Map(layout.repos.map((r) => [r.name, r])) : null;
    wrap.appendChild(
      h(
        "p",
        { class: "catalog-note" },
        `catalog.toml revision ${c.revision}, signed ${c.generated_at}`,
      ),
    );
    wrap.appendChild(
      h(
        "table",
        { class: "meta" },
        h(
          "tbody",
          null,
          metaRow("name", c.name),
          metaRow("schema", String(c.schema)),
          metaRow("revision", String(c.revision)),
          metaRow("generated", c.generated_at),
          metaRow("arches", (c.arches || []).join(", ")),
          metaRow(
            "owner key",
            h(
              "span",
              { class: "sha", title: c.owner_key_fingerprint },
              (c.owner_key_fingerprint || "").slice(0, 24) + "...",
            ),
          ),
          metaRow("signing farm", c.signing ? c.signing.farm_url : "--"),
        ),
      ),
    );

    wrap.appendChild(h("h2", null, "stage repos"));
    if (!c.stage_repos.length) {
      wrap.appendChild(h("p", { class: "empty" }, "(none declared)"));
    } else {
      wrap.appendChild(
        h(
          "table",
          { class: "catalog-list" },
          h(
            "thead",
            null,
            h(
              "tr",
              null,
              h("th", null, "name"),
              h("th", { title: "the root this catalog revision pinned; rotation has moved past it where the repo's root version is higher" }, "root at signing"),
              h("th", null, "sha256"),
              h("th", null, "keep runs"),
              h("th", null, "keep days"),
            ),
          ),
          h(
            "tbody",
            null,
            c.stage_repos.map((s) =>
              h(
                "tr",
                live && !live.has(s.name) ? { class: "repo-retired" } : null,
                h(
                  "td",
                  null,
                  h("span", { class: "id-repo" }, s.name),
                  blessed && blessed.set.has(s.name)
                    ? blessedBadge(s.name, blessed.current)
                    : null,
                  live && !live.has(s.name)
                    ? h("span", { class: "fg-mute", title: "declared here, absent from the live topology" }, " (not in topology)")
                    : null,
                ),
                h("td", null, s.tuf_root_path),
                h(
                  "td",
                  { class: "sha", title: s.tuf_root_sha256 },
                  (s.tuf_root_sha256 || "").slice(0, 12),
                ),
                h("td", null, String(s.retention_runs)),
                h("td", null, String(s.retention_days)),
              ),
            ),
          ),
        ),
      );
    }

    if (live) {
      const declared = new Set([...c.stage_repos, ...c.release_repos].map((r) => r.name));
      const extra = [...live.keys()].filter((n) => !declared.has(n));
      if (extra.length) {
        wrap.appendChild(
          h(
            "p",
            { class: "catalog-note catalog-drift" },
            `in the topology but not in this catalog revision: ${extra.join(", ")}`,
          ),
        );
      }
    }

    wrap.appendChild(h("h2", null, "release repos"));
    if (!c.release_repos.length) {
      wrap.appendChild(h("p", { class: "empty" }, "(none declared)"));
    } else {
      wrap.appendChild(
        h(
          "table",
          { class: "catalog-list" },
          h(
            "thead",
            null,
            h(
              "tr",
              null,
              h("th", null, "name"),
              h("th", null, "url"),
              h("th", null, "trust root"),
              h("th", null, "sha256"),
            ),
          ),
          h(
            "tbody",
            null,
            c.release_repos.map((r) =>
              h(
                "tr",
                null,
                h("td", null, h("span", { class: "id-repo" }, r.name)),
                h("td", null, r.url),
                h("td", null, r.tuf_root_path),
                h(
                  "td",
                  { class: "sha", title: r.tuf_root_sha256 },
                  (r.tuf_root_sha256 || "").slice(0, 12),
                ),
              ),
            ),
          ),
        ),
      );
    }

    wrap.appendChild(h("h2", null, "recipe registries"));
    if (!c.recipe_registries.length) {
      wrap.appendChild(h("p", { class: "empty" }, "(none declared)"));
    } else {
      wrap.appendChild(
        h(
          "table",
          { class: "catalog-list" },
          h(
            "thead",
            null,
            h(
              "tr",
              null,
              h("th", null, "name"),
              h("th", null, "git url"),
              h("th", null, "ref"),
              h("th", null, "shape"),
              h("th", { title: "publishes_to as signed; the topology's realizer is what routes" }, "publishes to (catalog)"),
              h("th", null, "realized by (topology)"),
              h("th", null, "stage max"),
            ),
          ),
          h(
            "tbody",
            null,
            c.recipe_registries.map((r) => {
              const realizers = layout
                ? layout.repos.filter((x) => x.realizes === r.name).map((x) => x.name)
                : null;
              const stale = realizers && !realizers.includes(r.publishes_to);
              return h(
                "tr",
                null,
                h("td", null, h("span", { class: "id-registry" }, r.name)),
                h("td", { class: "url" }, r.git_url),
                h("td", null, r.git_ref),
                h("td", null, r.shape),
                h(
                  "td",
                  stale ? { class: "fg-mute", title: "superseded by the topology" } : null,
                  h("span", { class: "id-repo" }, r.publishes_to),
                ),
                h(
                  "td",
                  null,
                  realizers === null
                    ? "--"
                    : realizers.length
                      ? realizers.join(", ")
                      : h("span", { class: "fg-mute", title: "no repo realizes this registry; builds land in their run's target repo" }, "(none)"),
                ),
                h("td", null, r.stage_max),
              );
            }),
          ),
        ),
      );
    }

    wrap.appendChild(h("h2", null, "image registries"));
    if (!c.image_registries.length) {
      wrap.appendChild(h("p", { class: "empty" }, "(none declared)"));
    } else {
      wrap.appendChild(
        h(
          "table",
          { class: "catalog-list" },
          h(
            "thead",
            null,
            h(
              "tr",
              null,
              h("th", null, "name"),
              h("th", null, "git url"),
              h("th", null, "ref"),
              h("th", null, "shape"),
              h("th", null, "consumes"),
            ),
          ),
          h(
            "tbody",
            null,
            c.image_registries.map((r) =>
              h(
                "tr",
                null,
                h("td", null, h("span", { class: "id-registry" }, r.name)),
                h("td", { class: "url" }, r.git_url),
                h("td", null, r.git_ref),
                h("td", null, r.shape),
                h("td", null, r.consumes),
              ),
            ),
          ),
        ),
      );
    }

    wrap.appendChild(h("h2", null, "source"));
    wrap.appendChild(
      h(
        "table",
        { class: "meta" },
        h(
          "tbody",
          null,
          metaRow("catalog root", c.source.catalog_root),
          metaRow("owner key path", c.source.owner_key_path),
          metaRow("expected schema", String(c.source.expected_schema)),
        ),
      ),
    );

    return wrap;
  }

  // -- View: stages (bootstrap stage chain, local read) --------------

  // Top-level "is the distro self-hosting" view. The fixed-point
  // banner is the headline; the chain below shows stage0 -> stage1 ->
  // ... with the buildroot edge each stage was built against. Each
  // stage row links to its repo (#/repos/<name>) for the per-stage
  // run history, and -- conceptually -- to #/convergence for the
  // recipe-level DAG progress within that build.
  const FEDERATION_POLL_MS = 3000;
  async function viewFederation() {
    const root = h("section");
    root.appendChild(h("h1", null, "Federation"));
    const slot = h("div");
    root.appendChild(slot);
    slot.appendChild(renderLoading());
    try {
      const res = await localGet("/local/federation");
      if (!res.ok) {
        clear(slot);
        slot.appendChild(h("div", { class: "err" }, `federation failed: ${res.reason}`));
        return root;
      }
      const data = res.data;
      clear(slot);
      slot.appendChild(renderFederation(data));
      // Follow a running sync until it finishes; the next navigation
      // clears the timer.
      if ((data.bases || []).some((b) => b.syncing)) {
        trackTimer(
          setTimeout(async () => {
            if (!root.isConnected) return;
            const next = await viewFederation();
            if (root.isConnected) root.replaceWith(next);
          }, FEDERATION_POLL_MS),
          root,
        );
      }
    } catch (e) {
      clear(slot);
      slot.appendChild(renderError(e));
    }
    return root;
  }

  function renderFederation(v) {
    const wrap = h("div");
    if (!v.bases || !v.bases.length) {
      wrap.appendChild(
        h(
          "p",
          { class: "empty" },
          "no federated bases consumed (no upstream views under state/upstream/)",
        ),
      );
      return wrap;
    }
    wrap.appendChild(
      h(
        "table",
        { class: "catalog-list" },
        h(
          "thead",
          null,
          h(
            "tr",
            null,
            h("th", null, "base"),
            h("th", null, "upstream"),
            h("th", null, "trust root"),
            h("th", null, "version"),
            h("th", null, "packages"),
            h("th", null, "synced"),
            h("th", null, "consumed by"),
          ),
        ),
        h(
          "tbody",
          null,
          v.bases.map((b) =>
            h(
              "tr",
              null,
              h("td", null, b.name),
              h(
                "td",
                null,
                safeUrl(b.url)
                  ? h("a", { class: "id-repo", href: safeUrl(b.url) }, b.url)
                  : b.url
                    ? h("span", { class: "id-repo" }, b.url)
                    : h("span", { class: "muted" }, "-"),
              ),
              h(
                "td",
                { title: b.trust_root_sha256 || "" },
                b.trust_root_sha256 ? b.trust_root_sha256.slice(0, 12) : "-",
              ),
              h("td", null, b.timestamp_version ? `v${b.timestamp_version}` : "-"),
              h("td", { class: "num" }, String(b.packages)),
              h(
                "td",
                { title: b.blocked || "" },
                b.syncing
                  ? h(
                      "span",
                      { class: "federation-syncing" },
                      `syncing ${b.syncing.done}/${b.syncing.total} manifests`,
                    )
                  : b.synced
                    ? b.synced_at || "yes"
                    : h("span", { class: "empty" }, "not synced"),
              ),
              h(
                "td",
                null,
                b.consumers && b.consumers.length
                  ? b.consumers.map((c) =>
                      h(
                        "div",
                        null,
                        h("span", { class: "id-recipe" }, c.role),
                        " -> ",
                        h("span", { class: repoIdClass(c.floored_by) }, c.floored_by),
                      ),
                    )
                  : h(
                      "span",
                      { class: "empty" },
                      b.default_buildroot ? "default floor (idle)" : "not consumed",
                    ),
              ),
            ),
          ),
        ),
      ),
    );
    const c = v.cache || { blobs: 0, bytes: 0 };
    wrap.appendChild(
      h(
        "p",
        { class: "muted" },
        `cache: ${c.blobs} blob(s), ${fmtBytes(c.bytes)} (views hardlink into it -- counted once)`,
      ),
    );
    return wrap;
  }

  // -- Blessed native bases -----------------------------------------
  //
  // A wave blesses the round its triple-double holds at, and that round
  // number varies (gens 1 and 2 converged at .5, gen 3 at .4), so the
  // blessed set cannot be derived from a name pattern here -- the
  // dispatcher-side record is the only truth. Never fatal: a tree with
  // nothing blessed just gets no badges.
  async function fetchBlessed() {
    const res = await localGet("/local/blessed");
    const d = (res.ok && res.data) || {};
    return { set: new Set(d.blessed || []), current: d.current || null };
  }

  // The deployment's canonical directories, from the compiled-in layout
  // (docs/design/deployment-layout.md) rather than guessed from what happens
  // to be on disk. Absent on an instance launched without a data-dir, which
  // costs a create form one suggestion and nothing else.
  async function fetchPaths() {
    const res = await localGet("/local/paths");
    return (res.ok && res.data) || {};
  }

  // The badge every tab uses, so "blessed" reads identically in the
  // stage chain, the catalog and the graph.
  // On disk, gone from the daemon's topology.toml. A converged wave's
  // intermediates leave the layout and keep their trees until someone
  // reaps them -- rendering them like live repos reads as "the daemon
  // still builds these".
  function retiredBadge() {
    return h(
      "span",
      {
        class: "retired-badge",
        title:
          "on disk but not declared in topology.toml -- the daemon no " +
          "longer builds this repo; its tree has not been reaped",
      },
      "retired",
    );
  }

  function blessedBadge(name, current) {
    return h(
      "span",
      {
        class: "blessed-badge" + (name === current ? " blessed-current" : ""),
        title:
          name === current
            ? "blessed native base: the converged tip the distro floors on now"
            : "blessed native base of an earlier generation -- a permanent floor",
      },
      name === current ? "blessed" : "blessed (past)",
    );
  }

  // -- Compositions and images ---------------------------------------
  //
  // Two TLDs, one pair, and they read from opposite sides on purpose.
  //
  // Compositions come from the daemon (/api/v1/compositions): a
  // descriptor's drift state depends on what the repos currently hold, so
  // no file can answer it. Images come from dispatch-web's own store read
  // (/local/images): a published build is files, and its manifest already
  // says everything there is to say about it.
  //
  // Same split as registries (daemon) against packages (local).
  // See docs/design/images.md and docs/design/image-store.md.

  function fetchImages() {
    return localData("/local/images");
  }

  // What the sweep would do with this composition right now. The wording
  // is the operator's answer to "why has this not rebuilt", so it says the
  // reason and, when a build is coming, how soon.
  // Classes are scoped (`cstate-*`) rather than the global .ok/.err: the
  // plain .err rule is a boxed alert, too loud for a table cell -- the same
  // reason table.set-members has its own inline .unbuilt.
  const DRIFT_LABEL = {
    "never-built": ["cstate-drift", "never built -- queued"],
    "descriptor-changed": ["cstate-drift", "descriptor changed -- queued"],
    "closure-changed": ["cstate-drift", "packages changed -- queued"],
    "up-to-date": ["cstate-ok", "up to date"],
    suppressed: ["cstate-bad", "failing -- auto-retry stopped"],
    unresolvable: ["cstate-bad", "unresolvable"],
  };

  // `running` is the compose job in flight for this composition, if any.
  function driftLabel(c, running) {
    if (c.error) return h("span", { class: "cstate-bad", title: c.error }, "! broken");
    if (running) {
      const since = running.started_at || running.created_at;
      return h(
        "a",
        { class: "cstate-drift", href: `#/jobs/${encodeURIComponent(running.id)}` },
        running.state === "running" ? `building, ${fmtAgo(since).replace(/ ago$/, "")}` : "queued",
      );
    }
    // The sweep holds drift off after a publish and backs off after a
    // failure; either way the countdown is when the next build starts.
    // It starts on the first sweep past zero, so "due" rather than "0s".
    if (c.drift === "held-off" || c.drift === "backoff") {
      const left = c.hold_off_remaining_secs;
      const when = left ? `in ${fmtDuration(left)}` : "due";
      return c.drift === "held-off"
        ? h(
            "span",
            { class: "cstate-held", title: "drift seen; waiting out the hold-off since the last publish" },
            `rebuild ${when}`,
          )
        : h(
            "span",
            { class: "cstate-bad", title: "the last compose failed; backing off before retrying" },
            `retry ${when}`,
          );
    }
    const known = DRIFT_LABEL[c.drift];
    if (!known) {
      return h("span", { class: "muted", title: "not assessed since the dispatcher started" }, "--");
    }
    return h("span", { class: known[0] }, known[1]);
  }

  async function viewCompositions() {
    const root = h("section");
    root.appendChild(h("h1", null, "Compositions"));
    const slot = h("div");
    root.appendChild(slot);
    slot.appendChild(renderLoading());

    let data;
    let active = [];
    try {
      [data, active] = await Promise.all([
        api("/api/v1/compositions"),
        Promise.all(
          ["running", "pending"].map((st) => api(`/api/v1/jobs?state=${st}`).catch(() => [])),
        ).then((ls) => ls.flat().filter((j) => j.kind === "compose")),
      ]);
    } catch (e) {
      clear(slot);
      slot.appendChild(h("p", { class: "empty" }, `compositions unavailable: ${e.message}`));
      return root;
    }
    // A compose job's `recipe` is the composition name. Running wins over
    // pending when both exist.
    const inFlight = new Map();
    for (const j of active) {
      if (!inFlight.has(j.recipe) || j.state === "running") inFlight.set(j.recipe, j);
    }
    clear(slot);
    if (!data || !data.length) {
      slot.appendChild(
        h(
          "p",
          { class: "empty" },
          "no compositions -- add <data-dir>/compositions/<name>/composition.toml",
        ),
      );
      return root;
    }

    const rows = data.map((c) =>
      h(
        "tr",
        null,
        h(
          "td",
          null,
          h(
            "a",
            { class: "id-composition", href: `#/compositions/${encodeURIComponent(c.name)}` },
            c.name,
          ),
          // The directory name wins everywhere, so a disagreeing
          // [composition].name is cosmetic -- but it is what sends someone
          // looking for an image under the wrong name.
          c.name_matches_dir === false
            ? h(
                "span",
                {
                  class: "cstate-bad",
                  title: "[composition].name disagrees with the directory",
                },
                " !",
              )
            : null,
        ),
        h("td", null, c.type || "--"),
        h("td", { class: "muted" }, c.version || "--"),
        h("td", null, driftLabel(c, inFlight.get(c.name))),
        h(
          "td",
          { class: "muted", title: c.last_build ? c.last_build.published_at : "" },
          c.last_build ? fmtAgo(c.last_build.published_at) : "never",
        ),
        h("td", { class: "desc", title: c.description || "" }, c.description || ""),
      ),
    );

    slot.appendChild(
      h(
        "table",
        { class: "catalog-list" },
        h(
          "thead",
          null,
          h(
            "tr",
            null,
            h("th", null, "composition"),
            h("th", null, "type"),
            h("th", null, "version"),
            h("th", null, "state"),
            h("th", null, "last built"),
            h("th", null, "description"),
          ),
        ),
        h("tbody", null, ...rows),
      ),
    );
    return root;
  }

  async function viewCompositionDetail(name) {
    const root = h("section");
    root.appendChild(
      h("h1", null, h("span", { class: "id-composition" }, name)),
    );
    const slot = h("div");
    root.appendChild(slot);
    slot.appendChild(renderLoading());

    let d;
    try {
      d = await api(`/api/v1/compositions/${encodeURIComponent(name)}`);
    } catch (e) {
      clear(slot);
      slot.appendChild(h("p", { class: "empty" }, `${name}: ${e.message}`));
      return root;
    }
    clear(slot);

    // Its builds and their test results are the images page's.
    slot.appendChild(
      h(
        "p",
        null,
        h("a", { class: "id-composition", href: `#/images/${encodeURIComponent(name)}` }, "builds and tests"),
      ),
    );
    slot.appendChild(
      h(
        "table",
        { class: "meta" },
        h("tbody", null,
          metaRow("type", d.type || "--"),
          metaRow("arch", d.arch || "--"),
          metaRow("version", d.version || "--"),
          metaRow("description", d.description || "--"),
          metaRow("descriptor sha256", d.composition_sha256 || "--"),
          metaRow("state", driftLabel(d, null)),
        ),
      ),
    );

    slot.appendChild(composeActions(name));

    slot.appendChild(h("h2", null, "composition.toml"));
    slot.appendChild(h("pre", { class: "toml" }, d.composition_toml || ""));

    return root;
  }

  // The compose button for one composition and the line it reports on.
  // It ignores the hold-off by design -- that knob rate-limits the sweep,
  // and a person asking is not the sweep guessing.
  function composeActions(name) {
    const status = h("span", { class: "muted" });
    const button = h(
      "button",
      {
        onclick: async () => {
          button.disabled = true;
          clear(status);
          status.appendChild(document.createTextNode("queueing..."));
          try {
            // apiPost, not a bare fetch: it attaches the operator's pasted
            // token. Without a bearer the dispatch-web proxy injects its own
            // VIEWER token, and composing needs Operator -- so a bare fetch
            // is refused however privileged the operator actually is.
            const body = await apiPost(
              `/api/v1/compositions/${encodeURIComponent(name)}/compose`,
            );
            // Straight to the run: the interesting thing after queueing a
            // compose is its log, and that lives on the build page.
            window.location.hash = `#/builds/${encodeURIComponent(body.run_id)}`;
          } catch (e) {
            clear(status);
            const msg = String(e.message || e);
            status.appendChild(h("span", { class: "cstate-bad" }, msg));
            // Name the likely cause rather than leave "requires Operator"
            // to be read as "your token is not good enough": when none is
            // pasted, the proxy's Viewer token is what answered.
            if (/^40[13]/.test(msg) && !getDesignerToken()) {
              status.appendChild(
                h(
                  "span",
                  { class: "muted" },
                  " -- paste an Operator or Admin token in the header token box",
                ),
              );
            }
            button.disabled = false;
          }
        },
      },
      "compose now",
    );
    return h("div", { class: "compose-actions" }, button, status);
  }

  function short12(s) {
    return s ? s.slice(0, 12) : "--";
  }

  async function viewImages() {
    const root = h("section");
    root.appendChild(h("h1", null, "Images"));
    const slot = h("div");
    root.appendChild(slot);
    slot.appendChild(renderLoading());

    let data;
    try {
      data = await fetchImages();
    } catch (e) {
      clear(slot);
      slot.appendChild(
        h(
          "p",
          { class: "empty" },
          e.notConfigured ? `no image store: ${e.message}` : `images failed: ${e.message}`,
        ),
      );
      return root;
    }
    clear(slot);
    if (!data.compositions.length) {
      slot.appendChild(
        h("p", { class: "empty" }, "nothing published yet -- compose something from #/compositions"),
      );
      return root;
    }

    slot.appendChild(
      h(
        "p",
        { class: "muted" },
        `${data.totals.compositions} composition(s), ${data.totals.builds} build(s), ` +
          `${fmtBytes(data.totals.bytes)}`,
      ),
    );

    for (const c of data.compositions) {
      const testCells = new Map();
      slot.appendChild(
        h(
          "h2",
          null,
          h(
            "a",
            { class: "id-composition", href: `#/images/${encodeURIComponent(c.name)}` },
            c.name,
          ),
        ),
      );
      slot.appendChild(composeActions(c.name));
      slot.appendChild(
        imageBuildsTable(c.builds, testCells, (b) =>
          `#/images/${encodeURIComponent(c.name)}/${encodeURIComponent(b.build_id)}`,
        ),
      );
      fillImageTestCells(c.name, testCells);
    }
    return root;
  }

  // How many builds #/images/<name> lists: the dispatcher keeps test results
  // for [compose] keep_test_history builds (default 100), and the image store
  // only the newest keep_builds of them.
  const IMAGE_HISTORY = 100;

  // #/images/<name>: one composition's build history, newest first. A build
  // still in the image store links to its page and keeps its reports; one
  // retention has reaped keeps only its test headline, since its artifacts
  // went with it.
  async function viewImageHistory(name) {
    const root = h("section");
    root.appendChild(h("h1", null, h("span", { class: "id-composition" }, name)));
    root.appendChild(
      h(
        "p",
        null,
        "composition: ",
        h("a", { class: "id-composition", href: `#/compositions/${encodeURIComponent(name)}` }, name),
      ),
    );
    root.appendChild(composeActions(name));
    const slot = h("div");
    root.appendChild(slot);
    slot.appendChild(renderLoading());

    const [stored, tested] = await Promise.all([
      fetchImages().then(
        (d) => ({ builds: ((d.compositions || []).find((c) => c.name === name) || {}).builds || [] }),
        (e) => ({ builds: [], error: e }),
      ),
      api(`/api/v1/image-tests/builds?composition=${encodeURIComponent(name)}&limit=${IMAGE_HISTORY}`).then(
        (b) => ({ builds: b || [] }),
        (e) => ({ builds: [], error: e }),
      ),
    ]);
    clear(slot);
    if (stored.error) slot.appendChild(h("p", { class: "empty" }, `image store unavailable: ${stored.error.message}`));
    if (tested.error) slot.appendChild(h("p", { class: "empty" }, `test results unavailable: ${tested.error.message}`));

    const onDisk = new Map(stored.builds.map((b) => [b.build_id, b]));
    const results = new Map(tested.builds.map((b) => [b.build_id, b]));
    // Build ids are ULIDs: their order is their age.
    const ids = [...new Set([...onDisk.keys(), ...results.keys()])].sort().reverse().slice(0, IMAGE_HISTORY);
    if (!ids.length) {
      slot.appendChild(h("p", { class: "empty" }, "never composed, or nothing kept"));
      return root;
    }
    slot.appendChild(
      h(
        "p",
        { class: "muted" },
        `${ids.length} build(s), ${onDisk.size} in the image store`,
      ),
    );
    slot.appendChild(
      h(
        "table",
        { class: "catalog-list image-builds" },
        h(
          "thead",
          null,
          h("tr", null,
            h("th", null, "build"),
            h("th", null, "artifact"),
            h("th", null, "size"),
            h("th", null, "tests"),
            h("th", null, ""),
            h("th", null, "published"),
          ),
        ),
        h("tbody", null, ...ids.map((id) => imageHistoryRow(name, id, onDisk.get(id), results.get(id)))),
      ),
    );
    return filterEachTable(root, "build, artifact, flags");
  }

  function imageHistoryRow(composition, buildId, disk, tests) {
    const href = `#/images/${encodeURIComponent(composition)}/${encodeURIComponent(buildId)}`;
    let testsCell;
    if (!tests) {
      testsCell = h("td", { class: "muted" }, "untested");
    } else {
      const headline = imageTestHeadline(tests.passing, tests.reporting, [
        tests.incomplete ? `${tests.incomplete} incomplete` : null,
        tests.unverified ? `${tests.unverified} unverified` : null,
      ]);
      // A reaped build's reports went with it; its headline is all there is.
      testsCell = tests.reaped
        ? h("td", { title: "reaped: the reports went with the build" }, ...headline)
        : h(
            "td",
            null,
            h(
              "a",
              {
                href: "#",
                title: "open this build's test reports",
                onclick: (ev) => {
                  ev.preventDefault();
                  openImageTestReports(composition, buildId);
                },
              },
              headline,
            ),
          );
    }
    return h(
      "tr",
      disk ? null : { class: "muted" },
      h("td", null, disk ? h("a", { class: "id-image", href }, buildId) : h("span", { class: "id-image" }, buildId)),
      h("td", { class: "muted" }, (disk && disk.artifact) || "--"),
      h("td", { class: "num" }, disk ? fmtBytes(disk.total_bytes) : "--"),
      testsCell,
      h(
        "td",
        null,
        disk && disk.latest ? h("span", { class: "cstate-ok" }, "latest") : null,
        disk && disk.patched
          ? h("span", { class: "cstate-drift", title: "composed with a package patch" }, " patched")
          : null,
        disk && !disk.signed ? h("span", { class: "cstate-bad", title: "no image.json.sig" }, " unsigned") : null,
        disk ? null : h("span", { class: "muted", title: "retention removed it from the image store" }, "reaped"),
      ),
      disk ? whenCell(disk.finished_at) : h("td", { class: "muted" }, "--"),
    );
  }

  // One composition's builds as the /images table. `buildHref(build)` names
  // the detail page, which differs for a closure's own store; every caller
  // builds a hash route. `extra(build)`, when given, adds to the flags cell
  // (a closure image's drop button): the six-column ladder stays.
  function imageBuildsTable(builds, testCells, buildHref, extra) {
    return h(
      "table",
      { class: "catalog-list image-builds" },
      h(
        "thead",
        null,
        h("tr", null,
          h("th", null, "build"),
          h("th", null, "artifact"),
          h("th", null, "size"),
          h("th", null, "tests"),
          h("th", null, ""),
          h("th", null, "published"),
        ),
      ),
      h(
        "tbody",
        null,
        ...builds.map((b) =>
          h(
            "tr",
            b.stale ? { class: "stale" } : null,
            h("td", null, h("a", { class: "id-image", href: buildHref(b) }, b.build_id)),
            h("td", { class: "muted" }, b.artifact || "--"),
            h("td", { class: "num" }, fmtBytes(b.total_bytes)),
            imageTestCell(testCells, b.build_id),
            h(
              "td",
              null,
              b.latest ? h("span", { class: "cstate-ok" }, "latest") : null,
              // Only closure images carry `stale`: the closure store has a
              // newer build of a package this image holds.
              b.stale
                ? h(
                    "span",
                    { class: "image-stale", title: "a package in this image is no longer the closure's current build: a compose now would resolve a different set" },
                    "stale",
                  )
                : null,
              b.patched
                ? h("span", { class: "cstate-drift", title: "composed with a package patch" }, " patched")
                : null,
              // The store's write order makes an unsigned build
              // unreachable through `latest`, so one on disk means a
              // publish crashed. Say so rather than hide it.
              b.signed
                ? null
                : h("span", { class: "cstate-bad", title: "no image.json.sig" }, " unsigned"),
              extra ? extra(b) : null,
            ),
            whenCell(b.finished_at),
          ),
        ),
      ),
    );
  }

  // `fromClosure` set reads the build out of that closure's own image store
  // (docs/design/image-store.md, "Closure images").
  // `?reports` opens the build's test-reports modal over the page.
  async function viewImageDetail(composition, buildId, fromClosure, query) {
    if (!fromClosure && query && query.has("reports")) openImageTestReports(composition, buildId);
    const root = h("section");
    root.appendChild(
      h("h1", null,
        fromClosure
          ? h("span", null,
            h("a", { class: "id-closure", href: `#/closures/${encodeURIComponent(fromClosure)}` }, fromClosure),
            " / ")
          : null,
        h("span", { class: "id-composition" }, composition),
        " ",
        h("span", { class: "id-image" }, buildId),
      ),
    );
    const slot = h("div");
    root.appendChild(slot);
    slot.appendChild(renderLoading());

    const build = `${encodeURIComponent(composition)}/${encodeURIComponent(buildId)}`;
    const res = await localGet(
      fromClosure
        ? `/local/designer/closures/${encodeURIComponent(fromClosure)}/images/${build}`
        : `/local/images/${build}`,
    );
    clear(slot);
    if (!res.ok) {
      slot.appendChild(h("p", { class: "empty" }, `${composition}/${buildId}: ${res.reason}`));
      return root;
    }
    const d = res.data;
    const closureBuildStale = h("span", { class: "muted" }, "...");

    const m = d.manifest || {};
    slot.appendChild(
      h("table", { class: "meta" },
        h("tbody", null,
          metaRow("type", m.type || "--"),
          metaRow("arch", m.arch || "--"),
          metaRow("version", m.version || "--"),
          metaRow("run", m.run_id || "--"),
          metaRow("started", m.started_at || "--"),
          metaRow("finished", m.finished_at || "--"),
          metaRow("artifact", m.artifact || "--"),
          metaRow("size", fmtBytes(m.total_bytes || 0)),
          metaRow("descriptor sha256", m.composition_sha256 || "--"),
          m.patch ? metaRow("patched", "yes -- the descriptor was composed with the patch below") : null,
          // The daemon does not link the compose backends, so daemon and
          // composer can skew. This is how a skewed artifact stays
          // identifiable after the fact.
          metaRow("composed by", m.composed_by || "(unrecorded)"),
          metaRow("latest", d.latest ? "yes" : "no"),
          metaRow(
            "signature",
            d.signed ? (d.signature || "signed") : "UNSIGNED -- publish did not complete",
          ),
          fromClosure ? metaRow("stale", closureBuildStale) : null,
        ),
      ),
    );
    if (fromClosure) {
      slot.appendChild(
        h("div", { class: "recipe-actions" },
          dropImageBtn(fromClosure, composition, buildId, () => {
            window.location.hash = `#/closures/${encodeURIComponent(fromClosure)}`;
          }),
        ),
      );
      closureImageList(fromClosure).then(
        (r) => {
          const comp = (r.data.compositions || []).find((c) => c.name === composition);
          const b = comp && (comp.builds || []).find((x) => x.build_id === buildId);
          clear(closureBuildStale);
          closureBuildStale.appendChild(
            !r.flagged
              ? h("span", { class: "muted" }, "unknown -- set a designer token")
              : b && b.stale
                ? h("span", { class: "image-stale", title: "a package in this image is no longer the closure's current build: a compose now would resolve a different set" }, "yes -- the closure has moved past this image")
                : h("span", null, "no"),
          );
        },
        () => {
          clear(closureBuildStale);
          closureBuildStale.appendChild(h("span", { class: "muted" }, "unknown"));
        },
      );
    }

    if (m.patch) {
      slot.appendChild(h("h2", null, "package patch"));
      slot.appendChild(h("pre", { class: "toml" }, m.patch));
    }

    const repos = m.repos || [];
    if (repos.length) {
      slot.appendChild(h("h2", null, "repos"));
      slot.appendChild(
        h("table", { class: "catalog-list" },
          h("thead", null, h("tr", null,
            h("th", null, "repo"), h("th", null, "source"), h("th", null, "trust key"))),
          h("tbody", null,
            ...repos.map((r) =>
              h("tr", null,
                h("td", null, r.name || "--"),
                h("td", { class: "muted" }, r.url || r.path || "--"),
                h("td", { class: "muted", title: r.trust_key || r.trust_key_file || "" },
                  short12(r.trust_key) || r.trust_key_file || "--"),
              ),
            ),
          ),
        ),
      );
    }

    // Recorded in full, not fingerprinted, so a year from now "did this
    // ship the glibc with that CVE" is answerable off the artifact alone.
    const closure = (m.closure || [])
      .slice()
      .sort((a, b) => (a.name + a.subpkg).localeCompare(b.name + b.subpkg));
    slot.appendChild(h("h2", null, `closure (${closure.length})`));
    slot.appendChild(
      h("table", { class: "catalog-list" },
        h("thead", null, h("tr", null,
          h("th", null, "package"), h("th", null, "n-v-r"), h("th", null, "digest"))),
        h("tbody", null,
          ...closure.map((c) =>
            h("tr", null,
              h("td", null, `${c.name}/${c.subpkg}`),
              h("td", { class: "muted" }, `${c.version}-${c.release}`),
              h("td", { class: "muted", title: c.digest || "" }, short12(c.digest)),
            ),
          ),
        ),
      ),
    );

    const files = m.files || [];
    slot.appendChild(h("h2", null, `files (${files.length})`));
    slot.appendChild(
      h("table", { class: "catalog-list" },
        h("thead", null, h("tr", null,
          h("th", null, "path"), h("th", null, "size"), h("th", null, "sha256"))),
        h("tbody", null,
          ...files.map((f) =>
            h("tr", null,
              h("td", null, f.path),
              h("td", { class: "num" }, fmtBytes(f.size || 0)),
              h("td", { class: "muted", title: f.sha256 || "" }, short12(f.sha256)),
            ),
          ),
        ),
      ),
    );
    return filterEachTable(root, "repo, package, version", FILTER_MIN);
  }

  // -- Reproducibility (docs/design/repro-testing.md) ----------------
  // Test hosts rebuild sampled package builds from their provenance records
  // and publish to /api/v1/repro-tests. A build is keyed by its record; each
  // (host, environment) pair counts by its newest result. Everything shown
  // comes from a test host, so it goes through h() text nodes only.

  const REPRO_VERDICT_CLASS = {
    reproduced: "cstate-ok",
    diverged: "cstate-bad",
    incomplete: "cstate-bad",
    error: "cstate-drift",
  };

  function reproArtifactUrl(runId, name) {
    return `/api/v1/repro-tests/runs/${encodeURIComponent(runId)}/artifacts/${encodeURIComponent(name)}`;
  }

  function reproVerdict(v) {
    return h("span", { class: REPRO_VERDICT_CLASS[v] || "" }, v);
  }

  function reproCounts(c) {
    const parts = [];
    for (const k of ["reproduced", "diverged", "incomplete", "error"]) {
      if (c[k]) parts.push(h("span", { class: REPRO_VERDICT_CLASS[k] }, `${c[k]} ${k}`));
    }
    const out = [];
    parts.forEach((p, i) => {
      if (i) out.push(", ");
      out.push(p);
    });
    return out.length ? out : ["--"];
  }

  // The one "host / environment" every row shares, or null once two differ:
  // a column only earns its place when a second test host reports.
  function reproOnePair(rows) {
    const labels = new Set(rows.map((p) => `${p.host} / ${p.environment}`));
    return labels.size === 1 ? [...labels][0] : null;
  }

  function reproResultLink(r) {
    const title = [`${r.name} ${r.version}-${r.release}: ${r.verdict}`, ...(r.messages || [])].join("\n");
    return h(
      "a",
      {
        href: `#/packages/${encodeURIComponent(r.name)}/${encodeURIComponent(r.version)}/${r.release}`,
        class: REPRO_VERDICT_CLASS[r.verdict] || "",
        title,
      },
      `${r.name} ${r.version}-${r.release}`,
    );
  }

  // Findings are history: a fixed date reads better than "3d ago".
  function reproDate(iso) {
    return h("span", { title: `${iso} (${fmtAgo(iso)})` }, iso ? iso.slice(0, 16).replace("T", " ") : "--");
  }

  function reproBuildLink(name, version, release, label) {
    return h(
      "a",
      { href: `#/packages/${encodeURIComponent(name)}/${encodeURIComponent(version)}/${release}` },
      label || `${name} ${version}-${release}`,
    );
  }

  // The newest failing result of each pair, and its evidence, while the
  // record's results are still kept.
  function reproEvidence(history) {
    const seen = new Set();
    const out = [];
    for (const res of history) {
      const key = `${res.host} / ${res.environment}`;
      if (seen.has(key) || res.result.verdict === "reproduced") continue;
      seen.add(key);
      for (const n of res.result.artifacts || []) {
        if (out.length) out.push(" ");
        out.push(
          h(
            "a",
            {
              href: reproArtifactUrl(res.run_id, n),
              target: "_blank",
              rel: "noopener",
              title: [key, ...(res.result.messages || [])].join("\n"),
            },
            n,
          ),
        );
      }
    }
    return out.length ? out : [h("span", { class: "muted" }, "--")];
  }

  async function viewReproducibility() {
    const root = h("section");
    root.appendChild(h("h1", null, "reproducibility"));
    // Only the summary is needed to say anything; a list that fails is
    // named rather than blanking the page.
    const failedReads = [];
    const orEmpty = (label, p) =>
      p.catch((e) => {
        failedReads.push(`${label}: ${(e && e.message) || e}`);
        return [];
      });
    const [summary, findings, errored, runs] = await Promise.all([
      api("/api/v1/repro-tests/summary"),
      orEmpty("findings", api("/api/v1/repro-tests/findings?limit=100000")),
      orEmpty("errored builds", api("/api/v1/repro-tests/builds?current=true&verdict=error&limit=1000")),
      orEmpty("recent runs", api("/api/v1/repro-tests/runs?limit=1000")),
    ]);
    if (failedReads.length) {
      root.appendChild(
        h(
          "div",
          { class: "err" },
          h("p", null, "could not be read:"),
          h("ul", null, ...failedReads.map((f) => h("li", null, f))),
        ),
      );
    }

    if (!summary.builds && !findings.length) {
      root.appendChild(h("p", { class: "empty" }, "no reproducibility results yet"));
      return root;
    }
    const open = findings.filter((f) => !f.cleared);
    const runPair = reproOnePair(runs);
    root.appendChild(
      h(
        "p",
        null,
        summary.hosts === 1 && runPair
          ? [`${summary.builds} current build(s) tested on `, hostEnv(runs[0].host, runs[0].environment), ": "]
          : `${summary.builds} current build(s) tested on ${summary.hosts} host(s): `,
        ...reproCounts(summary.counts),
        h("span", { class: "muted" }, ` -- last report ${fmtAgo(summary.latest_report_at)}`),
      ),
    );

    // Every build that ever diverged or was incomplete, open ones first.
    // A finding clears once, by the build a new pin replaced it with; the
    // row never moves after that, so nothing is buried by later rechecks.
    root.appendChild(
      h("h2", null, `not reproduced (${open.length} open, ${findings.length - open.length} cleared)`),
    );
    if (!findings.length) {
      root.appendChild(h("p", { class: "empty" }, "no build has failed to reproduce"));
    } else {
      const histories = await Promise.all(
        open.slice(0, 100).map((f) =>
          api(`/api/v1/repro-tests/builds/${encodeURIComponent(f.record)}`).catch(() => []),
        ),
      );
      root.appendChild(
        h(
          "table",
          { class: "catalog-list" },
          h(
            "thead",
            null,
            h(
              "tr",
              null,
              h("th", null, "build"),
              h("th", null, "verdict"),
              h("th", { title: "results for this build that did not reproduce, of all its results" }, "failed"),
              h("th", null, "cleared by"),
              h("th", { title: "results for the clearing build that reproduced, of all its results" }, "reproduced"),
              h("th", null, "evidence"),
              h("th", null, "found"),
              h("th", null, "cleared"),
            ),
          ),
          h(
            "tbody",
            null,
            ...findings.map((f, i) => {
              const c = f.cleared;
              const by = c && c.superseded_by;
              return h(
                "tr",
                null,
                h("td", { title: f.record }, reproBuildLink(f.name, f.version, f.release)),
                h(
                  "td",
                  null,
                  c
                    ? h("span", { class: "muted", title: f.verdict }, by ? "cleared" : "dropped")
                    : reproVerdict(f.verdict),
                ),
                h("td", null, `${f.failures} of ${f.rebuilds}`),
                h(
                  "td",
                  by ? { title: `${by.record} (run ${by.run_id})` } : null,
                  by && by.record === f.record
                    ? h("span", { class: "muted" }, "own rebuild (harness miss)")
                    : by
                      ? reproBuildLink(f.name, by.version, by.release, `${by.version}-${by.release}`)
                      : c
                        ? h("span", { class: "muted" }, "removed from pins")
                        : "--",
                ),
                h("td", null, by ? `${by.reproduced} of ${by.rebuilds}` : "--"),
                h(
                  "td",
                  null,
                  ...(c
                    ? [h("span", { class: "muted" }, "--")]
                    : i < histories.length
                      ? reproEvidence(histories[i])
                      : [h("span", { class: "muted" }, "not loaded")]),
                ),
                h("td", { class: "muted" }, reproDate(f.found_at)),
                c
                  ? h("td", { class: "muted" }, reproDate(c.at))
                  : h("td", null, h("span", { class: "cstate-bad" }, "open")),
              );
            }),
          ),
        ),
      );
    }

    // The harness could not reach a verdict: a test host's problem, not a
    // finding about the build, so it never opens or blocks one.
    const errorRows = errored.flatMap((b) =>
      b.pairs.filter((p) => p.verdict === "error").map((p) => ({ b, p })),
    );
    if (errorRows.length) {
      const histories = await Promise.all(
        errored.slice(0, 100).map((b) =>
          api(`/api/v1/repro-tests/builds/${encodeURIComponent(b.record)}`).catch(() => []),
        ),
      );
      const byRecord = new Map(errored.slice(0, 100).map((b, i) => [b.record, histories[i]]));
      const errorPair = reproOnePair(errorRows.map((r) => r.p));
      root.appendChild(h("h2", null, `errors (${errored.length})`));
      root.appendChild(
        h(
          "table",
          { class: "catalog-list" },
          h(
            "thead",
            null,
            h(
              "tr",
              null,
              h("th", null, "build"),
              errorPair ? null : h("th", null, "host / environment"),
              h("th", null, "evidence"),
              h("th", null, "when"),
              h("th", null, "message"),
            ),
          ),
          h(
            "tbody",
            null,
            ...errorRows.map(({ b, p }) => {
              const res = (byRecord.get(b.record) || []).find((r) => r.run_id === p.run_id && r.host === p.host);
              const r = res ? res.result : null;
              const msgs = r && r.messages ? r.messages : [];
              return h(
                "tr",
                null,
                h("td", { title: b.record }, reproBuildLink(b.name, b.version, b.release)),
                errorPair ? null : h("td", null, hostEnv(p.host, p.environment)),
                h(
                  "td",
                  null,
                  ...(r && r.artifacts && r.artifacts.length
                    ? r.artifacts.flatMap((n, k) => [
                        k ? " " : "",
                        h("a", { href: reproArtifactUrl(p.run_id, n), target: "_blank", rel: "noopener" }, n),
                      ])
                    : [h("span", { class: "muted" }, "--")]),
                ),
                h("td", { class: "muted", title: p.finished_at }, fmtAgo(p.finished_at)),
                h("td", { title: msgs.join("\n") }, msgs.length ? msgs[msgs.length - 1].slice(0, 160) : "--"),
              );
            }),
          ),
        ),
      );
    }

    // A thousand run reads; a narrow pool keeps the other requests moving.
    const details = new Array(runs.length).fill(null);
    await cveReviewPool(runs, 4, async (r, i) => {
      details[i] = await api(`/api/v1/repro-tests/runs/${encodeURIComponent(r.run_id)}`).catch(() => null);
    });
    root.appendChild(h("h2", null, "recent runs"));
    root.appendChild(
      h(
        "table",
        { class: "catalog-list" },
        h(
          "thead",
          null,
          h(
            "tr",
            null,
            h("th", null, "run"),
            runPair ? null : h("th", null, "host / environment"),
            h("th", null, "builds"),
            h("th", null, "finished"),
          ),
        ),
        h(
          "tbody",
          null,
          ...runs.map((r, i) => {
            const results = details[i] && details[i].report ? details[i].report.results : null;
            const built = results
              ? results.flatMap((res, k) => [k ? ", " : "", reproResultLink(res)])
              : reproCounts(r.counts);
            return h(
              "tr",
              null,
              h("td", { class: "muted", title: r.run_id }, r.run_id),
              runPair ? null : h("td", null, hostEnv(r.host, r.environment)),
              h(
                "td",
                null,
                ...built,
                r.complete ? null : h("span", { class: "cstate-drift" }, " -- evidence upload incomplete"),
              ),
              h("td", { class: "muted", title: r.finished_at }, fmtAgo(r.finished_at)),
            );
          }),
        ),
      ),
    );
    return tabSplit(filterEachTable(root, "build, host, message"), "h2");
  }

  // -- Image test results (docs/design/image-testing.md) -------------
  // Test hosts run ur-test against published builds and publish back to
  // /api/v1/image-tests. A build is never reduced to one pass: every
  // headline is "passes on N of M", or "fails on N of M" once any pair fails,
  // counted over (host, environment) pairs by each pair's newest run. The
  // detail is the harness's own HTML report, shown in a modal. Everything
  // rendered here comes from a test host, so it goes through h() text nodes
  // only.

  function imageTestArtifactUrl(runId, name) {
    return `/api/v1/image-tests/runs/${encodeURIComponent(runId)}/artifacts/${encodeURIComponent(name)}`;
  }

  // The first uploaded HTML artifact of a run: the harness's own report page.
  function imageTestHtmlReport(run) {
    const present = new Set(run.artifacts_present || []);
    const artifacts = (run.report && run.report.artifacts) || [];
    return artifacts.find((a) => a.media_type === "text/html" && present.has(a.name)) || null;
  }

  function imageTestHeadline(passing, reporting, notes) {
    const failing = reporting - passing;
    const kids = [
      h(
        "span",
        { class: failing ? "cstate-bad" : "cstate-ok" },
        failing ? `fails on ${failing} of ${reporting}` : `passes on ${passing} of ${reporting}`,
      ),
    ];
    const extra = (notes || []).filter(Boolean);
    if (extra.length) kids.push(h("span", { class: "muted" }, ` (${extra.join(", ")})`));
    return kids;
  }

  // A build's reports in a modal: one button per (host, environment) run,
  // the picked run's report framed below. The frame loads the artifact by
  // URL and nothing here touches its document, so the report runs under the
  // server's bare sandbox CSP -- scriptless, in an opaque origin. Any
  // filtering is the report's own, done in CSS.
  async function openImageTestReports(composition, buildId) {
    const shell = dialogShell(`${composition} ${buildId} -- test reports`, null, {
      cls: "modal-itest-report",
      bare: true,
      anchored: false,
    });
    const picker = h("div", { class: "itest-runs" });
    const body = h("div", { class: "itest-report-body" }, renderLoading());
    shell.dialog.appendChild(picker);
    shell.dialog.appendChild(body);

    const say = (msg) => {
      clear(body);
      body.appendChild(h("p", { class: "empty" }, msg));
    };
    let runs;
    try {
      const view = await api(
        `/api/v1/image-tests/builds/${encodeURIComponent(composition)}/${encodeURIComponent(buildId)}`,
      );
      runs = view.runs || [];
    } catch (e) {
      say(`test results unavailable: ${e.message}`);
      return;
    }
    if (!runs.length) {
      say("no host has reported on this build");
      return;
    }
    // The build view carries run summaries, not artifact lists.
    const reports = await Promise.all(
      runs.map((r) =>
        api(`/api/v1/image-tests/runs/${encodeURIComponent(r.run_id)}`)
          .then(imageTestHtmlReport)
          .catch(() => null),
      ),
    );
    if (!shell.dialog.isConnected) return;

    const tabLink = h("a", { class: "itest-open", target: "_blank", rel: "noopener noreferrer" }, "open in a tab");
    const buttons = runs.map((r, i) =>
      h(
        "button",
        {
          type: "button",
          disabled: reports[i] ? null : "disabled",
          title: reports[i]
            ? `${r.environment_kind}, finished ${r.finished_at}`
            : "this run uploaded no HTML report",
          onclick: () => show(i),
        },
        h("span", { class: r.passed ? "itest-pass" : "itest-fail" }, r.passed ? "pass" : "fail"),
        " ",
        hostChip(r.host),
        h("span", { class: "muted" }, ` ${r.environment}`),
        r.complete ? null : h("span", { class: "cstate-drift" }, " incomplete"),
        r.signature_verified ? null : h("span", { class: "cstate-drift" }, " unverified"),
      ),
    );
    picker.append(...buttons, tabLink);

    function show(i) {
      const r = runs[i];
      const url = imageTestArtifactUrl(r.run_id, reports[i].name);
      buttons.forEach((b, j) => b.classList.toggle("on", i === j));
      tabLink.setAttribute("href", url);
      clear(body);
      body.appendChild(
        h("iframe", {
          class: "itest-report-frame",
          sandbox: "",
          src: url,
          title: `${r.host} ${r.environment} report`,
        }),
      );
    }

    const withReport = runs.map((_r, i) => i).filter((i) => reports[i]);
    if (!withReport.length) {
      tabLink.remove();
      say("no run of this build uploaded an HTML report");
      return;
    }
    show(withReport.find((i) => !runs[i].passed) ?? withReport[0]);
  }

  // A tests cell in a build table, filled later by fillImageTestCells.
  function imageTestCell(cells, buildId) {
    const td = h("td", { class: "muted" });
    cells.set(buildId, td);
    return td;
  }

  // One call per composition fills the tests column of its build table. A
  // failed read leaves the column blank rather than claiming "untested".
  // Without `closure` the dispatcher answers main-store builds only.
  async function fillImageTestCells(composition, cells, closure) {
    const scope = closure ? `&closure=${encodeURIComponent(closure)}` : "";
    let builds;
    try {
      builds = await api(
        `/api/v1/image-tests/builds?composition=${encodeURIComponent(composition)}${scope}&limit=500`,
      );
    } catch (_e) {
      return;
    }
    const seen = new Set();
    for (const b of builds || []) {
      const td = cells.get(b.build_id);
      if (!td) continue;
      seen.add(b.build_id);
      clear(td);
      td.classList.remove("muted");
      td.appendChild(
        h(
          "a",
          {
            href: "#",
            title: "open this build's test reports",
            onclick: (ev) => {
              ev.preventDefault();
              openImageTestReports(composition, b.build_id);
            },
          },
          imageTestHeadline(b.passing, b.reporting, [
            b.incomplete ? `${b.incomplete} incomplete` : null,
            b.unverified ? `${b.unverified} unverified` : null,
          ]),
        ),
      );
    }
    for (const [id, td] of cells) {
      if (!seen.has(id)) td.appendChild(document.createTextNode("untested"));
    }
  }

  // -- Package sets (curator view over registries' sets/*.toml) -------
  // dispatch-web-local endpoint (not proxied): GET /local/sets reads
  // <data-dir>/recipes/<registry>/sets/*.toml, validates each registry that
  // declares a sets/ dir, and unions them across the chain. The live
  // authoring view (what a curator has written), not the published
  // sets.json. See docs/design/package-sets.md.
  function fetchSets() {
    return localData("/local/sets");
  }

  // A registry name rendered the app's way: id-registry colour, linking to
  // that registry's recipe list (same as the recipes table).
  function registryRef(name) {
    return h(
      "a",
      { class: "id-registry", href: `#/registries/${encodeURIComponent(name)}/recipes` },
      name,
    );
  }

  // A comma-separated run of registry links, as an array of child nodes.
  function registryRefs(names) {
    const out = [];
    names.forEach((n, i) => {
      if (i) out.push(", ");
      out.push(registryRef(n));
    });
    return out;
  }

  // set name -> array of human-readable warning reasons (a member no recipe
  // builds in some contributing registry, or an unresolved nested +ref).
  function setWarnings(data) {
    const warned = new Map();
    const push = (name, reason) => {
      const list = warned.get(name) || [];
      list.push(reason);
      warned.set(name, list);
    };
    for (const reg of data.registries) {
      for (const s of reg.sets) {
        if (s.unbuilt_members && s.unbuilt_members.length) {
          push(s.name, `${reg.registry}: ${s.unbuilt_members.join(", ")} not built here`);
        }
      }
    }
    for (const u of data.union) {
      if (u.unresolved) push(u.name, u.unresolved);
    }
    return warned;
  }

  async function viewSets() {
    const root = h("section");
    root.appendChild(h("h1", null, "Package sets"));
    const slot = h("div");
    root.appendChild(slot);
    slot.appendChild(renderLoading());
    let data;
    try {
      data = await fetchSets();
    } catch (e) {
      clear(slot);
      slot.appendChild(
        h(
          "p",
          { class: "empty" },
          e.notConfigured ? `no package sets: ${e.message}` : `sets failed: ${e.message}`,
        ),
      );
      return root;
    }
    clear(slot);
    if (!data.union.length) {
      slot.appendChild(
        h(
          "p",
          { class: "empty" },
          "no package sets defined in any registry (add <registry>/sets/<name>.toml)",
        ),
      );
      return root;
    }
    const warned = setWarnings(data);
    const rows = data.union.map((u) => {
      const w = warned.get(u.name);
      return h(
        "tr",
        null,
        h(
          "td",
          null,
          h("a", { class: "id-set", href: `#/sets/${encodeURIComponent(u.name)}` }, `+${u.name}`),
        ),
        h("td", null, ...registryRefs(u.contributors)),
        h("td", { class: "num" }, String(u.members.length)),
        h("td", { class: "num" }, u.unresolved ? "-" : String(u.expanded.length)),
        h("td", null, w ? h("span", { class: "err", title: w.join(" | ") }, "! warnings") : null),
      );
    });
    slot.appendChild(
      h(
        "table",
        { class: "catalog-list" },
        h(
          "thead",
          null,
          h(
            "tr",
            null,
            h("th", null, "set"),
            h("th", null, "registries"),
            h("th", null, "members"),
            h("th", null, "expands to"),
            h("th", null, ""),
          ),
        ),
        h("tbody", null, ...rows),
      ),
    );
    return filterEachTable(root, "set, members");
  }

  async function viewSetDetail(name) {
    const root = h("section");
    root.appendChild(h("h1", null, h("span", { class: "id-set" }, `+${name}`)));
    const slot = h("div");
    root.appendChild(slot);
    slot.appendChild(renderLoading());
    let data;
    try {
      data = await fetchSets();
    } catch (e) {
      clear(slot);
      slot.appendChild(
        h(
          "p",
          { class: "empty" },
          e.notConfigured ? `no package sets: ${e.message}` : `sets failed: ${e.message}`,
        ),
      );
      return root;
    }
    clear(slot);
    const u = data.union.find((x) => x.name === name);
    if (!u) {
      slot.appendChild(h("p", { class: "empty" }, `no set named +${name}`));
      return root;
    }
    if (u.description) slot.appendChild(h("p", { class: "desc" }, u.description));

    // Package name -> registry that builds it. A member may narrow to one
    // subpkg (`vim/minimal`); the recipe that answers it is the part before
    // the first slash, which is what the map is keyed by. A name missing from
    // the map is built by no registry in the chain: it gets no link, and is
    // called out rather than expanded to itself.
    const builtIn = data.built_in || {};
    const NOT_BUILT = "no recipe in any registry of the chain builds this";
    const pkgOf = (member) => member.split("/")[0];

    // A member the app's way: the recipe link in its registry when the chain
    // builds it, red and unlinked when it does not. The label stays the member
    // as curated, coordinate and all -- the link goes to the recipe.
    function pkgRef(member) {
      const reg = builtIn[pkgOf(member)];
      if (!reg) return h("span", { class: "unbuilt", title: NOT_BUILT }, member);
      return h(
        "a",
        {
          class: "id-recipe",
          href: `#/registries/${encodeURIComponent(reg)}/recipes/${encodeURIComponent(pkgOf(member))}`,
          title: member === pkgOf(member) ? null : `subpackage of ${pkgOf(member)}`,
        },
        member,
      );
    }

    // One row per declared member, unmapping the union: which registry(ies)
    // contributed it, and what it expands to (the member itself for a package,
    // or the nested set's flattened package closure for a +ref).
    const memberRow = (m) => {
      const isRef = m.name.startsWith("+");
      const memberCell = isRef
        ? h("a", { class: "id-set", href: `#/sets/${encodeURIComponent(m.name.slice(1))}` }, m.name)
        : builtIn[pkgOf(m.name)]
          ? m.name
          : h("span", { class: "unbuilt", title: NOT_BUILT }, m.name);
      let expands;
      if (isRef) {
        const ref = data.union.find((x) => x.name === m.name.slice(1));
        if (!ref) expands = h("span", { class: "muted" }, "not defined in this chain");
        else if (ref.unresolved) expands = h("span", { class: "muted" }, ref.unresolved);
        else {
          expands = [];
          ref.expanded.forEach((p, i) => {
            if (i) expands.push(", ");
            expands.push(pkgRef(p));
          });
        }
      } else if (!builtIn[pkgOf(m.name)]) {
        expands = h("span", { class: "muted", title: NOT_BUILT }, "not built");
      } else {
        expands = pkgRef(m.name);
      }
      return h(
        "tr",
        null,
        h("td", null, memberCell),
        h("td", null, ...registryRefs(m.registries)),
        h("td", null, expands),
      );
    };

    slot.appendChild(
      h(
        "table",
        { class: "catalog-list set-members" },
        h(
          "thead",
          null,
          h(
            "tr",
            null,
            h("th", null, "member"),
            h("th", null, "from"),
            h("th", null, "expands to"),
          ),
        ),
        h("tbody", null, ...u.members.map(memberRow)),
      ),
    );
    return filterEachTable(root, "member, package", FILTER_MIN);
  }

  async function viewStages() {
    const root = h("section");
    root.appendChild(h("h1", null, "Bootstrap stages"));
    const slot = h("div");
    root.appendChild(slot);
    slot.appendChild(renderLoading());
    try {
      const res = await localGet("/local/stages");
      if (!res.ok) {
        clear(slot);
        slot.appendChild(res.status === 404
          ? h("p", { class: "empty" }, `no local stages: ${res.reason}`)
          : h("div", { class: "err" }, `stages failed: ${res.reason}`));
        return root;
      }
      const data = res.data;
      const blessed = await fetchBlessed();
      clear(slot);
      slot.appendChild(renderStages(data, blessed));
    } catch (e) {
      clear(slot);
      slot.appendChild(renderError(e));
    }
    return root;
  }

  function renderStages(v, blessed) {
    const wrap = h("div", { class: "stage-chain" });
    wrap.appendChild(renderFixedPoint(v.fixed_point));

    if (!v.stages.length) {
      wrap.appendChild(
        h(
          "p",
          { class: "empty" },
          "no stage repos (Seed / Buildroot / Base / Common) declared or built yet",
        ),
      );
    } else {
      wrap.appendChild(
        h(
          "table",
          { class: "catalog-list" },
          h(
            "thead",
            null,
            h(
              "tr",
              null,
              h("th", null, "stage"),
              h("th", null, "repo"),
              h("th", null, "buildroot"),
              h("th", null, "packages"),
              h("th", null, "latest run"),
              h("th", null, "built"),
            ),
          ),
          h(
            "tbody",
            null,
            v.stages.map((s) =>
              h(
                "tr",
                s.retired ? { class: "repo-retired" } : null,
                h("td", null, s.stage),
                h(
                  "td",
                  null,
                  h(
                    "a",
                    { class: "id-repo", href: `#/repos/${encodeURIComponent(s.repo_name)}` },
                    s.repo_name,
                  ),
                  s.blessed
                    ? blessedBadge(s.repo_name, blessed && blessed.current)
                    : null,
                  s.retired ? retiredBadge() : null,
                ),
                h(
                  "td",
                  null,
                  s.buildroot_repo
                    ? h(
                        "a",
                        {
                          class: repoIdClass(s.buildroot_repo),
                          href: `#/repos/${encodeURIComponent(s.buildroot_repo)}`,
                        },
                        s.buildroot_label,
                      )
                    : s.buildroot_label,
                ),
                h("td", null, String(s.packages)),
                h("td", null, s.latest_run_id || "--"),
                h(
                  "td",
                  { class: s.present ? "s-succeeded" : "fg-mute" },
                  s.present ? "yes" : "no",
                ),
              ),
            ),
          ),
        ),
      );
    }

    wrap.appendChild(h("h2", null, "source"));
    wrap.appendChild(
      h(
        "table",
        { class: "meta" },
        h(
          "tbody",
          null,
          metaRow("catalog root", v.source.catalog_root),
          metaRow("repo root", v.source.repo_root),
        ),
      ),
    );
    return wrap;
  }

  function renderFixedPoint(fp) {
    if (!fp) {
      return h(
        "div",
        { class: "fixed-point fixed-point-unknown" },
        h("span", { class: "fixed-point-status" }, "FIXED POINT: no attestation yet"),
        h(
          "span",
          { class: "fixed-point-detail" },
          "no bootstrap round has produced a fixed-point attestation against this data tree",
        ),
      );
    }
    const cls =
      fp.status === "pass"
        ? "fixed-point-pass"
        : fp.status === "fail"
          ? "fixed-point-fail"
          : "fixed-point-unknown";
    return h(
      "div",
      { class: `fixed-point ${cls}` },
      h(
        "span",
        { class: "fixed-point-status", title: "as the attestation record says; the record is unsigned" },
        `FIXED POINT: ${fp.status.toUpperCase()} (as recorded)`,
      ),
      // The repos come first: the registry says which recipes were built,
      // but only the repo pair says which bytes were proved equal, and
      // which repo the proof blessed.
      h(
        "span",
        { class: "fixed-point-repos" },
        fp.stage1_repo && fp.stage2_repo
          ? [
              h("span", { class: "id-repo" }, fp.stage1_repo),
              h("span", { class: "fp-eq" }, "=="),
              h("span", { class: "id-repo" }, fp.stage2_repo),
              h(
                "span",
                { class: "fp-blessed", title: "the repo this proof blessed (the witness)" },
                `-> blessed ${fp.witness_repo}`,
              ),
            ]
          : h("span", { class: "fg-mute" }, `witness ${fp.witness_repo || "--"}`),
      ),
      h(
        "span",
        { class: "fixed-point-detail" },
        `round ${fp.round_id || "--"}` +
          (fp.finished_at ? ` (${fp.finished_at})` : "") +
          ` -- registry ${fp.registry || "--"}` +
          (fp.registry_sha ? ` @ ${fp.registry_sha}` : "") +
          ` -- ${fp.recipes_pass}/${fp.recipes_total} matched` +
          (fp.recipes_fail ? `, ${fp.recipes_fail} diverged` : ""),
      ),
      h(
        "span",
        { class: "fixed-point-progress" },
        renderProgressBar(fp.recipes_pass, fp.recipes_total, {
          title: `${fp.recipes_pass}/${fp.recipes_total} recipes matched`,
        }),
      ),
    );
  }

  // -- View: designer (local journal read) ---------------------------

  // Shared GET of /local/designer (the read-only journal view feeding
  // both the designer and closures pages). Fills `slot` with `render(d)`
  // or the matching empty / error state.
  function fetchDesigner() {
    return localGet("/local/designer");
  }

  async function loadDesignerInto(slot, render, pre) {
    const res = await (pre || fetchDesigner());
    clear(slot);
    if (!res.ok && res.status === 404) {
      slot.appendChild(h("p", { class: "empty" }, `no local designer: ${res.reason}`));
      return;
    }
    if (!res.ok) {
      slot.appendChild(h("div", { class: "err" }, `designer read failed: ${res.reason}`));
      return;
    }
    slot.appendChild(render(res.data));
  }

  async function viewDesigner() {
    const root = h("section");
    root.appendChild(h("h1", null, "Designer"));
    const slot = h("div");
    root.appendChild(slot);
    slot.appendChild(renderLoading());
    // Unfiltered: this page's pending-proposal table spans every closure.
    const dz = fetchDesigner();
    refreshProposalGates(null, dz);
    await loadDesignerInto(slot, renderDesigner, dz);
    return root;
  }

  async function viewClosures() {
    const root = h("section");
    root.appendChild(h("h1", null, "Closures"));
    const slot = h("div");
    root.appendChild(slot);
    slot.appendChild(renderLoading());
    // The page joins two local sources: the designer journal (closure
    // state + targets, the lifecycle actions) and the on-disk scratch
    // repo (per-closure disk footprint, plus orphan dirs the journal
    // never knew about). Jobs + the designer run-index map each scratch
    // dir back to its closure for the footprint join; both degrade to a
    // plain footprint when absent.
    const [designer, scratchRes, jobs, runIndex] = await Promise.all([
      fetchDesigner(),
      fetchScratch(),
      // Orphan detection needs the known-job-id set; ask for the
      // server's ceiling so an old-but-alive attempt is not flagged
      // just because its job aged past the default limit.
      api("/api/v1/jobs?limit=10000").catch(() => []),
      localOrNull("/local/designer/run-index"),
    ]);
    const scratch = buildScratchAgg(scratchRes, jobs, runIndex);
    clear(slot);
    slot.appendChild(renderClosures(designer, scratch));
    return root;
  }

  // One closure's detail page (#/closures/<name>): its lifecycle state +
  // action button, and the multi-column targets table. Replaces the old
  // collapse-per-closure expansion on the closures list.
  async function viewClosureDetail(name) {
    const root = h("section");
    root.appendChild(
      h(
        "h1",
        null,
        h("a", { href: "#/closures" }, "closures"),
        " / ",
        h("span", { class: "id-closure" }, name),
      ),
    );
    const slot = h("div");
    root.appendChild(slot);
    slot.appendChild(renderLoading());
    const dzp = fetchDesigner();
    refreshProposalGates(name, dzp);
    const dz = await dzp;
    clear(slot);
    if (!dz.ok) {
      slot.appendChild(
        h(
          "p",
          { class: dz.status === 404 ? "empty" : "err" },
          dz.status === 404
            ? `no local designer: ${dz.reason}`
            : `designer read failed: ${dz.reason}`,
        ),
      );
      return root;
    }
    const c = (dz.data.closures || []).find((x) => x.name === name);
    if (!c) {
      slot.appendChild(h("p", { class: "empty" }, `closure ${name} not found`));
      return root;
    }
    const stateEl = h("span", { class: stateClass(c.state) }, c.state);
    const countsEl = h("span", { class: "closure-counts" }, closureCounts(c.target_counts));
    slot.appendChild(h("p", { class: "closure-state" }, "state: ", stateEl, countsEl));
    if (c.registry) {
      slot.appendChild(
        h(
          "p",
          { class: "closure-target" },
          "target: ",
          h(
            "a",
            {
              class: "id-registry",
              href: `#/registries/${encodeURIComponent(c.registry)}/recipes`,
            },
            c.registry,
          ),
        ),
      );
    }
    const barSlot = h("div", null, stageModeBar(c));
    slot.appendChild(barSlot);
    slot.appendChild(
      h(
        "div",
        { class: "recipe-actions" },
        ...closureActions(c, true),
        h(
          "a",
          { class: "btn", href: `#/recipes/new?closure=${encodeURIComponent(name)}` },
          "add recipe to this closure",
        ),
        c.reaped_at ? null : composeImageBtn(name),
      ),
    );
    slot.appendChild(closureImages(name, !c.reaped_at));
    if (!c.targets || !c.targets.length) {
      slot.appendChild(h("p", { class: "empty" }, "no targets in this closure"));
      return root;
    }
    // Reviewing a closure is a hundred clicks in a row, so a decision
    // repaints only the stage bar and the table, never the page: the
    // decided row drops out of the proposed band at once, and the re-read
    // then re-sorts it and re-greys every approve on the gates as they
    // stand after it. Refreshes overlap when clicks come faster than the
    // designer read; only the newest one paints.
    let tableEl = null;
    let refreshGen = 0;
    let shown = closureFingerprint(c);
    const refresh = async (pre) => {
      const gen = ++refreshGen;
      const next = pre || fetchDesigner();
      await refreshProposalGates(name, next);
      const r = await next;
      if (gen !== refreshGen || !tableEl.isConnected) return;
      const fresh = r.ok && (r.data.closures || []).find((x) => x.name === name);
      if (!fresh) return;
      hideGateTip();
      stateEl.className = stateClass(fresh.state);
      stateEl.textContent = fresh.state;
      clear(countsEl);
      countsEl.append(...closureCounts(fresh.target_counts));
      clear(barSlot);
      barSlot.appendChild(stageModeBar(fresh));
      paintPlans(r.data, fresh);
      const t = renderClosureTargetsTable(fresh, opts);
      tableEl.replaceWith(t);
      tableEl = t;
      shown = closureFingerprint(fresh);
    };
    // The designer moves targets on its own -- blocked to building to
    // proposed -- so the table polls too, and repaints only on a change.
    const poll = () => {
      const handle = setTimeout(async () => {
        if (!tableEl.isConnected) return;
        if (!document.hidden && !document.querySelector(".modal-backdrop")) {
          const r = await fetchDesigner();
          const fresh = r.ok && (r.data.closures || []).find((x) => x.name === name);
          if (fresh && closureFingerprint(fresh) !== shown) await refresh(Promise.resolve(r));
        }
        if (tableEl.isConnected) poll();
      }, CLOSURE_POLL_MS);
      trackTimer(handle, tableEl);
    };
    poll();
    const opts = {
      afterDecide: (t, decision) => {
        if (decision === "approve") {
          moveDecidedRow(tableEl, t.id, c.stage_mode ? "accepted" : "promoted");
        }
        refresh();
      },
      afterResolve: () => refresh(),
    };
    const planSlot = h("div");
    const paintPlans = (data, cl) => {
      clear(planSlot);
      const pend = new Map((cl.targets || []).filter((t) => t.pending_proposal_id).map((t) => [t.id, t.pending_proposal_id]));
      const sec = renderPlanApprovals(planGroups(data.plans, pend, name), { closure: name, after: () => refresh() });
      if (sec) planSlot.appendChild(sec);
    };
    paintPlans(dz.data, c);
    slot.appendChild(planSlot);
    tableEl = renderClosureTargetsTable(c, opts);
    slot.append(...filterPanel(h("div", { class: "filter-rows" }, tableEl), "package, state, kind"));
    return root;
  }

  const CLOSURE_POLL_MS = 15000;
  const CLOSURE_IMAGES_SHOWN = 5;

  // Compose a stock composition over this closure's unpromoted builds
  // (docs/design/image-store.md, "Closure images"). Lands in the closure's
  // own image store; the page to watch afterwards is the run's log.
  function composeImageBtn(name) {
    return decideBtn("compose image", "ok", async () => {
      if (!getDesignerToken()) {
        await modalInfo("token required", "set a designer token in the header first");
        return false;
      }
      const all = await api("/api/v1/compositions");
      // fhs composes onto a live / and publishes nothing, so it is no image.
      const usable = (all || []).filter((x) => !x.error && x.type !== "fhs");
      if (!usable.length) {
        await modalInfo("nothing to compose", "the dispatcher lists no usable composition");
        return false;
      }
      const published = localOrNull(`/local/designer/closures/${encodeURIComponent(name)}/packages`);
      const named = new Map(
        await Promise.all(
          usable.map(async (x) => {
            try {
              const d = await api(`/api/v1/compositions/${encodeURIComponent(x.name)}`);
              return [x.name, descriptorPackages(d && d.composition_toml)];
            } catch (_e) {
              return [x.name, null];
            }
          }),
        ),
      );
      const closureNames = ((await published) || {}).names || [];
      const v = await modalForm({
        title: `compose an image from ${name}`,
        submitLabel: "compose",
        fields: [
          {
            key: "composition",
            label: "composition",
            kind: "choice",
            options: usable.map((x) => [
              x.name,
              x.name,
              [x.type, x.arch, x.description].filter(Boolean).join(" -- "),
            ]),
          },
          {
            // docs/design/image-store.md, "A package patch". Checked by the
            // dispatcher against the descriptor before any job exists.
            key: "patch",
            label: "package patch (optional TOML)",
            hint: h("div", { class: "field-hint" },
              "[packages.remove] and [packages.append], each with needed / excluded. " +
              "Removals first; a removal must be literally in the descriptor's list, " +
              "an append must be new. Blank composes the composition as written."),
            kind: "textarea",
            mono: true,
            rows: 8,
            canned: (values) => {
              const chips = [{ node: "skeleton: empty", text: patchSkeleton([]) }];
              const pkgs = named.get(values.composition);
              if (!pkgs) return chips;
              // The literal-name check would refuse a name already listed,
              // and a subpkg-narrowed one already composes from the closure.
              const listed = new Set([...pkgs.needed, ...pkgs.excluded].map((n) => n.split("/")[0]));
              const add = closureNames.filter((n) => !listed.has(n));
              if (add.length) {
                chips.push({
                  node: `skeleton: everything (${add.length})`,
                  title: `append every package published in ${name} that ${values.composition} does not already name`,
                  text: patchSkeleton(add),
                });
              }
              return chips;
            },
          },
        ],
      });
      if (!v) return false;
      const req = { composition: v.composition };
      if (v.patch && v.patch.trim()) req.patch = v.patch;
      const body = await apiPost(`/designer/v1/closures/${encodeURIComponent(name)}/compose`, req);
      window.location.hash = `#/builds/${encodeURIComponent(body.run_id)}`;
      return false;
    });
  }

  function patchSkeleton(needed) {
    const list = needed.length ? `[\n${needed.map((n) => `    ${JSON.stringify(n)},\n`).join("")}]` : "[]";
    return `[packages.remove]\nneeded = []\n\n[packages.append]\nneeded = ${list}\nexcluded = []\n`;
  }

  // The names a descriptor's [packages] lists, read straight off its TOML:
  // enough of the grammar for string arrays, comments and table headers.
  function descriptorPackages(text) {
    const out = { needed: [], excluded: [] };
    let table = "";
    let key = null;
    let depth = 0;
    for (const raw of String(text || "").split("\n")) {
      let line = "";
      let quoted = false;
      for (const ch of raw) {
        if (ch === '"') quoted = !quoted;
        if (ch === "#" && !quoted) break;
        line += ch;
      }
      if (depth === 0) {
        const hdr = line.match(/^\s*\[\[?([^[\]]+)\]\]?\s*$/);
        if (hdr) {
          table = hdr[1].trim();
          key = null;
          continue;
        }
        const kv = line.match(/^\s*([A-Za-z0-9_-]+)\s*=(.*)$/);
        if (!kv) continue;
        key = table === "packages" && Object.hasOwn(out, kv[1]) ? kv[1] : null;
        line = kv[2];
      }
      for (const m of line.matchAll(/"([^"]*)"|(\[)|(\])/g)) {
        if (m[2]) depth++;
        else if (m[3]) depth--;
        else if (key && depth > 0) out[key].push(m[1]);
      }
    }
    return out;
  }

  // designer's list carries `stale` and needs a token; without one, or with
  // designer-api down, the local read of the same store stands in, unflagged.
  async function closureImageList(name) {
    const enc = encodeURIComponent(name);
    if (getDesignerToken()) {
      try {
        return { data: await apiGet(`/designer/v1/closures/${enc}/images`), flagged: true };
      } catch (_e) {
        /* fall through to the local read */
      }
    }
    const res = await localGet(`/local/designer/closures/${enc}/images`);
    if (!res.ok) throw new Error(res.reason);
    return { data: res.data, flagged: false };
  }

  // Deletes one closure image (and its test results) through designer,
  // which has the dispatcher keep `latest` and index.json straight.
  function dropImageBtn(closure, composition, buildId, after) {
    return decideBtn(
      "drop",
      "no",
      async () => {
        if (!getDesignerToken()) {
          await modalInfo("token required", "set a designer token in the header first");
          return false;
        }
        const go = await modalConfirm({
          title: `drop ${composition} ${buildId}`,
          message:
            `Deletes this build from ${closure}'s image store, with its test results. ` +
            "It cannot be restored; compose again for a fresh one.",
          confirmLabel: "drop",
          danger: true,
        });
        if (!go) return false;
        await apiPost(`/designer/v1/closures/${encodeURIComponent(closure)}/images/gc`, {
          composition,
          build_id: buildId,
        });
        return true;
      },
      after,
      "delete this image from the closure's store",
    );
  }

  // The newest few images composed from this closure, in the /images table
  // shape; "show all" lists the rest. A closure that has composed nothing
  // shows nothing. `live` is false once the closure is reaped: no drop.
  function closureImages(name, live) {
    const slot = h("div", { class: "closure-images" });
    const enc = encodeURIComponent(name);
    const draw = (data, flagged, all) => {
      clear(slot);
      const builds = [];
      for (const c of data.compositions || []) {
        for (const b of c.builds || []) builds.push([c.name, b]);
      }
      if (!builds.length) return;
      // Build ids are job ULIDs, so they sort by when they were made.
      builds.sort((a, b) => (a[1].build_id < b[1].build_id ? 1 : -1));
      const shownBuilds = all ? builds : builds.slice(0, CLOSURE_IMAGES_SHOWN);
      const stale = builds.filter(([, b]) => b.stale).length;
      slot.appendChild(
        h(
          "h2",
          null,
          all || shownBuilds.length === builds.length
            ? `images (${builds.length})`
            : `images (${shownBuilds.length} newest of ${builds.length})`,
          stale ? h("span", { class: "image-stale" }, ` ${stale} stale`) : null,
          shownBuilds.length < builds.length
            ? h("a", { href: "#", class: "image-show-all", onclick: (ev) => { ev.preventDefault(); draw(data, flagged, true); } }, " show all")
            : null,
        ),
      );
      if (!flagged) {
        slot.appendChild(
          h("p", { class: "muted" }, "set a designer token to see which of these the closure has moved past (stale)"),
        );
      }
      const comps = [...new Set(shownBuilds.map(([c]) => c))];
      for (const comp of comps) {
        const testCells = new Map();
        slot.appendChild(h("h3", null, h("span", { class: "id-composition" }, comp)));
        slot.appendChild(
          imageBuildsTable(
            shownBuilds.filter(([c]) => c === comp).map(([, b]) => b),
            testCells,
            (b) => `#/closures/${enc}/images/${encodeURIComponent(comp)}/${encodeURIComponent(b.build_id)}`,
            live ? (b) => [" ", dropImageBtn(name, comp, b.build_id)] : null,
          ),
        );
        fillImageTestCells(comp, testCells, name);
      }
    };
    closureImageList(name).then(
      (r) => draw(r.data, r.flagged, false),
      (e) => slot.appendChild(h("p", { class: "muted" }, `closure images: ${e.message}`)),
    );
    return slot;
  }

  // What the closure page draws from a target, flattened for change
  // detection.
  function closureFingerprint(c) {
    return JSON.stringify([
      c.state,
      c.stage_mode,
      (c.targets || []).map((t) => [
        t.id, t.state, t.pending_proposal_id, t.blocked_on, t.version, t.release,
        t.baseline, t.attempts_used, t.topo_rank, t.has_recipe_path,
      ]),
    ]);
  }

  // Server order for a closure's targets: state band, then name. Keep in
  // step with load_targets_grouped in src/designer.rs.
  const TARGET_STATE_BANDS = [
    "pending", "building", "blocked", "proposed", "accepted", "promoted", "abandoned",
  ];

  function targetBand(state) {
    const i = TARGET_STATE_BANDS.indexOf(state);
    return i < 0 ? TARGET_STATE_BANDS.length : i;
  }

  // The optimistic half of a closure-page decision: the row takes its new
  // state and moves to where the server will sort it, with its buttons
  // gone, before the re-read lands.
  function moveDecidedRow(table, targetId, state) {
    const tbody = table && table.tBodies[0];
    const row = tbody && [...tbody.rows].find((r) => r.dataset.targetId === targetId);
    if (!row) return;
    hideGateTip();
    clear(row.cells[0]);
    const cell = row.querySelector("td.target-state");
    cell.className = `target-state ${stateClass(state)}`;
    cell.textContent = state;
    row.dataset.state = state;
    const key = [targetBand(state), row.dataset.name];
    const before = [...tbody.rows].find((r) => {
      if (r === row) return false;
      const b = targetBand(r.dataset.state);
      return b > key[0] || (b === key[0] && r.dataset.name > key[1]);
    });
    tbody.insertBefore(row, before || null);
  }

  // The closures page: the token bar (closure actions need it), the
  // per-state target-count matrix (now carrying each closure's scratch
  // disk footprint), the collapsed per-closure target lists, and the
  // scratch disk inspector (per-attempt sizes + on-disk-only orphans).
  // Split out of the designer page to keep that one focused on
  // proposals and blocks.
  // Create a closure from the GUI (paused by default -- it accepts filed
  // targets but does not auto-build until resumed). The watchers file bumps
  // into per-registry `<name>-bumps` closures that must already exist, so this
  // is the "create it first" affordance without dropping to closure_create.
  function newClosureBtn() {
    return decideBtn("+ closure", "ok", async () => {
      if (!getDesignerToken()) {
        await modalInfo("token required", "set a designer token in the header first");
        return false;
      }
      const v = await modalForm({
        title: "new closure",
        submitLabel: "create",
        fields: [
          { key: "name", label: "name", placeholder: "dev-bumps", required: true },
          {
            key: "registry",
            label: "target registry",
            placeholder: "optional; blank = default",
          },
        ],
      });
      if (!v) return false;
      const name = v.name.trim();
      const body = {};
      if (v.registry && v.registry.trim()) body.registry = v.registry.trim();
      // Created paused by default (server contract); resume it when ready.
      await apiPost(`/designer/v1/closures/${encodeURIComponent(name)}/create`, body);
      return true;
    });
  }

  function renderClosures(designerRes, scratch) {
    const wrap = h("div", { class: "designer-detail" });
    wrap.appendChild(h("div", { class: "closures-toolbar" }, newClosureBtn()));
    if (!designerRes.ok) {
      const cls = designerRes.status === 404 ? "empty" : "err";
      const msg = designerRes.status === 404
        ? `no local designer: ${designerRes.reason}`
        : `designer read failed: ${designerRes.reason}`;
      wrap.appendChild(h("p", { class: cls }, msg));
    } else if (!designerRes.data.closures.length) {
      wrap.appendChild(h("p", { class: "empty" }, "(no closures loaded)"));
    } else {
      const d = designerRes.data;
      wrap.appendChild(filtered(renderClosuresTable(d.closures), "closure, registry"));
      // Per-closure contents live on the closure detail page
      // (#/closures/<name>), reached by clicking a closure name above.
      const settled = d.closures.filter((c) => closureSettledIdle(c) != null);
      if (settled.length) wrap.appendChild(cleanupAllBar(settled));
    }
    wrap.appendChild(renderScratchSection(scratch));
    return wrap;
  }

  // Decode the claims out of a PASETO v4.public token without verifying
  // it -- the payload is signed, not encrypted, so the JSON is plainly
  // readable. Used only to label the header token box; the signature
  // still gates every decision server-side. Null on malformed input.
  function tokenClaims(tok) {
    try {
      const parts = tok.split(".");
      if (parts.length < 3 || parts[0] !== "v4" || parts[1] !== "public") return null;
      let b64 = parts[2].replace(/-/g, "+").replace(/_/g, "/");
      while (b64.length % 4) b64 += "=";
      const bin = atob(b64);
      const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
      // Drop the trailing 64-byte Ed25519 signature; the rest is the
      // UTF-8 claims JSON.
      const json = new TextDecoder().decode(bytes.slice(0, Math.max(0, bytes.length - 64)));
      const claims = JSON.parse(json);
      return claims && typeof claims === "object" ? claims : null;
    } catch (_e) {
      return null;
    }
  }
  function tokenSubject(tok) {
    const claims = tokenClaims(tok);
    return (claims && claims.sub) || "";
  }

  // Hover detail for the header token badge. A token that mints cleanly
  // and then 403s on the first promotion is indistinguishable in the
  // badge from one that works, so name the claims that decide it: the
  // role, the author a promotion commit needs, and the expiry (there is
  // no refresh path, so a lapse surfaces as a bare "token expired").
  function tokenTooltip(tok) {
    const c = tokenClaims(tok);
    if (!c) return "unreadable token -- not a v4.public PASETO";
    const lines = [
      `subject:  ${c.sub || "(none)"}`,
      `role:     ${c.role || "(none)"}`,
    ];
    const name = String(c.name || "").trim();
    const email = String(c.email || "").trim();
    lines.push(
      name && email
        ? `author:   ${name} <${email}>`
        : "author:   (none) -- this token cannot approve a promotion into a\n" +
          "          git-backed registry; re-mint it with --name and --email",
    );
    if (typeof c.exp === "number") {
      const ms = c.exp * 1000;
      const days = Math.floor((ms - Date.now()) / 86400000);
      const when = new Date(ms).toISOString().slice(0, 19).replace("T", " ");
      lines.push(`expires:  ${when}Z (${days < 0 ? "EXPIRED" : `in ${days}d`})`);
    }
    const scope = c.scope || {};
    const listed = (v) => (Array.isArray(v) && v.length ? v.join(", ") : "(none)");
    if (scope.registries || scope.stage_repos) {
      lines.push(`scope:    registries ${listed(scope.registries)} / stage repos ${listed(scope.stage_repos)}`);
    }
    return lines.join("\n");
  }

  // Header token box: paste / clear the per-user approval token. Lives
  // in the top bar so its presence is obvious from any page -- without
  // a token, every decision button reads back 401. Unauthenticated it
  // shows "unauthenticated [set token]"; authenticated it shows the
  // token's subject and a [clear token] action.
  function tokenBoxChildren() {
    const tok = getDesignerToken();
    if (!tok) {
      const label = h("span", { class: "token-unset" }, "unauthenticated");
      const setBtn = h(
        "button",
        {
          onclick: async () => {
            const v = await modalForm({
              title: "set designer token",
              submitLabel: "set",
              fields: [
                {
                  key: "token",
                  label: "designer approval token",
                  placeholder: "v4.public....",
                  required: true,
                  mono: true,
                },
              ],
            });
            if (v === null) return;
            setDesignerToken(v.token.trim());
            refreshTokenBox();
            route({ keepScroll: true });
          },
        },
        "set token",
      );
      return [label, setBtn];
    }
    const label = h(
      "span",
      { class: "token-set", title: tokenTooltip(tok) },
      tokenSubject(tok) || "authenticated",
    );
    const clearBtn = h(
      "button",
      {
        onclick: () => {
          setDesignerToken("");
          refreshTokenBox();
          route({ keepScroll: true });
        },
      },
      "clear token",
    );
    return [label, clearBtn];
  }

  function refreshTokenBox() {
    const el = document.getElementById("tokenbox");
    if (!el) return;
    el.textContent = "";
    for (const node of tokenBoxChildren()) el.appendChild(node);
    // The token decides which action-list sources can be read at all.
    if (act.el) actRefresh();
  }

  function renderDesigner(d) {
    const wrap = h("div", { class: "designer-detail" });

    wrap.appendChild(h("h2", null, `pending proposals (${d.pending_proposals.length})`));
    if (!d.pending_proposals.length) {
      wrap.appendChild(h("p", { class: "empty" }, "(none)"));
    } else {
      const plans = renderPlanApprovals(
        planGroups(d.plans, new Map(d.pending_proposals.map((p) => [p.target_id, p.id]))),
      );
      if (plans) wrap.appendChild(plans);
      wrap.appendChild(filtered(renderProposalsTable(d.pending_proposals), "target, closure, rationale"));
    }

    wrap.appendChild(h("h2", null, `open blocks (${d.open_blocks.length})`));
    if (!d.open_blocks.length) {
      wrap.appendChild(h("p", { class: "empty" }, "(none)"));
    } else {
      wrap.appendChild(filtered(renderBlocksTable(d.open_blocks), "kind, target, closure, summary"));
    }

    wrap.appendChild(h("h2", null, `recent attempts (${(d.recent_attempts || []).length})`));
    if (!d.recent_attempts.length) {
      wrap.appendChild(h("p", { class: "empty" }, "(none)"));
    } else {
      wrap.appendChild(filtered(renderAttemptsTable(d.recent_attempts), "target, verdict, build"));
    }

    return tabSplit(wrap, "h2");
  }

  // Lifecycle + retention buttons for one closure row. Pause/resume is
  // the enable/disable toggle; abandon drives it terminal; reap GCs a
  // terminal closure's on-disk artifacts. All POST to designer-api over
  // the operator token (a missing/insufficient token reads back as
  // 401/403 in the alert). Reap first fetches the reclaim estimate so
  // the confirm can quote the byte total before deleting.
  // Days since the most recent activity on the closure or any of its
  // targets. A promotion bumps the target row's updated_at, not always
  // the closure's, so take the max across both. null when nothing parses.
  const SETTLED_IDLE_DAYS = 7;
  function closureIdleDays(c) {
    let newest = Date.parse(c.updated_at || "");
    for (const t of c.targets || []) {
      const ts = Date.parse(t.updated_at || "");
      if (!isNaN(ts) && (isNaN(newest) || ts > newest)) newest = ts;
    }
    if (isNaN(newest)) return null;
    return Math.floor((Date.now() - newest) / 86400000);
  }

  // A closure is "settled" when it is either terminal but never reaped
  // (abandoned by hand without a reap), or still active, has built
  // something (total > 0), and has nothing in flight -- no pending /
  // building / proposed / accepted targets, only promoted or abandoned.
  // Paused closures are exempt. Returns the idle age in days once it has
  // also been quiet past the threshold, else null: the value is truthy
  // exactly for the cleanup-ready rows.
  function closureSettledIdle(c) {
    if (closureIsTerminal(c)) {
      if (c.reaped_at) return null;
    } else {
      if (c.state !== "active") return null;
      const t = c.target_counts;
      if (!t || t.total <= 0) return null;
      if (t.pending + t.building + t.proposed + t.accepted > 0) return null;
    }
    const d = closureIdleDays(c);
    if (d == null || d < SETTLED_IDLE_DAYS) return null;
    return d;
  }

  function closureIsTerminal(c) {
    return c.state === "abandoned" || c.state === "completed";
  }

  // Abandon (unless already terminal) then reap; the reap's response.
  async function abandonAndReap(c, reason) {
    const enc = encodeURIComponent(c.name);
    if (!closureIsTerminal(c)) {
      await apiPost(`/designer/v1/closures/${enc}/abandon`, { reason });
    }
    return apiPost(`/designer/v1/closures/${enc}/reap`, {});
  }

  // One-click cleanup for a settled closure: abandon (which makes it
  // terminal) then reap (which reclaims the store + logs), behind a
  // single confirm that quotes the footprint. Journal history survives.
  function cleanupBtn(c, idleDays, after) {
    const t = c.target_counts;
    return decideBtn(
      "clean up",
      "no",
      async () => {
        const go = await modalConfirm({
          title: `clean up ${c.name}`,
          message:
            (closureIsTerminal(c)
              ? `It is ${c.state} but was never reaped, idle ${idleDays}d. This reaps `
              : `All ${t.total} targets are settled (promoted / abandoned) and it ` +
                `has been idle ${idleDays}d. This abandons the closure and reaps `) +
            `~${fmtBytes(c.disk_bytes || 0)} of store + build logs. Journal ` +
            `history is kept; the on-disk artifacts cannot be restored.`,
          confirmLabel: closureIsTerminal(c) ? "reap" : "abandon + reap",
          danger: true,
        });
        if (!go) return false;
        const r = await abandonAndReap(c, `settled + idle ${idleDays}d (web cleanup)`);
        await modalInfo(
          `cleaned up ${c.name}`,
          `Freed ${fmtBytes((r && r.bytes_freed) || 0)} ` +
            `(${(r && r.candidate_dirs_removed) || 0} dirs, ` +
            `${(r && r.logs_removed) || 0} logs).`,
        );
        return r;
      },
      after || null,
      `abandon + reap: all ${t.total} targets settled, idle ${idleDays}d`,
    );
  }

  // Bulk cleanup bar shown below the matrix when any closure is settled:
  // one confirm, then abandon + reap each in turn. Per-closure failures
  // are tallied rather than aborting the run, so one wedged reap does not
  // strand the rest.
  function cleanupAllBar(settled) {
    const totalBytes = settled.reduce((s, c) => s + (c.disk_bytes || 0), 0);
    const bar = h("div", { class: "closures-cleanup-all" });
    bar.appendChild(
      decideBtn(
        `clean up all ${settled.length} settled closures`,
        "no",
        async () => {
          const go = await modalConfirm({
            title: "clean up all settled closures",
            message:
              `Reap all ${settled.length} settled closures (abandoning any still active), freeing ` +
              `~${fmtBytes(totalBytes)} of store + build logs? Journal history ` +
              `is kept; the on-disk artifacts cannot be restored.`,
            confirmLabel: "abandon + reap all",
            danger: true,
          });
          if (!go) return false;
          let freed = 0;
          let done = 0;
          const failed = [];
          for (const c of settled) {
            const idle = closureSettledIdle(c);
            try {
              const r = await abandonAndReap(c, `settled + idle ${idle}d (bulk web cleanup)`);
              freed += (r && r.bytes_freed) || 0;
              done += 1;
            } catch (e) {
              failed.push(c.name);
            }
          }
          const tail = failed.length
            ? ` ${failed.length} failed: ${failed.slice(0, 5).join(", ")}${failed.length > 5 ? " ..." : ""}.`
            : "";
          await modalInfo(
            "cleanup complete",
            `Cleaned up ${done} of ${settled.length}, freed ${fmtBytes(freed)}.${tail}`,
          );
          return true;
        },
        null,
        `abandon + reap all ${settled.length} settled closures (~${fmtBytes(totalBytes)})`,
      ),
    );
    return bar;
  }

  // Touch a settled closure back into active rotation. It is already
  // active, so resume alone would 409 -- pause then resume just refreshes
  // updated_at (safe: a settled closure has nothing in flight to
  // interrupt), which drops it off the cleanup-ready list.
  function reactivateBtn(c) {
    const enc = encodeURIComponent(c.name);
    return decideBtn(
      "reactivate",
      "ok",
      async () => {
        await apiPost(`/designer/v1/closures/${enc}/pause`, {});
        return apiPost(`/designer/v1/closures/${enc}/resume`, {});
      },
      null,
      "refresh activity so it is no longer flagged for cleanup",
    );
  }

  // Targets a flush would write: reviewed, gated, and sitting at
  // `accepted` with nothing yet in canonical. Same set the server
  // computes; the UI only needs it for the count and the confirm list.
  function stagedTargets(c) {
    return (c.targets || []).filter((t) => t.state === "accepted");
  }

  // A confirm body: what the batch does, then every staged target.
  function stagedConfirmBody(staged, text) {
    return h(
      "div",
      { class: "modal-msg" },
      h("p", null, text),
      h("div", { class: "stage-flush-list" },
        staged.map((t) => h("div", { class: "id-target" }, t.name))),
    );
  }

  // The stage-mode header for a closure: a toggle, an explanation of
  // what accept currently means, and -- once anything is staged -- the
  // flush that lands the whole batch. The per-proposal accept/reject
  // buttons are deliberately unchanged; this bar is what tells the
  // operator where an accept will land.
  function stageModeBar(c) {
    const enc = encodeURIComponent(c.name);
    const staged = stagedTargets(c);
    const on = !!c.stage_mode;
    const bar = h("div", { class: on ? "stage-mode-bar on" : "stage-mode-bar" });

    bar.appendChild(
      h(
        "span",
        { class: "stage-mode-label" },
        on ? "STAGE MODE" : "stage mode off",
      ),
    );
    bar.appendChild(
      h(
        "span",
        { class: "stage-mode-hint" },
        on
          ? "accept reviews + gates a recipe and holds it; nothing reaches canonical until you flush"
          : "accept promotes each recipe to canonical immediately",
      ),
    );
    bar.appendChild(
      decideBtn(
        on ? "turn stage mode off" : "turn stage mode on",
        on ? null : "ok",
        () => apiPost(`/designer/v1/closures/${enc}/stage-mode`, { enabled: !on }),
        null,
        on
          ? "resume promoting on accept; this is not an undo -- already-staged recipes stay staged until flushed or backed out"
          : "hold accepted recipes so they can be promoted as one batch",
      ),
    );

    if (staged.length) {
      bar.appendChild(
        decideBtn(
          `promote ${staged.length} staged`,
          "ok",
          async () => {
            const msg = stagedConfirmBody(
              staged,
              `Write all ${staged.length} staged recipes into ` +
                `${c.registry || "the default registry"} and promote them ` +
                `as one batch? Every one has already passed its promotion ` +
                `gates. The flush is all-or-nothing: if any member fails, ` +
                `the tree is restored and nothing is promoted.`,
            );
            const go = await modalConfirm({
              title: `promote ${staged.length} staged recipes`,
              message: msg,
              confirmLabel: `promote all ${staged.length}`,
            });
            if (!go) return false;
            const r = await apiPost(`/designer/v1/closures/${enc}/flush`, {});
            const flushed = (r && r.flushed) || [];
            const held = (r && r.held) || [];
            const tail = held.length
              ? ` ${held.length} held: ${held.map((x) => x.name).join(", ")}.`
              : "";
            await modalInfo(
              "flush complete",
              `Promoted ${flushed.length} of ${staged.length}.${tail}`,
            );
            return true;
          },
          null,
          `promote all ${staged.length} staged recipes in one transaction`,
        ),
      );
      bar.appendChild(
        decideBtn(
          `back out ${staged.length} staged`,
          "no",
          async () => {
            const msg = stagedConfirmBody(
              staged,
              `Take back all ${staged.length} staged acceptances? Each returns ` +
                `to "proposed" with its proposal re-opened for review. Nothing ` +
                `is unwritten -- a staged accept never reached canonical -- and ` +
                `the closure can then be abandoned or reviewed again. All or ` +
                `nothing: if one member is mid-promotion, none are backed out.`,
            );
            const go = await modalConfirm({
              title: `back out ${staged.length} staged acceptances`,
              message: msg,
              confirmLabel: `back out all ${staged.length}`,
            });
            if (!go) return false;
            const r = await apiPost(`/designer/v1/closures/${enc}/revert-staged`, {});
            const reverted = (r && r.reverted) || [];
            await modalInfo(
              "staged acceptances backed out",
              `Returned ${reverted.length} of ${staged.length} to proposed.`,
            );
            return true;
          },
          null,
          `take back all ${staged.length} staged acceptances in one transaction; nothing reaches canonical`,
        ),
      );
    }
    return bar;
  }

  // `onPage` is the closure's own page: a closure abandoned there is done
  // with, so the view goes back to the list instead of staying on it.
  function closureActions(c, onPage) {
    const enc = encodeURIComponent(c.name);
    const leave = onPage
      ? () => {
          window.location.hash = "#/closures";
        }
      : null;
    const post = (action) => apiPost(`/designer/v1/closures/${enc}/${action}`, {});
    const abandon = decideBtn("abandon", "no", async () => {
      const v = await modalForm({
        title: `abandon ${c.name}`,
        submitLabel: "abandon",
        danger: true,
        fields: [
          {
            key: "reason",
            label: "reason",
            required: true,
            canned: ["completed work", "superseded", "no longer needed"],
          },
        ],
      });
      if (!v) return false;
      return apiPost(`/designer/v1/closures/${enc}/abandon`, { reason: v.reason.trim() });
    }, leave);
    if (c.state === "active") {
      const idle = closureSettledIdle(c);
      // Settled rows swap the normal pause/abandon pair for the two that
      // actually apply -- reactivate (keep it) or clean up (drop it).
      if (idle != null) return [reactivateBtn(c), cleanupBtn(c, idle, leave)];
      return [decideBtn("pause", null, () => post("pause")), abandon];
    }
    if (c.state === "paused") {
      return [decideBtn("resume", "ok", () => post("resume")), abandon];
    }
    if (c.state === "abandoned" || c.state === "completed") {
      return [
        decideBtn("reap", "no", async () => {
          let bytes = null;
          try {
            const est = await apiGet(`/designer/v1/closures/${enc}/reclaimable`);
            if (est && est.eligible === false) {
              await modalInfo(
                "not reap-eligible",
                `${c.name} is not reap-eligible (state ${est.state}).`,
              );
              return false;
            }
            if (est && typeof est.reclaimable_bytes === "number") bytes = est.reclaimable_bytes;
          } catch (_e) {
            /* estimate is best-effort; fall through to a generic confirm */
          }
          const sz = bytes != null ? fmtBytes(bytes) : "an unknown amount";
          const go = await modalConfirm({
            title: `reap ${c.name}`,
            message:
              `Frees ~${sz} of candidate dirs + build logs. ` +
              `Journal history is kept, but the on-disk artifacts cannot be restored.`,
            confirmLabel: "reap",
            danger: true,
          });
          if (!go) return false;
          const r = await post("reap");
          await modalInfo(
            `reaped ${c.name}`,
            `Freed ${fmtBytes((r && r.bytes_freed) || 0)} ` +
              `(${(r && r.candidate_dirs_removed) || 0} dirs, ${(r && r.logs_removed) || 0} logs).`,
          );
          return r;
        }),
      ];
    }
    return [];
  }

  // Closure-style circles (the header convergence-badge vocabulary) for
  // the in-flight target states: pending hollow-grey, blocked purple,
  // building yellow. Each badge is a glyph + count; zero buckets are
  // omitted, and an all-settled closure shows a lone en-dash.
  function targetBadges(t) {
    const items = [];
    const add = (cls, glyph, n, label) => {
      if (n > 0) {
        items.push(
          h("span", { class: `tbadge ${cls}`, title: `${n} ${label}` }, `${glyph} ${n}`),
        );
      }
    };
    add("tb-pending", "\u25CB", t.pending, "pending");
    add("tb-blocked", "\u25CF", t.blocked, "blocked");
    add("tb-building", "\u25CF", t.building, "building");
    if (!items.length) return null;
    return h("span", { class: "tbadges" }, ...items);
  }

  // The closure page's one-line tally, in the closures matrix's order:
  // in flight, then awaiting review, then terminal. Zero counts drop out.
  const CLOSURE_COUNT_STATES = [
    "pending", "building", "blocked", "proposed", "accepted", "promoted", "abandoned",
  ];

  function closureCounts(t) {
    if (!t || !t.total) return [" -- no targets"];
    const parts = CLOSURE_COUNT_STATES.filter((s) => t[s] > 0).map((s) =>
      h("span", { class: stateClass(s) }, `${t[s]} ${s}`),
    );
    const out = [` -- ${t.total} target${t.total === 1 ? "" : "s"}`];
    parts.forEach((p, i) => out.push(i ? ", " : ": ", p));
    return out;
  }

  // Anything a human could still promote, reject, unblock or abandon.
  // Terminal closures have none by definition.
  function closureHasWork(c) {
    if (c.state === "completed" || c.state === "abandoned") return false;
    const t = c.target_counts;
    return !!t && t.pending + t.building + t.blocked + t.proposed + t.accepted > 0;
  }

  // The closures matrix. State is not a column -- the action button
  // already encodes it (pause=active, resume=paused, reap=terminal), so
  // only a "paused" pill rides the name. The in-flight states collapse
  // into the `wip` badge cell; the terminal counts read proposed (gold,
  // needs review) / promoted / abandoned (muted) + total. pkgs/disk are
  // the server-computed per-closure scratch-store footprint.
  function renderClosuresTable(closures) {
    // Closures with nothing left to act on sink below the ones that do;
    // each group is newest first.
    const settledIdle = new Map(closures.map((c) => [c.id, closureSettledIdle(c)]));
    const created = (c) => Date.parse(c.created_at || "") || 0;
    const ordered = closures
      .slice()
      .sort(
        (a, b) =>
          (closureHasWork(b) ? 1 : 0) - (closureHasWork(a) ? 1 : 0) || created(b) - created(a),
      );
    return h(
      "table",
      { class: "designer-closures" },
      h(
        "thead",
        null,
        h(
          "tr",
          null,
          h("th", null, "actions"),
          h("th", null, "name"),
          h("th", null, "reg"),
          h("th", { title: "in-flight targets: pending / blocked / building" }, "wip"),
          h("th", { class: "num" }, "prop"),
          h("th", { class: "num" }, "prom"),
          h("th", { class: "num" }, "abnd"),
          h("th", { class: "num" }, "total"),
          h("th", { class: "num" }, "pkgs"),
          h("th", { class: "num" }, "disk"),
        ),
      ),
      h(
        "tbody",
        null,
        ordered.map((c) => {
          const t = c.target_counts;
          const idle = settledIdle.get(c.id);
          return h(
            "tr",
            idle != null ? { class: "closure-settled" } : null,
            h("td", { class: "actions" }, closureActions(c)),
            h(
              "td",
              null,
              h("a", { class: "id-closure", href: closureHref(c.name) }, c.name),
              c.state === "paused"
                ? h("span", { class: "closure-paused-pill", title: "paused" }, "paused")
                : null,
              idle != null
                ? h(
                    "span",
                    {
                      class: "closure-settled-pill",
                      title: `all targets terminal, idle ${idle}d -- ready to clean up`,
                    },
                    `settled ${idle}d`,
                  )
                : null,
            ),
            h(
              "td",
              null,
              c.registry ? h("span", { class: "id-registry" }, c.registry) : null,
            ),
            h("td", { class: "wip" }, targetBadges(t)),
            h("td", { class: "num cnum-proposed" }, t.proposed ? String(t.proposed) : ""),
            h("td", { class: "num cnum-promoted" }, t.promoted ? String(t.promoted) : ""),
            h("td", { class: "num cnum-abandoned" }, t.abandoned ? String(t.abandoned) : ""),
            h("td", { class: "num" }, t.total ? String(t.total) : ""),
            h("td", { class: "num" }, c.pkgs ? String(c.pkgs) : ""),
            h("td", { class: "num" }, c.disk_bytes ? fmtBytes(c.disk_bytes) : ""),
          );
        }),
      ),
    );
  }

  // The per-closure targets table. Multi-column, one row per target,
  // linking each to its target page. Rendered standalone on the closure
  // detail page (#/closures/<name>).
  // `opts.afterDecide(t, decision)` and `opts.afterResolve(t)` replace the
  // default whole-page re-render after a row's buttons act.
  function renderClosureTargetsTable(closure, opts) {
    const o = opts || {};
    return h(
      "table",
      { class: "designer-targets" },
      h(
        "thead",
        null,
        h(
          "tr",
          null,
          h("th", null, "actions"),
          h("th", null, "name"),
          h("th", null, "recipe"),
          h("th", null, "state"),
          h("th", null, "rank"),
          h("th", null, "attempts"),
          h("th", null, "updated"),
        ),
      ),
      h(
        "tbody",
        null,
        closure.targets.map((t) => {
          const recipeCell = t.has_recipe_path
            ? h(
                "td",
                null,
                h(
                  "a",
                  {
                    class: "id-recipe",
                    href: `#/candidates/${encodeURIComponent(closure.name)}/${encodeURIComponent(t.name)}`,
                  },
                  "edit",
                ),
              )
            : h("td", { class: "empty", title: "no recipe_path -- auto-seeded stub" }, "stub");
          const label = nvrChangeLabel(t.name, t.version, t.release, t.baseline);
          return h(
            "tr",
            { "data-target-id": t.id, "data-name": t.name, "data-state": t.state },
            h(
              "td",
              { class: "actions" },
              // A target is either awaiting approval (pending proposal)
              // or wedged on an open block -- never both. `blocked_on`
              // is cleared when the block resolves, so a non-null value
              // means the block is still actionable from here.
              t.pending_proposal_id
                ? proposalDecideButtons(
                    t.pending_proposal_id,
                    o.afterDecide && ((d) => o.afterDecide(t, d)),
                    PROPOSAL_DECIDE_TITLES,
                  )
                : t.blocked_on
                  ? blockResolveButtons(t.blocked_on, {
                      after: o.afterResolve && (() => o.afterResolve(t)),
                    })
                  : null,
            ),
            h(
              "td",
              { title: t.name },
              h("a", { class: "id-target", href: targetHref(t.id) }, label),
            ),
            recipeCell,
            h("td", { class: `target-state ${stateClass(t.state)}` }, t.state),
            h("td", null, String(t.topo_rank)),
            h("td", null, String(t.attempts_used)),
            h("td", null, fmtAgo(t.updated_at)),
          );
        }),
      ),
    );
  }

  // Pick a display label for a designer target. Prefers the
  // joined target.name (with -v-r when the recipe parses);
  // falls back to the abbreviated ULID. Matches the helper
  // already in use for blocks/proposals/attempts so all three
  // designer tables read the same way.
  // Wrap a designer-table target cell in a link to the per-target
  // detail page when target_id is present, else fall back to a
  // plain span (orphan rows without a target_id keep rendering).
  function targetCellLink(row, label) {
    if (row.target_id) {
      return h("a", { class: "id-target", href: targetHref(row.target_id) }, label);
    }
    return h("span", { class: "id-target" }, label);
  }

  // name-version-release with the part that differs from the registry's
  // baseline marked: the name for a new package, V-R for a version move,
  // R alone for a rebuild. Bare name when the recipe does not parse.
  function nvrChangeLabel(name, version, release, baseline) {
    let hl = null;
    if (baseline && baseline.kind === "new") hl = "n";
    else if (baseline && version != null && release != null) {
      if (String(baseline.version) !== String(version)) hl = "vr";
      else if (String(baseline.release) !== String(release)) hl = "r";
    }
    const mark = (on, text) => (on ? h("span", { class: "nvr-hl" }, text) : text);
    if (version == null || release == null) return h("span", null, mark(hl === "n", name));
    return h(
      "span",
      null,
      mark(hl === "n", name),
      "-",
      hl === "vr"
        ? mark(true, `${version}-${release}`)
        : h("span", null, String(version), "-", mark(hl === "r", String(release))),
    );
  }

  function designerTargetLabel(row) {
    if (row.target_name) {
      if (row.target_version != null && row.target_release != null) {
        return `${row.target_name}-${row.target_version}-${row.target_release}`;
      }
      return row.target_name;
    }
    return row.target_id ? `${row.target_id.slice(0, 10)}...` : "--";
  }

  // Character-based truncation for free-text and slug cells. CSS
  // ellipsis only fires on overflow against the column width, which
  // designer's auto-layout makes unpredictable; a hard cap keeps the
  // rendered cell bounded regardless. Full value stays in title.
  function ellipsize(s, n) {
    if (s == null || s === "") return s;
    const str = String(s);
    return str.length > n ? str.slice(0, n) + "..." : str;
  }

  // opts.afterDecide, when set, runs after a successful decision in
  // place of the default in-place re-render.
  // -- rust_plan groups -----------------------------------------------
  // A plan's members land all-or-none, so reviewing one is a single
  // decision spread over dozens of rows. One approve per plan (its root)
  // and per closure; a refusal that only waits on a sibling's approval
  // (an ABI cascade) clears in a later pass, so the loop repeats until a
  // pass approves nothing.
  const PLAN_DECIDED = new Set(["accepted", "promoted"]);

  function planGroups(plans, pendingByTarget, closureName) {
    return (plans || [])
      .filter((p) => !closureName || p.closure_name === closureName)
      .map((p) => {
        const live = p.members.filter((m) => m.state !== "abandoned");
        const pending = live
          .filter((m) => pendingByTarget.has(m.target_id))
          .map((m) => ({ id: pendingByTarget.get(m.target_id), name: m.name }));
        const held = live.filter((m) => !PLAN_DECIDED.has(m.state) && !pendingByTarget.has(m.target_id));
        return { plan: p, live, pending, held, decided: live.filter((m) => PLAN_DECIDED.has(m.state)).length };
      })
      .filter((g) => g.pending.length);
  }

  async function approveMany(btn, items, what, after) {
    const names = items.map((x) => x.name).sort();
    const ok = await modalConfirm({
      title: `approve ${items.length} proposal${items.length === 1 ? "" : "s"}`,
      message: h(
        "div",
        null,
        h("p", { class: "modal-msg" }, `Approve every pending proposal of ${what}. Gate refusals are skipped and listed afterwards; nothing is approved with an override.`),
        h("p", { class: "mono" }, ellipsize(names.join(", "), 1200)),
      ),
      confirmLabel: `approve ${items.length}`,
    });
    if (!ok) return;
    const label = btn.textContent;
    btn.disabled = true;
    let left = items.slice();
    let done = 0;
    let errors = new Map();
    for (;;) {
      const before = left.length;
      const next = [];
      errors = new Map();
      for (const it of left) {
        btn.textContent = `approving ${done + 1}/${items.length}...`;
        try {
          await apiPost(`/designer/v1/proposals/${encodeURIComponent(it.id)}/decide`, { decision: "approve" });
          done++;
        } catch (e) {
          next.push(it);
          errors.set(it.name, String((e && e.message) || e));
        }
      }
      left = next;
      if (!left.length || left.length === before) break;
    }
    btn.textContent = label;
    if (left.length) {
      await modalInfo(
        `${done} approved, ${left.length} refused`,
        h(
          "div",
          null,
          h("p", { class: "modal-msg" }, "These were not approved; open each one to see its gate:"),
          h("ul", null, left.map((it) => h("li", { class: "mono" }, `${it.name}: ${errors.get(it.name) || "refused"}`))),
        ),
      );
    }
    if (after) await after();
    else await route({ keepScroll: true });
  }

  function renderPlanApprovals(groups, opts) {
    if (!groups.length) return null;
    const o = opts || {};
    const sec = h("div", { class: "plan-approvals" });
    const byClosure = new Map();
    for (const g of groups) {
      if (!byClosure.has(g.plan.closure_name)) byClosure.set(g.plan.closure_name, []);
      byClosure.get(g.plan.closure_name).push(g);
    }
    for (const [closure, gs] of byClosure) {
      if (gs.length < 2) continue;
      const all = gs.flatMap((g) => g.pending);
      const btn = h("button", {
        class: "act ok",
        type: "button",
        title: `Approve the pending proposals of all ${gs.length} plans in ${closure}.`,
        onclick: () => approveMany(btn, all, `the ${gs.length} rust_plan groups in ${closure}`, o.after),
      }, `approve all ${all.length}`);
      sec.appendChild(h("p", null, btn, ` every plan in ${closure} (${gs.length} roots)`));
    }
    const rootLabel = (p) => {
      const r = p.roots.slice(0, 3).join(", ");
      return p.roots.length > 3 ? `${r} +${p.roots.length - 3}` : r || "--";
    };
    sec.appendChild(
      h(
        "table",
        { class: "designer-plans" },
        h(
          "thead",
          null,
          h(
            "tr",
            null,
            h("th", null, "actions"),
            h("th", null, "root"),
            o.closure ? null : h("th", null, "closure"),
            h("th", null, "pending"),
            h("th", null, "decided"),
            h("th", null, "still building or blocked"),
          ),
        ),
        h(
          "tbody",
          null,
          groups.map((g) => {
            const btn = h("button", {
              class: "act ok",
              type: "button",
              title: `Approve the ${g.pending.length} pending proposal(s) of plan ${g.plan.plan_id}.`,
              onclick: () => approveMany(btn, g.pending, `the rust_plan group of ${rootLabel(g.plan)}`, o.after),
            }, `approve ${g.pending.length}`);
            return h(
              "tr",
              null,
              h("td", { class: "actions" }, btn),
              h("td", { title: `${g.plan.plan_id}: ${g.plan.roots.join(", ")}` }, rootLabel(g.plan)),
              o.closure
                ? null
                : h("td", { class: "closure" }, h("a", { class: "id-closure", href: closureHref(g.plan.closure_name) }, g.plan.closure_name)),
              h("td", { class: "num" }, String(g.pending.length)),
              h("td", { class: "num" }, `${g.decided}/${g.live.length}`),
              g.held.length
                ? h("td", { class: "warn", title: g.held.map((m) => `${m.name} (${m.state})`).join(" | ") },
                  `${g.held.length}: ${g.held.slice(0, 6).map((m) => m.name).join(", ")}${g.held.length > 6 ? ", ..." : ""}`)
                : h("td", { class: "muted" }, "-"),
            );
          }),
        ),
      ),
    );
    return sec;
  }

  function renderProposalsTable(proposals, opts) {
    const afterDecide = opts && opts.afterDecide;
    return h(
      "table",
      { class: "designer-proposals" },
      h(
        "thead",
        null,
        h(
          "tr",
          null,
          h("th", null, "actions"),
          h("th", null, "target"),
          h("th", null, "closure"),
          h("th", null, "when"),
          h("th", null, "rationale"),
        ),
      ),
      h(
        "tbody",
        null,
        proposals.map((p) => {
          const targetTitle = [
            p.target_name || null,
            p.target_id ? `id=${p.target_id}` : null,
          ].filter(Boolean).join(" ");
          // Same table renders both pending and already-decided
          // proposals (e.g. on the target detail page). For decided
          // ones, hide the action buttons -- approve/withdraw/reject
          // on something already approved is a footgun (server 4xxes
          // it but the operator only sees the buttons not going away)
          // -- and show a state badge with decided_by instead.
          const actionCell = p.state === "pending"
            ? proposalDecideButtons(p.id, afterDecide)
            : h(
                "span",
                {
                  class: stateClass(p.state),
                  title: p.decision_note || "",
                },
                `${p.state}${p.decided_by ? ` by ${p.decided_by}` : ""}`,
              );
          return h(
            "tr",
            null,
            h("td", { class: "actions" }, actionCell),
            h("td", { title: targetTitle },
              targetCellLink(
                p,
                p.target_name
                  ? nvrChangeLabel(p.target_name, p.target_version, p.target_release, p.baseline)
                  : designerTargetLabel(p),
              ),
            ),
            h(
              "td",
              { class: "closure" },
              p.closure_name
                ? h("a", { class: "id-closure", href: closureHref(p.closure_name) }, p.closure_name)
                : "--",
            ),
            h("td", null, fmtAgo(p.decided_at || p.created_at)),
            h("td", { class: "rationale", title: p.rationale || "" }, ellipsize(p.rationale, 120)),
          );
        }),
      ),
    );
  }

  function renderBlocksTable(blocks) {
    return h(
      "table",
      { class: "designer-blocks" },
      h(
        "thead",
        null,
        h(
          "tr",
          null,
          h("th", null, "actions"),
          h("th", null, "kind"),
          h("th", null, "target"),
          h("th", null, "closure"),
          h("th", null, "when"),
          h("th", null, "summary"),
        ),
      ),
      h(
        "tbody",
        null,
        blocks.map((b) => {
          // Label + tooltip come from the shared helper so blocks,
          // proposals, and attempts read identically.
          const targetTitle = [
            b.target_name || null,
            b.target_id ? `id=${b.target_id}` : null,
          ].filter(Boolean).join(" ");
          return h(
            "tr",
            null,
            h(
              "td",
              { class: "actions" },
              ...blockResolveButtons(b.id),
            ),
            h("td", { class: "kind" }, b.kind),
            h("td", { title: targetTitle },
              targetCellLink(b, designerTargetLabel(b)),
            ),
            h("td", { class: "closure", title: b.closure_id ? `id=${b.closure_id}` : "" },
              b.closure_name
                ? h("a", { class: "id-closure", href: closureHref(b.closure_name) }, b.closure_name)
                : "",
            ),
            h("td", null, fmtAgo(b.created_at)),
            h("td", { class: "summary", title: b.summary || "" }, ellipsize(b.summary, 120)),
          );
        }),
      ),
    );
  }

  // -- Review diff (proposal_diff core, via designer-api) ------------
  //
  // One renderer for an attempt's (or proposal's winning attempt's)
  // diff against the target repo's current version of the same
  // package: provenance FROM box, destination TO box, the full
  // root-first mutation chain, the per-file recipe diff, and the
  // per-subpackage pkg-meta diff + file-contents delta. Used both on
  // the pending-proposal panel and per-attempt-row on the target page.

  // Colorize a unified diff into per-line spans (ASCII +/-/@ markers).
  function renderUnidiff(text) {
    const pre = h("pre", { class: "unidiff" });
    for (const line of String(text).split("\n")) {
      let cls = null;
      // File headers are exactly "+++ " / "--- " (3 markers + space).
      // Anchor on the space so a diff *of a patch file* -- whose own
      // "+++ b/.." line gets an outer "+" making "++++ b/.." -- is
      // coloured as an addition, not mistaken for a header.
      if (line.startsWith("+++ ") || line.startsWith("--- ")) cls = "diff-file";
      else if (line.startsWith("@@")) cls = "diff-hunk";
      else if (line.startsWith("+")) cls = "diff-add";
      else if (line.startsWith("-")) cls = "diff-del";
      pre.appendChild(h("span", { class: cls }, line + "\n"));
    }
    return pre;
  }

  function diffKindBadge(kind) {
    const upd = kind === "update";
    return h(
      "span",
      { class: upd ? "diff-badge upd" : "diff-badge new" },
      upd ? "UPDATE" : "NEW",
    );
  }

  // Split a `name-version-release` string into {version, release} by
  // stripping the known source name and breaking at the last dash.
  function splitVr(nvr, name) {
    if (!nvr) return null;
    let vr = nvr;
    const prefix = name ? name + "-" : null;
    if (prefix && vr.startsWith(prefix)) vr = vr.slice(prefix.length);
    const i = vr.lastIndexOf("-");
    if (i < 0) return { version: vr, release: "" };
    return { version: vr.slice(0, i), release: vr.slice(i + 1) };
  }

  // Pick a representative new / baseline V-R from the subpackages -- all
  // share the source recipe's N-V-R, so the first non-empty wins.
  function diffVrParts(diff) {
    const name = diff.target_name;
    let newNvr = null;
    let baseNvr = null;
    for (const s of diff.subpackages || []) {
      if (s.new_nvr && !newNvr) newNvr = s.new_nvr;
      if (s.baseline_nvr && !baseNvr) baseNvr = s.baseline_nvr;
      if (newNvr && baseNvr) break;
    }
    return { from: splitVr(baseNvr, name), to: splitVr(newNvr, name) };
  }

  // Render `5.3-2 -> 5.3-3` for an update (or just `5.3-3` for a new
  // package), highlighting the component that actually changed: the
  // version if it moved, otherwise the release.
  function renderVrDelta(diff) {
    const { from, to } = diffVrParts(diff);
    if (!to) return null;
    // No baseline (NEW package): nothing to diff, so highlight nothing.
    const hl = !from ? null : from.version !== to.version ? "v" : "r";
    const fmt = (vr) =>
      h(
        "span",
        { class: "vr" },
        h("span", { class: hl === "v" ? "vr-hl" : null }, vr.version),
        "-",
        h("span", { class: hl === "r" ? "vr-hl" : null }, vr.release),
      );
    if (!from) return h("span", { class: "vr-delta" }, fmt(to));
    return h("span", { class: "vr-delta" }, fmt(from), " -> ", fmt(to));
  }

  function renderDiffFromTo(diff) {
    const prov = diff.provenance || {};
    const author = prov.author || {};
    const dest = diff.destination || {};
    const authorLabel = author.kind || "--";
    const from = h(
      "dl",
      { class: "review-dl" },
      h("dt", null, "closure"),
      h("dd", null, h("a", { class: "id-closure", href: prov.closure_name ? closureHref(prov.closure_name) : "#/designer" }, prov.closure_name || prov.closure_id || "--")),
      h("dt", null, "author"),
      h("dd", null, authorLabel),
      h("dt", null, "attempt"),
      h(
        "dd",
        null,
        `${shortHash(diff.attempt_id)} (${prov.attempt_ordinal} of ${prov.attempts_total})` +
          (prov.verdict ? ` -- ${prov.verdict}` : ""),
      ),
    );
    const to = h(
      "dl",
      { class: "review-dl" },
      h("dt", null, "registry"),
      h("dd", null, dest.registry ? h("span", { class: "id-registry" }, dest.registry) : "--"),
      h("dt", null, "recipe dest"),
      h("dd", { class: "path" }, dest.recipe_dest || "--"),
      h("dt", null, "stage repo"),
      h("dd", null, dest.stage_repo ? h("span", { class: "id-repo" }, dest.stage_repo) : "--"),
    );
    return h(
      "div",
      { class: "review-fromto" },
      h("div", { class: "review-box" }, h("h4", null, "FROM"), from),
      h("div", { class: "review-box" }, h("h4", null, "TO"), to),
    );
  }

  function renderMutationChain(chain) {
    if (!chain || !chain.length) return null;
    const wrap = h("div", { class: "mutation-chain" });
    chain.forEach((step, i) => {
      wrap.appendChild(
        h(
          "details",
          { class: "chain-step", open: i === chain.length - 1 },
          h(
            "summary",
            null,
            h("span", { class: "chain-ord" }, `#${i + 1}`),
            " ",
            h("span", { class: "id-target" }, shortHash(step.attempt_id)),
            step.verdict ? h("span", { class: "chain-verdict" }, ` ${step.verdict}`) : null,
          ),
          h("pre", { class: "toml" }, step.mutation || "{}"),
        ),
      );
    });
    return wrap;
  }

  function renderRecipeDiffSection(recipe) {
    const wrap = h("div", { class: "recipe-diff" });
    // Only changed files are interesting; an unchanged recipe file is
    // noise on a review page.
    const files = ((recipe && recipe.files) || []).filter(
      (f) => f.status !== "unchanged",
    );
    if (!files.length) {
      wrap.appendChild(h("p", { class: "empty" }, "(no recipe changes)"));
      return wrap;
    }
    for (const f of files) {
      let body;
      // Every changed text file carries a unidiff (added = all-+,
      // removed = all--, modified = the hunks); render them all with
      // the same per-line colouring. Notes cover binary files.
      if (f.unidiff) body = renderUnidiff(f.unidiff);
      else if (f.note) body = h("p", { class: "note" }, f.note);
      else if (f.new_text != null) body = h("pre", { class: "toml" }, f.new_text);
      else if (f.status === "removed") {
        body = h("p", { class: "note" }, "(removed -- in target repo, dropped by this proposal)");
      } else body = h("p", { class: "note" }, "(no diff)");
      const open = f.status === "modified" || f.status === "added";
      wrap.appendChild(
        h(
          "details",
          { class: `recipe-file df-${f.status}`, open },
          h(
            "summary",
            null,
            h("span", { class: "recipe-file-name" }, f.name),
            " ",
            h("span", { class: `df-tag df-${f.status}` }, f.status),
          ),
          body,
        ),
      );
    }
    return wrap;
  }

  // A <details> whose (potentially large) <pre> body is built only on
  // first expand. Keeps the DOM light when a diff carries dozens of
  // subpackages with hundreds of file lines each (glibc: ~0.7 MB).
  function lazyPre(summary, getText, cls) {
    let loaded = false;
    const det = h("details", { class: "recipe-file" }, h("summary", null, summary));
    det.addEventListener("toggle", () => {
      if (det.open && !loaded) {
        loaded = true;
        det.appendChild(h("pre", { class: cls || "toml" }, getText()));
      }
    });
    return det;
  }

  // Package-level semantic contents diff (the headline): subpackage
  // set delta + a unified, path-sorted file table. Status glyph + a
  // single "change" column listing only the attributes that differ
  // (type/mode/owner/subpkg/symlink-target); size/sha churn alone
  // never makes a row.
  // ls-style permission string from a pkg-meta kind + octal mode.
  // Symlinks carry no stored mode (always lrwxrwxrwx); directories get
  // a leading "d"; setuid/setgid/sticky render s/S, t/T in the exec
  // slot exactly as ls(1) does.
  function lsPerms(kind, mode) {
    if (kind === "symlink") return "lrwxrwxrwx";
    const m = mode == null ? 0 : mode;
    const type = kind === "directory" ? "d" : "-";
    const bit = (n) => (m >> n) & 1;
    const triad = (r, w, x, special, lc) =>
      (bit(r) ? "r" : "-") +
      (bit(w) ? "w" : "-") +
      (special ? (bit(x) ? lc : lc.toUpperCase()) : bit(x) ? "x" : "-");
    return (
      type +
      triad(8, 7, 6, bit(11), "s") +
      triad(5, 4, 3, bit(10), "s") +
      triad(2, 1, 0, bit(9), "t")
    );
  }

  // Dependency-relation delta (requires / provides / conflicts) folded
  // across subpackages. A soname requirement gained or dropped (a
  // rebuild relinking libcrypt.so.1 -> libcrypt.so.2) is a tier-1
  // review signal, so it sits next to the subpackage-set delta as its
  // own printf-style block: "<+/-> <relation> [subpkg] namespace:name
  // <constraint>", whole line coloured by sign. "(unchanged)" when no
  // relation moved.
  function renderDepsDelta(deps) {
    const head = h("p", { class: "cd-deps" }, "dependencies: ");
    if (!deps.length) {
      head.appendChild(h("span", { class: "note" }, "(unchanged)"));
      return head;
    }
    const pre = h("pre", { class: "cd-lines" });
    for (const d of deps) {
      const sub = `[${d.subpkg}]`.padEnd(14);
      const cap = d.constraint ? `${d.capability} ${d.constraint}` : d.capability;
      const line = `${d.sign} ${String(d.relation).padEnd(9)} ${sub} ${cap}\n`;
      pre.appendChild(h("span", { class: d.sign === "+" ? "cd-add" : "cd-del" }, line));
    }
    const wrap = h("div");
    wrap.appendChild(head);
    wrap.appendChild(pre);
    return wrap;
  }

  function renderPackageContentsDiff(c) {
    const wrap = h("div", { class: "pkg-contents-diff" });
    const head = h("p", { class: "cd-subpkgs" }, "subpackages: ");
    const chips = [];
    (c.subpkgs_added || []).forEach((s) =>
      chips.push(h("span", { class: "cd-add" }, `+[${s}]`)));
    (c.subpkgs_removed || []).forEach((s) =>
      chips.push(h("span", { class: "cd-del" }, `-[${s}]`)));
    if (chips.length) {
      chips.forEach((chip, i) => {
        if (i) head.appendChild(document.createTextNode(" "));
        head.appendChild(chip);
      });
    } else {
      head.appendChild(h("span", { class: "note" }, "(unchanged)"));
    }
    wrap.appendChild(head);
    // Too large to parse: absent from the rows and deps below, not unchanged.
    const notCompared = c.not_compared || [];
    if (notCompared.length) {
      wrap.appendChild(h("p", { class: "note" },
        `not compared (pkg-meta too large to parse): ${notCompared.map((s) => `[${s}]`).join(" ")}`));
    }
    wrap.appendChild(renderDepsDelta(c.deps || []));

    const rows = c.rows || [];
    if (!rows.length) {
      wrap.appendChild(h("p", { class: "note" },
        notCompared.length ? "(no file changes in the compared subpackages)" : "(no file changes)"));
      return wrap;
    }
    // One printf-style monospace line per row, whole line coloured by
    // sign: "<+/-> [subpkg]<pad20> <perms10> <uid:gid> <size10> <path>".
    // No columns -- the fields are space-aligned in a single <pre>.
    const pre = h("pre", { class: "cd-lines" });
    for (const r of rows) {
      const sub = `[${r.subpkg}]`.padEnd(20);
      // Align on the colon: uid right-justified, gid left-justified, so
      // 0:0 and 23123:23123 keep the colon (and the path) in column.
      const own = `${String(r.uid).padStart(8)}:${String(r.gid).padEnd(8)}`;
      const path = r.target ? `${r.path} -> ${r.target}` : r.path;
      const size = String(r.size == null ? "-" : r.size).padStart(10);
      const line = `${r.sign} ${sub} ${lsPerms(r.kind, r.mode)} ${own} ${size}  ${path}\n`;
      pre.appendChild(h("span", { class: r.sign === "+" ? "cd-add" : "cd-del" }, line));
    }
    wrap.appendChild(pre);
    return wrap;
  }

  function renderSubpkgDiffSection(subs) {
    const wrap = h("div", { class: "subpkg-diff" });
    if (!subs || !subs.length) {
      wrap.appendChild(h("p", { class: "empty" }, "(no build outputs for this attempt)"));
      return wrap;
    }
    const sorted = subs.slice().sort(
      (a, b) =>
        compareSubpkgNames(a.subpkg, b.subpkg) ||
        (a.arch || "").localeCompare(b.arch || ""),
    );
    sorted
      .filter((s) => !isLangSubpkg(s.subpkg))
      .forEach((s) => wrap.appendChild(subpkgDiffBox(s)));
    const lang = sorted.filter((s) => isLangSubpkg(s.subpkg));
    if (lang.length) {
      const count = new Set(lang.map((s) => s.subpkg)).size;
      const det = h(
        "details",
        { class: "lang-section" },
        h("summary", null, `lang/* (${count} subpackage${count === 1 ? "" : "s"})`),
      );
      lang.forEach((s) => det.appendChild(subpkgDiffBox(s)));
      wrap.appendChild(det);
    }
    return wrap;
  }

  function subpkgDiffBox(s) {
    const head = `${s.subpkg}/${s.arch}  ${s.new_nvr || "--"}` +
      (s.baseline_nvr ? `  (was ${s.baseline_nvr})` : "");
    const box = h("div", { class: "subpkg-box" }, h("h4", null, head));
    if (s.note) box.appendChild(h("p", { class: "note" }, s.note));
    if (s.unidiff) {
      box.appendChild(
        h(
          "details",
          { class: "recipe-file", open: true },
          h("summary", null, "pkg-meta diff"),
          renderUnidiff(s.unidiff),
        ),
      );
    }
    if (s.new_pkgmeta_text != null) {
      box.appendChild(lazyPre("full pkg-meta", () => s.new_pkgmeta_text));
    }
    // The per-file added/removed/changed view now lives in the
    // package-level contents diff above (renderPackageContentsDiff);
    // these boxes carry only the raw pkg-meta unidiff + full text.
    return box;
  }

  function renderAttemptDiff(diff) {
    const wrap = h("div", { class: "attempt-diff" });
    wrap.appendChild(
      h(
        "div",
        { class: "diff-title" },
        diffKindBadge(diff.kind),
        " ",
        h("span", { class: "id-target" }, diff.target_name || diff.target_id),
        renderVrDelta(diff),
      ),
    );
    wrap.appendChild(renderDiffFromTo(diff));
    // Mutation chain deliberately not rendered here: the target page
    // shows it once as its own section under build outputs.
    wrap.appendChild(h("h5", null, "recipe"));
    wrap.appendChild(renderRecipeDiffSection(diff.recipe));
    wrap.appendChild(h("h5", null, "package"));
    if (diff.contents) {
      wrap.appendChild(renderPackageContentsDiff(diff.contents));
    }
    // Raw per-subpackage pkg-meta (unidiff + full text), collapsed --
    // the semantic table above is the headline.
    const raw = h(
      "details",
      { class: "subpkg-raw" },
      h("summary", null, "per-subpackage pkg-meta"),
    );
    raw.appendChild(renderSubpkgDiffSection(diff.subpackages));
    wrap.appendChild(raw);
    return wrap;
  }

  // Lazily fetch + render a diff into a container element. `kind` is
  // "attempts" or "proposals".
  function renderDiffPanel(kind, id) {
    const body = h("div", { class: "diff-panel" });
    body.appendChild(renderLoading());
    apiGet(`/designer/v1/${kind}/${encodeURIComponent(id)}/diff`)
      .then((d) => {
        clear(body);
        body.appendChild(renderAttemptDiff(d));
      })
      .catch((e) => {
        clear(body);
        body.appendChild(
          h("div", { class: "err" }, `diff unavailable: ${(e && e.message) || e}`),
        );
      });
    return body;
  }

  // A click-to-load <details> wrapping a diff panel. Used for the
  // pending-proposal review so a glibc-sized target page doesn't fetch
  // ~0.7 MB on every load -- the operator opens it when reviewing.
  function renderLazyDiff(label, kind, id) {
    let loaded = false;
    const det = h(
      "details",
      { class: "target-section" },
      h("summary", null, label),
    );
    det.addEventListener("toggle", () => {
      if (det.open && !loaded) {
        loaded = true;
        det.appendChild(renderDiffPanel(kind, id));
      }
    });
    return det;
  }

  // Toggle a full-width diff row beneath an attempts-table row.
  function toggleAttemptDiffRow(btn, attemptId) {
    const tr = btn.closest("tr");
    if (!tr) return;
    const next = tr.nextElementSibling;
    if (next && next.classList.contains("attempt-diff-row")) {
      next.remove();
      btn.textContent = "diff";
      return;
    }
    const cell = h("td", { colspan: String(tr.children.length) });
    cell.appendChild(renderDiffPanel("attempts", attemptId));
    const row = h("tr", { class: "attempt-diff-row" }, cell);
    tr.parentNode.insertBefore(row, tr.nextElementSibling);
    btn.textContent = "hide";
  }

  function renderAttemptsTable(attempts) {
    return h(
      "table",
      { class: "designer-attempts" },
      h(
        "thead",
        null,
        h(
          "tr",
          null,
          h("th", null, ""),
          h("th", null, "build"),
          h("th", null, "target"),
          // `parent` is only navigationally useful on the target
          // detail page (parent attempts are sibling rows above);
          // on the main #/designer recent_attempts table it's still
          // informational ("this attempt is a retry of X") even if
          // the scroll-to misses because X isn't in the visible set.
          h("th", null, "parent"),
          h("th", null, "verdict"),
          h("th", null, "budget"),
          h("th", null, "when"),
        ),
      ),
      h(
        "tbody",
        null,
        attempts.map((a) => {
          const targetTitle = [
            a.target_name || null,
            a.target_id ? `id=${a.target_id}` : null,
          ].filter(Boolean).join(" ");
          // data-attempt-id pairs with attemptParentChip's onclick
          // so clicking the parent chip finds the parent row in the same
          // table and scrolls/highlights it. No hash mutation so we
          // don't trigger the SPA's hashchange router.
          return h(
            "tr",
            { "data-attempt-id": a.id },
            h(
              "td",
              null,
              h(
                "button",
                {
                  class: "act",
                  title: "show this attempt's recipe + pkg-meta diff vs the target repo",
                  onclick: (ev) => toggleAttemptDiffRow(ev.currentTarget, a.id),
                },
                "diff",
              ),
            ),
            h(
              "td",
              { title: a.run_id || "" },
              a.run_id
                ? h(
                    "a",
                    {
                      // Designer-driven attempts are scratch
                      // dispatches by design (designer iterates
                      // on candidate recipes before promotion).
                      class: "id-build-scratch",
                      href: `#/builds/${encodeURIComponent(a.run_id)}`,
                    },
                    a.run_id,
                  )
                : "--",
            ),
            h("td", { title: targetTitle },
              targetCellLink(a, designerTargetLabel(a)),
            ),
            h("td", null, attemptParentChip(a)),
            h(
              "td",
              { class: a.verdict === "fail" ? stateClass("failed") : null },
              a.verdict || "--",
            ),
            h("td", null, a.budget_class || "--"),
            h("td", null, fmtAgo(a.created_at)),
          );
        }),
      ),
    );
  }

  // Render the parent-attempt indicator inside the attempts table's
  // `parent` column. When parent_id is set, build an anchor that on
  // click finds the sibling row with matching data-attempt-id,
  // scrolls it into view, and briefly flashes `attempt-row-highlight`
  // so the operator sees where the chain leads. Falls back to "--"
  // (root attempts).
  //
  // The href stays "#" with preventDefault so the SPA's hashchange
  // router isn't disturbed -- a real href like `#attempt-...` would
  // reroute to a not-found view.
  function attemptParentChip(a) {
    if (!a.parent_id) return "--";
    const short = shortHash(a.parent_id);
    return h(
      "a",
      {
        class: "attempt-parent",
        href: "#",
        title: `retry of ${a.parent_id}`,
        onclick: (ev) => {
          ev.preventDefault();
          const sel = `tr[data-attempt-id="${cssEscape(a.parent_id)}"]`;
          const row = document.querySelector(sel);
          if (!row) return;
          row.scrollIntoView({ behavior: "smooth", block: "center" });
          row.classList.add("attempt-row-highlight");
          setTimeout(() => row.classList.remove("attempt-row-highlight"), 2000);
        },
      },
      "\u2191 ",
      short,
    );
  }

  // Minimal CSS.escape polyfill -- the ULIDs we put in attempt-id
  // selectors only contain [0-9A-Z], so the standard escape is
  // strictly speaking unnecessary, but routing through it keeps the
  // selector safe against any future id-format change.
  function cssEscape(s) {
    if (typeof CSS !== "undefined" && typeof CSS.escape === "function") {
      return CSS.escape(s);
    }
    return String(s).replace(/[^a-zA-Z0-9_-]/g, "\\$&");
  }

  // Designer recipe paths follow the convention
  // `<...>/recipes/<registry>/recipes/<name>/...`. When the path
  // matches that shape, return `{ registry, name }`; otherwise
  // null. Used by the target detail meta dl to surface the path as
  // a follow-link into the existing #/registries/<reg>/recipes/<name>
  // detail view.
  function parseRecipeRegistryPath(p) {
    if (!p) return null;
    const parts = p.split("/").filter(Boolean);
    // Find the last `recipes/<reg>/recipes/<name>` window. Last wins
    // so a nested test fixture path doesn't trip on an earlier match.
    for (let i = parts.length - 4; i >= 0; i--) {
      if (parts[i] === "recipes" && parts[i + 2] === "recipes") {
        return { registry: parts[i + 1], name: parts[i + 3] };
      }
    }
    return null;
  }

  // Render the recipe_path cell in the target detail meta dl. When
  // the path matches the conventional layout, render as a
  // path-string + a clickable "(<registry>/<name>)" link to the
  // recipe detail view. Otherwise plain text. None -> friendly stub
  // message.
  function renderRecipePathCell(recipePath) {
    if (!recipePath) return "(none -- auto-seeded stub)";
    const reg = parseRecipeRegistryPath(recipePath);
    if (!reg) return recipePath;
    const href = `#/registries/${encodeURIComponent(reg.registry)}/recipes/${encodeURIComponent(reg.name)}`;
    return h(
      "span",
      null,
      recipePath,
      " ",
      h(
        "a",
        { class: "recipe-path-link", href, title: `open ${reg.registry}/${reg.name} recipe` },
        `(${reg.registry}/${reg.name})`,
      ),
    );
  }

  // Recipe-files inspector for a designer proposal. The target's
  // recipe_path is a candidate dir on the dispatch host
  // (data/designer/candidates/<name>/<ulid>/); dispatch-web's
  // /local/recipe-files reads every file under it -- recipe.toml,
  // sources.toml, overrides.toml, patches/*, upstream-key.asc -- so
  // the operator can review exactly what a proposal would promote.
  // Auto-loads on render (the point is the files are visible without
  // hunting); recipe.toml is expanded, the rest collapsed. A read
  // failure re-arms so collapse + re-expand retries.
  function renderRecipeFilesInspector(recipePath) {
    const body = h("div", { class: "recipe-files-body" });
    let loaded = false;
    const details = h(
      "details",
      { class: "recipe-files target-section" },
      h(
        "summary",
        null,
        "recipe files ",
        h("span", { class: "section-path" }, recipePath),
      ),
      body,
    );
    async function load() {
      if (loaded) return;
      loaded = true;
      clear(body);
      body.appendChild(h("p", { class: "note" }, "loading..."));
      try {
        const res = await localGet(`/local/recipe-files?path=${encodeURIComponent(recipePath)}`);
        clear(body);
        if (!res.ok) {
          loaded = false;
          body.appendChild(h("div", { class: "err" }, `read failed: ${res.reason}`));
          return;
        }
        const data = res.data;
        if (!data || !data.files || !data.files.length) {
          body.appendChild(h("p", { class: "empty" }, "(no files)"));
          return;
        }
        for (const f of data.files) {
          body.appendChild(recipeFileDetails(f, f.name === "recipe.toml"));
        }
      } catch (e) {
        loaded = false;
        clear(body);
        body.appendChild(h("div", { class: "err" }, `read failed: ${e}`));
      }
    }
    details.addEventListener("toggle", () => {
      if (details.open) load();
    });
    details.open = true;
    load();
    return details;
  }

  // -- View: designer target detail ----------------------------------

  async function viewDesignerTarget(targetId, query) {
    const root = h("section");
    root.appendChild(
      h(
        "nav",
        { class: "crumbs" },
        h("a", { href: "#/designer" }, "designer"),
        " / ",
        h("span", null, "target"),
      ),
    );
    root.appendChild(h("h1", null, `target ${targetId}`));
    const slot = h("div");
    root.appendChild(slot);
    slot.appendChild(renderLoading());
    const requestedScratch = (query && query.get("scratch")) || "";
    const requestedSubpkg = (query && query.get("subpkg")) || "";
    try {
      const res = await localGet(`/local/designer/targets/${encodeURIComponent(targetId)}`);
      if (!res.ok) {
        clear(slot);
        if (res.status === 404) {
          slot.appendChild(h("p", { class: "empty" },
            res.body && res.body.error === "designer-target"
              ? `unknown target id: ${targetId}`
              : `no local designer: ${res.reason}`));
        } else {
          slot.appendChild(h("div", { class: "err" }, `designer target read failed: ${res.reason}`));
        }
        return root;
      }
      const d = res.data;
      // The CVE group for this target's (name, version) -- one row in the
      // review overview. Separate fetch (cve-api is a different journal);
      // viewer-gated, so it carries the operator token and degrades to an
      // "unavailable" status rather than failing the whole page.
      //
      // Asked for by identity, never by paging and searching: the list
      // endpoint truncates at its default limit newest-first, so a batch
      // scan pushing newer groups in front of this one used to drop it off
      // the page and render a scanned group as "not scanned".
      const cve = { group: null, error: null };
      const tname = d.target && d.target.name;
      const tver =
        d.target && d.target.version != null ? String(d.target.version) : null;
      const reads = [];
      if (tname && tver) {
        const q = new URLSearchParams({ source_name: tname, version: tver });
        reads.push(apiGet(`/cve/v1/groups?${q.toString()}`).then(
          (groups) => { cve.group = groups && groups.length ? groups[0] : null; },
          (e) => { cve.error = String((e && e.message) || e); },
        ));
      }
      // The malware scan for this target's (name, version) -- the fourth
      // ingest criterion's row in the review overview. Same shape as the
      // CVE fetch above: separate journal, viewer-gated, degrades to
      // "unavailable" rather than failing the page.
      //
      // The row renders whether or not a scan exists, and that is the
      // point: "not scanned" is a real state with a consequence, not an
      // absence to hide. Once the criterion is armed a missing scan
      // refuses promotion, so an operator has to be able to see the hole
      // before it becomes a refusal.
      const malware = { scan: null, error: null };
      if (tname && tver) {
        const q = new URLSearchParams({ name: tname, version: tver, subject: "source" });
        reads.push(apiGet(`/malware/v1/scans?${q.toString()}`).then(
          (rows) => { malware.scan = rows && rows.length ? rows[0] : null; },
          (e) => { malware.error = String((e && e.message) || e); },
        ));
      }
      // Same gate answer the closure list greyed its button on, so the
      // detail page an operator clicks through to does not disagree with
      // the row they clicked.
      refreshProposalGates(d.closure_name);
      // The target repo's baseline package-check counts -- the build a
      // promotion would replace. The dispatcher keys it by the canonical
      // N-V-R (+ registry, == repo 1:1). Proxied + viewer-gated; degrades
      // to an "unavailable" Testing line rather than failing the page.
      const testing = { baseline: null, baselineJobId: null, error: null };
      if (tname && d.canonical_test_nvr) {
        const q = new URLSearchParams({
          recipe: tname,
          version: String(d.canonical_test_nvr.version),
          release: String(d.canonical_test_nvr.release),
        });
        if (d.test_registry) q.set("registry", d.test_registry);
        reads.push(apiGet(`/api/v1/check-result?${q.toString()}`).then(
          (cr) => {
            testing.baseline = cr && cr.check ? cr.check : null;
            testing.baselineJobId = cr && cr.job_id ? cr.job_id : null;
          },
          (e) => { testing.error = String((e && e.message) || e); },
        ));
      }
      // The reads are independent; each settles its own slot. The gate
      // refresh is not among them: its approve fills itself in.
      await Promise.all(reads);
      clear(slot);
      // In-place contents modal for the build-outputs subpackages. The
      // scratch job-id comes from the proposal's winning attempt; a
      // left-click opens the modal with no hash navigation (so this whole
      // target view is not re-fetched), while modifier-clicks still
      // follow the ?scratch=&subpkg= deep link. Null when there's no
      // resolvable scratch attempt (then build outputs render unlinked).
      const resolved = resolveBuildOutputAttempt(d);
      const t = d.target;
      let openContents = null;
      if (
        resolved &&
        t &&
        t.name &&
        t.version != null &&
        t.release != null
      ) {
        const jobId = resolved.attempt.job_id;
        openContents = makeContentsModalOpener({
          slot,
          name: t.name,
          version: String(t.version),
          release: String(t.release),
          titleEl: null,
          fetchText: (subpkg) =>
            fetchPackageContents(
              t.name,
              String(t.version),
              String(t.release),
              null,
              subpkg,
              jobId,
            ),
        });
      }
      slot.appendChild(renderTargetDetail(d, targetId, openContents, cve, testing, malware));
      // A deep link (?scratch=&subpkg= in the hash, set by a modifier-
      // click or a bookmark) opens the modal on first paint; every
      // open/close after that is DOM-only.
      if (requestedScratch && requestedSubpkg && openContents) {
        openContents(requestedSubpkg);
      }
    } catch (e) {
      clear(slot);
      slot.appendChild(renderError(e));
    }
    return root;
  }

  // Collapsed upstream source-diff section. Lazy: the per-source
  // diffstat fetches on first expand; each file row expands again to
  // its unified diff. All data is the dispatcher's
  // /api/v1/source-diff/* (Viewer-proxied, no operator token).
  function renderSourceDiffSection(refs) {
    const det = h(
      "details",
      { class: "target-section" },
      h("summary", null, `source diff (${refs.length} source${refs.length === 1 ? "" : "s"})`),
    );
    let loaded = false;
    det.addEventListener("toggle", () => {
      if (!det.open || loaded) return;
      loaded = true;
      for (const ref of refs) det.appendChild(renderSourceDiffOne(ref, refs.length > 1));
    });
    return det;
  }

  function renderSourceDiffOne(ref, showName) {
    const box = h("div", { class: "source-diff" });
    box.appendChild(
      h(
        "div",
        { class: "source-diff-shas" },
        showName ? h("span", { class: "src-name" }, ref.name + " ") : null,
        h("span", { class: "mono" }, shortHash(ref.old_sha)),
        " -> ",
        h("span", { class: "mono" }, shortHash(ref.new_sha)),
      ),
    );
    const slot = h("div", { class: "source-diff-body" }, h("p", { class: "empty" }, "loading..."));
    box.appendChild(slot);
    const q = `old=${encodeURIComponent(ref.old_sha)}&new=${encodeURIComponent(ref.new_sha)}`;
    api(`/api/v1/source-diff/stat?${q}`)
      .then((stat) => {
        clear(slot);
        slot.appendChild(renderSourceDiffStat(stat, ref));
      })
      .catch((e) => {
        clear(slot);
        slot.appendChild(h("p", { class: "error" }, String((e && e.message) || e)));
      });
    return box;
  }

  function renderSourceDiffStat(stat, ref) {
    const wrap = h("div");
    if (!stat.entries || !stat.entries.length) {
      wrap.appendChild(h("p", { class: "empty" }, "(no file changes)"));
      return wrap;
    }
    wrap.appendChild(
      h(
        "p",
        { class: "source-diff-summary" },
        `${stat.files_changed} file${stat.files_changed === 1 ? "" : "s"} changed, `,
        h("span", { class: "df-add-count" }, `+${stat.added_lines}`),
        " ",
        h("span", { class: "df-del-count" }, `-${stat.removed_lines}`),
        stat.renames_truncated ? " (rename detection truncated)" : null,
      ),
    );
    for (const e of stat.entries) wrap.appendChild(renderSourceDiffRow(e, ref));
    return wrap;
  }

  function renderSourceDiffRow(e, ref) {
    const counts = e.binary
      ? `${fmtBytes(e.old_bytes)} -> ${fmtBytes(e.new_bytes)}`
      : `+${e.added_lines} -${e.removed_lines}`;
    const pathLabel = e.status === "renamed" && e.old_path
      ? `${e.old_path} -> ${e.path}`
      : e.path;
    const det = h(
      "details",
      { class: `recipe-file df-${e.status}` },
      h(
        "summary",
        null,
        h("span", { class: "recipe-file-name" }, pathLabel),
        " ",
        h("span", { class: `df-tag df-${e.status}` }, e.status),
        " ",
        h("span", { class: "df-counts" }, counts),
      ),
    );
    // Binary entries carry no text diff; a rename's content moved
    // wholesale and the single-path file endpoint would read the new
    // path as an addition -- in both cases show the diffstat row only.
    if (e.binary) {
      det.appendChild(h("p", { class: "note" }, "binary; sizes only"));
      return det;
    }
    if (e.status === "renamed") {
      det.appendChild(h("p", { class: "note" }, `renamed from ${e.old_path}; per-file diff omitted for moves`));
      return det;
    }
    let loaded = false;
    det.addEventListener("toggle", () => {
      if (!det.open || loaded) return;
      loaded = true;
      const slot = h("div", null, h("p", { class: "empty" }, "loading..."));
      det.appendChild(slot);
      const q =
        `old=${encodeURIComponent(ref.old_sha)}&new=${encodeURIComponent(ref.new_sha)}` +
        `&path=${encodeURIComponent(e.path)}`;
      api(`/api/v1/source-diff/file?${q}`)
        .then((f) => {
          clear(slot);
          slot.appendChild(
            f.diff != null ? renderUnidiff(f.diff) : h("p", { class: "note" }, f.note || "(no diff)"),
          );
        })
        .catch((err) => {
          clear(slot);
          slot.appendChild(h("p", { class: "error" }, String((err && err.message) || err)));
        });
    });
    return det;
  }

  // The target's `upstream` provenance may carry a `branch-flag:`
  // line the upstream-watcher appends when a bump crosses a release
  // series (e.g. stable 2.4.x -> dev 2.5.x). Split it out and render
  // it as an amber "branch flag" row so the reviewer sees the
  // decision where they approve.
  function renderUpstreamRows(upstream) {
    const text = upstream || "--";
    const marker = "branch-flag:";
    const idx = text.indexOf(marker);
    if (idx < 0) {
      return [h("dt", null, "upstream"), h("dd", null, text)];
    }
    const provenance = text.slice(0, idx).trim() || "--";
    const flag = text.slice(idx + marker.length).trim();
    return [
      h("dt", null, "upstream"),
      h("dd", null, provenance),
      h("dt", { class: "up-flag" }, "branch flag"),
      h(
        "dd",
        {
          class: "up-flag",
          title: "the upstream-watcher flagged this bump as crossing a release-series boundary -- set a track or accept the cross",
        },
        flag,
      ),
    ];
  }

  // Each vulnerability's current verdict in a group: its newest row,
  // unless that row undid it.
  function cveCurrentVerdicts(g) {
    const cur = new Map();
    for (const v of g.vuln_verdicts || []) {
      if (v.status === "Revoked") cur.delete(v.vuln_id);
      else cur.set(v.vuln_id, v);
    }
    return cur;
  }
  function cveDecidable(g, vulnId) {
    return g.status !== "Clean" && g.status !== "FixedOnBranch" && (g.vuln_ids || []).includes(vulnId);
  }

  // GET /cve/v1/packages/{source}, read once per source until a write on
  // it: the earlier rulings and identity notes the CVE dialogs offer.
  const cvePackageMemo = new Map();
  function cvePackageFor(source) {
    if (!cvePackageMemo.has(source)) {
      cvePackageMemo.set(source, apiGet(`/cve/v1/packages/${encodeURIComponent(source)}`).catch(() => null));
    }
    return cvePackageMemo.get(source);
  }

  // Earlier rulings of a package, as priorDecisionsHint rows.
  async function cvePriorRulings(source) {
    const pkg = await cvePackageFor(source);
    return ((pkg && pkg.rulings) || [])
      .map((r) => ({
        when: r.set_at,
        verdict: `not affected ${r.vuln_id}${r.from_version ? ` >= ${r.from_version}` : ""}`,
        by: r.set_by,
        text: r.rationale,
      }))
      .sort((a, b) => String(b.when).localeCompare(String(a.when)));
  }

  // Identities a person decided for a package (derivation's own rows
  // carry its facts, not a reason), the same decision first.
  async function cvePriorIdentityNotes(source, decision) {
    const pkg = await cvePackageFor(source);
    const want = decision === "confirm" ? "Confirmed" : "Rejected";
    const rows = ((pkg && pkg.identities) || [])
      .filter((i) => (i.state === "Confirmed" || i.state === "Rejected") && i.set_by !== "cve-watcher")
      .sort((a, b) => String(b.set_at).localeCompare(String(a.set_at)))
      .map((i) => ({
        when: i.set_at,
        verdict: `${String(i.state).toLowerCase()} ${String(i.kind).toLowerCase()} ${i.key}`,
        by: i.set_by,
        text: i.basis,
        same: i.state === want,
      }));
    return [...rows.filter((r) => r.same), ...rows.filter((r) => !r.same)];
  }

  // The reader's opinion on one key as a note, when it argues for the
  // decision being taken: same project for confirm, different for reject.
  async function cveIdentityOpinionNote(source, kind, key, decision) {
    const pkg = await cvePackageFor(source);
    const k = String(kind).toLowerCase();
    const o = ((pkg && pkg.opinions) || []).find((x) => x.kind && String(x.kind).toLowerCase() === k && x.key === key);
    if (!o || o.verdict !== (decision === "confirm" ? "SameProject" : "Different")) return null;
    return cveOpinionNote(o);
  }

  // Every earlier verdict the group can see -- this CVE on other
  // versions, then the package's other CVEs here and elsewhere -- the
  // same status first within each.
  function cvePriorVerdicts(g, vulnId, status) {
    const rows = [
      ...(g.prior_rulings || []).map((p) => ({ ...p.verdict, vuln_id: p.vuln_id, version: p.version })),
      ...(g.vuln_verdicts || [])
        .filter((v) => v.vuln_id !== vulnId && v.status !== "Revoked")
        .map((v) => ({ ...v, version: g.version })),
    ].map((v) => ({
      when: v.decided_at,
      verdict: `${v.status} ${v.vuln_id} @${v.version}`,
      by: v.decided_by,
      text: v.rationale,
      rank: (v.vuln_id === vulnId ? 0 : 2) + (v.status === status ? 0 : 1),
    }));
    return rows.sort((a, b) => a.rank - b.rank || String(b.when).localeCompare(String(a.when)));
  }

  // A decide button for ONE vulnerability of a group (accept-risk / waive /
  // reject): prompts for a mandatory rationale, then POSTs to cve-api.
  // There is no group-wide decision anywhere: each CVE gets its own.
  function cveVulnDecideBtn(g, vulnId, status, label, cls, title, canned) {
    // A recommendation, or this CVE's verdict on an earlier version, of the
    // same status pre-fills the rationale; the curator still reads it.
    const rec = cveLatestRecommendation(g);
    const prior = (g.prior_rulings || []).find((p) => p.vuln_id === vulnId && p.verdict.status === status);
    const from = rec && rec.status === status ? `${rec.recommended_by}'s recommendation` : prior ? `the verdict on ${prior.version}` : null;
    const prefill = rec && rec.status === status ? rec.rationale : prior ? prior.verdict.rationale : "";
    return decideBtn(
      label,
      cls,
      async () => {
        const earlier = cvePriorVerdicts(g, vulnId, status);
        const v = await modalForm({
          title: `${label} ${vulnId}: ${g.source_name} ${g.version}`,
          submitLabel: label,
          danger: status === "Rejected",
          fields: [
            {
              key: "rationale",
              label: from ? `rationale for ${vulnId} (required; from ${from})` : `rationale for ${vulnId} (required)`,
              hint: priorDecisionsHint(earlier, `earlier verdicts on ${g.source_name}:`) || undefined,
              kind: "textarea",
              required: true,
              value: prefill || undefined,
              canned: [...priorRationaleChips(earlier, 4), ...(canned || [])],
            },
          ],
        });
        if (!v) return false;
        cvePackageMemo.delete(g.source_name);
        return apiPost(`/cve/v1/groups/${encodeURIComponent(g.id)}/decide`, {
          vuln_id: vulnId,
          status,
          rationale: v.rationale.trim(),
        });
      },
      undefined,
      title,
    );
  }

  // The three verdict buttons for one vulnerability. accept is amber
  // (caution: shipping a known-vulnerable build, not a "good" outcome);
  // waive is the neutral "set aside"; reject is red. Each carries an
  // effect tooltip and canned rationale chips.
  function cveVulnDecideButtons(g, vulnId) {
    return [
      cveVulnDecideBtn(
        g,
        vulnId,
        "AcceptedRisk",
        "accept",
        "warn",
        `Accept the risk of ${vulnId} for this version: it is acknowledged and stays published as affected, with your rationale, in the Ur Project advisory feed. Requires a rationale; undoable.`,
      ),
      cveVulnDecideBtn(
        g,
        vulnId,
        "Waived",
        "waive",
        "mid",
        `Mark ${vulnId} inapplicable to this build (patched in this recipe, false positive, feature not built, code path unreachable): published as not affected. Requires a rationale; undoable.`,
        [
          { text: "patched: a patch in this recipe removes or mitigates the vulnerability", node: "patched" },
          { text: "false positive: a downstream-backported fix ships at the same upstream version", node: "false positive" },
          { text: "the affected feature is not compiled in", node: "feature off" },
          { text: "the vulnerable code path is not reachable in our build", node: "unreachable" },
        ],
      ),
      cveVulnDecideBtn(
        g,
        vulnId,
        "Rejected",
        "reject",
        "no",
        `Reject this version over ${vulnId}: promotion is blocked until the rejection is undone or ${vulnId} leaves the group. Requires a rationale; undoable.`,
        [
          { text: "no upstream fix is available and the risk is unacceptable", node: "no fix" },
          { text: "must wait for a patched upstream release", node: "await upstream" },
        ],
      ),
    ];
  }

  // Undo one vulnerability's verdict: it needs review again.
  function cveVulnUndoBtn(g, vulnId, v) {
    return decideBtn(
      "undo",
      "",
      async () => {
        const ok = await modalConfirm({
          title: `undo ${cveStatusLabel(v.status)}: ${vulnId}`,
          message: `Undo the ${cveStatusLabel(v.status)} verdict on ${vulnId} in ${g.source_name} ${g.version}? It needs review again; the history keeps both rows.`,
          confirmLabel: "undo",
        });
        if (!ok) return false;
        return apiDelete(`/cve/v1/groups/${encodeURIComponent(g.id)}/verdicts/${encodeURIComponent(vulnId)}`);
      },
      undefined,
      `Undo this verdict (${v.decided_by}, ${v.decided_at}): ${vulnId} needs review again.`,
    );
  }

  // One vulnerability's verdict controls: its verdict with undo, or the
  // three buttons with an earlier version's verdict on it as a suggestion.
  // `title` carries the verdict's rationale for the caller's element.
  function cveVerdictControls(g, vulnId) {
    const v = cveCurrentVerdicts(g).get(vulnId);
    if (v) {
      return {
        title: `${cveStatusLabel(v.status)} by ${v.decided_by} ${v.decided_at}: ${v.rationale}`,
        nodes: [cveStatusBadge(v.status), " ", cveVulnUndoBtn(g, vulnId, v)],
      };
    }
    const prior = (g.prior_rulings || []).find((p) => p.vuln_id === vulnId);
    return {
      title: null,
      nodes: [
        ...cveVulnDecideButtons(g, vulnId),
        prior ? h("span", { class: "muted", title: prior.verdict.rationale }, ` ${prior.version}: ${cveStatusLabel(prior.verdict.status)}`) : null,
      ],
    };
  }
  // The row's first cell: the verdict controls, then `extra` (a ruling
  // button), so every disposition stays in the first column.
  function cveVerdictCell(g, vulnId, extra) {
    if (!cveDecidable(g, vulnId)) return extra ? h("td", { class: "actions" }, extra) : h("td", { class: "muted" }, "--");
    const c = cveVerdictControls(g, vulnId);
    return h("td", { class: "actions", title: c.title }, c.nodes, extra ? [" ", extra] : null);
  }

  // Another page's content in a dialog over this one, so closing it is the
  // way back. A decision made inside re-renders the page under it, and the
  // dialog with it (see route). A plain or modified click on the link
  // itself still opens the page.
  const pageModalRefreshers = new Set();
  function pageModal(title, href, build) {
    const body = h("div", { class: "modal-page-body" });
    const refresh = async () => {
      let node;
      try {
        node = await build();
      } catch (e) {
        node = renderError(e);
      }
      const y = body.scrollTop;
      clear(body);
      body.appendChild(node);
      body.scrollTop = y;
    };
    const shell = dialogShell(title, () => pageModalRefreshers.delete(refresh), { cls: "modal-page", bare: true, anchored: false });
    shell.dialog.appendChild(h("p", { class: "modal-page-full" }, h("a", { href }, "open as a page")));
    shell.dialog.appendChild(body);
    body.appendChild(renderLoading());
    pageModalRefreshers.add(refresh);
    refresh();
  }
  function pageModalLink(label, title, href, build) {
    return h(
      "a",
      {
        href,
        title: `${title} (opens over this page)`,
        onclick: (ev) => {
          if (ev.ctrlKey || ev.metaKey || ev.shiftKey || ev.button === 1) return;
          ev.preventDefault();
          pageModal(title, href, build);
        },
      },
      label,
    );
  }

  function review5Row(title, dispo, state, detail, freeform) {
    return h(
      "tr",
      null,
      h("td", { class: "actions" }, dispo || h("span", { class: "muted" }, "--")),
      h("td", { class: "review-dim fit-max" }, title),
      h("td", { class: "review-state" }, state),
      h("td", { class: "review-detail" }, detail || h("span", { class: "muted" }, "--")),
      h("td", { class: "review-free" }, freeform || h("span", { class: "muted" }, "--")),
    );
  }

  // Scroll to (and open) the code-review detail below the overview -- the
  // review diff / recipe files / source diff / build outputs. Queried at
  // click time so it works regardless of which sections rendered.
  function scrollToReviewDetail() {
    const el = document.querySelector(
      ".designer-target-detail details.target-section, .designer-target-detail .target-section",
    );
    if (!el) return;
    if (el.tagName === "DETAILS") el.open = true;
    el.scrollIntoView({ behavior: "smooth", block: "start" });
  }

  // Unified per-target review overview: one row each for the four review
  // dimensions -- License, Vulnerabilities, Testing, Code and outputs --
  // with action buttons on the left and status on the right. The deep-review
  // surfaces (proposal diff, license scan evidence, CVE group detail) live in
  // the sections below or on their own pages; this is the quick-action summary.
  // The two Testing verdict buttons (waive / reject) shown when the
  // candidate's suite regressed against the target repo's baseline. Both
  // record a verdict against the target (advisory -- testing never gates
  // promotion); waive is the neutral "set aside", reject is red. Each
  // requires a rationale, mirroring the CVE disposition.
  // Read-only modal opened from the Testing review row's "full results"
  // link: the candidate's package-check counts beside the target repo's
  // baseline build, with a per-metric signed delta (goodness-coloured --
  // more passes green, more failures red). Keeps the review row a one-line
  // summary while the crucial data stays a click away. `base` may be null
  // (no recorded baseline); then only the candidate column carries numbers.
  function testResultsModal(t, cand, base, d, testing) {
    const shell = dialogShell(`test results -- ${t.name}`, () => {});
    const nvr = (v, r) => `${t.name}-${v}-${r}`;
    const candLabel =
      nvr(cand.version, cand.release) + (cand.arch ? ` (${cand.arch})` : "");
    const baseLabel = d.canonical_test_nvr
      ? nvr(d.canonical_test_nvr.version, d.canonical_test_nvr.release) +
        (d.test_registry ? ` [${d.test_registry}]` : "")
      : "(no baseline)";
    // [key, badUp, neutral]: badUp flips delta colour for failed/errored
    // (more is worse); neutral metrics show the delta uncoloured.
    const metrics = [
      ["passed", false, false],
      ["failed", true, false],
      ["skipped", false, true],
      ["errored", true, false],
      ["xfailed", false, true],
    ];
    const bodyRows = metrics.map(([key, badUp, neutral]) => {
      const cv = Number(cand[key] || 0);
      const bv = base ? Number(base[key] || 0) : null;
      const delta = base ? cv - bv : null;
      let candCell;
      if (neutral) {
        candCell = h(
          "td",
          { class: "num" },
          String(cv),
          delta
            ? h("span", { class: "delta muted-delta" }, ` ${delta > 0 ? "+" : ""}${delta}`)
            : null,
        );
      } else {
        candCell = testCountCell(cv, delta, badUp);
      }
      return h(
        "tr",
        null,
        h("td", { class: "metric" }, key),
        h(
          "td",
          { class: "num" },
          base ? String(bv) : h("span", { class: "muted" }, "--"),
        ),
        candCell,
      );
    });
    const statusRow = h(
      "tr",
      { class: "status-row" },
      h("td", { class: "metric" }, "status"),
      h(
        "td",
        { class: "num" },
        base ? h("span", { class: "mono" }, base.status) : h("span", { class: "muted" }, "--"),
      ),
      h("td", { class: "num" }, h("span", { class: "mono" }, cand.status)),
    );
    shell.body.appendChild(
      h(
        "div",
        { class: "test-results-nvrs" },
        h("div", null, h("span", { class: "lbl" }, "candidate "), h("span", { class: "mono" }, candLabel)),
        h("div", null, h("span", { class: "lbl" }, "baseline "), h("span", { class: "mono" }, baseLabel)),
      ),
    );
    shell.body.appendChild(
      h(
        "table",
        { class: "test-results-table" },
        h(
          "thead",
          null,
          h("tr", null, h("th", null, ""), h("th", null, "baseline"), h("th", null, "candidate")),
        ),
        h("tbody", null, ...bodyRows, statusRow),
      ),
    );
    if (testing && testing.baselineJobId) {
      shell.body.appendChild(
        h(
          "p",
          { class: "test-results-link" },
          h(
            "a",
            { href: `#/jobs/${encodeURIComponent(testing.baselineJobId)}` },
            "baseline job ->",
          ),
        ),
      );
    }
    if (!base) {
      shell.body.appendChild(
        h(
          "p",
          { class: "muted" },
          "No recorded check for the target repo's build of this package -- nothing to diff against.",
        ),
      );
    }
  }

  // `earlier` is the recipe's verdicts on other targets, newest first.
  function testVerdictButtons(targetId, earlier) {
    const decide = (status, label, cls, danger, title, canned) =>
      decideBtn(
        label,
        cls,
        async () => {
          const rows = (earlier || []).map((t) => ({
            when: t.decided_at,
            verdict: `${t.status} ${t.version}-${t.release}`,
            by: t.decided_by,
            text: t.rationale,
            same: t.status === (status === "waive" ? "Waived" : "Rejected"),
          }));
          const ranked = [...rows.filter((r) => r.same), ...rows.filter((r) => !r.same)];
          const v = await modalForm({
            title: `${label} test regression`,
            submitLabel: label,
            danger,
            fields: [
              {
                key: "rationale",
                label: "rationale (required)",
                hint: priorDecisionsHint(rows, "earlier test verdicts for this recipe:") || undefined,
                kind: "textarea",
                required: true,
                canned: [...priorRationaleChips(ranked, 4), ...canned],
              },
            ],
          });
          if (!v) return false;
          return apiPost(
            `/designer/v1/test-verdicts/${encodeURIComponent(targetId)}/decide`,
            { decision: status, rationale: v.rationale.trim() },
          );
        },
        undefined,
        title,
      );
    return [
      decide(
        "waive",
        "waive",
        "mid",
        false,
        "Waive the regression: acknowledge the new test failures and let the promotion proceed. Requires a rationale; advisory only.",
        [
          "flaky upstream suite",
          "pre-existing failure, unrelated to this change",
          "test needs network / unavailable in the hermetic sandbox",
        ],
      ),
      decide(
        "reject",
        "reject",
        "no",
        true,
        "Reject the regression: the new test failures must be fixed before this candidate is promoted. Requires a rationale.",
        ["regression must be fixed before promotion", "await an upstream fix"],
      ),
    ];
  }

  function renderTargetReview(d, cve, testing, targetId, malware) {
    const t = d.target;

    // 1. License -- state word + [resolve] when the daemon flagged the
    //    aggregate needs_review; detail opens the scan-evidence modal;
    //    freeform is the SPDX aggregate (not the package name).
    const scans = d.license_scans || [];
    if (scans.length) rememberLicenseHistory(scans);
    const ls = scans.length
      ? scans.find((x) => x.matches_sources === true) || scans[0]
      : null;
    const licDispo =
      ls && ls.status === "needs_review"
        ? decideBtn(
            "resolve",
            "ok",
            () => licenseScanResolve(ls),
            undefined,
            "Record the final SPDX license aggregate for this recipe; clears it from the license review queue.",
          )
        : null;
    const licStateWord = !ls
      ? "not scanned"
      : ls.status === "needs_review"
        ? "needs resolving"
        : ls.status; // auto | resolved | attached
    const licState = ls
      ? h("span", { class: `scan-status ${ls.status}` }, licStateWord)
      : h("span", { class: "empty" }, licStateWord);
    const licDetail = ls ? scanDetailLink(ls, "scan") : null;
    const licFree = ls
      ? h("span", { class: "mono", title: ls.aggregate || "" }, ls.aggregate || "--")
      : null;

    // 2. Vulnerabilities -- the CVE group for this (name, version), fetched
    //    by the caller. State word + accept/waive/reject when NeedsReview;
    //    detail links the group page; freeform is the CVE detail.
    const g = cve && cve.group;
    let cveDispo = null;
    let cveState;
    let cveDetail = null;
    let cveFree = null;
    if (cve && cve.error) {
      cveState = h("span", { class: "muted", title: cve.error }, "unavailable");
      cveFree = h("span", { class: "muted" }, "set token to load");
    } else if (!g) {
      cveState = h("span", { class: "empty" }, "not scanned");
    } else {
      cveState = cveStatusBadge(g.status);
      cveDetail = pageModalLink("group", `CVE group: ${g.source_name} ${g.version}`, `#/cve/groups/${encodeURIComponent(g.id)}`, async () =>
        h("div", { class: "cve-page" }, renderCveGroupDetail(await apiGet(`/cve/v1/groups/${encodeURIComponent(g.id)}`))),
      );
      if (g.status === "Clean" && (g.coverage === "Unmapped" || g.coverage === "Untracked")) {
        cveState = cveCoverageBadge(g.coverage);
        cveFree = h("span", { class: "muted", title: CVE_COVERAGE[g.coverage] }, "no CVE data for this package");
      } else if (g.status === "Clean") {
        cveFree = h(
          "span",
          { class: "muted" },
          g.coverage === "Derived" ? "no CVEs (through unconfirmed identities)" : "no CVEs",
        );
      } else {
        const n = (g.cve_ids || []).length;
        const summary =
          `${n} CVE${n === 1 ? "" : "s"} \u00B7 highest CVSS ${cveCvss(g.max_cvss)} \u00B7 ` +
          `EPSS ${cvePct(g.max_epss)}${g.kev_count > 0 ? " \u00B7 KEV" : ""}: ` +
          (g.cve_ids || []).join(", ");
        cveFree = h("span", { title: summary }, [
          g.kev_count > 0 ? [cveKevCell(g.kev_count), " "] : null,
          `${n} CVE${n === 1 ? "" : "s"} \u00B7 highest CVSS ${cveCvss(g.max_cvss)} \u00B7 EPSS ${cvePct(g.max_epss)}: `,
          h("span", { class: "mono" }, cveIdLinks(g.cve_ids || [], { source: g.source_name, group: g.id })),
        ]);
      }
      if (g.status === "NeedsReview") {
        const left = (g.vuln_ids || []).filter((v) => !cveCurrentVerdicts(g).has(v)).length;
        cveDispo = h(
          "a",
          { href: `#/cve/groups/${encodeURIComponent(g.id)}`, title: "each CVE is decided on its own, on the group page" },
          `decide each CVE (${left} open)`,
        );
      }
    }

    // 3. Malware -- the fourth ingest criterion. Always rendered, even
    //    with no scan: "not scanned" is the state that will refuse a
    //    promotion once the criterion is armed, so it has to be visible
    //    before it starts biting rather than after.
    const ms = malware && malware.scan;
    let malState;
    let malDetail = null;
    let malFree = null;
    if (malware && malware.error) {
      malState = h("span", { class: "muted", title: malware.error }, "unavailable");
      malFree = h("span", { class: "muted" }, "set token to load");
    } else if (!ms) {
      malState = h("span", { class: "empty" }, "not scanned");
      malFree = h(
        "span",
        {
          class: "muted",
          title:
            "The scan runs before a first build, or via `designer malware-gaps --scan`. " +
            "Once the criterion is armed, a candidate with no scan is refused at promotion: " +
            "a criterion that passes when it did not run is not a criterion.",
        },
        "will refuse promotion once armed",
      );
    } else {
      malState = malStatusBadge(ms.status);
      malDetail = pageModalLink("scan", `malware scan: ${t.name}`, `#/malware/scans/${encodeURIComponent(ms.id)}`, async () =>
        renderMalwareScanDetail(await apiGet(`/malware/v1/scans/${encodeURIComponent(ms.id)}`)),
      );
      // What is still open after waivers, not what the scan recorded --
      // this line stands next to a promote button, and the gate answers
      // to the same overlay.
      const n =
        ms.open_finding_count === undefined || ms.open_finding_count === null
          ? ms.finding_count || 0
          : ms.open_finding_count;
      malFree =
        n > 0
          ? h("span", { title: `max severity ${ms.max_severity}` }, [
              `${n} gating finding${n === 1 ? "" : "s"} `,
              malSevBadge(ms.max_severity),
            ])
          : h(
              "span",
              {
                class: "muted",
                title: `ruleset ${ms.ruleset_version}, engine ${ms.engine}`,
              },
              ms.finding_count ? "no gating findings (all waived)" : "no gating findings",
            );
    }

    // 4. Testing -- the candidate's package-check counts (FROM = source
    //    closure) vs the target repo's baseline (TO, fetched by the
    //    caller). Regression = more failures or fewer passes; equal-or-
    //    better, a new package, or no suite disposition automatically. A
    //    regression offers waive/reject (advisory; never gates promotion).
    const cand = d.candidate_check;
    const base = testing && testing.baseline;
    // A recorded verdict only applies to the candidate build it
    // dispositioned; a rebuild at a new N-V-R re-surfaces the regression.
    let verdict = d.test_verdict || null;
    if (
      verdict &&
      cand &&
      (verdict.version !== cand.version ||
        String(verdict.release) !== String(cand.release))
    ) {
      verdict = null;
    }
    const candRan = cand && cand.status === "ran";
    const isRegression =
      candRan && base && (cand.failed > base.failed || cand.passed < base.passed);
    const countsLine = (c) =>
      `${c.passed} passed, ${c.failed} failed, ${c.skipped} skipped`;
    // One-line summary for the freeform (rightmost) column: the candidate
    // counts, then the signed delta vs the baseline build. Ellipsized in
    // the cell; the full string is repeated as the cell's title so a hover
    // shows it whole. The detail column is a link to the full modal.
    const testSummaryText = () => {
      const c = countsLine(cand);
      if (!base) return c;
      const df = cand.failed - base.failed;
      const dp = cand.passed - base.passed;
      const parts = [];
      if (df !== 0) parts.push(`${df > 0 ? "+" : ""}${df} failed`);
      if (dp !== 0) parts.push(`${dp > 0 ? "+" : ""}${dp} passed`);
      const reg = d.test_registry ? ` in ${d.test_registry}` : "";
      const bnvr = d.canonical_test_nvr
        ? ` ${t.name}-${d.canonical_test_nvr.version}-${d.canonical_test_nvr.release}`
        : "";
      const delta = parts.length ? `: ${parts.join(", ")}` : ": no change";
      return `${c} vs baseline${bnvr}${reg}${delta}`;
    };
    const freeSummaryCell = () => {
      const s = testSummaryText();
      return h("span", { class: "muted", title: s }, s);
    };
    const fullResultsLink = () =>
      h(
        "a",
        {
          href: "#",
          title: "full test results and the delta vs the baseline build",
          onclick: (ev) => {
            ev.preventDefault();
            testResultsModal(t, cand, base, d, testing);
          },
        },
        "results",
      );
    let testDispo = null;
    let testState;
    let testDetail = null;
    let testFree = null;
    if (testing && testing.error) {
      testState = h("span", { class: "muted", title: testing.error }, "unavailable");
      testFree = h("span", { class: "muted" }, "set token to load");
    } else if (!candRan) {
      testState = h("span", { class: "empty" }, "no tests");
      testFree = cand
        ? h("span", { class: "muted" }, cand.status)
        : null;
    } else if (verdict) {
      const waived = verdict.status === "Waived";
      testState = h(
        "span",
        { class: waived ? "test-waived" : "test-rejected" },
        waived ? "waived" : "rejected",
      );
      testDetail = fullResultsLink();
      testFree = h(
        "span",
        { class: "muted", title: `${verdict.decided_by}: ${verdict.rationale}` },
        verdict.rationale,
      );
    } else if (!base) {
      // No recorded check for the target repo's build of this package
      // (a genuinely new recipe, or a baseline built before the check
      // phase / in another registry). Nothing to diff against, so this
      // auto-dispositions -- but it is NOT "new" (that reads as a brand-
      // new package); say so plainly.
      testState = h("span", { class: "test-nobaseline" }, "no baseline");
      testDetail = fullResultsLink();
      testFree = freeSummaryCell();
    } else if (isRegression) {
      testState = h("span", { class: "test-regression" }, "regression");
      testDispo = testVerdictButtons(t.id, d.earlier_test_verdicts);
      testDetail = fullResultsLink();
      testFree = freeSummaryCell();
    } else {
      testState = h("span", { class: "test-ok" }, "ok");
      testDetail = fullResultsLink();
      testFree = freeSummaryCell();
    }

    // 5. Code and outputs -- the designer proposal decision (the recipe +
    //    build-outputs review). approve/reject/withdraw when there is an
    //    open proposal; state falls back to the target state; detail jumps
    //    to the diff/recipe/outputs sections below; freeform is the
    //    proposal rationale (the prose change summary).
    const pp = d.pending_proposal;
    let codeDispo = null;
    let codeState;
    let codeFree = null;
    if (pp && pp.state === "pending") {
      codeState = h("span", { class: "st-action" }, "needs decision");
      // Deciding here ends the review of THIS target, so continue the
      // run rather than re-rendering a page with nothing left to do.
      // The closure table's inline buttons deliberately do not do this:
      // there the operator is working down a list and navigating away
      // mid-list would fight that.
      codeDispo = proposalDecideButtons(
        pp.id,
        () => advanceReviewRun(d.closure_name, t.name),
        PROPOSAL_REVIEW_RUN_TITLES,
      );
      const kind = d.recipe_kind && d.recipe_kind !== "unknown" ? `${d.recipe_kind}: ` : "";
      const prose = `${kind}${pp.rationale || "(no rationale)"}`;
      codeFree = h("span", { title: prose }, prose);
    } else {
      const reviewed = t.state === "promoted" || t.state === "accepted";
      codeState = h(
        "span",
        { class: reviewed ? "st-done" : stateClass(t.state) },
        t.state,
      );
      const last = (d.decided_proposals || [])[0];
      if (last && last.rationale) {
        codeFree = h("span", { class: "muted", title: last.rationale }, last.rationale);
      }
      // A staged accept is provisional: nothing reached canonical, so
      // it can be taken back. Deliberately not the stage-mode toggle's
      // job -- turning the mode off leaves staged members alone.
      if (t.state === "accepted") {
        codeDispo = decideBtn(
          "revert accept",
          null,
          async () => {
            const go = await modalConfirm({
              title: `revert the acceptance of ${t.name}`,
              message:
                `Return ${t.name} to "proposed" and re-open its proposal for ` +
                `review? Nothing is unwritten -- a staged accept never reached ` +
                `canonical. It drops out of the next flush, and can be rebuilt ` +
                `or re-accepted afterwards.`,
              confirmLabel: "revert accept",
            });
            if (!go) return false;
            await apiPost(
              `/designer/v1/targets/${encodeURIComponent(t.id)}/revert-accept`,
              {},
            );
            return true;
          },
          null,
          "take back this staged acceptance; the target returns to proposed and stays rebuildable",
        );
      }
    }
    const codeDetail = h(
      "a",
      {
        href: "#",
        title: "jump to the review diff / recipe files / build outputs below",
        onclick: (ev) => {
          ev.preventDefault();
          scrollToReviewDetail();
        },
      },
      "diff",
    );

    return h(
      "div",
      { class: "review-overview" },
      h("h2", null, "review"),
      h(
        "table",
        { class: "review-rows" },
        h(
          "thead",
          null,
          h(
            "tr",
            null,
            h("th", null, "disposition"),
            h("th", null, ""),
            h("th", null, "state"),
            h("th", { colspan: "2" }, "detail"),
          ),
        ),
        h(
          "tbody",
          null,
          review5Row("License", licDispo, licState, licDetail, licFree),
          review5Row("Vulnerabilities", cveDispo, cveState, cveDetail, cveFree),
          review5Row("Malware", null, malState, malDetail, malFree),
          review5Row("Testing", testDispo, testState, testDetail, testFree),
          review5Row("Code and outputs", codeDispo, codeState, codeDetail, codeFree),
        ),
      ),
    );
  }

  // An outside contribution names its author up front: the promotion
  // commit will carry that author, not the approver.
  function targetCreditRows(c) {
    if (!c) return null;
    const who = c.contributor_name ? `${c.contributor_name} <${c.contributor_email || ""}>` : null;
    return [
      h("dt", { class: "target-credit" }, "external author"),
      h(
        "dd",
        { class: "target-credit" },
        who ? h("span", { class: "credit-who" }, who) : h("span", { class: "fg-mute" }, "(not named)"),
        safeUrl(c.pull_request)
          ? [" ", h("a", { href: safeUrl(c.pull_request), rel: "noopener noreferrer", target: "_blank" }, "pull request")]
          : null,
      ),
    ];
  }

  function renderTargetDetail(d, targetId, onSubpkgClick, cve, testing, malware) {
    const wrap = h("div", { class: "designer-target-detail" });
    const t = d.target;

    // Prominent edit affordance: open this target's candidate recipe in
    // the editor. Only when it has a candidate (recipe_path set).
    if (t.recipe_path) {
      wrap.appendChild(
        h(
          "div",
          { class: "recipe-actions" },
          h(
            "a",
            {
              class: "btn",
              href: `#/candidates/${encodeURIComponent(d.closure_name)}/${encodeURIComponent(t.name)}`,
            },
            "edit recipe",
          ),
        ),
      );
    }

    // Meta row: parent closure (link back to #/designer), state,
    // topo rank, recipe path, attempts used vs budget hint, upstream
    // URL, last updated. Each cell is a self-describing label so the
    // operator can skim without reading column headers.
    const label = (t.version != null && t.release != null)
      ? `${t.name}-${t.version}-${t.release}`
      : t.name;
    const meta = h(
      "dl",
      { class: "target-meta" },
      h("dt", null, "name"),
      h("dd", null, h("span", { class: "id-target" }, label)),
      targetCreditRows(d.credit),
      h("dt", null, "state"),
      h("dd", null, h("span", { class: stateClass(t.state) }, t.state)),
      h("dt", null, "closure"),
      h("dd", null, h("a", { class: "id-closure", href: closureHref(d.closure_name) }, d.closure_name)),
      h("dt", null, "target registry"),
      h(
        "dd",
        { class: d.test_registry ? null : "empty" },
        d.test_registry
          ? h(
              "a",
              {
                class: "id-registry",
                href: `#/registries/${encodeURIComponent(d.test_registry)}/recipes`,
              },
              d.test_registry,
            )
          : "(default)",
      ),
      h("dt", null, "topo rank"),
      h("dd", null, String(t.topo_rank)),
      renderUpstreamRows(t.upstream),
      h("dt", null, "recipe path"),
      h(
        "dd",
        { class: t.recipe_path ? null : "empty" },
        renderRecipePathCell(t.recipe_path),
        t.recipe_path
          ? h(
              "a",
              {
                class: "btn",
                style: "margin-left:0.5em",
                href: `#/candidates/${encodeURIComponent(d.closure_name)}/${encodeURIComponent(t.name)}`,
              },
              "edit",
            )
          : null,
      ),
      h("dt", null, "attempts used"),
      h("dd", null, String(t.attempts_used)),
      h("dt", null, "created"),
      h("dd", { title: t.created_at }, fmtAgo(t.created_at)),
      h("dt", null, "updated"),
      h("dd", { title: t.updated_at }, fmtAgo(t.updated_at)),
    );
    wrap.appendChild(meta);

    // Unified review overview (License / Vulnerabilities / Code and
    // outputs) -- the quick-action summary, right under the meta table.
    wrap.appendChild(renderTargetReview(d, cve, testing, targetId, malware));

    // The pending-proposal decision (approve/reject/withdraw + rationale)
    // now lives in the review overview above (Code and outputs row). The
    // review diff stays here -- it's the code-review detail the overview's
    // "diff" link scrolls to. NEW recipes degenerate to "everything added"
    // (the recipe-files section below shows that), so we only render the
    // diff for an UPDATE or an unknown kind. Whenever it's shown it's
    // relevant, so auto-open it by default (the toggle starts the lazy
    // fetch); operators can collapse it manually.
    if (d.pending_proposal && d.recipe_kind !== "new") {
      const diff = renderLazyDiff(
        "review diff (vs target repo)",
        "proposals",
        d.pending_proposal.id,
      );
      diff.open = true;
      wrap.appendChild(diff);
    }

    // Upstream source diff: what changed in the release tarball(s)
    // between the canonical baseline and this candidate -- the
    // supply-chain review surface, distinct from the recipe diff above.
    // Only present on a version bump (resolved server-side); collapsed,
    // each file expands to its unified diff.
    if (d.source_diffs && d.source_diffs.length) {
      wrap.appendChild(renderSourceDiffSection(d.source_diffs));
    }

    if (t.recipe_path) {
      wrap.appendChild(renderRecipeFilesInspector(t.recipe_path));
    }

    // Build outputs: the subpackages produced by the build that
    // led to the proposal (pending) -- or the most recent decided
    // proposal's winning attempt if no pending proposal is open.
    // Each subpackage opens the same contents modal the package-
    // detail page uses, but scoped to the scratch repo rather than
    // a stage repo (the outputs live in scratch until promotion
    // copies them across). Skipped silently when the journal has
    // no winning attempt with a job_id (pre-migration data or a
    // target that never reached pass).
    const buildOutputs = renderTargetBuildOutputs(d, targetId, onSubpkgClick);
    if (buildOutputs) {
      wrap.appendChild(buildOutputs);
    }

    const chain = renderTargetMutationChain(d);
    if (chain) {
      wrap.appendChild(chain);
    }

    wrap.appendChild(h("h2", null, `decided proposals (${d.decided_proposals.length})`));
    if (!d.decided_proposals.length) {
      wrap.appendChild(h("p", { class: "empty" }, "(none)"));
    } else {
      // Same table shape as the main designer view's recent
      // decisions; the SPA already paints state-classed badges
      // for approved / rejected / withdrawn via stateClass.
      wrap.appendChild(filtered(renderProposalsTable(d.decided_proposals), "target, closure, rationale"));
    }

    wrap.appendChild(h("h2", null, `open blocks (${d.open_blocks.length})`));
    if (!d.open_blocks.length) {
      wrap.appendChild(h("p", { class: "empty" }, "(none)"));
    } else {
      wrap.appendChild(filtered(renderBlocksTable(d.open_blocks), "kind, target, closure, summary"));
    }

    wrap.appendChild(h("h2", null, `attempts (${d.attempts.length})`));
    if (!d.attempts.length) {
      wrap.appendChild(h("p", { class: "empty" }, "(none)"));
    } else {
      wrap.appendChild(filtered(renderAttemptsTable(d.attempts), "target, verdict, build"));
    }

    return wrap;
  }

  // Resolve which attempt's scratch outputs answer "what would land
  // if this proposal were approved?" Preference: a pending proposal
  // (under active review) > the most recent decided proposal (handy
  // for postmortems). Returns null when the journal has no proposal
  // for this target, or when the matched attempt is too old to carry
  // a job_id (pre-migration 0010 data).
  function resolveBuildOutputAttempt(d) {
    const proposal = d.pending_proposal
      || (d.decided_proposals && d.decided_proposals[0])
      || null;
    if (!proposal || !proposal.winning_attempt_id) return null;
    const attempt = (d.attempts || []).find(
      (a) => a.id === proposal.winning_attempt_id,
    );
    if (!attempt || !attempt.job_id) return null;
    return { proposal, attempt };
  }

  // Page-level mutation chain: root-first ancestry of the attempt the
  // page reviews (the resolved proposal's winning attempt, else the
  // newest attempt), built purely from the journal rows the target
  // detail already carries -- no diff fetch needed, so it renders for
  // NEW recipes whose review-diff section is omitted.
  function renderTargetMutationChain(d) {
    const attempts = d.attempts || [];
    if (!attempts.length) return null;
    const byId = new Map(attempts.map((a) => [a.id, a]));
    const proposal = d.pending_proposal
      || (d.decided_proposals && d.decided_proposals[0])
      || null;
    let cur = (proposal && byId.get(proposal.winning_attempt_id)) || attempts[0];
    const steps = [];
    while (cur && steps.length < 256) {
      steps.push({
        attempt_id: cur.id,
        verdict: cur.verdict,
        mutation: cur.mutation,
      });
      cur = cur.parent_id ? byId.get(cur.parent_id) : null;
    }
    steps.reverse();
    return h(
      "details",
      { class: "target-section" },
      h("summary", null, `mutation chain (${steps.length})`),
      renderMutationChain(steps),
    );
  }

  function renderTargetBuildOutputs(d, targetId, onSubpkgClick) {
    const resolved = resolveBuildOutputAttempt(d);
    if (!resolved) return null;
    const { attempt, proposal } = resolved;
    const t = d.target;
    if (!t || !t.name || t.version == null || t.release == null) return null;
    const heading = proposal.state === "pending"
      ? "build outputs (pending proposal)"
      : `build outputs (last ${proposal.state} proposal)`;
    // Collapsible + lazy: the review diff above already surfaces the
    // resulting contents, so this stays closed until the operator wants
    // the scratch-repo subpackage table; it fetches on first expand.
    const wrap = h("details", { class: "target-section" }, h("summary", null, heading));
    const slot = h("div");
    wrap.appendChild(slot);
    let loaded = false;
    function load() {
      if (loaded) return;
      loaded = true;
      slot.appendChild(renderLoading());
      // ?job= scopes the server walk to this attempt's directory --
      // the whole-tree walk made this expander the slowest fetch on
      // the target page.
      // Pass the target N-V-R so the server can fall back to the
      // per-closure store: a closure member never has a per-job scratch
      // dir, its output is N-V-R-keyed in <closure>/store.
      localGet(
        `/local/scratch?job=${encodeURIComponent(attempt.job_id)}` +
          `&name=${encodeURIComponent(t.name)}` +
          `&version=${encodeURIComponent(t.version)}` +
          `&release=${encodeURIComponent(t.release)}`,
      )
        .then((res) => {
          clear(slot);
          if (!res.ok && res.status === 404) {
            slot.appendChild(h("p", { class: "empty" }, `no scratch outputs: ${res.reason}`));
            return;
          }
          if (!res.ok) {
            loaded = false;
            slot.appendChild(h("div", { class: "err" }, `scratch read failed: ${res.reason}`));
            return;
          }
          const scratchAttempt = (res.data.attempts || []).find(
            (a) => a.job_id === attempt.job_id,
          );
          if (!scratchAttempt || !scratchAttempt.packages.length) {
            slot.appendChild(
              h(
                "p",
                { class: "empty" },
                `(no build outputs for ${attempt.job_id} in the scratch repo or any closure store -- may have been swept)`,
              ),
            );
            return;
          }
          slot.appendChild(
            renderBuildOutputsTable(
              scratchAttempt,
              t,
              targetId,
              attempt.job_id,
              onSubpkgClick,
            ),
          );
        })
        .catch((e) => {
          loaded = false;
          clear(slot);
          slot.appendChild(h("div", { class: "err" }, `scratch read failed: ${e}`));
        });
    }
    wrap.addEventListener("toggle", () => {
      if (wrap.open) load();
    });
    return wrap;
  }

  function renderBuildOutputsTable(scratchAttempt, t, targetId, jobId, onSubpkgClick) {
    // The scratch attempt may carry packages for several recipes if
    // the worker built more than one (unlikely in designer's
    // one-recipe-per-attempt flow, but we filter defensively anyway).
    const ours = scratchAttempt.packages.filter((p) => p.name === t.name);
    if (!ours.length) {
      return h(
        "p",
        { class: "empty" },
        `(scratch attempt has no '${t.name}' packages)`,
      );
    }
    const rows = ours.map((p) => ({
      subpkg: p.subpkg,
      arch: p.arch,
      version: p.version,
      release: p.release,
      compressed: p.compressed,
      uncompressed: p.uncompressed,
      sha256: "",
      href:
        `#/designer/targets/${encodeURIComponent(targetId)}` +
        `?scratch=${encodeURIComponent(jobId)}&subpkg=${encodeURIComponent(p.subpkg)}`,
    }));
    return renderSubpkgOutputsTable(rows, null, onSubpkgClick);
  }

  // -- View: audit ---------------------------------------------------

  async function viewAudit() {
    const root = h("section");
    root.appendChild(h("h1", null, "Audit"));

    // The dispatcher caps at 1000.
    const current = parseInt(
      (new URLSearchParams(window.location.hash.split("?")[1] || "")).get("limit"),
      10,
    ) || 200;
    const groups = [
      {
        label: "show",
        chips: [50, 200, 500, 1000].map((n) => ({ text: `last ${n}`, active: n === current, href: `#/audit?limit=${n}` })),
      },
    ];

    const slot = h("div");
    root.appendChild(slot);
    slot.appendChild(renderLoading());
    try {
      const entries = await api(`/api/v1/audit?limit=${current}`);
      clear(slot);
      slot.append(...filterPanel(renderAuditTable(entries), "subject, action, target", groups));
    } catch (e) {
      clear(slot);
      slot.appendChild(renderError(e));
    }
    return root;
  }

  function renderAuditTable(entries) {
    if (!entries || entries.length === 0) {
      return h("p", { class: "empty" }, "no audit entries");
    }
    return h(
      "table",
      { class: "audit" },
      h(
        "thead",
        null,
        h(
          "tr",
          null,
          h("th", null, "subject"),
          h("th", null, "action"),
          h("th", null, "target"),
          h("th", null, "token"),
          h("th", null, "when"),
        ),
      ),
      h(
        "tbody",
        null,
        entries.map((e) =>
          h(
            "tr",
            null,
            h("td", null, e.subject || "--"),
            h("td", { class: "action" }, e.action || "--"),
            h(
              "td",
              { class: "target", title: e.target || "" },
              renderAuditTarget(e.target),
            ),
            h(
              "td",
              { class: "sha", title: e.token_claims_hash || "" },
              (e.token_claims_hash || "--").slice(0, 12),
            ),
            h("td", null, fmtAgo(e.ts)),
          ),
        ),
      ),
    );
  }

  // Audit targets follow well-known shapes:
  //   <registry>//<path>/recipes/<name>   -- dispatch on a recipe
  //   /api/v1/jobs/<job-id>               -- direct job operation
  // Anything else stays plain text. The recipe link uses the
  // activity feed's parser so the two views agree on what
  // counts as parseable.
  function renderAuditTarget(target) {
    if (!target) return "--";
    const a = auditTarget(target);
    const link = (cls, href, label) => h("a", { class: cls, href, title: target }, label);
    if (!a) return target;
    switch (a.kind) {
      case "recipe":
        // The registry comes from the target's own prefix; without one
        // the name is searched rather than guessed into a registry.
        return a.registry
          ? link(
              "id-recipe",
              `#/registries/${encodeURIComponent(a.registry)}/recipes/${encodeURIComponent(a.recipe)}`,
              a.recipe,
            )
          : link("id-recipe", searchHash({ q: a.recipe }), a.recipe);
      case "candidate":
        return link("id-recipe", searchHash({ q: a.recipe }), `${a.recipe} (candidate)`);
      case "image-test":
        return testRunLink("image", a.id, `image test ${a.id}`, target);
      case "repro-test":
        return testRunLink("repro", a.id, `repro test ${a.id}`, target);
      case "package-test":
        return testRunLink("package", a.id, `package test ${a.id}`, target);
      case "job":
        return link("id-job", `#/jobs/${encodeURIComponent(a.id)}`, target);
    }
    return target;
  }

  // -- View: packages (local stage-repo read) ------------------------

  function fetchPackages(repo) {
    return localGet(`/local/packages${repo ? `?repo=${encodeURIComponent(repo)}` : ""}`);
  }

  async function viewPackages(query) {
    const root = h("section");
    root.appendChild(h("h1", null, "Packages"));
    const slot = h("div");
    root.appendChild(slot);
    slot.appendChild(renderLoading());
    const requestedRepo = (query && query.get("repo")) || "";
    // Always fetch repo_included from the unscoped endpoint so the
    // filter dropdown can offer every available repo, not just the
    // currently-selected one. Cheap: same handler, just no filter.
    const [res, allRes] = await Promise.all([
      fetchPackages(requestedRepo || null),
      requestedRepo ? fetchPackages(null) : Promise.resolve(null),
    ]);
    clear(slot);
    if (!res.ok && res.status === 404) {
      slot.appendChild(h("p", { class: "empty" }, `no local packages: ${res.reason}`));
      return root;
    }
    if (!res.ok) {
      slot.appendChild(h("div", { class: "err" }, `packages read failed: ${res.reason}`));
      return root;
    }
    // Pick the broadest set of repos to populate the filter
    // dropdown. When `?repo=` is set, prefer the unscoped fetch's
    // repos_included; otherwise fall back to the current response.
    const filterOptions =
      (allRes && allRes.ok ? allRes.data.repos_included : null) ||
      res.data.repos_included ||
      [];
    slot.appendChild(renderPackagesList(res.data, {
      activeRepo: requestedRepo,
      filterOptions,
    }));
    return root;
  }

  // Subpackage names for one build row: ordinary subpackages linked
  // inline, all locale `lang/**` collapsed into a single "lang/* (N)"
  // summary that links to the package detail (where lang is itself a
  // collapsed section).
  function renderSubpkgNameList(b) {
    const nonLang = b.subpackages.filter((s) => !isLangSubpkg(s));
    const lang = b.subpackages.filter(isLangSubpkg);
    const out = [];
    nonLang.forEach((s, i) => {
      if (i) out.push(", ");
      out.push(
        h(
          "a",
          {
            class: "id-subpkg",
            href: nvrHref(b.name, b.version, b.release, b.repos[0], s),
          },
          s,
        ),
      );
    });
    if (lang.length) {
      if (nonLang.length) out.push(", ");
      out.push(
        h(
          "a",
          {
            class: "id-subpkg subs-lang",
            href: nvrHref(b.name, b.version, b.release, b.repos[0]),
            title: lang.join(", "),
          },
          `lang/* (${lang.length})`,
        ),
      );
    }
    return out;
  }

  function renderPackagesList(d, opts) {
    const activeRepo = (opts && opts.activeRepo) || "";
    const filterOptions = (opts && opts.filterOptions) || d.repos_included || [];
    const wrap = h("div", { class: "packages-detail" });

    const groups = [
      {
        label: "repo",
        chips: filterOptions.map((r) => ({
          text: r.name,
          active: r.name === activeRepo,
          deco: facetDeco.repo,
          href: `#/packages${r.name === activeRepo ? "" : `?repo=${encodeURIComponent(r.name)}`}`,
        })),
      },
    ];
    const withBar = (node) => {
      const bar = filterBar(groups, node, "n-v-r, repo, subpackage, arch");
      if (bar) wrap.insertBefore(bar, wrap.firstChild);
      return wrap;
    };

    // Flatten the server's name -> subpackage -> versions tree
    // into one row per (name, version, release). That's the
    // package identity: the source package is n-v-r; subpackages
    // and arches are children of it. The repo dimension is
    // collapsed into a set per row so cross-repo shadows (same
    // n-v-r in two repos) surface as e.g. "stage-dev, stage-gnome".
    const builds = flattenBuilds(d.packages);
    wrap.appendChild(h("h2", null, `packages (${builds.length})`));
    if (!builds.length) {
      wrap.appendChild(h("p", { class: "empty" }, "(no packages published)"));
      return withBar(null);
    }

    wrap.appendChild(
      h(
        "table",
        { class: "packages" },
        h(
          "thead",
          null,
          h(
            "tr",
            null,
            h("th", null, "n-v-r"),
            h("th", null, "repo"),
            h("th", null, "subpackages"),
            h("th", null, "arches"),
          ),
        ),
        h(
          "tbody",
          null,
          builds.map((b) =>
            h(
              "tr",
              null,
              h(
                "td",
                null,
                h(
                  "a",
                  {
                    class: "id-package",
                    href: nvrHref(b.name, b.version, b.release, b.repos[0]),
                  },
                  `${b.name}-${b.version}-${b.release}`,
                ),
              ),
              h(
                "td",
                { class: "repo" },
                b.repos.map((r, i) => [
                  i ? ", " : null,
                  h("a", { class: "id-repo", href: repoHref(r) }, r),
                ]),
              ),
              h(
                "td",
                { class: "subs", title: b.subpackages.join(", ") },
                renderSubpkgNameList(b),
              ),
              h("td", null, b.arches.join(", ")),
            ),
          ),
        ),
      ),
    );
    return withBar(wrap.lastChild);
  }

  // rpmvercmp-equivalent, mirroring pkg-resolve::vercmp so the SPA
  // orders versions the same "newest build wins" way the backend does.
  // Lexical string compare gets "5.4.0-10" wrong (sorts below "-9");
  // this segments into numeric/alpha runs and compares numerics
  // numerically.
  function vercmp(a, b) {
    if (a === b) return 0;
    const alnum = (c) => /[a-zA-Z0-9]/.test(c);
    const digit = (c) => c >= "0" && c <= "9";
    const skipSep = (s, i) => {
      while (i < s.length && !alnum(s[i]) && s[i] !== "~" && s[i] !== "^") i++;
      return i;
    };
    let i = 0;
    let j = 0;
    for (;;) {
      i = skipSep(a, i);
      j = skipSep(b, j);
      const ca = i < a.length ? a[i] : null;
      const cb = j < b.length ? b[j] : null;
      if (ca === null && cb === null) return 0;
      if (ca === "~" || cb === "~") {
        if (ca === "~" && cb === "~") { i++; j++; continue; }
        return ca === "~" ? -1 : 1;
      }
      if (ca === "^" || cb === "^") {
        if (ca === "^" && cb === "^") { i++; j++; continue; }
        if (ca === "^") return cb === null ? 1 : -1;
        return ca === null ? -1 : 1;
      }
      if (ca === null) return -1;
      if (cb === null) return 1;
      const aDigit = digit(ca);
      const bDigit = digit(cb);
      if (aDigit !== bDigit) return aDigit ? 1 : -1;
      let ie = i;
      let je = j;
      while (ie < a.length && alnum(a[ie]) && digit(a[ie]) === aDigit) ie++;
      while (je < b.length && alnum(b[je]) && digit(b[je]) === bDigit) je++;
      let aSeg = a.slice(i, ie);
      let bSeg = b.slice(j, je);
      let ord;
      if (aDigit) {
        aSeg = aSeg.replace(/^0+(?=.)/, "");
        bSeg = bSeg.replace(/^0+(?=.)/, "");
        ord = aSeg.length !== bSeg.length
          ? (aSeg.length < bSeg.length ? -1 : 1)
          : (aSeg < bSeg ? -1 : aSeg > bSeg ? 1 : 0);
      } else {
        ord = aSeg < bSeg ? -1 : aSeg > bSeg ? 1 : 0;
      }
      if (ord !== 0) return ord;
      i = ie;
      j = je;
    }
  }

  // Order two N-V-R pairs newest-last (vercmp on version, then numeric
  // release). Negate for newest-first.
  function cmpNvr(va, ra, vb, rb) {
    return vercmp(va, vb) || ((parseInt(ra, 10) || 0) - (parseInt(rb, 10) || 0));
  }

  // Group subpackages/versions of every package into (n, v, r)
  // buckets. Each bucket is one "build" -- the unit of package
  // identity in RPM-shaped repos.
  function flattenBuilds(packages) {
    const byKey = new Map();
    for (const p of packages || []) {
      for (const sub of p.subpackages || []) {
        for (const v of sub.versions || []) {
          const key = `${p.name}|${v.version}|${v.release}`;
          let b = byKey.get(key);
          if (!b) {
            b = {
              name: p.name,
              version: v.version,
              release: v.release,
              subpackages: new Set(),
              arches: new Set(),
              repos: new Set(),
              pinnedIn: new Set(),
            };
            byKey.set(key, b);
          }
          b.subpackages.add(sub.name);
          if (v.pinned && v.repo) b.pinnedIn.add(v.repo);
          if (v.arch) b.arches.add(v.arch);
          if (v.repo) b.repos.add(v.repo);
        }
      }
    }
    return [...byKey.values()]
      .map((b) => ({
        name: b.name,
        version: b.version,
        release: b.release,
        subpackages: [...b.subpackages].sort(compareSubpkgNames),
        arches: [...b.arches].sort(),
        repos: [...b.repos].sort(),
        pinnedIn: [...b.pinnedIn].sort(),
      }))
      .sort((a, b) =>
        a.name.localeCompare(b.name) ||
        cmpNvr(b.version, b.release, a.version, a.release),
      );
  }

  function nvrHref(name, version, release, repo, subpkg) {
    const base =
      `#/packages/${encodeURIComponent(name)}/${encodeURIComponent(version)}` +
      `/${encodeURIComponent(release)}`;
    const params = [];
    if (repo) params.push(`repo=${encodeURIComponent(repo)}`);
    if (subpkg) params.push(`subpkg=${encodeURIComponent(subpkg)}`);
    return params.length ? `${base}?${params.join("&")}` : base;
  }

  async function viewPackageDetail(name, version, release, query) {
    const nvr = `${name}-${version}-${release}`;
    const requestedRepo = (query && query.get("repo")) || "";
    const requestedSubpkg = (query && query.get("subpkg")) || "";
    const root = h("section");
    const title = h(
      "h1",
      null,
      h("a", { href: "#/packages" }, "packages"),
      " / ",
      h("a", { href: nvrHref(name, version, release, requestedRepo) }, nvr),
      requestedRepo ? ` (repo: ${requestedRepo})` : null,
    );
    root.appendChild(title);
    const slot = h("div");
    root.appendChild(slot);
    slot.appendChild(renderLoading());
    // Scope the packages fetch to the requested repo when set so a
    // shadowed package (same n-v-r in two repos with different
    // bytes) renders the right repo's subpackages.
    const res = await fetchPackages(requestedRepo || null);
    clear(slot);
    if (!res.ok && res.status === 404) {
      slot.appendChild(h("p", { class: "empty" }, `no local packages: ${res.reason}`));
      return root;
    }
    if (!res.ok) {
      slot.appendChild(h("div", { class: "err" }, `packages read failed: ${res.reason}`));
      return root;
    }
    const pkg = (res.data.packages || []).find((p) => p.name === name);
    if (!pkg) {
      slot.appendChild(h("p", { class: "empty" }, `no package '${name}' in stage repo`));
      return root;
    }
    const build = extractBuild(pkg, version, release);
    if (!build.subpackages.length) {
      slot.appendChild(h("p", { class: "empty" }, `no build '${nvr}' in stage repo`));
      return root;
    }
    // Pick which repo's pkg-meta to read for the contents body.
    // Priority: explicit ?repo=<name> from URL > the first arch's
    // repo tag on the matched build (covers single-repo dev trees
    // and the common case where shadow rows aren't in play).
    const contentsRepo = requestedRepo || firstRepoForBuild(build);

    // The file listing lives in a modal overlay so the shard table
    // stays the page's resting state. Opening and closing it is pure
    // DOM -- no hash churn, so the heavy /local/packages enumeration is
    // not re-run on every toggle. The active highlight and the title
    // breadcrumb are kept in lockstep with the open modal by the shared
    // controller.
    const openContents = makeContentsModalOpener({
      slot,
      name,
      version,
      release,
      titleEl: title,
      fetchText: (subpkg) =>
        fetchPackageContents(name, version, release, contentsRepo, subpkg),
    });

    slot.appendChild(
      renderPackageDetail(
        res.data,
        name,
        version,
        release,
        build,
        requestedRepo,
        requestedSubpkg,
        openContents,
      ),
    );
    // A deep link (?subpkg= in the hash) opens the modal on first paint;
    // every open/close after that is DOM-only.
    if (requestedSubpkg) {
      openContents(requestedSubpkg);
    }
    return root;
  }

  // ---- contents-listing colorizer ----------------------------------
  //
  // Classify one file path into a color class. The vocabulary is the
  // subpackage taxonomy from autobuilder-classify::default_classifier
  // (bin/lib/dev/staticdev/debug/doc/man/info/lang/data) plus dir,
  // link, conf, and script -- so a file's color names the bucket the
  // classifier would put it in, and a color that disagrees with the
  // modal's subpkg title is itself a review signal.
  //
  // Tier 1 mirrors the classifier's path globs in rule order. Tier 2
  // extends by extension/basename so files living outside the canonical
  // trees (python stdlib, nested plugin .so, stray headers) still get
  // the right hue. Extension set inventoried from the 43k file entries
  // across 98 packages in stage-dev (2026-06-06); tier 1 + tier 2
  // explicitly recognize ~96% of entries, the rest fall to data.
  function classifyContentsPath(path, kind, pkg) {
    if (kind === "d") return "dir";
    // tier 1: classifier path globs, in default_classifier order
    if (/^\/usr\/lib\/debug\//.test(path)) return "debug";
    if (/^\/usr\/lib(64)?\/lib[^/]*-gdb\.py$/.test(path)) return "debug";
    if (/^\/usr\/lib(64)?\/lib[^/]*\.so\.[0-9]/.test(path)) return "lib";
    if (/^\/usr\/include\//.test(path)) return "dev";
    if (/^\/usr\/lib(64)?\/lib[^/]*\.a$/.test(path)) return "staticdev";
    // unversioned top-level lib*.so: linker symlink ships in dev but
    // colors as a lib symlink (lighter purple) -- it points into the
    // lib world, and its target colors as the lib it is. A regular
    // file here (libtool -release / LD_PRELOAD object) -> lib.
    if (/^\/usr\/lib(64)?\/lib[^/]*\.so$/.test(path)) {
      return kind === "l" ? "lib-ln" : "lib";
    }
    if (/^\/usr\/lib(64)?\/[^/]*\.so$/.test(path)) return "lib";
    if (/^\/usr\/lib(64)?\/(pkgconfig|cmake)\//.test(path)) return "dev";
    if (/^\/usr\/lib(64)?\/[^/]*\.o$/.test(path)) return "dev";
    if (/^\/usr\/share\/aclocal[^/]*\//.test(path)) return "dev";
    if (/^\/usr\/share\/man\//.test(path)) return "man";
    if (/^\/usr\/share\/info\//.test(path)) return "info";
    if (/^\/usr\/share\/pkg-licenses\//.test(path)) return "license";
    if (/^\/usr\/share\/(doc|gtk-doc)\//.test(path)) return "doc";
    if (/^\/usr\/share\/locale\//.test(path)) return "lang";
    // sbin is the bin bucket classifier-wise, but gets its own more
    // cyan hue so admin binaries stand apart at a glance.
    if (/^\/usr\/sbin\//.test(path)) return "sbin";
    if (/^\/usr\/(bin|libexec)\//.test(path)) return "bin";
    // /etc content renders plain: config is expected there, so no
    // tint. The conf hue stays for unit/conf-shaped files installed
    // elsewhere.
    if (/^\/etc\//.test(path)) return "etc";
    // tier 2: extension / basename, anywhere on disk
    const base = path.slice(path.lastIndexOf("/") + 1);
    if (/\.so(\.[0-9.]+)?$/.test(base)) return "lib"; // nested = dlopen module
    if (/\.(h|hh|hpp|hxx|tcc|pc|cmake|m4|la|o|def|inc)$/.test(base)) return "dev";
    if (/\.(a|LIB)$/.test(base)) return "staticdev";
    if (/\.debug$/.test(base)) return "debug";
    if (/\.(mo|po|pot)$/.test(base)) return "lang";
    if (/\.(txt|md|rst|html|pdf|pod|texi)$/.test(base)) return "doc";
    if (/^(README|COPYING|LICEN[CS]E|AUTHORS|NEWS|ChangeLog|TODO|CHANGES|NOTICE)/.test(base)) return "doc";
    if (/\.(py|pyc|pyi|pm|pl|sh|awk|el|tcl|bash|zsh|fish|csh|vim)$/.test(base)) return "script";
    if (/\.(service|target|socket|timer|mount|slice|preset|conf|rules|hwdb|network|link|cnf|cfg|ini)$/.test(base)) return "conf";
    // Residual /usr/share/<dir> data: neutral blue-gray when <dir>
    // carries the package's own name (gettext, cmake-4.3), a
    // different blue tint when the dir is named something else --
    // data landing under a foreign name is worth a second look.
    // Without package context the neutral shade applies.
    const share = /^\/usr\/share\/([^/]+)\//.exec(path);
    if (share) {
      if (!pkg || share[1] === pkg || share[1].startsWith(pkg + "-")) {
        return "share";
      }
      return "share-other";
    }
    return kind === "l" ? "link" : "data";
  }

  // One render_entry line from pkg-format:
  //   [sub]  <10-char mode> <uid>:<gid> <right-aligned size|->  <path>[ -> <target>]
  // Whitespace is captured so the colorized DOM's textContent is
  // byte-identical to the plain body (copy-paste safe).
  const CONTENTS_ENTRY_RE =
    /^(\[[^\]]*\] {2})([dlcbps-][rwxsStT-]{9})( )(\d+:\d+)( +)(\d+|-)( {2})(.+)$/;
  const CONTENTS_HEADER_RE = /^\[[^\]]*\] {2}(\S+) \S+\.\S+ {2}\(\d+ files/;
  // The header's "  requires:  a, b, c" relation lines.
  const CONTENTS_REL_RE = /^( {2}(?:requires|provides|conflicts): +)(.*)$/;
  const DEP_ENTRY_RE = /^([a-z][a-z0-9_-]*):(\S+)(.*)$/;
  const DEP_NAMESPACES = new Set(["soname", "package", "interp", "pkgconfig", "perl", "perlapi", "rustlib"]);

  // One relation line, one capability per line, aligned under the first.
  // Each capability is colored by namespace and links to where it leads:
  // a require or conflict to its provider (resolved later by
  // resolveDepProviders), a provide to whoever requires it.
  function renderDepRelation(label, list) {
    const span = h("span", { class: "c-rel" });
    span.appendChild(h("span", { class: "c-meta" }, label));
    const entries = list.split(", ");
    const indent = "\n" + " ".repeat(label.length);
    const provides = label.trim() === "provides:";
    entries.forEach((entry, i) => {
      if (i) span.appendChild(document.createTextNode(indent));
      const m = DEP_ENTRY_RE.exec(entry);
      if (!m) {
        span.appendChild(h("span", { class: "c-meta" }, entry));
        return;
      }
      const [, ns, name, constraint] = m;
      const cap = renderDepCap(ns, name, provides);
      span.appendChild(cap);
      if (constraint) span.appendChild(h("span", { class: "c-meta" }, constraint));
      if (cap.dataset.depNs && ns !== "package") {
        span.appendChild(h("span", { class: "dep-provider", "data-for": `${ns}:${name}` }));
      }
    });
    return span;
  }

  function renderDepCap(ns, name, provides) {
    const cls = `dep dep-${DEP_NAMESPACES.has(ns) ? ns : "other"}`;
    const text = h("span", null, h("span", { class: "dep-ns" }, `${ns}:`), name);
    if (provides) {
      return h("a", {
        class: cls,
        href: searchHash({ q: name, kind: "requires" }),
        title: `who requires ${ns}:${name}`,
      }, text);
    }
    if (ns === "package") {
      const slash = name.indexOf("/");
      const pkg = slash === -1 ? name : name.slice(0, slash);
      return h("a", {
        class: cls,
        href: searchHash({ q: pkg, kind: "package" }),
        "data-dep-ns": ns,
        "data-dep-name": name,
      }, text);
    }
    // interp: is satisfied by a shipped file, and file search is not exact
    // enough to name the owner, so it stays a search link.
    const kind = ns === "interp" ? "file" : "provides";
    const a = h("a", { class: cls, href: searchHash({ q: name, kind }) }, text);
    if (kind === "file") return a;
    a.dataset.depNs = ns;
    a.dataset.depName = name;
    return a;
  }

  // Requires resolve through the search index, cached across modal opens.
  // A prefix hit for a longer name must not pass for the provider, so only
  // exact (namespace, name) matches count; the pinned build wins, else the
  // newest. Unresolved entries keep their search link.
  const depProviderCache = new Map();
  function lookupDepProviders(ns, name) {
    const key = `${ns}:${name}`;
    if (depProviderCache.has(key)) return depProviderCache.get(key);
    const pkg = ns === "package" ? name.split("/")[0] : null;
    const p = new URLSearchParams();
    p.set("q", pkg || name);
    p.set("kind", pkg ? "package" : "provides");
    p.set("limit", "50");
    const pr = fetchSearch(p.toString()).then((res) => {
      if (!res.ok) return [];
      const hits = (res.data.groups || []).flatMap((g) => g.hits || []);
      const exact = pkg
        ? hits.filter((x) => x.package === pkg)
        : hits.filter((x) => x.namespace === ns && x.text === name);
      const best = new Map();
      for (const x of exact) {
        const cur = best.get(x.package);
        if (!cur || (x.pinned && !cur.pinned)) best.set(x.package, x);
      }
      return [...best.values()];
    });
    depProviderCache.set(key, pr);
    return pr;
  }

  async function resolveDepProviders(root) {
    const links = [...root.querySelectorAll("a[data-dep-ns]")];
    let next = 0;
    const worker = async () => {
      while (next < links.length) {
        const a = links[next++];
        const ns = a.dataset.depNs;
        const name = a.dataset.depName;
        const found = await lookupDepProviders(ns, name);
        if (!found.length) continue;
        if (ns === "package") {
          const x = found[0];
          const sub = name.includes("/") ? name.slice(name.indexOf("/") + 1) : null;
          a.href = nvrHref(x.package, x.version, x.release, x.repo, sub);
          a.title = `${x.package}-${x.version}-${x.release} in ${x.repo}`;
          continue;
        }
        let slot = a.nextSibling;
        while (slot && !(slot.dataset && slot.dataset.for === `${ns}:${name}`)) slot = slot.nextSibling;
        if (!slot) continue;
        slot.appendChild(h("span", { class: "c-meta" }, "  <- "));
        found.forEach((x, i) => {
          if (i) slot.appendChild(document.createTextNode(" "));
          const sub = (x.subpkgs || [])[0];
          slot.appendChild(h("a", {
            class: found.length > 1 ? "dep-prov dep-prov-multi" : "dep-prov",
            href: nvrHref(x.package, x.version, x.release, x.repo, sub),
            title: `${x.package}-${x.version}-${x.release} in ${x.repo}` +
              (found.length > 1 ? " (more than one package provides this)" : ""),
          }, sub ? `${x.package}/${sub}` : x.package));
        });
      }
    };
    await Promise.all([worker(), worker(), worker(), worker()]);
  }

  // The 10-char mode word: muted baseline, with per-char highlights for
  // the type char and the risk bits (setuid/setgid, group/world write).
  // A sticky world-writable dir (/tmp 1777) downgrades to the warn hue.
  // Symlink modes are fixed at lrwxrwxrwx and carry no information, so
  // risk bits are not highlighted on symlink lines.
  function renderModeWord(mode) {
    const span = h("span", { class: "c-meta" });
    const symlink = mode[0] === "l";
    const sticky = mode[9] === "t" || mode[9] === "T";
    let plain = "";
    const flush = () => {
      if (plain) span.appendChild(document.createTextNode(plain));
      plain = "";
    };
    for (let i = 0; i < mode.length; i++) {
      const ch = mode[i];
      let cls = null;
      if (i === 0) {
        if (ch === "d") cls = "fc-dir";
        else if (ch === "l") cls = "fc-link";
        else if (ch !== "-") cls = "fc-special"; // c/b/p/s device nodes
      } else if (!symlink && (i === 3 || i === 6) && (ch === "s" || ch === "S")) {
        cls = "fa-sid";
      } else if (!symlink && i === 5 && ch === "w") {
        cls = "fa-gw";
      } else if (!symlink && i === 8 && ch === "w") {
        cls = sticky ? "fa-ww-sticky" : "fa-ww";
      }
      if (cls) {
        flush();
        span.appendChild(h("span", { class: cls }, ch));
      } else {
        plain += ch;
      }
    }
    flush();
    return span;
  }

  // Resolve a symlink target against the link's own directory so the
  // classifier sees an absolute path ("systemd-sysext" next to
  // /usr/bin/systemd-confext is /usr/bin/systemd-sysext). Only used
  // for classification; the displayed text stays the raw target.
  function resolveLinkTarget(linkPath, target) {
    if (target.startsWith("/")) return target;
    const segs = linkPath.split("/").slice(0, -1).concat(target.split("/"));
    const out = [];
    for (const s of segs) {
      if (s === "" || s === ".") continue;
      if (s === "..") out.pop();
      else out.push(s);
    }
    return "/" + out.join("/");
  }

  function sizeClass(size) {
    if (size >= 104857600) return "fa-sz100";
    if (size >= 10485760) return "fa-sz10";
    if (size >= 1048576) return "fa-sz1";
    return "c-meta";
  }

  // Colorize a whole contents body into a DocumentFragment. Tolerant:
  // lines that are not render_entry-shaped (arch headers, the
  // license/deps block, footer, error text) pass through as plain
  // text, so any caller holding render_entry output can use this.
  function contentsFragment(text, pkgName) {
    const frag = document.createDocumentFragment();
    // Package context for the /usr/share/<pkgname> rules: the arch
    // header lines name the package; the caller's hint covers bodies
    // without headers (the proposal new_contents listing).
    let pkg = pkgName || null;
    let plain = "";
    const flushPlain = () => {
      if (plain) frag.appendChild(document.createTextNode(plain));
      plain = "";
    };
    for (const line of text.split("\n")) {
      const m = CONTENTS_ENTRY_RE.exec(line);
      if (!m) {
        const hdr = CONTENTS_HEADER_RE.exec(line);
        const rel = CONTENTS_REL_RE.exec(line);
        if (rel) {
          flushPlain();
          frag.appendChild(renderDepRelation(rel[1], rel[2]));
          plain = "\n";
        } else if (hdr) {
          pkg = hdr[1];
          flushPlain();
          frag.appendChild(h("span", { class: "c-hdr" }, line));
          plain = "\n";
        } else {
          plain += line + "\n";
        }
        continue;
      }
      flushPlain();
      const [, sub, mode, sp1, own, sp2, size, sp3, rest] = m;
      frag.appendChild(h("span", { class: "c-meta" }, sub));
      frag.appendChild(renderModeWord(mode));
      frag.appendChild(document.createTextNode(sp1));
      frag.appendChild(
        h("span", { class: own === "0:0" ? "c-meta" : "fa-own" }, own),
      );
      frag.appendChild(document.createTextNode(sp2));
      frag.appendChild(
        h("span", { class: size === "-" ? "c-meta" : sizeClass(Number(size)) }, size),
      );
      frag.appendChild(document.createTextNode(sp3));
      // Symlink lines carry "path -> target"; the target stays muted.
      let path = rest;
      let target = null;
      if (mode[0] === "l") {
        const arrow = rest.indexOf(" -> ");
        if (arrow !== -1) {
          path = rest.slice(0, arrow);
          target = rest.slice(arrow);
        }
      }
      // Soname symlinks (libz.so.1 -> libz.so.1.3.1) take a lighter
      // purple than the real object they point at.
      let cls = classifyContentsPath(path, mode[0], pkg);
      if (cls === "lib" && mode[0] === "l") cls = "lib-ln";
      if (cls === "data") {
        frag.appendChild(document.createTextNode(path));
      } else {
        frag.appendChild(h("span", { class: `fc-${cls}` }, path));
      }
      if (target != null) {
        // " -> <target>": muted arrow, then the target colored by ITS
        // classification (kind "-": we point at the thing itself, not
        // a link). Relative targets resolve against the link's own
        // directory first; data renders plain, same as a path.
        frag.appendChild(h("span", { class: "c-meta" }, " -> "));
        const tpath = target.slice(4);
        const tcls = classifyContentsPath(
          resolveLinkTarget(path, tpath),
          "-",
          pkg,
        );
        if (tcls === "data") {
          frag.appendChild(document.createTextNode(tpath));
        } else {
          frag.appendChild(h("span", { class: `fc-${tcls}` }, tpath));
        }
      }
      plain = "\n";
    }
    flushPlain();
    return frag;
  }

  // Modal containing one subpackage's contents listing. Pure DOM: no
  // hash navigation, so the host page is not re-fetched or re-rendered.
  // close() also lets the caller dismiss it (e.g. when the operator
  // picks a different subpackage); onClose is where the caller clears
  // whatever it highlighted.
  function renderContentsModal(name, version, release, subpkg, onClose) {
    const shell = dialogShell(`${name}-${version}-${release} / ${subpkg}`, onClose, {
      cls: "modal-contents",
      bare: true,
      anchored: false,
    });
    const body = h("pre", { class: "contents-body" }, "loading...");
    shell.dialog.appendChild(body);
    return {
      body,
      close: () => {
        if (shell.finish() && onClose) onClose();
      },
    };
  }

  // Shared in-place contents-modal controller used by every view that
  // lists subpackage outputs (package-detail, designer-target build
  // outputs, job-detail outputs). Opening/closing is pure DOM -- no
  // hash navigation -- so the heavy host view is never re-fetched on a
  // toggle. `slot` is the container whose rows/links carry the active
  // highlight; `titleEl`, when given, gets a " / <subpkg>" breadcrumb
  // appended while the modal is open. `fetchText(subpkg)` supplies the
  // body. Returns openContents(subpkg).
  function makeContentsModalOpener(opts) {
    const { slot, name, version, release, titleEl, fetchText } = opts;
    let activeModal = null;
    const setActiveSubpkg = (active) => {
      slot
        .querySelectorAll("tr.active")
        .forEach((r) => r.classList.remove("active"));
      slot
        .querySelectorAll("a.id-subpkg.active")
        .forEach((a) => a.classList.remove("active"));
      if (!active) return;
      slot
        .querySelectorAll("tr[data-subpkg]")
        .forEach((r) => {
          if (r.dataset.subpkg === active) r.classList.add("active");
        });
      slot.querySelectorAll("a.id-subpkg").forEach((a) => {
        if (a.textContent === active) a.classList.add("active");
      });
    };
    const setTitleSubpkg = (active) => {
      if (!titleEl) return;
      titleEl
        .querySelectorAll(".title-subpkg-sep, .title-subpkg")
        .forEach((n) => n.remove());
      if (!active) return;
      titleEl.appendChild(h("span", { class: "title-subpkg-sep" }, " / "));
      titleEl.appendChild(h("span", { class: "id-subpkg title-subpkg" }, active));
    };
    return (subpkg) => {
      if (activeModal) activeModal.close();
      setActiveSubpkg(subpkg);
      setTitleSubpkg(subpkg);
      const modal = renderContentsModal(name, version, release, subpkg, () => {
        activeModal = null;
        setActiveSubpkg(null);
        setTitleSubpkg(null);
      });
      activeModal = modal;
      fetchText(subpkg)
        .then((text) => {
          clear(modal.body);
          modal.body.appendChild(contentsFragment(text, name));
          resolveDepProviders(modal.body);
        })
        .catch((e) => {
          modal.body.textContent = `(contents fetch failed: ${e})`;
        });
    };
  }

  function firstRepoForBuild(build) {
    for (const sub of build.subpackages || []) {
      for (const arch of sub.arches || []) {
        if (arch.repo) return arch.repo;
      }
    }
    return "";
  }

  async function fetchPackageContents(name, version, release, repo, subpkg, scratch) {
    const params = [];
    if (scratch) {
      // Scratch wins over repo: a proposal's outputs are in
      // scratch only, not yet copied into any stage repo.
      params.push(`scratch=${encodeURIComponent(scratch)}`);
    } else if (repo) {
      params.push(`repo=${encodeURIComponent(repo)}`);
    }
    if (subpkg) params.push(`subpkg=${encodeURIComponent(subpkg)}`);
    const qs = params.length ? `?${params.join("&")}` : "";
    const url =
      `/local/packages/${encodeURIComponent(name)}` +
      `/${encodeURIComponent(version)}` +
      `/${encodeURIComponent(release)}/contents${qs}`;
    const r = await fetch(url, { headers: { Accept: "text/plain" } });
    if (!r.ok) {
      const body = await r.text().catch(() => "");
      throw new Error(`status ${r.status}${body ? ` -- ${body}` : ""}`);
    }
    return await r.text();
  }

  // Filter a package to just the subpackages + arches present at
  // a specific (version, release). Mirrors flattenBuilds but
  // scoped to one build. Sort: 'main' (the source package) first,
  // 'lang/*' locale slices last, everything else alphabetical
  // between. RPM convention -- the main package is the headline
  // of the build; locale shards are the bulky tail.
  function extractBuild(pkg, version, release) {
    const subpackages = [];
    for (const sub of pkg.subpackages || []) {
      const matches = (sub.versions || []).filter(
        (v) => v.version === version && v.release === release,
      );
      if (matches.length) {
        subpackages.push({ name: sub.name, arches: matches });
      }
    }
    subpackages.sort((a, b) => subpackageOrder(a.name) - subpackageOrder(b.name)
      || a.name.localeCompare(b.name));
    return { subpackages };
  }

  // Canonical subpackage ordering, used in EVERY view that lists
  // subpackages: main first, then ordinary subpackages, then
  // debuginfo, then locale `lang/**` last. lang/** is always collapsed
  // into a default-closed section by the renderers.
  function subpackageOrder(name) {
    if (name === "main") return 0;
    if (name === "debuginfo") return 2;
    if (isLangSubpkg(name)) return 3;
    return 1;
  }
  function isLangSubpkg(name) {
    return name === "lang" || name.startsWith("lang/");
  }
  function compareSubpkgNames(a, b) {
    return subpackageOrder(a) - subpackageOrder(b) || a.localeCompare(b);
  }

  function renderPackageDetail(d, name, version, release, build, repo, activeSubpkg, onSubpkgClick) {
    const wrap = h("div", { class: "packages-detail" });
    const buildRepo = repo || firstRepoForBuild(build);
    const recipeLink = registryRepos().then((pairs) => {
      const hit = pairs.find((p) => p.repo === buildRepo);
      if (!hit) return null;
      return h(
        "a",
        {
          class: "id-registry",
          href: `#/registries/${encodeURIComponent(hit.registry)}/recipes/${encodeURIComponent(name)}`,
        },
        `${hit.registry} / ${name}`,
      );
    });
    wrap.appendChild(
      h(
        "table",
        { class: "meta" },
        h(
          "tbody",
          null,
          metaRow("name", name),
          metaRow("version", version),
          metaRow("release", release),
          metaRow("recipe", laterCell(recipeLink)),
          metaRow("subpackages", String(build.subpackages.length)),
          metaRow("metadata", d.metadata_dir),
        ),
      ),
    );
    // One table for the whole build, one row per (subpkg, arch)
    // shard via the shared outputs renderer. Ordering (main first,
    // locale lang/* last) is reapplied there by subpackageOrder.
    const rows = [];
    build.subpackages.forEach((sub) => {
      sub.arches.forEach((v) => {
        rows.push({
          subpkg: sub.name,
          arch: v.arch,
          repo: v.repo,
          version: v.version,
          release: v.release,
          compressed: v.compressed,
          uncompressed: v.uncompressed,
          sha256: v.sha256,
          href: nvrHref(name, version, release, repo, sub.name),
        });
      });
    });
    wrap.appendChild(renderSubpkgOutputsTable(rows, activeSubpkg, onSubpkgClick));
    return wrap;
  }

  function fmtBytes(n) {
    if (typeof n !== "number") return "--";
    if (n < 1024) return `${n} B`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
    if (n < 1024 * 1024 * 1024) return `${(n / 1024 / 1024).toFixed(1)} MB`;
    return `${(n / 1024 / 1024 / 1024).toFixed(1)} GB`;
  }

  // -- View: trust (local TUF metadata read) -------------------------

  async function viewTrust(query) {
    const root = h("section");
    root.appendChild(h("h1", null, "Trust"));
    const slot = h("div");
    root.appendChild(slot);
    slot.appendChild(renderLoading());
    const want = query && query.get("repo");
    try {
      const [keys, res] = await Promise.all([
        localOrNull("/local/trust/keys"),
        localGet(want ? `/local/trust?repo=${encodeURIComponent(want)}` : "/local/trust"),
      ]);
      clear(slot);
      if (keys && keys.repos.length) slot.appendChild(renderTrustKeys(keys.repos, res.ok ? res.data.repo : want));
      if (!res.ok) {
        slot.appendChild(res.status === 404
          ? h("p", { class: "empty" }, `no local trust: ${res.reason}`)
          : h("div", { class: "err" }, `trust read failed: ${res.reason}`));
        return root;
      }
      if (res.data.repo) slot.appendChild(h("h2", { class: "part", "data-part": "repo" }, res.data.repo));
      slot.appendChild(renderTrust(res.data));
      tabSplit(slot, "h2.part", want ? "repo" : null);
    } catch (e) {
      clear(slot);
      slot.appendChild(renderError(e));
    }
    return root;
  }

  // Public repos stopped sharing a root key at root version 3, so every
  // repo's newest root goes side by side, and each key lists who uses it.
  function renderTrustKeys(repos, current) {
    const users = new Map();
    for (const r of repos) {
      for (const role of (r.root && r.root.roles) || []) {
        for (const k of role.keyids || []) {
          if (!users.has(k)) users.set(k, []);
          users.get(k).push(`${r.name} ${role.name}`);
        }
      }
    }
    const keyCell = (role) => {
      if (!role) return h("td", { class: "muted" }, "--");
      const ids = role.keyids || [];
      return h(
        "td",
        { class: "sha", title: ids.join("\n") },
        `${ids.map((k) => k.slice(0, 12)).join(", ") || "--"}${ids.length > 1 ? ` (${role.threshold}/${ids.length})` : ""}`,
      );
    };
    const repoLink = (name) =>
      name === current
        ? h("strong", null, name)
        : h("a", { href: `#/topology?tab=trust&repo=${encodeURIComponent(name)}` }, name);
    const roleOf = (r, name) => r.root && (r.root.roles || []).find((x) => x.name === name);
    const clerks = (r) => {
      const ks = ["targets", "snapshot", "timestamp"].map((n) => ((roleOf(r, n) || {}).keyids || []).join(","));
      return ks.every((k) => k === ks[0]) ? null : "role keys differ";
    };
    const wrap = h("div", { class: "trust-keys" });
    wrap.appendChild(h("h2", { class: "part" }, `root keys by repo (${repos.length})`));
    wrap.appendChild(
      h(
        "table",
        { class: "trust-roles" },
        h(
          "thead",
          null,
          h(
            "tr",
            null,
            h("th", null, "repo"),
            h("th", null, "root"),
            h("th", null, "expires"),
            h("th", null, "root key"),
            h("th", null, "targets key"),
            h("th", null, "snapshot / timestamp"),
          ),
        ),
        h(
          "tbody",
          null,
          repos.map((r) =>
            r.root
              ? h(
                  "tr",
                  { class: rowExpiryClass(r.root.expires) },
                  h("td", null, repoLink(r.name)),
                  h("td", null, r.root.filename),
                  h("td", null, fmtExpiryDelta(r.root.expires)),
                  keyCell(roleOf(r, "root")),
                  keyCell(roleOf(r, "targets")),
                  clerks(r) ? h("td", { class: "warn" }, clerks(r)) : h("td", { class: "muted" }, "same as targets"),
                )
              : h(
                  "tr",
                  null,
                  h("td", null, repoLink(r.name)),
                  h("td", { colspan: "5", class: "err" }, r.error || "unreadable"),
                ),
          ),
        ),
      ),
    );
    wrap.appendChild(h("h2", { class: "part" }, `distinct keys (${users.size})`));
    wrap.appendChild(
      h(
        "table",
        { class: "trust-roles" },
        h("thead", null, h("tr", null, h("th", null, "keyid"), h("th", null, "used by"))),
        h(
          "tbody",
          null,
          [...users.entries()]
            .sort((a, b) => b[1].length - a[1].length || a[0].localeCompare(b[0]))
            .map(([k, who]) =>
              h(
                "tr",
                null,
                h("td", { class: "sha", title: k }, k.slice(0, 12)),
                h("td", null, who.join(", ")),
              ),
            ),
        ),
      ),
    );
    return wrap;
  }

  function renderTrust(t) {
    const wrap = h("div", { class: "trust-detail" });
    wrap.appendChild(
      h(
        "table",
        { class: "meta" },
        h("tbody", null, metaRow("metadata", t.metadata_dir)),
      ),
    );

    wrap.appendChild(h("h2", null, "summary"));
    wrap.appendChild(
      h(
        "table",
        { class: "trust-roles" },
        h(
          "thead",
          null,
          h(
            "tr",
            null,
            h("th", null, "role"),
            h("th", null, "file"),
            h("th", null, "version"),
            h("th", null, "expires"),
            h("th", null, "in"),
            h("th", null, "sigs"),
          ),
        ),
        h(
          "tbody",
          null,
          [
            rowForRole("root", t.root.filename, t.root.version, t.root.expires, t.root.signature_count),
            rowForRole("snapshot", t.snapshot.filename, t.snapshot.version, t.snapshot.expires, t.snapshot.signature_count),
            rowForRole("targets", t.targets.filename, t.targets.version, t.targets.expires, t.targets.signature_count),
            rowForRole("timestamp", t.timestamp.filename, t.timestamp.version, t.timestamp.expires, t.timestamp.signature_count, 1),
          ],
        ),
      ),
    );

    wrap.appendChild(h("h2", null, "root"));
    wrap.appendChild(
      h(
        "table",
        { class: "meta" },
        h(
          "tbody",
          null,
          metaRow("spec_version", t.root.spec_version || "--"),
          metaRow("consistent_snapshot", t.root.consistent_snapshot ? "yes" : "no"),
        ),
      ),
    );

    wrap.appendChild(h("h3", null, "roles"));
    wrap.appendChild(
      h(
        "table",
        { class: "trust-roles" },
        h(
          "thead",
          null,
          h(
            "tr",
            null,
            h("th", null, "name"),
            h("th", null, "threshold"),
            h("th", null, "keyids"),
          ),
        ),
        h(
          "tbody",
          null,
          t.root.roles.map((r) =>
            h(
              "tr",
              null,
              h("td", null, r.name),
              h("td", null, String(r.threshold)),
              h("td", { class: "keyids" }, (r.keyids || []).map((k) => k.slice(0, 12)).join(", ")),
            ),
          ),
        ),
      ),
    );

    wrap.appendChild(h("h3", null, `keys (${t.root.keys.length})`));
    wrap.appendChild(
      h(
        "table",
        { class: "trust-roles" },
        h(
          "thead",
          null,
          h(
            "tr",
            null,
            h("th", null, "keyid"),
            h("th", null, "type"),
            h("th", null, "scheme"),
            h("th", null, "public"),
          ),
        ),
        h(
          "tbody",
          null,
          t.root.keys.map((k) =>
            h(
              "tr",
              null,
              h("td", { class: "sha", title: k.keyid }, k.keyid.slice(0, 12)),
              h("td", null, k.keytype),
              h("td", null, k.scheme),
              h("td", { class: "sha" }, k.public_prefix),
            ),
          ),
        ),
      ),
    );

    if (t.snapshot.meta.length) {
      wrap.appendChild(h("h2", null, "snapshot.meta"));
      wrap.appendChild(renderMetaTable(t.snapshot.meta));
    }
    if (t.timestamp.meta.length) {
      wrap.appendChild(h("h2", null, "timestamp.meta"));
      wrap.appendChild(renderMetaTable(t.timestamp.meta));
    }
    if (typeof t.targets.target_count === "number") {
      wrap.appendChild(h("h2", null, "targets"));
      wrap.appendChild(
        h(
          "table",
          { class: "meta" },
          h("tbody", null, metaRow("count", String(t.targets.target_count))),
        ),
      );
    }

    return wrap;
  }

  function renderMetaTable(meta) {
    return h(
      "table",
      { class: "trust-roles" },
      h(
        "thead",
        null,
        h(
          "tr",
          null,
          h("th", null, "name"),
          h("th", null, "version"),
          h("th", null, "length"),
          h("th", null, "sha256"),
        ),
      ),
      h(
        "tbody",
        null,
        meta.map((m) =>
          h(
            "tr",
            null,
            h("td", null, m.name),
            h("td", null, String(m.version)),
            h("td", null, m.length != null ? String(m.length) : "--"),
            h(
              "td",
              { class: "sha", title: m.sha256 || "" },
              (m.sha256 || "--").slice(0, 12),
            ),
          ),
        ),
      ),
    );
  }

  function rowForRole(name, filename, version, expires, sigs, soonDays) {
    return h(
      "tr",
      { class: rowExpiryClass(expires, soonDays) },
      h("td", null, name),
      h("td", null, filename),
      h("td", null, String(version)),
      h("td", null, expires || "--"),
      h("td", null, fmtExpiryDelta(expires)),
      h("td", null, String(sigs)),
    );
  }

  function fmtExpiryDelta(iso) {
    if (!iso) return "--";
    const t = Date.parse(iso);
    if (Number.isNaN(t)) return "--";
    const days = Math.round((t - Date.now()) / (1000 * 60 * 60 * 24));
    if (days < 0) return `EXPIRED (${-days}d ago)`;
    if (days === 0) return "today";
    if (days === 1) return "1 day";
    return `${days} days`;
  }

  // The timestamp lives on a 4-day TTL the heartbeat refreshes, so a
  // 30-day warning would flag it forever; under a day means it stalled.
  function rowExpiryClass(iso, soonDays = 30) {
    if (!iso) return null;
    const t = Date.parse(iso);
    if (Number.isNaN(t)) return null;
    const days = (t - Date.now()) / (1000 * 60 * 60 * 24);
    if (days < 0) return "expired";
    if (days < soonDays) return "expiring-soon";
    return null;
  }

  // -- View: scratch (local per-attempt scratch publishes) -----------

  function fetchScratch() {
    return localGet("/local/scratch");
  }

  // Join the scratch repo (per-attempt directories) to the dispatcher
  // jobs (orphan detection) and the designer run-index (closure
  // attribution). Returns the per-attempt rows, column totals, and a
  // closure-id -> footprint map the closures matrix joins against.
  // Missing jobs/run-index degrade gracefully: no orphan flags, no
  // closure attribution, but the on-disk sizes still total.
  function buildScratchAgg(res, jobs, runIndex) {
    if (!res.ok) return { ok: false, status: res.status, reason: res.reason };
    const knownJobIds = new Set((jobs || []).map((j) => j.id));
    const jobRunId = new Map((jobs || []).map((j) => [j.id, j.run_id]));
    const closureMap = runClosureMap(runIndex);
    const rows = (res.data.attempts || []).map((a) => {
      const sz = scratchAttemptSizes(a);
      const orphan = !!a.job_id && knownJobIds.size > 0 && !knownJobIds.has(a.job_id);
      const runId = a.job_id ? jobRunId.get(a.job_id) : undefined;
      const closure = runId ? closureMap.get(runId) : undefined;
      // The job-id is a ULID; its embedded mint time dates the attempt.
      const ts = ulidTimestamp(a.job_id);
      return { a, ...sz, orphan, closure, ts };
    });
    rows.sort((x, y) => y.compressed - x.compressed);
    const totals = {
      comp: rows.reduce((s, r) => s + r.compressed, 0),
      uncomp: rows.reduce((s, r) => s + r.uncompressed, 0),
      pkgs: rows.reduce((s, r) => s + r.pkgs, 0),
      attempts: rows.length,
      orphanCount: rows.filter((r) => r.orphan).length,
    };
    // Roll attempts up by closure id for the matrix join. Attempts with
    // no closure (manual scratch dispatches, swept runs) are left out of
    // the map -- their disk still totals in the by-attempt foot below.
    const byClosureId = new Map();
    for (const r of rows) {
      if (!r.closure) continue;
      const key = r.closure.closure_id;
      let agg = byClosureId.get(key);
      if (!agg) {
        agg = { attempts: 0, pkgs: 0, compressed: 0, uncompressed: 0, newest: null };
        byClosureId.set(key, agg);
      }
      agg.attempts += 1;
      agg.pkgs += r.pkgs;
      agg.compressed += r.compressed;
      agg.uncompressed += r.uncompressed;
      if (r.ts && (!agg.newest || r.ts > agg.newest)) agg.newest = r.ts;
    }
    return { ok: true, rows, totals, byClosureId };
  }

  // Sum one attempt's per-package payload sizes.
  function scratchAttemptSizes(a) {
    let compressed = 0;
    let uncompressed = 0;
    for (const p of a.packages || []) {
      compressed += p.compressed || 0;
      uncompressed += p.uncompressed || 0;
    }
    return { compressed, uncompressed, pkgs: (a.packages || []).length };
  }

  // Scratch disk footprint section on the closures page. The matrix
  // above already carries per-closure disk totals (joined by closure
  // id); this is the per-attempt detail -- biggest on-disk consumer
  // first, totalled in the foot (pairs with the header disk-free
  // indicator) -- and the only place that surfaces orphans: dirs with
  // no matching job in the dispatcher DB, which #/builds (DB-driven)
  // never lists, and attempts with no closure (manual dispatches).
  function renderScratchSection(scratch) {
    const sec = h("div", { class: "scratch-detail" });
    sec.appendChild(h("h2", null, "scratch disk footprint"));
    if (!scratch.ok) {
      const cls = scratch.status === 404 ? "empty" : "err";
      const msg = scratch.status === 404
        ? `no local scratch root: ${scratch.reason}`
        : `scratch read failed: ${scratch.reason}`;
      sec.appendChild(h("p", { class: cls }, msg));
      return sec;
    }
    if (!scratch.rows.length) {
      sec.appendChild(h("p", { class: "empty" }, "(no scratch attempts published)"));
      return sec;
    }
    sec.appendChild(filtered(renderScratchAttempts(scratch.rows, scratch.totals), "package, closure"));
    return sec;
  }

  function renderScratchAttempts(rows, totals) {
    return h(
      "table",
      { class: "scratch" },
      h(
        "thead",
        null,
        h(
          "tr",
          null,
          h("th", null, "job id"),
          h("th", null, "n-v-r"),
          h("th", { class: "num" }, "pkgs"),
          h("th", { class: "num" }, "compressed"),
          h("th", { class: "num" }, "uncompressed"),
          h("th", { class: "num" }, "age"),
        ),
      ),
      h(
        "tbody",
        null,
        rows.map((r) =>
          h(
            "tr",
            r.orphan ? { class: "scratch-orphan" } : null,
            h(
              "td",
              null,
              r.a.job_id
                ? h(
                    "a",
                    {
                      class: "id-job",
                      href: `#/jobs/${encodeURIComponent(r.a.job_id)}`,
                    },
                    r.a.job_id,
                  )
                : "(no job id)",
              r.orphan
                ? h("span", { class: "scratch-orphan-tag", title: "no matching job in the dispatcher DB -- on-disk only" }, " orphan")
                : null,
            ),
            h("td", null, scratchNvrLabel(r.a)),
            h("td", { class: "num" }, String(r.pkgs)),
            h("td", { class: "num" }, fmtBytes(r.compressed)),
            h("td", { class: "num" }, fmtBytes(r.uncompressed)),
            h("td", { class: "num", title: r.ts || "" }, fmtAgo(r.ts)),
          ),
        ),
      ),
      h(
        "tfoot",
        null,
        h(
          "tr",
          null,
          h(
            "td",
            null,
            `${totals.attempts} attempts`,
            totals.orphanCount ? h("span", { class: "scratch-orphan-tag" }, ` -- ${totals.orphanCount} orphaned`) : null,
          ),
          h("td", null, ""),
          h("td", null, ""),
          h("td", { class: "num" }, String(totals.pkgs)),
          h("td", { class: "num" }, fmtBytes(totals.comp)),
          h("td", { class: "num" }, fmtBytes(totals.uncomp)),
        ),
      ),
    );
  }

  // Collapse an attempt's packages into one n-v-r label. All
  // subpackages of one source build share (name, version, release),
  // so the first package is representative. If the attempt is
  // empty or somehow carries multiple distinct n-v-rs, surface
  // that honestly rather than picking one silently.
  function scratchNvrLabel(attempt) {
    const pkgs = attempt.packages || [];
    if (!pkgs.length) return "(no pkg-meta)";
    const seen = new Set();
    for (const p of pkgs) {
      seen.add(`${p.name}-${p.version}-${p.release}`);
    }
    const arr = [...seen].sort();
    if (arr.length === 1) return arr[0];
    return `${arr[0]} (+${arr.length - 1} more)`;
  }

  // -- View: repos (multi-stage-repo summary) ------------------------

  function fetchRepos() {
    return localGet("/local/repos");
  }

  function fetchRepoDetail(name) {
    return localGet(`/local/repos/${encodeURIComponent(name)}`, "not found");
  }

  async function viewRepos() {
    const root = h("section");
    root.appendChild(h("h1", null, "Repos"));
    const slot = h("div");
    root.appendChild(slot);
    slot.appendChild(renderLoading());
    const res = await fetchRepos();
    clear(slot);
    if (!res.ok && res.status === 404) {
      slot.appendChild(
        h("p", { class: "empty" }, `no local repos: ${res.reason}`),
      );
      return root;
    }
    if (!res.ok) {
      slot.appendChild(
        h("div", { class: "err" }, `repos read failed: ${res.reason}`),
      );
      return root;
    }
    slot.appendChild(renderReposList(res.data));
    return root;
  }

  function renderReposList(d) {
    const wrap = h("div", { class: "repos-list" });
    if (!d.repos.length) {
      wrap.appendChild(
        h(
          "p",
          { class: "empty" },
          `no stage repos with metadata under ${d.repo_root}`,
          d.skipped.length ? ` (skipped: ${d.skipped.join(", ")})` : "",
        ),
      );
      return wrap;
    }
    wrap.appendChild(
      h(
        "table",
        { class: "repos" },
        h(
          "thead",
          null,
          h(
            "tr",
            null,
            h("th", null, "repo"),
            h("th", { title: "newest N.root.json" }, "root"),
            h("th", { title: "timestamp.json version; targets.json version in the tooltip" }, "tuf v"),
            h("th", { title: "timestamp.json, the role with the short TTL" }, "expires"),
            h("th", null, "packages"),
            h("th", null, "subpkgs"),
            h("th", null, "versions"),
          ),
        ),
        h(
          "tbody",
          null,
          d.repos.map((r) =>
            h(
              "tr",
              r.pending || r.retired
                ? { class: r.pending ? "repo-pending" : "repo-retired" }
                : null,
              h(
                "td",
                null,
                r.pending
                  ? h("span", { class: "fg-mute" }, r.name)
                  : h(
                      "a",
                      { class: repoIdClass(r.name), href: repoHref(r.name) },
                      r.name,
                    ),
                r.retired ? retiredBadge() : null,
              ),
              h("td", null, r.root_version != null ? String(r.root_version) : "--"),
              h(
                "td",
                { title: r.pending ? "" : `targets.json v${r.tuf_version}, expires ${r.tuf_expires}` },
                r.pending ? "--" : String(r.timestamp_version != null ? r.timestamp_version : r.tuf_version),
              ),
              r.pending
                ? h("td", { class: "expires" }, h("span", { class: "fg-mute" }, "pending"))
                : r.timestamp_expires
                  ? h(
                      "td",
                      { class: `expires ${rowExpiryClass(r.timestamp_expires, 1) || ""}`, title: r.timestamp_expires },
                      fmtExpiryDelta(r.timestamp_expires),
                    )
                  : h("td", { class: "expires" }, r.tuf_expires),
              h("td", null, String(r.packages)),
              h("td", null, String(r.subpackages)),
              h("td", null, String(r.versions)),
            ),
          ),
        ),
      ),
    );
    if (d.skipped.length) {
      wrap.appendChild(
        h(
          "p",
          { class: "note" },
          `skipped (no metadata/targets.json): ${d.skipped.join(", ")}`,
        ),
      );
    }
    return wrap;
  }

  function repoHref(name) {
    return `#/repos/${encodeURIComponent(name)}`;
  }

  async function viewRepoDetail(name) {
    const root = h("section");
    root.appendChild(
      h(
        "h1",
        null,
        h("a", { href: "#/repos" }, "repos"),
        " / ",
        h("span", { class: repoIdClass(name) }, name),
      ),
    );
    const slot = h("div");
    root.appendChild(slot);
    slot.appendChild(renderLoading());
    const [detailRes, pkgRes] = await Promise.all([
      fetchRepoDetail(name),
      fetchPackages(name),
    ]);
    clear(slot);
    if (!detailRes.ok && detailRes.status === 404) {
      slot.appendChild(
        h("p", { class: "empty" }, `repo not found: ${detailRes.reason}`),
      );
      return root;
    }
    if (!detailRes.ok) {
      slot.appendChild(
        h("div", { class: "err" }, `repo detail failed: ${detailRes.reason}`),
      );
      return root;
    }
    slot.appendChild(renderRepoDetail(detailRes.data, pkgRes));
    return root;
  }

  function renderRepoDetail(d, pkgRes) {
    const wrap = h("div", { class: "repo-detail" });
    // Landing here from a link, the listing's badge is out of sight.
    if (d && d.summary && d.summary.retired) {
      wrap.appendChild(
        h(
          "p",
          { class: "note repo-retired-note" },
          "retired: on disk, not in topology.toml",
        ),
      );
    }
    if (!pkgRes.ok) {
      wrap.appendChild(
        h(
          "div",
          { class: "err" },
          `packages read failed: ${pkgRes.reason}`,
        ),
      );
      return wrap;
    }
    wrap.appendChild(renderPackagesList(pkgRes.data));
    return wrap;
  }

  // Recipe hint for a run row: single-recipe runs show just the name,
  // larger runs show up to three names plus a +N tail. The server caps
  // the shipped list, so the tail count comes from recipes_total, not
  // the list length. A failing run appends a red "N failed" marker.
  function renderRunRecipes(r) {
    if (!r.recipes || r.recipes.length === 0) {
      return h("span", { class: "fg-mute" }, "--");
    }
    const total = r.recipes_total || r.recipes.length;
    const shown = r.recipes.slice(0, 3);
    const parts = shown.flatMap((n, i) =>
      (i === 0 ? [] : [", "]).concat(h("span", { class: "id-recipe" }, n)),
    );
    if (total > 3) parts.push(` +${total - 3}`);
    const fail = r.recipes_fail
      ? h("span", { class: "s-failed" }, ` ${r.recipes_fail} failed`)
      : null;
    return h("span", { title: r.recipes.join(", ") }, ...parts, fail);
  }

  // Shared: render a runs table. `showRepo: true` adds a repo column
  // (used by /#/runs cross-repo view); false omits it (per-repo
  // dashboard already names the repo in the header).
  function renderRunsTable(runs, opts) {
    const showRepo = opts && opts.showRepo;
    return h(
      "table",
      { class: "runs" },
      h(
        "thead",
        null,
        h(
          "tr",
          null,
          h("th", null, "run id"),
          showRepo ? h("th", null, "repo") : null,
          h("th", null, "recipes"),
          h("th", null, "when"),
        ),
      ),
      h(
        "tbody",
        null,
        runs.map((r) => {
          const iso = fmtMtime(r.mtime_ms);
          return h(
            "tr",
            null,
            h(
              "td",
              null,
              h(
                "a",
                {
                  class: "id-build",
                  href: `#/builds/${encodeURIComponent(r.run_id)}`,
                },
                r.run_id,
              ),
            ),
            showRepo
              ? h(
                  "td",
                  null,
                  h(
                    "a",
                    { class: "id-repo", href: repoHref(r.repo) },
                    r.repo,
                  ),
                )
              : null,
            h(
              "td",
              { class: "run-recipes" },
              renderRunRecipes(r),
              r.manifest_present ? null : h("span", { class: "cstate-bad" }, " no manifest"),
            ),
            h("td", { class: "ts", title: iso }, iso ? fmtAgo(iso) : "--"),
          );
        }),
      ),
    );
  }

  function fmtMtime(ms) {
    if (!ms) return "";
    return new Date(ms).toISOString();
  }

  // -- View: runs (cross-repo timeline) ------------------------------

  function fetchRuns() {
    return localGet("/local/runs");
  }

  async function viewRuns() {
    const root = h("section");
    root.appendChild(h("h1", null, "Runs"));
    const slot = h("div");
    root.appendChild(slot);
    slot.appendChild(renderLoading());
    const res = await fetchRuns();
    clear(slot);
    if (!res.ok && res.status === 404) {
      slot.appendChild(
        h("p", { class: "empty" }, `no local runs: ${res.reason}`),
      );
      return root;
    }
    if (!res.ok) {
      slot.appendChild(
        h("div", { class: "err" }, `runs read failed: ${res.reason}`),
      );
      return root;
    }
    const d = res.data;
    if (!d.runs.length) {
      slot.appendChild(
        h(
          "p",
          { class: "empty" },
          `no runs/ directories under ${d.repo_root} yet`,
        ),
      );
      return root;
    }
    slot.appendChild(filtered(renderRunsTable(d.runs, { showRepo: true }), "run id, repo, recipe"));
    return root;
  }

  // -- View: convergence ---------------------------------------------

  // Read-only convergence status from the dispatcher
  // (GET /api/v1/converge/status, reusing the same planner the daemon
  // driver runs). Per registry: built / building-now / buildable-now /
  // blocked, and for each blocked recipe the build-deps it's still
  // waiting on. "building now" is derived client-side from the live
  // job list (recipes with a running job) -- the planner's static
  // partition can't see in-flight work, so a recipe whose deps are all
  // built reads as "buildable" even while a worker is mid-build.
  // Optional `registry` scopes the view to one repo (#/convergence/<reg>),
  // the target the header chips deep-link to; without it every registry
  // renders (#/convergence).
  async function viewConvergence(registry) {
    const root = h("section");
    root.appendChild(
      registry
        ? h("h1", null, h("a", { href: "#/convergence" }, "convergence"), " / ", registry)
        : h("h1", null, "Convergence"),
    );
    const slot = h("div");
    root.appendChild(slot);
    slot.appendChild(renderLoading());
    try {
      const data = await api("/api/v1/converge/status");
      clear(slot);
      if (!data || !data.length) {
        slot.appendChild(h("p", { class: "empty" }, "no registries configured"));
        return root;
      }
      // Hide registries with no recipes (none in any bucket) from
      // the overview -- e.g. federated remote bases wired as consumable
      // overlays converge trivially with nothing to build. An explicit
      // drill-down (?registry=) still shows the named registry.
      const hasRecipes = (reg) =>
        reg.error ||
        (reg.built || []).length +
          (reg.buildable || []).length +
          (reg.blocked || []).length +
          (reg.suppressed || []).length >
          0;
      const shown = registry
        ? data.filter((reg) => reg.registry === registry)
        : data.filter(hasRecipes);
      if (registry && !shown.length) {
        slot.appendChild(h("p", { class: "empty" }, `no registry named ${registry}`));
        return root;
      }
      // "building now" is scoped to each registry's OWN converge builds:
      // filter running jobs by registry server-side so a recipe's scratch
      // build (registry "_scratch") or another registry's build -- which
      // share the recipe name and may share the stage repo -- never read
      // as building here.
      const buildingSets = await Promise.all(
        shown.map((reg) =>
          api(`/api/v1/jobs?state=running&registry=${encodeURIComponent(reg.registry)}`)
            .then(buildingRecipeSet)
            .catch(() => new Set()),
        ),
      );
      shown.forEach((reg, i) => {
        slot.appendChild(renderConvergenceRegistry(reg, buildingSets[i]));
      });
    } catch (e) {
      clear(slot);
      slot.appendChild(renderError(e));
    }
    return root;
  }

  // Recipe names with an in-flight build right now. Drives the
  // "building now" split of the convergence buildable set.
  function buildingRecipeSet(jobs) {
    const set = new Set();
    if (!Array.isArray(jobs)) return set;
    for (const j of jobs) {
      if (j && j.state === "running" && j.recipe) set.add(j.recipe);
    }
    return set;
  }

  // Time until a future unix-second instant, e.g. a backoff retry_at.
  function fmtRetryIn(unixSec) {
    if (!unixSec) return "--";
    const ds = unixSec - Math.floor(Date.now() / 1000);
    if (ds <= 0) return "due now";
    if (ds < 60) return `in ${ds}s`;
    if (ds < 3600) return `in ${Math.floor(ds / 60)}m`;
    if (ds < 86400) return `in ${Math.floor(ds / 3600)}h`;
    return `in ${Math.floor(ds / 86400)}d`;
  }

  // Convergence health for one registry. Red = recipes stuck in the
  // failure backoff (the signal a quiet loop would otherwise hide);
  // amber = work still to do; green = fully built.
  function convergenceHealth(reg) {
    if (reg.unrealized) return { cls: "idle", label: "paused" };
    if (reg.unsigned_repo) return { cls: "idle", label: "no signing key" };
    const suppressed = (reg.suppressed || []).length;
    const buildable = (reg.buildable || []).length;
    const blocked = (reg.blocked || []).length;
    if (suppressed > 0) return { cls: "red", label: `stuck (${suppressed})` };
    if (buildable > 0 || blocked > 0) return { cls: "amber", label: "working" };
    return { cls: "green", label: "converged" };
  }

  // Render reason for a suppressed recipe (SuppressReason, flattened).
  function suppressReason(s) {
    const n = s.failures || 0;
    const plural = n === 1 ? "" : "s";
    if (s.kind === "exhausted") {
      return {
        cls: "reason-exhausted",
        text: `retry-exhausted after ${n} failure${plural} -- needs an operator rebuild`,
      };
    }
    if (s.kind === "awaiting_retry") {
      return {
        cls: "reason-awaiting",
        text: `deps unchanged -- retry ${fmtRetryIn(s.retry_at)} (${n} failure${plural})`,
      };
    }
    return { cls: "", text: JSON.stringify(s) };
  }

  function healthBadge(reg) {
    const health = convergenceHealth(reg);
    return h("span", { class: `health health-${health.cls}` }, health.label);
  }

  // A registry is idle once it has fully converged: nothing suppressed,
  // buildable, or blocked. An errored registry is never idle -- it still
  // needs attention, so it stays visible.
  function isIdleRegistry(reg) {
    if (reg.unrealized || reg.unsigned_repo) return true;
    if (reg.error) return false;
    return (reg.suppressed || []).length === 0 &&
      (reg.buildable || []).length === 0 &&
      (reg.blocked || []).length === 0;
  }

  // Force a single-recipe build of a suppressed recipe, bypassing the
  // convergence failure backoff. POSTs the same JobSubmitRequest the
  // `dispatch-cli rebuild` verb sends (registry + recipe, release
  // mode) to the Operator-gated /api/v1/jobs; the proxy forwards the
  // pasted operator token unchanged, so a missing/insufficient token
  // reads back as 401/403 in the alert. Server-side this routes to
  // dispatch_single_recipe, which never consults the backoff.
  function rebuildBtn(registry, recipe, repo) {
    return decideBtn("rebuild now", null, async () => {
      const into = repo ? ` into ${repo}` : "";
      const go = await modalConfirm({
        title: `rebuild ${recipe}`,
        message:
          `Dispatch a single-recipe release build of ${recipe} from ` +
          `registry ${registry}${into}, bypassing the convergence backoff.`,
        confirmLabel: "rebuild",
      });
      if (!go) return false;
      const body = { registry, recipe, mode: "release" };
      if (repo) body.stage_repo = repo;
      const run = await apiPost("/api/v1/jobs", body);
      await modalInfo(
        "rebuild dispatched",
        `run ${(run && run.id) || "?"} -- ${recipe} building now.`,
      );
      return run;
    });
  }

  // Render a list of object names as coloured id-* spans joined by a
  // separator, so recipe/package/repo names read consistently even in
  // a comma- or space-delimited inline list.
  function joinIds(names, cls, sep) {
    const s = sep == null ? ", " : sep;
    return names.flatMap((n, i) => (i === 0 ? [] : [s]).concat(h("span", { class: cls }, n)));
  }

  function renderConvergenceRegistry(reg, buildingSet) {
    const wrap = h("div", { class: "converge-registry" });
    // A registry nothing realizes is PAUSED, not broken: legal before its
    // first repo exists and while it is detached mid-rollover. Only a real
    // load failure is red.
    if (reg.unsigned_repo) {
      wrap.appendChild(
        h(
          "h2",
          null,
          h("span", { class: "id-registry" }, reg.registry),
          ...(reg.repo ? [" / ", h("span", { class: "id-repo" }, reg.repo)] : []),
          h("span", { class: "health health-idle" }, "no signing key"),
        ),
      );
      wrap.appendChild(
        h(
          "div",
          { class: "converge-paused" },
          `${reg.repo} has no signing key, so it cannot publish and nothing is `,
          "dispatched into it. A repo created in the topology editor is born a ",
          "draft: add a signing key to converge into it.",
        ),
      );
      return wrap;
    }
    if (reg.unrealized) {
      wrap.appendChild(
        h(
          "h2",
          null,
          h("span", { class: "id-registry" }, reg.registry),
          h("span", { class: "health health-idle" }, "paused"),
        ),
      );
      wrap.appendChild(
        h(
          "div",
          { class: "converge-paused" },
          "No repo realizes this registry, so there is nothing to converge. ",
          "Attach one in the ",
          h("a", { href: "#/topology/graph" }, "topology editor"),
          " to resume.",
        ),
      );
      return wrap;
    }
    if (reg.error) {
      wrap.appendChild(
        h(
          "h2",
          null,
          h("span", { class: "id-registry" }, reg.registry),
          ...(reg.repo ? [" / ", h("span", { class: "id-repo" }, reg.repo)] : []),
          h("span", { class: "health health-red" }, "error"),
        ),
      );
      wrap.appendChild(
        h("div", { class: "err" }, `registry failed to load: ${reg.error}`),
      );
      return wrap;
    }
    const built = reg.built || [];
    const blocked = reg.blocked || [];
    const suppressed = reg.suppressed || [];
    // A buildable recipe with a live job is "building now", not merely
    // "buildable" -- split it out so the two read as distinct states.
    const running = buildingSet || new Set();
    const building = (reg.buildable || []).filter((n) => running.has(n));
    const buildable = (reg.buildable || []).filter((n) => !running.has(n));
    let stats = `${built.length} built / ${building.length} building / ${buildable.length} buildable / ${blocked.length} blocked`;
    if (suppressed.length) stats += ` / ${suppressed.length} suppressed`;
    wrap.appendChild(
      h(
        "h2",
        null,
        h("span", { class: "id-registry" }, reg.registry),
        ...(reg.repo ? [" / ", h("span", { class: "id-repo" }, reg.repo)] : []),
        ` -- ${stats}`,
        healthBadge(reg),
      ),
    );
    if (suppressed.length) {
      wrap.appendChild(h("h3", null, `suppressed -- not converging (${suppressed.length})`));
      wrap.appendChild(filtered(
        h(
          "table",
          { class: "converge-suppressed" },
          h(
            "thead",
            null,
            h(
              "tr",
              null,
              h("th", null, ""),
              h("th", null, "recipe"),
              h("th", null, "why"),
            ),
          ),
          h(
            "tbody",
            null,
            suppressed.map((s) => {
              const r = suppressReason(s);
              return h(
                "tr",
                null,
                h("td", null, rebuildBtn(reg.registry, s.name, reg.repo)),
                h("td", null, h("span", { class: "id-recipe" }, s.name)),
                h("td", { class: r.cls }, r.text),
              );
            }),
          ),
        ),
        "recipe, why",
      ));
    }
    if (building.length) {
      wrap.appendChild(h("h3", null, `building now (${building.length})`));
      wrap.appendChild(h("p", { class: "converge-list converge-building" }, ...joinIds(building, "id-recipe")));
    }
    if (buildable.length) {
      wrap.appendChild(h("h3", null, `buildable now (${buildable.length})`));
      wrap.appendChild(h("p", { class: "converge-list" }, ...joinIds(buildable, "id-recipe")));
    }
    if (blocked.length) {
      wrap.appendChild(h("h3", null, `blocked (${blocked.length})`));
      wrap.appendChild(
        h(
          "table",
          { class: "converge-blocked" },
          h(
            "thead",
            null,
            h("tr", null, h("th", null, "recipe"), h("th", null, "waiting on")),
          ),
          h(
            "tbody",
            null,
            blocked.map((b) =>
              h(
                "tr",
                null,
                h("td", null, h("span", { class: "id-recipe" }, b.name)),
                h(
                  "td",
                  null,
                  (b.waiting_on || []).length
                    ? joinIds(b.waiting_on, "id-recipe")
                    : "--",
                ),
              ),
            ),
          ),
        ),
      );
    }
    if (built.length) {
      wrap.appendChild(
        h(
          "details",
          { class: "converge-built" },
          h("summary", null, `built (${built.length})`),
          h("p", { class: "converge-list" }, joinIds(built, "id-recipe")),
        ),
      );
    }
    return filterEachTable(wrap, "recipe, waiting on", FILTER_MIN);
  }

  // -- Router --------------------------------------------------------

  // Per-view auto-refresh cadence, keyed by the first path segment (so
  // a key covers both a list and its detail pages, e.g. 'builds' ==
  // #/builds and #/builds/<id>). These are the views whose content
  // tracks mutable backend state -- build queues, designer activity,
  // package/repo growth -- and so drift stale on an idle dashboard tab.
  // Static-definition views (registries, recipes, catalog, trust) are
  // omitted on purpose. Activity owns its own 15s poll and job-detail
  // is live over SSE, so both stay out. Values are deliberately slow:
  // this is "keep an unattended tab current", not live monitoring.
  const VIEW_REFRESH_MS = {
    builds: 15000,
    convergence: 120000,
    runs: 120000,
    audit: 120000,
    closures: 180000,
    designer: 180000,
    stages: 180000,
    packages: 180000,
    repos: 180000,
    // Both track mutable state: a composition drifts when a package
    // publishes, and an image appears when the sweep composes one. Slow,
    // because neither moves on a human timescale.
    compositions: 120000,
    images: 180000,
    reproducibility: 300000,
  };

  // Re-render the current view in place on its cadence. Skips the tick
  // (and re-arms) while the tab is hidden or a contents modal is open,
  // so a background tab does no work and an open modal is never yanked
  // out from under the reader. The timer lives in pollTimers, so any
  // navigation cancels it via closeStreams().
  function scheduleAutoRefresh(parts) {
    const key = parts.length === 0 ? "activity" : parts[0];
    // #/builds/<id> renders the job view, which is live over SSE.
    if (key === "builds" && parts.length > 1) return;
    // #/closures/<name> polls its own table.
    if (key === "closures" && parts.length > 1) return;
    const ms = VIEW_REFRESH_MS[key];
    if (!ms) return;
    const handle = setTimeout(() => {
      if (document.hidden || document.querySelector(".modal-backdrop")) {
        scheduleAutoRefresh(parts);
        return;
      }
      route({ keepScroll: true, soft: true });
    }, ms);
    trackTimer(handle, null);
  }
  // -- License corpus review ----------------------------------------

  // The corpus-review surface. Lists license-mcp's curated header
  // patterns and drives promote/retire through the proxied
  // /license/v1 endpoints (license-api). Reads are Viewer-gated, so the
  // same operator token the designer surface uses must be set; without
  // it the lists read back 401 and the panel shows the reason.
  // -- CVE / vulnerability review ------------------------------------
  //
  // Mirrors the license review surface: a needs-review queue above the
  // settled audit trail, plus the post-promotion exposures list. Reads
  // and decisions proxy to cve-api at /cve/v1/* (operator token required,
  // same as license/designer). The scan that produces groups runs at
  // build time in autobuilder-core; this is the curation surface.

  // A CVE table cell for anything that can grow -- a key, a basis, a
  // rationale, a summary: it wraps to four lines at most, and the whole
  // text is the tooltip.
  function clampTd(attrs, ...kids) {
    const inner = h("div", { class: "cell-clamp" }, ...kids);
    const a = Object.assign({}, attrs || {});
    if (!a.title) a.title = String(inner.textContent || "").trim() || null;
    return h("td", a, inner);
  }

  function cveSevBadge(sev) {
    const s = String(sev || "Unknown");
    return h("span", { class: `cve-sev cve-sev-${s.toLowerCase()}` }, s);
  }
  function cveKevCell(n) {
    return n > 0
      ? h("span", { class: "cve-kev" }, `KEV ${n}`)
      : h("span", { class: "muted" }, "--");
  }
  // "live / total" CVEs for a group: how many are Applicable/HigherBranchOnly
  // (need a human) out of the whole matched set. When the branch-aware view
  // suppresses some, the reduction is the headline ("3 / 25"). Older rows
  // scanned before applicable_count existed read 0 and are shown plainly.
  function cveLiveCountCell(g) {
    const total = (g.cve_ids || []).length;
    const live = g.applicable_count == null ? total : g.applicable_count;
    const reduced = live < total;
    return h(
      "td",
      {
        class: reduced ? "mono cve-live-reduced" : "mono",
        title: reduced
          ? `${total - live} of ${total} already fixed on our release branch`
          : `${total} CVE(s)`,
      },
      `${live} / ${total}`,
    );
  }
  // Source/provenance badges for a CVE: one chip per feed that flagged it
  // (Debian, AlmaLinux, Alpine, Linux). More than one source is
  // corroboration -- a higher-confidence finding than a single-feed (often
  // Debian-only) record -- so it gets an "xN" marker.
  function cveSourceBadges(sources) {
    if (!sources || !sources.length) return h("span", { class: "muted" }, "--");
    const out = [];
    sources.forEach((s, i) => {
      if (i) out.push(" ");
      out.push(h("span", { class: "cve-source", title: `flagged by ${s}` }, s));
    });
    if (sources.length > 1)
      out.push(
        h(
          "span",
          { class: "cve-corrob", title: `corroborated by ${sources.length} sources` },
          `x${sources.length}`,
        ),
      );
    return out;
  }
  // Friendly status label, shared by the CVE SPA and the target review
  // overview so the wording matches ("needs review", not "NeedsReview").
  function cveStatusLabel(status) {
    return (
      {
        NeedsReview: "needs review",
        FixedOnBranch: "fixed on branch",
        AcceptedRisk: "accepted",
        Waived: "waived",
        Rejected: "rejected",
        Clean: "clean",
      }[status] || String(status || "")
    );
  }
  function cveStatusBadge(status) {
    const s = String(status || "");
    return h("span", { class: `cve-status cve-status-${s.toLowerCase()}` }, cveStatusLabel(status));
  }
  // Branch-aware applicability of one CVE to our version (autobuilder-cve
  // Applicability). Green already-fixed-on-branch is noise; amber
  // higher-branch-only wants an upstream check; red applicable is real.
  const CVE_TIER = {
    AlreadyFixedOnBranch: { cls: "fixed", label: "fixed on branch", title: "our release branch already carries the fix at or below our version" },
    HigherBranchOnly: { cls: "verify", label: "verify", title: "only a higher branch's fix range matched -- the distro introduced=0 is coarse; verify against the upstream advisory" },
    Applicable: { cls: "applicable", label: "affected", title: "a same-branch fix lands ahead of us, or the range is unfixed -- genuinely affected" },
  };
  function cveTier(applicability) {
    return CVE_TIER[applicability] || CVE_TIER.Applicable;
  }
  function cveTierBadge(applicability) {
    const t = cveTier(applicability);
    return h("span", { class: `cve-tier cve-tier-${t.cls}`, title: t.title }, t.label);
  }
  // Rank for "worst tier": Applicable > HigherBranchOnly > AlreadyFixedOnBranch.
  function cveTierRank(applicability) {
    return { Applicable: 2, HigherBranchOnly: 1, AlreadyFixedOnBranch: 0 }[applicability] ?? 2;
  }
  function cvePct(x) {
    return x == null ? "--" : `${(x * 100).toFixed(1)}%`;
  }
  // CVSS base scores are one-decimal by definition; the journal stores an
  // f32, so the JSON widens to noise (9.800000190734863). Round on display.
  function cveCvss(x) {
    return x == null ? "--" : Number(x).toFixed(1);
  }
  function cveGroupLink(g, label) {
    return h("a", { href: `#/cve/groups/${encodeURIComponent(g.id)}` }, label);
  }
  // CVE records are keyed on upstream (name, version) -- the same tuple for
  // every release. Build a name@version -> active build map from the local
  // repo so a CVE row can resolve to a concrete promoted n-v-r and link to
  // the package. Best-effort: returns an empty map if the repo read fails.
  async function cveBuildPkgMap() {
    const map = new Map();
    map.pins = new Map();
    try {
      const res = await fetchPackages(null);
      if (!res.ok) return map;
      const builds = flattenBuilds(res.data.packages);
      map.pins = cvePinMap(builds);
      for (const b of builds) {
        const key = `${b.name}@${b.version}`;
        const prev = map.get(key);
        if (!prev || cmpNvr(b.version, b.release, prev.version, prev.release) > 0) {
          map.set(key, { version: b.version, release: b.release, repo: b.repos[0] });
        }
      }
    } catch (_e) {
      // best-effort; rows fall back to an unlinked n-v label
    }
    return map;
  }
  // name -> {version -> stream repos pinning it}; a name absent here has no
  // pin. A Buildroot-<g>.<r> pin is a frozen build floor, not a shipped
  // version.
  function cvePinMap(builds) {
    const pins = new Map();
    pins.nvrs = new Set();
    for (const b of builds) {
      const streams = b.pinnedIn.filter((r) => !r.startsWith("Buildroot-"));
      if (!streams.length) continue;
      pins.nvrs.add(`${b.name}|${b.version}|${b.release}`);
      if (!pins.has(b.name)) pins.set(b.name, new Map());
      const m = pins.get(b.name);
      m.set(b.version, [...new Set([...(m.get(b.version) || []), ...streams])].sort());
    }
    return pins;
  }
  // "pinned" when a repo pins this version, "old" when the name is pinned at
  // another one, null when nothing says (unpublished, or no pin map). With a
  // release, only the pinned build itself is "pinned": a repo pins one n-v-r.
  function cvePinState(name, version, pkgMap, release) {
    const pins = pkgMap && pkgMap.pins && pkgMap.pins.get(name);
    if (!pins) return null;
    if (!pins.has(version)) return "old";
    if (release == null) return "pinned";
    return pkgMap.pins.nvrs && pkgMap.pins.nvrs.has(`${name}|${version}|${release}`) ? "pinned" : "old";
  }
  function cvePinTag(name, version, pkgMap, release) {
    const st = cvePinState(name, version, pkgMap, release);
    if (st === "pinned") {
      return h("span", { class: "cve-pin", title: `the current build in ${pkgMap.pins.get(name).get(version).join(", ")}` }, "pinned");
    }
    if (st === "old") {
      const pinned = [...(pkgMap.pins.nvrs || [])].filter((k) => k.startsWith(`${name}|`)).map((k) => k.split("|").join("-"));
      return h("span", { class: "cve-old", title: `superseded: the repo pins ${pinned.join(", ")}` }, "old");
    }
    return null;
  }

  // One package-identity cell. `release` is the authoritative R when known
  // (exposures carry it); otherwise resolve the active release from the repo
  // map. With a release we link to the package detail; without one we show a
  // plain n-v label (no promoted build to point at).
  function cveNvrCell(name, version, release, pkgMap) {
    let rel = release;
    let repo = null;
    if (rel == null && pkgMap) {
      const e = pkgMap.get(`${name}@${version}`);
      if (e) {
        rel = e.release;
        repo = e.repo;
      }
    }
    const tag = cvePinTag(name, version, pkgMap, release);
    const label =
      rel == null
        ? h("span", { class: "mono", title: "no promoted release in the local repo" }, `${name}-${version}`)
        : h("a", { class: "id-package", href: nvrHref(name, version, rel, repo) }, `${name}-${version}-${rel}`);
    return tag ? h("span", null, label, " ", tag) : label;
  }
  // Sort by exploitation urgency, not just severity: KEV (actively
  // exploited) first, then EPSS, then CVSS. A CVSS 9.8 with EPSS 0.01% is
  // less urgent than a CVSS 6.5 that is being exploited right now.
  function cveUrgencySort(a, b) {
    const k = Number((b.kev_count || 0) > 0) - Number((a.kev_count || 0) > 0);
    if (k) return k;
    const e = (b.max_epss || 0) - (a.max_epss || 0);
    if (e) return e;
    return (b.max_cvss || 0) - (a.max_cvss || 0);
  }

  // The identity matcher (docs/design/vulnerability-data.md). A group it
  // scanned carries the package's coverage and a count per tier; a
  // schema-6 group carries neither and keeps the applicability views
  // above until the cutover.
  function cveIsV2(g) {
    return !!g && g.coverage != null;
  }
  const CVE_V2_TIER = {
    Confirmed: { cls: "applicable", label: "confirmed", title: "every source with version data says affected" },
    Conflicting: { cls: "verify", label: "conflicting", title: "sources disagree: at least one says affected, another not -- read the evidence" },
    Unversioned: { cls: "unversioned", label: "unversioned", title: "a record names the package but no source gives versions; blocks when KEV-listed or named by Red Hat" },
    NotAffected: { cls: "fixed", label: "not affected", title: "every source with version data says unaffected" },
  };
  const CVE_V2_TIER_RANK = { Confirmed: 3, Conflicting: 2, Unversioned: 1, NotAffected: 0 };
  function cveV2TierBadge(tier) {
    const t = CVE_V2_TIER[tier] || { cls: "unversioned", label: String(tier || "--"), title: "" };
    return h("span", { class: `cve-tier cve-tier-${t.cls}`, title: t.title }, t.label);
  }
  // Wrong data is worse than missing data, and missing data is always
  // visible: an unmapped package has no CVE data, which is not "clean".
  const CVE_COVERAGE = {
    Mapped: "a curator confirmed at least one identity",
    Derived: "matched only through derived identities -- unconfirmed; a wrong mapping shows as a false positive",
    Unmapped: "no identity ties this package to vulnerability records: no CVE data, not clean",
    Untracked: "a curator recorded that it has no external identity (first-party)",
  };
  function cveCoverageBadge(coverage) {
    if (!coverage) return h("span", { class: "muted", title: "scanned by the schema-6 matcher" }, "--");
    return h(
      "span",
      { class: `cve-coverage cve-coverage-${String(coverage).toLowerCase()}`, title: CVE_COVERAGE[coverage] || "" },
      String(coverage).toLowerCase(),
    );
  }
  // confirmed / conflicting / unversioned for a v2 group, in one cell.
  function cveTierCountsCell(g) {
    const c = g.confirmed_count || 0;
    const x = g.conflicting_count || 0;
    const u = g.unversioned_count || 0;
    return h(
      "td",
      { class: "mono", title: `${c} confirmed, ${x} conflicting, ${u} unversioned (KEV-listed)` },
      h("span", { class: c ? "cve-tier-applicable" : "muted" }, String(c)),
      " / ",
      h("span", { class: x ? "cve-tier-verify" : "muted" }, String(x)),
      " / ",
      h("span", { class: u ? "cve-tier-unversioned" : "muted" }, String(u)),
    );
  }
  // One source's statement on one vulnerability: the source name coloured
  // by what it said, with the range and the identities behind it on hover.
  // A statement through an identity no curator confirmed is marked "?".
  function cveStatementChip(s) {
    const ids = s.identities || [];
    const unconfirmed = ids.some((i) => i.state !== "Confirmed");
    const via = ids.map((i) => `${String(i.kind).toLowerCase()} ${i.key} (${String(i.state).toLowerCase()})`).join(", ");
    const title =
      `${String(s.statement).toLowerCase()}: ${s.range || "--"}` +
      (s.fix ? `; fix ${s.fix}` : "") +
      (via ? `\nvia ${via}` : "") +
      (unconfirmed ? "\nidentity unconfirmed" : "");
    return h(
      "span",
      { class: `cve-stmt cve-stmt-${String(s.statement).toLowerCase()}`, title },
      s.source,
      unconfirmed ? h("span", { class: "cve-unconfirmed" }, "?") : null,
    );
  }
  function cveLatestRecommendation(g) {
    const recs = g.recommendations || [];
    return recs.length ? recs[recs.length - 1] : null;
  }

  // -- Malware review (fourth ingest criterion) ---------------------
  //
  // Two screens. #/malware is the scan queue; #/malware/rules is where
  // a rule is actually promoted, and it is the more important of the
  // two: promoting changes what gates every future package, so the
  // screen leads with the evidence rather than the button.

  const MAL_SEV_ORDER = { Critical: 4, High: 3, Medium: 2, Low: 1, Info: 0 };

  function malSevBadge(sev) {
    const s = String(sev || "Info");
    return h("span", { class: `cve-status cve-status-${s.toLowerCase()}` }, s);
  }

  function malStatusBadge(status) {
    const s = String(status || "NeedsReview");
    return h("span", { class: `cve-status cve-status-${s.toLowerCase()}` }, s);
  }

  // A rule that has never gated anything is not an accusation, and the
  // UI must not read like one. Anything in shadow is labelled as
  // recording-only wherever it appears.
  function malShadowNote(n) {
    return h(
      "span",
      { class: "muted", title: "recorded for calibration; does not block anything" },
      `${n} shadow`,
    );
  }

  async function viewMalwareScans() {
    const root = h("section");
    root.appendChild(h("h1", null, "malware"));
    const bar = malwareTabs("scans");
    root.appendChild(bar);
    const slot = h("div");
    root.appendChild(slot);
    slot.appendChild(renderLoading());
    try {
      // The queue is fetched BY STATUS, not sliced out of a page of
      // every scan ever recorded. With five rulesets of history the
      // journal holds 3,167 rows, so a `?limit=500` window covered only
      // part of the newest sweep and the review queue silently showed 8
      // of 10 packages. A review surface that truncates is worse than
      // one that errors: it reads as "you are done".
      const MALWARE_QUEUE_LIMIT = 500;
      const [scans, stats] = await Promise.all([
        apiGet(`/malware/v1/scans?status=NeedsReview&limit=${MALWARE_QUEUE_LIMIT}`),
        apiGet("/malware/v1/stats").catch(() => null),
      ]);
      clear(slot);
      bar.replaceWith(malwareTabs("scans", malCurrentOnly(scans || []).length));
      if ((scans || []).length >= MALWARE_QUEUE_LIMIT) slot.appendChild(truncatedNote(MALWARE_QUEUE_LIMIT));
      slot.appendChild(renderMalwareScans(scans || [], stats));
    } catch (e) {
      clear(slot);
      slot.appendChild(renderError(e));
    }
    return root;
  }

  function renderMalwareScans(scans, stats) {
    const wrap = h("div", { class: "license-corpus" });
    // The link is navigation, not commentary, so it renders in every
    // state. It used to live inside the "nothing is gating" note below,
    // which meant promoting the first rule flipped `gating` to true and
    // took the only route to the rules page away with it -- the
    // affordance disappeared exactly when it started being used.
    const rulesLink = h("a", { href: "#/malware/rules" }, "review rules");
    if (stats && stats.gating === false) {
      // The single most important thing an operator can be told here.
      // Without it, a queue of findings reads as a queue of blocked
      // packages, which is the opposite of the truth.
      wrap.appendChild(
        h("p", { class: "muted" }, [
          "nothing is gating: all ",
          String(stats.rules_total || 0),
          " rules are in shadow, so findings are recorded and no build or promotion is blocked. ",
          rulesLink,
          " to promote one.",
        ]),
      );
    } else if (stats) {
      wrap.appendChild(
        h("p", { class: "muted" }, [
          String(stats.rules_active || 0),
          ` rule${stats.rules_active === 1 ? "" : "s"} gating, `,
          String(stats.rules_shadow || 0),
          " in shadow (recording only). ",
          rulesLink,
          " to promote or retire one.",
        ]),
      );
    } else {
      // Stats unavailable: still show the way through.
      wrap.appendChild(h("p", { class: "muted" }, rulesLink));
    }
    const open = malCurrentOnly(scans);

    wrap.appendChild(
      open.length ? filtered(malScanTable(open), "package, version") : h("p", { class: "muted" }, "review queue is clear."),
    );
    if (stats) {
      const st = stats.per_status || {};
      const settled =
        (st.AcceptedRisk || 0) + (st.Waived || 0) + (st.Rejected || 0);
      wrap.appendChild(
        h("p", { class: "muted" }, [
          `${st.Clean || 0} package(s) scanned clean, ${settled} settled `,
          `(ruleset ${stats.ruleset_version}).`,
        ]),
      );
    }
    return wrap;
  }

  // One row per subject, newest ruleset wins -- the same view the
  // promotion gate takes. A ruleset bump re-scans the same bytes, so
  // listing every ruleset's row showed each of the 10 flagged packages
  // twice and made the queue look twice as deep as it was.
  function malCurrentOnly(scans) {
    const best = new Map();
    for (const s of scans) {
      const key = `${s.subject_kind}\u0000${s.source_name}\u0000${s.version}`;
      const cur = best.get(key);
      const newer =
        !cur ||
        (s.ruleset_version || 0) > (cur.ruleset_version || 0) ||
        ((s.ruleset_version || 0) === (cur.ruleset_version || 0) &&
          String(s.scanned_at) > String(cur.scanned_at));
      if (newer) best.set(key, s);
    }
    return [...best.values()];
  }

  // The findings column reports what is still OPEN, not what the scan
  // recorded: waiving the last finding has to visibly empty the row,
  // otherwise the queue keeps advertising work that is already done.
  // `open_finding_count` is absent on an older API, in which case the
  // scan's own count is the best available answer.
  function malOpenCell(s) {
    const n = s.open_finding_count;
    if (n === undefined || n === null) return String(s.finding_count);
    if (n > 0) return String(n);
    return h(
      "span",
      { class: "mal-waived", title: `${s.finding_count} finding(s), all waived` },
      "0 (waived)",
    );
  }

  function malScanTable(scans) {
    const sorted = scans.slice().sort((a, b) => {
      const d = (MAL_SEV_ORDER[b.max_severity] || 0) - (MAL_SEV_ORDER[a.max_severity] || 0);
      return d || String(b.scanned_at).localeCompare(String(a.scanned_at));
    });
    return h("table", { class: "malware-scans" }, [
      h("thead", null, h("tr", null, [
        h("th", null, "package"),
        h("th", null, "version"),
        h("th", null, "subject"),
        h("th", null, "findings"),
        h("th", null, "max severity"),
        h("th", null, "status"),
        h("th", null, "scanned"),
      ])),
      h("tbody", null, sorted.map((s) =>
        h("tr", null, [
          h("td", null, h("a", { href: `#/malware/scans/${encodeURIComponent(s.id)}` }, s.source_name)),
          h("td", { class: "mono" }, s.version || "-"),
          h("td", { class: "mono" }, s.subject_kind),
          h("td", { class: "mono" }, malOpenCell(s)),
          h("td", null, malSevBadge(s.max_severity)),
          h("td", null, malStatusBadge(s.status)),
          h("td", { class: "mono muted" }, String(s.scanned_at || "").slice(0, 19)),
        ]),
      )),
    ]);
  }

  async function viewMalwareScanDetail(id) {
    const root = h("section");
    root.appendChild(h("h1", null, "malware scan"));
    const slot = h("div");
    root.appendChild(slot);
    slot.appendChild(renderLoading());
    try {
      const scan = await apiGet(`/malware/v1/scans/${encodeURIComponent(id)}`);
      clear(slot);
      slot.appendChild(renderMalwareScanDetail(scan));
    } catch (e) {
      clear(slot);
      slot.appendChild(renderError(e));
    }
    root.appendChild(h("p", null, h("a", { href: "#/malware" }, "<- back to malware")));
    return root;
  }

  function renderMalwareScanDetail(scan) {
    const wrap = h("div", { class: "license-corpus" });
    wrap.appendChild(h("h2", null, `${scan.source_name} ${scan.version || ""}`));
    wrap.appendChild(h("p", { class: "mono muted" }, [
      `${scan.subject_kind} - ruleset ${scan.ruleset_version} - engine ${scan.engine} - `,
      `sha-set ${String(scan.sha_set || "").slice(0, 24)}`,
    ]));

    const findings = scan.findings || [];
    // `waived` is the read-time overlay: a waiver decided AFTER this
    // scan was recorded. The stored row still says shadow=false because
    // that is what the scan saw, so a waived finding has to be pulled
    // out of the gating list here rather than left to look unanswered.
    const waived = findings.filter((f) => f.waived);
    const gating = findings.filter((f) => !f.shadow && !f.waived);
    const shadow = findings.filter((f) => f.shadow && !f.waived);

    wrap.appendChild(h("h3", null, `gating findings (${gating.length})`));
    wrap.appendChild(
      gating.length
        ? filtered(malFindingTable(gating, scan), "path, rule, evidence")
        : h(
            "p",
            { class: "muted" },
            waived.length
              ? "none: every finding here is waived, so this scan no longer blocks promotion."
              : "none: nothing here blocks promotion.",
          ),
    );

    if (waived.length) {
      wrap.appendChild(h("h3", null, `waived (${waived.length})`));
      wrap.appendChild(filtered(malFindingTable(waived, scan), "path, rule, evidence"));
    }

    if (shadow.length) {
      // Kept visible but clearly separated. These are calibration data
      // -- what a rule WOULD have caught -- and mixing them into the
      // gating list is how a review surface starts lying.
      wrap.appendChild(h("h3", null, ["would have fired ", malShadowNote(shadow.length)]));
      wrap.appendChild(filtered(malFindingTable(shadow, scan), "path, rule, evidence"));
    }

    const verdicts = scan.verdicts || [];
    if (verdicts.length) {
      wrap.appendChild(h("h3", null, "verdict history"));
      wrap.appendChild(h("table", { class: "malware-verdicts" }, [
        h("thead", null, h("tr", null, [
          h("th", null, "status"), h("th", null, "by"),
          h("th", null, "at"), h("th", null, "rationale"),
        ])),
        h("tbody", null, verdicts.map((v) =>
          h("tr", null, [
            h("td", null, malStatusBadge(v.status)),
            h("td", { class: "mono" }, v.decided_by),
            h("td", { class: "mono muted" }, String(v.decided_at || "").slice(0, 19)),
            h("td", { title: v.rationale }, v.rationale),
          ]),
        )),
      ]));
    }

    if (scan.status === "NeedsReview") {
      wrap.appendChild(malVerdictForm(scan));
    }
    return wrap;
  }

  // A waiver is per (rule, content), so a file vendored into many paths is
  // one decision: one row per blob, its other paths behind the first.
  function malFindingTable(findings, scan) {
    const byRule = new Map();
    for (const f of findings) {
      if (!byRule.has(f.rule_id)) byRule.set(f.rule_id, new Map());
      const blobs = byRule.get(f.rule_id);
      if (!blobs.has(f.blob_sha256)) blobs.set(f.blob_sha256, { f, paths: [] });
      blobs.get(f.blob_sha256).paths.push(f.path);
    }
    const out = h("div", { class: "filter-rows" });
    for (const [ruleId, blobs] of byRule) {
      const groups = [...blobs.values()];
      const copies = groups.reduce((n, g) => n + g.paths.length, 0);
      const rowOf = new Map();
      const tbody = h("tbody", null, groups.map((g) => {
        const { f, paths } = g;
        const more = paths.length > 1 ? h("span", { class: "muted" }, ` (+${paths.length - 1} identical)`) : null;
        const tr = h("tr", null, [
          // Both columns truncate with an ellipsis, so both carry the
          // untruncated text as a title; evidence is head-capped at record
          // time, so the title is everything the journal holds.
          h("td", null, f.waived ? malWaivedBadge(f.waived) : malWaiveBtn([f], scan)),
          h("td", { class: "mono", title: paths.join("\n") }, paths[0], more),
          h("td", { class: "mono", title: f.evidence }, f.evidence),
        ]);
        rowOf.set(tr, f);
        return tr;
      }));
      const open = groups.filter((g) => !g.f.waived).length;
      const shownOpen = () =>
        [...tbody.rows].filter((r) => r.style.display !== "none" && !rowOf.get(r).waived).map((r) => rowOf.get(r));
      out.appendChild(h("h4", null, [
        ruleId, " ", malSevBadge(groups[0].f.severity),
        copies > groups.length ? ` (${groups.length} files, ${copies} paths)` : ` (${groups.length})`,
        open > 1 ? [" ", malWaiveBtn(shownOpen, scan, "waive all shown")] : null,
      ]));
      out.appendChild(h("table", { class: "malware-findings" }, [
        h("thead", null, h("tr", null, [
          h("th", null, ""), h("th", null, "path"), h("th", null, "evidence"),
        ])),
        tbody,
      ]));
    }
    return out;
  }

  // What a curator gets back for having decided. The reason and the
  // actor are on the row rather than only in a list somewhere else --
  // the question this answers is "did my waive land", and a bare word
  // does not answer it.
  function malWaivedBadge(w) {
    return h(
      "span",
      {
        class: "mal-waived",
        title: `${w.reason} -- ${w.decided_by} ${String(w.decided_at || "").slice(0, 19)}`,
      },
      "waived",
    );
  }

  // Canned waive reasons: the ones for this rule first, then the general ones.
  const MAL_WAIVE_NOTES_BY_RULE = {
    "timebomb.packaging-detect": [
      { text: "deb/rpm configure flags: the build system checks for dpkg/rpm to pick packaging options", node: "deb/rpm configure flags" },
    ],
    "timebomb.host-identity": [
      { text: "reads the host name or id for ordinary configuration, not to gate a payload", node: "ordinary host lookup" },
    ],
    "timebomb.anti-analysis": [
      { text: "debugger or sandbox detection used by the test suite or crash handler, not to hide behaviour", node: "test or crash-handler check" },
    ],
    "indicator.credential-path": [
      { text: "test harness ssh keys: throwaway keys and paths used only by the test suite", node: "test harness ssh keys" },
      { text: "documentation or example config that names a credential path", node: "docs/example path" },
    ],
    "indicator.hardcoded-ip": [
      { text: "documentation, test or RFC 5737/private address, not a contact host", node: "test/doc address" },
    ],
    "indicator.drop-host": [
      { text: "the host is named in docs or a test fixture; nothing uploads to it", node: "named, never contacted" },
    ],
    "buildhook.egress": [
      { text: "the network fetch is behind an option the recipe does not enable, and the sandbox has no network", node: "unused fetch path" },
    ],
    "blob.high-entropy": [
      { text: "compressed or binary test data, fonts or images shipped with the source", node: "test data/media" },
    ],
    "blob.executable-in-source": [
      { text: "prebuilt test fixture or bundled tool that the build does not run or ship", node: "unused prebuilt" },
    ],
    "obfuscation.encoded-payload": [
      { text: "base64 test vectors or embedded resources, decoded only to compare", node: "test vectors/resources" },
    ],
    "content.magic-mismatch": [
      { text: "test fixture deliberately named with the wrong extension", node: "deliberate test fixture" },
    ],
  };
  const MAL_WAIVE_NOTES = [
    { text: "false positive: the matched content does not do what the rule describes", node: "false positive" },
    { text: "no threat: reviewed, the behaviour is legitimate for this project", node: "no threat" },
    { text: "test suite content only; not built into or shipped by the package", node: "tests only" },
    { text: "generated by upstream tooling (autotools, libtool, gnulib)", node: "upstream generated" },
  ];

  // Waivers are content-addressed, so the button carries the blob hash
  // rather than the path -- a waiver that followed a path would be
  // inherited by whatever an attacker put there next.
  // Waivers already decided for this source, newest first: the reason
  // given for the same rule last release is usually the reason now.
  const malWaiversBySource = new Map();
  function malSourceWaivers(source) {
    if (!malWaiversBySource.has(source)) {
      malWaiversBySource.set(source, apiGet("/malware/v1/waivers")
        .then((rows) => (rows || []).filter((w) => w.source_name === source))
        .catch(() => []));
    }
    return malWaiversBySource.get(source);
  }

  // `pick` is the findings to waive, or a function returning them at click
  // time (the rows a filter leaves shown). One reason covers them all.
  function malWaiveBtn(pick, scan, label) {
    return decideBtn(label || "waive", null, async () => {
      const fs = typeof pick === "function" ? pick() : pick;
      if (!fs.length) return false;
      const f = fs[0];
      const earlier = (await malSourceWaivers(scan.source_name))
        .map((w) => ({ when: w.decided_at, verdict: w.rule_id, by: w.decided_by, text: w.reason, same: w.rule_id === f.rule_id }));
      const ranked = [...earlier.filter((w) => w.same), ...earlier.filter((w) => !w.same)];
      const what =
        fs.length === 1
          ? `Waives this exact content -- sha256 ${String(f.blob_sha256).slice(0, 12)}... -- `
          : `Waives the exact content of these ${fs.length} files, `;
      const v = await modalForm({
        title: fs.length === 1 ? `waive ${f.rule_id}` : `waive ${f.rule_id} on ${fs.length} files`,
        submitLabel: "waive",
        fields: [
          {
            key: "reason",
            label: "reason",
            hint: h(
              "div",
              { class: "field-hint" },
              what + "every path it sits at, and not the paths, so whatever lands there next is scanned afresh.",
              priorDecisionsHint(ranked, `earlier waivers in ${scan.source_name}:`),
            ),
            kind: "textarea",
            rows: 2,
            required: true,
            canned: [
              ...priorRationaleChips(ranked, 4),
              ...(MAL_WAIVE_NOTES_BY_RULE[f.rule_id] || []),
              ...MAL_WAIVE_NOTES,
            ],
          },
        ],
      });
      if (!v) return false;
      malWaiversBySource.delete(scan.source_name);
      for (const x of fs) {
        await apiPost("/malware/v1/waivers", {
          rule_id: x.rule_id,
          blob_sha256: x.blob_sha256,
          source_name: scan.source_name,
          reason: v.reason.trim(),
        });
      }
      return true;
    });
  }

  // Each verdict is a word plus the rationale for it, so each button
  // asks for both in one dialog -- the same shape as a license pattern
  // retire, rather than an inline box the operator can leave empty and
  // find out about afterwards. What the verdict costs is stated in the
  // dialog that takes it: rejection is the one that cannot be walked back.
  // Verdicts on this scan and on earlier scans of the same source,
  // newest first. Only decided scans carry a verdict, so at most a
  // handful of detail reads.
  function malPriorVerdicts(scan) {
    const own = (scan.verdicts || []).map((v) => ({ ...v, version: scan.version }));
    return apiGet(`/malware/v1/scans?name=${encodeURIComponent(scan.source_name)}&limit=20`)
      .then((rows) => Promise.all((rows || [])
        .filter((r) => r.id !== scan.id && r.status !== "NeedsReview" && r.status !== "Clean")
        .slice(0, 5)
        .map((r) => apiGet(`/malware/v1/scans/${encodeURIComponent(r.id)}`).catch(() => null))))
      .catch(() => [])
      .then((details) => {
        const all = [...own];
        for (const d of details) {
          if (d) for (const v of d.verdicts || []) all.push({ ...v, version: d.version });
        }
        return all
          .sort((a, b) => String(b.decided_at).localeCompare(String(a.decided_at)))
          .map((v) => ({
            when: v.decided_at,
            status: v.status,
            verdict: `${v.status} ${v.version || ""}`.trim(),
            by: v.decided_by,
            text: v.rationale,
          }));
      });
  }

  function malVerdictForm(scan) {
    const priorLoad = malPriorVerdicts(scan);
    const wrap = h("div", { class: "license-corpus" });
    wrap.appendChild(h("h3", null, "decide"));
    const row = h("div");
    for (const [status, label, cls, hint] of [
      ["AcceptedRisk", "accept risk", "ok", "The findings stand; the risk is tolerable for this source."],
      ["Waived", "waive (false positive)", "ok", "The findings do not describe what this content actually does."],
      [
        "Rejected",
        "reject (malicious)",
        "no",
        "Permanent for this sha-set. Only a new upstream artifact can lift it.",
      ],
    ]) {
      row.appendChild(
        decideBtn(label, cls, async () => {
          const prior = await priorLoad;
          const ranked = [...prior.filter((p) => p.status === status), ...prior.filter((p) => p.status !== status)];
          const v = await modalForm({
            title: `${label} -- ${scan.source_name}`,
            submitLabel: label,
            danger: status === "Rejected",
            fields: [
              {
                key: "rationale",
                label: "rationale",
                hint: h("div", { class: "field-hint" }, [
                  hint,
                  priorDecisionsHint(prior, `earlier verdicts on ${scan.source_name}:`),
                ]),
                required: true,
                canned: priorRationaleChips(ranked),
              },
            ],
          });
          if (!v) return false;
          return apiPost(`/malware/v1/scans/${encodeURIComponent(scan.id)}/decide`, {
            status,
            rationale: v.rationale.trim(),
          });
        }),
      );
    }
    wrap.appendChild(row);
    return wrap;
  }

  async function viewMalwareRules() {
    const root = h("section");
    root.appendChild(h("h1", null, "malware"));
    root.appendChild(malwareTabs("rules"));
    const slot = h("div");
    root.appendChild(slot);
    slot.appendChild(renderLoading());
    try {
      const data = await apiGet("/malware/v1/rules");
      clear(slot);
      slot.appendChild(renderMalwareRules(data));
    } catch (e) {
      clear(slot);
      slot.appendChild(renderError(e));
    }
    return root;
  }

  function malwareTabs(active, open) {
    return routeTabs(
      [
        { key: "scans", label: open == null ? "needs review" : `needs review (${open})`, href: "#/malware" },
        { key: "rules", label: "rules", href: "#/malware/rules" },
      ],
      active,
    );
  }

  function renderMalwareRules(data) {
    const wrap = h("div", { class: "license-corpus" });
    const rules = (data && data.rules) || [];
    const scanned = (data && data.packages_scanned) || 0;
    wrap.appendChild(
      h("p", { class: "muted" }, [
        `ruleset ${(data && data.ruleset_version) || "?"}, ${scanned} package(s) scanned`,
      ]),
    );
    // Ascending spread: the promotable candidates surface first.
    const sorted = rules.slice().sort((a, b) => (a.packages_this_ruleset || 0) - (b.packages_this_ruleset || 0));
    // The rules table cannot shrink below its content: eight columns of
    // mono text. On a narrow window it has to scroll, and it scrolls
    // itself rather than dragging the whole page sideways with it.
    wrap.appendChild(h("div", { class: "table-scroll" }, h("table", { class: "malware-rules" }, [
      h("thead", null, h("tr", null, [
        h("th", null, ""),
        h("th", null, "rule"), h("th", null, "status"), h("th", null, "severity"),
        h("th", { class: "num" }, "packages"), h("th", { class: "num" }, "spread"),
        h("th", { class: "num" }, "hits"), h("th", { class: "num" }, "waived"),
      ])),
      h("tbody", null, sorted.map((r) =>
        h("tr", null, [
          h("td", { class: "actions" }, malRuleActions(r)),
          h("td", { class: "mono rule-id" }, r.rule_id),
          // Disposition sits beside the name: whether a rule gates is
          // the first thing to know about it, and severity only says
          // how loud a hit would be if it did.
          h("td", null, malRuleStatus(r)),
          h("td", null, malSevBadge(r.severity)),
          h("td", { class: "mono num" }, String(r.packages_this_ruleset || 0)),
          h("td", { class: "mono num spread" }, malSpread(r)),
          h("td", { class: "mono num muted" }, String(r.hits_this_ruleset || 0)),
          h("td", { class: "mono num muted" }, String(r.waived_count || 0)),
        ]),
      )),
    ])));
    return filterEachTable(wrap, "rule, severity");
  }

  // Spread is the number the promotion decision turns on, and thirteen
  // bare percentages do not sort themselves by eye. The bar carries the
  // comparison; the digits stay for the exact value.
  function malSpread(r) {
    const pct = Number(r.spread_pct || 0);
    return h("span", { class: "spread-cell", title: `${pct}% of scanned packages` }, [
      h("span", { class: "spread-pct" }, `${pct.toFixed(1)}%`),
      h("span", { class: "spread-bar" }, h("i", { style: `width:${Math.min(100, pct)}%` })),
    ]);
  }

  function malRuleStatus(r) {
    if (r.status === "Active") {
      return h("span", { class: "cve-status cve-status-rejected", title: `promoted by ${r.promoted_by || "?"}` }, "GATING");
    }
    if (r.status === "Retired") {
      return h("span", { class: "muted", title: r.retire_reason || "" }, "retired");
    }
    return h("span", { class: "muted", title: "records findings; blocks nothing" }, "shadow");
  }

  function malRuleActions(r) {
    const wrap = h("span");
    if (r.status !== "Active") {
      wrap.appendChild(
        decideBtn("promote", "ok", async () => {
          const go = await modalConfirm({
            title: `promote ${r.rule_id}`,
            message:
              `It fired on ${r.packages_this_ruleset || 0} package(s) ` +
              `(${r.spread_pct || 0}% of those scanned). Once promoted it GATES every ` +
              "future package: any hit blocks promotion until a curator decides it.",
            confirmLabel: "promote",
          });
          if (!go) return false;
          return apiPost(`/malware/v1/rules/${encodeURIComponent(r.rule_id)}/promote`, {});
        }),
      );
    }
    if (r.status !== "Retired") {
      wrap.appendChild(
        decideBtn("retire", "no", async () => {
          const v = await modalForm({
            title: `retire ${r.rule_id}`,
            submitLabel: "retire",
            danger: true,
            fields: [
              {
                key: "reason",
                label: "reason",
                hint: h("div", { class: "field-hint" }, "The rule stops firing entirely."),
                required: true,
              },
            ],
          });
          if (!v) return false;
          return apiPost(`/malware/v1/rules/${encodeURIComponent(r.rule_id)}/retire`, {
            reason: v.reason.trim(),
          });
        }),
      );
    }
    return wrap;
  }

  // cve-api caps a list at 500 rows and pages by the last row's id; the
  // CVE views want the corpus, not its newest page.
  const CVE_PAGE = 500;
  async function cveListAll(path) {
    const sep = path.includes("?") ? "&" : "?";
    const all = [];
    let cursor = null;
    for (;;) {
      const page =
        (await apiGet(`${path}${sep}limit=${CVE_PAGE}${cursor ? `&cursor=${encodeURIComponent(cursor)}` : ""}`)) || [];
      all.push(...page);
      if (page.length < CVE_PAGE) return all;
      cursor = page[page.length - 1].id;
    }
  }

  // A review queue that came back exactly at its limit has more behind it,
  // and a truncated queue reads as "you are done".
  function truncatedNote(limit) {
    return h("p", { class: "err" }, `showing the first ${limit}; more exist and are not shown`);
  }

  async function viewCveGroups() {
    const root = h("section", { class: "cve-page" });
    root.appendChild(h("h1", null, "CVE"));
    const statsSlot = h("div");
    root.appendChild(statsSlot);
    const reviewSlot = h("div");
    const auditSlot = h("div");
    const exposureSlot = h("div");
    root.appendChild(reviewSlot);
    root.appendChild(auditSlot);
    root.appendChild(exposureSlot);
    reviewSlot.appendChild(renderLoading());
    exposureSlot.appendChild(renderLoading());
    const pkgMap = await cveBuildPkgMap();
    try {
      // The whole corpus: this view buckets by status client-side and
      // reports a total, so one newest-first page would hide every group
      // older than the last batch scan -- including the review queue.
      const groups = await cveListAll("/cve/v1/groups");
      clear(reviewSlot);
      clear(auditSlot);
      const parts = renderCveGroups(groups, pkgMap);
      reviewSlot.appendChild(parts.review);
      auditSlot.appendChild(parts.audit);
    } catch (e) {
      clear(reviewSlot);
      reviewSlot.appendChild(renderError(e));
    }
    try {
      const exposures = await cveListAll("/cve/v1/exposures");
      clear(exposureSlot);
      exposureSlot.appendChild(renderCveExposures(exposures, pkgMap));
    } catch (e) {
      clear(exposureSlot);
      exposureSlot.appendChild(renderError(e));
    }
    splitSections(root, statsSlot, "needs-review", CVE_ROUTE_TABS);
    if (!root.querySelector(".subnav")) root.insertBefore(cveTabs("needs-review"), statsSlot);
    return root;
  }

  // A sectioned page shows one section at a time: its tables' headings
  // become the tabs and the stats lines move above them, onto every part.
  function splitSections(root, statsSlot, dflt, extra) {
    for (const p of root.querySelectorAll("p.corpus-stats")) {
      if (!p.closest(".license-section")) statsSlot.appendChild(p);
    }
    return tabSplit(root, ".license-section h3", dflt, extra);
  }

  const CVE_ROUTE_TABS = [
    { key: "review", label: "identity review", href: "#/cve/review" },
    { key: "identities", label: "identity queue", href: "#/cve/identities" },
  ];

  // The bar on the identity pages: the groups page's parts, then these.
  function cveTabs(active) {
    const parts = [
      ["needs-review", "needs review"],
      ["old-versions", "old versions"],
      ["fixed-on-branch", "fixed on branch"],
      ["settled", "settled"],
      ["post-promotion-exposures", "post-promotion exposures"],
    ];
    return routeTabs(
      parts.map(([key, label]) => ({ key, label, href: `#/cve?part=${key}` })).concat(CVE_ROUTE_TABS),
      active,
    );
  }

  function renderCveGroups(groups, pkgMap) {
    const wrap = h("div", { class: "license-corpus" });
    const audit = h("div", { class: "license-corpus" });
    const isOld = (g) => cvePinState(g.source_name, g.version, pkgMap) === "old";
    const openAll = groups.filter((g) => g.status === "NeedsReview").sort(cveUrgencySort);
    const open = openAll.filter((g) => !isOld(g));
    const openOld = openAll.filter(isOld);
    const settled = groups
      .filter(
        (g) =>
          g.status === "AcceptedRisk" ||
          g.status === "Waived" ||
          g.status === "Rejected",
      )
      .sort((a, b) => String(b.scanned_at).localeCompare(String(a.scanned_at)));
    // FixedOnBranch: every matched CVE is already fixed on our release
    // branch. Auto-cleared, out of the review queue, but kept reachable.
    const fixedOnBranch = groups
      .filter((g) => g.status === "FixedOnBranch")
      .sort((a, b) => String(b.scanned_at).localeCompare(String(a.scanned_at)));
    const clean = groups.filter((g) => g.status === "Clean").length;
    // A clean group whose package has no identity is "no data", not clean.
    const noData = groups.filter(
      (g) => g.status === "Clean" && (g.coverage === "Unmapped" || g.coverage === "Untracked"),
    ).length;
    wrap.appendChild(
      h(
        "p",
        { class: "corpus-stats" },
        `groups: needs review ${open.length} (+${openOld.length} old)  |  fixed on branch ${fixedOnBranch.length}` +
          `  |  settled ${settled.length}  |  clean ${clean - noData}  |  no CVE data ${noData}  |  total ${groups.length}`,
      ),
    );
    if (!open.length) wrap.appendChild(emptySection("needs review", "no open CVE groups -- queue clear"));
    const reviewRow = (g) => {
      const matches = cveIsV2(g) ? cveTierCountsCell(g) : cveLiveCountCell(g);
      matches.classList.add("cve-matches", "fit-min");
      const pkg = cveNvrCell(g.source_name, g.version, null, pkgMap);
      // Package is the one column that gives when the page is narrow;
      // every other one holds its content whole.
      const row = h(
        "tr",
        { class: g.kev_count > 0 || g.max_epss > 0.5 ? "cve-flagged" : null },
        h("td", { class: "actions" }, cveGroupLink(g, "review")),
        h("td", { title: pkg.textContent }, pkg),
        h("td", null, cveCoverageBadge(g.coverage)),
        matches,
        h("td", null, cveSevBadge(g.max_severity)),
        h("td", { class: "mono", title: `CVSS ${cveCvss(g.max_cvss)}` }, cvePct(g.max_epss)),
        h("td", null, cveKevCell(g.kev_count || 0)),
        h("td", { class: "mono" }, g.fixed_version || "--"),
        h(
          "td",
          null,
          g.has_recommendation
            ? h("span", { class: "cve-rec", title: "an agent's recommendation is attached; open the group to read it" }, "advice")
            : h("span", { class: "muted" }, "--"),
        ),
        whenCell(g.scanned_at),
      );
      for (const c of row.cells) if (c.cellIndex !== 1) c.classList.add("fit-max");
      return row;
    };
    // A function: a header node can sit in one table only, and both the
    // review and the old-versions tables take one.
    const reviewHead = () => [
      "", "package", "coverage", "matches",
      h("span", { title: "highest severity" }, "sev"),
      h("span", { title: "highest EPSS" }, "epss"),
      "kev", "fixed",
      h("span", { title: "an agent (cve-mcp group_recommend) left a recommendation on the group; advisory, it never moves the gate" }, "advice"),
      "scanned",
    ];
    const reviewSection = (title, rows) => {
      const sec = licenseSection(title, rows.length, reviewHead(), rows.map(reviewRow));
      sec.querySelector("table").classList.add("cve-review-groups");
      return sec;
    };
    if (open.length) wrap.appendChild(reviewSection("needs review", open));
    wrap.appendChild(
      openOld.length ? reviewSection("old versions", openOld) : emptySection("old versions", "no open groups on superseded versions"),
    );
    if (!fixedOnBranch.length) audit.appendChild(emptySection("fixed on branch", "no group is fixed only on our branch"));
    else {
      const rows = fixedOnBranch.map((g) =>
        h(
          "tr",
          null,
          h("td", { class: "actions" }, cveGroupLink(g, "view")),
          h("td", null, cveNvrCell(g.source_name, g.version, null, pkgMap)),
          h("td", { class: "mono", title: "every CVE already fixed on our release branch" }, `0 / ${(g.cve_ids || []).length}`),
          h("td", null, cveSevBadge(g.max_severity)),
          whenCell(g.scanned_at),
        ),
      );
      audit.appendChild(
        licenseSection(
          "fixed on branch",
          fixedOnBranch.length,
          ["", "package", "live / total", "highest sev", "scanned"],
          rows,
        ),
      );
    }
    if (!settled.length) audit.appendChild(emptySection("settled", "no decided groups yet"));
    else {
      const rows = settled.map((g) =>
        h(
          "tr",
          null,
          h("td", { class: "actions" }, cveGroupLink(g, "view")),
          h("td", null, cveNvrCell(g.source_name, g.version, null, pkgMap)),
          h("td", null, cveStatusBadge(g.status)),
          h("td", null, cveSevBadge(g.max_severity)),
          h("td", null, cveKevCell(g.kev_count || 0)),
          whenCell(g.scanned_at),
        ),
      );
      audit.appendChild(
        licenseSection(
          "settled",
          settled.length,
          ["", "package", "verdict", "highest sev", "kev", "scanned"],
          rows,
        ),
      );
    }
    return { review: wrap, audit };
  }

  function renderCveExposures(exposures, pkgMap) {
    const wrap = h("div", { class: "license-corpus" });
    if (!exposures.length) {
      wrap.appendChild(emptySection("post-promotion exposures", "no exposures -- promoted packages match no new CVEs"));
      return wrap;
    }
    const rows = exposures
      .slice()
      .sort((a, b) => String(b.detected_at).localeCompare(String(a.detected_at)))
      .map((e) =>
        h(
          "tr",
          { class: e.kev || (e.epss_score || 0) > 0.5 ? "cve-flagged" : null },
          h("td", null, cveNvrCell(e.source_name, e.version, e.release, pkgMap)),
          h(
            "td",
            { class: "mono", title: (e.cve_aliases || []).join(", ") },
            cveIdLinks(e.vuln_id ? [e.vuln_id] : (e.cve_aliases || []).length ? e.cve_aliases : [e.osv_id], { source: e.source_name }),
          ),
          h("td", null, e.tier ? cveV2TierBadge(e.tier) : h("span", { class: "muted", title: "schema-6 row" }, "--")),
          h("td", null, cveSevBadge(e.severity)),
          h("td", { class: "mono" }, cvePct(e.epss_score)),
          h("td", null, e.kev ? h("span", { class: "cve-kev" }, "KEV") : h("span", { class: "muted" }, "--")),
          h("td", { class: "mono" }, e.fixed_version || "--"),
          h(
            "td",
            e.rebuild_proposed_at ? { class: "muted", title: `bump requested ${e.rebuild_proposed_at}` } : { class: "muted" },
            e.rebuild_proposed_at
              ? "requested"
              : e.tier === "Confirmed" && e.fixed_version
                ? h("span", { title: "cve-watcher requests the in-major bump on its next cycle, once the window allows" }, "pending")
                : h("span", { title: "no automatic bump: no in-major fix, or not Confirmed -- a human acts" }, "--"),
          ),
          whenCell(e.detected_at),
        ),
      );
    wrap.appendChild(
      licenseSection(
        "post-promotion exposures",
        exposures.length,
        ["package", "vulnerability", "tier", "sev", "epss", "kev", "fixed", "bump", "detected"],
        rows,
      ),
    );
    return wrap;
  }

  async function viewCveGroupDetail(id) {
    const root = h("section", { class: "cve-page" });
    root.appendChild(h("p", null, h("a", { href: "#/cve" }, "<- back to CVE")));
    const slot = h("div");
    root.appendChild(slot);
    slot.appendChild(renderLoading());
    try {
      const g = await apiGet(`/cve/v1/groups/${encodeURIComponent(id)}`);
      clear(slot);
      slot.appendChild(renderCveGroupDetail(g));
    } catch (e) {
      clear(slot);
      slot.appendChild(renderError(e));
    }
    return root;
  }

  function renderCveGroupDetail(g) {
    if (cveIsV2(g)) return renderCveGroupDetailV2(g);
    const wrap = h("div", { class: "license-corpus" });
    wrap.appendChild(h("h1", null, `${g.source_name} ${g.version}`));
    wrap.appendChild(cveGroupRefs(g));
    wrap.appendChild(
      h(
        "p",
        { class: "corpus-stats" },
        [
          cveSevBadge(g.max_severity),
          "  ",
          cveStatusBadge(g.status),
          `  |  CVSS ${cveCvss(g.max_cvss)}  |  EPSS ${cvePct(g.max_epss)}  |  `,
          cveKevCell(g.kev_count || 0),
          `  |  fixed ${g.fixed_version || "--"}  |  ` +
            `${g.applicable_count == null ? (g.cve_ids || []).length : g.applicable_count} of ${(g.cve_ids || []).length} live`,
        ],
      ),
    );
    if (g.status !== "Clean") {
      wrap.appendChild(renderCveVerdictForm(g));
    }
    wrap.appendChild(renderCveLineEditor(g));
    wrap.appendChild(renderCveAliasEditor(g));
    const shadow = [];
    const shadowNote = h("p", { class: "note" }, "identity matcher: loading...");
    const shadowCell = (m) => {
      const td = h("td", { class: "muted" }, "...");
      shadow.push([m, td]);
      return td;
    };
    const cves = g.cves || [];
    if (cves.length) {
      // One OSV record per feed; group by the primary CVE id so a CVE
      // corroborated by several sources is a single row carrying every
      // source badge. Multi-source CVEs sort first (higher confidence);
      // a Debian-only record is the low-confidence tail.
      const byCve = new Map();
      for (const c of cves) {
        const key = (c.cve_aliases || [])[0] || c.osv_id;
        let e = byCve.get(key);
        if (!e) {
          e = { key, recs: [] };
          byCve.set(key, e);
        }
        e.recs.push(c);
      }
      const merged = [...byCve.values()].map((e) => {
        const recs = e.recs;
        const sources = [...new Set(recs.map((r) => r.source).filter(Boolean))].sort();
        const best = recs.reduce((a, b) => ((b.cvss_score || 0) > (a.cvss_score || 0) ? b : a));
        // Worst (most-live) tier across the corroborating records, and the
        // same-branch fix evidence from a record that carries one.
        const worst = recs.reduce(
          (a, r) => (cveTierRank(r.applicability) > cveTierRank(a) ? r.applicability : a),
          "AlreadyFixedOnBranch",
        );
        const refs = [];
        const seen = new Set();
        for (const r of recs)
          for (const rf of r.refs || [])
            if (!seen.has(rf.url)) {
              seen.add(rf.url);
              refs.push(rf);
            }
        return {
          key: e.key,
          ids: [...new Set(recs.flatMap((r) => [r.osv_id, ...(r.cve_aliases || [])]))],
          sources,
          cvss_score: best.cvss_score,
          cvss_vector: best.cvss_vector,
          epss_score: best.epss_score,
          kev: recs.some((r) => r.kev),
          fixed: recs.map((r) => r.fixed_version).find(Boolean) || "--",
          applicability: worst,
          branch_fix: recs.map((r) => r.branch_fix).find(Boolean) || null,
          refs,
          summary: best.summary || recs.map((r) => r.summary).find(Boolean) || "",
        };
      });
      // Live (Applicable / HigherBranchOnly) first, then corroboration, then
      // CVSS -- the reviewer sees what needs them at the top.
      merged.sort(
        (a, b) =>
          cveTierRank(b.applicability) - cveTierRank(a.applicability) ||
          (b.sources.length > 1) - (a.sources.length > 1) ||
          (b.cvss_score || 0) - (a.cvss_score || 0),
      );
      // One "fixed" cell: the branch fix (the actionable "you're past X" on
      // our line) when we have it, else the higher-line/matched-range fix,
      // else "--" (unfixed). The tier badge already carries the branch
      // relationship, so a second fix column was redundant; the differing
      // value, when any, rides in the tooltip.
      const fixedCell = (m) => {
        const bf = m.branch_fix || null;
        const mf = m.fixed && m.fixed !== "--" ? m.fixed : null;
        if (bf) {
          const title = mf && mf !== bf ? `fixed on our line in ${bf} (matched range fixed ${mf})` : `fixed on our line in ${bf}`;
          return h("td", { class: "mono", title }, bf);
        }
        if (mf) return h("td", { class: "mono", title: "fixed on a higher line / in the matched range" }, mf);
        return h("td", { class: "mono muted", title: "unfixed in the matched range" }, "--");
      };
      const cveRow = (m) =>
        h(
          "tr",
          null,
          cveVerdictCell(g, m.key),
          h(
            "td",
            { class: "mono" },
            cveIdLink(m.key, { source: g.source_name, group: g.id }),
            m.kev ? h("span", { class: "cve-kev", title: "in CISA KEV -- actively exploited" }, " KEV") : null,
          ),
          h("td", null, cveTierBadge(m.applicability)),
          h("td", null, cveSourceBadges(m.sources)),
          shadowCell(m),
          h("td", { class: "mono", title: m.cvss_vector || "" }, cveCvss(m.cvss_score)),
          h("td", { class: "mono" }, cvePct(m.epss_score)),
          fixedCell(m),
          cveSummaryTd(m.summary, m.refs),
        );
      const headers = ["verdict", "cve", "tier", "source", "identity matcher", "cvss", "epss", "fixed", "summary"];
      wrap.appendChild(shadowNote);
      const live = merged.filter((m) => m.applicability !== "AlreadyFixedOnBranch");
      const fixed = merged.filter((m) => m.applicability === "AlreadyFixedOnBranch");
      wrap.appendChild(
        licenseSection("CVEs", live.length, headers, live.map(cveRow)),
      );
      // The already-fixed-on-branch tail is noise for review; keep it out of
      // the way behind a disclosure so it stays auditable without drowning
      // the live rows.
      if (fixed.length) {
        const details = h("details", { class: "cve-fixed-tail" });
        details.appendChild(
          h("summary", null, `${fixed.length} already fixed on our release branch (hidden)`),
        );
        details.appendChild(
          licenseSection("fixed on branch", fixed.length, headers, fixed.map(cveRow)),
        );
        wrap.appendChild(details);
      }
    }
    const idSlot = h("div");
    wrap.appendChild(idSlot);
    const history = renderCveVerdictHistory(g);
    if (history) wrap.appendChild(history);
    cveFillV1Shadow(g, shadow, shadowNote, idSlot);
    if (g.source_note) wrap.appendChild(h("p", { class: "note" }, g.source_note));
    return wrap;
  }

  // A group scanned by the identity matcher: per vulnerability the tier and
  // what each source said, the package's identities and coverage, earlier
  // rulings on the same vulnerabilities, and any recommendation.
  const CVE_OPINION_LABEL = { SameProject: "same project", Different: "different", Unsure: "unsure", FirstParty: "first party" };
  function cveOpinionCell(o) {
    if (!o) return h("td", { class: "muted" }, "--");
    const pct = `${Math.round((o.confidence || 0) * 100)}%`;
    const label = CVE_OPINION_LABEL[o.verdict] || o.verdict;
    return clampTd(
      { title: `${label} ${pct}: ${o.rationale}\n(${o.model}, filed by ${o.filed_by} ${o.filed_at})` },
      h("span", { class: `cve-opinion cve-opinion-${String(o.verdict).toLowerCase()}` }, label),
      ` ${pct} `,
      h("span", { class: "muted" }, o.rationale),
    );
  }

  // The decision the gate waits for on a package with no confirmed
  // identity: its candidates with their opinions, confirm / reject each,
  // then add an identity or untrack. Nothing when the package is mapped or
  // untracked already.
  function cveIdentityDecisionPanel(source) {
    const slot = h("div");
    const enc = encodeURIComponent(source);
    (async () => {
      let p;
      let cands;
      try {
        [p, cands] = await Promise.all([
          apiGet(`/cve/v1/packages/${enc}`),
          apiGet(`/cve/v1/packages/${enc}/candidates?limit=40`),
        ]);
      } catch (e) {
        slot.appendChild(renderError(e));
        return;
      }
      if (!p || p.coverage === "Mapped" || p.coverage === "Untracked") return;
      const sec = h("div", { class: "license-section cve-decision" });
      sec.appendChild(h("h3", null, "identity decision needed"));
      sec.appendChild(
        h(
          "p",
          { class: "note" },
          `${source} is `,
          cveCoverageBadge(p.coverage),
          ": the promotion gate refuses it until an identity other than a Red Hat name is confirmed, or it is marked first party.",
        ),
      );
      const fp = cveFirstPartyOpinion(p.opinions);
      if (fp) {
        sec.appendChild(
          h(
            "p",
            { class: "actions" },
            cveFirstPartyBtn(source, fp),
            " ",
            h("span", { class: "muted" }, `the opinion reader: ${fp.rationale}`),
          ),
        );
      }
      sec.appendChild(h("p", { class: "actions" }, cveMapIdentityBtn(source), " ", fp ? null : cveUntrackBtn(source, false)));
      const rows = (cands || []).map((c) => {
        const others = (c.claims || []).filter((x) => x.source_name !== source);
        return h(
          "tr",
          null,
          h(
            "td",
            { class: "actions" },
            cveIdentityDecideBtn(source, c.kind, c.key, "confirm"),
            c.state ? cveIdentityDecideBtn(source, c.kind, c.key, "reject") : null,
          ),
          h("td", { class: "mono" }, String(c.kind).toLowerCase()),
          clampTd(null, cveKeyLink(c.kind, c.key, c.key)),
          h("td", { class: "mono" }, String(c.records)),
          clampTd({ class: "muted" }, (c.why || []).join("; ")),
          clampTd({ class: "muted" }, others.map((x) => `${x.source_name} (${String(x.state).toLowerCase()})`).join(", ") || "--"),
          cveOpinionCell(c.opinion),
        );
      });
      if (rows.length) {
        const t = licenseSection("candidates", rows.length, ["", "kind", "key", "records", "why", "held by", "opinion"], rows);
        t.classList.remove("license-section");
        sec.appendChild(t);
      } else {
        sec.appendChild(h("p", { class: "note" }, "no candidate found: search the records with add identity, or mark the package first party if it is ours."));
      }
      slot.appendChild(sec);
    })();
    return slot;
  }

  // A group's way back to what it is about: the recipe in each registry,
  // every build of the version, the package's CVE page. Filled in when the
  // reads land; a failed read leaves its part out.
  function cveGroupRefs(g) {
    const name = g.source_name;
    const recipes = h("span", { class: "muted" }, "...");
    const builds = h("span", { class: "muted" }, "...");
    const box = h(
      "p",
      { class: "cve-group-refs" },
      "recipe ",
      recipes,
      "  |  packages ",
      builds,
      "  |  ",
      h("a", { href: `#/cve/packages/${encodeURIComponent(name)}` }, `CVE: ${name}`),
    );
    const none = (el, text) => {
      clear(el);
      el.appendChild(h("span", { class: "muted" }, text));
    };
    localGet(`/local/search?q=${encodeURIComponent(name)}&kind=recipe_name&limit=20`)
      .then((found) => {
        const refs = new Map();
        for (const grp of (found.ok && found.data.groups) || [])
          for (const x of grp.hits || []) {
            const r = x.package === name ? recipeRefFromSourceKey(x.source_key) : null;
            if (r) refs.set(r.href, r);
          }
        if (!refs.size) return none(recipes, "none found");
        clear(recipes);
        [...refs.values()].forEach((r, i) => recipes.append(...(i ? [", "] : []), h("a", { href: r.href }, `${r.registry}/${r.name}`)));
      })
      .catch(() => none(recipes, "unreadable"));
    fetchPackages(null)
      .then((res) => {
        const all = res.ok ? flattenBuilds(res.data.packages).filter((b) => b.name === name) : [];
        const mine = all.filter((b) => b.version === g.version);
        const pkgMap = new Map();
        pkgMap.pins = cvePinMap(all);
        if (!mine.length) return none(builds, all.length ? `none of ${g.version} (${all.length} of other versions)` : "none built");
        clear(builds);
        mine.forEach((b, i) =>
          builds.append(
            ...(i ? [", "] : []),
            h("a", { class: "id-package", href: nvrHref(b.name, b.version, b.release, b.repos[0]) }, `${b.name}-${b.version}-${b.release}`),
            ...(cvePinTag(b.name, b.version, pkgMap, b.release) ? [" ", cvePinTag(b.name, b.version, pkgMap, b.release)] : []),
          ),
        );
      })
      .catch(() => none(builds, "unreadable"));
    return box;
  }

  function renderCveGroupDetailV2(g) {
    const wrap = h("div", { class: "license-corpus" });
    wrap.appendChild(h("h1", null, `${g.source_name} ${g.version}`));
    wrap.appendChild(cveGroupRefs(g));
    wrap.appendChild(
      h(
        "p",
        { class: "corpus-stats" },
        [
          cveSevBadge(g.max_severity),
          "  ",
          cveStatusBadge(g.status),
          "  |  coverage ",
          cveCoverageBadge(g.coverage),
          `  |  ${g.confirmed_count || 0} confirmed, ${g.conflicting_count || 0} conflicting, ` +
            `${g.unversioned_count || 0} unversioned  |  CVSS ${cveCvss(g.max_cvss)}  |  EPSS ${cvePct(g.max_epss)}  |  `,
          cveKevCell(g.kev_count || 0),
          `  |  fixed ${g.fixed_version || "--"}`,
        ],
      ),
    );
    wrap.appendChild(cveIdentityDecisionPanel(g.source_name));
    const rec = cveLatestRecommendation(g);
    if (g.status !== "Clean") {
      const form = renderCveVerdictForm(g);
      if (rec && g.status === "NeedsReview") {
        form.appendChild(
          h(
            "p",
            { class: "note" },
            "recommended: ",
            cveStatusBadge(rec.status),
            ` by ${rec.recommended_by}: `,
            h("span", null, rec.rationale),
          ),
        );
      }
      wrap.appendChild(form);
    }
    const cves = (g.cves || []).slice();
    const blocking = (c) => c.tier === "Confirmed" || c.tier === "Conflicting" || (c.tier === "Unversioned" && c.kev);
    cves.sort(
      (a, b) =>
        Number(blocking(b)) - Number(blocking(a)) ||
        (CVE_V2_TIER_RANK[b.tier] || 0) - (CVE_V2_TIER_RANK[a.tier] || 0) ||
        Number(!!b.kev) - Number(!!a.kev) ||
        (b.epss_score || 0) - (a.epss_score || 0) ||
        (b.cvss_score || 0) - (a.cvss_score || 0),
    );
    const counts = cveViaCounts(cves.map(cveViaOf));
    const vulnRow = (c) => {
      const aliases = (c.cve_aliases || []).filter((a) => a !== c.osv_id);
      return h(
        "tr",
        { class: c.kev || (c.epss_score || 0) > 0.5 ? "cve-flagged" : null },
        cveVerdictCell(g, c.osv_id, cveRuleBtn(g.source_name, c.osv_id)),
        h(
          "td",
          { class: "mono", title: aliases.length ? `also ${aliases.join(", ")}` : null },
          cveIdLink(c.osv_id, { source: g.source_name, group: g.id }),
          c.kev ? h("span", { class: "cve-kev", title: "in CISA KEV -- actively exploited" }, " KEV") : null,
        ),
        h("td", null, cveV2TierBadge(c.tier)),
        h(
          "td",
          null,
          (c.statements || []).length
            ? h("div", { class: "cell-clamp" }, c.statements.map((st, i) => [i ? " " : null, cveStatementChip(st)]))
            : h("span", { class: "muted" }, "--"),
        ),
        cveViaCell(cveViaOf(c)),
        h(
          "td",
          { class: "mono", title: [c.cvss_vector, c.cvss_source && `from ${c.cvss_source}`].filter(Boolean).join("\n") },
          cveCvss(c.cvss_score),
        ),
        h(
          "td",
          { class: "mono", title: c.epss_percentile == null ? null : `percentile ${cvePct(c.epss_percentile)}` },
          cvePct(c.epss_score),
        ),
        h("td", { class: "mono" }, c.fixed_version || "--"),
        cveSummaryTd(c.summary, c.refs),
      );
    };
    const headers = ["verdict", "vulnerability", "tier", "sources", "through", "cvss", "epss", "fixed", "summary"];
    const live = cves.filter(blocking);
    const quiet = cves.filter((c) => !blocking(c));
    wrap.appendChild(
      h(
        "p",
        { class: "note" },
        "each blocking vulnerability gets its own verdict (accept, waive or reject, and undo); the group status follows from them. Sources: red affected, green unaffected, grey no version data; ",
        h("span", { class: "cve-unconfirmed" }, "?"),
        " marks a statement reached through an identity no curator has confirmed. Hover a source for its range; reject a wrong identity in the identities table below.",
      ),
    );
    wrap.appendChild(licenseSection("vulnerabilities", live.length, headers, live.map(vulnRow)));
    if (quiet.length) {
      const details = h("details", { class: "cve-fixed-tail" });
      details.appendChild(h("summary", null, `${quiet.length} unversioned, not KEV-listed (not blocking)`));
      details.appendChild(licenseSection("unversioned", quiet.length, headers, quiet.map(vulnRow)));
      wrap.appendChild(details);
    }
    if ((g.ruled || []).length) wrap.appendChild(renderCveRulings(g.source_name, g.ruled.map((r) => ({ ...r.ruling, tier: r.vuln.tier }))));
    if ((g.patched || []).length) wrap.appendChild(renderCvePatched(g));
    wrap.appendChild(renderCveIdentities(g.source_name, g.coverage, g.identities || [], counts));
    wrap.appendChild(renderCveLineEditor(g));
    const prior = g.prior_rulings || [];
    if (prior.length) {
      const rows = prior.map((p) =>
        h(
          "tr",
          null,
          h("td", { class: "actions" }, h("a", { href: `#/cve/groups/${encodeURIComponent(p.group_id)}` }, p.version)),
          h("td", { class: "mono" }, cveIdLink(p.vuln_id, { source: g.source_name })),
          h("td", null, cveStatusBadge(p.verdict.status)),
          h("td", { class: "muted" }, p.verdict.decided_by),
          whenCell(p.verdict.decided_at),
          clampTd(null, p.verdict.rationale),
        ),
      );
      wrap.appendChild(
        licenseSection(
          "verdicts on the same vulnerabilities in other versions",
          prior.length,
          ["version", "vulnerability", "verdict", "by", "when", "rationale"],
          rows,
        ),
      );
    }
    const recs = g.recommendations || [];
    if (recs.length) {
      const rows = recs
        .slice()
        .reverse()
        .map((r) =>
          h(
            "tr",
            null,
            h("td", null, cveStatusBadge(r.status)),
            h("td", { class: "muted" }, r.recommended_by),
            whenCell(r.recommended_at),
            clampTd(null, r.rationale),
          ),
        );
      wrap.appendChild(
        licenseSection("recommendations (advisory)", recs.length, ["recommends", "by", "when", "rationale"], rows),
      );
    }
    const history = renderCveVerdictHistory(g);
    if (history) wrap.appendChild(history);
    return wrap;
  }

  // A curator's ruling that a vulnerability affects no version of a package:
  // made once, it holds for every later version and rescan.
  const CVE_RULING_NOTES = [
    { text: "open-ended range from an old record: the fix shipped long ago and the record never closed it", node: "open range" },
    { text: "the record is missing its mainline fix, and our version is past it", node: "missing mainline fix" },
    { text: "the affected code is not in our version (removed upstream, or not built)", node: "code not present" },
    { text: "the record is about another component that shares the name", node: "other component" },
  ];
  // `opts.from` rules from that version up; `opts.ask` asks for the floor.
  function cveRuleBtn(source, vulnId, opts) {
    const o = opts || {};
    const versioned = o.ask || o.from;
    const label = o.label || (o.from ? `${o.from} and newer not affected` : o.ask ? "not affected from ..." : "not affected");
    const scope = (from) => (from ? `${from} and every newer version of ${source}` : `every version of ${source}`);
    return decideBtn(
      label,
      "no",
      async () => {
        const earlier = await cvePriorRulings(source);
        const fields = [];
        if (o.ask)
          fields.push({
            key: "from",
            label: "not affected from version",
            kind: "text",
            mono: true,
            required: true,
            value: o.suggest || "",
            placeholder: "10.0.0",
            hint: h("div", { class: "field-hint" }, "The lowest version the sources agree is not affected; older versions keep matching."),
          });
        fields.push({
          key: "rationale",
          label: "why (required)",
          kind: "textarea",
          rows: 3,
          required: true,
          canned: (vals) => [
            ...priorRationaleChips(earlier, 4),
            ...(versioned ? cveFloorNotes(vals.from || o.from) : CVE_RULING_NOTES),
          ],
          hint: (vals) => h("div", { class: "field-hint" }, [
            `Holds for ${scope((vals && vals.from) || o.from)}, now and later; revoke it from the package page.`,
            priorDecisionsHint(earlier, `earlier rulings for ${source}:`),
          ]),
        });
        const v = await modalForm({
          title: `rule ${vulnId} not affected for ${source}`,
          submitLabel: "rule not affected",
          fields,
        });
        if (!v) return false;
        const from = o.ask ? v.from.trim() : o.from || null;
        cvePackageMemo.delete(source);
        return apiPost(`/cve/v1/packages/${encodeURIComponent(source)}/rulings`, {
          vuln_id: vulnId,
          from_version: from,
          rationale: v.rationale.trim(),
        });
      },
      null,
      `Rule ${vulnId} not affected for ${o.from ? scope(o.from) : o.ask ? `a version of ${source} and every newer one` : scope(null)}: it never blocks those groups of ${source} again.`,
    );
  }

  // Version statements a floor ruling usually rests on.
  function cveFloorNotes(from) {
    const v = from || "<version>";
    return [
      { text: `Debian and Red Hat both state ${v} and newer are not affected`, node: "Debian + Red Hat" },
      { text: `Debian states ${v} and newer are not affected`, node: "Debian" },
      { text: `Red Hat states ${v} and newer are not affected`, node: "Red Hat" },
      { text: `fixed upstream before ${v}; the record never carried a version`, node: "fixed upstream" },
      { text: `reviewed at ${v}: the affected code is not in this or later versions`, node: "reviewed" },
    ];
  }

  // Matches a recipe patch of this version names: fixed in the build.
  function renderCvePatched(g) {
    const rows = g.patched.map((x) =>
      h(
        "tr",
        null,
        h("td", { class: "mono" }, cveIdLink(x.vuln.vuln_id, { source: g.source_name, group: g.id })),
        h("td", null, cveV2TierBadge(x.vuln.tier)),
        h("td", { class: "mono" }, x.patch.patch),
        h("td", { class: "mono" }, `${g.source_name}-${g.version}-${x.patch.release}`),
        whenCell(x.patch.recorded_at),
      ),
    );
    return licenseSection("fixed by a local patch", rows.length, ["vulnerability", "sources say", "patch", "recorded by", "when"], rows);
  }

  // A package's rulings, each with revoke; `tier` (what the sources say
  // now) when shown on a group page.
  function renderCveRulings(source, rulings) {
    const rows = rulings.map((r) =>
      h(
        "tr",
        null,
        h(
          "td",
          { class: "actions" },
          decideBtn("revoke", "", async () => {
            const ok = await modalConfirm({
              title: `revoke the ruling on ${r.vuln_id}`,
              message: `${r.vuln_id} matches ${source} again wherever its sources say so.`,
              confirmLabel: "revoke",
              danger: true,
            });
            if (!ok) return false;
            return apiDelete(`/cve/v1/packages/${encodeURIComponent(source)}/rulings/${encodeURIComponent(r.vuln_id)}`);
          }),
        ),
        h(
          "td",
          { class: "mono" },
          cveIdLink(r.vuln_id, { source }),
          r.record_modified
            ? h("span", { class: "cve-ruling-stale", title: `the record changed ${r.record_modified}, after this ruling` }, " record changed")
            : null,
        ),
        h("td", { class: "mono" }, r.from_version ? `${r.from_version} and newer` : h("span", { class: "muted" }, "every version")),
        r.tier ? h("td", null, cveV2TierBadge(r.tier)) : null,
        clampTd(null, r.rationale),
        h("td", { class: "muted" }, r.set_by),
        whenCell(r.set_at),
      ),
    );
    const headers = ["", "vulnerability", "versions", rulings.some((r) => r.tier) ? "sources say" : null, "why", "by", "when"].filter((x) => x !== null);
    return licenseSection("ruled not affected", rulings.length, headers, rows);
  }

  const CVE_ID_KINDS = [
    ["cpe", "cpe", "NVD CPE vendor:product, e.g. haxx:curl or cpe:2.3:a:haxx:curl:*"],
    ["cna", "cna", "CVE List vendor/product as the CNA writes it, e.g. haxx/curl"],
    ["repo", "repo", "source repository, e.g. github.com/curl/curl"],
    ["osv", "osv", "OSV ecosystem/name, e.g. crates.io/serde or PyPI/jinja2"],
    ["distro", "distro", "Red Hat package name, e.g. redhat/qemu-kvm (secondary: unversioned hits only)"],
  ];

  // What an identity would match for each scanned version of the package:
  // the check before confirming a mapping. Read-only.
  async function cveIdentityPreview(source, kind, key) {
    const q = new URLSearchParams({ source_name: source, kind, key });
    const rows = (await apiGet(`/cve/v1/identities/preview?${q.toString()}`)) || [];
    if (!rows.length) return "no scanned version to preview against";
    return rows
      .map((r) => {
        const ids = (r.matches || []).filter((m) => m.tier === "Confirmed").map((m) => m.vuln_id);
        return `${r.version}: ${r.confirmed} confirmed of ${(r.matches || []).length}` +
          (ids.length ? ` (${ids.slice(0, 6).join(", ")}${ids.length > 6 ? ", ..." : ""})` : "");
      })
      .join("\n");
  }

  // Curator: confirm or reject one identity, with a mandatory note.
  // `opts.note` puts a canned note first and fills it; `opts.after` runs
  // in place of re-rendering the page.
  function cveIdentityDecideBtn(source, kind, key, decision, label, hint, opts) {
    const confirm = decision === "confirm";
    return decideBtn(
      label || decision,
      confirm ? "ok" : "no",
      async () => {
        const opinion = (opts && opts.note) || (await cveIdentityOpinionNote(source, kind, key, decision));
        const lead = opinion ? [{ text: opinion, node: "opinion" }] : [];
        const earlier = await cvePriorIdentityNotes(source, decision);
        const v = await modalForm({
          title: `${decision} ${String(kind).toLowerCase()} ${key} for ${source}`,
          submitLabel: decision,
          danger: !confirm,
          fields: [
            {
              key: "note",
              label: "note (required)",
              kind: "textarea",
              rows: 3,
              required: true,
              hint: hint || earlier.length
                ? h("div", { class: "field-hint" }, [
                    hint || null,
                    priorDecisionsHint(earlier, `earlier identity decisions for ${source}:`),
                  ])
                : undefined,
              canned: lead.concat(
                priorRationaleChips(earlier, 4),
                confirm
                  ? [{ text: "upstream project confirmed from its homepage and source repository", node: "upstream" }]
                  : [
                      { text: "names a different product of the same name", node: "different product" },
                      { text: "another package owns this key (monorepo / shared tarball)", node: "other owner" },
                    ],
              ),
              autofill: lead.length > 0,
              live: confirm ? () => cveIdentityPreview(source, String(kind).toLowerCase(), key) : undefined,
            },
          ],
        });
        if (!v) return false;
        cvePackageMemo.delete(source);
        return apiPost("/cve/v1/identities/decide", {
          source_name: source,
          kind: String(kind).toLowerCase(),
          key,
          decision,
          note: v.note.trim(),
        });
      },
      opts && opts.after,
      confirm
        ? "Confirm: matches through this identity count as curator-backed. Shows what it matches before you submit."
        : "Reject: the identity never matches and derivation never proposes it again for this package.",
    );
  }

  // Curator: map a package to an identity directly (a confirmed row), with
  // the preview of what it would match shown live under the key.
  // The keys vulnerability records use that contain `q`, each a button that
  // fills the add form's kind and key, with its record count and holders.
  async function cveKeySearch(q, fill) {
    const term = (q || "").trim();
    if (term.length < 3) return term ? "type 3 or more characters" : null;
    const hits = (await apiGet(`/cve/v1/identities/keys?${new URLSearchParams({ q: term, limit: "25" }).toString()}`)) || [];
    if (!hits.length) return `no record uses a key containing "${term}"`;
    return h(
      "div",
      { class: "cve-key-hits" },
      hits.map((k) => {
        const kind = String(k.kind).toLowerCase();
        const held = (k.claims || []).map((c) => `${c.source_name} (${String(c.state).toLowerCase()})`).join(", ");
        return h(
          "div",
          null,
          h(
            "button",
            {
              type: "button",
              class: "chip mono",
              title: "fill kind and key",
              onclick: () => {
                fill("kind", kind);
                fill("key", k.key);
              },
            },
            `${kind} ${k.key}`,
          ),
          h("span", { class: "muted" }, ` ${k.records} record${k.records === 1 ? "" : "s"}${held ? `; held by ${held}` : ""}`),
        );
      }),
    );
  }

  // A package's recipe homepage and source URLs: the canonical recipe,
  // else the newest candidate filed for it. Empty when neither is found.
  async function cveRecipeUrls(source) {
    let dir = null;
    const found = await localGet(`/local/search?q=${encodeURIComponent(source)}&kind=recipe_name&limit=20`);
    if (found.ok) {
      for (const g of found.data.groups || []) {
        const hit = (g.hits || []).find((x) => x.package === source && x.source_key);
        if (hit) dir = hit.source_key.replace(/\/recipe\.toml$/, "");
        if (dir) break;
      }
    }
    if (!dir) {
      const c = await localGet("/local/candidates");
      const newest = ((c.ok && c.data.candidates) || [])
        .filter((x) => x.name === source)
        .sort((a, b) => String(b.updated_at).localeCompare(String(a.updated_at)))[0];
      if (newest) {
        try {
          const t = await apiGet(`/designer/v1/targets/${encodeURIComponent(newest.target_id)}`);
          dir = (t && t.recipe_path) || null;
        } catch (_e) {
          dir = null;
        }
      }
    }
    if (!dir) return [];
    try {
      const r = await fetch(`/local/recipe-toml?path=${encodeURIComponent(dir)}`, { headers: { Accept: "text/plain" } });
      if (!r.ok) return [];
      const text = await r.text();
      const urls = [];
      for (const m of text.matchAll(/^\s*(?:homepage|url)\s*=\s*"(https?:\/\/[^"]+)"/gm)) {
        if (!urls.includes(m[1])) urls.push(m[1]);
      }
      return urls;
    } catch (_e) {
      return [];
    }
  }

  const CVE_FORGES = ["github.com", "gitlab.com", "codeberg.org", "gitlab.gnome.org", "gitlab.freedesktop.org", "invent.kde.org", "bitbucket.org"];
  const CVE_PKG_PREFIXES = ["rust-", "python-", "python3-", "perl-", "ruby-", "golang-", "lua-"];

  // What each URL says the package is: a forge repository, a registry
  // package, or nothing. Mirrors cve-watcher's derive rules.
  function cveUrlFacts(url) {
    let u;
    try {
      u = new URL(url);
    } catch (_e) {
      return {};
    }
    const host = u.hostname.toLowerCase().replace(/^www\./, "");
    const segs = u.pathname.split("/").filter(Boolean);
    const sdist = (file) => {
      const m = /^(.+?)-\d/.exec(file || "");
      return m ? m[1] : null;
    };
    if (CVE_FORGES.includes(host) && segs.length >= 2) {
      const repo = segs[1].replace(/\.git$/, "");
      return { repo: `${host}/${segs[0]}/${repo}`.toLowerCase(), owner: segs[0].toLowerCase(), name: repo.toLowerCase() };
    }
    if (host === "download.gnome.org" && segs[0] === "sources" && segs[1]) {
      return { repo: `gitlab.gnome.org/gnome/${segs[1]}`.toLowerCase(), owner: "gnome", name: segs[1].toLowerCase() };
    }
    if ((host === "static.crates.io" && segs[0] === "crates" && segs[1]) || (host === "crates.io" && segs[2] === "crates" && segs[3])) {
      return { osv: `crates.io/${host === "crates.io" ? segs[3] : segs[1]}` };
    }
    if (["files.pythonhosted.org", "pypi.io", "pypi.org"].includes(host)) {
      const n = segs[0] === "packages" && segs[1] === "source" ? segs[3] : sdist(segs[segs.length - 1]);
      return n ? { osv: `PyPI/${n}` } : {};
    }
    if (host === "registry.npmjs.org" && segs.includes("-")) {
      return { osv: `npm/${segs.slice(0, segs.indexOf("-")).join("/")}` };
    }
    if (host === "proxy.golang.org" && u.pathname.includes("/@v/")) {
      return { osv: `Go/${u.pathname.split("/@v/")[0].replace(/^\//, "").replace(/!([a-z])/g, (_m, c) => c.toUpperCase())}` };
    }
    if (["cpan.metacpan.org", "cpan.org"].includes(host) && segs[0] === "authors" && segs[1] === "id") {
      const n = sdist(segs[segs.length - 1]);
      return n ? { osv: `CPAN/${n}` } : {};
    }
    return {};
  }

  // A repo key for any recipe URL: a git URL as written, a download URL
  // up to the directory above its file and version directories.
  function cveSourceRepoKey(url) {
    let u;
    try {
      u = new URL(url);
    } catch (_e) {
      return null;
    }
    const host = u.hostname.toLowerCase().replace(/^www\./, "");
    const segs = u.pathname.split("/").filter(Boolean);
    const last = segs[segs.length - 1] || "";
    if (last.endsWith(".git")) {
      segs[segs.length - 1] = last.slice(0, -4);
    } else {
      if (/\.(tar|tgz|tbz2?|txz|zip|gz|xz|bz2|zst|lz|7z|crate|gem|whl|jar)$/i.test(last)) segs.pop();
      while (segs.length && /\d[._]\d/.test(segs[segs.length - 1])) segs.pop();
    }
    return segs.length ? `${host}/${segs.join("/")}`.toLowerCase() : null;
  }

  // Suggested keys per kind, each {key, why}: the package's candidates
  // (most records first), then what the recipe URLs and the name spell.
  function cveKeySuggestions(source, urls, cands) {
    const out = { cpe: [], cna: [], repo: [], osv: [], distro: [] };
    const add = (kind, key, why) => {
      if (key && !out[kind].some((x) => x.key === key)) out[kind].push({ key, why });
    };
    for (const c of cands || []) {
      add(String(c.kind).toLowerCase(), c.key, `${c.records} record${c.records === 1 ? "" : "s"}; ${(c.why || []).join("; ")}`);
    }
    const lower = source.toLowerCase();
    const names = [lower];
    for (const p of CVE_PKG_PREFIXES) if (lower.startsWith(p)) names.push(lower.slice(p.length));
    for (const url of urls) {
      const f = cveUrlFacts(url);
      if (f.repo) {
        add("repo", f.repo, `recipe URL ${url}`);
        add("cpe", `${f.owner}:${f.name}`, `forge owner and repository of ${url}`);
        add("cna", `${f.owner}/${f.name}`, `forge owner and repository of ${url}`);
      } else {
        add("repo", cveSourceRepoKey(url), `recipe URL ${url}`);
      }
      if (f.osv) add("osv", f.osv, `recipe source ${url}`);
    }
    for (const n of names) {
      add("cpe", `${n}:${n}`, "vendor and product both spell the package");
      add("cna", `${n}/${n}`, "vendor and product both spell the package");
    }
    add("distro", `redhat/${lower}`, "Red Hat package of the same name");
    return out;
  }

  function cveBasisSuggestions(kind, key, sugg, urls) {
    const hit = ((sugg && sugg[kind]) || []).find((x) => x.key === key);
    const home = urls[0] || "the recipe homepage";
    const out = [];
    if (hit) out.push(`${kind} ${key}: ${hit.why}`);
    const byKind = {
      cpe: [
        `NVD files this project as ${key || "vendor:product"}; the CPE dictionary references ${home}`,
        "the CPE vendor and product name the upstream project; checked against its homepage",
      ],
      cna: [
        `CNA records name this project as ${key || "vendor/product"}; checked against upstream`,
        "same project; the CNA spells it differently",
      ],
      repo: [`the recipe's own source repository${key ? ` ${key}` : ""}`],
      osv: [`the recipe's own registry package${key ? ` ${key}` : ""}, as its source URL names it`],
      distro: ["Red Hat ships this upstream under its own package name"],
    };
    out.push(...(byKind[kind] || []), "upstream project confirmed from its homepage and source repository");
    return out;
  }

  function cveMapIdentityBtn(source) {
    return decideBtn(
      "add identity",
      "",
      async () => {
        const urls = await cveRecipeUrls(source);
        let cands = [];
        try {
          const q = urls.map((u) => `url=${encodeURIComponent(u)}`).concat(["limit=40"]).join("&");
          cands = (await apiGet(`/cve/v1/packages/${encodeURIComponent(source)}/candidates?${q}`)) || [];
        } catch (_e) {
          cands = [];
        }
        const sugg = cveKeySuggestions(source, urls, cands);
        const v = await modalForm({
          title: `identity for ${source}`,
          submitLabel: "confirm",
          fields: [
            {
              key: "search",
              label: "find the name the records use",
              kind: "text",
              mono: true,
              hint: h("div", { class: "field-hint" }, "a vendor, product or project name; pick a result to fill kind and key"),
              live: (vals, fill) => cveKeySearch(vals.search, fill),
            },
            { key: "kind", label: "kind", kind: "choice", options: CVE_ID_KINDS },
            {
              key: "key",
              label: "key",
              kind: "text",
              mono: true,
              required: true,
              // Picked, never pre-filled: the top candidate can be a namesake.
              canned: (vals) => (sugg[vals.kind] || []).slice(0, 8).map((x) => ({ text: x.key, node: x.key, title: x.why })),
              live: (vals) => (vals.key.trim() ? cveIdentityPreview(source, vals.kind, vals.key.trim()) : null),
            },
            {
              key: "note",
              label: "basis (required): what shows this is the package",
              kind: "textarea",
              rows: 3,
              required: true,
              canned: (vals) =>
                cveBasisSuggestions(vals.kind, vals.key.trim(), sugg, urls).map((t) => ({
                  text: t,
                  node: t.length > 60 ? `${t.slice(0, 57)}...` : t,
                  title: t,
                })),
              // Not pre-filled: the chips claim checks nobody has made yet.
              autofill: false,
            },
          ],
        });
        if (!v) return false;
        return apiPost("/cve/v1/identities/decide", {
          source_name: source,
          kind: v.kind,
          key: v.key.trim(),
          decision: "confirm",
          note: v.note.trim(),
        });
      },
      undefined,
      "Confirm a new identity for this package: CVE records naming it then match.",
    );
  }

  // Curator: record that a package has no external identity, or undo it.
  function cveUntrackBtn(source, untracked, after) {
    if (untracked) {
      return decideBtn("track again", "", async () => {
        const ok = await modalConfirm({
          title: "track again",
          message: `Treat ${source} as an upstream package again? With no identity it reads as unmapped.`,
          confirmLabel: "track",
        });
        if (!ok) return false;
        return apiDelete(`/cve/v1/packages/${encodeURIComponent(source)}/untrack`);
      });
    }
    return decideBtn(
      "first party",
      "",
      async () => {
        const v = await modalForm({
          title: `mark ${source} first party`,
          submitLabel: "first party",
          fields: [
            {
              key: "rationale",
              label: "why (required)",
              kind: "textarea",
              rows: 3,
              required: true,
              canned: [
                { text: "first-party Ur Project code; no outside vulnerability records exist", node: "Ur Project code" },
                { text: "no upstream of its own: data, configuration or generated content only", node: "no upstream" },
              ],
            },
          ],
        });
        if (!v) return false;
        return apiPost(`/cve/v1/packages/${encodeURIComponent(source)}/untrack`, { rationale: v.rationale.trim() });
      },
      after,
      FIRST_PARTY_TITLE,
    );
  }

  const FIRST_PARTY_TITLE =
    "First party: ours, or no outside CVE source names it. The gate passes it and CVE matching skips it (coverage untracked); Ur Project advisories cover it. Undo with track again.";

  // The reader's package-level first-party opinion, if any.
  function cveFirstPartyOpinion(opinions) {
    return (opinions || []).find((o) => o.verdict === "FirstParty" && !o.kind) || null;
  }
  function cveFirstPartyRationale(o) {
    return `first party, per the opinion reader (${o.model}, ${Math.round((o.confidence || 0) * 100)}%): ${o.rationale}`;
  }
  // One click: first party, the opinion as the rationale.
  function cveFirstPartyBtn(source, o, after) {
    return decideBtn(
      `first party (${Math.round((o.confidence || 0) * 100)}%)`,
      "ok",
      () => apiPost(`/cve/v1/packages/${encodeURIComponent(source)}/untrack`, { rationale: cveFirstPartyRationale(o) }),
      after,
      `${FIRST_PARTY_TITLE}\nThe reader: ${o.rationale}`,
    );
  }

  function cveIdentityStateBadge(state) {
    const s = String(state || "").toLowerCase();
    return h("span", { class: `cve-idstate cve-idstate-${s}` }, s);
  }

  // A key as every CVE page shows one: monospace, green, linked to its key
  // page. `text` replaces the "kind key" label.
  function cveKeyLink(kind, key, text) {
    const k = String(kind).toLowerCase();
    return h(
      "a",
      { class: "cve-key", href: `#/cve/keys/${encodeURIComponent(k)}/${encodeURIComponent(key)}` },
      text == null ? `${k} ${key}` : text,
    );
  }

  // What one evidence row says under its key: the statement and range.
  function cveEvidenceText(ev) {
    const range = (ev.start ? `${ev.start_incl ? ">=" : ">"} ${ev.start} ` : "") + (ev.end ? `${ev.end_incl ? "<=" : "<"} ${ev.end}` : "");
    const st = String(ev.status).toLowerCase();
    return st === "unknown" && !range ? "listed, no version" : `${st}${range ? ` ${range.trim()}` : ""}`;
  }

  // A record's summary, clamped, with its reference links on a line under
  // it rather than in a column of their own.
  const CVE_REFS_SHOWN = 8;
  function cveSummaryTd(summary, refs) {
    const list = refs || [];
    const link = (r) =>
      safeUrl(r.url)
        ? h("a", { href: safeUrl(r.url), target: "_blank", rel: "noopener", title: String(r.url) }, r.type || "ref")
        : h("span", { class: "muted", title: String(r.url || "") }, r.type || "ref");
    return h(
      "td",
      { class: "muted" },
      h("div", { class: "cell-clamp", title: summary || null }, summary || ""),
      list.length
        ? h(
            "div",
            { class: "cve-refs" },
            list.slice(0, CVE_REFS_SHOWN).map((r, i) => [i ? " " : null, link(r)]),
            list.length > CVE_REFS_SHOWN ? h("span", { class: "muted" }, ` +${list.length - CVE_REFS_SHOWN}`) : null,
          )
        : null,
    );
  }

  // The identities a vulnerability matched through, deduplicated.
  function cveViaKey(i) {
    return `${String(i.kind).toLowerCase()} ${i.key}`;
  }
  function cveViaOf(c) {
    const seen = new Map();
    for (const st of c.statements || []) for (const i of st.identities || []) seen.set(cveViaKey(i), i);
    return [...seen.values()];
  }
  // Per identity, how many of `rows` match through it and how many through
  // it alone (what rejecting it drops from the page).
  function cveViaCounts(rows) {
    const hits = new Map();
    const only = new Map();
    for (const via of rows) {
      for (const i of via) hits.set(cveViaKey(i), (hits.get(cveViaKey(i)) || 0) + 1);
      if (via.length === 1) only.set(cveViaKey(via[0]), (only.get(cveViaKey(via[0])) || 0) + 1);
    }
    return { hits, only, total: rows.length };
  }
  // One row's identities, names only: rejecting one is a decision on the
  // package, made once in its identities table, not once per row.
  function cveViaCell(via) {
    if (!via.length) return h("td", { class: "muted" }, "--");
    return clampTd({ class: "cve-via" }, cveViaList(via));
  }
  function cveViaList(via) {
    return via.map((i) =>
      h(
        "div",
        { class: "cve-via-id" },
        cveKeyLink(i.kind, i.key),
        String(i.state) === "Confirmed" ? null : h("span", { class: "cve-unconfirmed", title: `${String(i.state).toLowerCase()} identity` }, "?"),
      ),
    );
  }

  // A schema-6 group read against the identity matcher: which rows it
  // keeps and through which identity, which it drops, and what it adds.
  async function cveFillV1Shadow(g, cells, note, idSlot) {
    let set;
    try {
      const q = new URLSearchParams({ source_name: g.source_name, versions: g.version });
      set = ((await apiGet(`/cve/v1/identities/preview?${q.toString()}`)) || [])[0] || {};
    } catch (e) {
      cells.forEach(([, td]) => (td.textContent = "--"));
      note.textContent = `identity matcher preview failed: ${(e && e.message) || e}`;
      return;
    }
    const matches = set.matches || [];
    const byId = new Map();
    for (const m of matches) for (const id of [m.vuln_id, ...(m.cve_ids || [])]) byId.set(id, m);
    const counts = cveViaCounts(matches.map((m) => m.via || []));
    const seen = new Set();
    for (const [row, td] of cells) {
      const hit = row.ids.map((id) => byId.get(id)).find(Boolean);
      clear(td);
      if (!hit) {
        td.appendChild(h("span", { class: "muted", title: "no identity of the package names this record" }, "dropped"));
        continue;
      }
      seen.add(hit.vuln_id);
      td.classList.add("cve-via");
      td.appendChild(h("div", { class: "cell-clamp" }, cveV2TierBadge(hit.tier), cveViaList(hit.via || [])));
    }
    const added = matches.filter((m) => !seen.has(m.vuln_id)).map((m) => m.vuln_id);
    const kept = seen.size;
    clear(note);
    if (set.coverage === "Unmapped") {
      note.textContent =
        "identity matcher: no identity ties this package to vulnerability records, so it drops every row below; add one in identities.";
    } else {
      note.append(
        `identity matcher: keeps ${kept} of ${cells.length} rows, drops ${cells.length - kept} matched by package name only`,
        ...(added.length ? [`; adds ${added.length} the name match misses: `, h("span", null, cveIdLinks(added, { source: g.source_name }))] : []),
        ". Reject an identity to drop what matches only through it.",
      );
    }
    clear(idSlot);
    idSlot.appendChild(renderCveIdentities(g.source_name, set.coverage, g.identities || [], counts));
  }

  // A package's identities with their state and basis; derived and proposed
  // rows carry confirm / reject, a confirmed one reject. With `counts` (the
  // vulnerabilities on a group page) each says how many match through it,
  // and its reject how many would drop.
  function renderCveIdentities(source, coverage, identities, counts) {
    const rows = identities.map((i) => {
      const k = cveViaKey(i);
      const drops = counts ? counts.only.get(k) || 0 : 0;
      const hint = counts
        ? `${counts.hits.get(k) || 0} of ${counts.total} vulnerabilities on this page match through ${k}; ` +
          `rejecting it drops ${drops}, the rest match through another identity too.`
        : undefined;
      return h(
        "tr",
        null,
        h(
          "td",
          { class: "actions" },
          i.state !== "Confirmed" ? cveIdentityDecideBtn(source, i.kind, i.key, "confirm") : null,
          i.state !== "Rejected" ? cveIdentityDecideBtn(source, i.kind, i.key, "reject", drops ? `reject (-${drops})` : "reject", hint) : null,
        ),
        h("td", { class: "mono" }, String(i.kind).toLowerCase()),
        clampTd(null, cveKeyLink(i.kind, i.key, i.key)),
        h("td", null, cveIdentityStateBadge(i.state)),
        counts ? h("td", { class: "mono" }, String(counts.hits.get(k) || 0)) : null,
        clampTd({ class: "muted" }, i.basis),
        h("td", { class: "muted" }, i.set_by),
      );
    });
    const section = identities.length
      ? licenseSection(
          "identities",
          identities.length,
          ["", "kind", "key", "state", counts ? "matches here" : null, "basis", "by"].filter((x) => x !== null),
          rows,
        )
      : h("div", { class: "license-section" }, h("h3", null, "identities (0)"));
    section.appendChild(
      h(
        "p",
        { class: "note" },
        "coverage ",
        cveCoverageBadge(coverage),
        "  ",
        cveMapIdentityBtn(source),
        " ",
        cveUntrackBtn(source, coverage === "Untracked"),
      ),
    );
    return section;
  }

  // One page of an identity list, with a "more" button that appends the
  // next page in place.
  function cvePagedTable(title, firstPath, rowsOf, headers) {
    const wrap = h("div", { class: "license-section" });
    const head = h("h3", null, title);
    const tbody = h("tbody");
    const more = h("div", { class: "actions" });
    let count = 0;
    wrap.appendChild(head);
    wrap.appendChild(h("table", { class: "license-patterns" }, h("thead", null, h("tr", null, headers.map((x) => h("th", null, x)))), tbody));
    wrap.appendChild(more);
    const load = async (path) => {
      clear(more);
      const page = (await apiGet(path)) || {};
      const rows = rowsOf(page);
      rows.forEach((r) => tbody.appendChild(r));
      count += rows.length;
      head.textContent = `${title} (${count}${page.next_cursor ? "+" : ""})`;
      if (!count) tbody.appendChild(h("tr", null, h("td", { class: "empty", colspan: String(headers.length) }, "none")));
      if (page.next_cursor) {
        const sep = firstPath.includes("?") ? "&" : "?";
        more.appendChild(
          h(
            "button",
            {
              class: "act",
              onclick: async (ev) => {
                ev.currentTarget.disabled = true;
                try {
                  await load(`${firstPath}${sep}cursor=${encodeURIComponent(page.next_cursor)}`);
                } catch (e) {
                  more.appendChild(renderError(e));
                }
              },
            },
            "more",
          ),
        );
      }
    };
    filterEachTable(wrap);
    return { wrap, load: () => load(firstPath) };
  }

  const CVE_QUEUE_PAGE = 100;

  // #/cve/packages/<source>: one package's coverage, identities and groups.
  // Works for a package never scanned too, so an identity can be set up
  // before its first gate.
  async function viewCvePackage(source) {
    const root = h("section", { class: "cve-page" });
    root.appendChild(h("p", null, h("a", { href: "#/cve/identities" }, "<- CVE identities")));
    root.appendChild(h("h1", null, `CVE: ${source}`));
    const p = (await apiGet(`/cve/v1/packages/${encodeURIComponent(source)}`)) || {};
    root.appendChild(h("div", { class: "license-corpus" }, cveIdentityDecisionPanel(source)));
    root.appendChild(h("div", { class: "license-corpus" }, renderCveIdentities(source, p.coverage, p.identities || [], null)));
    if ((p.rulings || []).length) root.appendChild(h("div", { class: "license-corpus" }, renderCveRulings(source, p.rulings)));
    const groups = p.groups || [];
    const rows = groups.map((g) =>
      h(
        "tr",
        null,
        h("td", { class: "mono" }, h("a", { href: `#/cve/groups/${encodeURIComponent(g.id)}` }, g.version)),
        h("td", null, cveStatusBadge(g.status)),
        h("td", { class: "mono" }, String((g.cve_ids || []).length)),
        h("td", null, cveSevBadge(g.max_severity)),
        h("td", { class: "muted" }, g.scanned_at || ""),
      ),
    );
    root.appendChild(
      h(
        "div",
        { class: "license-corpus" },
        groups.length
          ? licenseSection("groups", groups.length, ["version", "status", "cves", "severity", "scanned"], rows)
          : h("div", { class: "license-section" }, h("h3", null, "groups (0)"), h("p", { class: "note" }, "not scanned yet")),
      ),
    );
    return root;
  }

  // #/cve/keys/<kind>/<key>: the packages holding one key, in any state,
  // and the records carrying it with what each says under it.
  async function viewCveKey(kind, key) {
    const k = String(kind).toLowerCase();
    const root = h("section", { class: "cve-page" });
    root.appendChild(h("p", null, h("a", { href: "#/cve/identities" }, "<- CVE identities")));
    root.appendChild(h("h1", null, "CVE key ", h("span", { class: "cve-key" }, `${k} ${key}`)));
    const elsewhere = cveReviewLinks(k, key);
    if (elsewhere.length) root.appendChild(h("p", { class: "note" }, "elsewhere: ", elsewhere.map((a, i) => [i ? ", " : null, a])));
    const d = (await apiGet(`/cve/v1/identities/key?${new URLSearchParams({ kind: k, key }).toString()}`)) || {};
    const holders = d.holders || [];
    const hrows = holders.map((i) =>
      h(
        "tr",
        null,
        h(
          "td",
          { class: "actions" },
          i.state !== "Confirmed" ? cveIdentityDecideBtn(i.source_name, i.kind, i.key, "confirm") : null,
          i.state !== "Rejected" ? cveIdentityDecideBtn(i.source_name, i.kind, i.key, "reject") : null,
        ),
        h("td", { class: "mono" }, h("a", { href: `#/cve/packages/${encodeURIComponent(i.source_name)}` }, i.source_name)),
        h("td", null, cveIdentityStateBadge(i.state)),
        h("td", null, cveCoverageBadge(i.coverage)),
        clampTd({ class: "muted" }, i.basis),
        h("td", { class: "muted" }, i.set_by),
      ),
    );
    root.appendChild(
      h(
        "div",
        { class: "license-corpus" },
        holders.length
          ? licenseSection("held by", holders.length, ["", "package", "state", "coverage", "basis", "by"], hrows)
          : h("div", { class: "license-section" }, h("h3", null, "held by (0)"), h("p", { class: "note" }, "no package holds this key; add it from a package page")),
      ),
    );
    const vulns = d.vulns || [];
    const vrows = vulns.map((v) =>
      h(
        "tr",
        null,
        h("td", { class: "mono", title: (v.aliases || []).length ? `also ${v.aliases.join(", ")}` : null }, cveIdLink(v.vuln_id)),
        h("td", { class: "mono" }, cveCvss(v.cvss_score)),
        clampTd({ class: "muted" }, (v.evidence || []).map((ev) => `${ev.source}: ${cveEvidenceText(ev)}`).join("; ")),
        h("td", { class: "mono" }, (v.published || "").slice(0, 10) || "--"),
        clampTd({ class: "muted" }, v.summary || ""),
      ),
    );
    const n = d.records || 0;
    const recs = h(
      "div",
      { class: "license-corpus" },
      vulns.length
        ? licenseSection("records", n, ["record", "cvss", "says", "published", "summary"], vrows)
        : h("div", { class: "license-section" }, h("h3", null, "records (0)"), h("p", { class: "note" }, "no indexed record carries this key")),
    );
    if (n > vulns.length) recs.appendChild(h("p", { class: "muted" }, `newest ${vulns.length} of ${n} shown`));
    root.appendChild(recs);
    return root;
  }

  // Derived osv / repo rows no other package holds: keys that can only name
  // their package, confirmed as one decision on the count shown.
  // The pending row to decide first: one the reader called the same project
  // (most confident first), then unjudged, unsure, and different last; a
  // distro row last of all, since it cannot satisfy the gate.
  function cveGateBest(e) {
    const op = new Map((e.opinions || []).filter((o) => o.kind).map((o) => [`${String(o.kind).toLowerCase()}|${o.key}`, o]));
    const rank = (o) => (!o ? 1 : o.verdict === "SameProject" ? 0 : o.verdict === "Different" ? 3 : 2);
    const rows = (e.pending || [])
      .filter((i) => !i.decided)
      .map((i) => ({ i, o: op.get(`${String(i.kind).toLowerCase()}|${i.key}`) || null }));
    rows.sort(
      (a, b) =>
        (String(a.i.kind).toLowerCase() === "distro") - (String(b.i.kind).toLowerCase() === "distro") ||
        rank(a.o) - rank(b.o) ||
        ((b.o && b.o.confidence) || 0) - ((a.o && a.o.confidence) || 0) ||
        a.i.key.localeCompare(b.i.key),
    );
    return rows;
  }

  function cveOpinionNote(o) {
    if (!o || o.verdict === "Unsure") return null;
    return `reader (${o.model}, ${Math.round((o.confidence || 0) * 100)}%): ${o.rationale}`;
  }

  // Package names the designer gate refuses for their CVE group, from the
  // pending proposals' gate preview; empty when designer cannot be read.
  async function cveGateRefusedNames() {
    const out = new Map();
    try {
      const r = await apiGet("/designer/v1/proposal-gates");
      for (const g of (r && r.gates) || []) {
        if (g.field !== "cve_groups") continue;
        const m = /'([^']+)'/.exec(String(g.reason || ""));
        const name = (m && m[1]) || g.target_name;
        if (name) out.set(name, /no decided CVE identity/.test(String(g.reason || "")) ? "identity" : "review");
      }
    } catch (_e) {
      // Unknown reads as not refused: the queue still works by name.
    }
    return out;
  }

  // #/cve/identities, first: every package the identity gate would refuse,
  // one row each, decided in place.
  const CVE_GATE_SHOWN = 100;
  // Survive the re-render a decision in an expanded panel triggers.
  const cveGateOpen = new Set();
  let cveGateFilter = "";
  function cveGateQueue() {
    const sec = h("div", { class: "license-section" }, h("h3", null, "gate queue"), renderLoading());
    (async () => {
      let all;
      let refused;
      try {
        [all, refused] = await Promise.all([apiGet("/cve/v1/identities/gate"), cveGateRefusedNames()]);
      } catch (e) {
        clear(sec);
        sec.appendChild(renderError(e));
        return;
      }
      all = all || [];
      clear(sec);
      if (!all.length) {
        sec.appendChild(h("h3", null, "gate queue (0)"));
        sec.appendChild(h("p", { class: "note" }, "none: every scanned package is mapped or untracked."));
        return;
      }
      all.sort(
        (a, b) =>
          refused.has(b.source_name) - refused.has(a.source_name) ||
          (b.needs_review || 0) - (a.needs_review || 0) ||
          a.source_name.localeCompare(b.source_name),
      );
      const head = h("h3");
      const stats = h("p", { class: "note" });
      const filter = h("input", { type: "search", class: "facet-q", placeholder: "package name", value: cveGateFilter });
      const body = h("tbody");
      const more = h("p", { class: "actions" });
      let shown = CVE_GATE_SHOWN;
      const open = cveGateOpen;
      sec.append(
        head,
        stats,
        h("div", { class: "activity-filters" }, h("div", { class: "facet-group" }, h("span", { class: "facet-label" }, "q:"), filter)),
        h(
          "table",
          { class: "cve-review" },
          h("thead", null, h("tr", null, ["", "package", "coverage", "group", "decide first", "opinion"].map((c) => h("th", null, c)))),
          body,
        ),
        more,
      );

      const paintRow = (e, tr, detail) => {
        clear(tr);
        tr.classList.toggle("cve-review-done", !!e.done);
        const acts = h("td", { class: "actions" });
        tr.appendChild(acts);
        const name = h("a", { href: `#/cve/packages/${encodeURIComponent(e.source_name)}` }, e.source_name);
        const flag = refused.get(e.source_name);
        tr.appendChild(
          h(
            "td",
            { class: "mono" },
            name,
            flag
              ? h("span", { class: "cve-gate-refused", title: flag === "identity" ? "a pending proposal is refused for this" : "a pending proposal is refused on its CVE group" }, " refused")
              : null,
          ),
        );
        tr.appendChild(h("td", null, e.done ? h("span", { class: "muted" }, e.done) : cveCoverageBadge(e.coverage)));
        tr.appendChild(
          h(
            "td",
            { class: "mono" },
            h("a", { href: `#/cve/groups/${encodeURIComponent(e.group_id)}` }, e.version),
            e.needs_review ? h("span", { class: "muted" }, ` ${e.needs_review} to review`) : null,
          ),
        );
        const after = (what) => () => {
          e.done = what;
          paint();
        };
        const fp = e.done ? null : cveFirstPartyOpinion(e.opinions);
        const best = e.done || fp ? [] : cveGateBest(e);
        const top = best[0];
        if (fp) {
          tr.appendChild(h("td", null, "first party"));
          tr.appendChild(cveOpinionCell(fp));
        } else if (top) {
          const k = String(top.i.kind).toLowerCase();
          tr.appendChild(
            clampTd(
              { title: `${k} ${top.i.key}${top.i.basis ? `\n${top.i.basis}` : ""}` },
              cveKeyLink(k, top.i.key),
              best.length > 1 ? h("span", { class: "muted" }, `  +${best.length - 1}`) : null,
            ),
          );
          tr.appendChild(cveOpinionCell(top.o));
        } else {
          tr.appendChild(h("td", { class: "muted" }, e.done ? "" : "no pending row: expand for candidates"));
          tr.appendChild(h("td", { class: "muted" }, "--"));
        }
        if (fp) acts.appendChild(cveFirstPartyBtn(e.source_name, fp, after("first party")));
        if (!e.done && !fp) {
          if (top) {
            const note = cveOpinionNote(top.o);
            const k = String(top.i.kind).toLowerCase();
            acts.appendChild(
              cveIdentityDecideBtn(e.source_name, k, top.i.key, "confirm", null, null, {
                note: top.o && top.o.verdict === "SameProject" ? note : null,
                after: k === "distro" ? () => { top.i.decided = true; paint(); } : after("mapped"),
              }),
            );
            acts.appendChild(
              cveIdentityDecideBtn(e.source_name, k, top.i.key, "reject", null, null, {
                note: top.o && top.o.verdict === "Different" ? note : null,
                after: () => {
                  top.i.decided = true;
                  paint();
                },
              }),
            );
          }
          acts.appendChild(cveUntrackBtn(e.source_name, false, after("untracked")));
        }
        acts.appendChild(
          h(
            "button",
            {
              class: "act",
              onclick: () => {
                if (open.has(e.source_name)) open.delete(e.source_name);
                else open.add(e.source_name);
                paint();
              },
            },
            open.has(e.source_name) ? "less" : "all candidates",
          ),
        );
        clear(detail);
        if (open.has(e.source_name)) {
          detail.appendChild(h("td", { colspan: "6" }, cveIdentityDecisionPanel(e.source_name)));
        }
      };

      const paint = () => {
        const q = String(filter.value || "").trim().toLowerCase();
        const list = q ? all.filter((e) => e.source_name.toLowerCase().includes(q)) : all;
        const left = all.filter((e) => !e.done);
        head.textContent = `gate queue (${left.length})`;
        clear(stats);
        stats.append(
          `${left.length} package${left.length === 1 ? "" : "s"} the promotion gate would refuse at their next version`,
          refused.size ? `; ${all.filter((e) => !e.done && refused.has(e.source_name)).length} with a pending proposal refused now, listed first` : "",
          ". Confirm needs an identity other than a Red Hat name; a reader's opinion fills the note.",
        );
        clear(body);
        for (const e of list.slice(0, shown)) {
          const tr = h("tr");
          const detail = h("tr", { class: "cve-gate-detail" });
          paintRow(e, tr, detail);
          body.append(tr, detail);
        }
        clear(more);
        if (list.length > shown) {
          more.appendChild(
            h(
              "button",
              {
                class: "act",
                onclick: () => {
                  shown += CVE_GATE_SHOWN;
                  paint();
                },
              },
              `show ${Math.min(CVE_GATE_SHOWN, list.length - shown)} more of ${list.length - shown}`,
            ),
          );
        }
      };
      filter.addEventListener("input", () => {
        cveGateFilter = filter.value;
        shown = CVE_GATE_SHOWN;
        paint();
      });
      paint();
    })();
    return sec;
  }

  // A bulk list worked fifty rows at a time: each row is decided alone, and
  // the page button decides the page's undecided rows. `opts.acts(r, done)`
  // gives a row's buttons (`done(what)` marks it); `opts.page` is
  // {label, run(rows)}, where `run` decides them all or returns false.
  const CVE_BULK_PAGE = 50;
  function cveBulkPages(rows, headers, cellsOf, opts) {
    const wrap = h("div");
    let page = 0;
    let visible = rows;
    const text = new Map();
    const textOf = (r) => {
      if (!text.has(r)) text.set(r, rowMatchText(h("tr", null, cellsOf(r))));
      return text.get(r);
    };
    const paint = () => {
      clear(wrap);
      const pages = Math.max(1, Math.ceil(visible.length / CVE_BULK_PAGE));
      page = Math.min(page, pages - 1);
      const on = visible.slice(page * CVE_BULK_PAGE, (page + 1) * CVE_BULK_PAGE);
      const open = on.filter((r) => !r.done);
      const go = (to, label) => h("button", { class: "act", disabled: to < 0 || to >= pages, onclick: () => { page = to; paint(); } }, label);
      const pageBtn = decideBtn(`${opts.page.label} (${open.length})`, "ok", () => opts.page.run(open), paint, opts.page.title);
      if (!open.length) pageBtn.disabled = true;
      wrap.appendChild(h("p", { class: "actions" }, pageBtn, pages > 1 ? [" ", go(page - 1, "<"), ` page ${page + 1} of ${pages} `, go(page + 1, ">")] : null));
      const body = on.map((r) => {
        const done = (what) => () => {
          r.done = what;
          paint();
        };
        const acts = h("td", { class: "actions" }, r.done ? h("span", { class: "muted" }, r.done) : opts.acts(r, done));
        return h("tr", { class: r.done ? "cve-review-done" : null }, acts, cellsOf(r));
      });
      wrap.appendChild(
        h("table", { class: "license-patterns" }, h("thead", null, h("tr", null, ["", ...headers].map((x) => h("th", null, x)))), h("tbody", null, body)),
      );
    };
    const panel = facetBar(opts.groups || [], {
      placeholder: opts.placeholder || "package, key",
      run: (q) => {
        visible = q ? rows.filter((r) => textOf(r).includes(q)) : rows;
        page = 0;
        paint();
        return [visible.length, rows.length];
      },
    });
    return h("div", null, panel, wrap);
  }

  // Confirm or reject per row, and "confirm this page" with one note.
  function cveIdentityBulkOpts(noteOf, pageNote) {
    return {
      acts: (r, done) => [
        cveIdentityDecideBtn(r.source_name, r.kind, r.key, "confirm", null, null, { note: noteOf(r), after: done("confirmed") }),
        cveIdentityDecideBtn(r.source_name, r.kind, r.key, "reject", null, null, { after: done("rejected") }),
      ],
      page: {
        label: "confirm this page",
        title: "Confirm every undecided row on this page, one decision per row with the same note.",
        run: async (open) => {
          const v = await modalForm({
            title: `confirm ${open.length} identities on this page`,
            submitLabel: `confirm ${open.length}`,
            fields: [{ key: "note", label: "note (required)", kind: "textarea", rows: 2, required: true, canned: [{ text: pageNote, node: "this list" }], autofill: true }],
          });
          if (!v) return false;
          for (const r of open) {
            await apiPost("/cve/v1/identities/decide", { source_name: r.source_name, kind: String(r.kind).toLowerCase(), key: r.key, decision: "confirm", note: v.note.trim() });
            r.done = "confirmed";
          }
        },
      },
    };
  }

  // Gate-queue packages the reader judged first party at a chosen
  // confidence, marked so a row or a page at a time.
  function cveFirstPartyOpinions() {
    const sec = h("div", { class: "license-section" });
    let min = "0.9";
    const load = async () => {
      clear(sec);
      sec.append(h("h3", null, "first-party opinions"), renderLoading());
      let rows;
      try {
        rows = ((await apiGet("/cve/v1/identities/gate")) || [])
          .map((e) => ({ source_name: e.source_name, opinion: cveFirstPartyOpinion(e.opinions) }))
          .filter((r) => r.opinion && (r.opinion.confidence || 0) >= Number(min));
      } catch (e) {
        clear(sec);
        sec.appendChild(renderError(e));
        return;
      }
      clear(sec);
      sec.appendChild(h("h3", null, `first-party opinions (${rows.length})`));
      const groups = [opinionGroup(min, (m) => {
        min = m;
        load();
      })];
      if (!rows.length) {
        sec.appendChild(facetBar(groups));
        return;
      }
      sec.appendChild(
        cveBulkPages(
          rows,
          ["package", "opinion"],
          (r) => [
            h("td", { class: "mono" }, h("a", { href: `#/cve/packages/${encodeURIComponent(r.source_name)}` }, r.source_name)),
            cveOpinionCell(r.opinion),
          ],
          {
            groups,
            acts: (r, done) => [cveFirstPartyBtn(r.source_name, r.opinion, done("first party"))],
            page: {
              label: "first party, this page",
              title: "Mark every undecided package on this page first party, each with its opinion as the rationale.",
              run: async (open) => {
                const ok = await modalConfirm({
                  title: `mark ${open.length} packages first party`,
                  message: h(
                    "div",
                    null,
                    h("p", { class: "modal-msg" }, "First party drops each package from CVE matching, so the gate passes it. Each takes its opinion as the rationale:"),
                    h("ul", null, open.map((r) => h("li", { class: "mono" }, `${r.source_name} (${Math.round((r.opinion.confidence || 0) * 100)}%)`))),
                  ),
                  confirmLabel: "first party",
                });
                if (!ok) return false;
                for (const r of open) {
                  await apiPost(`/cve/v1/packages/${encodeURIComponent(r.source_name)}/untrack`, { rationale: cveFirstPartyRationale(r.opinion) });
                  r.done = "first party";
                }
              },
            },
          },
        ),
      );
    };
    load();
    return sec;
  }

  // Pending rows the reader judged the same project at a chosen
  // confidence, held by no other package, decided a page at a time.
  const OPINION_MINS = ["0.95", "0.9", "0.8"];

  function opinionGroup(min, pick) {
    return {
      label: "opinion",
      chips: OPINION_MINS.map((m) => ({ text: `>= ${Math.round(Number(m) * 100)}%`, active: m === min, onclick: () => pick(m) })),
    };
  }
  function cveOpinionBacked() {
    const sec = h("div", { class: "license-section" });
    let min = "0.9";
    const load = async () => {
      clear(sec);
      sec.append(h("h3", null, "opinion-backed keys"), renderLoading());
      let rows;
      try {
        rows = (await apiGet(`/cve/v1/identities/backed?min=${encodeURIComponent(min)}`)) || [];
      } catch (e) {
        clear(sec);
        sec.appendChild(renderError(e));
        return;
      }
      clear(sec);
      sec.appendChild(h("h3", null, `opinion-backed keys (${rows.length})`));
      const groups = [opinionGroup(min, (m) => {
        min = m;
        load();
      })];
      if (!rows.length) {
        sec.appendChild(facetBar(groups));
        return;
      }
      const pct = Math.round(Number(min) * 100);
      sec.appendChild(
        cveBulkPages(
          rows,
          ["package", "kind", "key", "state", "opinion"],
          (r) => [
            h("td", { class: "mono" }, h("a", { href: `#/cve/packages/${encodeURIComponent(r.source_name)}` }, r.source_name)),
            h("td", { class: "mono" }, String(r.kind).toLowerCase()),
            clampTd(null, cveKeyLink(r.kind, r.key, r.key)),
            h("td", { class: "muted" }, String(r.state).toLowerCase()),
            cveOpinionCell(r.opinion),
          ],
          { ...cveIdentityBulkOpts((r) => cveOpinionNote(r.opinion), `the opinion reader judged each the same project at ${pct}% or more; rationales read`), groups },
        ),
      );
    };
    load();
    return sec;
  }

  function cveExactKeys() {
    const sec = h("div", { class: "license-section" }, h("h3", null, "exact keys"), renderLoading());
    (async () => {
      let rows;
      try {
        rows = (await apiGet("/cve/v1/identities/exact")) || [];
      } catch (e) {
        clear(sec);
        sec.appendChild(renderError(e));
        return;
      }
      clear(sec);
      sec.appendChild(h("h3", null, `exact keys (${rows.length})`));
      if (!rows.length) {
        sec.appendChild(h("p", { class: "note" }, "none: every derived registry or repository key is decided or shared."));
        return;
      }
      const exact = "exact key: the recipe's own registry package or source repository, held by no other package";
      sec.appendChild(
        h(
          "details",
          null,
          h("summary", null, `review the ${rows.length} rows, fifty to a page`),
          cveBulkPages(
            rows,
            ["package", "kind", "key", "basis"],
            (i) => [
              h("td", { class: "mono" }, h("a", { href: `#/cve/packages/${encodeURIComponent(i.source_name)}` }, i.source_name)),
              h("td", { class: "mono" }, String(i.kind).toLowerCase()),
              clampTd(null, cveKeyLink(i.kind, i.key, i.key)),
              clampTd({ class: "muted" }, i.basis),
            ],
            cveIdentityBulkOpts(() => exact, exact),
          ),
        ),
      );
    })();
    return sec;
  }

  // Package names containing what was typed, each opening its package view;
  // the typed name itself always opens, for a package not scanned yet.
  function cvePackageFilter() {
    const out = h("div", { class: "cve-key-hits" });
    let seq = 0;
    let timer;
    const input = h("input", {
      type: "text",
      class: "mono",
      placeholder: "package name",
      oninput: () => {
        clearTimeout(timer);
        const term = input.value.trim();
        const mine = ++seq;
        timer = setTimeout(async () => {
          let found = [];
          if (term.length >= 3) {
            try {
              found = (await apiGet(`/cve/v1/packages?${new URLSearchParams({ q: term, limit: "25" }).toString()}`)) || [];
            } catch (e) {
              if (mine !== seq) return;
              clear(out);
              out.appendChild(renderError(e));
              return;
            }
          }
          if (mine !== seq) return;
          clear(out);
          if (!term) return;
          const link = (name, coverage) =>
            h(
              "div",
              null,
              h("a", { class: "mono", href: `#/cve/packages/${encodeURIComponent(name)}` }, name),
              " ",
              coverage ? cveCoverageBadge(coverage) : h("span", { class: "muted" }, "not scanned"),
            );
          found.forEach((r) => out.appendChild(link(r.source_name, r.coverage)));
          if (!found.some((r) => r.source_name === term)) out.appendChild(link(term, null));
        }, 250);
      },
      onkeydown: (ev) => {
        if (ev.key === "Enter" && input.value.trim()) location.hash = `#/cve/packages/${encodeURIComponent(input.value.trim())}`;
      },
    });
    return h(
      "div",
      { class: "license-section" },
      h("h3", null, "find a package"),
      input,
      out,
    );
  }

  // #/cve/identities: the curation queue. Unmapped packages first (they
  // have no CVE data at all), then proposed rows (weak guesses that match
  // nothing until confirmed), then derived rows (matching, unconfirmed).
  async function viewCveIdentities() {
    const root = h("section", { class: "cve-page" });
    root.appendChild(h("h1", null, "CVE"));
    root.appendChild(cveTabs("identities"));
    const idRow = (i) =>
      h(
        "tr",
        null,
        h(
          "td",
          { class: "actions" },
          i.state !== "Confirmed" ? cveIdentityDecideBtn(i.source_name, i.kind, i.key, "confirm") : null,
          i.state !== "Rejected" ? cveIdentityDecideBtn(i.source_name, i.kind, i.key, "reject") : null,
        ),
        h("td", { class: "mono" }, h("a", { href: `#/cve/packages/${encodeURIComponent(i.source_name)}` }, i.source_name)),
        h("td", { class: "mono" }, String(i.kind).toLowerCase()),
        clampTd(null, cveKeyLink(i.kind, i.key, i.key)),
        clampTd({ class: "muted" }, i.basis),
        h("td", { class: "muted" }, i.set_by),
      );
    root.appendChild(h("div", { class: "license-corpus" }, cvePackageFilter()));
    root.appendChild(h("div", { class: "license-corpus" }, cveGateQueue()));
    root.appendChild(h("div", { class: "license-corpus" }, cveExactKeys()));
    root.appendChild(h("div", { class: "license-corpus" }, cveFirstPartyOpinions()));
    root.appendChild(h("div", { class: "license-corpus" }, cveOpinionBacked()));
    const idHeaders = ["", "package", "kind", "key", "basis", "by"];
    const sections = [
      cvePagedTable(
        "unmapped packages",
        `/cve/v1/identities?queue=unmapped&limit=${CVE_QUEUE_PAGE}`,
        (page) =>
          (page.packages || []).map((name) =>
            h(
              "tr",
              null,
              h("td", { class: "actions" }, cveMapIdentityBtn(name), " ", cveUntrackBtn(name, false)),
              h("td", { class: "mono" }, h("a", { href: `#/cve/packages/${encodeURIComponent(name)}` }, name)),
            ),
          ),
        ["", "package"],
      ),
      cvePagedTable(
        "proposed (not matching)",
        `/cve/v1/identities?state=proposed&limit=${CVE_QUEUE_PAGE}`,
        (page) => (page.identities || []).map(idRow),
        idHeaders,
      ),
      cvePagedTable(
        "derived (matching, unconfirmed)",
        `/cve/v1/identities?state=derived&limit=${CVE_QUEUE_PAGE}`,
        (page) => (page.identities || []).map(idRow),
        idHeaders,
      ),      cvePagedTable(
        "confirmed (matching; the basis is the curator's note)",
        `/cve/v1/identities?state=confirmed&limit=${CVE_QUEUE_PAGE}`,
        (page) => (page.identities || []).map(idRow),
        idHeaders,
      ),
      cvePagedTable(
        "rejected (never matches, never re-proposed)",
        `/cve/v1/identities?state=rejected&limit=${CVE_QUEUE_PAGE}`,
        (page) => (page.identities || []).map(idRow),
        idHeaders,
      ),
    ];
    for (const s of sections) {
      const slot = h("div", { class: "license-corpus" }, s.wrap);
      root.appendChild(slot);
      try {
        await s.load();
      } catch (e) {
        clear(slot);
        slot.appendChild(renderError(e));
      }
    }
    return root;
  }

  // #/cve/review: proposed identities of packages with open CVE groups, each
  // with the evidence to judge it. Ranked by how many open-group CVEs the
  // identity would add to what the package's current identities match;
  // expanding a row loads the records it pulls in and every name each one
  // uses for the software, so a wrong product is visible before deciding.
  const CVE_REVIEW_OPEN = ["NeedsReview", "AcceptedRisk", "Waived"];
  const CVE_REVIEW_SHOWN = 25;
  // Canned notes per decision; a note naming a kind only fits identities of that kind.
  const CVE_REVIEW_NOTES = {
    confirm: [
      ["the records' affected block names this project; checked against upstream", (k) => k !== "distro"],
      ["same project; the CNA spells it differently", (k) => k === "cna"],
      ["Red Hat ships this upstream under its own package name", (k) => k === "distro"],
    ],
    reject: [
      ["names a different product of the same name", () => true],
      ["bundled copy of another project -- out of scope", () => true],
      ["another package owns this key (monorepo / shared tarball)", () => true],
      ["a distribution or vendor product, not the upstream", (k) => k !== "distro"],
      ["Red Hat's package bundles more than this upstream", (k) => k === "distro"],
      ["matches nothing open and is too broad to keep", () => true],
    ],
  };

  function cveReviewNotes(decision, kind) {
    return CVE_REVIEW_NOTES[decision].filter(([, fits]) => fits(kind)).map(([text]) => text);
  }

  async function cveReviewPool(items, width, fn) {
    let next = 0;
    const worker = async () => {
      while (next < items.length) {
        const i = next++;
        await fn(items[i], i);
      }
    };
    await Promise.all(Array.from({ length: Math.min(width, items.length) }, worker));
  }

  async function cveReviewPreview(source, kind, key) {
    const q = new URLSearchParams({ source_name: source, kind: String(kind).toLowerCase(), key });
    const rows = (await apiGet(`/cve/v1/identities/preview?${q.toString()}`)) || [];
    const byVersion = new Map();
    for (const r of rows) {
      const ids = new Set();
      for (const m of r.matches || []) {
        ids.add(m.vuln_id);
        for (const c of m.cve_ids || []) ids.add(c);
      }
      byVersion.set(r.version, { ids, row: r });
    }
    return byVersion;
  }

  // Where to look a key up outside this page.
  function cveReviewLinks(kind, key) {
    const k = String(kind).toLowerCase();
    const a = (href, label) => h("a", { href: safeUrl(href), target: "_blank", rel: "noopener" }, label);
    const out = [];
    if (k === "repo") out.push(a(`https://${key}`, "repository"));
    if (k === "cpe") {
      out.push(a(`https://nvd.nist.gov/products/cpe/search/results?namingFormat=2.3&keyword=${encodeURIComponent(key)}`, "NVD CPE dictionary"));
    }
    if (k === "cna") {
      const product = key.split("/").slice(1).join("/");
      out.push(a(`https://www.cve.org/CVERecord/SearchResults?query=${encodeURIComponent(product)}`, "cve.org search"));
    }
    if (k === "distro") {
      const name = key.split("/").slice(1).join("/");
      out.push(a(`https://src.fedoraproject.org/rpms/${encodeURIComponent(name)}`, "Fedora package (RHEL's source)"));
    }
    if (k === "osv") out.push(a(`https://osv.dev/list?q=${encodeURIComponent(key.split("/").slice(1).join("/"))}`, "osv.dev"));
    return out;
  }

  // A key as words: what the other side calls our package.
  function cveReviewName(kind, key) {
    const k = String(kind).toLowerCase();
    const [head, ...rest] = key.split("/");
    const tail = rest.join("/");
    if (k === "distro") return `Red Hat package ${tail}`;
    if (k === "cna") return `CVE records: vendor ${head}, product ${tail}`;
    if (k === "cpe") return `NVD name ${key}`;
    if (k === "repo") return `repository ${key}`;
    if (k === "osv") return `${head} package ${tail}`;
    return `${k} ${key}`;
  }

  // The same as a node: the words, then the key itself as a key link.
  function cveReviewNameNode(kind, key) {
    const k = String(kind).toLowerCase();
    const words = { distro: "Red Hat package", cna: "CVE records name", cpe: "NVD name", repo: "repository", osv: "package" }[k] || k;
    return h("span", null, `${words} `, cveKeyLink(k, key, key));
  }

  const CVE_REVIEW_TIER_RANK = { Confirmed: 3, Conflicting: 2, Unversioned: 1 };

  // The records a name matches at every scanned version, split into the
  // ones it adds and the ones the package's current names match already.
  function cveReviewSplit(it, has) {
    const byVuln = new Map();
    for (const [ver, { row }] of it.preview) {
      const known = has.get(ver) || new Set();
      for (const m of row.matches || []) {
        const e = byVuln.get(m.vuln_id) || { id: m.vuln_id, tiers: new Map(), adds: false };
        e.tiers.set(ver, m.tier);
        if (![m.vuln_id, ...(m.cve_ids || [])].some((c) => known.has(c))) e.adds = true;
        byVuln.set(m.vuln_id, e);
      }
    }
    for (const e of byVuln.values()) {
      e.tier = [...e.tiers.values()].sort((a, b) => (CVE_REVIEW_TIER_RANK[b] || 0) - (CVE_REVIEW_TIER_RANK[a] || 0))[0];
    }
    const all = [...byVuln.values()].sort((a, b) => b.id.localeCompare(a.id));
    return { adds: all.filter((e) => e.adds), has: all.filter((e) => !e.adds) };
  }

  function cveReviewImpact(source, adds, has) {
    if (!adds.length && !has.length) return "matches no CVE yet";
    if (!adds.length) return `accepting adds nothing new to Sandcastle package ${source} (it matches ${has.length} CVE${has.length === 1 ? "" : "s"} ${source} already has)`;
    const n = (t) => adds.filter((e) => e.tier === t).length;
    const parts = [];
    if (n("Confirmed")) parts.push(`${n("Confirmed")} affect a version we ship`);
    if (n("Conflicting")) parts.push(`${n("Conflicting")} where sources disagree on the version`);
    if (n("Unversioned")) parts.push(`${n("Unversioned")} give no version, so each needs a verdict`);
    return `accepting adds ${adds.length} CVE${adds.length === 1 ? "" : "s"} to Sandcastle package ${source}: ${parts.join("; ")}`;
  }

  function cveReviewTierText(e) {
    const vers = [...e.tiers.keys()].join(", ");
    if (e.tier === "Confirmed") return `affects our ${vers}`;
    if (e.tier === "Conflicting") return `sources disagree for our ${vers}`;
    return "no version given";
  }

  // One CVE as the reviewer needs it: what it is, what the record says
  // about this name, and the other names it uses for the software.
  function cveReviewCve(e, v, it) {
    const k = String(it.kind).toLowerCase();
    const says = new Set();
    const others = new Set();
    for (const ev of v.evidence || []) {
      const ek = String(ev.kind).toLowerCase();
      if (ek === k && ev.key === it.key) {
        says.add(cveEvidenceText(ev));
      } else if (!ev.key.startsWith("red hat/red hat ")) {
        others.add(`${ek} ${ev.key}`);
      }
    }
    const id = v.vuln_id || e.id;
    return h(
      "div",
      { class: "cve-review-cve" },
      h(
        "p",
        null,
        h("strong", { class: "mono" }, cveIdLink(id, { source: it.source_name })),
        h("span", { class: "muted" }, `  CVSS ${cveCvss(v.cvss_score)}, published ${(v.published || "").slice(0, 10) || "--"}  `),
        h("span", { class: e.tier === "Confirmed" ? "cve-review-new" : "muted" }, cveReviewTierText(e)),
      ),
      h(
        "p",
        { class: "cve-review-summary", title: "click to show all", onclick: (ev) => ev.currentTarget.classList.toggle("open") },
        v.summary || h("span", { class: "muted" }, "no description"),
      ),
      h(
        "p",
        { class: "muted cve-review-says" },
        `the record says: ${[...says].slice(0, 4).join("; ") || "--"}${says.size > 4 ? `; and ${says.size - 4} more ranges` : ""}`,
        others.size ? h("br") : null,
        others.size ? `it also names: ${[...others].slice(0, 6).join(", ")}${others.size > 6 ? ", ..." : ""}` : null,
      ),
    );
  }

  function cveIdLink(id, ctx) {
    if (!id) return h("span", { class: "muted" }, "--");
    const c = ctx || {};
    return pageModalLink(id, `vulnerability ${id}`, cveVulnHref(id, c), () => renderCveVuln(id, c));
  }

  function cveIdLinks(ids, ctx) {
    return ids.map((id, i) => [i ? ", " : null, cveIdLink(id, ctx)]);
  }

  function cveVulnHref(id, ctx) {
    const q = new URLSearchParams();
    if (ctx && ctx.source) q.set("source", ctx.source);
    if (ctx && ctx.group) q.set("group", ctx.group);
    const qs = q.toString();
    return `#/cve/vulns/${encodeURIComponent(id)}${qs ? `?${qs}` : ""}`;
  }

  // The advisories naming one record, its own id first.
  function cveAdvisoryLinks(id, aliases) {
    const out = [];
    const seen = new Set();
    const add = (label, url) => {
      if (seen.has(url)) return;
      seen.add(url);
      out.push([label, url]);
    };
    for (const a of [id, ...(aliases || [])]) {
      const e = encodeURIComponent(a);
      if (/^CVE-\d{4}-\d+$/i.test(a)) {
        const u = encodeURIComponent(a.toUpperCase());
        add(`NVD ${a}`, `https://nvd.nist.gov/vuln/detail/${u}`);
        add(`cve.org ${a}`, `https://www.cve.org/CVERecord?id=${u}`);
        add(`osv.dev ${a}`, `https://osv.dev/vulnerability/${u}`);
      } else if (/^GHSA-/i.test(a)) {
        add(`GitHub ${a}`, `https://github.com/advisories/${e}`);
        add(`osv.dev ${a}`, `https://osv.dev/vulnerability/${e}`);
      } else if (/^RUSTSEC-/i.test(a)) {
        add(`RustSec ${a}`, `https://rustsec.org/advisories/${e}.html`);
        add(`osv.dev ${a}`, `https://osv.dev/vulnerability/${e}`);
      } else {
        add(`osv.dev ${a}`, `https://osv.dev/vulnerability/${e}`);
      }
    }
    return out;
  }

  async function viewCveVuln(id, query) {
    const root = h("section", { class: "cve-page" });
    root.appendChild(h("p", null, h("a", { href: "#/cve" }, "<- back to CVE")));
    root.appendChild(await renderCveVuln(id, { source: query.get("source") || "", group: query.get("group") || "" }));
    return root;
  }

  // One record whole, and what one package or group decided about it.
  async function renderCveVuln(id, ctx) {
    const [v, p, g] = await Promise.all([
      apiGet(`/cve/v1/vulns/${encodeURIComponent(id)}`),
      ctx.source ? apiGet(`/cve/v1/packages/${encodeURIComponent(ctx.source)}`) : null,
      ctx.group ? apiGet(`/cve/v1/groups/${encodeURIComponent(ctx.group)}`) : null,
    ]);
    const rec = v || {};
    const ids = new Set([id, rec.vuln_id, ...(rec.aliases || [])].filter(Boolean));
    const wrap = h("div", { class: "license-corpus cve-vuln" });
    wrap.appendChild(h("h1", { class: "mono" }, rec.vuln_id || id));
    const ext = (label, url) =>
      safeUrl(url) ? h("a", { href: safeUrl(url), target: "_blank", rel: "noopener", title: url }, label) : h("span", { class: "muted", title: url }, label);
    wrap.appendChild(
      h(
        "p",
        { class: "cve-vuln-advisories" },
        cveAdvisoryLinks(rec.vuln_id || id, rec.aliases).map(([label, url], i) => [i ? "  |  " : null, ext(label, url)]),
      ),
    );
    const kv = [
      ["state", rec.state],
      ["NVD status", rec.nvd_status],
      ["CVSS", rec.cvss_score == null ? null : `${cveCvss(rec.cvss_score)}${rec.cvss_source ? ` (${rec.cvss_source})` : ""}`],
      ["vector", rec.cvss_vector],
      ["published", rec.published],
      ["modified", rec.modified],
      ["aliases", (rec.aliases || []).join(", ") || null],
      ["tags", (rec.tags || []).join(", ") || null],
    ];
    wrap.appendChild(
      h(
        "table",
        { class: "cve-vuln-facts" },
        h("tbody", null, kv.map(([k, val]) => h("tr", null, h("th", null, k), h("td", { class: "mono" }, val == null ? h("span", { class: "muted" }, "--") : val)))),
      ),
    );
    wrap.appendChild(h("h3", null, "summary"));
    wrap.appendChild(h("p", { class: "cve-vuln-summary" }, rec.summary || h("span", { class: "muted" }, "no description")));
    if (ctx.source) wrap.appendChild(cveVulnDecisions(rec.vuln_id || id, ids, ctx, p || {}, g));
    const pkgs = rec.packages || [];
    wrap.appendChild(
      licenseSection(
        "packages it names",
        pkgs.length,
        ["package", "through"],
        pkgs.map((pk) =>
          h(
            "tr",
            null,
            h("td", null, pageModalLink(pk.source_name, `CVE: ${pk.source_name}`, `#/cve/packages/${encodeURIComponent(pk.source_name)}`, () => viewCvePackage(pk.source_name))),
            cveViaCell(pk.identities || []),
          ),
        ),
      ),
    );
    const ev = rec.evidence || [];
    wrap.appendChild(
      licenseSection(
        "what the sources say",
        ev.length,
        ["source", "names", "statement", "default"],
        ev.map((e) =>
          h(
            "tr",
            null,
            h("td", null, e.source),
            h("td", null, cveKeyLink(e.kind, e.key)),
            h("td", { class: "mono" }, cveEvidenceText(e)),
            h("td", { class: "mono muted" }, e.default_status ? String(e.default_status).toLowerCase() : "--"),
          ),
        ),
      ),
    );
    const refs = rec.refs || [];
    wrap.appendChild(
      licenseSection(
        "references",
        refs.length,
        ["type", "url"],
        refs.map((r) => h("tr", null, h("td", { class: "muted" }, r.type || "ref"), h("td", { class: "mono" }, ext(String(r.url), r.url)))),
      ),
    );
    return wrap;
  }

  // The package's ruling on the record and, given a group, the group's
  // reading of it with the group's verdict.
  function cveVulnDecisions(vulnId, ids, ctx, p, g) {
    const box = h("div", { class: "cve-vuln-decisions" });
    const source = ctx.source;
    if (g) {
      const c = (g.cves || []).find((c) => [c.osv_id, ...(c.cve_aliases || [])].some((x) => ids.has(x)));
      const pt = (g.patched || []).find((x) => [x.vuln.vuln_id, ...(x.vuln.cve_ids || [])].some((y) => ids.has(y)));
      box.appendChild(h("h3", null, "in ", cveGroupLink(g, `${g.source_name} ${g.version}`), "  ", cveStatusBadge(g.status)));
      if (pt) {
        box.appendChild(
          h(
            "p",
            { class: "cve-patched" },
            "fixed in this build by the local patch ",
            h("span", { class: "mono" }, pt.patch.patch),
            ` (recorded by release ${pt.patch.release})`,
          ),
        );
      } else if (!c) {
        box.appendChild(h("p", { class: "muted" }, "this group does not list the record"));
      } else {
        const sts = c.statements || [];
        box.appendChild(
          h(
            "p",
            { class: "corpus-stats" },
            c.tier ? cveV2TierBadge(c.tier) : cveTierBadge(c.applicability),
            c.kev ? h("span", { class: "cve-kev", title: "in CISA KEV -- actively exploited" }, "  KEV") : null,
            `  |  EPSS ${cvePct(c.epss_score)}${c.epss_percentile == null ? "" : ` (percentile ${cvePct(c.epss_percentile)})`}`,
            `  |  fixed ${c.fixed_version || c.branch_fix || "--"}`,
          ),
        );
        if (sts.length)
          box.appendChild(
            licenseSection(
              "statements",
              sts.length,
              ["source", "statement", "range", "fix", "through"],
              sts.map((st) =>
                h(
                  "tr",
                  null,
                  h("td", null, cveStatementChip(st)),
                  h("td", { class: "mono" }, String(st.statement).toLowerCase()),
                  h("td", { class: "mono" }, st.range || "--"),
                  h("td", { class: "mono" }, st.fix || "--"),
                  cveViaCell(st.identities || []),
                ),
              ),
            ),
          );
      }
      const vid = (g.vuln_ids || []).find((x) => ids.has(x));
      if (vid && cveDecidable(g, vid)) {
        const c = cveVerdictControls(g, vid);
        box.appendChild(h("div", { class: "actions", title: c.title }, h("span", { class: "muted" }, `verdict on ${vid} here: `), c.nodes));
      }
    }
    const ruling = (p.rulings || []).find((r) => ids.has(r.vuln_id));
    if (ruling) box.appendChild(renderCveRulings(source, [ruling]));
    box.appendChild(
      h(
        "p",
        { class: "actions" },
        g ? cveRuleBtn(source, vulnId, { from: g.version }) : null,
        cveRuleBtn(source, vulnId, { ask: true, suggest: g ? g.version : "" }),
        cveRuleBtn(source, vulnId, { label: "not affected, every version" }),
        h("span", { class: "muted" }, ruling ? `  ${source}; a new ruling replaces the one above` : `  ${source}`),
      ),
    );
    return box;
  }

  async function cveReviewDecide(it, decision) {
    const k = String(it.kind).toLowerCase();
    let note = (await cveIdentityOpinionNote(it.source_name, it.kind, it.key, "confirm")) || cveReviewNotes("confirm", k)[0];
    if (decision === "reject") {
      const earlier = await cvePriorIdentityNotes(it.source_name, "reject");
      const opinion = await cveIdentityOpinionNote(it.source_name, it.kind, it.key, "reject");
      const v = await modalForm({
        title: `reject: ${cveReviewName(it.kind, it.key)} is not ${it.source_name}`,
        submitLabel: "reject",
        danger: true,
        fields: [{
          key: "note",
          label: "why",
          kind: "textarea",
          rows: 2,
          required: true,
          hint: priorDecisionsHint(earlier, `earlier identity decisions for ${it.source_name}:`) || undefined,
          canned: [
            ...(opinion ? [{ text: opinion, node: "opinion" }] : []),
            ...priorRationaleChips(earlier, 4),
            ...cveReviewNotes("reject", k),
          ],
          autofill: !!opinion,
        }],
      });
      if (!v) return false;
      note = v.note.trim();
    }
    cvePackageMemo.delete(it.source_name);
    return apiPost("/cve/v1/identities/decide", { source_name: it.source_name, kind: k, key: it.key, decision, note });
  }

  // One package's pending mappings, each with the CVEs accepting it adds.
  const cveReviewFold = (s) => String(s).toLowerCase().replace(/[^a-z0-9]/g, "");

  // How likely a name is right before anything is fetched: one that
  // spells the package's own name, or that a person proposed with a
  // reason, beats a guess from a shared download URL.
  function cveReviewRank(it) {
    const k = String(it.kind).toLowerCase();
    const tail = cveReviewFold(it.key.split(k === "cpe" ? ":" : "/").pop());
    const pkg = cveReviewFold(it.source_name.replace(/^(python|rust|perl)-/, ""));
    let r = 0;
    if (tail === pkg || tail === `lib${pkg}` || `lib${tail}` === pkg) r += 10;
    else if (tail.includes(pkg) || pkg.includes(tail)) r += 4;
    if (it.set_by !== "cve-watcher") r += 5;
    if (k === "repo" || k === "osv" || k === "distro") r += 2;
    if (/ only$/.test(it.basis || "")) r -= 3;
    return r;
  }

  function cveReviewCurrent(ids) {
    const now = ids.filter((i) => (i.state === "Confirmed" || i.state === "Derived") && String(i.kind).toLowerCase() !== "distro");
    if (!now.length) return h("span", { class: "cve-review-new" }, "not linked to any CVE source");
    const best = now.slice().sort((a, b) => (b.state === "Confirmed") - (a.state === "Confirmed") || cveReviewRank(b) - cveReviewRank(a))[0];
    return h(
      "span",
      { title: now.map((i) => `${i.state.toLowerCase()}: ${String(i.kind).toLowerCase()} ${i.key}`).join("\n") },
      cveReviewNameNode(best.kind, best.key),
      best.state === "Confirmed" ? null : h("span", { class: "muted" }, " (unconfirmed)"),
      now.length > 1 ? h("span", { class: "muted" }, ` +${now.length - 1}`) : null,
    );
  }

  function cveReviewReject(it, note) {
    return apiPost("/cve/v1/identities/decide", { source_name: it.source_name, kind: String(it.kind).toLowerCase(), key: it.key, decision: "reject", note });
  }

  // One package: each proposed name with the CVEs accepting it adds.
  // `peers` maps kind|key to every proposal of that key, for the
  // reject-everywhere button.
  async function cveReviewModal(source, mine, current, peers, onDecided) {
    const shell = dialogShell(`${source} -- link it to its CVE source`, null, { cls: "modal-cve-review", bare: true, anchored: false });
    const body = h("div", { class: "cve-review-body" });
    shell.dialog.appendChild(body);
    body.appendChild(h("p", null, "linked now: ", cveReviewCurrent(current)));
    const status = h("p", { class: "muted" }, `checking what ${mine.length} names match ...`);
    body.appendChild(status);
    const has = new Map();
    for (const c of current.filter((i) => i.state === "Confirmed" || i.state === "Derived")) {
      for (const [ver, { ids }] of await cveReviewPreview(source, c.kind, c.key)) {
        if (!has.has(ver)) has.set(ver, new Set());
        for (const id of ids) has.get(ver).add(id);
      }
    }
    await cveReviewPool(mine, 4, async (it) => {
      it.preview = await cveReviewPreview(source, it.kind, it.key);
      it.split = cveReviewSplit(it, has);
    });
    status.remove();
    mine.sort((a, b) => cveReviewRank(b) - cveReviewRank(a) || b.split.adds.length - a.split.adds.length);
    const quiet = h("div", null);
    for (const it of mine) {
      const { adds, has: already } = it.split;
      const actions = h("span", { class: "actions" });
      const block = h(
        "div",
        { class: "cve-review-group" },
        h(
          "div",
          { class: "cve-review-head" },
          actions,
          h(
            "div",
            null,
            h("strong", null, cveReviewNameNode(it.kind, it.key)),
            "  ",
            cveReviewLinks(it.kind, it.key).map((a) => {
              a.className = "muted";
              a.textContent = `(${a.textContent})`;
              return a;
            }),
            h("br"),
            h("span", { class: adds.length ? "cve-review-new" : "muted" }, cveReviewImpact(source, adds, already)),
            h("div", { class: "muted cell-clamp", title: `${it.basis || "--"} (by ${it.set_by})` }, `proposed because: ${it.basis || "--"} (by ${it.set_by})`),
          ),
        ),
      );
      const settle = (d) => {
        it.decided = d;
        it.state = d === "confirm" ? "Confirmed" : "Rejected";
        block.classList.add("cve-review-done");
        clear(actions);
        actions.appendChild(h("span", { class: "muted" }, `${d}ed`));
        onDecided(it);
        if (mine.every((x) => x.decided)) shell.finish();
      };
      if (it.decided) {
        settle(it.decided);
      } else {
        for (const d of ["confirm", "reject"]) {
          actions.appendChild(decideBtn(d === "confirm" ? "accept" : "reject", d === "confirm" ? "ok" : "no", () => cveReviewDecide(it, d), () => settle(d)));
        }
        const others = (peers.get(`${String(it.kind).toLowerCase()}|${it.key}`) || []).filter((p) => p !== it && !p.decided);
        if (others.length) {
          actions.appendChild(
            decideBtn(
              `mismatch for all ${others.length + 1}`,
              "no",
              async () => {
                for (const p of [it, ...others]) await cveReviewReject(p, "mismatch: names a different product");
              },
              () => {
                for (const p of others) {
                  p.decided = "reject";
                  p.state = "Rejected";
                  onDecided(p);
                }
                settle("reject");
              },
              `Reject this name for ${source} and for ${others.map((p) => p.source_name).join(", ")}.`,
            ),
          );
        }
      }
      const shown = adds.slice(0, CVE_REVIEW_SHOWN);
      const list = h("div", null, adds.length ? h("p", { class: "muted" }, `loading ${shown.length} CVEs ...`) : null);
      block.appendChild(list);
      if (already.length) {
        block.appendChild(
          h(
            "details",
            null,
            h("summary", { class: "muted" }, `also matches ${already.length} CVE${already.length === 1 ? "" : "s"} ${source} already has`),
            h("p", { class: "mono" }, already.map((e) => [cveIdLink(e.id, { source: it.source_name }), " "])),
          ),
        );
      }
      (adds.length || already.length ? body : quiet).appendChild(block);
      if (!adds.length) continue;
      const out = [];
      cveReviewPool(shown, 6, async (e, i) => {
        try {
          out[i] = cveReviewCve(e, await apiGet(`/cve/v1/vulns/${encodeURIComponent(e.id)}`), it);
        } catch (err) {
          out[i] = h("p", { class: "err" }, `${e.id}: ${err.message || err}`);
        }
      }).then(() => {
        clear(list);
        list.appendChild(h("div", null, out));
        if (adds.length > shown.length) {
          list.appendChild(
            h("p", { class: "mono" }, h("span", { class: "muted" }, `and ${adds.length - shown.length} more: `), adds.slice(shown.length).map((e) => [cveIdLink(e.id, { source: it.source_name }), " "])),
          );
        }
      });
    }
    const n = quiet.children.length;
    if (n) {
      body.appendChild(h("h3", { class: "muted" }, `${n} more name${n === 1 ? "" : "s"} that match no CVE yet`));
      body.appendChild(quiet);
    }
  }

  async function viewCveReview() {
    const root = h("section", { class: "cve-page" });
    root.appendChild(h("h1", null, "CVE"));
    root.appendChild(cveTabs("review"));
    const status = h("p", { class: "muted" }, "loading names ...");
    root.appendChild(status);
    const slot = h("div");
    root.appendChild(slot);

    const all = [];
    let cursor = null;
    do {
      const page = await apiGet(`/cve/v1/identities?limit=500${cursor ? `&cursor=${encodeURIComponent(cursor)}` : ""}`);
      all.push(...((page && page.identities) || []));
      cursor = page && page.next_cursor;
      status.textContent = `loading names ... ${all.length}`;
    } while (cursor);
    const groups = [];
    for (const st of CVE_REVIEW_OPEN) groups.push(...(await cveListAll(`/cve/v1/groups?status=${st}`)));
    const openCount = new Map();
    for (const g of groups) openCount.set(g.source_name, (openCount.get(g.source_name) || 0) + 1);

    const byPkg = new Map();
    const peers = new Map();
    for (const i of all) {
      if (!byPkg.has(i.source_name)) byPkg.set(i.source_name, []);
      byPkg.get(i.source_name).push(i);
      if (i.state !== "Proposed") continue;
      const k = `${String(i.kind).toLowerCase()}|${i.key}`;
      if (!peers.has(k)) peers.set(k, []);
      peers.get(k).push(i);
    }
    // What the gate accepts: a derived row matches but no longer counts.
    const linked = (ids) => ids.some((i) => i.state === "Confirmed" && String(i.kind).toLowerCase() !== "distro");
    const pkgs = [...byPkg.entries()]
      .map(([name, ids]) => ({ name, ids, pending: ids.filter((i) => i.state === "Proposed").sort((a, b) => cveReviewRank(b) - cveReviewRank(a)) }))
      .filter((p) => p.pending.length);
    const unlinked = pkgs.filter((p) => !linked(p.ids));
    const rest = pkgs.filter((p) => linked(p.ids));
    const order = (a, b) => (openCount.get(b.name) || 0) - (openCount.get(a.name) || 0) || cveReviewRank(b.pending[0]) - cveReviewRank(a.pending[0]) || a.name.localeCompare(b.name);
    unlinked.sort(order);
    rest.sort(order);
    status.textContent = `${pkgs.length} packages have names waiting; ${unlinked.length} are linked to nothing yet.`;

    // The linked-to-nothing table has no "linked now" column: its rows read
    // "linked now to <name>" in place of the suggestion once one is accepted.
    const table = (list, showNow) => {
      const body = h("tbody");
      for (const p of list) {
        const nowCell = showNow ? h("td") : null;
        const nextCell = h("td");
        const actCell = h("td", { class: "actions" });
        const row = h("tr", null, actCell, h("td", { class: "mono", title: p.name }, p.name), nowCell, nextCell);
        const paint = () => {
          if (nowCell) {
            clear(nowCell);
            nowCell.appendChild(cveReviewCurrent(p.ids));
          }
          clear(nextCell);
          clear(actCell);
          const left = p.pending.filter((i) => !i.decided);
          const nowLinked = !showNow && linked(p.ids);
          if (nowLinked) nextCell.appendChild(h("span", null, "linked now to ", cveReviewCurrent(p.ids)));
          if (!left.length) {
            row.classList.add("cve-review-done");
            if (!nowLinked) nextCell.appendChild(h("span", { class: "muted" }, "all decided"));
            return;
          }
          const best = left[0];
          nextCell.title = `${cveReviewName(best.kind, best.key)} (${String(best.kind).toLowerCase()} ${best.key}) -- ${best.basis || ""}`;
          if (!nowLinked) nextCell.appendChild(cveReviewNameNode(best.kind, best.key));
          if (!nowLinked && left.length > 1) nextCell.appendChild(h("span", { class: "muted" }, `  +${left.length - 1} more`));
          actCell.appendChild(
            h(
              "button",
              {
                class: "act",
                onclick: () => cveReviewModal(p.name, left.slice(), p.ids, peers, () => repaint()),
              },
              "review",
            ),
          );
          actCell.appendChild(
            decideBtn(
              "mismatch",
              "no",
              () => cveReviewReject(best, "mismatch: names a different product"),
              () => {
                best.decided = "reject";
                best.state = "Rejected";
                repaint();
              },
              `Reject ${cveReviewName(best.kind, best.key)} for ${p.name} at once; the next suggestion takes its place.`,
            ),
          );
        };
        painters.push(paint);
        paint();
        body.appendChild(row);
      }
      return h(
        "table",
        { class: "cve-review" },
        h("thead", null, h("tr", null, (showNow ? ["", "our package", "linked now", "suggested name"] : ["", "our package", "suggested name"]).map((c) => h("th", null, c)))),
        body,
      );
    };
    const painters = [];
    const repaint = () => painters.forEach((f) => f());
    slot.appendChild(h("h2", null, `linked to nothing (${unlinked.length})`));
    slot.appendChild(unlinked.length ? table(unlinked, false) : h("p", { class: "muted" }, "none"));
    slot.appendChild(h("h2", null, `linked, with more names waiting (${rest.length})`));
    slot.appendChild(rest.length ? table(rest, true) : h("p", { class: "muted" }, "none"));
    return filterEachTable(root, "package, name");
  }

  // Editor for the per-source branch-line projection (autobuilder-cve
  // cve_line_specs). A Lua snippet over the v table deciding which release
  // line a version belongs to for tiering; default is major.minor. Curator-
  // gated; the source's scheme is the same across versions, so editing from
  // any group of that source sets it for all.
  function renderCveLineEditor(g) {
    const active = g.line || null;
    const shown = active || "return v.major, v.minor  (default: major.minor)";
    const actions = h(
      "div",
      { class: "actions" },
      decideBtn("set line", "", async () => {
        const v = await modalForm({
          title: `branch line: ${g.source_name}`,
          submitLabel: "set",
          fields: [
            {
              key: "line_src",
              label: "Lua line projection over the v table",
              kind: "text",
              mono: true,
              required: true,
              value: active || "return v.major, v.minor",
              canned: [
                { text: "return v.major, v.minor", node: "major.minor (default)" },
                { text: "return v.major", node: "single-track (curl, sqlite)" },
              ],
            },
          ],
        });
        if (!v) return false;
        return apiPost("/cve/v1/lines", {
          source_name: g.source_name,
          line_src: v.line_src.trim(),
        });
      }),
    );
    if (active) {
      actions.appendChild(
        decideBtn("revert to default", "", async () => {
          const ok = await modalConfirm({
            title: "revert the branch line",
            message: `Drop ${g.source_name}'s branch line and go back to the default?`,
            confirmLabel: "revert",
            danger: true,
          });
          if (!ok) return false;
          return apiDelete(`/cve/v1/lines/${encodeURIComponent(g.source_name)}`);
        }),
      );
    }
    return h(
      "div",
      { class: "license-section" },
      h("h3", null, "branch line"),
      h(
        "p",
        { class: "note" },
        "line projection: ",
        h("code", null, shown),
        active
          ? h("span", { class: "fg-mute" }, "  (curated)")
          : h("span", { class: "fg-mute" }, "  (default)"),
      ),
      actions,
    );
  }

  // Editor for a source's OSV package-name aliases (autobuilder-cve
  // cve_pkg_aliases): the extra pkg_names distro feeds file its CVEs under
  // (openssl -> openssl3, curl -> libcurl). Curator-gated; missing an alias
  // is a silent false negative, so this is a real correctness knob.
  function renderCveAliasEditor(g) {
    const aliases = g.aliases || [];
    const chipRow = h("span", null);
    if (aliases.length) {
      aliases.forEach((al, i) => {
        if (i) chipRow.appendChild(document.createTextNode(" "));
        chipRow.appendChild(
          h("span", { class: "cve-source" }, [
            al,
            " ",
            h(
              "a",
              {
                href: "#",
                title: `remove alias ${al}`,
                onclick: async (ev) => {
                  ev.preventDefault();
                  // A missing alias is a silent false negative: confirm.
                  const ok = await modalConfirm({
                    title: "remove alias",
                    message: `Remove the alias ${al} from ${g.source_name}?`,
                    confirmLabel: "remove",
                    danger: true,
                  });
                  if (!ok) return;
                  try {
                    await apiDelete(
                      `/cve/v1/aliases/${encodeURIComponent(g.source_name)}/${encodeURIComponent(al)}`,
                    );
                    await route({ keepScroll: true });
                  } catch (e) {
                    await modalInfo("remove failed", String((e && e.message) || e));
                  }
                },
              },
              "x",
            ),
          ]),
        );
      });
    } else {
      chipRow.appendChild(h("span", { class: "fg-mute" }, "none"));
    }
    const addBtn = decideBtn("add alias", "", async () => {
      const v = await modalForm({
        title: `OSV alias: ${g.source_name}`,
        submitLabel: "add",
        fields: [
          {
            key: "alias",
            label: "extra OSV pkg_name to also match",
            kind: "text",
            mono: true,
            required: true,
            placeholder: "e.g. openssl3, libcurl, sqlite3",
          },
        ],
      });
      if (!v) return false;
      return apiPost("/cve/v1/aliases", {
        source_name: g.source_name,
        alias: v.alias.trim(),
      });
    });
    return h(
      "div",
      { class: "license-section" },
      h("h3", null, "osv aliases"),
      h("p", { class: "note" }, "also match CVEs filed under: ", chipRow),
      h("div", { class: "actions" }, addBtn),
    );
  }

  // The group's decision, as its vulnerabilities' verdicts add up; each
  // is decided on its own row.
  function renderCveVerdictForm(g) {
    const ids = g.vuln_ids || [];
    const cur = cveCurrentVerdicts(g);
    const done = ids.filter((v) => cur.has(v)).length;
    const rejected = ids.filter((v) => (cur.get(v) || {}).status === "Rejected");
    const body = h(
      "p",
      { class: "note" },
      ids.length
        ? `${done} of ${ids.length} vulnerabilities decided; decide or undo each on its row. ` +
            (rejected.length ? `Rejected over ${rejected.join(", ")}: promotion is blocked until that is undone.` : done === ids.length ? "The group passes the gate." : "The group needs review until every one is decided.")
        : "nothing blocks this group",
    );
    return h("div", { class: "license-section" }, h("h3", null, "decision"), body);
  }

  // Every verdict row, per vulnerability and from before per-vulnerability
  // review, newest first.
  function renderCveVerdictHistory(g) {
    const rows = [
      ...(g.vuln_verdicts || []).map((v) => ({ ...v, what: v.vuln_id })),
      ...(g.verdicts || []).map((v) => ({ ...v, what: "whole group (before per-CVE review)" })),
    ].sort((a, b) => String(b.decided_at).localeCompare(String(a.decided_at)));
    if (!rows.length) return null;
    return licenseSection(
      "verdict history",
      rows.length,
      ["verdict", "on", "by", "when", "rationale"],
      rows.map((v) =>
        h(
          "tr",
          null,
          h("td", null, v.status === "Revoked" ? h("span", { class: "muted" }, "undone") : cveStatusBadge(v.status)),
          h("td", { class: "mono" }, v.what),
          h("td", { class: "muted" }, v.decided_by),
          whenCell(v.decided_at),
          clampTd(null, v.rationale || "--"),
        ),
      ),
    );
  }

  async function viewLicenseCorpus() {
    const root = h("section");
    root.appendChild(h("h1", null, "License"));
    const statsSlot = h("div");
    root.appendChild(statsSlot);
    // Review work sits ABOVE the audit record: both needs-review
    // sections (scan verdicts, then pattern candidates) come
    // first; recorded scans and decided patterns follow. The two
    // halves live behind different sockets and fail alone, so
    // each fills its own pair of slots.
    const scanReviewSlot = h("div");
    const corpusReviewSlot = h("div");
    const scanAuditSlot = h("div");
    const corpusAuditSlot = h("div");
    root.appendChild(scanReviewSlot);
    root.appendChild(corpusReviewSlot);
    root.appendChild(scanAuditSlot);
    root.appendChild(corpusAuditSlot);
    scanReviewSlot.appendChild(renderLoading());
    corpusReviewSlot.appendChild(renderLoading());
    try {
      const scans = await apiGet("/designer/v1/license-scans");
      clear(scanReviewSlot);
      clear(scanAuditSlot);
      licenseHistoryByRecipe = new Map();
      rememberLicenseHistory((scans && scans.license_scans) || []);
      const parts = renderLicenseScans((scans && scans.license_scans) || []);
      scanReviewSlot.appendChild(parts.review);
      scanAuditSlot.appendChild(parts.audit);
    } catch (e) {
      clear(scanReviewSlot);
      scanReviewSlot.appendChild(renderError(e));
    }
    try {
      const [stats, list] = await Promise.all([
        apiGet("/license/v1/corpus_stats"),
        apiGet("/license/v1/patterns"),
      ]);
      clear(corpusReviewSlot);
      clear(corpusAuditSlot);
      const parts = renderLicenseCorpus(stats, (list && list.patterns) || []);
      corpusReviewSlot.appendChild(parts.review);
      corpusAuditSlot.appendChild(parts.audit);
    } catch (e) {
      clear(corpusReviewSlot);
      corpusReviewSlot.appendChild(renderError(e));
    }
    return splitSections(root, statsSlot);
  }

  // -- License scans (recipe verdicts) -------------------------------

  // Daemon-recorded scan verdicts, keyed (recipe, source sha-set).
  // needs_review rows are the curator queue: the daemon's scan was
  // ambiguous and promotion refuses the recipe until a human decides
  // the final aggregate here. Everything else is the audit record.
  function renderLicenseScans(scans) {
    const wrap = h("div", { class: "license-corpus" });
    const audit = h("div", { class: "license-corpus" });
    const pending = scans.filter((s) => s.status === "needs_review");
    const decided = scans.filter((s) => s.status !== "needs_review");
    wrap.appendChild(
      h("p", { class: "corpus-stats" },
        `scans: needs review ${pending.length}  |  recorded ${decided.length}` +
        `  |  total ${scans.length}`),
    );
    pending.sort((a, b) =>
      String(a.attached_at).localeCompare(String(b.attached_at)));
    decided.sort((a, b) =>
      String(b.attached_at).localeCompare(String(a.attached_at)));

    if (!pending.length) {
      wrap.appendChild(emptySection("scans needing review", "no ambiguous scans -- queue clear"));
    } else {
      const body = pending.map((s) =>
        h(
          "tr",
          null,
          h("td", { class: "actions" }, [
            decideBtn("resolve", "ok", () => licenseScanResolve(s)),
          ]),
          h("td", null, scanDetailLink(s, s.recipe, "id-recipe")),
          h("td", null, scanDetailLink(
            s, String(s.unknown_unresolved != null ? s.unknown_unresolved : 0))),
          h("td", { class: "muted", title: s.note || "" }, s.attached_by || "?"),
          aggregateCell(s.aggregate),
          whenCell(s.attached_at),
          h("td", null, s.review_reason || "--"),
        ),
      );
      wrap.appendChild(licenseSection("scans needing review", pending.length,
        ["actions", "recipe", "unknowns", "scanned by", "computed aggregate", "when", "reason"],
        body));
    }

    if (!decided.length) audit.appendChild(emptySection("recorded scans", "no scans recorded yet"));
    else {
      const body = decided.map((s) =>
        h(
          "tr",
          null,
          h("td", null, scanDetailLink(s, s.recipe, "id-recipe")),
          h("td", null, h("span", { class: `scan-status ${s.status}` }, s.status)),
          h("td", { class: "muted", title: s.note || "" },
            s.status === "resolved" ? (s.resolved_by || "?") : (s.attached_by || "?")),
          aggregateCell(s.aggregate),
          whenCell(s.status === "resolved" ? s.resolved_at : s.attached_at),
        ),
      );
      audit.appendChild(licenseSection("recorded scans", decided.length,
        ["recipe", "status", "by", "aggregate", "when"], body));
    }
    return { review: wrap, audit };
  }

  // Aggregate SPDX cell, rightmost in both scan tables: capped at
  // 60 chars (xz-class aggregates run far longer); full expression
  // on hover.
  function aggregateCell(aggregate) {
    return h(
      "td",
      { class: "mono", title: aggregate || "" },
      ellipsize(aggregate || "--", 60),
    );
  }

  // Click-through from a scan row to its evidence modal. `cls` colours
  // the link by object kind (id-recipe for the recipe column); the
  // numeric unknowns column passes none.
  function scanDetailLink(s, text, cls) {
    return h(
      "a",
      {
        class: cls || null,
        href: "#",
        title: "inspect the scan's unidentified files",
        onclick: (ev) => {
          ev.preventDefault();
          openScanDetailModal(s);
        },
      },
      text,
    );
  }

  // What the scan failed to identify: every persisted unknown
  // (residue + low-confidence resolvables) with its header snippet
  // and, where askalono half-matched, the suggested SPDX. This is
  // the evidence a curator reads before resolving the aggregate.
  function openScanDetailModal(s) {
    let arrowNav = null; // set once the evidence body renders
    const onKey = (ev) => {
      if (ev.key !== "ArrowLeft" && ev.key !== "ArrowRight") return;
      // Leave cursor keys alone inside text fields.
      const t = ev.target;
      if (t && (t.tagName === "INPUT" || t.tagName === "TEXTAREA")) return;
      if (!arrowNav) return;
      ev.preventDefault();
      arrowNav(ev.key === "ArrowLeft" ? -1 : 1, ev.shiftKey);
    };
    const shell = dialogShell(`${s.recipe} -- scan evidence`, null, {
      cls: "modal-scan-detail",
      bare: true,
      anchored: false,
      onKey,
    });
    const close = shell.finish;
    const body = h("div", { class: "scan-detail-body" }, renderLoading());
    // Booked terms for the resolve prefill come from THIS array, read
    // live at click time -- never re-fetched. Booking mutates these
    // objects in place, so a kernel-class scan (thousands of unknowns,
    // multi-MB) is read from memory instead of re-downloaded.
    let detailUnknowns = null;
    const actions =
      s.status === "needs_review"
        ? h("div", { class: "modal-actions" }, [
            decideBtn("resolve", "ok", () => licenseScanResolve(s, detailUnknowns), () => {
              close();
              route({ keepScroll: true });
            }),
          ])
        : null;
    shell.dialog.appendChild(body);
    if (actions) shell.dialog.appendChild(actions);

    apiGet(`/license/v1/scans/${encodeURIComponent(s.scan_id)}`)
      .then((d) => {
        clear(body);
        // The computed aggregate is an SPDX expression; render each
        // license-id token as its own span so the one currently in
        // the reference panel can be lit up (and only it). Operators
        // (AND/OR/WITH) and punctuation stay plain text.
        const aggSpans = new Map(); // lowercased id -> [span, ...]
        const aggregateNodes = (s.aggregate || "--")
          .split(/(\s+|\(|\))/)
          .filter((p) => p !== "")
          .map((p) => {
            if (!/^[A-Za-z0-9.+_-]+$/.test(p) || /^(AND|OR|WITH)$/i.test(p)) {
              return p;
            }
            const span = h("span", { class: "agg-id" }, p);
            const key = p.toLowerCase();
            if (!aggSpans.has(key)) aggSpans.set(key, []);
            aggSpans.get(key).push(span);
            return span;
          });
        // Light up the aggregate token matching `id` (and only it);
        // a no-match id (or null) clears every highlight.
        function highlightAggregate(id) {
          const key = (id || "").toLowerCase();
          for (const [k, spans] of aggSpans) {
            for (const span of spans) {
              span.classList.toggle("agg-id-active", k === key);
            }
          }
        }
        const unknowns = d.unknowns || [];
        detailUnknowns = unknowns;
        body.appendChild(h(
          "p",
          { class: "corpus-stats" },
          ["computed: ", ...aggregateNodes,
           `  |  reason: ${s.review_reason || "?"}` +
           `  |  ${d.submission_count} files scanned, ${d.matched_count} matched,` +
           ` ${unknowns.length} unidentified`],
        ));
        // The SPDX expressions booked against this scan's unknowns,
        // distinct, in book order. Refreshed live as the reviewer
        // books more in this session.
        const bookedLine = h("p", { class: "corpus-stats" });
        body.appendChild(bookedLine);
        function renderBookedLine() {
          clear(bookedLine);
          const seen = new Set();
          const booked = [];
          for (const u of unknowns) {
            const spdx = u.resolved_at && (u.resolved_spdx || u.suggested_spdx);
            if (spdx && !seen.has(spdx)) {
              seen.add(spdx);
              booked.push(spdx);
            }
          }
          appendChildren(bookedLine, [
            "booked patterns: ",
            booked.length
              ? booked.map((spdx, i) => [
                  i ? ", " : "",
                  h("mark", { class: "booked-term" }, spdx),
                ])
              : h("span", { class: "muted" }, "none yet"),
          ]);
        }
        renderBookedLine();
        if (!unknowns.length) {
          body.appendChild(h("p", { class: "empty" },
            "no unidentified files persisted for this scan"));
          return;
        }
        // Identical snippets collapse to one entry (a tree full of
        // the same unheadered boilerplate reads as one decision, not
        // a hundred rows). The server already dedups at persistence
        // and reports the file count per row in `occurrences`; sum
        // it here so the count is right whether the rows arrive
        // pre-collapsed or one-per-file from an older daemon.
        const bySnippet = new Map();
        for (const u of unknowns) {
          const key = `${u.suggested_spdx || ""} ${u.snippet}`;
          if (!bySnippet.has(key)) bySnippet.set(key, { u, labels: [], files: 0 });
          const g = bySnippet.get(key);
          g.labels.push(u.label);
          g.files += u.occurrences || 1;
        }
        // Triage: evidence is a suggestion or GRANT language
        // ("licensed under", "permission", "redistribute", "public
        // domain", ...). A bare copyright line or the word
        // "license" in prose matches nothing and teaches nothing --
        // three highlighted words against MIT is not a review item.
        // Mirrors the server-side persistence gate, and
        // retroactively buries the weak rows persisted before that
        // gate tightened. Hidden behind the toggle, not discarded.
        const LICENSE_SIGNAL =
          /permission|permitted|redistribut|licensed under|license as published|terms of the|public domain|warranty|free software|spdx-license-identifier/i;
        const hasSignal = (g) =>
          !!g.u.suggested_spdx || LICENSE_SIGNAL.test(g.u.snippet || "");
        // Path triage, mirroring license-mcp's aggregation
        // DEFAULT_SKIP_PATTERNS (license-mcp/src/aggregate.rs): a
        // file the server policy excludes from the computed SPDX
        // can never be the project's own license, so its FSFUL* /
        // FSFAP autotools-boilerplate header must not read as
        // evidence here. configure, aclocal.m4, install-sh and the
        // rest carry "free software"/"warranty" text and would
        // otherwise pass the snippet gate above in every package.
        // `*.x` = suffix, `/x` = exact basename, else substring --
        // the same tiny matcher the server uses.
        const SKIP_PATTERNS = [
          "vendor/", "third_party/", "3rdparty/", "external/", "deps/",
          "node_modules/", "Godeps/", "subprojects/",
          "/configure", "configure.ac", "Makefile.am", "Makefile.in",
          "*.m4", "config.guess", "config.sub", "config.h.in",
          "/compile", "depcomp", "install-sh", "ltmain.sh", "/missing",
          "mkinstalldirs", "ylwrap", "autom4te.cache/",
        ];
        const skipMatch = (label) => SKIP_PATTERNS.some((p) =>
          p.startsWith("*.") ? label.endsWith(p.slice(1))
            : p.startsWith("/") ? label.split("/").pop() === p.slice(1)
            : label.includes(p));
        // A group buries only when EVERY contributing file is
        // policy-skipped; a real source file sharing the same
        // snippet keeps the group visible.
        const isBoilerplate = (g) => g.labels.length > 0 && g.labels.every(skipMatch);
        const groups = [...bySnippet.values()];
        const evidence = groups.filter((g) => hasSignal(g) && !isBoilerplate(g));
        const noise = groups.filter((g) => !hasSignal(g) || isBoilerplate(g));

        let tabs = evidence;
        let idx = 0;
        let noiseShown = false;
        // Every tab IS a comparison: snippet vs the best-matching
        // reference. Reference texts cache at modal scope; license
        // toggling mutates text content only, so the fixed-size
        // dialog never reflows or jumps.
        let refIdx = 0;
        const refTexts = new Map();
        // Per-unknown candidate shortlist, straight from the server:
        // it scores the snippet against every reference body it holds
        // (~740, the whole SPDX list plus the exception texts and any
        // LicenseRef- drop-in) and returns the best handful. The
        // client used to assemble candidates itself out of the 14
        // bundled ids plus name-guesses, which could not see the ~770
        // other texts at all. Cached so re-entering book mode is
        // instant.
        const rankCache = new Map();
        const RANK_LIMIT = 20;

        const strip = h("div", { class: "scan-tabs" });
        const panel = h("div", { class: "scan-tab-panel" });
        // Keyboard: ArrowLeft/Right steps the reference candidates,
        // Shift+Arrow steps the file tabs. Set by renderPanel.
        let stepRef = null;
        function stepTab(delta) {
          const ni = Math.max(0, Math.min(tabs.length - 1, idx + delta));
          if (ni !== idx) {
            idx = ni;
            renderTabs();
          }
        }
        // A booking decision is a queue item, not a browse: land on
        // the next file still awaiting one. Wraps once so a decision
        // taken mid-strip picks up the skipped head; when everything
        // is booked, idx stays put and the panel shows booked state.
        function advanceToNextUnbooked() {
          for (let n = 1; n <= tabs.length; n++) {
            const i = (idx + n) % tabs.length;
            if (!tabs[i].u.resolved_at) {
              idx = i;
              return;
            }
          }
        }
        const noiseFiles = noise.reduce((n, g) => n + g.files, 0);
        const noiseBtn = noise.length
          ? h(
              "button",
              {
                class: "act scan-noise-toggle",
                onclick: () => {
                  noiseShown = !noiseShown;
                  tabs = noiseShown ? evidence.concat(noise) : evidence;
                  if (idx >= tabs.length) idx = Math.max(0, tabs.length - 1);
                  renderTabs();
                },
              },
              "",
            )
          : null;

        // At most this many numbered buttons; the strip stays a
        // single row and slides as a window around the active tab
        // (gcc-class scans have thousands of groups -- rendering a
        // button per group is neither navigable nor cheap).
        const MAX_TAB_BUTTONS = 15;

        function renderTabs() {
          renderBulk();
          clear(strip);
          strip.appendChild(h(
            "button",
            {
              class: "act scan-tab-nav",
              disabled: idx === 0,
              title: "previous file (Shift+Left)",
              onclick: () => stepTab(-1),
            },
            "<",
          ));
          let start = Math.max(0, idx - Math.floor(MAX_TAB_BUTTONS / 2));
          const end = Math.min(tabs.length, start + MAX_TAB_BUTTONS);
          start = Math.max(0, end - MAX_TAB_BUTTONS);
          if (start > 0) strip.appendChild(h("span", { class: "muted" }, "..."));
          for (let i = start; i < end; i++) {
            const g = tabs[i];
            strip.appendChild(h(
              "button",
              {
                class:
                  "act scan-tab" +
                  (i === idx ? " active" : "") +
                  (g.u.resolved_at ? " booked" : "") +
                  (hasSignal(g) ? "" : " noise"),
                title: g.labels[0],
                onclick: () => {
                  idx = i;
                  renderTabs();
                },
              },
              String(i + 1),
            ));
          }
          if (end < tabs.length) {
            strip.appendChild(h("span", { class: "muted" }, "..."));
          }
          strip.appendChild(h(
            "button",
            {
              class: "act scan-tab-nav",
              disabled: idx >= tabs.length - 1,
              title: "next file (Shift+Right)",
              onclick: () => stepTab(1),
            },
            ">",
          ));
          strip.appendChild(h(
            "span",
            { class: "muted scan-tab-pos" },
            tabs.length ? `${idx + 1}/${tabs.length}` : "0/0",
          ));
          if (noiseBtn) {
            noiseBtn.textContent = noiseShown
              ? "hide buried"
              : `show ${noise.length} buried (${noiseFiles} files)`;
            strip.appendChild(noiseBtn);
          }
          renderPanel();
        }

        function renderPanel() {
          clear(panel);
          highlightAggregate(null); // cleared until this file's ranking resolves
          const g = tabs[idx];
          if (!g) {
            stepRef = null;
            panel.appendChild(h("p", { class: "empty" },
              "no license-shaped content among the unidentified files -- " +
              "nothing here changes the aggregate"));
            return;
          }
          const { u, labels } = g;
          panel.appendChild(h(
            "div",
            { class: "scan-unknown-head" },
            h("span", { class: "mono" },
              g.files > 1
                ? `${labels[0]} (+${g.files - 1} more files, identical)`
                : labels[0]),
            u.suggested_spdx
              ? h("span", { class: "scan-suggestion" },
                  ` suggested: ${u.suggested_spdx}` +
                  (u.suggested_score != null
                    ? ` (${Math.round(u.suggested_score * 100)}%)`
                    : ""))
              : h("span", { class: "muted" }, " no corpus match"),
            u.resolved_at
              ? h("span", { class: "scan-booked" }, " booked as pattern")
              : null,
          ));
          // An advisory reading filed by license-opinion: what it would
          // book and why. Never booked on its own.
          if (u.opinion) {
            const o = u.opinion;
            panel.appendChild(h(
              "div",
              { class: "muted scan-opinion", title: `${o.model}, ${o.created_at}` },
              h("span", { class: "scan-suggestion" },
                `opinion: ${o.spdx || "no license"} (${Math.round((o.confidence || 0) * 100)}%)`),
              ` -- ${o.rationale}`,
            ));
          }

          const spdxInput = h("input", {
            type: "text",
            class: "book-spdx",
            value: (u.opinion && u.opinion.spdx) || u.suggested_spdx || "",
            placeholder: "SPDX expression",
          });
          const navLabel = h("span", { class: "mono book-nav-label" }, "ranking...");
          const snippetPre = h(
            "pre", { class: "compare-text" }, u.snippet || "(empty / binary)");
          const referencePre = h("pre", { class: "compare-text" }, "ranking...");

          function commonalityScore(segs) {
            let hit = 0;
            let total = 0;
            for (const seg of segs) {
              total += seg.text.length;
              if (seg.hit) hit += seg.text.length;
            }
            return total ? hit / total : 0;
          }

          // Fetch (once) the wrapped reference body for an id. "" for
          // an id the server has no text for -- a missing reference
          // must degrade to an unhighlighted pane, never an exception
          // that kills the whole panel.
          async function referenceText(id) {
            if (refTexts.has(id)) return refTexts.get(id);
            let text = "";
            try {
              const dd = await apiGet(
                `/license/v1/reference/${encodeURIComponent(id)}`);
              text = cmpWrap(dd.text || "", CMP_WRAP_COLS);
            } catch (_e) {
              text = "";
            }
            refTexts.set(id, text);
            return text;
          }

          // The word-level alignment is O(snippet x reference) and is
          // the expensive part of this pane, so it runs for the
          // candidate actually on screen and nowhere else -- one
          // alignment per view instead of one per candidate in the
          // shortlist. Memoized on the candidate.
          async function ensureSegments(c) {
            if (c.segA) return c;
            const text = await referenceText(c.id);
            const { segA, segB } = cmpHighlight(u.snippet || "", text);
            c.segA = segA;
            c.segB = segB;
            // Both directions, reported separately: how much of the
            // snippet the reference accounts for, and how much of the
            // reference the snippet used up. A BSD-3 snippet covers
            // itself against both BSD-3 and BSD-4 references, but only
            // the BSD-3 body is itself ~fully consumed.
            c.a = commonalityScore(segA);
            c.b = commonalityScore(segB);
            return c;
          }

          async function ensureRanking() {
            if (rankCache.has(u.id)) return rankCache.get(u.id);
            const snippet = u.snippet || "";
            const r = await apiPost("/license/v1/reference/rank", {
              snippet,
              limit: RANK_LIMIT,
            });
            const ranked = (r.candidates || []).map((c) => ({
              id: c.spdx,
              score: c.score,
              contained: !!c.contained,
              exception: !!c.exception,
            }));
            // The scan's own suggestion leads the list, whatever
            // whole-text similarity thought of it: it is what the
            // "book as" field opens on and what the reference pane
            // shows first. A compound suggestion (`A OR B`, `X WITH
            // Y`) is kept whole -- the server returns every
            // component's body for it.
            // An opinion's answer goes in front of the suggestion: it
            // read the text rather than scoring it. A "no license"
            // opinion names nothing to book, so it adds no candidate.
            const lead = (id, flag, score) => {
              const at = ranked.findIndex((c) => c.id === id);
              const own = at >= 0 ? ranked.splice(at, 1)[0] : { id, score };
              own[flag] = true;
              ranked.unshift(own);
            };
            const sid = (u.suggested_spdx || "").trim();
            if (sid) lead(sid, "suggested", u.suggested_score || 0);
            const oid = ((u.opinion && u.opinion.spdx) || "").trim();
            if (oid) lead(oid, "opinion", u.opinion.confidence || 0);
            // GNU-family usage correction: -only and -or-later share
            // ONE body (the "any later version" phrase is in the
            // license's own how-to-apply appendix), so similarity
            // cannot distinguish them -- the discriminator is the
            // SNIPPET's grant. A header saying "or (at your option)
            // any later version" books -or-later; one without books
            // -only. The booked id flips accordingly; the reference
            // text is identical either way.
            const laterCue = /\bor\b[^.]{0,60}any later version/i.test(snippet);
            for (const c of ranked) {
              if (/\s/.test(c.id)) continue; // an expression is kept as written
              if (laterCue && /-only$/.test(c.id)) {
                c.id = c.id.replace(/-only$/, "-or-later");
                c.usage = "snippet grants any-later-version";
              } else if (!laterCue && /-or-later$/.test(c.id)) {
                c.id = c.id.replace(/-or-later$/, "-only");
                c.usage = "snippet grants no later version";
              }
            }
            // Correction can collapse sibling forms onto one id;
            // keep the best-scoring instance of each.
            const seen = new Set();
            const deduped = ranked.filter((c) =>
              seen.has(c.id) ? false : (seen.add(c.id), true));
            rankCache.set(u.id, deduped);
            return deduped;
          }

          // Typing any id into the field pulls that reference into
          // the pane directly -- including one the shortlist did not
          // rank, and including a `LicenseRef-` body SPDX never
          // published.
          spdxInput.addEventListener("change", async () => {
            const id = spdxInput.value.trim();
            if (!id) return;
            // The same out-of-order guard as showCandidate: a late text for
            // a typed id must not paint over a candidate arrowed to since.
            const mine = ++showToken;
            const text = await referenceText(id);
            if (mine !== showToken) return;
            if (!text) {
              navLabel.textContent = `${id}  (no reference text)`;
              referencePre.textContent =
                "no reference text for this id -- run `make license-corpus` to seed the full SPDX set";
              return;
            }
            const { segA, segB } = cmpHighlight(u.snippet || "", text);
            highlightAggregate(id);
            navLabel.textContent =
              `${id}  ${Math.round(commonalityScore(segA) * 100)}% of snippet / ` +
              `${Math.round(commonalityScore(segB) * 100)}% of reference  (typed)`;
            renderCompareSegments(snippetPre, segA);
            renderCompareSegments(referencePre, segB);
            scrollToFirstHit(snippetPre);
            scrollToFirstHit(referencePre);
          });

          let ranked = null;
          const refPrev = h(
            "button",
            { class: "act scan-tab-nav", title: "previous reference (Left)" },
            "<",
          );
          const refNext = h(
            "button",
            { class: "act scan-tab-nav", title: "next reference (Right)" },
            ">",
          );
          // Exception texts compare fine but do not book alone: SPDX
          // exceptions ride `<license> WITH <exception>`. The server
          // flags them (it has the real SPDX exception list); the
          // name test only has to cover a typed id.
          const isException = (id) =>
            !/\s/.test(id) && (/exception/i.test(id) || /^Linux-syscall-note$/.test(id));
          // Guards against an out-of-order render: a slow alignment
          // for a candidate the reviewer has already arrowed past
          // must not paint over the current one.
          let showToken = 0;
          async function showCandidate() {
            if (!ranked || !ranked.length) {
              highlightAggregate(null);
              navLabel.textContent = "no reference candidates";
              referencePre.textContent = "";
              return;
            }
            const c = ranked[refIdx];
            const mine = ++showToken;
            highlightAggregate(c.id);
            const exc = c.exception != null ? c.exception : isException(c.id);
            navLabel.textContent =
              `${c.id}  (${refIdx + 1}/${ranked.length})` +
              (c.opinion ? "  [opinion]" : "") +
              (c.suggested ? "  [suggested]" : "") + (exc ? "  [exception]" : "");
            navLabel.title = exc
              ? `${c.id} is a license EXCEPTION -- book as <license> WITH ${c.id}`
              : c.usage
                ? `usage form chosen from the snippet: ${c.usage}`
                : "";
            if (exc) {
              // Compose rather than clobber: a plain license already
              // in the field gains the WITH rider; otherwise leave
              // the reviewer's text alone.
              const cur = spdxInput.value.trim();
              if (cur && !/\sWITH\s/i.test(cur) && !isException(cur) && !/\s(AND|OR)\s/.test(cur)) {
                spdxInput.value = `${cur} WITH ${c.id}`;
              }
            } else {
              spdxInput.value = c.id;
            }
            refPrev.disabled = refIdx === 0;
            refNext.disabled = refIdx >= ranked.length - 1;
            await ensureSegments(c);
            if (mine !== showToken) return;
            navLabel.textContent =
              `${c.id}  ${Math.round(c.a * 100)}% of snippet / ` +
              `${Math.round(c.b * 100)}% of reference  (${refIdx + 1}/${ranked.length})` +
              (c.opinion ? "  [opinion]" : "") +
              (c.suggested ? "  [suggested]" : "") +
              (c.contained ? "  [contained]" : "") +
              (exc ? "  [exception]" : "");
            renderCompareSegments(snippetPre, c.segA);
            renderCompareSegments(referencePre, c.segB);
            scrollToFirstHit(snippetPre);
            scrollToFirstHit(referencePre);
          }
          const step = (delta) => {
            if (!ranked || !ranked.length) return;
            const ni = Math.max(0, Math.min(ranked.length - 1, refIdx + delta));
            if (ni === refIdx) return;
            refIdx = ni;
            showCandidate();
          };
          stepRef = step;
          refPrev.onclick = () => step(-1);
          refNext.onclick = () => step(1);

          panel.appendChild(h(
            "div",
            { class: "compare-body scan-book-body" },
            h(
              "div",
              { class: "compare-pane" },
              h("h3", null, "unidentified snippet"),
              snippetPre,
            ),
            h(
              "div",
              { class: "compare-pane" },
              h("div", { class: "book-nav" }, refPrev, navLabel, refNext),
              referencePre,
            ),
          ));
          if (labels.length > 1) {
            panel.appendChild(h("div", { class: "muted scan-unknown-labels" },
              ellipsize(labels.join("  "), 400)));
          }
          if (u.resolved_at) {
            panel.appendChild(h(
              "div",
              { class: "book-footer" },
              h("span", { class: "muted" },
                "booked as a candidate pattern -- it matches future scans once " +
                "promoted; this row's computed aggregate updates on the next " +
                "re-scan, or resolve the row to set the final SPDX now"),
            ));
          } else {
            panel.appendChild(h(
              "div",
              { class: "book-footer" },
              h("span", { class: "muted" }, "book as: "),
              spdxInput,
              h(
                "button",
                {
                  class: "act ok",
                  onclick: async (ev) => {
                    const btn = ev.currentTarget;
                    const spdx = spdxInput.value.trim();
                    if (!spdx) return;
                    btn.disabled = true;
                    try {
                      await apiPost(
                        `/license/v1/unknowns/${encodeURIComponent(u.id)}/resolve`,
                        { spdx },
                      );
                      u.resolved_at = "just now";
                      u.resolved_spdx = spdx;
                      renderBookedLine();
                      advanceToNextUnbooked();
                      renderTabs();
                    } catch (e) {
                      btn.disabled = false;
                      await modalInfo("book failed", String((e && e.message) || e));
                    }
                  },
                },
                "book pattern",
              ),
              h(
                "button",
                {
                  class: "act no",
                  title:
                    "This snippet is not a license (a reference, mention, or " +
                    "boilerplate). Suppress it: it never resurfaces and adds " +
                    "nothing to any package SPDX. Reversible from the " +
                    "excluded list.",
                  onclick: async (ev) => {
                    const btn = ev.currentTarget;
                    btn.disabled = true;
                    try {
                      await apiPost(
                        `/license/v1/unknowns/${encodeURIComponent(u.id)}/exclude`,
                        {},
                      );
                      u.resolved_at = "just now";
                      u.resolved_spdx = "(no license)";
                      renderBookedLine();
                      advanceToNextUnbooked();
                      renderTabs();
                    } catch (e) {
                      btn.disabled = false;
                      await modalInfo("exclude failed", String((e && e.message) || e));
                    }
                  },
                },
                "no license",
              ),
            ));
          }

          ensureRanking()
            .then((r) => {
              ranked = r;
              refIdx = 0; // server's best-scoring candidate first
              showCandidate();
            })
            .catch((e) => {
              navLabel.textContent =
                `reference ranking unavailable: ${(e && e.message) || e}`;
              referencePre.textContent = "";
            });
        }

        // Book every open unknown whose opinion reaches a chosen confidence
        // as that opinion says, after a confirm listing what each books.
        const bulk = h("div", { class: "scan-opinion-bulk" });
        let bulkMin = "0.9";
        function renderBulk() {
          clear(bulk);
          if (!groups.some((g) => g.u.opinion)) return;
          const hits = groups.filter((g) => !g.u.resolved_at && g.u.opinion && (g.u.opinion.confidence || 0) >= Number(bulkMin));
          const pct = Math.round(Number(bulkMin) * 100);
          const pick = h(
            "select",
            { onchange: (ev) => { bulkMin = ev.target.value; renderBulk(); } },
            OPINION_MINS.map((m) => h("option", m === bulkMin ? { value: m, selected: "selected" } : { value: m }, `${Math.round(Number(m) * 100)}% or more`)),
          );
          const btn = h(
            "button",
            {
              class: "act ok",
              disabled: !hits.length,
              title: "book each as its opinion says: the SPDX it names, or no license for a null one",
              onclick: async () => {
                const by = new Map();
                for (const g of hits) {
                  const k = (g.u.opinion.spdx || "").trim() || "(no license)";
                  by.set(k, (by.get(k) || 0) + 1);
                }
                const ok = await modalConfirm({
                  title: `accept ${hits.length} opinions`,
                  message: h(
                    "div",
                    null,
                    h("p", { class: "modal-msg" }, `Book each unknown whose opinion is ${pct}% or more as that opinion says:`),
                    h("ul", null, [...by].map(([k, n]) => h("li", { class: "mono" }, `${k}: ${n}`))),
                  ),
                  confirmLabel: `accept ${hits.length}`,
                });
                if (!ok) return;
                btn.disabled = true;
                let failed = null;
                for (const g of hits) {
                  const u = g.u;
                  const spdx = (u.opinion.spdx || "").trim();
                  try {
                    if (spdx) await apiPost(`/license/v1/unknowns/${encodeURIComponent(u.id)}/resolve`, { spdx });
                    else await apiPost(`/license/v1/unknowns/${encodeURIComponent(u.id)}/exclude`, {});
                    u.resolved_at = "just now";
                    u.resolved_spdx = spdx || "(no license)";
                  } catch (e) {
                    failed = `${g.labels[0]}: ${(e && e.message) || e}`;
                    break;
                  }
                }
                renderBookedLine();
                renderTabs();
                if (failed) await modalInfo("accept stopped", failed);
              },
            },
            `accept ${hits.length} matching`,
          );
          bulk.append(h("span", { class: "muted" }, "opinions at "), pick, btn);
        }

        body.appendChild(bulk);
        body.appendChild(strip);
        body.appendChild(panel);
        arrowNav = (delta, shifted) => {
          if (shifted) stepTab(delta);
          else if (stepRef) stepRef(delta);
        };
        renderTabs();
      })
      .catch((e) => {
        clear(body);
        body.appendChild(renderError(e));
      });
  }

  // Earlier human decisions on the same package, newest first: a
  // re-review after an upgrade starts from the last rationale, not a
  // blank box. rows: [{when, verdict, by, text}].
  function priorDecisionsHint(rows, title) {
    if (!rows.length) return null;
    return h("div", { class: "prior-decisions" }, [
      h("div", { class: "muted" }, title),
      h("table", null, h("tbody", null, rows.slice(0, 8).map((r) =>
        h("tr", null, [
          h("td", { class: "mono muted" }, String(r.when || "").slice(0, 10)),
          h("td", { class: "mono", title: r.verdict }, ellipsize(r.verdict, 40)),
          h("td", { class: "mono muted" }, r.by || "?"),
          h("td", { title: r.text || "" },
            r.text ? ellipsize(r.text, 160) : h("span", { class: "muted" }, "(no note)")),
        ]),
      ))),
    ]);
  }

  function priorRationaleChips(rows, max) {
    const seen = new Set();
    const out = [];
    for (const r of rows) {
      const text = (r.text || "").trim();
      if (!text || seen.has(text)) continue;
      seen.add(text);
      out.push({
        text,
        node: h("span", null, "earlier: ", ellipsize(text, 60)),
        title: `${text} -- ${r.by || "?"} ${String(r.when || "").slice(0, 10)}`,
      });
      if (out.length >= (max || 6)) break;
    }
    return out;
  }

  // Every license_scans row per recipe, from the last full list or
  // target page that loaded them. Old sha-sets stay in the journal, so
  // this is where the previous version's verdict is found.
  let licenseHistoryByRecipe = null;
  function rememberLicenseHistory(rows) {
    if (!licenseHistoryByRecipe) licenseHistoryByRecipe = new Map();
    const byRecipe = new Map();
    for (const r of rows) {
      if (!byRecipe.has(r.recipe)) byRecipe.set(r.recipe, []);
      byRecipe.get(r.recipe).push(r);
    }
    for (const [k, v] of byRecipe) licenseHistoryByRecipe.set(k, v);
  }
  async function licenseHistoryFor(recipe) {
    if (!licenseHistoryByRecipe || !licenseHistoryByRecipe.has(recipe)) {
      try {
        const all = await apiGet("/designer/v1/license-scans");
        licenseHistoryByRecipe = new Map();
        rememberLicenseHistory((all && all.license_scans) || []);
      } catch (_) {
        return [];
      }
    }
    return licenseHistoryByRecipe.get(recipe) || [];
  }

  // Curator decision on an ambiguous scan: the final SPDX aggregate.
  // Offered as canned chips: the computed value (never NOASSERTION),
  // the recipe's own license_hint, earlier resolved verdicts, and the
  // scan's unbooked suggestions. A NOASSERTION scan prefills from the
  // license_hint.
  async function licenseScanResolve(s, bookedUnknowns) {
    const prior = (await licenseHistoryFor(s.recipe))
      .filter((r) => r.id !== s.id && r.status === "resolved")
      .sort((a, b) =>
        String(b.resolved_at || b.attached_at).localeCompare(String(a.resolved_at || a.attached_at)))
      .map((r) => ({
        when: r.resolved_at || r.attached_at,
        verdict: r.aggregate,
        by: r.resolved_by,
        text: r.note,
      }));
    // Pre-fill = computed aggregate + everything the curator BOOKED
    // from this scan's evidence (each booked unknown points at its
    // pattern's SPDX) -- the review session's conclusions, assembled.
    // The booked terms are read from the live unknowns array the
    // evidence modal already holds (passed in); we never re-fetch the
    // scan detail here -- a kernel-class scan's unknowns blob is
    // multi-MB and would stall the tab. Entry points without a review
    // session (target page, #/license list) pass nothing and prefill
    // from the computed aggregate alone.
    let prefill = s.aggregate !== "NOASSERTION" ? s.aggregate : "";
    const bookedTerms = [...new Set(
      (bookedUnknowns || [])
        .map((u) => u.resolved_spdx)
        .filter(Boolean)
        // The exclude-as-"no license" path stamps a non-SPDX sentinel
        // on the unknown; it is not an aggregate term.
        .filter((spdx) => spdx !== "(no license)")
        // Skip ids the computed aggregate already carries.
        .filter((spdx) => !(s.aggregate || "").includes(spdx))
        // Compound expressions need parens inside an AND chain.
        .map((spdx) => (/\sOR\s/.test(spdx) ? `(${spdx})` : spdx)),
    )];
    if (bookedTerms.length) {
      prefill = prefill
        ? `${prefill} AND ${bookedTerms.join(" AND ")}`
        : bookedTerms.join(" AND ");
    }
    // The composition, booked contributions highlighted: the
    // reviewer sees which parts of the prefill are their own
    // session's bookings vs the machine's computed value. Fresh
    // node per use (hint line + canned chip face).
    const mixNode = () =>
      h(
        "span",
        { class: "mono" },
        s.aggregate !== "NOASSERTION" ? h("span", null, s.aggregate) : null,
        bookedTerms.flatMap((t, i) => [
          s.aggregate !== "NOASSERTION" || i > 0 ? h("span", null, " AND ") : null,
          h("mark", { class: "booked-term", title: "booked this session" }, t),
        ]),
      );
    // What the recipe itself declares. For a NOASSERTION scan it is
    // the only starting point there is, so it becomes the prefill.
    const declared = (s.license_hint || "").trim();
    if (!prefill && declared) prefill = declared;
    // The scan's own low-confidence suggestions not yet booked: one
    // chip each, most files first.
    const suggestionFiles = new Map();
    for (const u of bookedUnknowns || []) {
      const sid = (u.suggested_spdx || "").trim();
      if (sid && !u.resolved_at) {
        suggestionFiles.set(sid, (suggestionFiles.get(sid) || 0) + (u.occurrences || 1));
      }
    }
    const suggestions = [...suggestionFiles.entries()]
      .sort((a, b) => b[1] - a[1])
      .map(([sid]) => sid)
      .slice(0, 6);
    const opinionFiles = new Map();
    for (const u of bookedUnknowns || []) {
      const oid = ((u.opinion && u.opinion.spdx) || "").trim();
      if (oid && !u.resolved_at) {
        opinionFiles.set(oid, (opinionFiles.get(oid) || 0) + (u.occurrences || 1));
      }
    }
    const opinions = [...opinionFiles.entries()]
      .sort((a, b) => b[1] - a[1])
      .map(([oid]) => oid)
      .slice(0, 6);
    const hint = h(
      "div",
      { class: "resolve-mix" },
      mixNode(),
      declared
        ? h("div", null, "recipe declares: ", h("span", { class: "mono" }, declared))
        : h("div", { class: "muted" }, "recipe declares no license_hint on record (re-scan to record it)"),
      priorDecisionsHint(prior, "earlier verdicts for this recipe:"),
    );
    const canned = [];
    const offered = new Set();
    const offer = (item) => {
      const text = typeof item === "string" ? item : item.text;
      if (!text || offered.has(text)) return;
      offered.add(text);
      canned.push(item);
    };
    if (prefill) {
      offer(bookedTerms.length ? { text: prefill, node: mixNode() } : prefill);
    }
    if (s.aggregate && s.aggregate !== "NOASSERTION") offer(s.aggregate);
    if (declared) {
      offer({ text: declared, node: h("span", null, "recipe: ", h("span", { class: "mono" }, declared)) });
    }
    for (const r of prior.slice(0, 3)) {
      offer({
        text: r.verdict,
        node: h("span", null, "earlier: ", h("span", { class: "mono" }, ellipsize(r.verdict, 60))),
        title: `${r.verdict} -- ${r.by || "?"} ${String(r.when || "").slice(0, 10)}`,
      });
    }
    for (const oid of opinions) {
      offer({ text: oid, node: h("span", null, "opinion: ", h("span", { class: "mono" }, oid)) });
    }
    for (const sid of suggestions) {
      offer({ text: sid, node: h("span", null, "suggested: ", h("span", { class: "mono" }, sid)) });
    }
    const v = await modalForm({
      title: `resolve license for ${s.recipe}`,
      submitLabel: "resolve",
      fields: [
        {
          key: "aggregate",
          label: `final SPDX aggregate (reason: ${s.review_reason || "?"})`,
          hint,
          required: true,
          value: prefill,
          // Kernel-class aggregates run to thousands of chars; a
          // single-line input is unusable. Wrap + scroll.
          kind: "textarea",
          mono: true,
          rows: 6,
          canned,
        },
        {
          key: "note",
          label: "note",
          required: false,
          kind: "textarea",
          rows: 2,
          canned: priorRationaleChips(prior),
        },
      ],
    });
    if (!v) return false;
    const body = { aggregate: v.aggregate.trim() };
    if (v.note && v.note.trim()) body.note = v.note.trim();
    return apiPost(`/designer/v1/license-scans/${encodeURIComponent(s.id)}/resolve`, body);
  }

  // Review buckets, in the operator's vocabulary. "pending" is the work
  // queue (seeded, not yet human-reviewed, not matching); "active" is
  // reviewed + live in the matcher. The two terminal buckets split by how
  // the pattern died: "rejected" was a candidate turned down at review
  // (never went live); "retired" was once active and later pulled. Both
  // are status=retired in the journal; retired_from disambiguates.
  // Inaction alone defines pending -- there is no separate defer state.
  function licenseBucket(p) {
    if (p.status === "proposed" || p.status === "curated") return "active";
    if (p.status === "retired") {
      return p.retired_from === "candidate" ? "rejected" : "retired";
    }
    return "pending"; // candidate (or anything unexpected) needs review
  }

  function renderLicenseCorpus(_stats, patterns) {
    const wrap = h("div", { class: "license-corpus" });
    const audit = h("div", { class: "license-corpus" });
    const buckets = { pending: [], active: [], rejected: [], retired: [] };
    for (const p of patterns) buckets[licenseBucket(p)].push(p);
    // Counts come from the patterns themselves so the rejected/retired
    // split stays accurate (corpus_stats only knows status=retired).
    wrap.appendChild(
      h("p", { class: "corpus-stats" },
        `pending ${buckets.pending.length}  |  active ${buckets.active.length}` +
        `  |  rejected ${buckets.rejected.length}  |  retired ${buckets.retired.length}` +
        `  |  total ${patterns.length}`),
    );
    // Pending is a FIFO queue -- oldest first, so review works through
    // the backlog in order and nothing lingers unseen at the bottom.
    buckets.pending.sort((a, b) =>
      String(a.created_at).localeCompare(String(b.created_at)));
    const byDecided = (a, b) =>
      String(b.decided_at || "").localeCompare(String(a.decided_at || ""));
    buckets.active.sort(byDecided);
    buckets.rejected.sort(byDecided);
    buckets.retired.sort(byDecided);

    wrap.appendChild(renderPendingSection(buckets.pending));
    audit.appendChild(
      buckets.active.length ? renderActiveSection(buckets.active) : emptySection("active patterns", "no active patterns"),
    );
    audit.appendChild(
      buckets.rejected.length
        ? renderTerminalSection("rejected patterns", buckets.rejected)
        : emptySection("rejected patterns", "no rejected patterns"),
    );
    audit.appendChild(
      buckets.retired.length
        ? renderTerminalSection("retired patterns", buckets.retired)
        : emptySection("retired patterns", "no retired patterns"),
    );
    return { review: wrap, audit };
  }

  function licensePromote(p) {
    return apiPost(`/license/v1/patterns/${encodeURIComponent(p.id)}/promote`, {});
  }
  async function licenseRetire(p) {
    const v = await modalForm({
      title: `retire pattern ${p.spdx || ""}`,
      submitLabel: "retire",
      danger: true,
      fields: [
        {
          key: "reason",
          label: "reason",
          required: true,
          canned: ["bad match", "too generic"],
        },
      ],
    });
    if (!v) return false;
    return apiPost(`/license/v1/patterns/${encodeURIComponent(p.id)}/retire`, {
      reason: v.reason.trim(),
    });
  }
  // SPDX expression cell shared by every license-pattern table: capped
  // (compound expressions run long) with the full id on hover, and a
  // CSS max-width backstop so the column can't blow the table wide.
  function licenseSpdxCell(spdx) {
    return h("td", { class: "spdx", title: spdx || "" },
      ellipsize(spdx || "--", 28));
  }
  function licenseSnippetCell(p) {
    return h(
      "td",
      { class: "snippet" },
      h(
        "a",
        {
          href: "#",
          class: "snippet-link",
          title: "compare the matched snippet against the reference license",
          onclick: (ev) => {
            ev.preventDefault();
            openLicenseCompareModal(p);
          },
        },
        ellipsize(p.snippet_head || "(empty)", 48),
      ),
    );
  }
  // Relative review time with the exact timestamp on hover.
  function whenCell(iso) {
    return h("td", { class: "muted", title: iso || "" }, iso ? fmtAgo(iso) : "--");
  }
  // A section past FILTER_MIN rows gets the q: box; a short one would only
  // carry an empty control.
  const FILTER_MIN = 10;

  // An empty part keeps its tab, so a page's split bar is the same
  // whatever the data.
  function emptySection(title, note) {
    return h("div", { class: "license-section" }, h("h3", null, `${title} (0)`), h("p", { class: "empty" }, note));
  }

  function licenseSection(title, count, headerCells, rows) {
    const table = h(
      "table",
      { class: "license-patterns" },
      h("thead", null, h("tr", null, headerCells.map((c) => h("th", null, c)))),
      h("tbody", null, rows),
    );
    return h(
      "div",
      { class: "license-section" },
      h("h3", null, `${title} (${count})`),
      rows.length > FILTER_MIN ? filterPanel(table) : table,
    );
  }

  // Pending = the review queue. Every row is unreviewed; the "source"
  // column names the seeder (machine) so it can never be mistaken for a
  // human review. Accept (correct -> active) or reject (wrong) dequeues.
  function renderPendingSection(rows) {
    if (!rows.length) return emptySection("patterns needing review", "nothing awaiting review -- queue clear");
    const body = rows.map((p) =>
      h(
        "tr",
        null,
        h("td", { class: "actions" }, [
          decideBtn("accept", "ok", () => licensePromote(p)),
          decideBtn("reject", "no", () => licenseRetire(p)),
        ]),
        licenseSpdxCell(p.spdx),
        licenseSnippetCell(p),
        h("td", { class: "muted" }, `seeded by ${p.created_by || "?"}`),
      ),
    );
    return licenseSection("patterns needing review", rows.length,
      ["actions", "spdx", "snippet", "source"], body);
  }

  // Active = reviewed and live in the matcher (proposed or curated). The
  // reviewer + when stamp is the record that you handled it. Proposed
  // rows still promote (-> curated, hit-gated); curated rows only retire.
  function renderActiveSection(rows) {
    const body = rows.map((p) => {
      const actions = p.status === "curated"
        ? decideBtn("retire", "no", () => licenseRetire(p))
        : [
            decideBtn("promote", "ok", () => licensePromote(p)),
            decideBtn("retire", "no", () => licenseRetire(p)),
          ];
      return h(
        "tr",
        null,
        h("td", { class: "actions" }, actions),
        licenseSpdxCell(p.spdx),
        licenseSnippetCell(p),
        h("td", null, p.status),
        h("td", null, String(p.hit_count != null ? p.hit_count : 0)),
        h("td", null, p.decided_by || "?"),
        whenCell(p.decided_at),
      );
    });
    return licenseSection("active patterns", rows.length,
      ["actions", "spdx", "snippet", "state", "hits", "reviewed by", "when"], body);
  }

  // Terminal buckets (rejected / retired). Both are status=retired; they
  // differ only in whether the pattern had ever gone active. No actions
  // -- terminal. The reason is the why-it-was-killed record kept for
  // audit.
  function renderTerminalSection(title, rows) {
    const body = rows.map((p) =>
      h(
        "tr",
        null,
        licenseSpdxCell(p.spdx),
        licenseSnippetCell(p),
        h("td", null, p.decided_by || "?"),
        whenCell(p.decided_at),
        h("td", { class: "muted reason", title: p.retire_reason || "" },
          ellipsize(p.retire_reason || "--", 40)),
      ),
    );
    return licenseSection(title, rows.length,
      ["spdx", "snippet", "reviewed by", "when", "reason"], body);
  }

  // Side-by-side review modal for one license pattern: the matched
  // header snippet on the left, the canonical SPDX reference text on the
  // right, so the operator can eyeball the diff before promote/retire.
  // The truncated `snippet_head` in the table row isn't enough to judge
  // a match. Built on dialogShell, so Esc / backdrop-click / a route
  // change all tear it down. Both panes load from the per-pattern detail endpoint
  // (full snippet_text + corpus reference_text, null when the spdx has
  // no bundled template).
  function openLicenseCompareModal(p) {
    const shell = dialogShell(`${p.spdx || "(no spdx)"} -- ${p.status}`, null, {
      cls: "modal-license-compare",
      bare: true,
      anchored: false,
    });
    const close = shell.finish;
    const snippetPre = h("pre", { class: "compare-text" }, "loading...");
    const referencePre = h("pre", { class: "compare-text" }, "loading...");
    const body = h(
      "div",
      { class: "compare-body" },
      h(
        "div",
        { class: "compare-pane" },
        h("h3", null, "matched snippet"),
        snippetPre,
      ),
      h(
        "div",
        { class: "compare-pane" },
        h("h3", null, `reference (${p.spdx || "?"})`),
        referencePre,
      ),
    );
    // Decide without leaving the comparison: the same
    // accept/reject the table row offers, bottom right.
    const finishDecision = () => {
      close();
      route({ keepScroll: true });
    };
    const bucket = licenseBucket(p);
    const decisionBtns = [];
    if (bucket === "pending") {
      decisionBtns.push(decideBtn("accept", "ok", () => licensePromote(p), finishDecision));
      decisionBtns.push(decideBtn("reject", "no", () => licenseRetire(p), finishDecision));
    } else if (bucket === "active") {
      if (p.status === "proposed") {
        decisionBtns.push(decideBtn("promote", "ok", () => licensePromote(p), finishDecision));
      }
      decisionBtns.push(decideBtn("retire", "no", () => licenseRetire(p), finishDecision));
    }
    shell.dialog.appendChild(body);
    if (decisionBtns.length) {
      shell.dialog.appendChild(h("div", { class: "modal-actions" }, decisionBtns));
    }

    apiGet(`/license/v1/patterns/${encodeURIComponent(p.id)}`)
      .then((d) => {
        const snip = d.snippet_text || "(empty)";
        if (d.reference_text) {
          // Reference bodies in the corpus are stored as unwrapped
          // long-line paragraphs; hard-wrap for readability. The
          // snippet is left as-is -- it's a tight captured header and
          // its own line breaks are meaningful.
          const ref = cmpWrap(d.reference_text, CMP_WRAP_COLS);
          const { segA, segB } = cmpHighlight(snip, ref);
          renderCompareSegments(snippetPre, segA);
          renderCompareSegments(referencePre, segB);
          // The matching block can sit far down the reference (e.g. a
          // license's trailing "How to Apply" appendix); bring the first
          // hit in each pane into view rather than leaving both at the top.
          scrollToFirstHit(snippetPre);
          scrollToFirstHit(referencePre);
        } else {
          snippetPre.textContent = snip;
          referencePre.textContent =
            `(no reference template bundled for ${d.spdx || "this spdx"})`;
          referencePre.classList.add("muted");
        }
      })
      .catch((e) => {
        snippetPre.textContent = `(detail fetch failed: ${e})`;
      });
  }

  // Word-level common-block highlighter for the compare modal. Both
  // texts are tokenized into word / gap tokens; the words are LCS-
  // aligned, and only runs of >= CMP_MIN_RUN words that stay contiguous
  // on *both* sides are marked -- so solid shared blocks light up while
  // scattered stopword coincidences ("the", "of") do not. Returns a
  // {hit} segment list per side for renderCompareSegments. The O(n*m)
  // table is capped; past CMP_MAX_CELLS both sides render unmarked
  // rather than stalling the UI (snippet patterns are small, but a
  // whole-LICENSE-file snippet against full GPL could blow up).
  const CMP_MIN_RUN = 3;
  // LCS budget: cells = snippet-words x reference-words, Int32Array
  // of that size (9M = 36 MB, ~100ms). Full license bodies against
  // full snippets (LGPL-3.0: ~7800 words) fit; anything bigger
  // degrades to a clamped prefix instead of silently unmarked text.
  const CMP_MAX_CELLS = 9000000;
  const CMP_WRAP_COLS = 72;

  // fmt -72-ish hard wrap for the reference pane: reflow each line's
  // words to the column budget, preserve blank lines, never split a
  // single over-long token (URLs stay intact and just overflow). Lines
  // already within budget pass through verbatim so existing layout is
  // kept. Wrapping only touches inter-word whitespace, so the word-LCS
  // highlight aligns identically to the unwrapped text.
  function cmpWrap(text, width) {
    const out = [];
    for (const line of text.split("\n")) {
      if (line.length <= width) {
        out.push(line);
        continue;
      }
      let cur = "";
      for (const word of line.split(/\s+/).filter((w) => w.length)) {
        if (cur === "") cur = word;
        else if (cur.length + 1 + word.length <= width) cur += " " + word;
        else {
          out.push(cur);
          cur = word;
        }
      }
      out.push(cur);
    }
    return out.join("\n");
  }

  function cmpTokenize(text) {
    const toks = [];
    const re = /\s+|\S+/g;
    let m;
    while ((m = re.exec(text)) !== null) {
      const raw = m[0];
      if (/^\s/.test(raw)) {
        toks.push({ raw, norm: null });
      } else {
        const norm = raw
          .toLowerCase()
          .replace(/^[^a-z0-9]+/, "")
          .replace(/[^a-z0-9]+$/, "");
        toks.push({ raw, norm: norm || null });
      }
    }
    return toks;
  }

  // LCS over two normalized-word arrays. Returns the matched index
  // pairs [ai, bi] in increasing order. Table is row-major (n+1)x(m+1).
  function cmpLcsPairs(a, b) {
    const n = a.length;
    const mm = b.length;
    const W = mm + 1;
    const dp = new Int32Array((n + 1) * W);
    for (let i = n - 1; i >= 0; i--) {
      for (let j = mm - 1; j >= 0; j--) {
        dp[i * W + j] =
          a[i] === b[j]
            ? dp[(i + 1) * W + (j + 1)] + 1
            : Math.max(dp[(i + 1) * W + j], dp[i * W + (j + 1)]);
      }
    }
    const pairs = [];
    let i = 0;
    let j = 0;
    while (i < n && j < mm) {
      if (a[i] === b[j]) {
        pairs.push([i, j]);
        i++;
        j++;
      } else if (dp[(i + 1) * W + j] >= dp[i * W + (j + 1)]) {
        i++;
      } else {
        j++;
      }
    }
    return pairs;
  }

  // A gap token (whitespace or pure punctuation) between two marked
  // words joins the run, so a highlighted block reads as one continuous
  // span instead of word-islands separated by un-marked spaces.
  function cmpFillGaps(toks, hit) {
    for (let i = 1; i < toks.length - 1; i++) {
      if (toks[i].norm === null && hit[i - 1] && hit[i + 1]) hit[i] = true;
    }
  }

  function cmpSegments(toks, hit) {
    const segs = [];
    for (let i = 0; i < toks.length; i++) {
      const last = segs[segs.length - 1];
      if (last && last.hit === hit[i]) last.text += toks[i].raw;
      else segs.push({ text: toks[i].raw, hit: hit[i] });
    }
    return segs;
  }

  function cmpHighlight(snippetText, referenceText) {
    const ta = cmpTokenize(snippetText);
    const tb = cmpTokenize(referenceText);
    const wa = [];
    const wb = [];
    ta.forEach((t, idx) => {
      if (t.norm) wa.push({ tok: idx, norm: t.norm });
    });
    tb.forEach((t, idx) => {
      if (t.norm) wb.push({ tok: idx, norm: t.norm });
    });
    const hitA = new Array(ta.length).fill(false);
    const hitB = new Array(tb.length).fill(false);
    if (wa.length && wb.length) {
      // Over-budget pairs clamp rather than bail: keep the snippet
      // whole (it is what the reviewer reads) and trim the
      // reference tail; if the snippet alone is enormous, trim it
      // too. License bodies align from the top, so the prefix
      // carries the comparison.
      let ea = wa;
      let eb = wb;
      if (ea.length * eb.length > CMP_MAX_CELLS) {
        eb = wb.slice(0, Math.max(200, Math.floor(CMP_MAX_CELLS / ea.length)));
        if (ea.length * eb.length > CMP_MAX_CELLS) {
          ea = wa.slice(0, Math.floor(CMP_MAX_CELLS / eb.length));
        }
      }
      const pairs = cmpLcsPairs(
        ea.map((x) => x.norm),
        eb.map((x) => x.norm),
      );
      let runStart = 0;
      for (let k = 1; k <= pairs.length; k++) {
        const cont =
          k < pairs.length &&
          pairs[k][0] === pairs[k - 1][0] + 1 &&
          pairs[k][1] === pairs[k - 1][1] + 1;
        if (!cont) {
          if (k - runStart >= CMP_MIN_RUN) {
            for (let r = runStart; r < k; r++) {
              hitA[ea[pairs[r][0]].tok] = true;
              hitB[eb[pairs[r][1]].tok] = true;
            }
          }
          runStart = k;
        }
      }
      cmpFillGaps(ta, hitA);
      cmpFillGaps(tb, hitB);
    }
    return { segA: cmpSegments(ta, hitA), segB: cmpSegments(tb, hitB) };
  }

  function renderCompareSegments(pre, segs) {
    clear(pre);
    for (const s of segs) {
      if (s.hit) pre.appendChild(h("mark", { class: "cmp-hit" }, s.text));
      else pre.appendChild(document.createTextNode(s.text));
    }
  }

  // Scroll a compare pane so its first highlighted block sits a little
  // below the top edge (a fifth of the pane height of context above), so
  // a match buried deep in the reference is visible on open. Uses
  // viewport-rect deltas so it works regardless of the pane's CSS
  // positioning; a no-hit pane is left at the top.
  function scrollToFirstHit(pre) {
    const mark = pre.querySelector("mark.cmp-hit");
    if (!mark) return;
    const preTop = pre.getBoundingClientRect().top;
    const markTop = mark.getBoundingClientRect().top;
    pre.scrollTop += markTop - preTop - pre.clientHeight * 0.2;
  }

  // -- Rust supply chain (read-only) ---------------------------------
  // Three gates over the rustlib: graph, each one a check that has to be
  // run by hand today. Spec: docs/components/dispatch-web.md.
  function fetchSupplyChain(repo) {
    return localData(`/local/supply-chain${repo ? `?repo=${encodeURIComponent(repo)}` : ""}`);
  }

  function scTable(headers, rows) {
    const table = h(
      "table",
      { class: "catalog-list" },
      h("thead", null, h("tr", null, ...headers.map((t) => h("th", null, t)))),
      h("tbody", null, ...rows),
    );
    return rows.length > FILTER_MIN ? filtered(table) : table;
  }

  // Verdict cell. Reuses renderOutcome so the glyph carries shape as
  // well as color (the colorblind backup the audit rows already rely
  // on) and no new palette enters the sheet. The word is there because
  // a shape alone does not say what was judged.
  function scStatus(outcome, label) {
    return h("td", { class: "sc-status" }, renderOutcome(outcome), " ", label);
  }

  // A count that is only interesting when it is not zero.
  function scCount(n, badClass) {
    return h("td", { class: "num" }, n ? h("span", { class: badClass }, String(n)) : "-");
  }

  function renderCoherence(repos) {
    const sec = h("section");
    sec.appendChild(h("h2", null, "coherence"));
    sec.appendChild(
      scTable(
        ["", "repo", "manifests", "crates", "consumers", "edges", "dangling"],
        repos.map((r) => {
          if (!r.available) {
            return h(
              "tr",
              null,
              scStatus("wait", "not measured"),
              h("td", null, r.repo),
              h("td", { class: "muted", colspan: "5", title: r.reason || "" }, "no resolve-index"),
            );
          }
          const t = r.totals;
          return h(
            "tr",
            null,
            t.dangling
              ? scStatus("fail", `${t.dangling} unbuildable`)
              : scStatus("ok", "coherent"),
            h("td", null, r.repo),
            h("td", { class: "num" }, String(t.manifests)),
            h("td", { class: "num" }, String(t.crates_provided)),
            h("td", { class: "num" }, String(t.consumers)),
            h("td", { class: "num" }, String(t.edges)),
            scCount(t.dangling, "err"),
          );
        }),
      ),
    );

    const dangling = [];
    for (const r of repos) {
      for (const d of r.dangling || []) dangling.push([r.repo, d]);
    }
    if (dangling.length) {
      sec.appendChild(h("h3", { class: "part" }, `dangling requires (${dangling.length})`));
      sec.appendChild(
        scTable(
          ["repo", "package", "version", "crate", "wants", "repo provides"],
          dangling.map(([repo, d]) =>
            h(
              "tr",
              null,
              h("td", null, repo),
              h("td", null, d.package),
              h("td", null, `${d.version}-${d.release}`),
              h("td", null, d.crate_name),
              h("td", { class: "err", title: d.wants }, d.wants.slice(0, 16)),
              h(
                "td",
                null,
                d.provided.length
                  ? d.provided.map((a) => a.slice(0, 16)).join(" ")
                  : h("span", { class: "err" }, "nothing -- crate is gone"),
              ),
            ),
          ),
        ),
      );
    }

    // Two packages providing one crate name is legal (coexisting semver
    // lines) but it is also the shape behind a --extern binding the wrong
    // rlib, which has cost a build here. Worth seeing, not an error.
    const shared = [];
    for (const r of repos) {
      for (const c of r.crates || []) {
        const names = new Set(c.providers.map((p) => p.package.split("/")[0]));
        if (names.size > 1) shared.push([r.repo, c, names]);
      }
    }
    if (shared.length) {
      sec.appendChild(h("h3", { class: "part" }, `shared providers (${shared.length})`));
      sec.appendChild(
        scTable(
          ["repo", "crate", "providers", "consumers"],
          shared.map(([repo, c, names]) =>
            h(
              "tr",
              null,
              h("td", null, repo),
              h("td", null, c.crate_name),
              h("td", { title: c.providers.map((p) => `${p.package} ${p.abi}`).join(" | ") },
                Array.from(names).join(", ")),
              h("td", { class: "num" }, String(c.consumers)),
            ),
          ),
        ),
      );
    }
    return sec;
  }

  // members excludes abandoned, so members === 0 means every member was
  // withdrawn. That plan holds nothing, but it will not flush anything
  // either -- calling it complete would promise a landing that has no
  // content behind it.
  function planStatus(p) {
    if (!p.members) return scStatus("discard", `all ${p.abandoned} withdrawn`);
    if (p.complete) return scStatus("ok", "will flush");
    return scStatus("run", `held on ${p.waiting_on.length}`);
  }

  function renderWaves(data) {
    const sec = h("section");
    sec.appendChild(h("h2", null, "wave heads"));
    if (data.waves_reason) {
      sec.appendChild(h("p", { class: "empty" }, `no wave heads: ${data.waves_reason}`));
      return sec;
    }
    if (!data.waves.length) {
      sec.appendChild(h("p", { class: "empty" }, "no live closure holds a plan"));
      return sec;
    }
    for (const w of data.waves) {
      sec.appendChild(
        h(
          "h3",
          null,
          h("a", { class: "id-closure", href: `#/closures/${encodeURIComponent(w.closure)}` }, w.closure),
          " ",
          h("span", { class: "muted" }, `[${w.state}]`),
          w.unplanned ? h("span", { class: "muted" }, ` +${w.unplanned} unplanned`) : null,
        ),
      );
      sec.appendChild(
        scTable(
          ["", "plan", "decided", "members", "abandoned", "held on"],
          w.plans.map((p) =>
            h(
              "tr",
              null,
              planStatus(p),
              h("td", { title: p.plan_id }, p.plan_id),
              h("td", { class: "num" }, String(p.decided)),
              h("td", { class: "num" }, String(p.members)),
              scCount(p.abandoned, "muted"),
              p.complete
                ? h("td", { class: "muted" }, "-")
                : h(
                    "td",
                    { class: "warn", title: p.waiting_on.join(" | ") },
                    `${p.waiting_on.length}: ${p.waiting_on.slice(0, 6).join(", ")}` +
                      (p.waiting_on.length > 6 ? ", ..." : ""),
                  ),
            ),
          ),
        ),
      );
    }
    return sec;
  }

  // Worst-first, because a row can be several of these at once and the
  // verdict has to be the one that needs acting on. unpinned is last:
  // it is missing coverage, not a defect.
  function driftStatus(t) {
    if (t.modified) return scStatus("fail", `${t.modified} modified`);
    if (t.unreadable) return scStatus("fail", `${t.unreadable} unreadable`);
    if (t.orphaned) return scStatus("warn", `${t.orphaned} orphaned`);
    if (t.unbuilt) return scStatus("wait", `${t.unbuilt} unbuilt`);
    if (t.unpinned) return scStatus("wait", `${t.unpinned} unpinned`);
    return scStatus("ok", "matches");
  }

  const DRIFT_ROW_OUTCOME = {
    modified: "fail",
    unreadable: "fail",
    orphaned: "warn",
    unbuilt: "wait",
  };

  function renderDrift(drift) {
    const sec = h("section");
    sec.appendChild(h("h2", null, "recipe drift"));
    sec.appendChild(
      scTable(
        ["", "repo", "compared", "clean", "modified", "unbuilt", "orphaned", "unpinned", "unreadable"],
        drift.map((d) => {
          if (!d.available) {
            return h(
              "tr",
              null,
              scStatus("wait", "not measured"),
              h("td", null, d.repo),
              h("td", { class: "muted", colspan: "7", title: d.reason || "" }, "not comparable"),
            );
          }
          const t = d.totals;
          return h(
            "tr",
            null,
            driftStatus(t),
            h("td", null, d.repo),
            h("td", { class: "num" }, String(t.compared)),
            h("td", { class: "num ok" }, String(t.clean)),
            scCount(t.modified, "err"),
            scCount(t.unbuilt, "warn"),
            scCount(t.orphaned, "warn"),
            scCount(t.unpinned, "muted"),
            scCount(t.unreadable, "err"),
          );
        }),
      ),
    );

    const rows = [];
    for (const d of drift) {
      for (const r of d.rows || []) rows.push([d.repo, r]);
    }
    if (!rows.length) {
      sec.appendChild(h("p", { class: "empty" }, "every comparable recipe matches the build it produced"));
      return sec;
    }
    const nvr = (v, r) => (v ? `${v}-${r}` : "-");
    sec.appendChild(h("h3", { class: "part" }, `drifted recipes (${rows.length})`));
    sec.appendChild(
      scTable(
        ["", "repo", "package", "built", "registry", "detail"],
        rows.map(([repo, r]) =>
          h(
            "tr",
            null,
            scStatus(DRIFT_ROW_OUTCOME[r.class] || "wait", r.class),
            h("td", null, repo),
            h("td", null, r.package),
            h("td", null, nvr(r.built_version, r.built_release)),
            h("td", null, nvr(r.registry_version, r.registry_release)),
            h("td", { class: "muted", title: r.detail || "" }, (r.detail || "").slice(0, 60)),
          ),
        ),
      ),
    );
    return sec;
  }

  async function viewSupplyChain(query) {
    const repo = query ? query.get("repo") : null;
    const root = h("section");
    root.appendChild(h("h1", null, "Rust supply chain"));
    const slot = h("div");
    root.appendChild(slot);
    slot.appendChild(renderLoading());
    let data;
    try {
      data = await fetchSupplyChain(repo);
    } catch (e) {
      clear(slot);
      slot.appendChild(
        h(
          "p",
          { class: "empty" },
          e.notConfigured
            ? `no supply chain: ${e.message}`
            : `supply chain failed: ${e.message}`,
        ),
      );
      return root;
    }
    clear(slot);
    slot.appendChild(renderCoherence(data.repos));
    slot.appendChild(renderWaves(data));
    slot.appendChild(renderDrift(data.drift));
    tabSplit(slot, "h2, h3.part");
    return root;
  }

  // Bumped by every route(): one that resolves after a newer one started
  // must not paint over it. paintedGen is the newest that did paint.
  let routeGen = 0;
  let paintedGen = 0;

  // opts.keepScroll: in-place refreshes (decision buttons, token
  // set/clear) re-render the current view and want the scroll
  // position held. Navigation (hashchange passes its Event here, which
  // lacks keepScroll) falls through to the natural top-of-page reset.
  // opts.soft: an auto-refresh re-render -- swap the rebuilt view in
  // only once it is ready, with no intervening loading placeholder, so
  // the current content does not blink out on every tick.
  async function route(opts) {
    const gen = ++routeGen;
    filterSeq = 0;
    // The card is positioned from a rect and anchored to a button this
    // repaint is about to drop, and a removed button fires no mouseleave.
    hideGateTip();
    const keepScroll = opts && opts.keepScroll === true;
    const soft = opts && opts.soft === true;
    const y = window.scrollY;
    closeStreams();
    const main = document.getElementById("main");
    if (!main) return;
    if (!soft) {
      clear(main);
      main.appendChild(renderLoading());
    }

    // Populate the federated-repo set once (cached) before any view paints, so
    // every id-repo name can be coloured cyan-if-remote synchronously.
    await ensureFederated();

    const raw = window.location.hash.replace(/^#\/?/, "");
    const [pathStr, queryStr] = raw.split("?", 2);
    // Decoded once here; every view encodes what it puts in a URL. Some
    // routes decoded and some did not, so a name needing an escape showed
    // "%2B" and 404ed after the view encoded it again.
    const parts = pathStr.split("/").filter(Boolean).map((seg) => {
      try {
        return decodeURIComponent(seg);
      } catch (_) {
        return seg;
      }
    });
    const query = new URLSearchParams(queryStr || "");
    let view;
    try {
      if (parts.length === 0 || parts[0] === "activity") {
        view = await viewActivity(query);
      } else if (parts[0] === "builds") {
        if (parts.length <= 1) view = await viewBuildsList();
        else view = await viewBuildDetail(parts[1]);
      } else if (parts[0] === "jobs" && parts[1]) {
        view = await viewJobDetail(parts[1]);
      } else if (parts[0] === "registries") {
        if (parts.length === 1) {
          view = await viewRegistries(query);
        } else if (parts.length === 3 && parts[2] === "recipes") {
          view = await viewRecipesList(parts[1]);
        } else if (parts.length === 4 && parts[2] === "recipes") {
          view = await viewRecipeDetail(parts[1], parts[3]);
        } else if (
          parts.length === 5 &&
          parts[2] === "recipes" &&
          parts[4] === "edit"
        ) {
          view = await viewRecipeEditor(parts[1], parts[3], query.get("closure") || undefined);
        } else {
          view = h(
            "section",
            null,
            h("h1", null, "Not found"),
            h("p", null, `no view for #/${raw}`),
          );
        }
      } else if (parts[0] === "recipes" && parts[1] === "new") {
        view = await viewRecipeNew(query);
      } else if (parts[0] === "candidates") {
        if (parts.length === 1) {
          view = await viewCandidates();
        } else if (
          parts.length === 3 ||
          (parts.length === 4 && parts[3] === "edit")
        ) {
          view = await viewCandidateEditor(
            parts[1],
            parts[2],
          );
        } else {
          view = h(
            "section",
            null,
            h("h1", null, "Not found"),
            h("p", null, `no view for #/${raw}`),
          );
        }
      } else if (parts[0] === "audit") {
        view = await viewAudit();
      } else if (parts[0] === "catalog") {
        view = await viewCatalog();
      } else if (parts[0] === "supply-chain") {
        view = await viewSupplyChain(query);
      } else if (parts[0] === "closures") {
        // #/closures/<name>/images/<composition>/<build> -- a build in the
        // closure's own image store.
        view =
          parts.length >= 5 && parts[2] === "images"
            ? await viewImageDetail(parts[3], parts[4], parts[1])
            : parts.length >= 2
              ? await viewClosureDetail(parts[1])
              : await viewClosures();
      } else if (parts[0] === "convergence") {
        view = await viewConvergence(parts[1] ? parts[1] : undefined);
      } else if (parts[0] === "designer") {
        if (parts.length === 1) {
          view = await viewDesigner();
        } else if (parts.length === 3 && parts[1] === "targets") {
          view = await viewDesignerTarget(parts[2], query);
        } else {
          view = h(
            "section",
            null,
            h("h1", null, "Not found"),
            h(
              "p",
              null,
              `no view for #/${raw} (designer needs #/designer or #/designer/targets/<id>)`,
            ),
          );
        }
      } else if (parts[0] === "license") {
        view = await viewLicenseCorpus();
      } else if (parts[0] === "cve") {
        if (parts.length >= 3 && parts[1] === "groups") {
          view = await viewCveGroupDetail(parts[2]);
        } else if (parts.length >= 3 && parts[1] === "packages") {
          view = await viewCvePackage(parts[2]);
        } else if (parts.length >= 3 && parts[1] === "vulns") {
          view = await viewCveVuln(parts[2], query);
        } else if (parts.length >= 2 && parts[1] === "identities") {
          view = await viewCveIdentities();
        } else if (parts.length >= 2 && parts[1] === "review") {
          view = await viewCveReview();
        } else if (parts.length >= 4 && parts[1] === "keys") {
          view = await viewCveKey(parts[2], parts.slice(3).join("/"));
        } else {
          view = await viewCveGroups();
        }
      } else if (parts[0] === "malware") {
        if (parts.length >= 3 && parts[1] === "scans") {
          view = await viewMalwareScanDetail(parts[2]);
        } else if (parts.length >= 2 && parts[1] === "rules") {
          view = await viewMalwareRules();
        } else {
          view = await viewMalwareScans();
        }
      } else if (parts[0] === "packages") {
        if (parts.length === 1) {
          view = await viewPackages(query);
        } else if (parts.length === 4) {
          view = await viewPackageDetail(
            parts[1],
            parts[2],
            parts[3],
            query,
          );
        } else {
          view = h(
            "section",
            null,
            h("h1", null, "Not found"),
            h("p", null, `no view for #/${raw} (packages need #/packages/<name>/<version>/<release>)`),
          );
        }
      } else if (parts[0] === "repos") {
        if (parts.length === 1) {
          view = await viewRepos();
        } else if (parts.length === 2) {
          view = await viewRepoDetail(parts[1]);
        } else {
          view = h(
            "section",
            null,
            h("h1", null, "Not found"),
            h("p", null, `no view for #/${raw} (repos need #/repos or #/repos/<name>)`),
          );
        }
      } else if (parts[0] === "runs") {
        view = await viewRuns();
      } else if (parts[0] === "search") {
        view = await viewSearch(query);
      } else if (parts[0] === "scratch") {
        // Folded into the closures page (scratch disk footprint section).
        // Redirect so old bookmarks / links keep working.
        window.location.hash = "#/closures";
        return;
      } else if (parts[0] === "compositions") {
        view =
          parts.length >= 2
            ? await viewCompositionDetail(parts[1])
            : await viewCompositions();
      } else if (parts[0] === "image-tests") {
        // Folded into the images page, whose tests column opens a build's
        // reports. Redirect so old links keep working.
        window.location.hash = "#/images";
        return;
      } else if (parts[0] === "images") {
        // #/images/<composition>/<build> -- both segments, because a build
        // id is only unique within its composition's subtree of the store.
        // #/images/<composition> is that composition's build history.
        view =
          parts.length >= 3
            ? await viewImageDetail(
                parts[1],
                parts[2],
                undefined,
                query,
              )
            : parts.length === 2
              ? await viewImageHistory(parts[1])
              : await viewImages();
      } else if (parts[0] === "sets") {
        view =
          parts.length >= 2
            ? await viewSetDetail(parts[1])
            : await viewSets();
      } else if (parts[0] === "stages") {
        view = await viewStages();
      } else if (parts[0] === "trust") {
        view = await viewTrust(query);
      } else if (parts[0] === "topology") {
        view = await viewTopology(query);
      } else if (parts[0] === "upstreams") {
        view = await viewUpstreams(query);
      } else if (parts[0] === "test-runs") {
        view = parts.length >= 3 ? await viewTestRun(parts[1], parts[2]) : await viewTestRuns(query);
      } else if (parts[0] === "tests") {
        view = await viewTests();
      } else if (parts[0] === "package-tests") {
        view = await viewPackageTests(query);
      } else if (parts[0] === "reproducibility") {
        view = await viewReproducibility();
      } else if (parts[0] === "reference") {
        view = await viewReference(
          parts[1] ? parts[1] : undefined,
          parts[2] ? parts[2] : undefined,
        );
      } else {
        view = h(
          "section",
          null,
          h("h1", null, "Not found"),
          h("p", null, `no view for #/${raw}`),
        );
      }
    } catch (e) {
      view = renderError(e);
    }
    if (gen !== routeGen) {
      // A newer route started while this view loaded: its view stays
      // detached, and once something newer is on screen, whatever this one
      // opened is closed with it.
      if (paintedGen > gen) sweepDetached();
      return;
    }
    clear(main);
    main.appendChild(view);
    paintedGen = gen;
    sweepDetached();
    for (const refresh of pageModalRefreshers) refresh();
    if (keepScroll || soft) window.scrollTo(0, y);
    const af = main.querySelector("[autofocus]");
    if (af) af.focus();
    applyFind(main);
    scheduleAutoRefresh(parts);
  }

  // ?find=<terms> (the action list's links) goes into the first filter
  // box on the shown part of the page, then becomes that box's own
  // ?filter= key, so a reload or a later edit of the box keeps one truth.
  function applyFind(main) {
    const q = hashParam("find");
    if (!q) return;
    const shown = (el) => {
      for (let x = el; x && x !== main; x = x.parentNode) if (x.style && x.style.display === "none") return false;
      return true;
    };
    const box = [...main.querySelectorAll("input.facet-q")].find(shown);
    setHashParam("find", "");
    if (!box) return;
    box.value = q;
    box.dispatchEvent(new Event("input"));
  }

  // -- Search (repo-search FTS5 index over packages + recipes) -------

  // dispatch-web-local endpoint (not proxied): the dispatcher-written
  // FTS5 index at <data-dir>/state/search.sqlite, read-only. 404 when no
  // data-dir or the index has not been built yet.
  const SEARCH_KINDS = [
    ["recipe_name", "Recipe names"],
    ["package", "Packages"],
    ["provides", "Provides"],
    ["requires", "Requires"],
    ["file", "Files"],
    ["source_url", "Source URLs"],
    ["recipe_flag", "Recipe flags"],
    ["patch", "Patches"],
  ];

  // A recipe source_key is /.../recipes/<registry>/recipes/<name>/recipe.toml;
  // pull out the registry + name and the SPA recipe-detail route. Null if it
  // does not match that shape.
  function recipeRefFromSourceKey(sk) {
    if (!sk) return null;
    const segs = sk.split("/").filter(Boolean);
    const n = segs.length;
    if (n < 4 || segs[n - 1] !== "recipe.toml" || segs[n - 3] !== "recipes") {
      return null;
    }
    const registry = segs[n - 4];
    const name = segs[n - 2];
    return {
      registry,
      name,
      href: `#/registries/${encodeURIComponent(registry)}/recipes/${encodeURIComponent(name)}`,
    };
  }

  function fetchSearch(qs) {
    return localGet(`/local/search?${qs}`);
  }

  const SEARCH_PAGE = 100;

  // Build a #/search hash. offset is only carried into a kind-scoped page and
  // dropped at page 0, so a fresh search / facet click starts clean.
  function searchHash({ q, kind, repo, offset }) {
    const p = new URLSearchParams();
    p.set("q", q);
    if (kind) p.set("kind", kind);
    if (repo) p.set("repo", repo);
    if (kind && offset) p.set("offset", String(offset));
    return `#/search?${p.toString()}`;
  }

  async function viewSearch(query) {
    const q = (query.get("q") || "").trim();
    const kind = query.get("kind") || "";
    const repo = query.get("repo") || "";
    const offset = Math.max(0, parseInt(query.get("offset") || "0", 10) || 0);

    const root = h("section", { class: "search-view" });
    root.appendChild(h("h1", null, "Search"));

    const input = h("input", {
      type: "search",
      class: "search-input",
      placeholder: "path, soname, flag, url... (trailing * = prefix)",
      value: q,
      autofocus: "autofocus",
    });
    const repoInput = h("input", {
      type: "text",
      class: "search-repo",
      placeholder: "repo (optional)",
      value: repo,
    });
    const form = h(
      "form",
      {
        class: "search-form",
        onsubmit: (ev) => {
          ev.preventDefault();
          const text = input.value.trim();
          if (!text) return;
          window.location.hash = searchHash({
            q: text,
            kind,
            repo: repoInput.value.trim(),
            offset: 0,
          });
        },
      },
      input,
      repoInput,
      h("button", { type: "submit" }, "search"),
    );
    root.appendChild(form);

    const slot = h("div", { class: "search-results" });
    root.appendChild(slot);

    if (!q) {
      return root;
    }

    slot.appendChild(renderLoading());
    const p = new URLSearchParams();
    p.set("q", q);
    if (kind) {
      p.set("kind", kind);
      p.set("limit", String(SEARCH_PAGE));
      if (offset) p.set("offset", String(offset));
    }
    if (repo) p.set("repo", repo);
    const [res, reposRes] = await Promise.all([fetchSearch(p.toString()), fetchRepos()]);
    const browsableRepos = new Set(
      reposRes && reposRes.ok && reposRes.data && Array.isArray(reposRes.data.repos)
        ? reposRes.data.repos.map((r) => r.name)
        : [],
    );
    clear(slot);

    if (!res.ok) {
      slot.appendChild(
        h(
          "p",
          { class: "err" },
          res.status === 404
            ? `search index unavailable: ${res.reason}`
            : `search failed: ${res.reason}`,
        ),
      );
      return root;
    }

    const data = res.data;
    const ageSecs =
      data.index_newest_at == null
        ? null
        : Math.max(0, Math.floor(Date.now() / 1000) - data.index_newest_at);
    const freshness = `${data.index_sources} sources indexed, ${ageSecs == null ? "freshness unknown" : "updated " + fmtDuration(ageSecs) + " ago"}`;

    // One search hit -> <li>. Two substrates: recipe docs carry no repo and
    // belong to a recipe in a registry; published docs carry a repo and belong
    // to a package. Owner and container are coloured + linked by that kind.
    // When the matched atom IS the owner's name (package / recipe_name),
    // collapse the two.
    function hitLi(g, hit) {
      const recipe = hit.repo === "";
      const shown = hit.text.length > 200 ? hit.text.slice(0, 200) + "..." : hit.text;
      const ns = hit.namespace ? `${hit.namespace}:` : "";
      const atomEl = h("span", { class: "search-text" }, `${ns}${shown}`);
      if (recipe) {
        const ref = recipeRefFromSourceKey(hit.source_key);
        const nameEl = ref
          ? h("a", { class: "id-recipe", href: ref.href }, hit.package)
          : h("span", { class: "id-recipe" }, hit.package);
        const regEl = ref
          ? h(
              "a",
              {
                class: "search-recipe-reg id-registry",
                href: `#/registries/${encodeURIComponent(ref.registry)}/recipes`,
              },
              ref.registry,
            )
          : null;
        const vr = hit.release ? `${hit.version}-${hit.release}` : hit.version;
        const vrEl = vr ? h("span", { class: "search-recipe-vr fg-mute" }, vr) : null;
        return g.kind === "recipe_name"
          ? h("li", { class: "search-hit" }, h("span", { class: "search-text" }, nameEl), regEl, vrEl)
          : h("li", { class: "search-hit" }, atomEl, h("span", { class: "search-pkg" }, nameEl), regEl, vrEl);
      }
      const nvr = hit.release
        ? `${hit.package}-${hit.version}-${hit.release}`
        : `${hit.package}-${hit.version}`;
      const pkgHref = hit.release
        ? `#/packages/${encodeURIComponent(hit.package)}/${encodeURIComponent(hit.version)}/${encodeURIComponent(hit.release)}`
        : null;
      const pkgEl = pkgHref
        ? h("a", { class: "id-package", href: pkgHref }, nvr)
        : h("span", { class: "id-package" }, nvr);
      const repoEl = hit.repo
        ? browsableRepos.has(hit.repo)
          ? h(
              "a",
              {
                class: `search-repo-tag ${repoIdClass(hit.repo)}`,
                href: `#/repos/${encodeURIComponent(hit.repo)}`,
              },
              hit.repo,
            )
          : h("span", { class: `search-repo-tag ${repoIdClass(hit.repo)}` }, hit.repo)
        : null;
      // Rows are folded server-side to one per N-V-R (and atom); the pinned
      // one (in its repo's current targets.json) leads each package.
      const subs = hit.subpkgs || [];
      const pinEl = hit.pinned
        ? h("span", { class: "search-pin-tag", title: "current pinned version in this repo" }, "pinned")
        : null;
      const subsEl = subs.length
        ? h("span", { class: "search-subpkgs fg-mute", title: subs.join(" ") }, `${subs.length} subpkg${subs.length === 1 ? "" : "s"}`)
        : null;
      const liClass = hit.pinned ? "search-hit search-pinned" : "search-hit";
      return g.kind === "package"
        ? h("li", { class: liClass }, h("span", { class: "search-text" }, pkgEl), pinEl, subsEl, repoEl)
        : h("li", { class: liClass }, atomEl, h("span", { class: "search-pkg" }, pkgEl), pinEl, subsEl, repoEl);
    }

    const facets = data.facets || [];
    // A capped facet folded only the best-ranked slice of its matches, so its
    // count is a floor.
    const facetCountText = (f) => `${f.count}${f.capped ? "+" : ""}`;
    const kindGroup = {
      label: "kind",
      chips: facets.map((f) => ({
        text: f.label,
        count: facetCountText(f),
        active: f.kind === kind,
        href: searchHash({ q, kind: f.kind === kind ? "" : f.kind, repo, offset: 0 }),
      })),
    };
    const results = h("div", { class: "filter-rows" });
    const resultsPanel = () => facetBar([kindGroup], { list: results, placeholder: "filter these results" });

    if (!kind) {
      // All-kinds: the per-facet count chips as a quick index, then a short
      // relevance preview of each type inline, each linking to its full page.
      if (!facets.length) {
        slot.appendChild(h("p", { class: "search-meta fg-mute" }, freshness));
        slot.appendChild(h("p", { class: "fg-mute" }, `no matches for "${q}"`));
        return root;
      }
      slot.appendChild(
        h(
          "p",
          { class: "search-meta fg-mute" },
          `${data.total} hit${data.total === 1 ? "" : "s"} across ${facets.length} type${facets.length === 1 ? "" : "s"} -- ${freshness}`,
        ),
      );


      for (const g of data.groups) {
        const gf = facets.find((f) => f.kind === g.kind) || {};
        const total = gf.count || g.hits.length;
        const totalText = gf.count ? facetCountText(gf) : String(total);
        const facetHref = searchHash({ q, kind: g.kind, repo, offset: 0 });
        const sec = h("div", { class: "search-group" });
        sec.appendChild(
          h(
            "h2",
            null,
            h("a", { href: facetHref }, g.label),
            " ",
            h("span", { class: "fg-mute" }, `(${totalText})`),
          ),
        );
        const list = h("ul", { class: "search-hits" });
        for (const hit of g.hits) {
          list.appendChild(hitLi(g, hit));
        }
        sec.appendChild(list);
        if (total > g.hits.length) {
          sec.appendChild(
            h(
              "p",
              { class: "search-seeall" },
              h("a", { href: facetHref }, `see all ${totalText} ${g.label.toLowerCase()} ->`),
            ),
          );
        }
        results.appendChild(sec);
      }
      slot.append(resultsPanel(), results);
      return root;
    }

    // Kind-scoped: one paged facet. Header carries the facet label, page window,
    // and a link back to the all-kinds summary; siblings stay reachable via the
    // facet chips beneath it.
    const scopedLabel = (facets.find((f) => f.kind === kind) || {}).label ||
      (SEARCH_KINDS.find(([v]) => v === kind) || [kind, kind])[1];
    const shownCount = data.groups.length ? data.groups[0].hits.length : 0;
    const from = data.total === 0 ? 0 : offset + 1;
    const to = offset + shownCount;
    slot.appendChild(
      h(
        "p",
        { class: "search-meta fg-mute" },
        h("a", { href: searchHash({ q, kind: "", repo, offset: 0 }) }, "all types"),
        ` / ${scopedLabel}: ${data.total === 0 ? "no hits" : `showing ${from}-${to} of ${data.total}${(facets.find((f) => f.kind === kind) || {}).capped ? "+" : ""}`} -- ${freshness}`,
      ),
    );

    if (!data.groups.length) {
      slot.appendChild(
        h(
          "p",
          { class: "fg-mute" },
          data.total === 0
            ? `no matches for "${q}"`
            : `no rows at offset ${offset}; the last page ends at ${data.total}`,
        ),
      );
      if (offset > 0) {
        slot.appendChild(
          h(
            "div",
            { class: "search-pager" },
            h("a", { href: searchHash({ q, kind, repo, offset: Math.max(0, offset - SEARCH_PAGE) }) }, "<- prev"),
          ),
        );
      }
      return root;
    }

    for (const g of data.groups) {
      const sec = h("div", { class: "search-group" });
      const list = h("ul", { class: "search-hits" });
      for (const hit of g.hits) {
        list.appendChild(hitLi(g, hit));
      }
      sec.appendChild(list);
      results.appendChild(sec);
    }
    slot.append(resultsPanel(), results);

    const hasPrev = offset > 0;
    const hasNext = offset + shownCount < data.total;
    if (hasPrev || hasNext) {
      const pager = h("div", { class: "search-pager" });
      if (hasPrev) {
        pager.appendChild(
          h("a", { href: searchHash({ q, kind, repo, offset: Math.max(0, offset - SEARCH_PAGE) }) }, "<- prev"),
        );
      }
      if (hasNext) {
        pager.appendChild(
          h("a", { href: searchHash({ q, kind, repo, offset: offset + SEARCH_PAGE }) }, "next ->"),
        );
      }
      slot.appendChild(pager);
    }
    return root;
  }

  // -- Upstreams (upstream-watcher health + coverage) ----------------

  // dispatch-web-local endpoint (not proxied): the watcher's
  // per-upstream poll status + registry coverage, read from
  // <data-dir>/config/upstream-watch.toml + the watcher state dir.
  // 404 when no data-dir or no watch-config.
  function fetchUpstreams() {
    return localGet("/local/upstreams");
  }

  async function viewUpstreams(query) {
    const root = h("section");
    root.appendChild(h("h1", null, "Upstreams"));
    const slot = h("div");
    root.appendChild(slot);
    slot.appendChild(renderLoading());
    const res = await fetchUpstreams();
    clear(slot);
    if (!res.ok && res.status === 404) {
      slot.appendChild(h("p", { class: "empty" }, `no upstream-watcher data yet: ${res.reason}`));
      return root;
    }
    if (!res.ok) {
      slot.appendChild(h("div", { class: "err" }, `upstreams read failed: ${res.reason}`));
      return root;
    }
    const f = {};
    for (const k of ["part", "status", "lastok", "registry", "flag"]) f[k] = query.get(k) || "";
    slot.appendChild(renderUpstreams(res.data, f));
    return root;
  }

  function upstreamsHref(f) {
    const q = new URLSearchParams();
    for (const [k, v] of Object.entries(f)) if (v) q.set(k, v);
    const qs = q.toString();
    return qs ? `#/upstreams?${qs}` : "#/upstreams";
  }

  function upstreamStatus(u) {
    return u.state === "unwatchable" || u.state === "disabled" ? u.state : u.outcome;
  }

  function upstreamLastOk(u) {
    if (!u.last_success) return "never";
    return u.stale ? "over 30 days" : "within 30 days";
  }

  const UPSTREAM_FLAGS = {
    behind: (u) => !!u.available,
    "wrong branch": (u) => u.flagged,
    "in review": (u) => !!u.target,
  };

  // Why the watcher flagged a row: it saw an older version than the
  // recipe's (the backend follows the wrong project or tag scheme), or a
  // newer one across a release-series boundary.
  function upstreamFlagReason(u) {
    if (u.outcome === "downgrade") return "downgrade";
    if (/series-cross/.test(u.detail || "")) return "series cross";
    return u.outcome;
  }

  function upstreamObserved(u) {
    if (u.available) return u.available;
    const m = /observed (\S+)/.exec(u.detail || "");
    return m ? m[1] : null;
  }

  // assign can only express anitya, github and index; a cratesio or
  // metacpan row would be refused. Its track is edited on its own.
  function upstreamAssignable(u) {
    return ["anitya", "github", "index", "none", undefined, null, ""].includes(u.backend_kind);
  }

  function upstreamActionButtons(u) {
    return [
      upstreamAssignable(u)
        ? decideBtn("assign", "ok", () => assignUpstreamRun(u), undefined, "point the watcher at the right project or tag scheme")
        : null,
      decideBtn("track", "mid", () => editTrackRun(u), undefined, "pin the release series with a version track"),
      u.state === "disabled"
        ? null
        : decideBtn("disable", "no", () => disableUpstreamRun(u.name), undefined, "stop watching this recipe"),
    ];
  }

  function upstreamOutcomeClass(u) {
    if (u.outcome === "error") return "s-failed";
    if (u.flagged) return "up-flag";
    if (u.outcome === "submitted" || u.outcome === "already-current" || u.outcome === "unchanged") {
      return "s-succeeded";
    }
    return "fg-mute";
  }

  // The status cell: unwatchable (needs a backend) and disabled show the
  // state; watched rows show the last poll outcome.
  function upstreamStatusCell(u) {
    if (u.stale) {
      return h(
        "td",
        {
          class: "s-failed",
          title:
            `no successful upstream check in ${u.last_success_age} -- the backend config is wrong, ` +
            `not merely unlucky. last poll said: ${u.detail || u.outcome}`,
        },
        u.outcome,
      );
    }
    if (u.state === "unwatchable") {
      return h("td", { class: "up-behind", title: "no upstream inferred -- assign a backend" }, "unwatchable");
    }
    if (u.state === "disabled") {
      return h("td", { class: "fg-mute", title: u.disable_reason || "" }, "disabled");
    }
    return h("td", { class: upstreamOutcomeClass(u), title: u.detail }, u.outcome);
  }

  // Curator write: stop watching a recipe, with a reason. A modal form
  // (the SPA convention), then a POST with the pasted token; dispatch-web
  // verifies Curator + writes the watch DB. apiPost throws on 401/403/503,
  // surfaced by decideBtn's error modal.
  async function disableUpstreamRun(name) {
    const v = await modalForm({
      title: `disable watching ${name}`,
      fields: [
        {
          key: "reason",
          label: "Reason",
          placeholder: "why stop watching this recipe?",
          required: true,
          canned: ["synthetic, no upstream", "tracked by hand", "no longer needed"],
        },
      ],
    });
    if (v === null) return false;
    await apiPost(`/local/upstreams/${encodeURIComponent(name)}/disable`, { reason: v.reason });
  }

  // Curator write: assign a backend and (re-)watch. One form picks the
  // backend kind + value; the regex applies to index, the track to all.
  async function assignUpstreamRun(u) {
    const name = typeof u === "string" ? u : u.name;
    const row = typeof u === "string" ? {} : u;
    const backendKind =
      row.backend_kind && row.backend_kind !== "none" ? row.backend_kind : "anitya";
    const v = await modalForm({
      title: `assign backend for ${name}`,
      fields: [
        { key: "backend", label: "Backend", value: backendKind, required: true, canned: ["anitya", "github", "index"] },
        { key: "value", label: "Package / owner/repo / index URL", value: row.backend_param || name, required: true },
        { key: "pattern", label: "Filename regex (index only)", value: row.regex || "", placeholder: `${name}-([0-9.]+)\\.tar\\.xz`, mono: true },
        {
          key: "track",
          label: "Version track (optional, Lua predicate)",
          value: row.track || "",
          placeholder: 'return v.minor % 2 == 0\n-- or follow another recipe:\n-- return v.major == pkgversion("llvm").major',
          mono: true,
          kind: "textarea",
          rows: 4,
          live: (values) => trackCheckNode(name, values.track),
        },
      ],
    });
    if (v === null) return false;
    const kind = (v.backend || "").trim().toLowerCase();
    const value = (v.value || "").trim();
    if (!value) {
      await modalInfo("assign", "need a value");
      return false;
    }
    const body = {};
    if (kind === "anitya") body.anitya = value;
    else if (kind === "github") body.github = value;
    else if (kind === "index") {
      body.index = value;
      if (v.pattern && v.pattern.trim()) body.pattern = v.pattern.trim();
    } else {
      await modalInfo("assign", `unknown backend "${kind}" -- use anitya, github, or index`);
      return false;
    }
    if (v.track && v.track.trim()) body.track = v.track.trim();
    await apiPost(`/local/upstreams/${encodeURIComponent(name)}/assign`, body);
  }

  // The version track alone, through /track: unlike assign, whatever the
  // row's backend.
  async function editTrackRun(u) {
    const v = await modalForm({
      title: `version track for ${u.name}`,
      fields: [
        {
          key: "track",
          label: "Version track (Lua predicate; empty follows every newer version)",
          value: u.track || "",
          mono: true,
          kind: "textarea",
          rows: 4,
          live: (values) => trackCheckNode(u.name, values.track),
        },
      ],
    });
    if (v === null) return false;
    const track = (v.track || "").trim();
    await apiPost(`/local/upstreams/${encodeURIComponent(u.name)}/track`, { track: track || null });
  }

  // The editor's live verdict on a draft track: each pkgversion it reads
  // and what it decides for the row's known versions. Read-only endpoint.
  async function trackCheckNode(name, src) {
    if (!src || !src.trim()) return "no track: every newer upstream version is proposed";
    const r = await apiPost(`/local/upstreams/${encodeURIComponent(name)}/track/check`, { track: src });
    if (r.error) return h("span", { class: "s-failed" }, r.error);
    const lines = [];
    for (const ref of r.refs) {
      lines.push(
        ref.error
          ? h("div", { class: "s-failed mono" }, `pkgversion("${ref.name}"): ${ref.error}`)
          : h("div", { class: "mono" }, `pkgversion("${ref.name}") = ${ref.version}`),
      );
    }
    for (const s of r.samples) {
      const verdict = s.error ? s.error : s.on_track ? "on track" : "off track";
      const cls = s.error ? "s-failed" : s.on_track ? "s-succeeded" : "up-behind";
      lines.push(h("div", null, h("span", { class: "mono" }, `${s.label} ${s.version}: `), h("span", { class: cls }, verdict)));
    }
    return lines.length ? h("div", null, lines) : "no known versions to try";
  }

  // Curator write: ask the watcher to re-emit this recipe's in-flight bump
  // candidate -- re-fork the current canonical recipe and resubmit at a
  // bumped release on the next poll. A single confirm, then the POST sets
  // the flag the watcher honors.
  async function regenerateUpstreamRun(name) {
    const ok = await modalConfirm({
      title: `regenerate ${name}`,
      message:
        `Re-emit the in-flight bump candidate for ${name}? The watcher will ` +
        `re-fork the current canonical recipe and resubmit it on its next ` +
        `poll, superseding the pending proposal.`,
      confirmLabel: "regenerate",
    });
    if (!ok) return false;
    await apiPost(`/local/upstreams/${encodeURIComponent(name)}/regenerate`, {});
  }

  function upstreamEventClass(o) {
    if (o === "error") return "s-failed";
    if (o === "off-track") return "up-behind";
    if (o === "submitted" || o === "unchanged" || o === "already-current") return "s-succeeded";
    return "fg-mute";
  }

  // Per-recipe detail modal: the full row, the assign/disable controls,
  // and the poll-history timeline (fetched). Opened from the table name.
  async function openUpstreamDetail(u) {
    const shell = dialogShell(u.name, () => {});
    const meta = [["state", u.state], ["backend", u.backend]];
    if (u.regex) meta.push(["regex", u.regex]);
    meta.push(["track", u.track ? h("span", { class: "mono pre-wrap" }, u.track) : "(none)"]);
    meta.push(["version", u.available ? `${u.current} -> ${u.available}` : u.current]);
    meta.push(["behind", u.behind_age || "-"]);
    meta.push(["last poll", u.outcome]);
    meta.push([
      "last ok",
      u.stale
        ? h("span", { class: "s-failed" }, `${u.last_success_age} (stale)`)
        : u.last_success_age,
    ]);
    if (u.detail) meta.push(["detail", u.detail]);
    meta.push(["fails", String(u.failures)]);
    if (u.target) {
      meta.push(["target", h("a", { class: "id-target", href: targetHref(u.target) }, u.target)]);
    }
    if (u.disable_reason) meta.push(["disabled reason", u.disable_reason]);
    shell.body.appendChild(
      h(
        "table",
        { class: "meta" },
        h(
          "tbody",
          null,
          meta.map(([k, v]) => h("tr", null, h("td", { class: "fg-mute" }, k), h("td", null, v))),
        ),
      ),
    );

    // Curator controls -- on success, close the modal and re-render.
    const act = (run) => async (ev) => {
      const btn = ev.currentTarget;
      btn.disabled = true;
      try {
        const did = await run();
        if (did === false) {
          btn.disabled = false;
          return;
        }
        shell.finish();
        await route({ keepScroll: true });
      } catch (e) {
        await modalInfo("action failed", String((e && e.message) || e));
        btn.disabled = false;
      }
    };
    shell.body.appendChild(
      h(
        "div",
        { class: "modal-foot" },
        upstreamAssignable(u)
          ? h("button", { class: "act", onclick: act(() => assignUpstreamRun(u)) }, "assign")
          : null,
        h("button", { class: "act", onclick: act(() => editTrackRun(u)) }, "edit track"),
        // Regenerate is meaningful only with a candidate in flight (a
        // designer target on the row); the watcher gates the actual
        // re-emit on that target still being in review.
        u.target
          ? h("button", { class: "act", onclick: act(() => regenerateUpstreamRun(u.name)) }, "regenerate")
          : null,
        u.state === "disabled"
          ? null
          : h("button", { class: "act no", onclick: act(() => disableUpstreamRun(u.name)) }, "disable"),
      ),
    );

    // Poll-history timeline (best-effort fetch).
    const evWrap = h("div", { class: "up-events" }, h("p", { class: "fg-mute" }, "loading history..."));
    shell.body.appendChild(evWrap);
    let events = [];
    try {
      const d = await localOrNull(`/local/upstreams/${encodeURIComponent(u.name)}/events`);
      events = (d && d.events) || [];
    } catch (_e) {
      /* leave empty */
    }
    clear(evWrap);
    evWrap.appendChild(h("h3", null, "history"));
    if (events.length) {
      evWrap.appendChild(
        h(
          "ul",
          { class: "up-events-list" },
          events.map((e) =>
            h(
              "li",
              null,
              h("span", { class: "fg-mute" }, fmtAgo(new Date(e.at * 1000).toISOString()) + "  "),
              h("span", { class: upstreamEventClass(e.outcome) }, e.outcome),
              e.detail ? `: ${e.detail}` : "",
            ),
          ),
        ),
      );
    } else {
      evWrap.appendChild(h("p", { class: "fg-mute" }, "no recorded history yet"));
    }
  }

  function renderUpstreams(d, f) {
    const wrap = h("div");
    const c = d.counts;
    wrap.appendChild(
      h(
        "p",
        { class: "fg-mute" },
        `${c.watched} watched, ${c.unwatchable} unwatchable, ${c.disabled} disabled`,
      ),
    );
    if (!d.upstreams.length) {
      wrap.appendChild(h("p", { class: "empty" }, "no watched upstreams"));
      return wrap;
    }
    const tests = {
      status: (u, v) => upstreamStatus(u) === v,
      lastok: (u, v) => upstreamLastOk(u) === v,
      registry: (u, v) => u.registry === v,
      flag: (u, v) => !!UPSTREAM_FLAGS[v] && UPSTREAM_FLAGS[v](u),
    };
    const keys = Object.keys(tests);
    const matches = (u, skip) => keys.every((k) => k === skip || !f[k] || tests[k](u, f[k]));
    const parts = [
      { key: "flagged", label: "flagged", rows: d.upstreams.filter((u) => u.flagged), table: upstreamsFlaggedTable },
      { key: "all", label: "all upstreams", rows: d.upstreams, table: upstreamsAllTable },
    ];
    for (const part of parts) {
      const pf = { ...f, part: part.key };
      const chipsFor = (key, values, deco) =>
        values.map((v) => ({
          text: v,
          deco,
          count: part.rows.filter((u) => tests[key](u, v) && matches(u, key)).length,
          active: f[key] === v,
          href: upstreamsHref({ ...pf, [key]: f[key] === v ? "" : v }),
        })).filter((c) => c.count || c.active);
      const seen = (fn) => [...new Set(part.rows.map(fn).filter(Boolean))].sort();
      const flags = Object.keys(UPSTREAM_FLAGS).filter(
        (k) => !(part.key === "flagged" && k === "wrong branch") && part.rows.some(UPSTREAM_FLAGS[k]),
      );
      const groups = [
        { label: "status", chips: chipsFor("status", seen(upstreamStatus), upstreamStatusDeco) },
        { label: "last ok", chips: chipsFor("lastok", ["within 30 days", "over 30 days", "never"].filter((v) => part.rows.some((u) => upstreamLastOk(u) === v)), (v) => h("span", { class: v === "within 30 days" ? "s-succeeded" : "s-failed" }, v)) },
        { label: "flag", chips: chipsFor("flag", flags, (v) => h("span", { class: v === "behind" ? "up-behind" : v === "wrong branch" ? "up-flag" : "id-target" }, v)) },
        { label: "registry", chips: chipsFor("registry", seen((u) => u.registry), facetDeco.registry) },
      ];
      const shown = part.rows.filter((u) => matches(u));
      const any = keys.some((k) => f[k]);
      const node = shown.length
        ? part.table(shown)
        : h("p", { class: "empty" }, part.rows.length ? "nothing matches these filters" : `nothing ${part.label}`);
      wrap.appendChild(h("h2", { class: "part", "data-part": part.key }, `${part.label} (${part.rows.length})`));
      for (const n of filterPanel(node, "upstream, registry, status, version, detail", groups, any ? upstreamsHref({ part: part.key }) : null)) {
        wrap.appendChild(n);
      }
    }
    return tabSplit(wrap, "h2.part", "flagged");
  }

  function upstreamStatusDeco(v) {
    const cls =
      v === "error"
        ? "s-failed"
        : v === "downgrade" || v === "unwatchable" || v === "off-track"
          ? "up-behind"
          : v === "submitted" || v === "unchanged" || v === "already-current"
            ? "s-succeeded"
            : "fg-mute";
    return h("span", { class: cls }, v);
  }

  function upstreamsFlaggedTable(rows) {
    return h(
      "table",
      { class: "upstreams-flagged" },
      h(
        "thead",
        null,
        h(
          "tr",
          null,
          h("th", null, "actions"),
          h("th", null, "upstream"),
          h("th", null, "registry"),
          h("th", null, "flag"),
          h("th", { title: "the recipe's version -> the version the watcher saw" }, "version"),
          h("th", null, "target"),
          h("th", { title: "how long since a poll actually reached this upstream" }, "last ok"),
          h("th", null, "detail"),
        ),
      ),
      h(
        "tbody",
        null,
        rows.map((u) => {
          const seen = upstreamObserved(u);
          return h(
            "tr",
            null,
            h("td", { class: "actions" }, upstreamActionButtons(u)),
            h(
              "td",
              null,
              h("span", { class: "id-recipe up-name", title: "details", onclick: () => openUpstreamDetail(u) }, u.name),
            ),
            h("td", null, u.registry ? h("span", { class: "id-registry" }, u.registry) : h("span", { class: "fg-mute" }, "-")),
            h("td", { class: "up-flag" }, upstreamFlagReason(u)),
            h("td", { class: "mono fit-max" }, seen ? `${u.current} -> ${seen}` : u.current),
            u.target
              ? h("td", null, h("a", { class: "id-target", href: targetHref(u.target), title: u.target }, shortHash(u.target)))
              : h("td", { class: "fg-mute" }, "-"),
            h("td", { class: u.stale ? "s-failed" : "fg-mute" }, u.last_success_age),
            h("td", { class: "fg-mute", title: u.detail || "" }, u.detail || ""),
          );
        }),
      ),
    );
  }

  function upstreamsAllTable(rows) {
    return (
      h(
        "table",
        { class: "upstreams" },
        h(
          "thead",
          null,
          h(
            "tr",
            null,
            h("th", null, "upstream"),
            h("th", null, "registry"),
            h("th", null, "status"),
            h("th", { title: "how long since a poll actually reached this upstream -- over 30 days is a hard error" }, "last ok"),
            h("th", null, "version"),
            h("th", null, "behind"),
            h("th", null, "target"),
          ),
        ),
        h(
          "tbody",
          null,
          rows.map((u) =>
            h(
              "tr",
              null,
              h(
                "td",
                null,
                h(
                  "span",
                  { class: "id-recipe up-name", title: "details", onclick: () => openUpstreamDetail(u) },
                  u.name,
                ),
                u.flagged ? h("span", { class: "up-flag", title: u.detail }, " !") : null,
              ),
              h(
                "td",
                null,
                u.registry
                  ? h("span", { class: "id-registry" }, u.registry)
                  : h("span", { class: "fg-mute" }, "-"),
              ),
              upstreamStatusCell(u),
              h(
                "td",
                {
                  class: u.stale ? "s-failed" : "fg-mute",
                  title: u.stale ? "over 30 days without a successful check" : "",
                },
                u.last_success_age,
              ),
              h(
                "td",
                { class: u.available ? "up-behind" : "fg-mute" },
                u.available ? `${u.current} -> ${u.available}` : u.current,
              ),
              h("td", { class: u.available ? "up-behind" : "fg-mute" }, u.behind_age || "-"),
              u.target
                ? h("td", null, h("a", { class: "id-target", href: targetHref(u.target), title: u.target }, shortHash(u.target)))
                : h("td", { class: "fg-mute" }, "-"),
            ),
          ),
        ),
      )
    );
  }

  function fetchTests() {
    return localGet("/local/tests");
  }

  async function viewTests() {
    const root = h("section");
    root.appendChild(h("h1", null, "Unit tests"));
    const slot = h("div");
    root.appendChild(slot);
    slot.appendChild(renderLoading());
    const res = await fetchTests();
    clear(slot);
    if (!res.ok && res.status === 404) {
      slot.appendChild(h("p", { class: "empty" }, `no test data yet: ${res.reason}`));
      return root;
    }
    if (!res.ok) {
      slot.appendChild(h("div", { class: "err" }, `tests read failed: ${res.reason}`));
      return root;
    }
    slot.appendChild(renderTests(res.data));
    return root;
  }

  function packageTestsHref(f) {
    const q = new URLSearchParams();
    for (const [k, v] of Object.entries(f)) if (v) q.set(k, v);
    const qs = q.toString();
    return qs ? `#/package-tests?${qs}` : "#/package-tests";
  }

  // One row per package and host: each host's newest result for the
  // package's current build, never summed across hosts.
  async function viewPackageTests(query) {
    const f = {
      host: query.get("host") || "",
      result: query.get("result") || "",
      registry: query.get("registry") || "",
    };
    const root = h("section");
    root.appendChild(h("h1", null, "Package tests"));
    const slot = h("div");
    root.appendChild(slot);
    slot.appendChild(renderLoading());
    const pkgs = await api("/api/v1/package-tests/packages");
    clear(slot);
    const all = [];
    for (const p of pkgs || []) {
      for (const r of p.results || []) all.push({ p, r });
    }
    const failing = (x) => !x.r.passed;
    const matches = (x) =>
      (!f.host || x.r.host === f.host) &&
      (!f.registry || x.p.registry === f.registry) &&
      (f.result !== "failing" || failing(x)) &&
      (f.result !== "stale" || !x.r.current);
    const values = (key) => [...new Set(all.map(key).filter(Boolean))].sort();
    const n = (pred) => all.filter(pred).length;
    const chip = (key, value, text, count, deco) => ({
      text,
      count,
      deco,
      active: f[key] === value,
      href: packageTestsHref({ ...f, [key]: f[key] === value ? "" : value }),
    });
    const groups = [
      {
        label: "result",
        chips: [
          chip("result", "failing", "not passing", n(failing), facetDeco.bad),
          chip("result", "stale", "not current", n((x) => !x.r.current), facetDeco.muted),
        ],
      },
      {
        label: "registry",
        chips: values((x) => x.p.registry).map((v) => chip("registry", v, v, n((x) => x.p.registry === v), facetDeco.registry)),
      },
      { label: "host", chips: values((x) => x.r.host).map((v) => chip("host", v, v, n((x) => x.r.host === v), facetDeco.host)) },
    ];
    const clearHref = f.host || f.result || f.registry ? "#/package-tests" : null;
    const shown = all.filter(matches);
    if (!shown.length) {
      slot.append(...filterPanel(h("p", { class: "empty" }, all.length ? "(no results match)" : "(no package tests yet)"), null, groups));
      return root;
    }
    const table =
      h(
        "table",
        { class: "package-tests" },
        h(
          "thead",
          null,
          h(
            "tr",
            null,
            ["run", "n-v-r", "registry", "host", "result", "pass", "fail", "error", "skip", "finished"].map((x) => h("th", null, x)),
          ),
        ),
        h(
          "tbody",
          null,
          shown.map(({ p, r }) =>
            h(
              "tr",
              { class: r.current ? "" : "fg-mute", title: r.current ? "" : "not the current build's tests" },
              h("td", null, testRunLink("package", r.run_id, r.run_id)),
              h("td", null, h("a", { class: "id-package", href: nvrHref(p.name, p.version, p.release) }, `${p.name}-${p.version}-${p.release}`)),
              h("td", null, h("span", { class: "id-registry" }, p.registry || "-")),
              h("td", null, hostChip(r.host, packageTestsHref({ ...f, host: r.host }))),
              h("td", null, testRunVerdictSpan(r.passed ? "pass" : "fail")),
              h("td", { class: "num" }, String(r.counts.pass)),
              h("td", { class: r.counts.fail ? "num s-failed" : "num" }, String(r.counts.fail)),
              h("td", { class: r.counts.error ? "num t-warn" : "num" }, String(r.counts.error)),
              h("td", { class: "num" }, String(r.counts.skip)),
              h("td", { title: r.finished_at || "" }, fmtAgo(r.finished_at)),
            ),
          ),
        ),
      );
    slot.append(...filterPanel(table, "package, host, run id", groups, clearHref));
    return root;
  }

  function testFailing(p) {
    return (
      p.counts.failed > 0 ||
      p.counts.errored > 0 ||
      p.status === "parse_error" ||
      p.status === "failed_to_run" ||
      p.status === "timed_out"
    );
  }

  function testRowClass(p) {
    if (p.verdict && p.verdict.status === "Rejected") return "s-failed";
    if (testFailing(p) && p.verdict && p.verdict.status === "Waived") return "fg-mute";
    if (testFailing(p)) return "t-warn";
    return "";
  }

  // A count cell with its signed delta to the previous checked build.
  // Deltas are coloured by goodness, not sign: more passes is green, more
  // failures is red. `badUp` flips the mapping for the failed/errored cols.
  function testCountCell(value, delta, badUp) {
    const kids = [String(value)];
    if (delta !== null && delta !== undefined && delta !== 0) {
      const good = badUp ? delta < 0 : delta > 0;
      kids.push(
        h(
          "span",
          { class: "delta " + (good ? "delta-up" : "delta-down") },
          ` ${delta > 0 ? "+" : ""}${delta}`,
        ),
      );
    }
    return h("td", { class: "num" }, ...kids);
  }

  function testVerdictCell(p) {
    if (!p.verdict) return h("td", { class: "fg-mute" }, "-");
    const v = p.verdict;
    const cls = v.status === "Rejected" ? "verdict verdict-reject" : "verdict verdict-waive";
    const title = `${v.rationale} -- ${v.decided_by} ${v.decided_at}`;
    return h("td", null, h("span", { class: cls, title }, v.status.toLowerCase()));
  }

  function renderTests(d) {
    const wrap = h("div");
    const s = d.summary;
    wrap.appendChild(
      h(
        "p",
        { class: s.with_failures || s.rejected ? "s-failed" : "fg-mute" },
        `${s.total} packages, ${s.with_failures} with failures, ${s.waived} waived, ` +
          `${s.rejected} rejected, ${s.no_suite} no suite`,
      ),
    );

    if (!d.packages.length) {
      wrap.appendChild(h("p", { class: "empty" }, "no checked builds yet"));
      return wrap;
    }

    wrap.appendChild(
      h(
        "table",
        { class: "tests" },
        h(
          "thead",
          null,
          h(
            "tr",
            null,
            h("th", null, "n-v-r"),
            h("th", null, "registry"),
            h("th", null, "status"),
            h("th", null, "pass"),
            h("th", null, "fail"),
            h("th", null, "skip"),
            h("th", null, "error"),
            h("th", null, "xfail"),
            h("th", null, "verdict"),
          ),
        ),
        h(
          "tbody",
          null,
          d.packages.map((p) => {
            const dl = p.delta;
            // parse_error / failed_to_run / timed_out / no_tests produced no
            // usable results -- the counts are all zero and meaningless, so
            // blank the result columns.
            const noResults =
              p.status === "parse_error" ||
              p.status === "failed_to_run" ||
              p.status === "timed_out" ||
              p.status === "no_tests";
            return h(
              "tr",
              { class: testRowClass(p) },
              h(
                "td",
                { title: p.finished_at || "" },
                h(
                  "a",
                  { class: "id-package", href: nvrHref(p.recipe, p.version, p.release) },
                  `${p.recipe}-${p.version}-${p.release}`,
                ),
              ),
              h(
                "td",
                null,
                p.registry
                  ? h("a", { class: "id-repo", href: `#/registries/${encodeURIComponent(p.registry)}/recipes` }, p.registry)
                  : h("span", { class: "fg-mute" }, "-"),
              ),
              h(
                "td",
                {
                  class:
                    p.status === "ran" || p.status === "no_suite" || p.status === "no_tests"
                      ? "fg-mute"
                      : "s-failed",
                },
                p.status,
              ),
              noResults ? h("td") : testCountCell(p.counts.passed, dl && dl.passed, false),
              noResults ? h("td") : testCountCell(p.counts.failed, dl && dl.failed, true),
              noResults ? h("td") : testCountCell(p.counts.skipped, dl && dl.skipped, false),
              noResults ? h("td") : testCountCell(p.counts.errored, dl && dl.errored, true),
              noResults ? h("td") : testCountCell(p.counts.xfailed, dl && dl.xfailed, false),
              noResults ? h("td") : testVerdictCell(p),
            );
          }),
        ),
      ),
    );
    return filterTableIn(wrap, "package, registry, status");
  }

  // -- Test runs: every upload a test host made, of any kind -----------
  // Image, reproducibility and package test runs each keep their own API
  // tree; this is the one place that lists them together and opens any
  // one of them. Everything shown came from a test host, so it goes
  // through h() text nodes, and an uploaded report is framed sandboxed.

  const TEST_RUN_KINDS = {
    image: "image-tests",
    repro: "repro-tests",
    package: "package-tests",
  };

  function testRunHref(kind, runId) {
    return `#/test-runs/${encodeURIComponent(kind)}/${encodeURIComponent(runId)}`;
  }

  function testRunApi(kind, runId) {
    return `/api/v1/${TEST_RUN_KINDS[kind]}/runs/${encodeURIComponent(runId)}`;
  }

  function testRunArtifactUrl(kind, runId, name) {
    return `${testRunApi(kind, runId)}/artifacts/${encodeURIComponent(name)}`;
  }

  // The first uploaded HTML artifact of a run: the harness's own report.
  function testRunHtmlReport(run) {
    const present = new Set(run.artifacts_present || []);
    const arts = (run.report && run.report.artifacts) || [];
    return arts.find((a) => a.media_type === "text/html" && present.has(a.name)) || null;
  }

  // A left-click handler that runs `open` in place of following the link;
  // a modifier or middle click still follows it (a new tab, a bookmark).
  function plainClick(open) {
    return (ev) => {
      if (ev.ctrlKey || ev.metaKey || ev.shiftKey || ev.altKey || ev.button === 1) return;
      ev.preventDefault();
      open();
    };
  }

  // A link to a test run: a plain click opens its report modal, the href is
  // the run page.
  function testRunLink(kind, runId, label, title) {
    const a = h("a", { class: "id-test-run", href: testRunHref(kind, runId), title: title || null }, label);
    a.addEventListener("click", plainClick(() => openTestRunReport(kind, runId)));
    return a;
  }

  // One run's HTML report in a modal, opened the way an image build's
  // reports are: the frame loads the artifact by URL with an empty sandbox
  // attribute and nothing here touches its document, so the report runs
  // under the server's bare sandbox CSP, scriptless and in an opaque origin.
  async function openTestRunReport(kind, runId) {
    const shell = dialogShell(`${kind} test run ${runId}`, null, {
      cls: "modal-itest-report",
      bare: true,
      anchored: false,
    });
    const head = h("div", { class: "itest-runs test-run-head" });
    const body = h("div", { class: "itest-report-body" }, renderLoading());
    shell.dialog.appendChild(head);
    shell.dialog.appendChild(body);
    const say = (msg) => {
      clear(body);
      body.appendChild(h("p", { class: "empty" }, msg));
    };
    let run;
    try {
      run = await api(testRunApi(kind, runId));
    } catch (e) {
      say(`test run unavailable: ${e.message}`);
      return;
    }
    if (!shell.dialog.isConnected) return;
    const s = run.summary || {};
    head.append(
      testRunVerdictSpan(testRunVerdict(kind, s)),
      " ",
      hostChip(s.host),
      " ",
      kind === "repro" ? null : testRunSubject(kind, s),
      h("span", { class: "muted" }, ` ${testRunCounts(kind, s)}`),
      h("a", { class: "itest-open", href: testRunHref(kind, runId) }, "run details"),
    );
    const html = testRunHtmlReport(run);
    if (!html) {
      say("this run uploaded no HTML report");
      return;
    }
    const url = testRunArtifactUrl(kind, runId, html.name);
    head.appendChild(h("a", { class: "itest-open", href: url, target: "_blank", rel: "noopener noreferrer" }, "open in a tab"));
    clear(body);
    body.appendChild(
      h("iframe", {
        class: "itest-report-frame",
        sandbox: "",
        src: url,
        title: `${s.host} report`,
      }),
    );
  }

  function testRunsHref(filters) {
    const q = new URLSearchParams();
    for (const [k, v] of Object.entries(filters)) if (v) q.set(k, v);
    const s = q.toString();
    return s ? `#/test-runs?${s}` : "#/test-runs";
  }

  // A run summary's verdict, the same word for every kind.
  function testRunVerdict(kind, s) {
    if (kind === "repro") {
      const c = s.counts || {};
      if (c.error) return "error";
      if (c.diverged || c.incomplete) return "fail";
      return s.complete === false ? "incomplete" : "pass";
    }
    const c = s.counts || {};
    if (c.error && !c.fail) return "error";
    if (s.passed) return s.complete === false ? "incomplete" : "pass";
    return "fail";
  }

  function testRunVerdictSpan(v) {
    const cls = v === "pass" ? "itest-pass" : v === "error" ? "itest-error" : v === "incomplete" ? "cstate-drift" : "itest-fail";
    return h("span", { class: cls }, v);
  }

  function testRunCounts(kind, s) {
    const c = s.counts || {};
    const keys = kind === "repro" ? ["reproduced", "diverged", "incomplete", "error"] : ["pass", "fail", "error", "skip"];
    const parts = keys.filter((k) => c[k]).map((k) => `${c[k]} ${k}`);
    return parts.length ? parts.join(", ") : "nothing ran";
  }

  // What a run tested, linked where a page for it exists.
  function testRunSubject(kind, s) {
    if (kind === "package") {
      return h(
        "a",
        { class: "id-package", href: nvrHref(s.name, s.version, s.release), title: s.record || "" },
        `${s.name}-${s.version}-${s.release}`,
      );
    }
    if (kind === "image") {
      const href = s.closure
        ? `#/closures/${encodeURIComponent(s.closure)}/images/${encodeURIComponent(s.composition)}/${encodeURIComponent(s.build_id)}`
        : `#/images/${encodeURIComponent(s.composition)}/${encodeURIComponent(s.build_id)}`;
      return h("a", { class: "id-build", href }, `${s.composition}/${s.build_id}`);
    }
    const c = s.counts || {};
    const n = (c.reproduced || 0) + (c.diverged || 0) + (c.incomplete || 0) + (c.error || 0);
    return h("span", null, `${n} build(s)`);
  }

  function testRunMatches(r, f) {
    if (f.kind && r.kind !== f.kind) return false;
    if (f.host && r.s.host !== f.host) return false;
    if (f.result === "failing" && r.verdict === "pass") return false;
    return true;
  }

  async function viewTestRuns(query) {
    const f = {
      kind: query.get("kind") || "",
      host: query.get("host") || "",
      result: query.get("result") || "",
    };
    const root = h("section");
    root.appendChild(h("h1", null, "Test runs"));
    const slot = h("div");
    root.appendChild(slot);
    slot.appendChild(renderLoading());
    const lists = await Promise.all(
      [
        ["package", "/api/v1/package-tests/runs?limit=1000"],
        ["image", "/api/v1/image-tests/runs?limit=1000"],
        ["repro", "/api/v1/repro-tests/runs?limit=1000"],
      ].map(([kind, path]) =>
        api(path)
          .then((rows) => ({ kind, rows: Array.isArray(rows) ? rows : [], err: null }))
          .catch((e) => ({ kind, rows: [], err: e.message || String(e) })),
      ),
    );
    clear(slot);
    const all = [];
    for (const l of lists) {
      if (l.err) slot.appendChild(h("div", { class: "err" }, `${l.kind} test runs: ${l.err}`));
      for (const s of l.rows) all.push({ kind: l.kind, s, verdict: testRunVerdict(l.kind, s) });
    }
    all.sort((a, b) => {
      const x = a.s.received_at || a.s.finished_at || "";
      const y = b.s.received_at || b.s.finished_at || "";
      return x < y ? 1 : x > y ? -1 : 0;
    });

    const hosts = [...new Set(all.map((r) => r.s.host).filter(Boolean))].sort();
    const chip = (key, value, text, count, deco) => ({
      text,
      count,
      deco,
      active: f[key] === value,
      href: testRunsHref({ ...f, [key]: f[key] === value ? "" : value }),
    });
    const n = (pred) => all.filter(pred).length;
    const groups = [
      {
        label: "kind",
        chips: Object.keys(TEST_RUN_KINDS).map((k) => chip("kind", k, k, n((r) => r.kind === k))),
      },
      {
        label: "result",
        chips: [chip("result", "failing", "not passing", n((r) => r.verdict !== "pass"), facetDeco.bad)],
      },
      {
        label: "host",
        chips: hosts.map((x) => chip("host", x, x, n((r) => r.s.host === x), facetDeco.host)),
      },
    ];
    const clearHref = f.kind || f.host || f.result ? "#/test-runs" : null;

    const shown = all.filter((r) => testRunMatches(r, f));
    if (!shown.length) {
      slot.append(...filterPanel(h("p", { class: "empty" }, all.length ? "(no runs match)" : "(no test runs yet)"), null, groups));
      return root;
    }
    const table =
      h(
        "table",
        { class: "audit test-runs" },
        h(
          "thead",
          null,
          h(
            "tr",
            null,
            h("th", null, "run"),
            h("th", null, "kind"),
            h("th", null, "host"),
            h("th", null, "tested"),
            h("th", null, "result"),
            h("th", null, "counts"),
            h("th", null, "took"),
            h("th", null, "received"),
            h("th", null, "why"),
          ),
        ),
        h(
          "tbody",
          null,
          shown.map((r) => {
            const s = r.s;
            const took = s.started_at && s.finished_at
              ? Math.round((Date.parse(s.finished_at) - Date.parse(s.started_at)) / 1000)
              : null;
            return h(
              "tr",
              null,
              h("td", null, testRunLink(r.kind, s.run_id, s.run_id)),
              h("td", null, r.kind),
              h("td", null, hostChip(s.host, testRunsHref({ ...f, host: s.host }))),
              h("td", null, testRunSubject(r.kind, s)),
              h("td", null, testRunVerdictSpan(r.verdict)),
              h("td", { class: "fg-mute" }, testRunCounts(r.kind, s)),
              h("td", { class: "num" }, took == null ? "" : fmtDuration(took)),
              h("td", { title: s.received_at || "" }, fmtAgo(s.received_at || s.finished_at)),
              h("td", { class: "fg-mute" }, s.reason || ""),
            );
          }),
        ),
      );
    slot.append(...filterPanel(table, "package, composition, build, run id, why", groups, clearHref));
    return root;
  }

  // A key/value list; a value is text, a node, or empty to leave the row out.
  function testRunFacts(rows) {
    const dl = h("dl", { class: "review-dl" });
    for (const [k, v] of rows) {
      if (v == null || v === "") continue;
      dl.appendChild(h("dt", null, k));
      dl.appendChild(h("dd", null, v));
    }
    return dl;
  }

  function testRunMessages(list) {
    const msgs = (list || []).filter(Boolean);
    if (!msgs.length) return null;
    return h("div", { class: "test-run-msgs" }, msgs.map((m) => h("div", null, String(m))));
  }

  function testRunChecks(kind, runId, checks, present) {
    const order = { fail: 0, error: 1, skip: 3, pass: 4 };
    const sorted = [...checks].sort((a, b) => (order[a.status] ?? 2) - (order[b.status] ?? 2));
    return h(
      "table",
      { class: "audit test-run-checks" },
      h("thead", null, h("tr", null, h("th", null, "check"), h("th", null, "result"), h("th", null, "took"), h("th", null, "said"))),
      h(
        "tbody",
        null,
        sorted.map((c) =>
          h(
            "tr",
            null,
            h("td", { title: c.title || "" }, h("div", { class: "mono" }, c.id), h("div", { class: "fg-mute" }, c.title || "")),
            h("td", null, testRunVerdictSpan(c.status || "?")),
            h("td", { class: "num" }, c.duration_ms != null ? `${(c.duration_ms / 1000).toFixed(1)}s` : ""),
            h(
              "td",
              null,
              testRunMessages(c.messages),
              (c.artifacts || []).map((a) => {
                const name = typeof a === "string" ? a : a.name;
                return present.has(name)
                  ? h("a", { class: "test-run-artifact", href: testRunArtifactUrl(kind, runId, name), target: "_blank", rel: "noopener noreferrer" }, name)
                  : h("span", { class: "fg-mute" }, `${name} (not uploaded)`);
              }),
            ),
          ),
        ),
      ),
    );
  }

  function testRunReproResults(results) {
    return h(
      "table",
      { class: "audit test-run-checks" },
      h("thead", null, h("tr", null, h("th", null, "build"), h("th", null, "result"), h("th", null, "outputs"), h("th", null, "took"), h("th", null, "said"))),
      h(
        "tbody",
        null,
        results.map((r) => {
          const o = r.outputs || {};
          return h(
            "tr",
            null,
            h("td", { title: r.record || "" }, h("a", { class: "id-package", href: nvrHref(r.name, r.version, r.release) }, `${r.name}-${r.version}-${r.release}`)),
            h("td", null, testRunVerdictSpan(r.verdict === "reproduced" ? "pass" : r.verdict || "?"), r.verdict && r.verdict !== "reproduced" ? ` ${r.verdict}` : ""),
            h("td", { class: "fg-mute" }, `${o.matched || 0}/${o.total || 0} matched` + (o.diverged ? `, ${o.diverged} diverged` : "") + (o.missing ? `, ${o.missing} missing` : "")),
            h("td", { class: "num" }, r.duration_ms != null ? `${(r.duration_ms / 1000).toFixed(1)}s` : ""),
            h("td", null, testRunMessages(r.messages)),
          );
        }),
      ),
    );
  }

  function testRunDetails(obj) {
    if (!obj || typeof obj !== "object") return null;
    const rows = Object.entries(obj).filter(([, v]) => v != null && typeof v !== "object");
    if (!rows.length) return null;
    return h("span", { class: "fg-mute" }, rows.map(([k, v]) => `${k}: ${v}`).join("; "));
  }

  async function viewTestRun(kind, runId) {
    const root = h("section");
    if (!TEST_RUN_KINDS[kind]) {
      root.appendChild(h("h1", null, "Not found"));
      root.appendChild(h("p", null, `no test run kind "${kind}" (image, repro or package)`));
      return root;
    }
    root.appendChild(h("p", null, h("a", { href: testRunsHref({ kind }) }, `all ${kind} test runs`)));
    root.appendChild(h("h1", null, `${kind} test run `, h("span", { class: "id-test-run" }, runId)));
    let run;
    try {
      run = await api(testRunApi(kind, runId));
    } catch (e) {
      root.appendChild(renderError(e));
      return root;
    }
    const s = run.summary || {};
    const rep = run.report || {};
    const present = new Set(run.artifacts_present || []);
    const verdict = testRunVerdict(kind, s);
    root.appendChild(h("p", null, testRunVerdictSpan(verdict), " ", testRunCounts(kind, s), s.complete === false ? " (incomplete)" : ""));

    const env = rep.environment || {};
    const tool = rep.tool || {};
    const lib = rep.library || null;
    const base = rep.base || null;
    const pkg = rep.package || null;
    const took = s.started_at && s.finished_at
      ? fmtDuration(Math.round((Date.parse(s.finished_at) - Date.parse(s.started_at)) / 1000))
      : "";
    root.appendChild(
      testRunFacts([
        ["tested", kind === "repro" ? null : testRunSubject(kind, s)],
        ["record", pkg ? pkg.record : s.record],
        ["why", s.reason],
        ["closure", s.closure],
        ["host", hostChip(s.host, testRunsHref({ host: s.host }))],
        ["started", s.started_at],
        ["finished", s.finished_at ? `${s.finished_at} (took ${took})` : null],
        ["received", s.received_at],
        ["signature", s.signature_verified == null ? null : s.signature_verified ? "verified" : "NOT verified"],
        ["environment", [env.name, env.kind, env.description].filter(Boolean).join(", ")],
        ["host profile", testRunDetails(env.profile)],
        ["tool", [tool.name, tool.version].filter(Boolean).join(" ") || null],
        ["tool details", testRunDetails(tool.details)],
        ["library", lib ? `${lib.revision || "?"}${lib.verified === false ? " (unverified)" : ""}` : s.library_revision],
        ["library index", lib ? lib.index_sha256 : s.library_index_sha256],
        ["tests digest", lib ? lib.tests_digest : s.tests_digest],
        ["base", base
          ? h(
              "a",
              { class: "id-build", href: `#/images/${encodeURIComponent(base.composition)}/${encodeURIComponent(base.build_id)}` },
              `${base.composition}/${base.build_id}`,
            )
          : null],
        ["sample", rep.sample ? testRunDetails(rep.sample) : null],
        ["raw report", h("a", { href: testRunApi(kind, runId), target: "_blank", rel: "noopener noreferrer" }, "JSON")],
      ]),
    );

    const arts = rep.artifacts || [];
    if (arts.length) {
      root.appendChild(h("h2", null, "Uploaded files"));
      root.appendChild(
        h(
          "ul",
          { class: "test-run-files" },
          arts.map((a) =>
            h(
              "li",
              null,
              present.has(a.name)
                ? h("a", { href: testRunArtifactUrl(kind, runId, a.name), target: "_blank", rel: "noopener noreferrer" }, a.name)
                : h("span", { class: "fg-mute" }, `${a.name} (not uploaded)`),
              h("span", { class: "fg-mute" }, ` ${a.media_type || ""}, ${fmtBytes(a.size || 0)}`),
            ),
          ),
        ),
      );
    }

    if (kind === "repro") {
      root.appendChild(h("h2", null, "Builds"));
      root.appendChild(filtered(testRunReproResults(rep.results || []), "build, verdict"));
    } else {
      root.appendChild(h("h2", null, "Checks"));
      root.appendChild(filtered(testRunChecks(kind, runId, rep.checks || [], present), "check, message"));
    }

    if (pkg && (pkg.inputs || []).length) {
      root.appendChild(
        h(
          "details",
          { class: "test-run-inputs" },
          h("summary", null, `Installed with it: ${pkg.inputs.length} subpackage(s)`),
          h(
            "table",
            { class: "audit" },
            h("thead", null, h("tr", null, h("th", null, "package"), h("th", null, "subpackage"), h("th", null, "version"))),
            h(
              "tbody",
              null,
              pkg.inputs.map((i) =>
                h(
                  "tr",
                  null,
                  h("td", null, h("a", { class: "id-package", href: nvrHref(i.name, i.version, i.release) }, i.name)),
                  h("td", null, i.subpkg || ""),
                  h("td", { class: "mono" }, `${i.version}-${i.release}`),
                ),
              ),
            ),
          ),
        ),
      );
    }

    if (testRunHtmlReport(run)) {
      root.appendChild(h("h2", null, "Report"));
      root.appendChild(
        h("p", null, h("button", { type: "button", onclick: () => openTestRunReport(kind, runId) }, "open report")),
      );
    }
    return root;
  }

  // A top-level anchor that reveals a hover menu of related siblings.
  // The anchor itself navigates (to the group's hot member); the menu
  // holds the warm/cold siblings one hop away, hottest first.
  function navGroup(anchorHref, anchorLabel, items) {
    const group = h(
      "span",
      { class: "navgroup" },
      h(
        "a",
        {
          class: "navtop",
          href: anchorHref,
          onclick: (ev) => closeNavGroup(group, ev.currentTarget),
        },
        anchorLabel,
      ),
      h(
        "span",
        { class: "navmenu" },
        items.map(([href, label]) =>
          h("a", { href, onclick: (ev) => closeNavGroup(group, ev.currentTarget) }, label),
        ),
      ),
    );
    return group;
  }

  // Hover/focus-within keep a CSS menu open; after picking an item the
  // SPA only swaps the hash, so without help the menu stays under the
  // still-focused (and possibly still-hovered) anchor. Drop focus and
  // force it shut, re-arming hover once the pointer leaves the group.
  function closeNavGroup(group, anchor) {
    anchor.blur();
    group.classList.add("navclosed");
    group.addEventListener(
      "mouseleave",
      () => group.classList.remove("navclosed"),
      { once: true },
    );
  }

  // Second nav line: the things the distro is MADE OF, in the order one
  // is built from the last -- a recipe builds a package, packages go in a
  // set, a composition consumes them, an image is what it produces. Each
  // carries the colour its ids already use everywhere else in the SPA, so
  // the row doubles as the legend for that vocabulary.
  //
  // `recipes` lands on #/registries: that view is already the
  // cross-registry recipe list (it fetches every registry's recipes into
  // one table), with the registry picker as a filter on top.
  const NAV_TYPES = [
    ["#/registries", "recipes", "recipe"],
    ["#/packages", "packages", "package"],
    ["#/sets", "sets", "set"],
    ["#/compositions", "compositions", "composition"],
    ["#/images", "images", "image"],
  ];

  function buildTypeNav() {
    return h(
      "nav",
      { class: "navtypes" },
      NAV_TYPES.map(([href, label, type]) =>
        h("a", { class: `navtype t-${type}`, href }, label),
      ),
    );
  }

  function buildNav() {
    return h(
      "nav",
      null,
      // One group for everything about a build: what a wave is doing now
      // (convergence), what it has done (runs), and the two logs of what
      // happened (activity, audit). Activity is still the landing view --
      // `#/` is where the app opens -- but it no longer needs a top-level
      // slot of its own to get back to.
      navGroup("#/builds", "builds", [
        ["#/convergence", "convergence"],
        ["#/runs", "runs"],
        ["#/", "activity"],
        ["#/audit", "audit"],
      ]),
      navGroup("#/designer", "designer", [
        ["#/closures", "closures"],
        ["#/candidates", "candidates"],
      ]),
      h("a", { href: "#/search" }, "search"),
      navGroup("#/test-runs", "tests", [
        ["#/tests", "unit tests"],
        ["#/package-tests", "package tests"],
        ["#/test-runs?kind=image", "image tests"],
        ["#/reproducibility", "reproducibility tests"],
        ["#/test-runs", "all test runs"],
      ]),
      navGroup("#/upstreams", "supply-chain", [
        ["#/upstreams", "upstreams"],
        ["#/license", "license"],
        ["#/cve", "cve"],
        ["#/malware", "malware"],
        ["#/supply-chain", "rust"],
      ]),
      h("a", { href: "#/topology" }, "topology"),
      h("a", { href: "#/reference" }, "reference"),
    );
  }

  // Consolidated home for the cold structural/reference views. Each tab
  // is the existing standalone view, unchanged; the per-view routes
  // (#/repos, #/catalog, ...) still resolve for deep links and detail
  // pages. The tab's own h1 doubles as the active-section heading.
  // -- Topology node graph (read-only view of GET /api/v1/layout) -----
  // Bipartite layout: repos in the left column, registries in the right,
  // both in config order. `realizes` edges cross the middle (the primary
  // realizer bolded); `floor` (buildroot_repo) edges arc on the left
  // between repos. Node badges show primary / kind / trust / watch flags. Read-only;
  // live editing is a follow-up (mutations ride the token bar, Admin).
  // These MUST match .topo-node's box in style.css (which sets an explicit
  // width/height with box-sizing:border-box, so borders+padding are inside
  // the box). Edge anchors are computed from them; if they drift, arrowheads
  // land inside the node instead of at its edge.
  const TOPO_NW = 214; // node width (px) -- fits four badges (a blessed
  // tip carries primary + blessed + kind + key)
  const TOPO_NH = 54; // node height (px)
  const TOPO_GAP = 5; // standoff between a node edge and an edge endpoint

  function topoRepoNode(r, x, y, blessed) {
    // A url-bearing repo is a federated mirror: floors-only, so it shows a
    // `federated` badge instead of primary, and no watch flags -- even against
    // un-coerced data, so the graph reads floors-only before the daemon
    // normalizes the stored shape.
    const fed = !!r.url;
    const w = r.watch || { upstream: true, cve: true, bump: true, malware: true };
    return h(
      "div",
      { class: `topo-node repo${fed ? " federated" : ""}`, style: `left:${x}px;top:${y}px` },
      // Pinned to the node's top-right corner rather than queued behind the
      // badges: a blessed tip already fills the badge row, which pushed the
      // flags out of the fixed-height box entirely.
      fed
        ? null
        : h(
            "span",
            {
              class: "topo-watch",
              // `m` is absent-means-on, matching the inspector: an old
              // topology row that predates the field still scans.
              title: "watched by upstream / cve / bump / malware (dim = off)",
            },
            h("span", { class: w.upstream ? "on" : "off" }, "u"),
            h("span", { class: w.cve ? "on" : "off" }, "c"),
            h("span", { class: w.bump ? "on" : "off" }, "b"),
            h("span", { class: w.malware !== false ? "on" : "off" }, "m"),
          ),
      h("div", { class: "topo-name" }, r.name),
      h(
        "div",
        { class: "topo-badges" },
        fed
          ? h("span", { class: "topo-badge federated", title: `federated: synced from ${r.url}` }, "federated")
          : r.primary && r.realizes
          ? h("span", { class: "topo-badge primary" }, "primary")
          : null,
        r.scratch_floor
          ? h(
              "span",
              {
                class: "topo-badge scratch",
                title:
                  "scratch floor: the default floor for scratch / designer builds that name no target repo",
              },
              "scratch",
            )
          : null,
        blessed && blessed.set.has(r.name)
          ? h(
              "span",
              {
                class:
                  "topo-badge blessed" +
                  (r.name === blessed.current ? " blessed-current" : ""),
                title:
                  r.name === blessed.current
                    ? "blessed native base: the converged tip the distro floors on now"
                    : "blessed native base of an earlier generation -- a permanent floor",
              },
              "blessed",
            )
          : null,
        h("span", { class: `topo-badge kind-${r.kind}` }, r.kind),
        h(
          "span",
          {
            class: `topo-badge ${
              r.trust.has_signing_key ? "signed" : r.url ? "federated" : "unsigned"
            }`,
            title: r.trust.has_signing_key
              ? "has a signing key"
              : r.url
                ? "federated: consumed from a peer and verified against a pinned trust root, never signed here"
                : "no signing key (draft)",
          },
          r.trust.has_signing_key ? "key" : r.url ? "federated" : "no-key",
        ),
      ),
    );
  }

  function topoRegNode(r, x, y) {
    return h(
      "div",
      { class: "topo-node registry", style: `left:${x}px;top:${y}px` },
      h("div", { class: "topo-name" }, r.name),
      h(
        "div",
        { class: "topo-badges" },
        h("span", { class: `topo-badge mode-${r.default_mode}` }, r.default_mode),
      ),
    );
  }

  // Longest-path layer per node: layer = 1 + max(layer of its deps), a
  // source (no deps) = 0. `depsOf(node)` lists the names this node sits
  // ABOVE (a repo floors-on). Ground-up: layer 0 is
  // the foundation and is drawn at the BOTTOM. So a node is always above
  // everything it depends on, and buildroots land oldest-lowest naturally.
  function topoLayers(nodes, depsOf) {
    const byName = {};
    nodes.forEach((n) => (byName[n.name] = n));
    const layer = {};
    function calc(name, seen) {
      if (layer[name] != null) return layer[name];
      if (seen.has(name)) return 0; // cycle guard (validation prevents this)
      seen.add(name);
      const deps = depsOf(byName[name]).filter((dn) => byName[dn]);
      const l = deps.length ? 1 + Math.max(...deps.map((dn) => calc(dn, seen))) : 0;
      seen.delete(name);
      return (layer[name] = l);
    }
    nodes.forEach((n) => calc(n.name, new Set()));
    return layer;
  }

  // Hand-placed node positions, key ("r:name" / "p:name") -> {x, y}. Survives
  // a re-render of the view so a poll refresh does not throw away a drag;
  // "redraw" empties it to fall back to the computed layout.
  const topoMoved = {};

  // Key of the node whose inspector is open, or null. Module-scope so a
  // re-render after a write reopens the same panel.
  let topoSelected = null;

  // Staged-but-unapplied field edits, "<kind>:<name>|<field>" -> entry.
  // Module-scope for the same reason: a re-render must not silently discard
  // edits the operator has queued but not yet applied.
  const topoPending = {};

  // One labelled row in the inspector. `control` is the live input.
  function insRow(label, control) {
    return h("div", { class: "topo-ins-row" }, h("label", null, label), control);
  }

  // A <select> that PATCHes on change. Options are [value, text] pairs; a
  // null value round-trips as an absent field (which the sparse patch reads
  // as "leave alone"), so callers that need a real clear pass a sentinel.
  function insSelect(value, options, enabled, onpick) {
    const sel = h("select", { class: "topo-ins-input", disabled: !enabled || null });
    options.forEach(([v, t]) => {
      const o = h("option", { value: v == null ? "" : v }, t);
      if ((v == null ? "" : v) === (value == null ? "" : value)) o.selected = true;
      sel.appendChild(o);
    });
    sel.addEventListener("change", () => onpick(sel.value === "" ? null : sel.value));
    return sel;
  }

  function insCheck(value, enabled, ontoggle) {
    const cb = h("input", { type: "checkbox", disabled: !enabled || null });
    cb.checked = !!value;
    cb.addEventListener("change", () => ontoggle(cb.checked));
    return cb;
  }

  // Within a layer, several nodes share a row: give each a horizontal slot.
  async function viewLayoutGraph() {
    let d;
    try {
      d = await api("/api/v1/layout");
    } catch (e) {
      return h("div", { class: "topo-graph-err" }, `failed to load /api/v1/layout: ${e.message}`);
    }
    // The dispatcher's topology has no notion of blessed -- it is a
    // record of what a wave proved, not a routing field -- so the badge
    // comes from the local read and is merged in by name.
    const blessed = await fetchBlessed();
    const paths = await fetchPaths();
    const repos = d.repos || [];
    const regs = d.registries || [];
    const rowH = 111; // vertical pitch (one node per row): TOPO_NH + 57 of gap
    const colGap = 150; // middle gap that carries the realizes edges
    // (5 fan lanes at 16px spread need ~80 of it; the rest is breathing room)
    // Side room for edges that detour around a node. Asymmetric on purpose:
    // the repo column is dense so floor edges detour often and need real
    // room on the right, while the registry column is sparse (registries are
    // levelled with their realizers) so its edges rarely detour at all --
    // a full-width left gutter would just be dead space.
    const gutterL = 28;
    const gutterR = TOPO_NW / 2;
    const padX = 16;
    const padY = 24;

    const regByName = {};
    regs.forEach((r) => (regByName[r.name] = r));
    const isBootstrapReg = (r) => r && r.default_mode === "bootstrap";

    // A repo's floor, which is now simply its own: a registry has no floor
    // to inherit, and validation requires one of any repo that realizes a
    // registry. Nothing to re-derive.
    const floorOf = (r) => r.buildroot_repo || null;

    // Registries no longer depend on each other (no consume graph); they are
    // levelled with their realizing repos, so they all start at layer 0 here.
    const regLayer = topoLayers(regs, () => []);
    const repoLayer = topoLayers(repos, (r) => {
      const f = floorOf(r);
      return f ? [f] : [];
    });

    // Sink the bootstrap world so the release layer floats on top of it:
    // repos serving the bootstrap chain sort below the repos that realize a
    // release registry. The floors a bootstrap repo stands on (Seed, the
    // blessed native base -- they realize nothing) stay down with it: they
    // are what the chain is built on, so floating them would point their
    // floor arrows downward. Layer orders within a group, so nothing ever
    // sits below something it depends on.
    const repoGroup = (r) =>
      r.realizes && regByName[r.realizes] && !isBootstrapReg(regByName[r.realizes]) ? 1 : 0;

    // ONE repo per row, foundation-first (group, then layer, then config
    // order). No horizontal stacking.
    const reposOrd = repos
      .map((n, i) => [n, i])
      .sort(
        (a, b) =>
          repoGroup(a[0]) - repoGroup(b[0]) ||
          repoLayer[a[0].name] - repoLayer[b[0].name] ||
          a[1] - b[1],
      )
      .map((x) => x[0]);
    const row = {};
    reposOrd.forEach((n, i) => (row["p:" + n.name] = i));

    // A registry is levelled with its LOWEST realizing repo, so that realizes
    // edge runs straight across and its remaining realizers fan upward from
    // there. Rows come from the repo column, so a registry never needs its own
    // ordering -- and a bootstrap registry lands next to the bottom of its
    // chain while base/common rise to sit beside Base/Common. A registry
    // nothing realizes (a draft) drops to the lowest free row.
    const lowestRealizer = {};
    repos.forEach((r) => {
      if (!r.realizes) return;
      const rr = row["p:" + r.name];
      if (lowestRealizer[r.realizes] == null || rr < lowestRealizer[r.realizes]) {
        lowestRealizer[r.realizes] = rr;
      }
    });
    const takenRegRows = new Set();
    regs.forEach((r) => {
      if (lowestRealizer[r.name] == null) return;
      row["r:" + r.name] = lowestRealizer[r.name];
      takenRegRows.add(lowestRealizer[r.name]);
    });
    let freeRow = 0;
    regs.forEach((r) => {
      if (row["r:" + r.name] != null) return;
      while (takenRegRows.has(freeRow)) freeRow++;
      row["r:" + r.name] = freeRow;
      takenRegRows.add(freeRow);
    });
    const nRows = Math.max(reposOrd.length, ...regs.map((r) => row["r:" + r.name] + 1), 1);

    // Registries LEFT, repos RIGHT. Both share the bottom baseline (row 0 =
    // foundation = lowest on the panel).
    const regX = padX + gutterL;
    const repoX = regX + TOPO_NW + colGap;
    const width = repoX + TOPO_NW + gutterR + padX;
    const height = padY * 2 + (nRows - 1) * rowH + TOPO_NH;
    const yReg = (name) => padY + (nRows - 1 - row["r:" + name]) * rowH;
    const yRepo = (name) => padY + (nRows - 1 - row["p:" + name]) * rowH;

    // One marker per edge kind so each arrowhead can be filled to match its
    // line. markerUnits=userSpaceOnUse keeps every head the same size --
    // the default (strokeWidth) scales the head with the line, which makes
    // the bolded primary edge's head bigger than the rest.
    const arrowMarker = (kind) =>
      svg(
        "marker",
        {
          id: `topo-arrow-${kind}`,
          viewBox: "0 0 10 10",
          refX: 9,
          refY: 5,
          markerWidth: 9,
          markerHeight: 9,
          markerUnits: "userSpaceOnUse",
          orient: "auto-start-reverse",
        },
        svg("path", { d: "M0,0 L10,5 L0,10 z", class: `topo-arrowhead ${kind}` }),
      );
    const edges = [
      svg("defs", null, arrowMarker("realizes"), arrowMarker("floor")),
    ];

    // -- Positions -------------------------------------------------------
    // The computed layout is only a STARTING position. Every coordinate below
    // is derived from pos(key) at paint time, so a dragged node drags its
    // edges and ports with it without any of this being recomputed.
    const autoPos = {};
    regs.forEach((r) => (autoPos["r:" + r.name] = { x: regX, y: yReg(r.name) }));
    repos.forEach((r) => (autoPos["p:" + r.name] = { x: repoX, y: yRepo(r.name) }));
    const allKeys = Object.keys(autoPos);
    const pos = (key) => topoMoved[key] || autoPos[key];

    // -- Ports -----------------------------------------------------------
    // A port is a fixed attachment point on a node's box. Floor attaches 75%
    // across, on the top edge going out and the bottom edge coming in; it is
    // repo-to-repo, so only repos carry floor ports. Registries carry only a
    // realizes port.
    const PORT_FLOOR = 0.75;

    // Would a vertical run at these x's cross some other node's box? Checked
    // geometrically rather than by row index, so it stays right once nodes
    // have been dragged off their rows.
    const crosses = (xs, yTop, yBot, skip) =>
      allKeys.some((k) => {
        if (skip.includes(k)) return false;
        const p = pos(k);
        if (p.y + TOPO_NH <= yTop || p.y >= yBot) return false;
        return xs.some((x) => x > p.x - 2 && x < p.x + TOPO_NW + 2);
      });

    // Orthogonal edge from the TOP of the lower node to the BOTTOM of the
    // higher one, both at the same fraction across their boxes. Straight when
    // the ports line up and the run is clear; a single dog-leg at the midline
    // when a drag has knocked them out of column; out through the side gutter
    // when a box is in the way.
    const vPath = (loKey, hiKey, frac, gutterX) => {
      const a = pos(loKey);
      const b = pos(hiKey);
      const x = a.x + TOPO_NW * frac;
      const xh = b.x + TOPO_NW * frac;
      const y0 = a.y - TOPO_GAP;
      const y1 = b.y + TOPO_NH + TOPO_GAP;
      const jog = 14;
      if (crosses([x, xh], Math.min(y0, y1), Math.max(y0, y1), [loKey, hiKey])) {
        return (
          `M${x},${y0} L${x},${y0 - jog} L${gutterX},${y0 - jog} ` +
          `L${gutterX},${y1 + jog} L${xh},${y1 + jog} L${xh},${y1}`
        );
      }
      if (Math.abs(x - xh) < 0.5) return `M${x},${y0} L${xh},${y1}`;
      const ym = (y0 + y1) / 2;
      return `M${x},${y0} L${x},${ym} L${xh},${ym} L${xh},${y1}`;
    };

    // Each entry pairs a live element with the function that (re)computes its
    // geometry. Redrawing is walking these, not rebuilding the DOM.
    const edgePaths = [];
    const addEdge = (cls, tip, d) => {
      const el = svg(
        "path",
        { d: d(), class: `topo-edge ${cls}`, "marker-end": `url(#topo-arrow-${cls})` },
        tip ? svg("title", null, tip) : null,
      );
      edgePaths.push({ el, d });
      edges.push(el);
    };

    // floor: effective floor (top port) -> the repo flooring on it (bottom
    // port), both 75% across; detour through the right gutter.
    repos.forEach((r) => {
      const f = floorOf(r);
      if (!f || !autoPos["p:" + f]) return;
      const tip = `${r.name} floors on ${f}`;
      addEdge("floor", tip, () =>
        vPath(
          "p:" + f,
          "p:" + r.name,
          PORT_FLOOR,
          pos("p:" + r.name).x + TOPO_NW + gutterR / 2,
        ),
      );
    });
    // realizes: registry right port -> repo left port. A levelled pair runs
    // straight across; the rest turn twice in the gap between the columns,
    // each on its own vertical lane so a fan of them never overlaps. Lanes
    // run outermost to the highest repo, so the legs nest instead of crossing.
    const realizesEdges = repos.filter((r) => r.realizes && autoPos["r:" + r.realizes]);
    const fan = realizesEdges
      .filter((r) => Math.abs(yReg(r.realizes) - yRepo(r.name)) >= 0.5)
      .map((r) => r.name)
      .reverse();
    realizesEdges.forEach((r) => {
      const lane = fan.indexOf(r.name);
      addEdge(`realizes${r.primary ? " primary" : ""}`, `${r.name} realizes ${r.realizes}`, () => {
        const a = pos("r:" + r.realizes);
        const b = pos("p:" + r.name);
        const x0 = a.x + TOPO_NW + TOPO_GAP;
        const y0 = a.y + TOPO_NH / 2;
        const x1 = b.x - TOPO_GAP;
        const y1 = b.y + TOPO_NH / 2;
        if (Math.abs(y0 - y1) < 0.5) return `M${x0},${y0} L${x1},${y1}`;
        const mid = x0 + (x1 - x0) / 2 + (lane < 0 ? 0 : ((lane % 5) - 2) * 16);
        return `M${x0},${y0} L${mid},${y0} L${mid},${y1} L${x1},${y1}`;
      });
    });

    // Every node shows its ports whether or not an edge is attached, so it
    // is visible where a connection can be made (and which kinds are legal
    // for that node). Drawn above the boxes so the whole dot shows.
    const ports = [];
    const portCircles = [];
    const port = (key, fx, fy, kind, tip) => {
      const p = pos(key);
      const el = svg(
        "circle",
        { cx: p.x + fx, cy: p.y + fy, r: 4, class: `topo-port ${kind}` },
        svg("title", null, tip),
      );
      portCircles.push({ el, key, fx, fy });
      ports.push(el);
    };
    regs.forEach((r) => {
      const k = "r:" + r.name;
      port(k, TOPO_NW, TOPO_NH / 2, "realizes", `${r.name}: realized by`);
    });
    repos.forEach((r) => {
      const k = "p:" + r.name;
      port(k, TOPO_NW * PORT_FLOOR, 0, "floor", `${r.name}: floored on by`);
      port(k, TOPO_NW * PORT_FLOOR, TOPO_NH, "floor", `${r.name}: floors on`);
      port(k, 0, TOPO_NH / 2, "realizes", `${r.name}: realizes`);
    });

    const svgLayer = svg("svg", { class: "topo-edges", width, height }, ...edges);
    const portLayer = svg("svg", { class: "topo-ports", width, height }, ...ports);
    const nodeEls = [
      ...regs.map((r) => ({ key: "r:" + r.name, el: topoRegNode(r, regX, yReg(r.name)) })),
      ...repos.map((r) => ({
        key: "p:" + r.name,
        el: topoRepoNode(r, repoX, yRepo(r.name), blessed),
      })),
    ];
    const canvas = h(
      "div",
      { class: "topo-canvas", style: `width:${width}px;height:${height}px` },
      svgLayer,
      ...nodeEls.map((n) => n.el),
      portLayer,
    );

    // Push current positions into the DOM. The canvas grows to keep a node
    // dragged past the original bounds reachable, but never shrinks below the
    // computed size.
    const paint = () => {
      let w = width;
      let ht = height;
      allKeys.forEach((k) => {
        const p = pos(k);
        w = Math.max(w, p.x + TOPO_NW + padX);
        ht = Math.max(ht, p.y + TOPO_NH + padY);
      });
      nodeEls.forEach((n) => {
        const p = pos(n.key);
        n.el.style.left = `${p.x}px`;
        n.el.style.top = `${p.y}px`;
      });
      edgePaths.forEach((e) => e.el.setAttribute("d", e.d()));
      portCircles.forEach((c) => {
        const p = pos(c.key);
        c.el.setAttribute("cx", p.x + c.fx);
        c.el.setAttribute("cy", p.y + c.fy);
      });
      canvas.style.width = `${w}px`;
      canvas.style.height = `${ht}px`;
      [svgLayer, portLayer].forEach((s) => {
        s.setAttribute("width", w);
        s.setAttribute("height", ht);
      });
    };

    // Drag a node by its box. Pointer capture keeps the drag alive when the
    // cursor outruns the box, which it easily does on a fast throw.
    nodeEls.forEach((n) => {
      n.el.addEventListener("pointerdown", (ev) => {
        if (ev.button !== 0) return;
        ev.preventDefault();
        // Grab offset is measured against the CANVAS, not the viewport, so
        // the node does not jump if the scroll container moves mid-drag.
        const start = pos(n.key);
        const r0 = canvas.getBoundingClientRect();
        const ox = ev.clientX - r0.left - start.x;
        const oy = ev.clientY - r0.top - start.y;
        let moved = false;
        n.el.setPointerCapture(ev.pointerId);
        const move = (e) => {
          const rect = canvas.getBoundingClientRect();
          // A few px of slop, so a click that jitters still selects rather
          // than counting as a drag.
          if (!moved && Math.abs(e.clientX - ev.clientX) + Math.abs(e.clientY - ev.clientY) < 4) {
            return;
          }
          if (!moved) {
            moved = true;
            n.el.classList.add("dragging");
          }
          topoMoved[n.key] = {
            x: Math.max(0, e.clientX - rect.left - ox),
            y: Math.max(0, e.clientY - rect.top - oy),
          };
          paint();
        };
        const up = () => {
          if (!moved) {
            topoSelected = topoSelected === n.key ? null : n.key;
            showInspector();
          }
          n.el.classList.remove("dragging");
          n.el.removeEventListener("pointermove", move);
          n.el.removeEventListener("pointerup", up);
          n.el.removeEventListener("pointercancel", up);
        };
        n.el.addEventListener("pointermove", move);
        n.el.addEventListener("pointerup", up);
        n.el.addEventListener("pointercancel", up);
      });
    });

    // -- Inspector -------------------------------------------------------
    // Click a node to open its properties. Routing fields write straight
    // through to the Admin-gated layout API and the view re-renders from the
    // server's answer, so what you see is always the applied topology rather
    // than an optimistic guess. Identity and trust are read-only here.
    const canEdit = !!getDesignerToken();
    const status = h("div", { class: "topo-ins-status" });
    const write = async (fn) => {
      status.className = "topo-ins-status busy";
      status.textContent = "saving...";
      try {
        await fn();
        route({ keepScroll: true });
      } catch (e) {
        status.className = "topo-ins-status err";
        status.textContent = e.message;
      }
    };

    // -- Staging ---------------------------------------------------------
    // Field edits do not write; they accumulate as pending changes that the
    // Apply button sends as ONE batch. That is not just convenience: some
    // edit sets have no legal intermediate (repointing a primary passes
    // through two-primaries or none, each rejected on its own), so applying
    // them one at a time is impossible regardless of order.
    const stageId = (kind, name, field) => `${kind}:${name}|${field}`;
    const stage = (kind, name, label, field, from, to) => {
      const id = stageId(kind, name, field);
      // Editing back to the server's value is not a change -- drop it, so
      // the pending list never shows a no-op.
      if (from === to) delete topoPending[id];
      else topoPending[id] = { kind, name, label, field, from, to };
      // A staged set-primary names the registry it promotes into. If the
      // repo's `realizes` then moves, follow it; if it is detached, the
      // promotion has nowhere to land, so drop it rather than let the batch
      // fail on a target the operator can no longer see.
      if (kind === "p" && field === "realizes") {
        const pid = stageId("p", name, "__primary");
        if (topoPending[pid]) {
          if (to) topoPending[pid].to = to;
          else delete topoPending[pid];
        }
      }
      showInspector();
    };
    // The value a control should show: the staged one if this field is
    // pending, otherwise what the server last reported.
    const staged = (kind, name, field, actual) => {
      const e = topoPending[stageId(kind, name, field)];
      return e ? e.to : actual;
    };
    const stageRepo = (r, label, field, to) =>
      stage("p", r.name, label, field, r[field] === undefined ? null : r[field], to);

    const patchRepo = (name, body) =>
      write(() => apiPatch(`/api/v1/layout/repos/${encodeURIComponent(name)}`, body));
    const patchReg = (name, body) =>
      write(() => apiPatch(`/api/v1/layout/registries/${encodeURIComponent(name)}`, body));

    const ro = (v) => h("span", { class: "topo-ins-ro" }, v == null ? "--" : String(v));

    // Pin a federated base's TUF trust anchor -- deliberately a two-step act.
    //
    // Step one fetches the upstream `1.root.json` and shows what came back.
    // That fetch authenticates NOTHING: the bytes arrive from the very server
    // they would authenticate, over a base url that is routinely plain http.
    // `docs/design/federation.md` puts the handoff in a human's hands -- "a
    // human who fetches the upstream root through a trusted channel and hashes
    // it" -- so step two asks for that independently-obtained fingerprint and
    // the API writes only on an exact match. What is automated here is the
    // fetching and the comparing, never the judgement.
    const pinAnchor = async (name) => {
      const url = `/api/v1/layout/repos/${encodeURIComponent(name)}/trust-root`;
      let preview;
      status.className = "topo-ins-status busy";
      status.textContent = "fetching upstream anchor...";
      try {
        preview = await apiPost(url, {});
      } catch (e) {
        status.className = "topo-ins-status err";
        status.textContent = e.message;
        return;
      }
      status.className = "topo-ins-status";
      status.textContent = "";
      const detail = preview.self_consistent
        ? `root v${preview.version}, ${preview.key_ids.length} key(s), threshold ${preview.threshold}, expires ${preview.expires}`
        : `NOT a valid self-signed root: ${preview.parse_error || "unparseable"}`;
      const v = await modalForm({
        title: `pin trust anchor for ${name}`,
        submitLabel: "pin",
        fields: [
          {
            key: "served",
            label: "upstream served",
            mono: true,
            derive: () => preview.sha256,
          },
          { key: "detail", label: "contents", mono: true, derive: () => detail },
          {
            key: "expect_sha256",
            label: "your fingerprint",
            hint: h(
              "div",
              { class: "field-hint" },
              "paste the sha256 you obtained through a channel INDEPENDENT of this fetch -- " +
                "read it off the peer directly, not from this page. The fetch above proves " +
                "nothing on its own; this comparison is the whole trust handoff.",
            ),
            placeholder: "64 hex chars",
            required: true,
            mono: true,
          },
        ],
      });
      if (v === null) return;
      await write(async () => {
        const res = await apiPost(url, { expect_sha256: v.expect_sha256.trim() });
        if (!res.written) throw new Error("anchor not written");
      });
    };

    const repoRows = (r) => {
      // A url-bearing repo is a federated mirror: floors-only. It realizes no
      // registry, is no registry's primary, and is never watched -- so those
      // controls are hidden and the layout API would refuse them anyway. Its
      // one editable relationship is the floor it stands on.
      const fed = !!r.url;
      // What this repo will realize once the pending edits apply.
      const realizesNow = staged("p", r.name, "realizes", r.realizes ?? null);
      const rows = [
        insRow("name", ro(r.name)),
        insRow("root", ro(r.root)),
        ...(fed ? [insRow("url", ro(r.url))] : []),
        insRow(
          "kind",
          insSelect(
            staged("p", r.name, "kind", r.kind),
            [
              ["seed", "seed"],
              ["native", "native"],
            ],
            canEdit,
            (v) => stageRepo(r, "kind", "kind", v),
          ),
        ),
        ...(fed
          ? []
          : [
              insRow(
                "realizes",
                insSelect(
                  staged("p", r.name, "realizes", r.realizes ?? null),
                  [["", "(none -- detach)"], ...regs.map((g) => [g.name, g.name])],
                  canEdit,
                  (v) => stage("p", r.name, "realizes", "realizes", r.realizes ?? null, v),
                ),
              ),
              insRow(
                "primary",
                r.primary && !r.realizes
                  ? h(
                      "span",
                      { class: "topo-ins-ro", title: "primary only means something on a realizer" },
                      "stale flag: realizes nothing",
                    )
                  : r.primary
                  ? h("span", { class: "topo-ins-ro" }, "sole primary realizer")
                  : topoPending[stageId("p", r.name, "__primary")]
                  ? h("span", { class: "topo-ins-ro pending" }, "staged as primary")
                  : h(
                      "button",
                      {
                        class: "topo-ins-btn",
                        // Gate on the STAGED registry, not the applied one: the
                        // batch applies patches before set-primary, so attaching a
                        // repo and promoting it in one Apply is exactly the case
                        // that has no legal one-op-at-a-time path.
                        disabled: !canEdit || !realizesNow || null,
                        title: realizesNow
                          ? `make ${r.name} the sole primary realizer of ${realizesNow}`
                          : "pick a registry under `realizes` first",
                        onclick: () =>
                          stage("p", r.name, "primary", "__primary", null, realizesNow),
                      },
                      "make primary",
                    ),
              ),
            ]),
        insRow(
          "floor",
          insSelect(
            staged("p", r.name, "buildroot_repo", r.buildroot_repo ?? null),
            [
              ["", "(none -- detach)"],
              ...repos.filter((o) => o.name !== r.name).map((o) => [o.name, o.name]),
            ],
            canEdit,
            (v) =>
              stage("p", r.name, "floor", "buildroot_repo", r.buildroot_repo ?? null, v),
          ),
        ),
        insRow(
          "scratch floor",
          r.scratch_floor
            ? h("span", { class: "topo-ins-ro" }, "scratch / designer build floor")
            : h(
                "button",
                {
                  class: "topo-ins-btn",
                  disabled: !canEdit || null,
                  title: canEdit
                    ? `make ${r.name} the scratch / designer build floor (moves it here, live)`
                    : "set a token in the header to edit",
                  // Atomic + immediate (not staged): the endpoint clears the flag
                  // on every other repo, so there is no illegal in-between state.
                  onclick: () =>
                    write(() => apiPost("/api/v1/layout/scratch-floor", { repo: r.name })),
                },
                "make scratch",
              ),
        ),
      ];
      if (!fed) {
        const w = r.watch || { upstream: true, cve: true, bump: true, malware: true };
        [
          ["upstream", "watch_upstream", w.upstream],
          ["cve", "watch_cve", w.cve],
          ["bump", "watch_bump", w.bump],
          // Not a watcher like the three above: this one gates the
          // malware criterion itself -- unchecking it skips the
          // pre-build scan AND stops promotion being blocked on one.
          ["malware", "watch_malware", w.malware !== false],
        ].forEach(([label, field, val]) =>
          rows.push(
            insRow(
              `watch ${label}`,
              insCheck(staged("p", r.name, field, val), canEdit, (on) =>
                stage("p", r.name, `watch ${label}`, field, val, on),
              ),
            ),
          ),
        );
      }
      rows.push(insRow("trust root", ro(r.trust.trust_root_path)));
      // A federated base whose operator-pinned anchor is missing is configured
      // but inert: base-sync reads the anchor before anything else, so the
      // mirror never populates and any floor standing on it cannot assemble.
      // Nothing used to say so -- the node looked complete here and failed
      // hourly in the log.
      if (fed && r.trust.trust_root_present === false) {
        rows.push(
          insRow(
            "anchor",
            h(
              "span",
              null,
              h("span", { class: "topo-ins-ro unmet" }, "NOT PINNED -- base cannot sync"),
              " ",
              h(
                "button",
                {
                  class: "topo-ins-btn",
                  disabled: !canEdit || null,
                  title: canEdit
                    ? "fetch the upstream anchor and pin it after you verify its fingerprint"
                    : "set a token in the header to pin",
                  onclick: () => pinAnchor(r.name),
                },
                "pin anchor...",
              ),
            ),
          ),
        );
      } else if (fed) {
        rows.push(insRow("anchor", ro("pinned")));
      }
      rows.push(insRow("signing key", ro(r.trust.has_signing_key ? "configured" : "none")));
      // The key is a gated filesystem act, not an edit. Naming the exact path
      // is the whole affordance the editor can offer for it.
      if (r.trust.signing_key_path && !r.trust.has_signing_key) {
        rows.push(insRow("install key at", ro(r.trust.signing_key_path)));
      }
      return rows;
    };

    const regRows = (g) => {
      const rows = [
        insRow("name", ro(g.name)),
        insRow(
          "mode",
          insSelect(
            staged("r", g.name, "default_mode", g.default_mode),
            [
              ["bootstrap", "bootstrap"],
              ["release", "release"],
            ],
            canEdit,
            (v) => stage("r", g.name, "mode", "default_mode", g.default_mode, v),
          ),
        ),
      ];
      // Bump closure watcher-filed candidates for this registry route into.
      // The field shows the resolved value; blank it to fall back to the
      // default <name>-bumps (a null patch clears the explicit value).
      rows.push(
        insRow(
          "closure",
          canEdit
            ? h("input", {
                type: "text",
                class: "topo-ins-input",
                value: staged("r", g.name, "closure", g.closure) ?? "",
                placeholder: `${g.name}-bumps`,
                title: "closure this registry's bumps route into; blank = default <name>-bumps",
                onchange: (e) => {
                  const v = e.target.value.trim();
                  stage("r", g.name, "closure", "closure", g.closure, v === "" ? null : v);
                },
              })
            : ro(g.closure),
        ),
      );
      return rows;
    };

    // -- Pending changes -------------------------------------------------
    // Every staged edit, rendered as "what it was -> what it becomes", with
    // one Apply that sends the lot as a single atomic batch.
    const pending = h("div", { class: "topo-pending" });
    const disp = (v) => (v === null || v === undefined || v === "" ? "none" : String(v));

    // Fold the staged entries into batch ops: one patch per node carrying
    // all of that node's changed fields, then any set-primary ops last (a
    // repo must already realize the registry before it can be its primary).
    const buildOps = () => {
      const byNode = new Map();
      const primaries = [];
      Object.values(topoPending).forEach((e) => {
        if (e.field === "__primary") {
          primaries.push({ op: "set-primary", registry: e.to, repo: e.name });
          return;
        }
        const k = `${e.kind}:${e.name}`;
        if (!byNode.has(k)) {
          byNode.set(k, {
            op: e.kind === "r" ? "patch-registry" : "patch-repo",
            name: e.name,
            patch: {},
          });
        }
        byNode.get(k).patch[e.field] = e.to;
      });
      return [...byNode.values(), ...primaries];
    };

    // An edit reads as add / remove / change depending on whether it is
    // filling an empty field, emptying a set one, or swapping one value for
    // another -- so the colour says what KIND of edit it is at a glance.
    const changeKind = (e) => {
      if (e.field === "__primary") return "add";
      const had = e.from !== null && e.from !== undefined && e.from !== "";
      const has = e.to !== null && e.to !== undefined && e.to !== "";
      if (!had && has) return "add";
      if (had && !has) return "remove";
      return "change";
    };

    const renderPending = () => {
      pending.textContent = "";
      const entries = Object.entries(topoPending);
      if (!entries.length) return;
      pending.appendChild(
        h("div", { class: "topo-pending-head" }, `pending changes (${entries.length})`),
      );
      // Group by node: the node is named once, its edits listed under it.
      const groups = new Map();
      entries.forEach(([id, e]) => {
        const k = `${e.kind}:${e.name}`;
        if (!groups.has(k)) groups.set(k, []);
        groups.get(k).push([id, e]);
      });
      groups.forEach((rows, k) => {
        const [kind, name] = [k.slice(0, 1), k.slice(2)];
        pending.appendChild(
          h(
            "div",
            { class: "topo-pending-node" },
            h(
              "div",
              { class: "topo-pending-name" },
              `${kind === "r" ? "registry" : "repo"} `,
              h("b", null, name),
              ":",
            ),
            ...rows.map(([id, e]) =>
              h(
                "div",
                { class: `topo-pending-line ${changeKind(e)}` },
                h(
                  "span",
                  { class: "topo-pending-text" },
                  e.field === "__primary"
                    ? `primary realizer of ${e.to}`
                    : `${e.label} ${disp(e.from)} -> ${disp(e.to)}`,
                ),
                h(
                  "button",
                  {
                    class: "topo-pending-drop",
                    title: "discard this change",
                    onclick: () => {
                      delete topoPending[id];
                      showInspector();
                    },
                  },
                  "x",
                ),
              ),
            ),
          ),
        );
      });
      pending.appendChild(
        h(
          "div",
          { class: "topo-pending-foot" },
          h(
            "button",
            {
              class: "topo-ins-btn primary",
              onclick: () =>
                write(async () => {
                  await apiPost("/api/v1/layout/batch", { ops: buildOps() });
                  Object.keys(topoPending).forEach((k2) => delete topoPending[k2]);
                }),
            },
            "apply",
          ),
          h(
            "button",
            {
              class: "topo-ins-btn",
              onclick: () => {
                Object.keys(topoPending).forEach((k2) => delete topoPending[k2]);
                showInspector();
              },
            },
            "discard all",
          ),
        ),
      );
    };

    const inspector = h("aside", { class: "topo-inspector" });
    const showInspector = () => {
      renderPending();
      inspector.textContent = "";
      nodeEls.forEach((n) => n.el.classList.toggle("selected", n.key === topoSelected));
      if (!topoSelected) {
        inspector.appendChild(h("div", { class: "topo-ins-empty" }, "click a node to inspect it"));
        return;
      }
      const isReg = topoSelected.startsWith("r:");
      const name = topoSelected.slice(2);
      const node = (isReg ? regs : repos).find((n) => n.name === name);
      if (!node) {
        topoSelected = null;
        return showInspector();
      }
      inspector.appendChild(
        h(
          "div",
          { class: "topo-ins-head" },
          h("span", { class: `topo-ins-kind ${isReg ? "registry" : "repo"}` }, isReg ? "registry" : "repo"),
          h("span", { class: "topo-ins-title" }, name),
        ),
      );
      if (!canEdit) {
        inspector.appendChild(
          h("div", { class: "topo-ins-note" }, "read-only: set a token in the header to edit"),
        );
      }
      (isReg ? regRows(node) : repoRows(node)).forEach((r) => inspector.appendChild(r));
      // Delete is refused server-side while anything still points at the
      // node, so no client-side guard is needed -- the 409 reason is the
      // useful message.
      inspector.appendChild(
        h(
          "div",
          { class: "topo-ins-actions" },
          h(
            "button",
            {
              class: "topo-ins-btn danger",
              disabled: !canEdit || hasPending() || null,
              title: hasPending() ? "apply or discard the pending changes first" : null,
              onclick: async () => {
                // Best-effort: an unreachable designer just skips the warning.
                const designerDefault = isReg
                  ? await apiGet("/designer/v1/healthz").then((r) => r && r.registry, () => null)
                  : null;
                const ok = await modalConfirm({
                  title: `delete ${isReg ? "registry" : "repo"} ${name}?`,
                  message:
                    "Removed from the live topology. Refused while anything still realizes, consumes or floors on it." +
                    (designerDefault === name
                      ? ` ${name} is the designer's default registry: closures that name no registry move to the only remaining registry, or are refused until they name one.`
                      : ""),
                  confirmLabel: "delete",
                  danger: true,
                });
                if (!ok) return;
                await write(async () => {
                  await apiDelete(
                    `/api/v1/layout/${isReg ? "registries" : "repos"}/${encodeURIComponent(name)}`,
                  );
                  topoSelected = null;
                });
              },
            },
            "delete",
          ),
        ),
      );
    };

    // Create. Both kinds are born drafts: a repo gets no signing key (it
    // cannot publish until one is added through the gated file edit), and a
    // registry may have no realizer yet and is simply inert until one
    // appears. Routing can be filled in afterwards from the inspector, so
    // the forms ask only for identity.
    // Create and delete apply immediately -- they are not part of the batch
    // (it carries field edits only). Disable them while edits are staged so
    // the two models cannot interleave into a confusing half-applied state.
    const hasPending = () => Object.keys(topoPending).length > 0;
    const createBtn = (label, title, onclick) =>
      h(
        "button",
        {
          class: "topo-redraw",
          title: hasPending() ? "apply or discard the pending changes first" : title,
          disabled: !canEdit || hasPending() || null,
          onclick,
        },
        label,
      );

    // Every path below is a convention, not a rule, so the form SUGGESTS
    // them and the operator stays free to type anything. What it suggests is
    // what the existing nodes actually do -- each distinct directory they
    // live in, most-used first -- with the deployment's own canonical dir
    // from /local/paths on the end. The old form derived one directory only
    // when every node agreed on it and otherwise fell back to a hard-coded
    // literal, which is the worst of both: a tree with two repo dirs (a
    // stream and a stream-less repo -- the normal shape) got no suggestion
    // at all, and the literal it fell back to named a data root this
    // deployment moved off long ago.
    const dirOf = (p) => String(p || "").slice(0, String(p || "").lastIndexOf("/"));
    // Distinct dirs the items live in, most-used first, ties by name.
    const dirsOf = (items, pathOf) => {
      const count = new Map();
      items.forEach((n) => {
        const d = dirOf(pathOf(n));
        if (d) count.set(d, (count.get(d) || 0) + 1);
      });
      return [...count.entries()]
        .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
        .map(([d]) => d);
    };
    const uniq = (list) => [...new Set(list.filter(Boolean))];
    // A chip per candidate dir, each already carrying the leaf the rest of
    // the form implies -- the whole path, ready to click, copy or edit.
    const leafIn = (dirs, leaf) => dirs.map((d) => `${d}/${leaf}`);

    const newRepo = createBtn(
      "+ repo",
      canEdit ? "create a draft stage repo" : "set a token in the header to create",
      async () => {
        // The class knob comes FIRST because it decides what the rest of the
        // form even means: a federated mirror needs a peer url and a pinned
        // anchor, a local repo needs neither, and asking for the union of
        // both left the operator to work out which half applied.
        const rootChips = (vals) => {
          const fed = vals.class === "federated";
          const mine = repos.filter((r) => !!r.url === fed);
          return leafIn(
            uniq([...dirsOf(mine, (r) => r.root), ...dirsOf(repos, (r) => r.root), paths.repos]),
            vals.name.trim(),
          );
        };
        const trustChips = (vals) => {
          const name = vals.name.trim();
          return leafIn(
            uniq([...dirsOf(repos, (r) => r.trust.trust_root_path), paths.trust]),
            name ? `${name}.root.json` : "",
          );
        };
        const v = await modalForm({
          title: "new stage repo",
          submitLabel: "create",
          fields: [
            {
              key: "class",
              label: "kind",
              kind: "choice",
              options: [
                [
                  "local",
                  "local",
                  "a repo this node builds into and signs. It can realize a registry, become its primary, and is watched for upstream / cve / bump.",
                ],
                [
                  "federated",
                  "federated",
                  "a mirror of a peer's signed repo, maintained by base-sync. Floors-only: it realizes nothing, is never a primary, and is never watched -- so it needs the peer's url and the anchor that verifies it.",
                ],
              ],
            },
            { key: "name", label: "name", placeholder: "Buildroot-2.6", required: true },
            {
              key: "url",
              label: "peer url",
              when: (vals) => vals.class === "federated",
              hint: () =>
                "the peer's served repo. base-sync TUF-verifies it against the anchor below and copies the signed bytes verbatim.",
              placeholder: "http://peer:8082/Buildroot-2.6/",
              required: true,
              mono: true,
            },
            {
              key: "root",
              label: "root",
              hint: (vals) =>
                vals.class === "federated"
                  ? "where base-sync writes the mirrored view. It is repo-shaped and this node never publishes into it."
                  : "where the publisher writes this repo. A repo in a stream lives one level deeper, under the stream's own dir.",
              required: true,
              mono: true,
              autofill: true,
              canned: rootChips,
            },
            {
              key: "trust_root_path",
              label: "trust root",
              hint: (vals) =>
                vals.class === "federated"
                  ? "the peer's pinned 1.root.json. base-sync reads it FIRST and refuses to sync until it is installed -- pin it from the node inspector once the repo exists."
                  : "inert for a local repo (only a federated mirror's anchor is ever read), but recorded, so keep it on the convention.",
              required: true,
              mono: true,
              autofill: true,
              canned: trustChips,
            },
          ],
        });
        if (v === null) return;
        const fedUrl = v.url && v.url.trim();
        await write(async () => {
          await apiPost("/api/v1/layout/repos", {
            name: v.name.trim(),
            root: v.root.trim(),
            trust_root_path: v.trust_root_path.trim(),
            ...(fedUrl ? { url: fedUrl } : {}),
          });
          topoSelected = "p:" + v.name.trim();
        });
      },
    );

    const newReg = createBtn(
      "+ registry",
      canEdit ? "create a draft registry" : "set a token in the header to create",
      async () => {
        const v = await modalForm({
          title: "new registry",
          submitLabel: "create",
          fields: [
            { key: "name", label: "name", placeholder: "extras", required: true },
            {
              key: "description",
              label: "description",
              placeholder: "what these recipes are for",
              hint: () => "written to [registry].description in the new registry.toml.",
              required: true,
            },
            {
              key: "local_path",
              label: "local path",
              required: true,
              mono: true,
              autofill: true,
              canned: (vals) =>
                leafIn(
                  uniq([...dirsOf(regs, (g) => g.local_path), paths.recipes]),
                  vals.name.trim(),
                ),
            },
            {
              key: "git_url",
              label: "git url",
              hint: () =>
                "a registry on this box is its own remote; point it elsewhere only if the recipes really live in another clone.",
              required: true,
              mono: true,
              autofill: true,
              canned: (vals) => (vals.local_path.trim() ? [`file://${vals.local_path.trim()}`] : []),
            },
          ],
        });
        if (v === null) return;
        await write(async () => {
          await apiPost("/api/v1/layout/registries", {
            name: v.name.trim(),
            git_url: v.git_url.trim(),
            local_path: v.local_path.trim(),
            description: v.description.trim(),
          });
          topoSelected = "r:" + v.name.trim();
        });
      },
    );

    const redraw = h(
      "button",
      {
        class: "topo-redraw",
        title: "discard hand-placed positions and restore the computed layout",
        onclick: () => {
          allKeys.forEach((k) => delete topoMoved[k]);
          paint();
        },
      },
      "redraw",
    );
    // Actions above the graph, legend below it: the toolbar is something you
    // reach for, the legend is something you glance at.
    // The count sits at the right end of the toolbar, so it lands over the
    // inspector column rather than under the graph.
    const toolbar = h(
      "div",
      { class: "topo-toolbar" },
      newReg,
      newRepo,
      redraw,
      h("span", { class: "topo-count" }, `${regs.length} registries / ${repos.length} repos`),
    );
    const legend = h(
      "div",
      { class: "topo-legend" },
      h("span", { class: "topo-key realizes" }, "realizes"),
      h("span", { class: "topo-key floor" }, "floor"),
      blessed.current
        ? h(
            "span",
            {
              class: "topo-key blessed-key",
              title: `blessed native bases: ${[...blessed.set].join(", ")} (current: ${blessed.current})`,
            },
            `blessed (now ${blessed.current})`,
          )
        : null,
    );
    paint();
    showInspector();
    return h(
      "div",
      { class: "topo-graph-wrap" },
      toolbar,
      h(
        "div",
        { class: "topo-body" },
        h("div", { class: "topo-scroll" }, canvas),
        // status sits outside the pending panel: create, delete, make
        // scratch and pin anchor write at once, with nothing pending, and
        // their errors went into a detached element.
        h("div", { class: "topo-side" }, status, inspector, pending),
      ),
      legend,
    );
  }

  async function viewTopology(query) {
    const tabs = [
      ["graph", "graph", viewLayoutGraph],
      ["repos", "repos", viewRepos],
      ["catalog", "catalog", viewCatalog],
      ["stages", "stages", viewStages],
      ["trust", "trust", viewTrust],
      ["federation", "federation", viewFederation],
    ];
    const want = (query && query.get("tab")) || "graph";
    const active = tabs.find((t) => t[0] === want) || tabs[0];
    const bar = routeTabs(
      tabs.map(([key, label]) => ({ key, label, href: `#/topology?tab=${key}` })),
      active[0],
    );
    const body = await active[2](query);
    return h("section", { class: "topology" }, bar, body);
  }

  // -- Reference library (docs/design markdown, rendered client-side) -

  // The SPA ships no markdown dependency, so this is a small, deliberately
  // partial CommonMark subset covering exactly what the design docs use:
  // ATX headings, fenced code, pipe tables, blockquotes, nested lists,
  // thematic breaks, paragraphs, and inline code/bold/italic/links. It
  // builds real DOM via h() -- never innerHTML -- so there is no injection
  // surface even though the source is trusted, embedded design text.

  function slugifyAnchor(s) {
    return String(s)
      .toLowerCase()
      .replace(/[^\w\s-]/g, "")
      .trim()
      .replace(/\s+/g, "-");
  }

  function mdLink(label, url) {
    const kids = mdInline(label);
    if (/^https?:\/\//.test(url) && safeUrl(url)) {
      return h(
        "a",
        { href: safeUrl(url), target: "_blank", rel: "noopener noreferrer" },
        kids,
      );
    }
    // A sibling design doc (foo.md or foo.md#anchor, possibly path-prefixed)
    // routes into this same viewer when the slug is one we carry; otherwise
    // it still forms a stable #/reference link (a Not-found body is clearer
    // than a dead <a>).
    const md = url.match(/([\w.-]+)\.md(?:#(.+))?$/);
    if (md) {
      const slug = md[1];
      const anchor = md[2] ? `/${encodeURIComponent(slugifyAnchor(md[2]))}` : "";
      return h(
        "a",
        { href: `#/reference/${encodeURIComponent(slug)}${anchor}` },
        kids,
      );
    }
    if (url.startsWith("#")) {
      const id = slugifyAnchor(url.slice(1));
      return h(
        "a",
        {
          href: "#",
          onclick: (e) => {
            e.preventDefault();
            const t = document.getElementById(id);
            if (t) t.scrollIntoView();
          },
        },
        kids,
      );
    }
    return safeUrl(url) ? h("a", { href: safeUrl(url) }, kids) : h("span", null, kids);
  }

  function mdInline(text) {
    const nodes = [];
    let buf = "";
    let i = 0;
    const flush = () => {
      if (buf) {
        nodes.push(buf);
        buf = "";
      }
    };
    while (i < text.length) {
      const c = text[i];
      if (c === "`") {
        const end = text.indexOf("`", i + 1);
        if (end !== -1) {
          flush();
          nodes.push(h("code", null, text.slice(i + 1, end)));
          i = end + 1;
          continue;
        }
      }
      if (c === "[") {
        const close = text.indexOf("]", i + 1);
        if (close !== -1 && text[close + 1] === "(") {
          const paren = text.indexOf(")", close + 2);
          if (paren !== -1) {
            flush();
            nodes.push(
              mdLink(text.slice(i + 1, close), text.slice(close + 2, paren)),
            );
            i = paren + 1;
            continue;
          }
        }
      }
      if (c === "*" && text[i + 1] === "*") {
        const end = text.indexOf("**", i + 2);
        if (end !== -1) {
          flush();
          nodes.push(h("strong", null, mdInline(text.slice(i + 2, end))));
          i = end + 2;
          continue;
        }
      }
      if ((c === "*" || c === "_") && text[i + 1] !== c && text[i + 1] !== " ") {
        const end = text.indexOf(c, i + 1);
        if (end !== -1 && end > i + 1 && text[end - 1] !== " ") {
          flush();
          nodes.push(h("em", null, mdInline(text.slice(i + 1, end))));
          i = end + 1;
          continue;
        }
      }
      buf += c;
      i++;
    }
    flush();
    return nodes;
  }

  function mdSplitRow(row) {
    let s = row.trim();
    if (s.startsWith("|")) s = s.slice(1);
    if (s.endsWith("|")) s = s.slice(0, -1);
    const cells = [];
    let cur = "";
    for (let k = 0; k < s.length; k++) {
      if (s[k] === "\\" && s[k + 1] === "|") {
        cur += "|";
        k++;
        continue;
      }
      if (s[k] === "|") {
        cells.push(cur);
        cur = "";
        continue;
      }
      cur += s[k];
    }
    cells.push(cur);
    return cells.map((x) => x.trim());
  }

  const MD_ITEM = /^(\s*)([-*+]|\d+[.)])\s+(.*)$/;

  function mdIsTableDelim(line) {
    return (
      line != null &&
      line.includes("-") &&
      /^\s*\|?[\s:|-]+\|?\s*$/.test(line) &&
      line.includes("|")
    );
  }

  function mdIsBlockStart(line, next) {
    if (line == null) return false;
    if (/^\s*(#{1,6})\s+/.test(line)) return true;
    if (/^\s*(```+|~~~+)/.test(line)) return true;
    if (/^\s*([-*_])(\s*\1){2,}\s*$/.test(line)) return true;
    if (MD_ITEM.test(line)) return true;
    if (/^\s*>/.test(line)) return true;
    if (line.includes("|") && mdIsTableDelim(next)) return true;
    return false;
  }

  function mdParseList(lines, start) {
    const first = lines[start].match(MD_ITEM);
    const baseIndent = first[1].length;
    const ordered = /\d/.test(first[2]);
    const listEl = h(ordered ? "ol" : "ul", { class: "md-list" });
    let i = start;
    while (i < lines.length) {
      const m = lines[i].match(MD_ITEM);
      if (!m || m[1].length < baseIndent) break;
      if (m[1].length > baseIndent) {
        const [sub, next] = mdParseList(lines, i);
        (listEl.lastChild || listEl.appendChild(h("li"))).appendChild(sub);
        i = next;
        continue;
      }
      // Gather the item text plus any indented continuation lines (wrapped
      // prose under a list marker). A more-indented item line starts a
      // nested list; a same/shallower item line or a blank ends this item.
      const parts = [m[3]];
      i++;
      let nestAt = -1;
      while (i < lines.length) {
        if (lines[i].trim() === "") {
          if (MD_ITEM.test(lines[i + 1] || "")) i++;
          break;
        }
        const cm = lines[i].match(MD_ITEM);
        if (cm && cm[1].length <= baseIndent) break;
        if (cm && cm[1].length > baseIndent) {
          nestAt = i;
          break;
        }
        parts.push(lines[i].trim());
        i++;
      }
      const li = h("li", null, mdInline(parts.join(" ")));
      listEl.appendChild(li);
      if (nestAt !== -1) {
        const [sub, next] = mdParseList(lines, nestAt);
        li.appendChild(sub);
        i = next;
      }
    }
    return [listEl, i];
  }

  function mdRender(src) {
    const lines = String(src).replace(/\r\n?/g, "\n").split("\n");
    const out = [];
    let i = 0;
    while (i < lines.length) {
      const line = lines[i];
      if (line.trim() === "") {
        i++;
        continue;
      }
      const fence = line.match(/^\s*(```+|~~~+)/);
      if (fence) {
        const marker = fence[1][0];
        const buf = [];
        i++;
        const close = new RegExp("^\\s*" + "\\" + marker + "{3,}\\s*$");
        while (i < lines.length && !close.test(lines[i])) {
          buf.push(lines[i]);
          i++;
        }
        i++;
        out.push(h("pre", { class: "md-pre" }, h("code", null, buf.join("\n"))));
        continue;
      }
      const hd = line.match(/^(#{1,6})\s+(.*?)\s*#*\s*$/);
      if (hd) {
        const level = hd[1].length;
        out.push(
          h(
            "h" + level,
            { id: slugifyAnchor(hd[2]), class: "md-h" },
            mdInline(hd[2]),
          ),
        );
        i++;
        continue;
      }
      if (/^\s*([-*_])(\s*\1){2,}\s*$/.test(line)) {
        out.push(h("hr"));
        i++;
        continue;
      }
      if (line.includes("|") && mdIsTableDelim(lines[i + 1])) {
        const head = mdSplitRow(line);
        i += 2;
        const rows = [];
        while (
          i < lines.length &&
          lines[i].trim() !== "" &&
          lines[i].includes("|")
        ) {
          rows.push(mdSplitRow(lines[i]));
          i++;
        }
        out.push(
          h(
            "table",
            { class: "md-table" },
            h(
              "thead",
              null,
              h("tr", null, head.map((c) => h("th", null, mdInline(c)))),
            ),
            h(
              "tbody",
              null,
              rows.map((r) =>
                h(
                  "tr",
                  null,
                  head.map((_, k) => h("td", null, mdInline(r[k] || ""))),
                ),
              ),
            ),
          ),
        );
        continue;
      }
      if (/^\s*>/.test(line)) {
        const buf = [];
        while (i < lines.length && /^\s*>/.test(lines[i])) {
          buf.push(lines[i].replace(/^\s*>\s?/, ""));
          i++;
        }
        out.push(h("blockquote", { class: "md-quote" }, mdRender(buf.join("\n"))));
        continue;
      }
      if (MD_ITEM.test(line)) {
        const [listEl, next] = mdParseList(lines, i);
        out.push(listEl);
        i = next;
        continue;
      }
      const para = [];
      while (
        i < lines.length &&
        lines[i].trim() !== "" &&
        !mdIsBlockStart(lines[i], lines[i + 1])
      ) {
        para.push(lines[i].trim());
        i++;
      }
      out.push(h("p", null, mdInline(para.join(" "))));
    }
    return out;
  }

  // #/reference and #/reference/<slug>[/<anchor>]: the embedded design-doc
  // library from /reference.json (dispatch-web-local, unauthenticated). Left
  // rail = doc list; right rail = in-doc h2/h3 table of contents.
  async function viewReference(slug, anchor) {
    const data = await api("/reference.json");
    const docs = (data && data.docs) || [];
    if (docs.length === 0) {
      return h(
        "section",
        { class: "reference" },
        h("h1", null, "Reference"),
        h("p", null, "No reference docs are available."),
      );
    }
    // An unknown slug (a stale link) says so rather than showing the
    // first doc as if it were the one asked for.
    const missing = slug && !docs.some((d) => d.slug === slug);
    const active = docs.find((d) => d.slug === slug) || docs[0];

    const side = h(
      "nav",
      { class: "ref-side" },
      docs.map((d) =>
        h(
          "a",
          {
            href: `#/reference/${encodeURIComponent(d.slug)}`,
            class: d.slug === active.slug ? "ref-side-active" : null,
          },
          d.title,
        ),
      ),
    );

    const body = h("article", { class: "ref-body md" });
    if (missing) body.appendChild(h("p", { class: "empty" }, `no reference doc named "${slug}"`));
    else appendChildren(body, mdRender(active.markdown));

    const toc = h("nav", { class: "ref-toc" });
    body.querySelectorAll("h2, h3").forEach((el) => {
      toc.appendChild(
        h(
          "a",
          {
            href: "#",
            class: el.tagName === "H3" ? "ref-toc-sub" : null,
            onclick: (e) => {
              e.preventDefault();
              el.scrollIntoView();
            },
          },
          el.textContent,
        ),
      );
    });

    if (anchor) {
      setTimeout(() => {
        const t = document.getElementById(anchor);
        if (t) t.scrollIntoView();
      }, 0);
    }

    return h(
      "section",
      { class: "reference" },
      side,
      body,
      toc.childElementCount ? toc : null,
    );
  }

  // -- Header disk-free indicator ------------------------------------

  // dispatch-web-local endpoint (not proxied): free/total bytes on the
  // data dir's and the cache dir's filesystems. The top level is the
  // tighter volume; the tooltip lists each. 404 when launched without a
  // data-dir -- in that case the indicator stays hidden.
  async function updateDiskFree() {
    const el = document.getElementById("diskfree");
    if (!el) return;
    try {
      const d = await api("/local/diskfree");
      const gib = (b) => b / (1024 * 1024 * 1024);
      const free = gib(d.free_bytes);
      const line = (v) =>
        `${gib(v.free_bytes).toFixed(1)} GB free of ${gib(v.total_bytes).toFixed(1)} GB -- ${v.path}`;
      el.textContent = `${free.toFixed(free < 10 ? 1 : 0)} GB free`;
      el.title = (d.volumes && d.volumes.length ? d.volumes : [d]).map(line).join("\n");
      const low = d.total_bytes > 0 && d.free_bytes < d.total_bytes * 0.05;
      el.classList.toggle("low", low);
      el.hidden = false;
    } catch (_e) {
      el.hidden = true;
    }
  }

  // -- Header worker-slot gauge --------------------------------------

  // GET /api/v1/slots (proxied): {capacity, running, pending}. Draws
  // one circle per worker slot -- filled for a running build, a queued
  // half-circle for each pending job waiting on a free slot, hollow for
  // the rest. Hidden when the dispatcher is unreachable. Capacities
  // above SLOT_DOTS_MAX collapse to a numeric badge so a many-core box
  // (or an uncapped dev daemon) can't flood the header.
  const SLOT_DOTS_MAX = 24;
  async function updateSlots() {
    const el = document.getElementById("slotbox");
    if (!el) return;
    try {
      const s = await api("/api/v1/slots");
      const cap = Math.max(0, s.capacity | 0);
      const running = Math.max(0, s.running | 0);
      const pending = Math.max(0, s.pending | 0);
      const free = Math.max(0, cap - running);
      clear(el);
      el.appendChild(h("span", { class: "slot-label" }, "workers"));
      if (cap > 0 && cap <= SLOT_DOTS_MAX) {
        const filled = Math.min(running, cap);
        const queued = Math.min(pending, cap - filled);
        const dots = h("span", { class: "slot-dots" });
        for (let i = 0; i < cap; i++) {
          let cls = "slot-free", glyph = "\u25CB";
          if (i < filled) { cls = "slot-run"; glyph = "\u25CF"; }
          else if (i < filled + queued) { cls = "slot-queue"; glyph = "\u25D1"; }
          dots.appendChild(h("span", { class: cls }, glyph));
        }
        el.appendChild(dots);
      } else {
        el.appendChild(h("span", { class: "slot-count" }, `${running}/${cap}`));
      }
      el.title =
        `${running} running, ${pending} pending, ${free} free of ${cap} worker slot(s)`;
      el.setAttribute("aria-label", el.title);
      el.classList.toggle("busy", running >= cap && cap > 0);
      el.hidden = false;
    } catch (_e) {
      el.hidden = true;
    }
  }

  // -- Header per-registry convergence badge -------------------------

  // GET /api/v1/converge/status + /api/v1/jobs (proxied): one chip per
  // realizing repo (a registry realized by several repos gets one chip
  // each, labelled by leg), linking to the convergence view. Circles
  // per state, at
  // most CONV_DOTS_MAX of a color with a `+` overflow marker, ordered
  // left to right: red = failing (held by the failure backoff), purple
  // = blocked on unbuilt deps, yellow = building now, hollow =
  // buildable waiting on a worker. A single green circle when the
  // registry is fully converged. Hidden when the dispatcher is
  // unreachable. "building now" is split from buildable via each
  // registry's OWN running jobs (scoped by registry, same as the
  // convergence view) -- an unscoped job list would let a scratch /
  // closure build (registry "_scratch") or another registry's build,
  // which share the recipe name, light up the wrong chip's building dot.
  const CONV_DOTS_MAX = 3;
  function convDots(cls, glyph, n) {
    const out = [];
    for (let i = 0; i < Math.min(n, CONV_DOTS_MAX); i++) {
      out.push(h("span", { class: cls }, glyph));
    }
    if (n > CONV_DOTS_MAX) out.push(h("span", { class: cls }, "+"));
    return out;
  }
  async function updateConvergeBadge() {
    const el = document.getElementById("convbox");
    if (!el) return;
    try {
      const data = await api("/api/v1/converge/status");
      // Idle (fully converged) registries carry no signal in the header
      // line -- drop them so only the registries still moving show a chip.
      // If every registry is idle the whole box hides.
      const active = (Array.isArray(data) ? data : []).filter(
        (reg) => !isIdleRegistry(reg),
      );
      if (!active.length) {
        el.hidden = true;
        return;
      }
      // 120 s header poll: running jobs only, not the whole table, and
      // scoped to each active registry so a same-named scratch/closure or
      // cross-registry build never reads as building on the wrong chip.
      const runningSets = await Promise.all(
        active.map((reg) =>
          api(`/api/v1/jobs?state=running&registry=${encodeURIComponent(reg.registry)}`)
            .then(buildingRecipeSet)
            .catch(() => new Set()),
        ),
      );
      clear(el);
      active.forEach((reg, i) => {
        const running = runningSets[i];
        // Identity is (registry, repo): when a registry is realized by
        // more than one repo the chip is labelled by its leg so the
        // sibling chips are distinguishable; the link still opens the
        // registry view, which lists every leg.
        const label = reg.repo || reg.registry;
        const chip = h(
          "a",
          { class: "conv-reg", href: `#/convergence/${encodeURIComponent(reg.registry)}` },
          h("span", { class: "conv-name" }, label),
        );
        if (reg.error) {
          chip.appendChild(h("span", { class: "conv-err" }, "err"));
          chip.title = `${label}: registry failed to load`;
        } else {
          const failing = (reg.suppressed || []).length;
          const building =
            (reg.buildable || []).filter((n) => running.has(n)).length;
          const buildable = (reg.buildable || []).length - building;
          const blocked = (reg.blocked || []).length;
          // Idle registries are filtered out above, so there is always
          // at least one non-zero state to draw here.
          chip.appendChild(
            h(
              "span",
              { class: "conv-dots" },
              convDots("conv-fail", "\u25CF", failing),
              convDots("conv-blocked", "\u25CF", blocked),
              convDots("conv-building", "\u25CF", building),
              convDots("conv-buildable", "\u25CB", buildable),
            ),
          );
          chip.title =
            `${label}: ${failing} failing, ${blocked} blocked, ` +
            `${building} building, ${buildable} buildable`;
        }
        chip.setAttribute("aria-label", chip.title);
        el.appendChild(chip);
      });
      el.hidden = false;
    } catch (_e) {
      el.hidden = true;
    }
  }

  // -- Action list ---------------------------------------------------

  // A pull-out panel on the left edge: one line per kind of thing that
  // needs the operator, each linking to the table that holds it. The tab's
  // dot is green when every readable source is clear, yellow when only
  // decisions wait, red when something is failing or blocking. A source
  // that cannot be read adds nothing to the dot: the token-gated ones
  // (cve, malware, license, proposal gates) list as "needs a token".
  const ACT_POLL_MS = 120000;
  const ACT_FRESH_MS = 20000;
  const ACT_STUCK_MS = 24 * 3600 * 1000;
  const ACT_INFRA_MS = 48 * 3600 * 1000;
  const ACT_INFRA_KINDS = new Set(["interrupted", "sandbox", "post_publish"]);
  const ACT_PIN_TTL_MS = 30 * 60 * 1000;
  const ACT_LEVELS = { red: 0, yellow: 1 };
  const act = { el: null, at: 0, busy: null, items: [], unread: [], pins: null, pinsAt: 0 };

  // `links`, when given, is one {label, href} per item: drawn under the
  // line when the items have no one list that shows only them.
  function actItem(level, n, one, many, href, detail, links) {
    return { level, n, text: n === 1 ? one : many, href, detail: detail || "", links: links || null };
  }

  // The one place a list of (key -> n) becomes "a 3, b 1" for a tooltip.
  function actTally(names) {
    const m = new Map();
    for (const x of names) m.set(x, (m.get(x) || 0) + 1);
    return [...m.entries()].sort((a, b) => b[1] - a[1]).map(([k, v]) => `${k} ${v}`).join(", ");
  }

  // A list route narrowed to exactly `terms`: the page puts them in its
  // first filter box, `|` between alternatives.
  function actFind(route, terms) {
    const set = [...new Set(terms.filter(Boolean))];
    if (!set.length) return route;
    return `${route}${route.includes("?") ? "&" : "?"}find=${encodeURIComponent(set.join("|"))}`;
  }

  // One row's own page when there is one row; otherwise the line links
  // nowhere useful by itself and each row gets a sub-link.
  function actRows(rows, label, href) {
    return rows.length === 1 ? { href: href(rows[0]), links: null } : { href: null, links: rows.map((r) => ({ label: label(r), href: href(r) })) };
  }

  // Rows grouped by a page key (a registry, a closure): one group links to
  // its page narrowed to the rows, several get a sub-link each.
  function actGroups(rows, key, route, term) {
    const by = new Map();
    for (const r of rows) {
      const k = key(r);
      if (!by.has(k)) by.set(k, []);
      by.get(k).push(r);
    }
    const links = [...by.entries()].map(([k, rs]) => ({ label: `${k} (${rs.length})`, href: actFind(route(k), rs.map(term)) }));
    return links.length === 1 ? { href: links[0].href, links: null } : { href: null, links };
  }

  function actAge(iso) {
    const t = Date.parse(iso || "");
    return isNaN(t) ? Infinity : Date.now() - t;
  }

  const actTarget = (id) => `#/designer/targets/${encodeURIComponent(id)}`;

  async function actDesigner() {
    const d = await localData("/local/designer");
    const blocks = (d.open_blocks || []).filter((b) => b.kind !== "waiting_on_target");
    const stuck = [];
    for (const c of d.closures || []) {
      if (c.state !== "active") continue;
      for (const t of c.targets || []) {
        if (t.state === "building" && actAge(t.updated_at) > ACT_STUCK_MS) stuck.push({ t, closure: c.name });
      }
    }
    // A block row carries "id=<target id>" in its target cell's title.
    const blockHref = blocks.length === 1 && blocks[0].target_id
      ? actTarget(blocks[0].target_id)
      : actFind("#/designer?part=open-blocks", blocks.map((b) => (b.target_id ? `id=${b.target_id}` : b.id)));
    const st = stuck.length === 1
      ? { href: actTarget(stuck[0].t.id), links: null }
      : actGroups(stuck, (x) => x.closure, (c) => `#/closures/${encodeURIComponent(c)}`, (x) => x.t.name);
    return [
      actItem("red", blocks.length, "blocked target", "blocked targets", blockHref, actTally(blocks.map((b) => b.kind))),
      actItem("red", stuck.length, "stuck target", "stuck targets", st.href, stuck.map((x) => x.t.name).join(", "), st.links),
      actItem("yellow", (d.pending_proposals || []).length, "open proposal", "open proposals",
        "#/designer?part=pending-proposals"),
    ];
  }

  const ACT_PROPOSALS = "#/designer?part=pending-proposals";

  // Gate refusals of pending proposals, split the way the identity queue
  // splits them: an undecided identity, an unreviewed CVE group, the rest.
  async function actGates() {
    const r = await apiGet("/designer/v1/proposal-gates");
    const out = { identity: new Set(), review: new Set(), other: new Map() };
    for (const g of (r && r.gates) || []) {
      const reason = String(g.reason || "");
      if (g.field === "cve_groups") {
        out[/no decided CVE identity/.test(reason) ? "identity" : "review"].add(g.target_name || g.proposal_id);
      } else {
        out.other.set(g.proposal_id, { field: g.field, name: g.target_name || g.proposal_id });
      }
    }
    return out;
  }

  async function actGateItems(gatesP) {
    const g = await gatesP;
    const rows = [...g.other.values()];
    return [
      actItem("red", g.other.size, "gated proposal", "gated proposals", actFind(ACT_PROPOSALS, rows.map((x) => x.name)),
        actTally(rows.map((x) => x.field))),
    ];
  }

  async function actConvergence() {
    const data = await api("/api/v1/converge/status");
    const exhausted = [];
    const waiting = [];
    const broken = [];
    for (const reg of Array.isArray(data) ? data : []) {
      if (reg.unrealized || reg.unsigned_repo) continue;
      if (reg.error) broken.push(reg.registry);
      for (const s of reg.suppressed || []) (s.kind === "exhausted" ? exhausted : waiting).push({ reg: reg.registry, s });
    }
    const page = (r) => `#/convergence/${encodeURIComponent(r)}`;
    const ex = actGroups(exhausted, (x) => x.reg, page, (x) => x.s.name);
    const wt = actGroups(waiting, (x) => x.reg, page, (x) => x.s.name);
    const br = actRows(broken, (r) => r, page);
    return [
      actItem("red", exhausted.length, "convergence failure", "convergence failures", ex.href,
        exhausted.map((x) => x.s.name).join(", "), ex.links),
      actItem("yellow", waiting.length, "convergence retry", "convergence retries", wt.href,
        waiting.map((x) => x.s.name).join(", "), wt.links),
      actItem("red", broken.length, "broken registry", "broken registries", br.href, broken.join(", "), br.links),
    ];
  }

  // A finding row carries its record hash in the build cell's title.
  async function actRepro() {
    const rows = (await api("/api/v1/repro-tests/findings?state=open&limit=1000")) || [];
    const div = rows.filter((f) => f.verdict === "diverged");
    return [
      actItem("red", div.length, "DIVERGED build", "DIVERGED builds",
        actFind("#/reproducibility?part=not-reproduced", div.map((f) => f.record)),
        div.map((f) => `${f.name}-${f.version}-${f.release}`).join(", ")),
    ];
  }

  // Main-store images only: no closure= asks for the main store. Each
  // composition is judged by its newest build that any host has tested.
  async function actImages() {
    const builds = (await api("/api/v1/image-tests/builds?limit=500")) || [];
    const newest = new Map();
    for (const b of builds) {
      if (b.closure || b.reaped || !b.reporting) continue;
      const cur = newest.get(b.composition);
      if (!cur || String(b.build_id) > String(cur.build_id)) newest.set(b.composition, b);
    }
    const bad = [...newest.values()].filter((b) => b.failing > 0);
    const r = actRows(bad, (b) => `${b.composition} ${b.failing}/${b.reporting}`,
      (b) => `#/images/${encodeURIComponent(b.composition)}/${encodeURIComponent(b.build_id)}?reports`);
    return [
      actItem("red", bad.length, "image test failure", "image test failures", r.href,
        bad.map((b) => `${b.composition} ${b.failing}/${b.reporting}`).join(", "), r.links),
    ];
  }

  // No job carries an infrastructure class yet; the failure kinds that are
  // never the recipe's own fault stand in for one.
  async function actInfraJobs() {
    const jobs = (await api("/api/v1/jobs?state=failed&limit=200")) || [];
    const hit = jobs.filter((j) => ACT_INFRA_KINDS.has(j.failure_kind) && actAge(j.finished_at) < ACT_INFRA_MS);
    const r = actRows(hit, (j) => `${j.recipe || j.id} (${j.failure_kind})`, (j) => `#/jobs/${encodeURIComponent(j.id)}`);
    return [
      actItem("red", hit.length, "infra failure", "infra failures", r.href, actTally(hit.map((j) => j.failure_kind)), r.links),
    ];
  }

  // No page lists volumes; the line names them and links nowhere.
  async function actDisk() {
    const d = await api("/local/diskfree");
    const low = (d.volumes && d.volumes.length ? d.volumes : [d]).filter(
      (v) => v.total_bytes > 0 && v.free_bytes < v.total_bytes * 0.05,
    );
    return [actItem("red", low.length, "low-disk volume", "low-disk volumes", null, low.map((v) => v.path).join(", "))];
  }

  async function actCompositions() {
    const comps = (await api("/api/v1/compositions")) || [];
    const failing = comps.filter((c) => c.error || c.drift === "suppressed" || c.drift === "unresolvable");
    const backoff = comps.filter((c) => !c.error && c.drift === "backoff");
    const page = (c) => `#/compositions/${encodeURIComponent(c.name)}`;
    const f = actRows(failing, (c) => c.name, page);
    const b = actRows(backoff, (c) => c.name, page);
    return [
      actItem("red", failing.length, "compose failure", "compose failures", f.href, failing.map((c) => c.name).join(", "), f.links),
      actItem("yellow", backoff.length, "compose backoff", "compose backoffs", b.href, backoff.map((c) => c.name).join(", "), b.links),
    ];
  }

  async function actUpstreams() {
    const d = await localData("/local/upstreams");
    const rows = d.upstreams || [];
    const flagged = rows.filter((u) => u.flagged);
    const unwatchable = rows.filter((u) => u.state === "unwatchable");
    const unpicked = rows.filter((u) => u.available && !u.target);
    return [
      actItem("yellow", flagged.length, "flagged upstream", "flagged upstreams", "#/upstreams?part=flagged",
        flagged.map((u) => u.name).join(", ")),
      actItem("yellow", unwatchable.length, "unwatchable upstream", "unwatchable upstreams",
        "#/upstreams?part=all&status=unwatchable", unwatchable.map((u) => u.name).join(", ")),
      actItem("yellow", unpicked.length, "missed upstream release", "missed upstream releases",
        actFind("#/upstreams?part=all&flag=behind", unpicked.map((u) => u.name)),
        unpicked.map((u) => `${u.name} ${u.available}`).join(", ")),
    ];
  }

  // The pin map is a walk of every published package; it changes when a
  // repo publishes, not every two minutes.
  async function actPinMap() {
    if (act.pins && Date.now() - act.pinsAt < ACT_PIN_TTL_MS) return act.pins;
    act.pins = await cveBuildPkgMap();
    act.pinsAt = Date.now();
    return act.pins;
  }

  // A shipped build that gained a CVE outranks any review: n-v-r -> how
  // many exposures, counting only the builds a repo pins.
  function cveExposedPins(exposures, pkgMap) {
    const exposed = new Map();
    for (const e of exposures) {
      if (cvePinState(e.source_name, e.version, pkgMap, e.release) !== "pinned") continue;
      const nvr = `${e.source_name}-${e.version}${e.release == null ? "" : `-${e.release}`}`;
      exposed.set(nvr, (exposed.get(nvr) || 0) + 1);
    }
    return exposed;
  }

  async function actCve(gatesP) {
    const [groups, exposures] = await Promise.all([
      cveListAll("/cve/v1/groups?status=NeedsReview"),
      cveListAll("/cve/v1/exposures"),
    ]);
    const pkgMap = groups.length || exposures.length ? await actPinMap() : null;
    const open = groups.filter((g) => g.status === "NeedsReview" && cvePinState(g.source_name, g.version, pkgMap) !== "old");
    const urgent = open.filter((g) => g.kev_count > 0 || g.max_epss > 0.5);
    const exposed = cveExposedPins(exposures, pkgMap);
    const gates = await gatesP.catch(() => null);
    const held = gates ? [...gates.review] : [];
    return [
      actItem("red", exposed.size, "exposed pinned build", "exposed pinned builds",
        actFind("#/cve?part=post-promotion-exposures", [...exposed.keys()]),
        [...exposed.entries()].map(([k, n]) => `${k} (${n})`).join(", ")),
      actItem("red", held.length, "CVE-held proposal", "CVE-held proposals", actFind(ACT_PROPOSALS, held), held.join(", ")),
      actItem(urgent.length ? "red" : "yellow", open.length, "CVE review", "CVE reviews",
        "#/cve?part=needs-review", urgent.length ? `${urgent.length} known-exploited or EPSS > 0.5` : ""),
    ];
  }

  // The queue line is the whole gate queue, as the page lists it; the
  // proposals it already holds are their own line as well.
  async function actIdentities(gatesP) {
    const queue = (await apiGet("/cve/v1/identities/gate")) || [];
    const gates = await gatesP.catch(() => null);
    const now = gates ? [...gates.identity] : [];
    return [
      actItem("red", now.length, "identity-held proposal", "identity-held proposals", actFind(ACT_PROPOSALS, now), now.join(", ")),
      actItem("yellow", queue.length, "identity queue item", "identity queue items", "#/cve/identities"),
    ];
  }

  async function actMalware() {
    const scans = (await apiGet("/malware/v1/scans?status=NeedsReview&limit=500")) || [];
    const blocking = malCurrentOnly(scans).filter(
      (s) => s.status === "NeedsReview" && (s.open_finding_count ?? s.finding_count) > 0,
    );
    const names = blocking.map((s) => `${s.source_name}-${s.version}`);
    const all = blocking.length === malCurrentOnly(scans).length;
    return [
      actItem("red", blocking.length, "malware block", "malware blocks",
        all ? "#/malware" : actFind("#/malware", blocking.map((s) => s.source_name)),
        names.join(", ")),
    ];
  }

  async function actLicense() {
    const r = await apiGet("/designer/v1/license-scans?status=needs_review");
    const rows = ((r && r.license_scans) || []).filter((s) => s.status === "needs_review");
    return [
      actItem("yellow", rows.length, "license review", "license reviews", "#/license?part=scans-needing-review",
        rows.map((s) => s.recipe_name || "").filter(Boolean).join(", ")),
    ];
  }

  // Every source at once; one that fails reports its name and why
  // instead of its lines.
  async function actCollect() {
    const gatesP = actGates();
    gatesP.catch(() => {});
    const sources = [
      ["designer", actDesigner()],
      ["proposal gates", actGateItems(gatesP)],
      ["convergence", actConvergence()],
      ["reproducibility", actRepro()],
      ["image tests", actImages()],
      ["infrastructure jobs", actInfraJobs()],
      ["disk", actDisk()],
      ["compositions", actCompositions()],
      ["upstreams", actUpstreams()],
      ["cve", actCve(gatesP)],
      ["cve identities", actIdentities(gatesP)],
      ["malware", actMalware()],
      ["license", actLicense()],
    ];
    const items = [];
    const unread = [];
    const settled = await Promise.allSettled(sources.map(([, p]) => p));
    settled.forEach((r, i) => {
      if (r.status === "fulfilled") items.push(...r.value);
      else {
        const msg = String((r.reason && r.reason.message) || r.reason);
        unread.push({ name: sources[i][0], token: /^40[13]\b/.test(msg), reason: msg });
      }
    });
    return { items, unread };
  }

  function actLevel(items) {
    let best = "green";
    for (const it of items) {
      if (!it.n) continue;
      if (it.level === "red") return "red";
      best = "yellow";
    }
    return best;
  }

  function actPaint() {
    const el = act.el;
    if (!el) return;
    const live = act.items.filter((it) => it.n > 0).sort((a, b) => ACT_LEVELS[a.level] - ACT_LEVELS[b.level]);
    const level = act.at ? actLevel(act.items) : "unknown";
    const tab = el.querySelector(".act-tab");
    tab.className = `act-tab act-${level}`;
    clear(tab);
    const dot = (lv) => h("span", { class: `act-dot act-dot-${lv}` }, "\u25CF");
    const counts = ["red", "yellow"].map((lv) => [lv, live.filter((it) => it.level === lv).reduce((s, it) => s + it.n, 0)]);
    const shown = counts.filter(([, n]) => n);
    if (!shown.length) tab.appendChild(dot(act.at ? "green" : "unknown"));
    for (const [lv, n] of shown) {
      tab.appendChild(dot(lv));
      tab.appendChild(h("span", { class: `act-total act-total-${lv}` }, String(n)));
    }
    tab.title = !act.at
      ? "action list: loading"
      : live.length
        ? `action list: ${live.length} kind(s) of item need attention`
        : "action list: nothing needs attention";
    tab.setAttribute("aria-label", tab.title);

    const body = el.querySelector(".act-body");
    clear(body);
    if (!act.at) {
      body.appendChild(renderLoading());
      return;
    }
    if (live.length) {
      body.appendChild(
        h(
          "ul",
          { class: "act-list" },
          live.map((it) => {
            const label = [h("b", null, String(it.n)), " ", it.text];
            return h(
              "li",
              { class: `act-item act-${it.level}`, title: it.detail || null },
              it.href ? h("a", { href: it.href, onclick: () => actOpen(false) }, label) : h("span", null, label),
              it.links ? actSubLinks(it.links) : null,
            );
          }),
        ),
      );
    } else {
      body.appendChild(h("p", { class: "act-clear" }, "nothing needs attention"));
    }
    const token = act.unread.filter((u) => u.token);
    const broken = act.unread.filter((u) => !u.token);
    if (token.length) {
      body.appendChild(
        h("p", { class: "act-unread" }, `needs a token: ${token.map((u) => u.name).join(", ")}`),
      );
    }
    for (const u of broken) {
      body.appendChild(h("p", { class: "act-unread", title: u.reason }, `${u.name}: unreadable`));
    }
    const stamp = new Date(act.at);
    body.appendChild(
      h("p", { class: "act-stamp" }, `checked ${stamp.toLocaleTimeString()}, every ${ACT_POLL_MS / 60000} min`),
    );
  }

  const ACT_SUB_MAX = 8;
  function actSubLinks(links) {
    const shown = links.slice(0, ACT_SUB_MAX);
    return h(
      "ul",
      { class: "act-sub" },
      shown.map((l) => h("li", null, h("a", { href: l.href, onclick: () => actOpen(false) }, l.label))),
      links.length > shown.length ? h("li", { class: "muted" }, `${links.length - shown.length} more`) : null,
    );
  }

  async function actRefresh() {
    if (act.busy) return act.busy;
    act.busy = (async () => {
      try {
        const { items, unread } = await actCollect();
        act.items = items;
        act.unread = unread;
        act.at = Date.now();
        actPaint();
      } finally {
        act.busy = null;
      }
    })();
    return act.busy;
  }

  function actOpen(open) {
    if (!act.el) return;
    act.el.classList.toggle("open", open);
    act.el.querySelector(".act-panel").setAttribute("aria-hidden", open ? "false" : "true");
    act.el.querySelector(".act-tab").setAttribute("aria-expanded", open ? "true" : "false");
    if (open && Date.now() - act.at > ACT_FRESH_MS) actRefresh();
  }

  function buildActionPanel() {
    const panel = h(
      "div",
      { class: "act-panel", "aria-hidden": "true" },
      h(
        "div",
        { class: "act-head" },
        h("span", { class: "act-title" }, "action list"),
        h("button", { type: "button", class: "act-btn", title: "check now", onclick: () => actRefresh() }, "refresh"),
      ),
      h("div", { class: "act-body" }),
    );
    // One unit: the panel slides out from behind the left edge with the
    // tab riding on its right side, so the tab is also the close handle.
    const isOpen = () => act.el.classList.contains("open");
    const tab = h("button", { type: "button", class: "act-tab act-unknown", "aria-expanded": "false", onclick: () => actOpen(!isOpen()) });
    act.el = h("aside", { id: "actionlist", class: "actionlist" }, panel, tab);
    document.addEventListener("click", (e) => {
      if (isOpen() && !act.el.contains(e.target)) actOpen(false);
    });
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape" && isOpen()) actOpen(false);
    });
    actPaint();
    return act.el;
  }

  // Pinned just under the recipes / packages / ... nav line, whatever
  // height the header and nav wrap to.
  function actPlace() {
    const nav = document.querySelector("nav.navtypes");
    if (!act.el || !nav) return;
    act.el.style.top = `${nav.offsetTop + nav.offsetHeight + 16}px`;
  }

  function actPoll() {
    if (document.hidden) return;
    actRefresh();
  }

  // -- Table column fitting ------------------------------------------

  // Every list table is sized here, not per table in style.css. Auto
  // layout under the nowrap rule widens a column to its longest cell, so
  // one long description ran a table thousands of pixels off the page.
  const FIT_SAMPLE = 400;
  const FIT_SKIP = ["meta", "image-builds", "upstreams"];

  function fitColumnCount(t) {
    for (const r of t.rows) {
      if ([...r.cells].every((c) => c.colSpan === 1)) return r.cells.length;
    }
    return 0;
  }

  // Wide enough for approve | withdraw | reject.
  const FIT_ACTIONS_EM = 16;

  // An action cell that only links somewhere ("review", "view") is not a
  // disposition column and stays as narrow as its link.
  function fitLinkOnly(c) {
    let any = false;
    for (const k of c.children) {
      if (k.tagName !== "A") return false;
      any = true;
    }
    return any;
  }

  function fitTable(t) {
    if (sortHold.delete(t)) return;
    if (!t.isConnected || t.dataset.fit === "off") return;
    if (FIT_SKIP.some((c) => t.classList.contains(c))) return;
    const host = t.parentElement;
    if (!host) return;
    const hs = getComputedStyle(host);
    const avail = host.clientWidth - parseFloat(hs.paddingLeft) - parseFloat(hs.paddingRight);
    const n = fitColumnCount(t);
    if (avail <= 0 || n === 0) return;
    const range = document.createRange();
    const cols = Array.from({ length: n }, () => ({ head: 0, cells: [], fixed: false, links: true }));
    let pad = null;
    let sampled = 0;
    for (const r of t.rows) {
      if (r.cells.length !== n) continue;
      const isHead = r.parentElement.tagName === "THEAD";
      if (!isHead && sampled >= FIT_SAMPLE) continue;
      if (!isHead) sampled++;
      for (let i = 0; i < n; i++) {
        const c = r.cells[i];
        if (pad === null) {
          const cs = getComputedStyle(c);
          pad = parseFloat(cs.paddingLeft) + parseFloat(cs.paddingRight) + 1;
        }
        range.selectNodeContents(c);
        let w = Math.ceil(range.getBoundingClientRect().width + pad);
        // A cell's CSS min-width floors its column.
        if (c.classList.contains("fit-min")) w = Math.max(w, parseFloat(getComputedStyle(c).minWidth) || 0);
        if (isHead) cols[i].head = Math.max(cols[i].head, w);
        else cols[i].cells.push(w);
        if (!isHead && (c.classList.contains("actions") || c.classList.contains("fit-max"))) {
          cols[i].fixed = true;
          if (c.classList.contains("actions") && !fitLinkOnly(c)) cols[i].links = false;
        } else if (!isHead) cols[i].links = false;
      }
    }
    const em = parseFloat(getComputedStyle(t).fontSize) || 14;
    for (const c of cols) {
      c.cells.sort((a, b) => a - b);
      const top = c.cells.length ? c.cells[c.cells.length - 1] : 0;
      const p95 = c.cells.length ? c.cells[Math.floor((c.cells.length - 1) * 0.95)] : 0;
      const head = Math.min(c.head, 14 * em);
      c.max = Math.max(top, head, 2 * em);
      // A disposition column holds its width when its buttons go (a
      // decided row), so the columns after it never shift left.
      if (c.fixed && !c.links) c.max = Math.max(c.max, FIT_ACTIONS_EM * em);
      c.want = c.fixed || c.max <= 10 * em ? c.max : Math.max(p95, head, 2 * em);
    }
    let widths;
    const sumMax = cols.reduce((s, c) => s + c.max, 0);
    const sumWant = cols.reduce((s, c) => s + c.want, 0);
    if (sumMax <= avail) {
      widths = cols.map((c) => c.max);
      // Spare width goes to the widest free column; an action column
      // never stretches into an empty band.
      let wide = -1;
      for (let i = 0; i < n; i++) {
        if (!cols[i].fixed && (wide < 0 || cols[i].max > cols[wide].max)) wide = i;
      }
      widths[wide < 0 ? n - 1 : wide] += avail - sumMax;
    } else if (sumWant <= avail) {
      widths = cols.map((c) => c.want);
      const need = cols.reduce((s, c) => s + (c.max - c.want), 0);
      const slack = avail - sumWant;
      widths = widths.map((w, i) => w + (need ? (slack * (cols[i].max - cols[i].want)) / need : 0));
    } else {
      widths = new Array(n);
      const order = [...cols.keys()].sort(
        (a, b) => cols[b].fixed - cols[a].fixed || cols[a].want - cols[b].want,
      );
      let left = avail;
      let k = n;
      for (const i of order) {
        const share = left / k;
        widths[i] = cols[i].fixed ? cols[i].want : Math.min(cols[i].want, share);
        left -= widths[i];
        k--;
      }
    }
    let cg = t.querySelector(":scope > colgroup[data-fit]");
    if (!cg) {
      cg = document.createElement("colgroup");
      cg.dataset.fit = "";
      t.insertBefore(cg, t.firstChild);
    }
    while (cg.children.length > n) cg.lastChild.remove();
    while (cg.children.length < n) cg.appendChild(document.createElement("col"));
    widths.forEach((w, i) => {
      cg.children[i].style.width = `${Math.floor(w)}px`;
    });
    t.style.tableLayout = "fixed";
    t.style.width = "100%";
  }

  const fitPending = new Set();
  let fitFrame = 0;
  function queueFit(t) {
    fitPending.add(t);
    if (!fitFrame) {
      fitFrame = requestAnimationFrame(() => {
        fitFrame = 0;
        const list = [...fitPending];
        fitPending.clear();
        for (const x of list) fitTable(x);
      });
    }
  }
  function queueFitWithin(node) {
    if (node.nodeType !== 1) return;
    if (node.tagName === "TABLE") queueFit(node);
    for (const t of node.querySelectorAll("table")) queueFit(t);
  }

  // -- Sortable tables ---------------------------------------------------

  // Click a column header to sort its table: ascending, descending, then
  // the order it came in. Rows move, the columns do not: a sort never
  // re-fits the table, and the arrow sits in the header's padding.
  const sortHold = new WeakSet();
  const SORT_EMPTY = /^(|-+|none|never|n\/a|\?)$/i;
  const SORT_ISO = /^\d{4}-\d\d-\d\d[T ]\d\d:\d\d/;
  const SORT_UNITS = {
    s: 1, sec: 1, secs: 1, second: 1, seconds: 1,
    m: 60, min: 60, mins: 60, minute: 60, minutes: 60,
    h: 3600, hr: 3600, hrs: 3600, hour: 3600, hours: 3600,
    d: 86400, day: 86400, days: 86400,
    w: 604800, wk: 604800, week: 604800, weeks: 604800,
    mo: 2592000, month: 2592000, months: 2592000,
    y: 31536000, yr: 31536000, year: 31536000, years: 31536000,
  };
  const SORT_SIZES = { b: 1, k: 1e3, kb: 1e3, kib: 1024, m: 1e6, mb: 1e6, mib: 1048576, g: 1e9, gb: 1e9, gib: 1073741824, t: 1e12, tb: 1e12, tib: 1099511627776 };

  // A cell's sort value: data-sort when the renderer set one, a timestamp
  // in its title, else its text read as a number, an age, a size, or a
  // string compared with its digit runs as numbers (versions, ids).
  const sortOrigin = new WeakMap();
  let sortSeq = 0;

  // Read fresh on every sort: live rows (build phases) change in place.
  function sortValue(c) {
    if (!c) return null;
    const marked = c.dataset.sort != null ? c : c.querySelector("[data-sort]");
    const given = marked ? marked.dataset.sort : null;
    if (given != null) {
      const n = Number(given);
      return given === "" ? null : Number.isFinite(n) ? { k: "n", n } : { k: "s", s: sortKeyText(given) };
    }
    const full = c.textContent.replace(/\s+/g, " ").trim();
    if (SORT_EMPTY.test(full)) return null;
    // A status glyph in front of a count or an age does not decide the order.
    const text = full.replace(/^[^\w(+-]+\s*/, "") || full;
    const tip = (c.title || (c.firstElementChild && c.firstElementChild.title) || "").trim();
    if (SORT_ISO.test(tip)) {
      const t = Date.parse(tip);
      if (Number.isFinite(t)) return { k: "t", n: -t };
    }
    const num = /^[-+]?\d[\d,]*(\.\d+)?%?$/.exec(text);
    if (num) return { k: "n", n: parseFloat(text.replace(/[,%]/g, "")) };
    if (/^just now$/i.test(text)) return { k: "t", n: 0 };
    if (/^(\d+(?:\.\d+)?\s*[a-z]+\s*)+(ago)?$/i.test(text)) {
      let secs = 0;
      let ok = true;
      for (const [, n, u] of text.replace(/\s*ago$/i, "").matchAll(/(\d+(?:\.\d+)?)\s*([a-z]+)/gi)) {
        const unit = SORT_UNITS[u.toLowerCase()];
        if (!unit) ok = false;
        else secs += parseFloat(n) * unit;
      }
      if (ok) return { k: "t", n: secs };
    }
    const size = /^(\d+(?:\.\d+)?)\s*([kmgt]i?b?|b)$/i.exec(text);
    if (size && SORT_SIZES[size[2].toLowerCase()]) return { k: "z", n: parseFloat(size[1]) * SORT_SIZES[size[2].toLowerCase()] };
    return { k: "s", s: sortKeyText(full) };
  }

  // Text compared case-blind with its digit runs as numbers (versions,
  // ids), precomputed so a 20k-row sort stays a plain string compare.
  function sortKeyText(t) {
    return t.toLowerCase().replace(/\d+/g, (d) => d.replace(/^0+(?=\d)/, "").padStart(16, "0"));
  }

  function sortCompare(a, b) {
    if (a.k === b.k && a.k !== "s") return a.n - b.n;
    const x = a.k === "s" ? a.s : sortKeyText(String(a.n));
    const y = b.k === "s" ? b.s : sortKeyText(String(b.n));
    return x < y ? -1 : x > y ? 1 : 0;
  }

  // The cell under header column `col`, counting colspans on both sides.
  function sortCell(row, col) {
    let at = 0;
    for (const c of row.cells) {
      const span = c.colSpan || 1;
      if (col < at + span) return col === at ? c : null;
      at += span;
    }
    return null;
  }

  function sortableTable(t) {
    return t && t.tHead && !t.classList.contains("meta") && t.dataset.sort !== "off";
  }

  function sortTableBy(th) {
    const t = th.closest("table");
    const head = th.parentElement;
    let col = 0;
    for (const c of head.cells) {
      if (c === th) break;
      col += c.colSpan || 1;
    }
    const prev = th.dataset.sorted;
    const dir = prev === "asc" ? "desc" : prev === "desc" ? "" : "asc";
    for (const c of t.tHead.querySelectorAll("th")) delete c.dataset.sorted;
    if (dir) th.dataset.sorted = dir;
    for (const body of t.tBodies) {
      // A row with a single spanning cell (an expanded detail, a note) or
      // none yet (a closed detail slot) travels with the row above it.
      const groups = [];
      for (const r of [...body.rows]) {
        const tail = (r.cells.length === 0 || (r.cells.length === 1 && r.cells[0].colSpan > 1)) && groups.length;
        if (tail) groups[groups.length - 1].rows.push(r);
        else {
          if (!sortOrigin.has(r)) sortOrigin.set(r, sortSeq++);
          groups.push({ rows: [r], v: sortValue(sortCell(r, col)), i: sortOrigin.get(r) });
        }
      }
      if (groups.length < 2) continue;
      groups.sort((a, b) => {
        if (!dir) return a.i - b.i;
        if (!a.v || !b.v) return a.v ? -1 : b.v ? 1 : a.i - b.i;
        return (dir === "asc" ? sortCompare(a.v, b.v) : sortCompare(b.v, a.v)) || a.i - b.i;
      });
      sortHold.add(t);
      const order = groups.flatMap((g) => g.rows);
      if (body.replaceChildren) body.replaceChildren(...order);
      else for (const r of order) body.appendChild(r);
    }
  }

  function installTableSort() {
    document.addEventListener("click", (ev) => {
      const th = ev.target.closest && ev.target.closest("thead th");
      if (!th || ev.target.closest("a, button, input, select, label")) return;
      if (!sortableTable(th.closest("table")) || !th.textContent.trim()) return;
      sortTableBy(th);
    });
  }

  function installTableFit() {
    if (typeof MutationObserver === "undefined") return;
    new MutationObserver((muts) => {
      for (const m of muts) {
        const tgt = m.target.nodeType === 1 ? m.target : m.target.parentElement;
        if (!tgt || tgt.tagName === "COLGROUP" || tgt.tagName === "COL") continue;
        if (m.type === "attributes") {
          queueFitWithin(tgt);
          continue;
        }
        const own = tgt.closest("table");
        if (own) queueFit(own);
        for (const a of m.addedNodes) queueFitWithin(a);
      }
    }).observe(document.body, {
      childList: true,
      subtree: true,
      characterData: true,
      attributes: true,
      attributeFilter: ["hidden", "open"],
    });
    document.addEventListener("toggle", (e) => queueFitWithin(e.target), true);
    window.addEventListener("resize", () => queueFitWithin(document.body));
  }

  function init() {
    installTableFit();
    installTableSort();
    const main = document.getElementById("main");
    if (main && main.parentNode) {
      main.parentNode.insertBefore(buildNav(), main);
      main.parentNode.insertBefore(buildTypeNav(), main);
    }
    refreshTokenBox();
    updateDiskFree();
    setInterval(updateDiskFree, 30000);
    updateSlots();
    setInterval(updateSlots, 15000);
    updateConvergeBadge();
    setInterval(updateConvergeBadge, 120000);
    document.body.appendChild(buildActionPanel());
    actPlace();
    window.addEventListener("resize", actPlace);
    actRefresh();
    setInterval(actPoll, ACT_POLL_MS);
    window.addEventListener("hashchange", route);
    // Same reason as the repaint above: a fixed-position card is wrong
    // the moment the page moves under it.
    window.addEventListener("scroll", hideGateTip, true);
    window.addEventListener("resize", hideGateTip);
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") hideGateTip();
    });
    route();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
