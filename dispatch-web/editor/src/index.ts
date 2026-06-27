import { EditorState, Compartment } from "@codemirror/state";
import { EditorView, keymap, hoverTooltip } from "@codemirror/view";
import { basicSetup } from "codemirror";
import { StreamLanguage } from "@codemirror/language";
import { toml } from "@codemirror/legacy-modes/mode/toml";
import { linter, lintGutter } from "@codemirror/lint";
import { indentWithTab, defaultKeymap } from "@codemirror/commands";
import {
  autocompletion,
  type CompletionContext,
  type CompletionResult,
} from "@codemirror/autocomplete";
import { toCmDiagnostic, type RecipeDiagnostic } from "./diagnostics";

export interface CompletionItem {
  label: string;
  detail?: string;
  kind?: string;
}

export interface MountOpts {
  // Initial recipe.toml text.
  doc: string;
  // Read-only mode (Phase 0 detail preview; editing toggles this off).
  readOnly?: boolean;
  // Async lint hook: given the current document, resolve to the backend
  // diagnostics. Wired to POST /designer/v1/recipes/lint in Phase 1. When
  // omitted, no live diagnostics run.
  lint?: (doc: string) => Promise<RecipeDiagnostic[]>;
  // Async completion hook: given the document and the 1-based cursor
  // line/col, resolve to context-aware completions (POST
  // /designer/v1/recipes/complete). When omitted, only the editor's
  // built-in word completions run.
  complete?: (doc: string, line: number, col: number) => Promise<CompletionItem[]>;
  // Canonicalize hook (POST /designer/v1/recipes/format). When set, the
  // "not-canonical" diagnostic offers a one-click format quickfix.
  format?: (doc: string) => Promise<string>;
  // Notified on every document change (debounce/dirty tracking lives in
  // the host SPA, not here).
  onChange?: (doc: string) => void;
}

export interface EditorHandle {
  getDoc(): string;
  setDoc(text: string): void;
  setReadOnly(ro: boolean): void;
  // "recipe" -> TOML highlighting; "text" -> plain (patch blobs etc.).
  setMode(kind: "recipe" | "text"): void;
  destroy(): void;
}

const recipeLanguage = StreamLanguage.define(toml);

// Embedded one-line help for recipe sections and common keys (per
// docs/design/recipes.md). Static, so hover works offline. Keyed by the
// bare identifier (section name or key name).
const HOVER_DOCS: Record<string, string> = {
  recipe: "Identity: name, version, release, description, homepage, license_hint, summary.",
  source: "A fetch source. Remote: url + sha256. In-tree: path. Optional unpack_to.",
  patch: "A patch in the apply series: file (under patches/), strip, stage.",
  build_deps: "Sibling packages: needed (link/build closure), host_only (build-time tools).",
  stage: "Bootstrap pins: min/max in stage0 < stage1 < stage2 < native.",
  abi: "ABI-break controls: force_rebuild_consumers, reason.",
  deps: "Manual dep overrides: extra_requires/extra_conflicts, per-subpackage requires.",
  probes: "disabled: skip listed probes even when they apply.",
  probe_args: "Per-probe extra configure args.",
  build: "Build knobs: serial, timeout_secs, hardening.",
  check: "Post-build test suite: enabled, required, command, args, cwd, runner.",
  classify: "Subpackage routing: path-pattern -> target prepend rules.",
  env: "Build environment var overrides (REPLACES, not appends).",
  name: "Package name; appears verbatim on the pkg-meta [package].",
  version: "Upstream version string.",
  release: "Release number; bump on a recipe change without a version bump.",
  description: "One line of end-user text (what it does for you), never provenance.",
  homepage: "Upstream project URL.",
  license_hint: "SPDX license expression (required; loader rejects empty).",
  summary: "Optional multi-line extended description.",
  arch: "Optional architecture lock; omit for auto-detection.",
  url: "Remote source URL (paired with sha256; no network at build time).",
  sha256: "Hex SHA-256 of the remote source.",
  path: "In-tree source path, relative to the recipe root.",
  unpack_to: "Relative path in the source root to unpack into (default '.').",
  file: "Patch filename relative to patches/.",
  strip: "patch -p<N> strip count (default 1).",
  needed: "Sibling packages required in the build/link closure.",
  host_only: "Build-time-only tools, not part of the runtime closure.",
  min: "Lowest bootstrap stage this recipe may build in.",
  max: "Highest bootstrap stage this recipe may build in.",
  serial: "Omit -jN (serial build) when true.",
  timeout_secs: "Per-build timeout in seconds.",
  hardening: "Apply FORTIFY / stack-protection hardening.",
};

const recipeHover = hoverTooltip((view, pos) => {
  const line = view.state.doc.lineAt(pos);
  const rel = pos - line.from;
  const text = line.text;
  // Identifier under the cursor: section name on a header line, else the
  // word being hovered.
  const header = text.match(/^\s*\[\[?([a-z_]+)/);
  let word: string;
  let start: number;
  let end: number;
  if (header && rel <= (header.index ?? 0) + header[0].length) {
    word = header[1];
    start = text.indexOf(word);
    end = start + word.length;
  } else {
    start = rel;
    while (start > 0 && /[\w-]/.test(text[start - 1])) start--;
    end = rel;
    while (end < text.length && /[\w-]/.test(text[end])) end++;
    word = text.slice(start, end);
  }
  const doc = HOVER_DOCS[word];
  if (!doc) return null;
  return {
    pos: line.from + start,
    end: line.from + end,
    above: true,
    create: () => {
      const dom = document.createElement("div");
      dom.className = "cm-recipe-hover";
      dom.textContent = doc;
      return { dom };
    },
  };
});

export function mount(el: HTMLElement, opts: MountOpts): EditorHandle {
  const editable = new Compartment();
  // Swappable language: recipe.toml gets TOML highlighting; patch blobs
  // and other plain files get none (setMode("text")).
  const language = new Compartment();

  const extensions = [
    basicSetup,
    language.of(recipeLanguage),
    recipeHover,
    lintGutter(),
    keymap.of([indentWithTab, ...defaultKeymap]),
    editable.of(EditorState.readOnly.of(!!opts.readOnly)),
    EditorView.theme({
      "&": { height: "100%", fontSize: "13px" },
      ".cm-scroller": { fontFamily: "var(--mono, monospace)" },
    }),
  ];

  if (opts.lint) {
    const run = opts.lint;
    const fmt = opts.format;
    extensions.push(
      linter(
        async (view) => {
          const found = await run(view.state.doc.toString());
          return found.map((d) => {
            const cm = toCmDiagnostic(view, d);
            if (d.code === "not-canonical" && fmt) {
              cm.actions = [
                {
                  name: "format",
                  apply: (v) => {
                    fmt(v.state.doc.toString()).then((text) =>
                      v.dispatch({
                        changes: { from: 0, to: v.state.doc.length, insert: text },
                      }),
                    );
                  },
                },
              ];
            }
            return cm;
          });
        },
        { delay: 400 },
      ),
    );
  }

  if (opts.complete) {
    const run = opts.complete;
    extensions.push(
      autocompletion({
        override: [
          async (ctx: CompletionContext): Promise<CompletionResult | null> => {
            const word = ctx.matchBefore(/[\w.\-+]*/);
            if (!word || (word.from === word.to && !ctx.explicit)) return null;
            const lineObj = ctx.state.doc.lineAt(ctx.pos);
            const items = await run(
              ctx.state.doc.toString(),
              lineObj.number,
              ctx.pos - lineObj.from + 1,
            );
            if (!items.length) return null;
            return {
              from: word.from,
              options: items.map((i) => ({
                label: i.label,
                detail: i.detail,
                type: i.kind,
              })),
            };
          },
        ],
      }),
    );
  }

  if (opts.onChange) {
    const notify = opts.onChange;
    extensions.push(
      EditorView.updateListener.of((u) => {
        if (u.docChanged) notify(u.state.doc.toString());
      }),
    );
  }

  const view = new EditorView({
    parent: el,
    state: EditorState.create({ doc: opts.doc, extensions }),
  });

  return {
    getDoc: () => view.state.doc.toString(),
    setDoc: (text: string) =>
      view.dispatch({
        changes: { from: 0, to: view.state.doc.length, insert: text },
      }),
    setReadOnly: (ro: boolean) =>
      view.dispatch({
        effects: editable.reconfigure(EditorState.readOnly.of(ro)),
      }),
    setMode: (kind: "recipe" | "text") =>
      view.dispatch({
        effects: language.reconfigure(kind === "recipe" ? recipeLanguage : []),
      }),
    destroy: () => view.destroy(),
  };
}
