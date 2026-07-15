import { EditorState, Compartment } from "@codemirror/state";
import { EditorView, keymap, hoverTooltip } from "@codemirror/view";
import { basicSetup } from "codemirror";
import { StreamLanguage, indentUnit } from "@codemirror/language";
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

// A recipe.toml key within a section. Sourced from the live JSON Schema
// (/recipe-schema.json), parsed once in the host SPA and handed in, so the
// glossary and hover cannot drift from what the loader accepts.
export interface RecipeKey {
  name: string;
  type: string;
  required: boolean;
  doc: string;
}

// A recipe.toml section. `array` marks `[[section]]` (repeatable);
// `map` marks free-key tables ([env], [probe_args]).
export interface RecipeSection {
  name: string;
  array: boolean;
  map: boolean;
  required: boolean;
  doc: string;
  keys: RecipeKey[];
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
  // The recipe section/key catalog (parsed /recipe-schema.json). Drives
  // schema-fed hover and is echoed to the glossary panel via onContext.
  schema?: RecipeSection[];
  // Notified when the cursor's enclosing section changes (the nearest
  // `[section]` / `[[section]]` header above the cursor, or null at the
  // top of the file). The host renders the glossary panel from this.
  onContext?: (section: string | null) => void;
}

export interface EditorHandle {
  getDoc(): string;
  setDoc(text: string): void;
  setReadOnly(ro: boolean): void;
  // "recipe" -> TOML highlighting; "text" -> plain (patch blobs etc.).
  setMode(kind: "recipe" | "text"): void;
  // Insert text at the primary cursor (used by glossary click-to-insert).
  insertAtCursor(text: string): void;
  // The section enclosing the cursor right now (for initial panel render).
  currentSection(): string | null;
  destroy(): void;
}

// Nearest `[section]` / `[[section]]` header at or above the given line
// (1-based scan over the document). Null when the cursor sits above the
// first header.
function sectionAtLine(view: EditorView, line: number): string | null {
  for (let n = line; n >= 1; n--) {
    const m = view.state.doc.line(n).text.match(/^\s*\[\[?([a-z_]+)/);
    if (m) return m[1];
  }
  return null;
}

const recipeLanguage = StreamLanguage.define(toml);

// Indentation per mode. recipe.toml follows TOML convention (soft 2-space).
// Everything else opened as a "text" blob -- Makefiles, shell, C, Kconfig,
// patches -- is indented with a real tab: CodeMirror's indentMore (Tab key)
// and auto-indent (Enter) both honor this facet, so a Makefile recipe line
// keeps its leading tab instead of being silently rewritten to spaces (which
// make rejects). tabSize 8 matches how such files render in a terminal.
const recipeIndent = indentUnit.of("  ");
const textIndent = [indentUnit.of("\t"), EditorState.tabSize.of(8)];

// Hover docs are no longer a hand-maintained map: they come from the live
// JSON Schema (opts.schema), so a section/key cannot show stale help.
type SchemaIndex = Map<string, RecipeSection>;

function buildIndex(schema?: RecipeSection[]): SchemaIndex {
  const m: SchemaIndex = new Map();
  for (const s of schema ?? []) m.set(s.name, s);
  return m;
}

// One-line help for a key, preferring the doc from the enclosing section
// (the same key name differs between sections, e.g. [recipe] name vs
// [[source]] name), falling back to the first section that defines it.
function keyDoc(index: SchemaIndex, section: string | null, key: string): string | null {
  const sec = section ? index.get(section) : undefined;
  const inSec = sec?.keys.find((k) => k.name === key);
  if (inSec) return inSec.doc;
  for (const s of index.values()) {
    const k = s.keys.find((k) => k.name === key);
    if (k) return k.doc;
  }
  return null;
}

function makeRecipeHover(index: SchemaIndex) {
  return hoverTooltip((view, pos) => {
    const line = view.state.doc.lineAt(pos);
    const rel = pos - line.from;
    const text = line.text;
    // Identifier under the cursor: section name on a header line, else the
    // word being hovered.
    const header = text.match(/^\s*\[\[?([a-z_]+)/);
    let word: string;
    let start: number;
    let end: number;
    let isHeader = false;
    if (header && rel <= (header.index ?? 0) + header[0].length) {
      word = header[1];
      start = text.indexOf(word);
      end = start + word.length;
      isHeader = true;
    } else {
      start = rel;
      while (start > 0 && /[\w-]/.test(text[start - 1])) start--;
      end = rel;
      while (end < text.length && /[\w-]/.test(text[end])) end++;
      word = text.slice(start, end);
    }
    const doc = isHeader
      ? (index.get(word)?.doc ?? null)
      : keyDoc(index, sectionAtLine(view, line.number), word);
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
}

export function mount(el: HTMLElement, opts: MountOpts): EditorHandle {
  const editable = new Compartment();
  // Swappable language: recipe.toml gets TOML highlighting; patch blobs
  // and other plain files get none (setMode("text")).
  const language = new Compartment();
  // Swappable indentation, reconfigured in lockstep with the language:
  // soft spaces for recipe.toml, hard tabs for every other file.
  const indent = new Compartment();
  const index = buildIndex(opts.schema);

  const extensions = [
    basicSetup,
    language.of(recipeLanguage),
    indent.of(recipeIndent),
    makeRecipeHover(index),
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

  const sectionOf = (v: EditorView): string | null =>
    sectionAtLine(v, v.state.doc.lineAt(v.state.selection.main.head).number);

  if (opts.onContext) {
    const notify = opts.onContext;
    let last: string | null | undefined = undefined;
    extensions.push(
      EditorView.updateListener.of((u) => {
        if (!u.docChanged && !u.selectionSet) return;
        const sec = sectionOf(u.view);
        if (sec !== last) {
          last = sec;
          notify(sec);
        }
      }),
    );
  }

  const view = new EditorView({
    parent: el,
    state: EditorState.create({ doc: opts.doc, extensions }),
  });

  // Seed the glossary panel with the section the cursor opens in; the
  // listener only fires on later moves.
  opts.onContext?.(sectionOf(view));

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
        effects: [
          language.reconfigure(kind === "recipe" ? recipeLanguage : []),
          indent.reconfigure(kind === "recipe" ? recipeIndent : textIndent),
        ],
      }),
    insertAtCursor: (text: string) => {
      const at = view.state.selection.main.head;
      view.dispatch({
        changes: { from: at, insert: text },
        selection: { anchor: at + text.length },
      });
      view.focus();
    },
    currentSection: () => sectionOf(view),
    destroy: () => view.destroy(),
  };
}
