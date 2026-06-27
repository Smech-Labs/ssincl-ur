import { EditorState, Compartment } from "@codemirror/state";
import { EditorView, keymap } from "@codemirror/view";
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
  destroy(): void;
}

const recipeLanguage = StreamLanguage.define(toml);

export function mount(el: HTMLElement, opts: MountOpts): EditorHandle {
  const editable = new Compartment();

  const extensions = [
    basicSetup,
    recipeLanguage,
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
    destroy: () => view.destroy(),
  };
}
