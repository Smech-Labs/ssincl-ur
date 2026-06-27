import type { EditorView } from "@codemirror/view";
import type { Diagnostic as CmDiagnostic } from "@codemirror/lint";

// Wire shape returned by designer-api POST /designer/v1/recipes/lint.
// 1-based line/col; range may be null when a check is recipe-wide and
// cannot point at an exact span (the backend ships coarse ranges first).
export interface RecipeRange {
  startLine: number;
  startCol: number;
  endLine: number;
  endCol: number;
}

export interface RecipeDiagnostic {
  severity: "error" | "warn" | "info";
  code: string;
  message: string;
  range?: RecipeRange | null;
}

function lineColToOffset(view: EditorView, line: number, col: number): number {
  const doc = view.state.doc;
  const l = Math.min(Math.max(line, 1), doc.lines);
  const ln = doc.line(l);
  return Math.min(ln.from + Math.max(col - 1, 0), ln.to);
}

const SEVERITY: Record<RecipeDiagnostic["severity"], CmDiagnostic["severity"]> = {
  error: "error",
  warn: "warning",
  info: "info",
};

// Map a backend diagnostic onto a CodeMirror diagnostic. A null/absent
// range attaches to the whole first line so the gutter still flags it.
export function toCmDiagnostic(view: EditorView, d: RecipeDiagnostic): CmDiagnostic {
  let from: number;
  let to: number;
  if (d.range) {
    from = lineColToOffset(view, d.range.startLine, d.range.startCol);
    to = lineColToOffset(view, d.range.endLine, d.range.endCol);
    if (to <= from) to = from + 1;
  } else {
    const first = view.state.doc.line(1);
    from = first.from;
    to = first.to;
  }
  return {
    from,
    to,
    severity: SEVERITY[d.severity] ?? "info",
    source: d.code,
    message: d.message,
  };
}
