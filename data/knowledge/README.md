# data/knowledge -- rule-bundle exchange folder

This directory is where designer rule bundles live. It sits beside
`data/designer/` rather than inside it: per-machine designer state
(journal, candidates, logs) does not transfer between hosts, but rule
bundles are meant to be committed and shared, so they are kept here.

`designer rule-export` and `designer rule-import` default to this
folder:

- `designer rule-export <data-dir>` (no `--out`) writes `rules.toml`
  here -- a snapshot of every active rule in the journal.
- `designer rule-import <data-dir>` (no path) ingests every `*.toml`
  file here. Drop community bundles in, run one import, done.

An explicit path to either command overrides the default: a single
bundle file, or another directory of bundles.

## Bundle format

A bundle is one TOML file carrying two rule families. The `[meta]`
header identifies it; `rule-import` rejects a file whose `format` tag
does not match, or whose `version` is newer than the importer
understands.

```toml
[meta]
format = "designer-rule-bundle"
version = 1
exported_at = "2026-05-26T22:46:17Z"   # informational; set by export

# Knowledge rules: mutation / classification rules that fire against
# build attempts. Zero or more.
[[knowledge_rules]]
slug = "configure-ac-prog-yacc-missing"   # unique, kebab-case
description = "AC_PROG_YACC found no yacc; bison/byacc/yacc missing"
kind = "classification"                   # "classification" or "mutation"
condition = "{ ... }"                     # JSON string, matcher body
mutation = "{ ... }"                      # JSON string, action body
# budget_class = "expensive_build"        # optional; omit at "default"

# Curation rules: operator deny-lists that auto-reject seed
# suggestions whose name matches. Zero or more.
[[curation_rules]]
slug = "deny-python"                       # unique, kebab-case
kind = "deny"
match_type = "substring"                   # "exact" | "prefix" | "substring"
pattern = "python"
reason = "no python anywhere"
```

`condition` and `mutation` are JSON strings the journal treats as
opaque; `rule-import` validates their shape against `kind` before
inserting. A classification body is `{emit_suggestion: {...}}` or
`{emit_patch_hint: {...}}`; a mutation body is `{add_build_deps: [...]}`
or `{set_overrides_build_serial: bool}`.

## Trust is local and never travels

Export carries only the rule itself. Ids, scores
(successes/failures), lifecycle state, timestamps, and the originating
block id are all dropped. On import:

- Every knowledge rule lands as a fresh `candidate` with zeroed
  scores -- an adopted rule re-enters probation and re-earns its keep
  in this environment, exactly like a freshly proposed one.
- Curation rules land active, tagged `created_by = "rule-import"`.
- Import is idempotent over `slug`: a slug already present is skipped,
  never overwritten. Re-importing your own export is a no-op.

Export is deterministic (rules sorted by slug) apart from the
`exported_at` timestamp.
