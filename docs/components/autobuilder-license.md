# autobuilder-license

**Layer:** Autobuilder
**Sizing:** S (~2 weeks)
**Status:** Not started

## Purpose

Per-file license discovery via askalono. Aggregates per-file matches into a package-level SPDX expression. Surfaces conflicts as warnings.

## Position in architecture

- **Depends on:** askalono (external crate).
- **Depended on by:** autobuilder-core.

## Public API surface (planned)

```rust
pub fn detect(source_tree: &Path) -> LicenseReport;

pub struct LicenseReport {
    pub aggregate: SpdxExpression,
    pub per_file: HashMap<PathBuf, SpdxExpression>,
    pub conflicts: Vec<Conflict>,
    pub low_confidence: Vec<PathBuf>,
}
```

## Key invariants

- Detection is deterministic given the same source tree.
- High-confidence matches go into per-file map; low-confidence flagged separately for review.
- Aggregate SPDX is conservative: when files have different licenses, the aggregate is "<A> AND <B>" not just "<A>" (to flag the compatibility question).

## Test requirements

- **Unit:** known-license fixtures (GPL-3.0, MIT, Apache-2.0, BSD-3-Clause variants).
- **Edge cases:** dual-licensed files, files with embedded license headers vs separate LICENSE files.
- **Integration:** >=10 real upstream projects with known license stacks; verify aggregate matches reality.

## Acceptance criteria for MVP

- [ ] Detects mainstream OSS licenses with high precision.
- [ ] Surfaces low-confidence cases for human review.
- [ ] Aggregate SPDX is correct for >=10 hand-checked real packages.
- [ ] Coverage >=90%.

## References

- askalono: https://github.com/jpeddicord/askalono
- SPDX expressions: https://spdx.github.io/spdx-spec/v2.3/SPDX-license-expressions/
