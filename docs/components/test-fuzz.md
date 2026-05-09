# test-fuzz

**Layer:** Test infrastructure
**Sizing:** M (~3 weeks)
**Status:** Not started

## Purpose

`cargo-fuzz` infrastructure for parser components. CI-scheduled continuous fuzzing per parser entry point. Corpus management -- every parser bug adds a regression entry to the corpus.

## Position in architecture

- **Depends on:** cargo-fuzz, libfuzzer (system dep).
- **Depended on by:** pkg-format, pkg-payload, pkg-tar, pkg-tuf (fuzz harnesses).

## Layout

```
test-fuzz/
+-- harnesses/
|   +-- pkg-format-parser.rs
|   +-- pkg-payload-tar.rs
|   +-- pkg-tuf-root.rs
|   +-- ...
+-- corpus/
|   +-- pkg-format-parser/
|   +-- pkg-payload-tar/
|   +-- ...
+-- ci/
    +-- schedule.toml
```

## Key invariants

- One harness per parser entry point. Diversity catches more.
- Corpus is committed to the repo. Reproducible fuzz inputs.
- CI runs N hours/week per harness; new bugs add regression entries.

## Test requirements

- **Self-tests:** harness produces deterministic results given the same corpus + same code.

## Acceptance criteria for MVP

- [ ] Harnesses for every parser entry point in pkg-format, pkg-payload, pkg-tar, pkg-tuf.
- [ ] CI schedule running.
- [ ] Bug-triggering inputs added back to corpus on every find.
