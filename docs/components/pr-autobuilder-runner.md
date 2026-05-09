# pr-autobuilder-runner

**Layer:** Ops infrastructure
**Sizing:** S (~2 weeks)
**Status:** Not started

## Purpose

CI integration: on PR open or update against a per-upstream git tree, runs the autobuilder against the proposed inputs and attaches the resulting manifest diff as a PR comment / artifact. The maintainer-facing review surface (`manifest-diff-ui`) consumes these artifacts.

## Position in architecture

- **Depends on:** autobuilder-core (invoked as subprocess), git-forge API (gitea / forgejo / gitlab).
- **Depended on by:** the maintainer review workflow.

## Public API surface (CLI / service config)

```rust
pub struct PrEvent {
    pub repo: String,
    pub pr_number: u64,
    pub head_sha: String,
}

pub fn handle_pr_event(event: PrEvent, config: &Config) -> Result<RunResult, Error>;

pub struct RunResult {
    pub status: BuildStatus,
    pub manifest_diff: Option<ManifestDiff>,
    pub artifacts: Vec<ArtifactRef>,
}
```

## Key invariants

- Runs in an isolated environment per PR (fresh containers, ephemeral storage).
- Never trusts PR contents to set CI configuration; the trusted CI config lives on the main branch.
- Output artifacts are the proposed manifests + diff; never auto-merges.
- Runner is a separate trust domain from the signing farm -- runs against PR diffs but does not have signing keys.

## Test requirements

- **Unit:** PR event parsing; runner invocation.
- **Integration:** end-to-end on a test git tree with mock PR.
- **Security:** PR content cannot escape its sandbox (relies on `pkg-sandbox` correctness for the build phase).

## Acceptance criteria for MVP

- [ ] PR open -> autobuilder runs -> manifest diff posted to PR.
- [ ] Runner trust isolated from signing keys.
- [ ] Coverage >=85%.
