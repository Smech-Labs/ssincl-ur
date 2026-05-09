# signing-farm-controller

**Layer:** Ops infrastructure
**Sizing:** L (~8 weeks)
**Status:** Not started

## Purpose

Hardened build orchestrator. Triggers off merged PRs, runs the autobuilder in a trusted environment, signs the resulting manifests, and pushes to the repo. Separate trust domain from `pr-autobuilder-runner` -- this one has access to signing keys.

## Position in architecture

- **Depends on:** autobuilder-core, pkg-build, pkg-tuf, pkg-sign, repo-server.
- **Depended on by:** the publish pipeline.

## Public API surface (service shape)

```rust
pub struct Controller {
    pub config: ControllerConfig,
    pub keystore: Keystore,
    pub repo: Repo,
}

pub fn run(config: ControllerConfig) -> Result<(), Error>;

pub fn handle_merge_event(merge: MergeEvent) -> Result<PublishResult, Error>;
```

## Key invariants

- Signing keys never leave the controller's trust domain. No PR content ever sees them.
- Builds are reproducible: controller verifies by rebuilding in a fresh isolated environment and comparing.
- Publishes are atomic: TUF metadata rotation happens at the end; clients never see partial state.
- Controller runs on dedicated infrastructure, separate network segment from PR validation.
- Controller key rotation is automated (weekly).

## Test requirements

- **Unit:** orchestration logic, error paths.
- **Integration:** end-to-end on a test repo with mock merge events.
- **Security audit:** documented threat model, with assertions enforced in code (key isolation, output verification, etc.).

## Acceptance criteria for MVP

- [ ] Merge event -> autobuilder runs in isolated environment -> output signed -> repo updated -> TUF metadata rotated, all atomically.
- [ ] Signing keys verifiably never leave the trust domain.
- [ ] Reproducibility verification before sign: rebuild and byte-compare.
- [ ] Coverage >=85%; security review documented.
