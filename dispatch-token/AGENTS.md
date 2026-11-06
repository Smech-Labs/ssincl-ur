# AGENTS.md -- dispatch-token

Adds to the root [`AGENTS.md`](../AGENTS.md); read that first.

The one implementation of the bearer tokens every service checks:
mint a PASETO v4 public token over a `TokenClaims` set, verify one,
and decide whether a verified token may do something that needs a
given role and scope. It also finds the signing seed and the
verification key in a deployment's keys dir. dispatcher, dispatch-web,
dispatch-tui, designer and the cve, license, malware and
upstream-resolver review APIs all link it, so a change here changes
who may do what everywhere at once. The contract is
[`docs/components/dispatch-token.md`](../docs/components/dispatch-token.md);
the role lattice is [`docs/design/rbac.md`](../docs/design/rbac.md) and
the auth model is
[`docs/design/autobuilder-pipeline.md`](../docs/design/autobuilder-pipeline.md#auth-model).
The wire types (`Role`, `Scope`, `TokenClaims`, `TOKEN_AUDIENCE`) are
[`autobuilder-api`](../autobuilder-api/AGENTS.md)'s, not this crate's.
The spec is the contract: change it first.

## Build and test

```
cargo test -p dispatch-token
```

No setup and no network. Tests mint with a fixed test seed and verify
against its public key; key resolution tests use tempdirs.

## Invariants

- **The lattice is `role_satisfies` in `src/verify.rs`, and it is
  rbac.md's table.** Admin covers Curator, Submitter, Operator and
  Viewer; Curator covers Submitter; Operator, Curator and Submitter
  cover Viewer. Signer and Tester are machine roles that nothing else
  covers and that cover nothing. Widening this is a security change:
  update rbac.md first, then `role_satisfies_matches_the_full_matrix`,
  which spells out every pair.
- **Verify fails closed.** A token must be well formed, carry a good
  signature, have `aud == TOKEN_AUDIENCE`, be unexpired (`exp` strictly
  in the future) and not be issued more than
  `IAT_SKEW_TOLERANCE_SECS` ahead. Never add a bypass, a debug mode
  or a fallback that returns claims on any failure.
- **Scope is checked by `authorize`**, after the role, against the
  token's registry and stage-repo globs.
- **Minting needs the seed; verifying needs only the public key.** A
  server that only checks tokens loads `resolve_verify_key`, never the
  seed.
- **Key lookup falls through only on NotFound.** `src/keyfile.rs` tries
  `auth.seed` / `auth.pub.hex` first and accepts the older `make init`
  names with a loud warning; any other error on the primary file is an
  error, so a fault never silently trusts a legacy key. Seeds are read
  from files, never taken on a command line.
- **Lifetimes are positive.** `mint_token` refuses an `exp_secs` that is
  not positive or overflows, so no caller can report a dead token as
  live.

## Where things are

- `src/lib.rs` -- `mint_token`, `mint_identified`, `mint_with_claims`,
  `Error`
- `src/verify.rs` -- `PasetoVerifier`, `role_satisfies`, `authorize`
- `src/keyfile.rs` -- `resolve_signing_seed`, `resolve_verify_key`

To use the live system rather than edit it, see
[`designer/contrib/agents/AGENTS.md`](../designer/contrib/agents/AGENTS.md).
