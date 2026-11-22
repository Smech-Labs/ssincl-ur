# RBAC and web-based approvals

All human approvals -- designer recipe promotions, block
resolution, test verdicts and license decisions -- move from the MCP/TUI surfaces into a web SPA. The
SPA carries far more context per decision than the TUI can, and a
browser is reachable from any operator workstation. Moving
approvals to the web requires role-based access control: a
multi-operator, audit-trustworthy authorization layer.

This document specifies that layer. It builds on the existing
PASETO/role machinery in
[`autobuilder-pipeline.md`](autobuilder-pipeline.md#auth-model) and
the autonomy tiers in
[`../components/designer.md`](../components/designer.md#autonomy-tiers).
Implementing components: `autobuilder-api` (role/claims), `designer`
(new HTTP API + enforcement), `dispatch-web` (proxy + SPA). No new
crate.

## Background -- what already exists

The authorization primitives are already built, but for the
dispatcher pipeline, not for designer approvals.

- **`autobuilder-api/src/auth.rs`** defines `Role`
  (`Viewer / Operator / Submitter / Curator / Admin / Signer /
  Tester`, exactly one per token),
  `Scope` (glob patterns over registries + stage-repos), and
  `TokenClaims` (`sub`, `role`, `scope`, `iat`, `exp`, `aud`).
- **Tokens are PASETO v4 public**, verified -- never minted -- by
  the daemon. The admin signing key is offline. See
  [`autobuilder-pipeline.md`](autobuilder-pipeline.md#auth-model)
  for why PASETO over JWT and why no OAuth/OIDC.
- **An audit-log spec** already exists: subject + action + target +
  timestamp + SHA-256 of token claims, periodically signed by
  `pkg-sign`.

What is missing for web approvals:

1. The 15 designer decision points (see
   [`../components/designer.md`](../components/designer.md)) are
   reachable only via designer-mcp and the ratatui TUI. There is no
   HTTP front door.
2. Decisions record a free-text `decided_by` / `resolved_by`
   supplied by the caller. The TUI hardcodes `"tui"`. Audit
   attribution is therefore unverifiable. (Both are now resolved:
   the HTTP API is the front door and the TUI is gone.)
3. `dispatch-web` is read-only: it auto-mints a Viewer token,
   injects it on every proxied request, and has no per-user
   identity and no role enforcement in any handler.

The good news: items (1) and (2) reuse the existing role/scope/PASETO
machinery almost verbatim. Only browser authentication is net-new,
and it is deferred (see [Authentication](#authentication-phased)).

## Role model

One new role is added to the existing enum. Designer curation is a
distinct competence from build-pipeline operation, so it gets a
distinct role rather than overloading `Operator`.

| Role     | Domain      | Capabilities                                              |
| -------- | ----------- | --------------------------------------------------------- |
| viewer   | both        | read everything; make no decisions                        |
| operator | dispatcher  | viewer + submit/cancel jobs, refresh registries           |
| submitter | designer   | viewer + author and build inside closures it created      |
| curator  | designer    | submitter + recipe-level approvals                        |
| admin    | both        | curator + operator + token/user mgmt                      |
| signer   | machine     | sign manifests (unchanged, machine-only)                  |
| tester   | machine     | publish image, reproducibility and package test results; ask what to rebuild or test next; list closure images; nothing else |

A **curator** decides every designer outcome that moves a package
toward a signed repo or undoes such a move: promotion, abandon, test
verdicts, license resolution. An **admin** adds nothing
designer-specific beyond curator; it is the role that also spans the
dispatcher and administers tokens and users.

A **submitter** sits below curator: it writes recipes and drives
builds, but it decides nothing. It is the credential for an
unattended authoring agent, where a curator token would let the agent
approve its own work. What it may touch is bounded by
[closure ownership](#closure-ownership), not only by role.

`tester` is the credential of one test host. Like `signer` it is
orthogonal: it implies no other role and no other role implies it, and
its `sub` is the host name results are attributed to, and a `tester`
token whose `sub` is not a valid host name is refused. It grants the
ingest endpoints (`PUT /api/v1/image-tests/runs/{run_id}`,
`PUT /api/v1/image-tests/blobs/{sha256}`,
`PUT /api/v1/repro-tests/runs/{run_id}` and
`PUT /api/v1/repro-tests/blobs/{sha256}`) and two reads, and nothing
else. `GET /api/v1/repro-tests/next` names published builds to rebuild,
and `GET /api/v1/image-tests/closure-images` lists the closures that
have composed images, for each composition the build its `latest`
points at; a `viewer` may read the latter too. Neither shows anything a
viewer could not already see. See
[`image-testing.md`](image-testing.md) and
[`repro-testing.md`](repro-testing.md).

`curator` is added to `Role` in `autobuilder-api`. Because token
field names are wire-stable (long-lived offline-minted tokens must
stay parseable), adding an enum variant is backward compatible:
existing tokens never carry it, and old daemons would reject a
`curator` token they do not understand -- acceptable, since the
token and the daemon roll forward together.

## Permission matrix

Every designer decision point mapped to its minimum role. Operation
names are the designer-mcp tool names; the new HTTP API exposes the
same set (see [Topology](#topology)).

"Own" means the operation's closure is one the token's `sub` created;
see [Closure ownership](#closure-ownership). A curator or admin is
never subject to the ownership check.

| Operation                          | Min role | Rationale                                          |
| ---------------------------------- | -------- | -------------------------------------------------- |
| `*_list`, `*_inspect`, `journal_query` | viewer | read-only projections                          |
| `recipe_lint`, recipe format / complete | viewer | pure functions of the submitted text          |
| `closure_create`, `rust_plan`, seed-from-url | submitter | the new closure is the caller's own     |
| `candidate_submit`, candidate save, `redo` | submitter, own | writes a candidate; reopens a same-name target |
| `closure_pause` / `closure_resume` / `closure_reap` | submitter, own | scheduling and disk, no decision |
| `closure_abandon` without `force`  | submitter, own | refuses a closure holding staged members     |
| `closure_abandon` with `force`     | curator  | discards staged acceptances a curator made         |
| `target_retry`, `seed_attach_upstream` | submitter, own | rebuild; no decision                      |
| `block_resolve` retry / try_mutation | submitter, own | a rebuild, or one mutation to a candidate |
| `block_resolve` abandon            | curator  | gives up on a target                               |
| `proposal_decide` withdraw         | submitter, own | retracts the caller's own proposal           |
| `proposal_decide` approve / reject | curator  | tier-2 promotion gate; recipe-level only           |
| test verdict decide                | curator  | a verdict on a built image                         |
| `closure_flush`, stage mode, `revert_staged` | curator | promotion and its undo                   |
| `target_abandon`, `target_revert_accept` | curator | give up on, or undo, a decided target        |
| license scan resolve               | curator  | a compliance decision                              |
| CVE `identity_propose`, `group_recommend` | submitter | data with a stated basis; moves no gate, undoes no decision ([`vulnerability-data.md`](vulnerability-data.md)) |
| CVE `group_decide`, `identity_decide`, untrack, line spec | curator | a verdict, or a change to what every future scan of the package matches |
| upstream watch disable / assign / track / regenerate (dispatch-web) | curator, scoped | the row's recipe registry; a row with no registry needs `["*"]` |
| token mint / user management / read audit | admin | privileged administration                     |

The dividing line is crisp: **curators decide; submitters write
and build but never decide**: nothing a submitter can do moves a
package toward a signed repo, and nothing it can do undoes a decision
someone else made.

## Closure ownership

`closures.created_by` holds the `sub` of the token whose request
created the closure. Every designer-api path that can create one --
`closure_create`, `rust_plan`, seed-from-url, `redo` -- stamps it, for
every role. Closures created outside designer-api (the CLI, the
runner, the watchers' bump closures) and every closure predating the
column carry `NULL` and belong to no one.

A submitter's write must land in a closure it owns, or in one the same
request creates. Ownership reaches the other rows through their
closure: a target through `targets.closure_id`, a proposal through its
target, a block through its target or closure.

The scope is every write, not only the two withdraw-style ones,
because writing into a closure is enough to undo a decision in it: a
candidate save or submit onto a `proposed` target withdraws its
proposal, a redo reopens a same-name target in any state, promoted
included, and a redo revives an abandoned closure. Reads are not scoped; a submitter
sees everything a viewer does.

A refusal is a `403` naming the closure and its owner, so an agent
reports it instead of retrying.

## Scope semantics

The existing `Scope` (registry + stage-repo globs) maps onto designer
decisions at the **instance boundary**, currently checked against the
instance's **default registry** rather than per row.

A designer instance hosts the registries the dispatcher topology lists
and may have a **default registry**: the config's `default_registry`
while the topology lists it, else the only registry
(`RegistrySet::default_name()`). Most journal rows -- targets,
proposals, blocks, attempts -- carry no registry; the one exception is
the `closures.registry` column (migration `0016`), which routes a
closure's promotions to a specific registry within the instance (see
[designer.md Registry routing](../components/designer.md#registry-routing)).

Scope enforcement is today a **single check applied uniformly to
every `/designer/v1/*` mutation**, regardless of decision type: the
token's `registries` glob must match the instance's default registry,
or, when the instance has no default, every registry it hosts.
A curator scoped to `registries = ["dev-*"]` may operate on any
designer instance whose default registry matches; an admin with
`registries = ["*"]` reaches all of them.

When `dispatch-web` fronts several designer instances, this same glob
decides which instances an operator's token can reach -- the routing
key is the instance's default registry, checked once at the
proxy/handler boundary.

If an instance has no registry configured
(the registry set is empty -- the topology lists none, or the dispatcher
is unreachable, so the instance cannot
promote), registry-gated operations have no registry to match
against; treat such an instance as requiring an unrestricted (`["*"]`)
token, or deny promotion-class operations outright. v0 may simply
require `["*"]` there.

**Upstream curation** (dispatch-web's `/local/upstreams/{name}/*`
writes) is scoped by the registry the row's recipe lives in -- the
`<registry>` of its `<root>/<registry>/rolling/<name>` directory. A row
whose directory names no registry is treated as unknown and needs an
unrestricted token.

**Known limitation (per-closure scope).** Because a single instance
can now promote into multiple registries (one per closure), the
default-registry check is coarser than the underlying routing: a
token scoped to the default registry currently authorizes approving a
proposal whose closure promotes into a *different* registry of the
same instance. Tightening this means looking up the proposal's
closure `registry` and checking the token's `registries` glob against
*that* (the same resolution promotion already performs via
`resolve_registry_for_proposal`). It is an additive enforcement
change -- no `Scope` shape change, no `API_VERSION` bump -- deferred
until a real multi-registry, multi-operator need exists. Until then,
co-locating registries that demand different operator scopes in one
instance is not safe; split them across instances.

## Topology

Designer gains a thin HTTP API, served by the `designer-api` binary;
`dispatch-web` proxies to it exactly as it proxies the dispatcher's
UDS today, and `designer-mcp` is a direct client of the same API.

```
browser SPA
   |  (per-user PASETO in Authorization header)
   v
dispatch-web  --/api/v1/* ----------> dispatcher UDS   (jobs, registries)
              --/designer/v1/* ------> designer-api UDS (the 15 decisions)
              --/local/* ------------> read-only journal/catalog projections

agent session --MCP/stdio--> designer-mcp --/designer/v1/*--> designer-api UDS
                             (bearer token from ~/.config/dispatch/designer-token)
```

- **Designer's HTTP handlers are an adapter** over the decision core
  (`designer/src/decision.rs`) and the `designer/src/journal.rs`
  mutation functions. designer-mcp is not a second front end over
  the journal: it is an HTTP client of designer-api (via the shared
  `mcp-api-client` crate) and never opens `journal.sqlite`, so every
  MCP call passes the same role, scope and ownership checks as a web
  request. No journal-mutation logic is duplicated, and the designer
  crate's own processes (`designer run` and designer-api) are the
  only writers of `journal.sqlite`. `dispatch-web` never writes the journal --
  it only reads projections (`/local/*`) and proxies decisions
  (`/designer/v1/*`).
- The designer API listens on a **Unix domain socket**,
  `/run/designer-api/designer-api.sock` (bound by `designer-api.socket`
  with `SocketGroup=designer-client`; see
  [`deployment-layout.md`](deployment-layout.md)), so it is not
  network-exposed. `dispatch-web` is the only network gateway; a local
  account in `designer-client` reaches it through designer-mcp with
  its own token. A designer instance is scoped
  by its **default registry** (see [Scope semantics](#scope-semantics));
  fronting registries that need distinct operator scopes means one
  designer UDS per instance, and `dispatch-web` routes `/designer/v1/*`
  to the instance for the target registry and applies the scope check
  there. (A single instance may itself host several registries via the
  per-closure `registry` column, but the proxy-boundary scope check
  still keys on that instance's default registry.)
- **Verification key placement.** The designer API verifies PASETO
  tokens with the same public verification key the dispatcher holds.
  `dispatch-web` forwards the operator's bearer token unchanged; it
  does not re-mint or downgrade it. (This differs from today's
  Viewer auto-mint trust bridge -- see
  [Authentication](#authentication-phased).)

Rejected alternatives:

- **dispatch-web writes `journal.sqlite` directly.** Breaks
  single-writer discipline and duplicates the mutation logic in
  `journal.rs`. Rejected.
- **dispatcher absorbs the designer endpoints.** Couples two daemons
  with different lifecycles and concerns (build jobs vs recipe
  authoring). Rejected for now; could be revisited if the daemons
  ever merge.

## Enforcement and identity-bound audit

Two enforcement points, both in designer's HTTP layer:

1. **Authorization.** Each handler declares its minimum role (per
   the [matrix](#permission-matrix)) and required scope. A request
   is rejected `403` if the verified token's role is insufficient or
   its scope does not match the target registry. Verification
   (`aud == "autobuilder-pipeline"`, `exp` not past, signature) runs
   before any role check.
2. **Identity-bound audit -- the integrity win.** The HTTP handler
   **ignores any client-supplied `decided_by` / `resolved_by` /
   `created_by` / `promoted_by` / `retired_by`** and stamps it from
   the **verified token `sub`**. A decision can no longer claim to be
   from someone it is not. This is the single most important change:
   it turns the existing free-text actor fields into a trustworthy
   audit trail.

The **MCP path** gets the same treatment, because it is the same
path: designer-mcp sends each tool call to designer-api with the
bearer token from its token file, and the actor is that token's
verified `sub`. Some MCP tool schemas still list an actor argument
(`decided_by`, `resolved_by`, `reverted_by`); designer-api ignores
whatever the caller puts there.
The **TUI** is gone: it could not name a human, which stopped being
tolerable once a promotion started producing a git commit.

3. **Identity, not just an identifier.** `sub` names an account. A
   decision that ends up in a durable record outside the journal --
   a promotion commit, whose author is the approver -- needs a person,
   so `TokenClaims` carries optional `name` and `email` claims and the
   commit path requires both. They are optional on the wire because
   machine tokens have no human behind them and tokens minted before
   the claims existed must keep verifying; the refusal is at use time,
   where it can say which token to re-mint. See
   [`../components/designer.md`](../components/designer.md)
   "Promotion commits".

The audit log specified in
[`autobuilder-pipeline.md`](autobuilder-pipeline.md#auth-model)
(subject + action + target + timestamp + claims hash, `pkg-sign`-signed)
extends to cover designer decisions: every `/designer/v1/*` mutation
writes an audit row. The `subject` is the token `sub`, identical to
the value now stamped into the decision's `decided_by`, so the audit
log and the journal agree by construction.

## Authentication (phased)

Authorization (roles, scope, enforcement, identity-bound audit) is
independent of *how* the operator's token reaches the browser. That
lets us ship RBAC now and build a login system later without
touching the authorization layer.

**Phase 0 -- per-user PASETO tokens (now).** Each operator holds a
personal PASETO token whose `sub` is their real identity and whose
`role` is `curator` or `admin`. Tokens are minted offline by the
maintainer (the existing out-of-band mint flow) and configured into
the SPA (token file or paste into browser storage). This delivers
the full authorization + audit story end to end with zero login UI.
The current `dispatch-web` Viewer auto-mint stays as the
unauthenticated read-only fallback; a request carrying a real
per-user token is proxied with that token instead of the auto-minted
Viewer one.

**Phase 1 -- WebAuthn/passkey login (when operator count grows).** A
self-contained Rust login (`webauthn-rs`): a users table, passkey
registration, a session cookie, and a server-side endpoint that
mints the *same* per-user PASETO after authentication. Phishing-
resistant, passwordless, no external IdP, no non-Rust dependency. The
token model, roles, scopes, enforcement, and audit are all unchanged
-- only the front door that issues tokens is new.

**Not chosen: external IdP / OIDC proxy.** Zero benefit for a
single-maintainer system and it adds external infra plus a non-Rust
dependency surface. Consistent with the existing "why not OAuth/OIDC"
rationale. Can be added as an additional backend later if a
deployment already runs SSO; PASETO tokens remain the internal
currency.

## Phasing summary

1. Add `curator` to `Role` in `autobuilder-api` (isolated change).
2. Add the designer HTTP API (UDS) as a second adapter over
   `journal.rs`; enforce role/scope; stamp actor from token `sub`.
3. Proxy `/designer/v1/*` through `dispatch-web`, forwarding the
   operator's token unchanged.
4. Extend the audit log to cover designer decisions.
5. Build the SPA approval views (proposals, blocks, test verdicts,
   license scans) against the new API.
6. Phase 1: WebAuthn login that mints per-user tokens.

## Open questions

- **Signing promotion commits.** A promotion commit is authored by
  the approver and unsigned. The journal holds the evidence and the
  maintainer's own publishing step is where a signature would carry
  weight; a signing key inside a long-running service is a separate
  trust decision.
