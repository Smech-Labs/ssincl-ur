//! The `tools/list` result: every tool name, description and input schema.

use serde_json::{Value, json};

pub(crate) fn tools_list_result() -> Value {
    json!({
        "tools": [
            {
                "name": "closure_list",
                "description":
                    "List closures with per-state target counts, newest first, at most `limit` (default 50); `total` says how many matched and `truncated` whether more exist. Narrow with `state` (comma-separated: active,paused,completed,abandoned), `name` (substring) and `created_by` (account). For one closure use closure_status; for anything finer, journal_query.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "state": { "type": "string" },
                        "name": { "type": "string" },
                        "created_by": { "type": "string" },
                        "limit": { "type": "integer", "minimum": 1 }
                    },
                    "additionalProperties": false
                }
            },
            {
                "name": "target_inspect",
                "description":
                    "Inspect a target by ULID; returns the row, its credit (the external contributor and pull request, null for our own work) and its attempt ladder (oldest-first).",
                "inputSchema": {
                    "type": "object",
                    "properties": { "id": { "type": "string" } },
                    "required": ["id"],
                    "additionalProperties": false
                }
            },
            {
                "name": "block_inspect",
                "description":
                    "Inspect a block by ULID; returns the row plus a snapshot of the parent target if any.",
                "inputSchema": {
                    "type": "object",
                    "properties": { "id": { "type": "string" } },
                    "required": ["id"],
                    "additionalProperties": false
                }
            },
            {
                "name": "closure_status",
                "description":
                    "Inspect one closure by name; returns the row, per-state target counts, a digest of every open block, and every in-flight attempt with its dispatcher job state and, while the job waits on a federated repo sync or downloads the repo cache, its latest progress line (`activity`).",
                "inputSchema": {
                    "type": "object",
                    "properties": { "name": { "type": "string" } },
                    "required": ["name"],
                    "additionalProperties": false
                }
            },
            {
                "name": "attempt_inspect",
                "description":
                    "Inspect one attempt by ULID: every column on the row, plus `diff`, the full review diff (mutation chain, recipe file diffs, each subpackage's pkg-meta text and complete file listing, the contents and dependency delta against the canonical build). Large for a big package; for what the build installs, use attempt_payload.",
                "inputSchema": {
                    "type": "object",
                    "properties": { "id": { "type": "string" } },
                    "required": ["id"],
                    "additionalProperties": false
                }
            },
            {
                "name": "attempt_payload",
                "description":
                    "What an attempt's build installs, read from its published pkg-meta (closure store, else its job's scratch dir, else the stage repo), before anything is promoted. Answers new_nvr and baseline_nvr (the canonical build it is compared with); subpkgs_added and subpkgs_removed against that baseline, where a removed subpackage is a regression to explain; per subpackage: files, bytes, requires (`namespace:name constraint`) and a provides count; `etc`, every path under /etc (each one breaks the stateless rule); file_changes counts; dep_changes as `+sub requires soname:x` lines. Files are listed only on request: `subpkg` lists that subpackage's files and its provides, `path` (a regex) lists matching files in every subpackage, at most 500 lines with files_total and truncated. With no build to read it answers `note` instead, naming why: the attempt failed or is still running, its proposal was withdrawn or rejected, its target was abandoned, its closure was reaped, or it is promoted and not yet published.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "id": { "type": "string", "description": "attempt ULID" },
                        "subpkg": { "type": "string", "description": "list this subpackage's files and provides" },
                        "path": { "type": "string", "description": "regex over file paths, e.g. \\.pc$ or ^/usr/lib/systemd/" }
                    },
                    "required": ["id"],
                    "additionalProperties": false
                }
            },
            {
                "name": "attempt_repro",
                "description":
                    "The files a fail_repro attempt's reproducibility gate saw diverge. The dispatcher keeps both builds' bytes of each (at most 64 MiB a file, 256 MiB a job) beside the job's log, for as long as the log. Without `path`: every diverging path (at most 200, with files_total) with change (changed, only_first, only_second), both sides' manifest entries (size, sha256, mode, uid, gid, build_id or a symlink's target), whether each side was kept, and `note` when it was not, plus kept_bytes, and `fetch`, the curl line for a side's raw bytes (1 is the first build, 2 the re-build) to compare with diffoscope, readelf or cmp. With `path`: that path's two sides compared. Text gives a unified `diff` (at most 400 lines). Anything else gives first_diff_offset, bytes_differing for equal sizes, a `hex` window of each side at the offset, and strings_only_in_1 and strings_only_in_2, the printable strings of 6 or more characters only one side has, where a leaked timestamp, build path or random name shows. An attempt that kept nothing, because it did not fail the gate or its log was reaped, answers a `note`.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "id": { "type": "string", "description": "attempt ULID" },
                        "path": { "type": "string", "description": "a diverging path to compare, e.g. /usr/lib64/libfoo.so.1.2.3" }
                    },
                    "required": ["id"],
                    "additionalProperties": false
                }
            },
            {
                "name": "attempt_log_tail",
                "description":
                    "Read an attempt's build log. By default the last `bytes` (default 4096, capped at 262144); `from=head` reads the first `bytes` instead, where the `probe selected:` line and the patch phase are. `grep=<regex>` searches the log (its first 256 MiB) and returns only matching lines with `context` lines around each (default 2), numbered, at most 200 matches: prefer it to a large `bytes`, which overflows a tool result past about 65536. Works for a running attempt too. A `note` explains an empty answer: not dispatched yet, or the log was deleted by the dispatcher's retention.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "id": { "type": "string" },
                        "bytes": { "type": "integer", "minimum": 1, "maximum": 262144 },
                        "from": { "type": "string", "enum": ["head", "tail"] },
                        "grep": { "type": "string" },
                        "context": { "type": "integer", "minimum": 0, "maximum": 20 }
                    },
                    "required": ["id"],
                    "additionalProperties": false
                }
            },
            {
                "name": "proposal_list",
                "description":
                    "List proposals filtered by state ('pending', 'approved', 'rejected', 'withdrawn', or 'all'; default 'pending') and optionally by `closure` (name), newest first, at most `limit` (default 50) with `total` and `truncated`. Rows are brief by default: target_name instead of the rationale text; pass brief=false for the rationale, or read one with proposal_inspect.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "state": { "type": "string" },
                        "closure": { "type": "string" },
                        "limit": { "type": "integer", "minimum": 1 },
                        "brief": { "type": "boolean" }
                    },
                    "additionalProperties": false
                }
            },
            {
                "name": "proposal_inspect",
                "description":
                    "Inspect a proposal by ULID; returns the row plus snapshots of its target and winning attempt.",
                "inputSchema": {
                    "type": "object",
                    "properties": { "id": { "type": "string" } },
                    "required": ["id"],
                    "additionalProperties": false
                }
            },
            {
                "name": "source_diff",
                "description":
                    "Diff the upstream source tarball(s) between a proposal's (or target's) candidate recipe and its canonical baseline -- the version-bump supply-chain review surface where xz-backdoor-shaped changes hide (regenerated autotools goo, unexpected file moves). Provide exactly one of 'proposal_id' or 'target_id'. Without 'path', returns a per-source DIFFSTAT (file statuses incl. renames, +/- line and byte counts, binary flags) so you can triage which files merit a closer look. With 'path' (and exactly one changed source), returns that one file's unified diff. Sources are paired by [[source]] name; a source whose sha is unchanged, or that has no canonical baseline, is reported in 'notes' rather than diffed (a brand-new recipe with no canonical baseline diffs nothing). A tarball missing from the dispatcher's cache surfaces as a distinct 'source-not-cached' error (re-fetch via a rebuild), never an empty diff. Read-only. Requires the server started with a dispatcher and a canonical_recipes_root.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "proposal_id": { "type": "string" },
                        "target_id": { "type": "string" },
                        "path": { "type": "string" }
                    },
                    "additionalProperties": false
                }
            },
            {
                "name": "closure_test_diff",
                "description":
                    "Diff per-package test-suite (make check / cargo test / ctest / meson test) results between two closures, to catch recipe changes that silently broke a package's tests. Provide two closure names: 'baseline' and 'current'. Returns a per-package delta keyed by name+arch -- pass/fail/skip counts on each side, the signed change, and a 'kind' (regression = failures up or passes down; improvement = the reverse; new / removed; unchanged). 'summary' totals the regressions/improvements. Reads the local build_metrics mirror (advisory data, never a gate); a package built in only one closure shows as new/removed. Read-only. See docs/design/package-testing.md.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "baseline": { "type": "string" },
                        "current": { "type": "string" }
                    },
                    "required": ["baseline", "current"],
                    "additionalProperties": false
                }
            },
            {
                "name": "block_list",
                "description":
                    "List blocks filtered by state ('open', 'resolved', 'withdrawn', or 'all'; default 'open') and optionally by `closure` (name), newest first, at most `limit` (default 50) with `total` and `truncated`. An open block can outlive its problem: join to the target's state with journal_query to see live ones.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "state": { "type": "string" },
                        "closure": { "type": "string" },
                        "limit": { "type": "integer", "minimum": 1 }
                    },
                    "additionalProperties": false
                }
            },
            {
                "name": "proposal_decide",
                "description":
                    "Decide a pending proposal. Over MCP, `decision` is one of 'reject' or 'withdraw' only. `reject` returns the parent target to building so designer's loop tries another mutation; `withdraw` retires the proposal without rebuilding and abandons its target, which re-filing the same name (candidate_submit, redo) reopens. `approve` (promotion: canonical-tree copy + registry append + target advance to promoted) is a HUMAN-ONLY action and is NOT callable over MCP -- it lives solely on the RBAC-gated dispatch-web approval surface (Role::Curator), so no agent can land a recipe in the canonical tree. After writing the decision, designer is best-effort woken via SIGUSR1.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "id":       { "type": "string" },
                        "decision": { "type": "string", "enum": ["reject", "withdraw"] },
                        "note":     { "type": "string" }
                    },
                    "required": ["id", "decision"],
                    "additionalProperties": false
                }
            },
            {
                "name": "block_resolve",
                "description":
                    "Resolve an open block. `instruction` is one of 'retry' (operator edited code, just retry), 'try_mutation' (record the JSON/TOML in `mutation`, then retry), 'abandon' (mark target abandoned with `reason`). retry / try_mutation return the target to building; abandon moves it to abandoned. After writing the resolution, designer is best-effort woken via SIGUSR1.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "id":                 { "type": "string" },
                        "instruction":        { "type": "string", "enum": ["retry", "try_mutation", "abandon"] },
                        "mutation":           { "type": "string" },
                        "reason":             { "type": "string" }
                    },
                    "required": ["id", "instruction"],
                    "additionalProperties": false
                }
            },
            {
                "name": "closure_create",
                "description":
                    "Create a new, empty closure. With `paused: true` (the default for mass imports) it starts in the paused state, so the runner ignores it until `closure_resume` is called -- file every target with `redo`/`candidate_submit` first, then resume once. This avoids the create-then-pause race where the runner grabs the first submitted target before the pause lands. With `paused: false` the closure starts active immediately. Either way you MUST create the closure here before filing any target into it: `redo`/`candidate_submit` no longer auto-create a missing closure -- they error pointing back at this tool. Refuses if a closure with this name already exists (abandon it first to recreate). `note` is recorded on the closure row. `registry` (optional) names the canonical registry every target in this closure promotes and lands into -- it must match a `[[registry]]` entry in the server's config; omit it to use the instance's default registry. The registry is fixed at the closure level, so a target's registry is inherited from its closure (there is no per-seed registry argument). Creating a closure files no targets; it only allocates the named container.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "name":     { "type": "string" },
                        "paused":   { "type": "boolean" },
                        "note":     { "type": "string" },
                        "registry": { "type": "string" }
                    },
                    "required": ["name"],
                    "additionalProperties": false
                }
            },
            {
                "name": "closure_pause",
                "description":
                    "Pause an active closure. The runner skips paused closures when picking the next target.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "name": { "type": "string" },
                        "note": { "type": "string" }
                    },
                    "required": ["name"],
                    "additionalProperties": false
                }
            },
            {
                "name": "closure_resume",
                "description":
                    "Resume a paused closure. The runner picks up its targets on the next iteration.",
                "inputSchema": {
                    "type": "object",
                    "properties": { "name": { "type": "string" } },
                    "required": ["name"],
                    "additionalProperties": false
                }
            },
            {
                "name": "closure_abandon",
                "description":
                    "Mark a closure abandoned. The `reason` is recorded on the closure row. REFUSES while the closure still holds staged (`accepted`) members: those are reviewed and built but not yet written to canonical, and abandoning would discard them silently. Flush the closure to land them, or withdraw them with `target_abandon` first; `force: true` discards them deliberately. Targets in any other state are not touched.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "name":   { "type": "string" },
                        "reason": { "type": "string" },
                        "force":  { "type": "boolean" }
                    },
                    "required": ["name", "reason"],
                    "additionalProperties": false
                }
            },
            {
                "name": "closure_reap",
                "description":
                    "Reclaim a terminal closure's on-disk iteration artifacts (per-attempt candidate recipe dirs and build logs), then stamp `reaped_at`. Refuses non-terminal closures (abandon or complete first) and closures with a building target. Journal rows are kept, so history and the failure corpus survive; this frees disk only. Idempotent.",
                "inputSchema": {
                    "type": "object",
                    "properties": { "name": { "type": "string" } },
                    "required": ["name"],
                    "additionalProperties": false
                }
            },
            {
                "name": "target_abandon",
                "description":
                    "Mark a target abandoned. Resolves any open block on the target with the given `reason`; refuses to act on targets already in terminal state (abandoned / promoted). Its build leaves the closure store and dependents built against it are reopened or un-staged (reopened_dependents, reverted_dependents). Give `id` for one target or `ids` (up to 500) for many: each is abandoned as if alone, one refusal does not stop the rest, and the answer is done and failed counts, `errors` ({id, error}) and `results`, each with `target` cut to its new state.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "id":     { "type": "string" },
                        "ids":    { "type": "array", "items": { "type": "string" } },
                        "reason": { "type": "string" }
                    },
                    "required": ["reason"],
                    "additionalProperties": false
                }
            },
            {
                "name": "target_retry",
                "description":
                    "Operator-initiated retry: any open block is resolved with 'retry'; the target returns to building so designer's loop picks it up. Refuses to act on targets in a terminal state (promoted / abandoned). Give `id` for one target or `ids` (up to 500) for many, answered as target_abandon answers `ids`.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "id":  { "type": "string" },
                        "ids": { "type": "array", "items": { "type": "string" } }
                    },
                    "additionalProperties": false
                }
            },
            {
                "name": "target_revert_accept",
                "description":
                    "Take back a staged acceptance: the target returns from `accepted` to `proposed`, its approved proposal is withdrawn, and a fresh pending proposal is filed against the same winning attempt so it re-enters review. Nothing canonical is written or unwritten -- a staged accept never reached the canonical tree. Use this, not `target_abandon`, when the accept was premature but the target should still exist: abandoning is terminal and `target_retry` then refuses, stranding the target. Refuses any state but `accepted`; `promoted` is a rollback, which this is not.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "id":   { "type": "string" },
                        "note": { "type": "string" }
                    },
                    "required": ["id"],
                    "additionalProperties": false
                }
            },
            {
                "name": "redo",
                "description":
                    "Re-file an existing canonical recipe as a fresh build target. Clones the recipe from `registry`'s `recipes/<name>/` into a new candidate under <data-dir>/candidates/<name>/<ulid>/ (designer's state dir, /var/lib/dispatcher/designer), bumps its [recipe].release by +1 (unless no_release_bump=true), and files it into the named closure, which must already exist -- create it first with closure_create (paused by default); redo no longer auto-creates a missing closure and will error if you skip that step. If a same-name target already exists in the closure -- including a terminal `promoted` one -- it is reopened against the new candidate instead of inserted (the (closure_id, name) key is unique). The release bump is what actually forces a rebuild: convergence skips an already-built N-V-R, so without it the target would no-op. The canonical recipe is never modified -- only the candidate clone is bumped (canonical changes stay human-gated via proposal_decide approve). Optional description/homepage/summary overwrite the candidate's [recipe] metadata (description one line, summary multi-line; omitted fields keep the recipe's existing values). All metadata is END-USER text answering 'what does this package do' -- functionality only; provenance, GPG/sha verification notes, TOFU dates, and dep-rationale belong in [[source]] comments or the commit message (docs/design/recipes.md L10/L11). Designer is best-effort woken via SIGUSR1. Attribution (both optional, and one fact -- a re-file overwrites both): `origin` is who filed this (operator | upstream-watcher | cve-watcher | abi | converger; an unknown value is a hard error, never a silent relabel to operator), `cause` is the machine-shaped fact behind it that the promotion proposal's rationale prints -- CVE ids (\"CVE-2026-0001,CVE-2026-0134 [KEV]\"), the ABI capability vector (\"libhogweed.so.6 -> libhogweed.so.8 from nettle\"), or the consumer a dep was expanded for (\"of gnutls\"). Omit both for a hand-filed operator recipe. `registry` names a registry in the dispatcher topology; its root (e.g. /var/lib/dispatcher/recipes/dev/) holds `recipes/<name>/`.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "name":            { "type": "string" },
                        "names":           { "type": "array", "items": { "type": "string" }, "description": "re-file many recipes from the same registry into the same closure, in place of name; answered as target_abandon answers `ids`. description/homepage/summary then apply to every one, so leave them out" },
                        "registry":        { "type": "string" },
                        "closure":         { "type": "string" },
                        "no_release_bump": { "type": "boolean" },
                        "description":     { "type": "string" },
                        "homepage":        { "type": "string" },
                        "summary":         { "type": "string" },
                        "origin":          { "type": "string" },
                        "cause":           { "type": "string" }
                    },
                    "required": ["registry", "closure"],
                    "additionalProperties": false
                }
            },
            {
                "name": "candidate_submit",
                "description":
                    "File an externally-produced candidate recipe as a build target (the upstream-watcher version-bump handoff). Give the recipe as EITHER `files` (recommended, and what designer-mcp sends) -- the recipe dir's contents as [{name, text}] or [{name, b64}] for non-UTF-8, relative names like \"patches/0001-x.patch\", and recipe.toml is required -- OR `recipe_path`, an absolute dir on THE SERVER'S filesystem. Exactly one. Prefer `files`: designer-api runs with ProtectHome/PrivateTmp/ProtectSystem=strict, so a `recipe_path` under /home or /tmp is invisible to it and fails as \"recipe.toml not found\" no matter how readable it is to you; only a producer running as the dispatch user can use it. designer-mcp reads `recipe_path` on the CALLER's side and converts it to `files` automatically, so callers keep passing `recipe_path`. Either way the recipe is cloned into a fresh candidate under <data-dir>/candidates/<name>/<ulid>/ (designer's state dir, /var/lib/dispatcher/designer) verbatim -- no release bump, the producer already stamped the version/release it wants built. The [recipe].name must match `name`. Files the clone into the named closure, which must already exist -- create it first with closure_create (paused by default); candidate_submit no longer auto-creates a missing closure and will error if you skip that step. A same-name target is reopened against the new candidate. Designer-side idempotency: if the closure's same-name target already carries a candidate with the same version+release AND the same files, nothing is cloned or reopened and the existing target is returned with deduped=true -- safe for producers that re-submit after losing their own dedup state. Changed files at the same version+release re-file onto the target when that release only failed, so a fix needs no release bump; when that release already built (a passing attempt, or the target is proposed/accepted/promoted) the submission is refused: bump the release. `upstream` (optional) records free-text provenance on the target row. Attribution (both optional, and one fact -- a re-file overwrites both): `origin` is who filed this (operator | upstream-watcher | cve-watcher | abi | converger; an unknown value is a hard error, never a silent relabel to operator), `cause` is the machine-shaped fact behind it that the promotion proposal's rationale prints -- CVE ids (\"CVE-2026-0001,CVE-2026-0134 [KEV]\"), the ABI capability vector (\"libhogweed.so.6 -> libhogweed.so.8 from nettle\"), or the consumer a dep was expanded for (\"of gnutls\"). Omit both for a hand-filed operator recipe. Credit (both optional, and replaced by every re-file, a deduped one included, so it can be added to a built candidate without a rebuild): `contributor` (\"Name <email>\") is the outside author of the recipe -- a target that promotes alone is committed with them as git author, the approver staying in Approved-By -- and `pull_request` is the full URL of the forge request it came from, linked in the commit with a `Closes <url>` line. The submitted dir is read-only input; promotion into the canonical tree stays human-gated via proposal_decide. Designer is best-effort woken via SIGUSR1.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "closure":     { "type": "string" },
                        "name":        { "type": "string" },
                        "recipe_path": { "type": "string" },
                        "files":       { "type": "array" },
                        "upstream":    { "type": "string" },
                        "origin":      { "type": "string" },
                        "cause":       { "type": "string" },
                        "contributor": { "type": "string" },
                        "pull_request": { "type": "string" }
                    },
                    "required": ["closure", "name"],
                    "additionalProperties": false
                }
            },
            {
                "name": "rust_plan",
                "description":
                    "Plan a Rust application into a closure of compiled crate-library packages (Model R). Resolves the app via `cargo metadata --filter-platform` at plan time, run by designer-mcp on the CALLER's side under pkg-sandbox (tree read-only, fresh CARGO_HOME, network on), never by designer-api -- cargo does the cross-crate feature unification and target-cfg filtering, so each dependency is planned with its exact unified feature set (dissolving manual feature-qualification). Generates one `rust-<crate>` recipe per registry dependency (dev-deps excluded; git+ deps rejected, workspace path deps planned as internal crates below). DRY RUN BY DEFAULT: without `apply=true` nothing is written, no closure is created, and the result is `changes` -- every planned crate classified against `registry` as new / new-line / version-up / release-up / downgrade / unchanged / superseded, plus a `digest`. Read it, then re-call with `apply=true` (optionally `expect_digest=<digest>`, which refuses if the registry moved since the dry run). Applying files every filed crate into `closure` in topo order and creates the closure PAUSED and pinned to `registry` if it does not exist -- so nothing builds until you call `closure_resume` (which then builds dependencies-first by topo rank). Crates the registry already carries on the same semver line at an equal-or-newer version are NOT filed (cargo's lock is a lower bound); coexisting semver lines get distinct `rust-<crate>-<maj>_<min>` names. `rebuild_all=true` overrides that skip for the equal-version case: every crate the registry carries at exactly this version is re-filed at `release+1` as `release-up` instead of `unchanged`. That is the rustc-epoch lever -- after a toolchain bump every crate's `-C metadata` ABI token is stale, but the graph stays internally consistent (each crate still requires the hashes the others still provide), so no ABI detector can see it and every N-V-R comparison is equal. Plan every app lock that shares the registry into ONE closure so a crate shared by several locks is filed once; run the largest lock first, since a later plan of a crate already filed at the same N-V-R dedups to the earlier one. `superseded` crates stay skipped even under `rebuild_all` (the registry is newer than this lock pins, so re-filing would downgrade) -- they belong to whichever lock does pin them. Dry-run it first: `rebuild_all` on a large workspace files hundreds of targets. The root binary tool is filed too when `app_url`+`app_sha256` are supplied (its source is operator-provided, not crates.io) and is exempt from the supersede skip; otherwise only the dependency libraries are planned. Path dependencies inside the app's own workspace are planned as INTERNAL crates: they share that one `app_url` tarball and carry `[build] subdir = <workspace-relative dir>` plus an explicit `[rust] crate_type`, so a workspace hub (a tool plus its sibling libraries) plans in one call. A lib+bin root splits into two packages -- the binary under its `[[bin]]` target name and `rust-<crate>` for the library half it links. `app_homepage` fills in the project URL those crates do not declare, and `app_version` stamps the release version on every package sourced from the tarball -- pass it whenever the workspace carries a placeholder `[workspace.package] version` (a project that bakes its version from the git tag does), or the whole hub classifies as a downgrade against the last release. `git+` deps, and path deps outside the workspace, are still hard errors: there is no tarball to build them from. `arch` defaults to x86_64. Recipes are generated fresh each call and cloned into candidates/; promotion into the canonical tree stays human-gated. `origin`/`cause` attribute the ROOT binary target (see candidate_submit); the dependency crates are always attributed as converger dep-expansion of the root. Requires cargo on the CALLER's PATH. THREE WAYS TO SUPPLY THE SOURCE, exactly one of them. (1) `app_dir`: an absolute path to an unpacked tree on the caller's own disk (Cargo.toml in it, Cargo.lock in it or an ancestor); a workspace member dir plans that member. (2) `app_url`+`app_sha256` with NO `app_dir`: designer-mcp fetches the tarball, refuses it unless the bytes hash to `app_sha256`, unpacks it into a scratch dir under $XDG_CACHE_HOME/designer-mcp (else ~/.cache/designer-mcp) and deletes it either way. The tarball must unpack to exactly one top-level directory; `app_subdir` (this form only) names a workspace-relative member to plan as the root -- one rust_plan call per binary root of a multi-root workspace -- and the workspace root itself is planned when it is omitted. `app_lock` (this form only) is a complete Cargo.lock written over the workspace root's before planning, which is how an operator pins a lock that floats ahead of the registry as a request argument. (3) `metadata` (the cargo metadata JSON) + `lock` (the Cargo.lock text), already produced by the caller; designer-api validates and plans from exactly these, and (1) and (2) are turned into them. `app_url`+`app_sha256` still name the root's source in forms (1) and (3).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "app_dir":        { "type": "string" },
                        "metadata":       { "type": "string" },
                        "lock":           { "type": "string" },
                        "closure":        { "type": "string" },
                        "registry":       { "type": "string" },
                        "arch":           { "type": "string" },
                        "release":        { "type": "integer" },
                        "app_url":        { "type": "string" },
                        "app_sha256":     { "type": "string" },
                        "app_subdir":     { "type": "string" },
                        "app_lock":       { "type": "string" },
                        "app_homepage":   { "type": "string" },
                        "app_version":    { "type": "string" },
                        "upstream":       { "type": "string" },
                        "origin":         { "type": "string" },
                        "cause":          { "type": "string" },
                        "apply":          { "type": "boolean" },
                        "rebuild_all":    { "type": "boolean" },
                        "expect_digest":  { "type": "string" },
                        "show_unchanged": { "type": "boolean" },
                        "brief":          { "type": "boolean", "description": "each `changes` row as one line: `name version-release change [from registry_version-release] [root]`" }
                    },
                    "required": ["closure", "registry"],
                    "additionalProperties": false
                }
            },
            {
                "name": "seed_attach_upstream",
                "description":
                    "Resolve an UpstreamUrlMissing block: fetch + verify the source tarball, write a stub recipe under <data-dir>/candidates/<name>/<ulid>/ (designer's state dir, /var/lib/dispatcher/designer), point target.recipe_path at it, set target.upstream to the URL, resolve the open block on the target (returning it to building), and wake designer. Refuses if the target is missing, in a terminal state, or already has a recipe_path. license_hint is required (SPDX expression) and lands verbatim in the generated recipe.toml -- there is no 'UNKNOWN' placeholder; supply a real value sourced from upstream's COPYING / LICENSE / README. verify is 'auto' (sibling .sha256 / SHA256SUMS), 'gpg' (detached signature; requires `pubkey` arg with the maintainer's ASCII-armored public key -- it lands inside the candidate dir as upstream-key.asc so re-verification is self-contained), or 'none'; when sha256 is supplied it takes precedence. sig_url defaults to <upstream_url>.sig when verify='gpg'. Over designer-api, upstream_url and sig_url must be http:// or https://.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "target_id":    { "type": "string" },
                        "upstream_url": { "type": "string" },
                        "license_hint": { "type": "string" },
                        "sha256":       { "type": "string" },
                        "verify":       { "type": "string" },
                        "pubkey":       { "type": "string" },
                        "sig_url":      { "type": "string" },
                        "version":      { "type": "string" },
                        "description":  { "type": "string" }
                    },
                    "required": ["target_id", "upstream_url", "license_hint"],
                    "additionalProperties": false
                }
            },
            {
                "name": "attempt_replay",
                "description":
                    "Re-dispatch the same recipe as an existing attempt. Inserts a fresh child attempt (parent_id = the original), submits a scratch build to the dispatcher, and returns the new run_id. Does not change the target's state -- the runner's main loop isn't aware of the replayed dispatch's verdict (operator inspects via the dispatcher's own audit surface). Returns a tool error when the dispatcher isn't configured.",
                "inputSchema": {
                    "type": "object",
                    "properties": { "id": { "type": "string" } },
                    "required": ["id"],
                    "additionalProperties": false
                }
            },
            {
                "name": "journal_query",
                "description":
                    "Read-only SQL escape hatch over the journal. Statements that mutate (INSERT / UPDATE / DELETE / DDL / etc.) are rejected by sqlite's readonly guard. Result is { columns, rows, row_count, truncated }; rows is capped at `limit` (default 100, max 1000).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "sql":   { "type": "string" },
                        "limit": { "type": "integer", "minimum": 1, "maximum": 1000 }
                    },
                    "required": ["sql"],
                    "additionalProperties": false
                }
            },
            {
                "name": "build_floor",
                "description":
                    "What every build already stages before its own [build_deps]: the dispatcher's curated [floor].base and the tools each winning probe adds ([probe_tools]). Check a dep here before adding it. A bare floor or probe-tool entry stages only its host subpackages (bin/data/lib), never dev or staticdev. So a tool the build only runs (autoconf, bison, perl, cmake, meson...) is already present and never goes in [build_deps] for that; but a floor package is still named when the build uses what it keeps in dev/staticdev: headers (zlib, openssl), static libs (bison liby.a, flex libfl.a), or aclocal macros an autoreconf'd tree calls (pkgconf pkg.m4, libtool ltdl.m4, gettext nls.m4, bison bison-i18n.m4). A dep adds nothing only when its `restating_adds` is empty; recipe_lint warns deps-restates-floor exactly then. Returns { buildroot_repo, wholesale, bare_entry_stages, coordinates (floor entries naming one subpackage), restating_adds: {package: subpackages naming it would add beyond the floor, an empty string = adds nothing, drop it}, probe_tools: {probe: packages}, not_in_chain (floor packages the chain lacks, if any) }; lists are space-separated. 'repo' is the stage repo a build publishes to (a non-default registry's closure); omitted means designer's scratch stage repo.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "repo": { "type": "string" }
                    },
                    "additionalProperties": false
                }
            },
            {
                "name": "recipe_lint",
                "description":
                    "Check a recipe.toml against the canonical F1-F7 format (docs/design/recipes.md): section + key order, single-space '=', one-per-line [*_deps], comments preserved. Provide exactly one of 'text' (inline recipe.toml) or 'path' (a recipe.toml file, or a recipe dir whose recipe.toml is read). Read-only: returns { source, clean, diff, canonical } and never writes. When 'path' is given, also runs the semantic + cross-file lint and adds { diagnostics: [{severity, code, message}], lint_clean } -- missing/orphan patch blobs, version/url drift, TODO placeholders, upstream-key.asc hygiene, missing homepage/description, description content (errors gate, warnings advise). [recipe].description and summary are END-USER text answering 'what does this package do' -- functionality only; provenance, GPG/sha verification notes, TOFU dates, and dep-rationale belong in [[source]] comments or the commit message, never in description. Cross-file checks need a directory, so 'text' input returns format fields only. Mirrors `designer lint`.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "text": { "type": "string" },
                        "path": { "type": "string" }
                    },
                    "additionalProperties": false
                }
            },
            {
                "name": "proposal_gates",
                "description":
                    "Which pending proposals the promotion gate would refuse if approved now, and why: the same check approve runs, so a proposal absent from `gates` would get through. Answers checked, blocked, and per refusal proposal_id, target_id, target_name, field and reason (`unavailable` when the check itself could not run). Pass `closure` (a name) to check one closure; an unknown name is 404. Abandoned closures are skipped. Read-only; run it before reporting a closure as ready.",
                "inputSchema": {
                    "type": "object",
                    "properties": { "closure": { "type": "string" } },
                    "additionalProperties": false
                }
            },
            {
                "name": "rustlib_drift",
                "description":
                    "Every `rustlib:` require in a closure's members, in any state, that does not resolve to the declared provider's current hash, against the view a build sees (closure store, then stage repo and floor chain). proposal_gates only checks pending proposals, so a closure whose members are all accepted needs this one before a flush. Per row: package, state, ident, requires (the linked hash), declared, provides, kind (`stale`, `absent`: a flush is refused; `wrong-line`: still resolves, but to `bound`, not the declared package; rebuild it), resolves, providers. Also roots, members, unbuilt, checked. Read-only.",
                "inputSchema": {
                    "type": "object",
                    "properties": { "name": { "type": "string", "description": "closure name" } },
                    "required": ["name"],
                    "additionalProperties": false
                }
            },
            {
                "name": "composition_list",
                "description":
                    "List every composition the dispatcher can compose (its compositions store), as the dispatcher reports each: name, type (disk, oci, slice, ...), arch, version, description, descriptor sha256, last stock build, drift, or the error that makes it unreadable. These are the names closure_compose takes; an `fhs` composition or one carrying `error` cannot be composed.",
                "inputSchema": {
                    "type": "object",
                    "properties": {},
                    "additionalProperties": false
                }
            },
            {
                "name": "composition_inspect",
                "description":
                    "Read one stock composition, for use as a template or to see what an image installs: the composition_list row (type, arch, version, description, drift, last_build) plus `composition_toml`, the descriptor verbatim with its comments, and `builds`, the number of stock builds. Read-only. A wrong name is 404; a descriptor the dispatcher cannot parse is 422 with the parse error.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "name": { "type": "string", "description": "a name from composition_list" }
                    },
                    "required": ["name"],
                    "additionalProperties": false
                }
            },
            {
                "name": "closure_compose",
                "description":
                    "Compose a stock composition over a closure's unpromoted builds: the closure's store is overlaid, highest precedence, on the repos the descriptor names, and the image publishes into the closure's own image store (closures/<name>/images/<composition>/builds/<job-id>/), never the main one. Refuses an unknown or reaped closure, one with nothing built yet, and one whose registry has no stage repo. Returns the dispatcher run_id; read the compose with compose_log_tail, then closure_images. An optional `patch` changes what the image installs, for trying a closure's app the composition does not name: TOML with only [packages.remove] and [packages.append], each taking `needed` and `excluded` arrays (removals first; a removal must appear literally in the descriptor's list, an append must be new). The dispatcher refuses a bad patch up front; the build's image.json records it as `patch` and its listing row says `patched`. See docs/design/image-store.md \"Closure images\".",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "name": { "type": "string", "description": "the closure" },
                        "composition": { "type": "string", "description": "a name from composition_list" },
                        "patch": {
                            "type": "string",
                            "description": "package patch TOML, e.g. \"[packages.append]\\nneeded = [\\\"gnome-weather\\\"]\\n\""
                        }
                    },
                    "required": ["name", "composition"],
                    "additionalProperties": false
                }
            },
            {
                "name": "compose_log_tail",
                "description":
                    "Read a compose run's dispatcher job log (the run_id closure_compose returns; any compose run works): the job's id, composition, state and log_path, `error` -- pkg's {\"error\":..,\"ok\":false} line, lifted out wherever it sits in the log, since the install plan pkg dumps after it buries it from any tail; null when the log has none (lines over 1 MiB are skipped) -- and the last `bytes` of the log as `text` (default 4096, capped at 262144). A run with no compose job is refused; a build's log is attempt_log_tail's.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "run_id": { "type": "string" },
                        "bytes": { "type": "integer", "minimum": 1, "maximum": 262144 }
                    },
                    "required": ["run_id"],
                    "additionalProperties": false
                }
            },
            {
                "name": "closure_images",
                "description":
                    "List a closure's composed images, per composition newest first: build_id, finished_at, artifact, total_bytes, composition_sha256, closure fingerprint, which build `latest` names, plus per-composition and total bytes. When designer has `closure_images_url` set, each build also carries its HTTP `url` and each composition its `index_url`. Read-only; an empty list means nothing was composed (or it was all GC'd).",
                "inputSchema": {
                    "type": "object",
                    "properties": { "name": { "type": "string" } },
                    "required": ["name"],
                    "additionalProperties": false
                }
            },
            {
                "name": "closure_image_inspect",
                "description":
                    "One closure image: its image.json manifest (type, arch, run_id, timestamps, composed_by, the repos it was composed from including the closure overlay, per-file sha256), the package closure's size as `closure_packages`, whether `latest` names it, its signature line, and the on-disk build dir and artifact path. When designer has `closure_images_url` set, `downloads` lists every file's HTTP url with its sha256 and size, plus image.json and image.json.sig: download with curl (`-C -` resumes) and check each file against its sha256. The bytes never travel over MCP. The package closure (hundreds of rows) is left out of manifest.closure unless asked: `packages` (comma-separated names) returns just those rows -- e.g. \"gnome-shell,mutter\" to confirm the closure's builds made it in -- and `full: true` returns all of them. Read-only.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "name": { "type": "string", "description": "the closure" },
                        "composition": { "type": "string" },
                        "build_id": { "type": "string" },
                        "packages": { "type": "string", "description": "comma-separated package names to return from the closure" },
                        "full": { "type": "boolean", "description": "return the whole package closure" }
                    },
                    "required": ["name", "composition", "build_id"],
                    "additionalProperties": false
                }
            },
            {
                "name": "closure_images_gc",
                "description":
                    "Delete closure images; the dispatcher does the removal, so `latest` and index.json stay consistent. With build_id (and composition) removes that one build, latest included, and latest moves to the newest left. Otherwise keeps `keep` builds per composition (every composition, or only `composition`): keep 0 removes them whole, and omitting keep applies the dispatcher's own retention count. Returns the builds removed. Reaping the closure removes all of them anyway.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "name": { "type": "string", "description": "the closure" },
                        "composition": { "type": "string" },
                        "build_id": { "type": "string" },
                        "keep": { "type": "integer", "minimum": 0 }
                    },
                    "required": ["name"],
                    "additionalProperties": false
                }
            }
        ]
    })
}

#[cfg(test)]
mod tests {
    use crate::mcp::Context;
    use crate::mcp::test_support::*;

    #[test]
    fn every_advertised_tool_has_object_input_schema() {
        let j = fresh();
        let resp = handle_line(&Context::read_only(&j), r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#)
            .unwrap();
        let v = parse_response(&resp);
        for t in v["result"]["tools"].as_array().unwrap() {
            assert_eq!(t["inputSchema"]["type"], "object");
        }
    }

    #[test]
    fn tools_list_advertises_full_surface() {
        let j = fresh();
        let resp = handle_line(&Context::read_only(&j), r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#)
            .unwrap();
        let v = parse_response(&resp);
        let names: Vec<&str> = v["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        assert_eq!(
            names,
            vec![
                "closure_list",
                "target_inspect",
                "block_inspect",
                "closure_status",
                "attempt_inspect",
                "attempt_payload",
                "attempt_repro",
                "attempt_log_tail",
                "proposal_list",
                "proposal_inspect",
                "source_diff",
                "closure_test_diff",
                "block_list",
                "proposal_decide",
                "block_resolve",
                "closure_create",
                "closure_pause",
                "closure_resume",
                "closure_abandon",
                "closure_reap",
                "target_abandon",
                "target_retry",
                "target_revert_accept",
                "redo",
                "candidate_submit",
                "rust_plan",
                "seed_attach_upstream",
                "attempt_replay",
                "journal_query",
                "build_floor",
                "recipe_lint",
                "proposal_gates",
                "rustlib_drift",
                "composition_list",
                "composition_inspect",
                "closure_compose",
                "compose_log_tail",
                "closure_images",
                "closure_image_inspect",
                "closure_images_gc",
            ]
        );
    }

}
