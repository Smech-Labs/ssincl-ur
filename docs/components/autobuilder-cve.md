# autobuilder-cve

**Layer:** Autobuilder
**Status:** MVP (~80%), incomplete; `api_stable = false`. See [`STATUS.toml`](../../autobuilder-cve/STATUS.toml).
The promotion gate is live for version changes only (below); review of the
existing backlog and the open acceptance items are still to do.

## Purpose

Build-time CVE scan gate. Queries a local OSV advisory index (populated by
`cve-watcher`) for every package name + upstream version that passes through
`autobuilder-core`, groups CVE hits into review units (one unit per package
per upstream version), tiers each hit by release-branch applicability,
persists the scan result and verdict in SQLite, and exposes a gate predicate
that designer's promotion checks call for a version change.

Analogous role to `autobuilder-license`: a deterministic, fast scan that
produces a `NeedsReview` signal and blocks promotion until a human (via
`cve-mcp`) settles every open group.

This crate is a library only (no binary). It owns the whole
`data/cve/journal.sqlite` schema -- both the OSV index tables `cve-watcher`
writes and the verdict tables written here and by `cve-mcp`.

## Position in architecture

- **Depends on:** `version-line` (shared comparator, range match, and the
  Lua line/branch projection); externals rusqlite (bundled), ulid, serde,
  serde_json, thiserror.
- **Depended on by:**
  - `autobuilder-core` -- calls `open_or_init` + `scan` post-build
    (informational; the build worker passes the journal path only once
    `cve-watcher` has created it, and the reproducibility re-run does not
    scan).
  - `cve-mcp` -- reads groups, details, exposures, line specs and aliases;
    writes verdicts, line specs and aliases.
  - `cve-watcher` -- shares the journal schema, writes the OSV index and
    `cve_exposures`, re-scans groups after an index refresh, detects
    exposures through `matches`.
  - `designer` -- calls `promotion_gate` from its promotion checks when the
    candidate's version differs from the one in the canonical tree (or the
    package is new), opening the journal read-only. A same-version rebuild
    is not gated: that version already ships and `cve-watcher` tracks its
    exposures, so refusing the rebuild would only freeze ABI and epoch
    waves. Inert until the journal exists, and per registry off when the
    primary repo has `watch_cve = false`.
- **Tier:** 1 -- depends on `version-line`.

## Matching strategy

The Ur Project ships upstream versions without backporting. If upstream openssl 3.0.7
is vulnerable, so is our build. The CVE match key is therefore
`(source_name, upstream_version)` -- the same tuple OSV and NVD file CVEs
against. No CPE. No distro-specific EVR comparison. No OVAL.

The OSV index lives in the same journal file, populated by `cve-watcher`
from the OSV GCS dumps. The index table is:

```sql
CREATE TABLE osv_vuln (
    osv_id       TEXT NOT NULL,   -- OSV record id (may alias a CVE)
    cve_aliases  TEXT,            -- comma-separated CVE-YYYY-NNNN
    pkg_name     TEXT NOT NULL,   -- affected[].package.name
    ecosystem    TEXT NOT NULL,   -- affected[].package.ecosystem (base)
    introduced   TEXT,            -- range start; NULL/"0" = from origin
    fixed        TEXT,            -- range end; NULL = open
    severity     TEXT,            -- highest CVSS vector string (v4 > v3 > v2)
    cvss_score   REAL,            -- numeric score from that vector (0.0-10.0)
    summary      TEXT,
    "references" TEXT,            -- JSON array of {type, url}
    refreshed_at TEXT NOT NULL
);
CREATE INDEX osv_vuln_pkg ON osv_vuln(pkg_name);
```

There is no primary key: one OSV record carries one row per range.
Alongside it, `cve_epss` (EPSS score + percentile per CVE), `cve_kev` (CISA
KEV membership) and `osv_refresh_log` are also `cve-watcher`'s.

At scan time, `autobuilder-cve` queries by `pkg_name IN (source_name,
<curated aliases>)`, regroups rows by `osv_id`, and keeps a record if any of
its ranges covers our version (`introduced <= version < fixed`, see Version
comparison). Two filters then apply:

- **Upstream-authoritative preference.** Distro ecosystems (Debian, Alpine,
  AlmaLinux, Linux, Ubuntu, Rocky Linux, openSUSE, SUSE, Red Hat,
  Chainguard, Wolfi, Mageia) file every branch's fix as a coarse
  `[0, fixed)` range. When every CVE of a distro record is also covered by
  an authoritative-ecosystem record, the distro record is dropped. Unknown
  ecosystems count as authoritative (they never suppress anything).
- **Branch applicability** (`Applicability`), per record, using the source's
  line projection (default `major.minor`, or a curated Lua snippet in
  `cve_line_specs`): a matched open range -> `Applicable`; a same-line fix at
  or below us -> `AlreadyFixedOnBranch`; a same-line fix ahead of us ->
  `Applicable`; no same-line range -> `HigherBranchOnly`.

All surviving records are grouped into one `CveGroup` per
`(source_name, upstream_version)` -- the Arch Linux AVG model. The group is
the unit of human review, not the individual CVE. `applicable_count` is the
number of distinct CVEs with a live (non-`AlreadyFixedOnBranch`) record.

Name aliases (`cve_pkg_aliases`, e.g. openssl -> openssl3) are curation in
the journal, not in the recipe.

## Public API surface

All operations are free functions over a `rusqlite::Connection`.

```rust
pub const SCHEMA_VERSION: i64;                       // 6
pub fn open_or_init(path: &Path) -> Result<Connection, Error>;
pub fn open_in_memory() -> Result<Connection, Error>;

/// `purl` is recorded as given (autobuilder-core passes
/// pkg:rpm/ur/<name>@<version>-<release>).
pub fn scan(conn: &Connection, source_name: &str, version: &str, purl: &str)
    -> Result<CveScanResult, Error>;
pub fn promotion_gate(conn: &Connection, source_name: &str, version: &str)
    -> Result<(), PromotionBlocked>;
/// The matcher `scan` runs, read-only: aliases, authoritative supersession,
/// branch-aware applicability. cve-watcher's exposure detection uses it.
pub fn matches(conn: &Connection, source_name: &str, version: &str)
    -> Result<Vec<CveMatch>, Error>;
pub fn decide(conn: &Connection, group_id: &GroupId, status: CveStatus,
              rationale: &str, decided_by: &str) -> Result<CveGroup, Error>;

pub fn get_group(conn, id: &GroupId) -> Result<Option<CveGroup>, Error>;
pub fn list_groups(conn, status: Option<CveStatus>, limit: usize) -> Result<Vec<CveGroup>, Error>;
pub fn group_cve_details(conn, id: &GroupId) -> Result<Vec<CveDetail>, Error>;
pub fn list_exposures(conn, limit: usize) -> Result<Vec<Exposure>, Error>;

// Curation: per-source line projection and OSV name aliases.
pub fn line_spec_for / set_line_spec / clear_line_spec / list_line_specs;
pub fn aliases_for / add_alias / remove_alias / list_aliases;

pub fn applicability(version: &str, ranges: &[(Option<String>, Option<String>)],
                     line_src: &str) -> (Applicability, Option<String>);
pub fn ecosystem_is_authoritative(ecosystem: &str) -> bool;
pub use version_line::{compare, in_range};

pub struct CveScanResult { source_name, version, purl,
    group: Option<CveGroup> /* None = clean */, scan_id: GroupId }

pub struct CveGroup {
    id: GroupId, source_name, version, purl,
    cve_ids: Vec<String>, osv_ids: Vec<String>,   // sorted, deduped
    fixed_version: Option<String>,                // earliest across matches
    applicable_count: u32,
    max_severity: Severity, max_cvss: f32, max_epss: f32, kev_count: u32,
    summary: String, status: CveStatus,
    scanned_at: String,                           // RFC3339 UTC ms
    verdicts: Vec<CveVerdict>,                    // oldest first
}
pub struct CveVerdict { status, rationale, decided_by, decided_at: String }
pub struct CveDetail { osv_id, source /* ecosystem */, cve_aliases, cvss_vector,
    cvss_score, epss_score, epss_percentile, kev, fixed_version,
    applicability, branch_fix, summary, refs: Vec<CveRef> }
pub struct Exposure { id, source_name, version, release: Option<u32>, purl,
    osv_id, cve_aliases, severity, ..., detected_at, rebuild_proposed_at }
pub struct CveMatch { osv_id, cve_aliases, fixed: Option<String>, cvss: f32,
    summary: Option<String>, applicability: Applicability }
pub struct LineSpec { source_name, line_src, set_by, set_at }
pub struct PkgAlias { source_name, alias, set_by, set_at }
pub struct GroupId;                                  // ULID newtype

pub enum Severity { Unknown, Low, Medium, High, Critical }   // Ord; from_score()
pub enum Applicability { AlreadyFixedOnBranch, Applicable, HigherBranchOnly }
pub enum CveStatus {
    Clean,           // no hits; sentinel row
    FixedOnBranch,   // every hit AlreadyFixedOnBranch, no KEV; auto-cleared
    NeedsReview,     // live hits, no verdict yet
    AcceptedRisk,    // human accepted; rationale required
    Waived,          // inapplicable; rationale required
    Rejected,        // blocks promotion
}
pub enum PromotionBlocked {
    NeedsReview { group_id, cve_count: usize, max_severity: Severity },
    Rejected    { group_id, rationale: String },
    NoScan,      // never scanned; blocks
    JournalUnreadable { message: String },   // DB error; blocks, names the cause
}
pub enum Error { Sqlite, Json, GroupNotFound, RationaleRequired, InvalidDecision,
    RejectedPermanent, NothingToDecide, InvalidLineSpec, InvalidAlias, SchemaTooNew }
```

Not implemented: a typed write API for `cve_exposures` (cve-watcher writes
the table directly); `CveGroup` timestamps are strings, not `DateTime<Utc>`.

## CVE group lifecycle

```
scan() hits OSV index
    |
    +-- no hits --> Clean sentinel row; scan returns group = None; gate passes
    |
    +-- hits, none live, no KEV --> FixedOnBranch; gate passes
    |
    +-- live hit or any KEV --> NeedsReview; gate blocks
                     |
                     v
                 cve-mcp presents group to reviewer
                     |
                     +-- AcceptedRisk (rationale) --> gate passes
                     +-- Waived (rationale)       --> gate passes
                     +-- Rejected (rationale)     --> gate blocks
                     |
                     v
                 re-scan on next build of a new upstream version
                 produces a fresh group; old group is retained
```

A re-scan of the same (name, version) updates the existing row. `Rejected`
is permanent: a re-scan keeps it whatever it finds, even no hits at all.
`AcceptedRisk`/`Waived` stick unless an OSV id not in the previous scan
appears; everything else is recomputed, so a
`FixedOnBranch` group reopens to `NeedsReview` when a live CVE shows up and
a `NeedsReview` group collapses to `FixedOnBranch` when its live set empties.

When a new upstream version of a package is built, `scan()` creates a new
group for the new version. Old groups from previous versions are retained in
the journal for audit but do not affect the gate on the new version. A new
version may re-hit the same CVEs if they are not fixed, requiring a new verdict.

## Persistence

`data/cve/journal.sqlite` -- SQLite WAL, schema versioned via the
`schema_version` table, migrations embedded from `migrations/0001..0006`. A journal whose `schema_version` is newer than the binary's
`SCHEMA_VERSION` is refused at open (`SchemaTooNew`), so a rollback fails
loudly instead of writing against unknown tables.

```sql
CREATE TABLE cve_groups (
    id               TEXT PRIMARY KEY,  -- ULID
    source_name      TEXT NOT NULL,
    version          TEXT NOT NULL,
    purl             TEXT NOT NULL,
    cve_ids          TEXT NOT NULL,     -- JSON array of CVE-YYYY-NNNN strings
    osv_ids          TEXT NOT NULL,     -- JSON array of OSV record ids
    fixed_version    TEXT,
    max_severity     TEXT NOT NULL,     -- Severity variant name
    max_cvss         REAL NOT NULL,
    max_epss         REAL NOT NULL DEFAULT 0,
    kev_count        INTEGER NOT NULL DEFAULT 0,
    summary          TEXT NOT NULL,
    status           TEXT NOT NULL,     -- CveStatus variant name
    scanned_at       TEXT NOT NULL,
    applicable_count INTEGER NOT NULL DEFAULT 0,
    UNIQUE (source_name, version)
);

CREATE TABLE cve_verdicts (
    id          TEXT PRIMARY KEY,       -- ULID
    group_id    TEXT NOT NULL REFERENCES cve_groups(id),
    status      TEXT NOT NULL,
    rationale   TEXT NOT NULL,
    decided_by  TEXT NOT NULL,
    decided_at  TEXT NOT NULL
);

CREATE TABLE cve_exposures (
    id TEXT PRIMARY KEY, source_name, version, purl, osv_id, cve_aliases,
    severity, cvss_vector, cvss_score, epss_score, epss_percentile,
    kev INTEGER NOT NULL DEFAULT 0, fixed_version, "references",
    detected_at, rebuild_proposed_at, "release" INTEGER,
    UNIQUE (source_name, version, osv_id)
);

CREATE TABLE cve_line_specs  (source_name PRIMARY KEY, line_src, set_by, set_at);
CREATE TABLE cve_pkg_aliases (source_name, alias, set_by, set_at,
                              PRIMARY KEY (source_name, alias));
CREATE TABLE cve_bump_requests (source_name, version, last_request_at,
                                PRIMARY KEY (source_name, version));
                                -- cve-watcher's request log
```

A clean scan writes a sentinel `cve_groups` row with status `Clean`, so the
gate can tell clean-scanned (pass) from never-scanned (`NoScan`, block).
`cve_verdicts` uses a ULID surrogate key: two verdicts in the same
millisecond must not collide.

`cve_exposures` is written by `cve-watcher` (promoted packages gaining new
CVEs post-promotion) and read here via `list_exposures`. `cve_groups` and
`cve_verdicts` are written by `autobuilder-cve` (`scan`, `decide`), called
from `autobuilder-core`, `cve-mcp` and `cve-watcher`.

## Version comparison

The comparator is `version_line::compare`; there is no semver step:

- An RPM-style epoch prefix (`N:`) is stripped.
- The string is split on `.`, `-` and `_`, and each part again at every
  digit/letter boundary (`10.3p1` -> `10 . 3 . p . 1`).
- Components compare numerically when both are numeric, lexically when
  both are text, and numeric outranks text. The shorter side is padded with
  numeric zero.
- A release suffix is **not** stripped -- it is tokenized like any other
  component, so `1.5.2` ranks below `1.5.2-1.fc43` and the CVE stays
  flagged. Stripping it would rank the two equal and silently clear the
  CVE, which is the wrong direction (see below).

`version-line` ranks a trailing *text* component below the numeric it
follows, so that a pre-release sorts before its release: `2.6.1-rc1` is
below `2.6.1`. Distro trackers reuse the same shape for a rebuild of an
upstream version we ship verbatim -- `2.0.21-stable`, `1.5.2-r2`, `1.4-p6`
-- where the meaning is the opposite: the fix exists only in the rebuild,
and we do not have it. `autobuilder-cve` therefore wraps the comparator
(`version::fix_is_ahead`, used by both range matching and `applicability`):
a `fixed` value that is exactly our version plus a suffix counts as a fix we
are missing, unless the suffix is a recognized pre-release marker (`rc`,
`alpha`, `beta`, `pre`, `dev`, `snapshot`).

False positives (our version is affected by the comparison but the distro
advisory was for a backported build with the same upstream version) are
acceptable -- they surface as `NeedsReview` groups and the human marks them
`Waived`. False negatives (a real CVE missed entirely) are not acceptable.
Every rule above resolves ambiguity in that direction.

## Key invariants

- **Scan before promotion.** `promotion_gate()` returns `NoScan` for a
  package that was never scanned, and `NoScan` blocks. Enforced by
  designer for a version change only; a same-version rebuild promotes
  whatever its group says.
- **One group per (name, version).** Enforced by `UNIQUE (source_name,
  version)`; a re-scan updates the same row. An `AcceptedRisk`/`Waived`
  verdict survives a re-scan unless a new OSV id appeared, in which case the
  status resets to the scanner's status (`NeedsReview` or `FixedOnBranch`);
  `Rejected` survives every re-scan. The verdict history is retained.
- **KEV is never branch-suppressed.** A group with any KEV CVE cannot
  auto-clear to `FixedOnBranch`.
- **Rationale required for every decision.** `decide()` rejects an empty
  or whitespace-only rationale; only `AcceptedRisk`, `Waived` and `Rejected`
  are valid decisions; `Clean` groups cannot be decided on.
- **Rejected cannot be re-decided.** `decide()` on a `Rejected` group
  returns `RejectedPermanent`, and `scan()` never moves a group off
  `Rejected` (the read and the write share one immediate transaction, so a
  concurrent `decide` cannot be overwritten). Only a new upstream version,
  which gets a new group, escapes it.
- **An unparseable stored status blocks.** A corrupt status string is read
  as `NeedsReview`, never as a passing state.
- **Read-only access to the OSV index.** `scan()` never writes `osv_vuln`,
  `cve_epss` or `cve_kev`; those are owned by `cve-watcher`.

## Test requirements

- **Unit:** version comparison for semver, date-stamped, and RPM-EVR inputs;
  range boundary conditions (`introduced` only, `fixed` only, both, open
  ranges); rebuild-suffix vs pre-release fixes.
- **Integration:** synthetic OSV index; scan, verify group CVE lists and
  severity; verify gate predicate for every status path; branch tiering,
  authoritative preference, line specs and aliases.
- **Edge cases:** package with no entry in index (Clean); package with
  multiple OSV records; re-scan with added CVE resets status to NeedsReview.

## Acceptance criteria for MVP

- [x] `scan()` correctly identifies CVE hits against the synthetic index for
      all range boundary cases.
- [x] One group per (name, version) enforced; re-scan with new CVEs resets
      an `AcceptedRisk`/`Waived` status.
- [x] `promotion_gate()` returns the right result for each `CveStatus`.
- [x] Rationale enforcement: `AcceptedRisk` / `Waived` without rationale
      returns an error.
- [x] `Rejected` is permanent for the same (name, version): `decide()`
      refuses to lift it and a re-scan keeps it.
- [x] Coverage >=90% (measured 2026-09-24: lines 96.4%, regions 91.1%,
      functions 95.5%; 22 unit + 36 integration tests).
- [x] `promotion_gate()` called before promotion -- by designer, for a
      version change (2026-10-01).
- [ ] The NeedsReview backlog (75 groups on 2026-10-01) triaged, so a bump
      to an already-flagged version is not a surprise refusal.
- [ ] proptest on the version comparator; mutation pass.

## Out of scope

- CPE matching. The OSV index is the only data source.
- OVAL parsing. No OVAL dependency.
- Fetching the OSV index. That is `cve-watcher`'s job.
- LLM review. That is `cve-mcp`'s job.
- Publishing Ur Project security advisories. That is `cve-watcher`'s job.

## References

- OSV schema: https://ossf.github.io/osv-schema/
- OSV GCS dumps: `gs://osv-vulnerabilities/<ecosystem>/all.zip`
- PURL spec: https://github.com/package-url/purl-spec
- Analogous component: [`autobuilder-license.md`](autobuilder-license.md)
- Watcher + feed: [`cve-watcher.md`](cve-watcher.md)
- Review surface: [`cve-mcp.md`](cve-mcp.md)
