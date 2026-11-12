# autobuilder-cve

**Layer:** Autobuilder
**Status:** MVP (~80%), incomplete; `api_stable = false`. See [`STATUS.toml`](../../autobuilder-cve/STATUS.toml).
The promotion gate is live for version changes only (below); review of the
existing backlog and the open acceptance items are still to do.

## Purpose

Build-time CVE scan gate. Matches every package name + upstream version
that passes through `autobuilder-core` against the local vulnerability
index (populated by `cve-watcher`) through the package's curated
identities, tiers each match by how the sources' version statements
agree, groups the matches into review units (one unit per package per
upstream version), persists the scan result and verdict in SQLite, and
exposes a gate predicate that designer's promotion checks call for a
version change.

Sources, identities and tiers are specified in
[`../design/vulnerability-data.md`](../design/vulnerability-data.md).
**Redesign in progress:** the identity matcher is built and runs when the
journal's `cve_meta.matcher` is `v2`; until the cutover sets it, `scan`
runs the schema-6 matcher over the OSV-only `osv_vuln` index by package
name. Sections below mark what is not yet implemented.

Analogous role to `autobuilder-license`: a deterministic, fast scan that
produces a `NeedsReview` signal and blocks promotion until a human (via
`cve-mcp`) settles every open group.

This crate is a library only (no binary). It owns the whole
`data/cve/journal.sqlite` schema -- both the index tables `cve-watcher`
writes and the identity, verdict and recommendation tables written here
and through `cve-mcp`.

## Position in architecture

- **Depends on:** `version-line` (shared comparator, range match, and the
  Lua line/branch projection); externals rusqlite (bundled), ulid, serde,
  serde_json, thiserror.
- **Depended on by:**
  - `autobuilder-core` -- calls `open_or_init` + `scan` post-build
    (informational; the build worker passes the journal path only once
    `cve-watcher` has created it, and the reproducibility re-run does not
    scan).
  - `cve-mcp` (`cve-api`) -- reads groups, details, vulnerability records,
    exposures, line specs, identities and coverage; writes verdicts,
    recommendations, line specs, identities and the untracked flag.
  - `cve-watcher` -- shares the journal schema, writes the index tables,
    `derived`/`proposed` identities and `cve_exposures`, re-scans groups
    after an index refresh, detects exposures through `matches`.
  - `designer` -- calls `promotion_gate` from its promotion checks when the
    candidate's version differs from the one in the canonical tree (or the
    package is new), opening the journal read-only. A same-version rebuild
    is not gated: that version already ships and `cve-watcher` tracks its
    exposures, so refusing the rebuild would only freeze ABI and epoch
    waves. Inert until the journal exists, and per registry off when the
    primary repo has `watch_cve = false`.
- **Tier:** 1 -- depends on `version-line`.

## Matching strategy

The Ur Project ships upstream versions without backporting. If upstream
openssl 3.0.7 is vulnerable, so is our build. A match is therefore an
upstream-version statement about the upstream project, and every source in
the index states versions in upstream terms. No distro EVR, no OVAL.

A package is tied to vulnerability records only through its identities
(`cve_pkg_identity`): CPE `vendor:product`, CNA `vendor/product`, source
repository, or OSV `Ecosystem/name`. Package names are never compared with
record names. Only `confirmed` and `derived` identities match; a match
through a `derived` one carries `identity_confirmed = false`.

`matches(conn, source_name, version)`:

1. Look up the package's matching identities. None -> no matches, and the
   package's coverage is `unmapped` (or `untracked` when a curator said
   so).
2. Select the `vuln_evidence` rows for those identity keys, joined to
   `vuln`; drop `REJECTED` records.
3. Per (vulnerability, source), evaluate the source's rows against our
   version into one statement -- `Affected`, `Unaffected` or `Unknown` --
   with the per-source semantics of the design doc. Release-line
   applicability (the source's line projection, default `major.minor`, or
   a curated Lua snippet in `cve_line_specs`) runs here. In order
   (`evidence::evaluate`): an `unaffected` entry covering us wins if it
   starts on our line, and a broader one wins unless our line names a fix
   ahead of us (then we are affected); then a
   covering affected range, unless it is bounded above and a fix on our
   line (an exclusive affected end, or the start of an `unaffected`
   entry) is at or below us; then the entry's `defaultStatus`; then, if
   the source stated any bounds, we are outside them (`Unaffected`);
   otherwise `Unknown`. An open covering range is never line-suppressed.
   `defaultStatus` is read only from rows with version data; `affected`
   wins a disagreement. `tests/real_records.rs` pins these rules to
   CVE-2024-26581 (kernel), CVE-2023-38545 (curl) and CVE-2022-37434
   (zlib) as fetched.
4. Combine the statements of all sources into the tier: a `feed:` source
   decides alone; otherwise `Confirmed`, `Conflicting`, `NotAffected` or
   `Unversioned` per the design doc table.
5. Return every vulnerability that is not `NotAffected`, with its tier,
   its per-source statements, its fixed version on our line, and its
   enrichment (CVSS, EPSS, KEV).

All returned matches are grouped into one `CveGroup` per
`(source_name, upstream_version)` -- the Arch Linux AVG model. The group is
the unit of human review, not the individual CVE. The group carries the
count per tier and the package's coverage.

Until the cutover the schema-6 matcher runs instead: it queries
`osv_vuln` by `pkg_name IN (source_name, <aliases>)`, drops distro records
superseded by an authoritative-ecosystem record, and tiers each record as
`Applicable` / `AlreadyFixedOnBranch` / `HigherBranchOnly`.

## Public API surface

All operations are free functions over a `rusqlite::Connection`.

```rust
pub const SCHEMA_VERSION: i64;                       // 7
pub fn open_or_init(path: &Path) -> Result<Connection, Error>;
pub fn open_in_memory() -> Result<Connection, Error>;

/// `purl` is recorded as given (autobuilder-core passes
/// pkg:rpm/ur/<name>@<version>-<release>).
pub fn scan(conn: &Connection, source_name: &str, version: &str, purl: &str)
    -> Result<CveScanResult, Error>;
/// Replace the (package, version)'s local patch list with the CVE
/// ids `patch_files` name (file names; an id is a whole token, any case).
/// autobuilder-core calls it with the recipe's patch series just before
/// `scan`; the matcher reads the list on every scan of that version.
pub fn record_local_patches(conn, source_name: &str, version: &str, release: &str,
                            patch_files: &[&str]) -> Result<Vec<LocalPatch>, Error>;
pub fn local_patches_for(conn, source_name: &str, version: &str) -> Result<Vec<LocalPatch>, Error>;
pub fn vuln_ids_in_patch_name(file: &str) -> Vec<String>;
pub fn promotion_gate(conn: &Connection, source_name: &str, version: &str)
    -> Result<(), PromotionBlocked>;
/// The identity matcher, read-only: identities, per-source statements,
/// release-line applicability, tiers. `scan` runs it when
/// `matcher_v2(conn)`; cve-watcher's detection uses it after the cutover.
pub fn matches_v2(conn: &Connection, source_name: &str, version: &str)
    -> Result<MatchSet, Error>;
/// The schema-6 matcher over osv_vuln; removed with the cutover cleanup.
pub fn matches(conn: &Connection, source_name: &str, version: &str)
    -> Result<Vec<CveMatch>, Error>;
/// Pure evaluation (module `evidence`).
pub fn evaluate(version: &str, rows: &[&EvidenceRow], line_src: &str) -> Evaluated;
pub fn combine<'a>(statements: impl IntoIterator<Item = (&'a str, Statement)>) -> Tier;
/// A verdict on one vulnerability of a group: `vuln_id` must be one of
/// the group's blocking ids. Re-deciding replaces it; the group status is
/// derived again from every vulnerability's verdict.
pub fn decide(conn: &Connection, group_id: &GroupId, vuln_id: &str, status: CveStatus,
              rationale: &str, decided_by: &str) -> Result<CveGroup, Error>;
/// Undo the verdict on one vulnerability: it needs review again.
pub fn revoke_verdict(conn: &Connection, group_id: &GroupId, vuln_id: &str,
                      revoked_by: &str) -> Result<CveGroup, Error>;
/// The keys worth a curator's judgement for a package without a
/// confirmed identity: index keys whose product spells the package or a
/// repository name in `urls`, CPE products whose dictionary references name
/// a host or path in `urls` (one referenced by ten or more products names
/// none of them), and the package's derived and proposed rows;
/// each with record count, holders, filed opinions and the newest three
/// records carrying it (id, summary). Read-only.
pub fn identity_candidates(conn: &Connection, source_name: &str, urls: &[&str], limit: usize)
    -> Result<Vec<IdentityCandidate>, Error>;
/// File an advisory opinion on a key (or, with `key: None`, on the package:
/// `first_party`). Append-only; never changes an identity or the gate.
pub fn file_identity_opinion(conn: &Connection, opinion: &IdentityOpinionIn, filed_by: &str)
    -> Result<IdentityOpinion, Error>;
/// The newest opinion per key of a package.
pub fn identity_opinions_for(conn: &Connection, source_name: &str)
    -> Result<Vec<IdentityOpinion>, Error>;
/// Derived `osv` and `repo` rows -- exact by construction -- whose key no
/// other package holds; and their confirmation as one curator decision,
/// refused unless the set is still the `expect` rows the curator was shown.
pub fn exact_derived_identities(conn: &Connection) -> Result<Vec<PkgIdentity>, Error>;
pub fn confirm_exact_derived(conn: &Connection, expect: usize, note: &str, decided_by: &str)
    -> Result<Vec<PkgIdentity>, Error>;
/// Pending (`derived` or `proposed`, not `distro`) rows of packages the
/// gate would refuse, whose newest opinion is `same_project` at
/// `min_confidence` or above and whose key no other package holds; and
/// their confirmation, refused unless the set is still `expect` rows.
pub fn opinion_backed_identities(conn: &Connection, min_confidence: f64)
    -> Result<Vec<(PkgIdentity, IdentityOpinion)>, Error>;
pub fn confirm_opinion_backed(conn: &Connection, min_confidence: f64, expect: usize,
                              note: &str, decided_by: &str) -> Result<Vec<PkgIdentity>, Error>;
/// Every scanned package whose coverage is neither `mapped` nor
/// `untracked`, name order: its coverage, newest group (id, version),
/// count of `NeedsReview` groups, pending rows and newest opinions.
pub fn gate_queue(conn: &Connection) -> Result<Vec<GateQueueEntry>, Error>;
/// An advisory verdict suggestion; never changes status or the gate.
pub fn recommend(conn: &Connection, group_id: &GroupId, status: CveStatus,
                 rationale: &str, recommended_by: &str) -> Result<Recommendation, Error>;

pub fn get_group(conn, id: &GroupId) -> Result<Option<CveGroup>, Error>;
pub fn group_for(conn, source_name: &str, version: &str) -> Result<Option<CveGroup>, Error>;
pub fn list_groups(conn, filter: &GroupFilter, page: Page) -> Result<Vec<CveGroup>, Error>;
pub fn group_cve_details(conn, id: &GroupId) -> Result<Vec<CveDetail>, Error>;
pub fn get_vuln(conn, vuln_id: &str) -> Result<Option<VulnRecord>, Error>;
pub fn list_exposures(conn, filter: &ExposureFilter, page: Page) -> Result<Vec<Exposure>, Error>;

// Curation: per-source line projection, identities, coverage.
// Under the identity matcher, every write that changes what a package
// matches or its coverage -- a decision, (un)tracking, a new `derived`
// row -- re-scans the package's recorded groups in the same transaction,
// so a group's CVE list, status and coverage never lag a decision the
// gate already reads.
pub fn line_spec_for / set_line_spec / clear_line_spec / list_line_specs;
pub fn identities_for(conn, source_name: &str) -> Result<Vec<PkgIdentity>, Error>;
/// Data path (derivation, agents): Derived or Proposed only; refused on a
/// key that is Confirmed or Rejected for the package.
pub fn propose_identity(conn, source_name: &str, kind: IdKind, key: &str,
                        state: IdentityState, basis: &str, set_by: &str) -> Result<PkgIdentity, Error>;
/// Curator path: Confirm or Reject, creating the row when absent.
pub fn decide_identity(conn, source_name: &str, kind: IdKind, key: &str,
                       decision: IdentityDecision, note: &str, decided_by: &str) -> Result<PkgIdentity, Error>;
/// Keyset paging: rows strictly after `after`, (source_name, kind, key) order.
pub fn list_identities(conn, state: Option<IdentityState>, after: Option<&PkgIdentity>,
                       limit: usize) -> Result<Vec<PkgIdentity>, Error>;
/// The one normalizer every identity writer and evidence parser uses.
pub fn normalize_key(kind: IdKind, raw: &str) -> Option<String>;
pub fn cna_key(vendor: &str, product: &str) -> Option<String>;
pub fn coverage_for(conn, source_name: &str) -> Result<Coverage, Error>;
pub fn set_untracked(conn, source_name: &str, untracked: bool,
                     rationale: &str, set_by: &str) -> Result<(), Error>;
/// Rule `vuln_id` not affected for every version of the package, or with
/// `from_version` for that version and every newer one (the matcher drops
/// it there whatever the sources say), or revoke the ruling; both re-scan
/// the package's groups. A ruling needs a rationale; one per
/// (package, vulnerability), a new one replaces it.
pub fn rule_not_affected(conn, source_name: &str, vuln_id: &str,
                         from_version: Option<&str>,
                         rationale: &str, set_by: &str) -> Result<VulnRuling, Error>;
pub fn revoke_ruling(conn, source_name: &str, vuln_id: &str) -> Result<bool, Error>;
pub fn rulings_for(conn, source_name: &str) -> Result<Vec<VulnRuling>, Error>;
pub fn recommendations_for(conn, group_id: &GroupId) -> Result<Vec<Recommendation>, Error>;
/// Scanned packages with no matching identity and not untracked (the curation queue).
pub fn unmapped_packages(conn, after: Option<&str>, limit: usize) -> Result<Vec<String>, Error>;
/// Packages a vulnerability ties to through confirmed/derived identities.
pub fn vuln_packages(conn, vuln_id: &str) -> Result<Vec<PkgIdentity>, Error>;
/// One key: every package row holding it (any state) and the newest
/// `limit` records carrying it, each with its evidence under the key.
pub fn key_detail(conn, kind: IdKind, key: &str, limit: usize) -> Result<KeyDetail, Error>;
/// Latest verdicts on other versions of the package sharing ids with the group.
pub fn prior_rulings(conn, id: &GroupId) -> Result<Vec<PriorRuling>, Error>;
pub fn matcher_v2(conn) -> Result<bool, Error>;
pub fn set_matcher_v2(conn, on: bool, set_by: &str) -> Result<(), Error>;
/// What `matches` would return for each promoted version if this identity
/// were added as `derived`; read-only.
pub fn identity_preview(conn, source_name: &str, kind: IdKind, key: &str,
                        versions: &[&str]) -> Result<Vec<(String, MatchSet)>, Error>;
pub fn cpe_search(conn, query: &str, limit: usize) -> Result<Vec<CpeProduct>, Error>;

pub use version_line::{compare, in_range};

pub struct CveScanResult { source_name, version, purl,
    group: Option<CveGroup> /* None = clean */, scan_id: GroupId,
    coverage: Option<Coverage> /* None under the schema-6 matcher */ }

pub struct CveGroup {
    id: GroupId, source_name, version, purl,
    cve_ids: Vec<String>, osv_ids: Vec<String>,   // osv_ids: schema-6 rows only
    vuln_ids: Vec<String>,                        // canonical ids of the blocking matches
    fixed_version: Option<String>,                // highest fix among Confirmed matches
    applicable_count: u32,                        // blocking matches (schema-6 readers)
    confirmed_count: u32, conflicting_count: u32, unversioned_count: u32,
    coverage: Option<Coverage>,                   // None on a schema-6 row
    max_severity: Severity, max_cvss: f32, max_epss: f32, kev_count: u32,
    summary: String, status: CveStatus,
    scanned_at: String,                           // RFC3339 UTC ms
    verdicts: Vec<CveVerdict>,                    // group-wide, before per-vulnerability review
    vuln_verdicts: Vec<VulnVerdict>,              // per vulnerability, oldest first
    recommendations: Vec<Recommendation>,         // oldest first
}
pub struct VulnVerdict { vuln_id, status: VerdictStatus, rationale, decided_by, decided_at }
pub enum VerdictStatus { AcceptedRisk, Waived, Rejected, Revoked }   // Revoked: undone
pub struct MatchSet { coverage: Coverage, matches: Vec<VulnMatch>,
    ruled: Vec<RuledMatch> /* matched, but ruled not affected */,
    patched: Vec<PatchedMatch> /* matched, but fixed by a local patch */ }
pub struct PatchedMatch { vuln: VulnMatch, patch: LocalPatch }
pub struct LocalPatch { source_name, version, vuln_id /* as the file names it */,
    patch /* file name */, release /* the build that recorded it */, recorded_at }
pub struct RuledMatch { vuln: VulnMatch /* as the sources make it */, ruling: VulnRuling }
pub struct VulnRuling { source_name, vuln_id,
    from_version: Option<String> /* None: every version */, rationale, set_by, set_at,
    record_modified: Option<String> /* the record's modified date when newer */ }
pub struct VulnMatch { vuln_id, cve_ids, tier: Tier, fixed: Option<String>,
    statements: Vec<SourceStatement>, cvss: f32, kev: bool, summary: Option<String> }
// blocks(): Confirmed | Conflicting | (Unversioned && kev)
pub struct SourceStatement { source /* cve5 | cve5-adp:X | nvd | osv:X | feed:X */,
    statement: Statement, range: String /* human-readable */, fix: Option<String>,
    identities: Vec<IdentityRef> }        // identity_confirmed(): all Confirmed
pub struct IdentityRef { kind: IdKind, key, state: IdentityState }
pub struct EvidenceRow { source, kind: IdKind, key, status: Statement, start, start_incl,
    end, end_incl, default_status: Option<Statement> }
pub struct CveDetail { osv_id /* the vuln_id on a v2 group */, source, cve_aliases,
    cvss_vector, cvss_score, epss_score, epss_percentile, kev, fixed_version,
    applicability: Option<Applicability>, branch_fix,     // schema-6 groups
    tier: Option<Tier>, cvss_source, statements: Vec<SourceStatement>,  // v2 groups
    summary, refs: Vec<CveRef> }
// v2: every non-NotAffected match re-derived from the index, blocking first.
pub struct VulnRecord { vuln_id, aliases, state, tags, published, modified, summary,
    cvss_vector, cvss_score, cvss_source, nvd_status, refs,
    evidence: Vec<EvidenceRow> }
pub struct Exposure { id, source_name, version, release: Option<u32>, purl,
    osv_id, vuln_id: Option<String>, tier: Option<Tier> /* None on a schema-6 row */,
    cve_aliases, severity, ..., detected_at, rebuild_proposed_at }
pub struct CpeProduct { vendor, product, title: Option<String>, references: Vec<String> }
/// Every set field must hold. `tier`: one or more matches of that tier;
/// `applicable`: one or more blocking matches.
pub struct GroupFilter<'a> { status: Option<CveStatus>, source_name: Option<&'a str>,
    version: Option<&'a str>, min_severity: Option<Severity>, applicable: bool,
    kev: bool, tier: Option<Tier>, coverage: Option<Coverage> }
/// `unstamped`: no bump requested yet (`rebuild_proposed_at` NULL).
pub struct ExposureFilter<'a> { source_name: Option<&'a str>, tier: Option<Tier>,
    kev: bool, unstamped: bool }
/// Keyset paging, newest first: `after` is the id of the last row of the
/// previous page; an unknown id is `GroupNotFound` / `ExposureNotFound`.
pub struct Page<'a> { after: Option<&'a str>, limit: usize }
pub struct PkgIdentity { source_name, kind: IdKind, key, state: IdentityState,
    basis, set_by, set_at }
pub struct Recommendation { id, group_id, status, rationale, recommended_by, recommended_at }
pub struct PriorRuling { group_id, version, vuln_id, verdict: VulnVerdict }  // one per shared vulnerability
pub struct LineSpec { source_name, line_src, set_by, set_at }
pub struct GroupId;                                  // ULID newtype

pub enum Severity { Unknown, Low, Medium, High, Critical }   // Ord; from_score()
pub enum Statement { Affected, Unaffected, Unknown }
pub enum Tier { Confirmed, Conflicting, Unversioned, NotAffected }
pub enum IdKind { Cpe, Cna, Repo, Osv }
pub enum IdentityState { Confirmed, Derived, Proposed, Rejected }
pub enum Coverage { Mapped, Derived, Unmapped, Untracked }
pub enum CveStatus {
    Clean,           // no blocking matches; sentinel row
    NeedsReview,     // a blocking match, no verdict yet
    AcceptedRisk,    // human accepted; rationale required
    Waived,          // not applicable; rationale required
    Rejected,        // blocks promotion
}
pub enum PromotionBlocked {
    NoIdentity  { group_id, coverage: Coverage }, // neither mapped nor untracked; before the status
    NeedsReview { group_id, cve_count: usize, max_severity: Severity },
    Rejected    { group_id, rationale: String },
    NoScan,      // never scanned; blocks
    JournalUnreadable { message: String },   // DB error; blocks, names the cause
}
pub enum Error { Sqlite, Json, GroupNotFound, ExposureNotFound, RationaleRequired, InvalidDecision,
    NotInGroup { id, vuln_id }, NoVerdict { id, vuln_id }, NothingToDecide,
    InvalidLineSpec, InvalidIdentity,
    BasisRequired { what }, SchemaTooNew }
```

Removed with the redesign: `aliases_for` / `add_alias` / `remove_alias` /
`list_aliases` and `PkgAlias` (aliases are `osv` identities),
`ecosystem_is_authoritative`, `Applicability` and `applicability`
(release-line applicability is internal to statement evaluation), the
`FixedOnBranch` status. Not implemented: those removals (they wait for
the cleanup migration after the cutover).

Not implemented either: a typed write API for `cve_exposures` (cve-watcher
writes the table directly); `CveGroup` timestamps are strings, not
`DateTime<Utc>`.

## CVE group lifecycle

```
scan() matches through the package's identities
    |
    +-- no matches (or only NotAffected) --> Clean sentinel row; gate passes
    |       (coverage recorded: an unmapped package is Clean *and* unmapped)
    |
    +-- only Unversioned, none KEV --> Clean, unversioned_count > 0; gate passes
    |
    +-- any Confirmed, any Conflicting, or a KEV Unversioned --> NeedsReview; gate blocks
                     |
                     v
                 cve-mcp presents group (agents may attach recommendations)
                     |
                 a verdict per blocking vulnerability, each with a
                 rationale, each undoable; the group status follows:
                     +-- any vulnerability Rejected        --> Rejected; gate blocks
                     +-- any vulnerability without verdict --> NeedsReview; gate blocks
                     +-- any AcceptedRisk, the rest Waived --> AcceptedRisk; gate passes
                     +-- every vulnerability Waived        --> Waived; gate passes
                     |
                     v
                 re-scan on next build of a new upstream version
                 produces a fresh group; old group is retained
```

A verdict belongs to one vulnerability of one group: `(group, vuln_id)`,
the id canonical (CVE id, else the record's own id), so a change of
source for the same CVE keeps it. The group status is never decided
directly; every scan and every verdict derives it from the group's
blocking vulnerabilities and their current verdicts, by the diagram
above. A vulnerability that appears in a re-scan has no verdict, so the
group needs review again; one that leaves the blocking set (fixed, ruled
not affected, patched) no longer counts, its verdict kept in the history.
A group with no blocking vulnerability is `Clean`, whatever was decided
before. Every verdict can be undone (`revoke_verdict`), `Rejected`
included: the vulnerability needs review again and the history keeps
both rows.

A group verdict recorded before per-vulnerability review
(`cve_verdicts`) is history only. Migration `0012` carries the latest one
of each decided group to each of the group's blocking vulnerabilities; a
group in review keeps its old verdicts as history and gets none, since
which vulnerabilities they covered was not recorded.

`FixedOnBranch` is retired: with upstream-version sources, a fix on our
branch makes that source's statement `Unaffected` and the match does not
reach the group. Stored `FixedOnBranch` rows become `Clean` at the cutover
rescan.

When a new upstream version of a package is built, `scan()` creates a new
group for the new version. Old groups from previous versions are retained in
the journal for audit but do not affect the gate on the new version. A new
version may re-hit the same CVEs if they are not fixed, requiring a new verdict.

Under the schema-6 matcher `FixedOnBranch` is still produced and there
are no tiers or coverage.

## Persistence

`data/cve/journal.sqlite` -- SQLite WAL, schema versioned via the
`schema_version` table, migrations embedded from `migrations/0001..0007`.
A journal whose `schema_version` is newer than the binary's
`SCHEMA_VERSION` is refused at open (`SchemaTooNew`), so a rollback fails
loudly instead of writing against unknown tables.

Index tables (written by `cve-watcher`):

```sql
CREATE TABLE vuln (
    vuln_id      TEXT PRIMARY KEY,  -- CVE id, else the record's own id
    aliases      TEXT NOT NULL,     -- JSON array of other ids (GHSA, RUSTSEC, ...)
    state        TEXT NOT NULL,     -- PUBLISHED | REJECTED
    tags         TEXT,              -- JSON array, e.g. ["disputed"]
    published    TEXT,
    modified     TEXT,
    summary      TEXT,
    cvss_vector  TEXT,
    cvss_score   REAL,              -- NULL when not computable (v2/v4 only)
    cvss_source  TEXT,              -- source id the vector came from
    "references" TEXT,              -- JSON array of {type, url}
    nvd_status   TEXT               -- NVD vulnStatus; NULL when NVD has no record
);

-- One row per version statement. A source replaces all of a record's rows
-- whenever it re-delivers that record.
CREATE TABLE vuln_evidence (
    vuln_id        TEXT NOT NULL REFERENCES vuln(vuln_id),
    source         TEXT NOT NULL,   -- cve5 | cve5-adp:<shortName> | nvd | osv:<Eco> | feed:<name>
    id_kind        TEXT NOT NULL,   -- cpe | cna | repo | osv
    id_key         TEXT NOT NULL,   -- normalized
    status         TEXT NOT NULL,   -- affected | unaffected | unknown
    start          TEXT,            -- NULL = from origin
    start_incl     INTEGER NOT NULL DEFAULT 1,
    "end"          TEXT,            -- NULL = open
    end_incl       INTEGER NOT NULL DEFAULT 0,  -- 1 = last affected; 0 = fix
    default_status TEXT,            -- CVE 5 defaultStatus of the affected[] entry
    refreshed_at   TEXT NOT NULL
);
CREATE INDEX vuln_evidence_identity ON vuln_evidence(id_kind, id_key);
CREATE INDEX vuln_evidence_vuln     ON vuln_evidence(vuln_id, source);

CREATE TABLE cpe_dict (
    vendor TEXT NOT NULL, product TEXT NOT NULL, title TEXT,
    "references" TEXT,              -- JSON array of URLs
    PRIMARY KEY (vendor, product)
);

CREATE TABLE cve_source_state (
    source         TEXT PRIMARY KEY,  -- source id, plus "cpe-dict", "epss", "kev"
    cursor         TEXT,              -- cve5: "<day>/<HH>"; nvd: modified-feed sha256; osv/feed: ETag
    last_full_sync TEXT,
    last_success   TEXT,
    last_error     TEXT
);
```

`cve_epss`, `cve_kev` and `osv_refresh_log` are unchanged (`source` in the
log is the source id). An exact-version statement is
`start = end = <v>`, both inclusive.

Curation, review and scan tables:

```sql
CREATE TABLE cve_pkg_identity (
    source_name TEXT NOT NULL,
    id_kind     TEXT NOT NULL,      -- cpe | cna | repo | osv
    id_key      TEXT NOT NULL,
    state       TEXT NOT NULL,      -- confirmed | derived | proposed | rejected
    basis       TEXT NOT NULL,      -- derivation rule + facts, or the setter's note
    set_by      TEXT NOT NULL,
    set_at      TEXT NOT NULL,
    PRIMARY KEY (source_name, id_kind, id_key)
);
CREATE INDEX cve_pkg_identity_key ON cve_pkg_identity(id_kind, id_key);

CREATE TABLE cve_pkg_untracked (
    source_name TEXT PRIMARY KEY, rationale TEXT NOT NULL,
    set_by TEXT NOT NULL, set_at TEXT NOT NULL
);

CREATE TABLE cve_groups (
    id                TEXT PRIMARY KEY,  -- ULID
    source_name       TEXT NOT NULL,
    version           TEXT NOT NULL,
    purl              TEXT NOT NULL,
    cve_ids           TEXT NOT NULL,     -- JSON array of CVE-YYYY-NNNN strings
    vuln_ids          TEXT NOT NULL,     -- JSON array of canonical vuln ids
    fixed_version     TEXT,
    max_severity      TEXT NOT NULL,     -- Severity variant name
    max_cvss          REAL NOT NULL,
    max_epss          REAL NOT NULL DEFAULT 0,
    kev_count         INTEGER NOT NULL DEFAULT 0,
    confirmed_count   INTEGER NOT NULL DEFAULT 0,
    conflicting_count INTEGER NOT NULL DEFAULT 0,
    unversioned_count INTEGER NOT NULL DEFAULT 0,
    coverage          TEXT NOT NULL,     -- Coverage variant name
    summary           TEXT NOT NULL,
    status            TEXT NOT NULL,     -- CveStatus variant name
    scanned_at        TEXT NOT NULL,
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

-- Append-only; the newest row per (group_id, vuln_id) is its verdict,
-- none when that row is Revoked.
CREATE TABLE cve_vuln_verdicts (
    id          TEXT PRIMARY KEY,       -- ULID
    group_id    TEXT NOT NULL REFERENCES cve_groups(id),
    vuln_id     TEXT NOT NULL,          -- canonical id, one of the group's vuln_ids
    status      TEXT NOT NULL,          -- AcceptedRisk | Waived | Rejected | Revoked
    rationale   TEXT NOT NULL,          -- empty only on Revoked
    decided_by  TEXT NOT NULL,
    decided_at  TEXT NOT NULL
);

CREATE TABLE cve_recommendations (
    id             TEXT PRIMARY KEY,    -- ULID
    group_id       TEXT NOT NULL REFERENCES cve_groups(id),
    status         TEXT NOT NULL,       -- AcceptedRisk | Waived | Rejected
    rationale      TEXT NOT NULL,
    recommended_by TEXT NOT NULL,
    recommended_at TEXT NOT NULL
);

CREATE TABLE cve_identity_opinions (   -- migration 0008, append-only
    id          TEXT PRIMARY KEY,       -- ULID
    source_name TEXT NOT NULL,
    id_kind     TEXT,                   -- NULL with id_key: an opinion on the package
    id_key      TEXT,
    verdict     TEXT NOT NULL,          -- same_project | different | unsure | first_party
    confidence  REAL NOT NULL,          -- 0..1
    rationale   TEXT NOT NULL,
    model       TEXT NOT NULL,
    filed_by    TEXT NOT NULL,
    filed_at    TEXT NOT NULL
);
CREATE INDEX cve_identity_opinions_pkg ON cve_identity_opinions(source_name, id_kind, id_key);

CREATE TABLE cve_exposures (
    id TEXT PRIMARY KEY, source_name, version, purl, vuln_id, cve_ids,
    tier TEXT NOT NULL, severity, cvss_vector, cvss_score, epss_score,
    epss_percentile, kev INTEGER NOT NULL DEFAULT 0, fixed_version,
    "references", detected_at, rebuild_proposed_at, "release" INTEGER,
    UNIQUE (source_name, version, vuln_id)
);

CREATE TABLE cve_line_specs  (source_name PRIMARY KEY, line_src, set_by, set_at);
CREATE TABLE cve_bump_requests (source_name, version, last_request_at,
                                PRIMARY KEY (source_name, version));
                                -- cve-watcher's request log
```

Migration `0007` is additive: it creates the new tables and adds the new
`cve_groups` and `cve_exposures` columns (`vuln_ids` and the tier counts,
`coverage`; `vuln_id`, `tier`), NULL or zero until a v2 scan writes the
row. `osv_ids` and `osv_id` stay, and a v2 writer fills them with the
vulnerability ids too, so a binary built before the migration keeps
working against a migrated journal. It copies every
`cve_pkg_aliases` row to a `confirmed` `osv` identity for each kept
language ecosystem in which `osv_vuln` has rows under that name (an alias
that only ever matched distro data is dropped, and listed in the
migration's log line), and leaves `osv_vuln` in place. A later
migration drops `osv_vuln`, `cve_pkg_aliases`, `osv_ids` and `osv_id`
once the cutover in the design doc is complete.

```sql
CREATE TABLE cve_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL,
                       set_by TEXT NOT NULL, set_at TEXT NOT NULL);
```

`cve_meta` holds journal-wide switches. `matcher = v2` hands `scan()`,
`matches()` and the gate to the identity matcher; without it they run the
schema-6 matcher over `osv_vuln`. The cutover sets it explicitly (never a
migration), because the v2 matcher over an index that has not been
populated would report every package unmapped and open the gate.

A clean scan writes a sentinel `cve_groups` row with status `Clean`, so the
gate can tell clean-scanned (pass) from never-scanned (`NoScan`, block).
`cve_verdicts` and `cve_recommendations` use a ULID surrogate key: two
rows in the same millisecond must not collide.

`cve_exposures` is written by `cve-watcher` (promoted packages gaining new
matches post-promotion) and read here via `list_exposures`. `cve_groups`,
`cve_verdicts` and `cve_recommendations` are written by `autobuilder-cve`
(`scan`, `decide`, `revoke_verdict`, `recommend`), called from `autobuilder-core`,
`cve-api` and `cve-watcher`.

Migration `0007` is additive: `osv_vuln`, `cve_pkg_aliases`, `osv_ids`
and `osv_id` stay until the cleanup migration after the cutover. Not
deployed: the running journal is still schema version 6.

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
below `2.6.1`. A post-release suffix has the same shape --
`2.1.12-stable`, `1.5.2-r2`, `1.4-p6` -- with the opposite meaning: the
fix exists only in the suffixed release, and the bare version does not
have it. `autobuilder-cve` therefore wraps the comparator
(`version::fix_is_ahead`, used by both range matching and `applicability`):
a `fixed` value that is exactly our version plus a suffix counts as a fix we
are missing, unless the suffix is a recognized pre-release marker (`rc`,
`alpha`, `beta`, `pre`, `dev`, `snapshot`).

Within one source's statement, every rule above resolves an ambiguous
comparison towards Affected. Across sources, the design doc's principle
applies instead: wrong data is worse than missing data, and missing data
is always visible -- disagreement is `Conflicting`, absence of version data
is `Unversioned`, absence of an identity is `unmapped`, and none of them
reads as clean.

## Key invariants

- **Scan before promotion.** `promotion_gate()` returns `NoScan` for a
  package that was never scanned, and `NoScan` blocks. Enforced by
  designer for a version change only; a same-version rebuild promotes
  whatever its group says.
- **One group per (name, version).** Enforced by `UNIQUE (source_name,
  version)`; a re-scan updates the same row and derives the status again
  from the per-vulnerability verdicts. The verdict history is retained.
- **One verdict per vulnerability, never per group.** `decide()` takes a
  `vuln_id` from the group's blocking set and refuses any other
  (`NotInGroup`); nothing writes a group status but the derivation.
- **KEV always reaches review.** A KEV-listed match blocks in every tier
  but `NotAffected`, including `Unversioned`.
- **Coverage gates promotion.** Under the identity matcher,
  `promotion_gate()` returns `NoIdentity` for a scanned package whose
  coverage, read when the gate runs, is `derived` or `unmapped`, before the
  group's status is looked at; only `mapped` and `untracked` go on to it.
  Never-scanned is still `NoScan`. Same scope as the group check:
  a version change.
- **An opinion is not a decision.** `file_identity_opinion()` writes only
  `cve_identity_opinions`; no identity state, coverage or gate reads it.
- **Only identities match.** No query compares a package name with a
  record's name (`identity_candidates` does, to suggest keys, and matches
  nothing); a package without a `confirmed` or `derived` identity has
  no matches and is `unmapped`, never `Clean` without qualification.
- **A recommendation is not a verdict.** `recommend()` never changes a
  group's status, and `promotion_gate()` never reads recommendations.
- **Rationale required for every decision.** `decide()` rejects an empty
  or whitespace-only rationale; only `AcceptedRisk`, `Waived` and `Rejected`
  are valid decisions; `Clean` groups cannot be decided on.
- **Every verdict can be undone.** `revoke_verdict()` on a vulnerability
  with a current verdict appends a `Revoked` row (`NoVerdict` otherwise),
  `Rejected` included; a scan and a decision share one immediate
  transaction, so neither overwrites the other.
- **An unparseable stored status blocks.** A corrupt status string is read
  as `NeedsReview`, never as a passing state.
- **Read-only access to the index.** `scan()` never writes `vuln`,
  `vuln_evidence`, `cpe_dict`, `cve_epss` or `cve_kev`; those are owned by
  `cve-watcher`.

## Test requirements

- **Unit:** version comparison for semver, date-stamped, and RPM-EVR inputs;
  range boundary conditions (`introduced` only, `fixed` only, both, open
  ranges); rebuild-suffix vs pre-release fixes.
- **Integration:** synthetic OSV index; scan, verify group CVE lists and
  severity; verify gate predicate for every status path; branch tiering,
  authoritative preference, line specs and aliases.
- **Edge cases:** package with no entry in index (Clean); package with
  multiple OSV records; re-scan with added CVE resets status to NeedsReview.
- **Redesign:** each tier from synthetic multi-source evidence; a `feed:`
  statement overriding NVD; `derived` vs `confirmed` vs `proposed`
  identities; an unmapped package; `Unversioned` with and without KEV;
  canonical-id stickiness (`DEBIAN-CVE-X` verdict carried to `CVE-X`).

## Acceptance criteria for MVP

- [x] `scan()` correctly identifies CVE hits against the synthetic index for
      all range boundary cases.
- [x] One group per (name, version) enforced; re-scan with new CVEs resets
      an `AcceptedRisk`/`Waived` status.
- [x] `promotion_gate()` returns the right result for each `CveStatus`.
- [x] Rationale enforcement: `AcceptedRisk` / `Waived` without rationale
      returns an error.
- [ ] Per-vulnerability verdicts (migration `0012`): the status derived
      from them on every scan and decision, each verdict undoable,
      `Rejected` included.
- [x] Coverage >=90% (measured 2026-09-24: lines 96.4%, regions 91.1%,
      functions 95.5%; 22 unit + 36 integration tests).
- [x] `promotion_gate()` called before promotion -- by designer, for a
      version change (2026-10-01).
- [ ] The NeedsReview backlog (75 groups on 2026-10-01) triaged, so a bump
      to an already-flagged version is not a surprise refusal.
- [ ] proptest on the version comparator; mutation pass.

Redesign ([`vulnerability-data.md`](../design/vulnerability-data.md)):

- [ ] Migration `0007`; aliases carried over as `confirmed` `osv`
      identities.
- [ ] Statement evaluation for every NVD, CVE 5 and OSV range form, with
      release-line applicability; tier combination including the `feed:`
      override and REJECTED records.
- [ ] Gate and lifecycle on tiers; `FixedOnBranch` retired; canonical-id
      verdict stickiness across the cutover rescan.
- [ ] Identity, coverage, recommendation, `identity_preview` and
      `cpe_search` API.
- [ ] proptest: tier combination is order-independent over sources, and
      adding an `Unknown` statement never changes a tier other than
      `Unversioned`.

## Out of scope

- Distro trackers, OVAL, distro CSAF. See the design doc.
- Matching by package name.
- Fetching the index or deriving identities. That is `cve-watcher`'s job.
- LLM review. That is `cve-mcp`'s job.
- Publishing Ur Project security advisories. That is `cve-watcher`'s job.

## References

- Design: [`../design/vulnerability-data.md`](../design/vulnerability-data.md)
- CVE JSON 5 schema: https://github.com/CVEProject/cve-schema
- NVD CVE API / feed format: https://nvd.nist.gov/developers/vulnerabilities
- OSV schema: https://ossf.github.io/osv-schema/
- PURL spec: https://github.com/package-url/purl-spec
- Analogous component: [`autobuilder-license.md`](autobuilder-license.md)
- Watcher + feed: [`cve-watcher.md`](cve-watcher.md)
- Review surface: [`cve-mcp.md`](cve-mcp.md)
