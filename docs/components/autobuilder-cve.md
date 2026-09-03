# autobuilder-cve

**Layer:** Autobuilder
**Sizing:** S (~3 weeks)
**Status:** Not started

## Purpose

Build-time CVE scan gate. Queries a local OSV advisory index (populated by
`cve-watcher`) for every package name + upstream version that passes through
`autobuilder-core`, groups CVE hits into review units (one unit per package
per upstream version), persists the scan result and verdict in SQLite, and
exposes a gate predicate used by the dispatcher before promotion into a
closure.

Analogous role to `autobuilder-license`: a deterministic, fast scan that
produces a `NeedsReview` signal and blocks promotion until a human (via
`cve-mcp`) settles every open group.

## Position in architecture

- **Depends on:** the local OSV index on disk (populated by `cve-watcher`);
  rusqlite; no internal crate dependencies.
- **Depended on by:** autobuilder-core (calls `scan` at post-build time);
  cve-mcp (reads and writes the verdict journal); cve-watcher (shares the
  journal schema for exposure records).
- **Tier:** 0 -- no internal Rust crate dependencies.

## Matching strategy

The Ur Project ships upstream versions without backporting. If upstream openssl 3.0.7
is vulnerable, so is our build. The CVE match key is therefore
`(source_name, upstream_version)` -- the same tuple OSV and NVD file CVEs
against. No CPE. No distro-specific EVR comparison. No OVAL.

The local index is a SQLite file populated by `cve-watcher` from the OSV GCS
dump (`gs://osv-vulnerabilities/<ecosystem>/all.zip`, refreshed weekly). The
index schema is:

```sql
CREATE TABLE osv_vuln (
    osv_id      TEXT NOT NULL,          -- OSV record id (may alias a CVE)
    cve_aliases TEXT,                   -- comma-separated CVE-YYYY-NNNN
    pkg_name    TEXT NOT NULL,          -- affected[].package.name
    introduced  TEXT,                   -- range start (upstream version)
    fixed       TEXT,                   -- range end; NULL means open
    severity    TEXT,                   -- highest CVSS vector string (v4 > v3 > v2)
    cvss_score  REAL,                   -- numeric score from that vector (0.0-10.0)
    summary     TEXT,                   -- OSV record summary
    references  TEXT,                   -- JSON array of {type, url} from OSV references[]
    PRIMARY KEY (osv_id, pkg_name)
);
CREATE INDEX osv_vuln_pkg ON osv_vuln(pkg_name);
```

At scan time, `autobuilder-cve` queries by `pkg_name = recipe.name` and then
applies version comparison (semver-first; fall back to version-number
comparison for non-semver upstreams) to determine whether
`introduced <= recipe.version < fixed`. All matching records are grouped into
one `CveGroup` per `(source_name, upstream_version)` -- the Arch Linux AVG
model. The group is the unit of human review, not the individual CVE.

## Public API surface (planned)

```rust
/// Scan a package against the local OSV index.
/// `source_name` is the upstream project name (must match OSV `pkg_name`).
/// `version` is the upstream version string (no RPM epoch/release suffix).
pub fn scan(
    db: &Connection,
    source_name: &str,
    version: &str,
    purl: &str,          // pkg:rpm/ur/<name>@<version>-<release>
) -> Result<CveScanResult, Error>;

pub struct CveScanResult {
    pub source_name: String,
    pub version: String,
    pub purl: String,
    pub group: Option<CveGroup>,   // None = clean (no CVE hits)
    pub scan_id: Ulid,
}

pub struct CveGroup {
    pub id: Ulid,
    pub source_name: String,
    pub version: String,
    pub purl: String,
    pub cve_ids: Vec<String>,        // all CVE aliases from matching OSV records
    pub osv_ids: Vec<String>,        // OSV record ids
    pub fixed_version: Option<String>, // earliest fixed version across all matching records
    pub max_severity: Severity,      // derived from highest CVSS version present (v4 > v3 > v2)
    pub max_cvss: f32,               // 0.0-10.0 from that version
    pub max_epss: f32,               // highest EPSS score across CVEs in group (0.0-1.0)
    pub kev_count: u32,              // number of CVEs in this group that appear in CISA KEV
    pub summary: String,             // concatenated OSV summaries
    pub status: CveStatus,
    pub verdicts: Vec<CveVerdict>,   // full history, most recent last
}

pub enum Severity { Unknown, Low, Medium, High, Critical }

pub enum CveStatus {
    Clean,           // no hits
    NeedsReview,     // hits, no verdict yet
    AcceptedRisk,    // human accepted; rationale required
    Waived,          // inapplicable (false positive, not reachable); rationale required
    Rejected,        // blocks promotion
}

pub struct CveVerdict {
    pub status: CveStatus,
    pub rationale: String,
    pub decided_by: String,   // PASETO token sub
    pub decided_at: DateTime<Utc>,
}

/// Gate predicate used by dispatcher before closure promotion.
/// Returns Ok(()) if the package may be promoted, Err with reason otherwise.
pub fn promotion_gate(db: &Connection, source_name: &str, version: &str)
    -> Result<(), PromotionBlocked>;

pub enum PromotionBlocked {
    NeedsReview { group_id: Ulid, cve_count: usize, max_severity: Severity },
    Rejected    { group_id: Ulid, rationale: String },
    NoScan,     // package has never been scanned; treat as NeedsReview
}
```

## CVE group lifecycle

```
scan() hits OSV index
    |
    +-- no hits --> CveStatus::Clean (no group row; gate passes)
    |
    +-- hits --> group row inserted with status NeedsReview
                     |
                     v
                 cve-mcp presents group to reviewer
                     |
                     +-- AcceptedRisk (rationale) --> gate passes
                     +-- Waived (rationale)       --> gate passes
                     +-- Rejected (rationale)     --> gate blocks forever
                     |
                     v
                 re-scan on next build of a new upstream version
                 produces a fresh group; old group is superseded
```

When a new upstream version of a package is built, `scan()` creates a new
group for the new version. Old groups from previous versions are retained in
the journal for audit but do not affect the gate on the new version. A new
version may re-hit the same CVEs if they are not fixed, requiring a new verdict.

## Persistence

`data/cve/journal.sqlite` -- SQLite WAL, schema versioned via migration table.

```sql
CREATE TABLE cve_groups (
    id            TEXT PRIMARY KEY,  -- ULID
    source_name   TEXT NOT NULL,
    version       TEXT NOT NULL,
    purl          TEXT NOT NULL,
    cve_ids       TEXT NOT NULL,     -- JSON array of CVE-YYYY-NNNN strings
    osv_ids       TEXT NOT NULL,     -- JSON array of OSV record ids
    fixed_version TEXT,              -- earliest fixed version across all matching records
    max_severity  TEXT NOT NULL,     -- Severity enum (Unknown/Low/Medium/High/Critical)
    max_cvss      REAL NOT NULL,     -- numeric score from highest CVSS version present
    max_epss      REAL NOT NULL DEFAULT 0, -- highest EPSS probability across CVEs in group
    kev_count     INTEGER NOT NULL DEFAULT 0, -- count of CVEs in CISA KEV
    summary       TEXT NOT NULL,
    status        TEXT NOT NULL,     -- CveStatus variant name
    scanned_at    TEXT NOT NULL,     -- ISO-8601
    UNIQUE (source_name, version)    -- one group per (name, version)
);

CREATE TABLE cve_verdicts (
    group_id    TEXT NOT NULL REFERENCES cve_groups(id),
    status      TEXT NOT NULL,
    rationale   TEXT NOT NULL,
    decided_by  TEXT NOT NULL,
    decided_at  TEXT NOT NULL,
    PRIMARY KEY (group_id, decided_at)
);

CREATE TABLE cve_exposures (
    id                  TEXT PRIMARY KEY,  -- ULID
    source_name         TEXT NOT NULL,
    version             TEXT NOT NULL,
    purl                TEXT NOT NULL,
    osv_id              TEXT NOT NULL,
    cve_aliases         TEXT NOT NULL,
    severity            TEXT NOT NULL,
    cvss_vector         TEXT,
    cvss_score          REAL,
    epss_score          REAL,             -- at time of detection
    epss_percentile     REAL,
    kev                 INTEGER NOT NULL DEFAULT 0,  -- 1 if in CISA KEV
    fixed_version       TEXT,             -- from osv_vuln.fixed
    references          TEXT,             -- JSON [{type, url}]
    detected_at         TEXT NOT NULL,
    rebuild_proposed_at TEXT,             -- set when cve-watcher submits a rebuild
    UNIQUE (source_name, version, osv_id)
);
```

`cve_exposures` is written by `cve-watcher` (promoted packages gaining new
CVEs post-promotion). `cve_groups` and `cve_verdicts` are written by
`autobuilder-cve` and `cve-mcp`.

## Version comparison

Version comparison uses the following precedence:
1. If both strings parse as semver: semver ordering.
2. Otherwise: split on `.`, `-` and `_`; compare components numerically
   where possible, lexicographically otherwise. An RPM-style epoch prefix
   (`N:`) is stripped. A release suffix is **not** stripped -- it is
   tokenized like any other component, so `1.5.2` ranks below `1.5.2-1.fc43`
   and the CVE stays flagged. Stripping it would rank the two equal and
   silently clear the CVE, which is the wrong direction (see below).

`version-line` ranks a trailing *text* component below the numeric it
follows, so that a pre-release sorts before its release: `2.6.1-rc1` is
below `2.6.1`. Distro trackers reuse the same shape for a rebuild of an
upstream version we ship verbatim -- `2.0.21-stable`, `1.5.2-r2`, `1.4-p6`
-- where the meaning is the opposite: the fix exists only in the rebuild,
and we do not have it. `autobuilder-cve` therefore wraps the comparator
(`version::fix_is_ahead`): a `fixed` value that is exactly our version plus
a suffix counts as a fix we are missing, unless the suffix is a recognized
pre-release marker (`rc`, `alpha`, `beta`, `pre`, `dev`, `snapshot`).

False positives (our version is affected by semver comparison but the distro
advisory was for a backported build with the same upstream version) are
acceptable -- they surface as `NeedsReview` groups and the human marks them
`Waived`. False negatives (a real CVE missed entirely) are not acceptable.
Every rule above resolves ambiguity in that direction.

## Key invariants

- **Scan before promotion.** The dispatcher calls `promotion_gate()` for
  every package entering a closure. A `NoScan` result is treated as
  `NeedsReview` and blocks promotion until a scan runs.
- **One group per (name, version).** A re-scan of the same (name, version)
  refreshes the CVE list but preserves any existing verdict. If a verdict
  exists and no new CVE IDs appeared since it was issued, the gate uses the
  existing verdict. If new CVE IDs appeared, the status resets to
  `NeedsReview` regardless of the prior verdict.
- **Rationale required for AcceptedRisk and Waived.** Empty rationale is a
  validation error at the MCP/API layer.
- **Rejected is permanent.** A `Rejected` group blocks the current version
  forever. Building a patched upstream version starts a fresh group.
- **Read-only access to OSV index.** The scan function never writes to the
  OSV index; that file is owned by `cve-watcher`.

## Test requirements

- **Unit:** version comparison for semver, date-stamped, and RPM-EVR inputs;
  range boundary conditions (`introduced` only, `fixed` only, both, open
  ranges).
- **Integration:** synthetic OSV index with 10 packages; scan each, verify
  group CVE lists and severity; verify gate predicate for all four status
  paths.
- **Edge cases:** package with no entry in index (Clean); package with
  multiple OSV records; re-scan with added CVE resets status to NeedsReview.

## Acceptance criteria for MVP

- [ ] `scan()` correctly identifies CVE hits against the synthetic index for
      all range boundary cases.
- [ ] One group per (name, version) enforced; re-scan with new CVEs resets
      status.
- [ ] `promotion_gate()` returns the right result for each `CveStatus`.
- [ ] Rationale enforcement: `AcceptedRisk` / `Waived` without rationale
      returns an error.
- [ ] `Rejected` is permanent for the same (name, version).
- [ ] Coverage >=90%.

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
