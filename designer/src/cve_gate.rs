//! CVE promotion gate: a candidate that changes a package's version must
//! land on a CVE group that is clean or settled by review.
//!
//! The build worker scans every build into the journal cve-watcher owns;
//! designer only reads it. A same-version rebuild is not gated: that
//! version already ships, and cve-watcher tracks its exposures, so
//! refusing the rebuild would freeze ABI and epoch waves without removing
//! anything. See docs/components/autobuilder-cve.md.

use std::path::{Path, PathBuf};

use autobuilder_cve::PromotionBlocked;
use rusqlite::{Connection, OpenFlags};

use crate::error::Error;

/// `<data-root>/cve/journal.sqlite` when it exists, for binaries only:
/// library code resolving the real data root makes tests read it. Keyed
/// on the file because designer never creates it -- cve-watcher does.
pub fn resolve_journal_at_edge() -> Option<PathBuf> {
    let path = deploy_env::Layout::system().component("cve").join("journal.sqlite");
    path.is_file().then_some(path)
}

/// Refuse `name` at `candidate_version` unless the version is unchanged
/// from `promoted_version` or its CVE group passes.
pub fn refuse_on_cve_group(
    journal: Option<&Path>,
    name: &str,
    candidate_version: &str,
    promoted_version: Option<&str>,
) -> Result<(), Error> {
    let Some(journal) = journal else {
        return Ok(());
    };
    if promoted_version == Some(candidate_version) {
        return Ok(());
    }
    let blocked = match open_read_only(journal) {
        Ok(conn) => autobuilder_cve::promotion_gate(&conn, name, candidate_version),
        Err(e) => Err(PromotionBlocked::JournalUnreadable { message: e.to_string() }),
    };
    let Err(blocked) = blocked else {
        return Ok(());
    };
    let was = promoted_version.map_or("a first version".to_string(), |v| format!("a change from {v}"));
    Err(Error::Refused {
        gate: "cve_groups",
        reason: match blocked {
            PromotionBlocked::NoIdentity { group_id, coverage } => format!(
                "promote: '{name}' {candidate_version} ({was}) has no decided CVE identity \
                 (coverage {}). Confirm one of its candidates, or mark it first party if it is \
                 ours, on its CVE group page (#/cve/groups/{group_id}) before this candidate \
                 can be approved.",
                coverage.as_str()
            ),
            PromotionBlocked::NoScan => format!(
                "promote: no CVE scan recorded for '{name}' {candidate_version} ({was}). \
                 The build worker scans every build once cve-watcher has created the \
                 journal; a missing row means this build predates it. Rebuild to scan."
            ),
            PromotionBlocked::NeedsReview { group_id, cve_count, max_severity } => format!(
                "promote: '{name}' {candidate_version} ({was}) has {cve_count} unreviewed \
                 CVE(s), max severity {}. Decide each of them in CVE group {group_id} \
                 before this candidate can be approved.",
                max_severity.as_str()
            ),
            PromotionBlocked::Rejected { group_id, rationale } => format!(
                "promote: '{name}' {candidate_version} was REJECTED for CVEs (group \
                 {group_id}): {rationale}. Undo the rejection in the CVE review, or \
                 build a version without it."
            ),
            PromotionBlocked::JournalUnreadable { message } => format!(
                "promote: the CVE journal could not be read ({message}); refusing to \
                 promote '{name}' {candidate_version} without a verdict (fail closed)."
            ),
        },
    })
}

/// Read-only: the journal's migrations belong to cve-watcher, and a
/// designer that migrated it ahead of a deploy would strand the watcher.
fn open_read_only(path: &Path) -> rusqlite::Result<Connection> {
    let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    conn.busy_timeout(std::time::Duration::from_secs(5))?;
    Ok(conn)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn journal_with(status: Option<&str>) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("journal.sqlite");
        let conn = autobuilder_cve::open_or_init(&path).unwrap();
        if let Some(status) = status {
            conn.execute(
                "INSERT INTO cve_groups (id, source_name, version, purl, cve_ids, osv_ids,
                     max_severity, max_cvss, summary, status, scanned_at)
                 VALUES ('01J0000000000000000000000G', 'curl', '8.2', 'pkg:generic/curl@8.2',
                     '[\"CVE-1\"]', '[\"OSV-1\"]', 'High', 7.5, '', ?1,
                     '2026-01-01T00:00:00.000Z')",
                [status],
            )
            .unwrap();
        }
        (dir, path)
    }

    fn reason(r: Result<(), Error>) -> String {
        match r {
            Err(Error::Refused { gate: "cve_groups", reason }) => reason,
            other => panic!("expected a cve_groups refusal, got {other:?}"),
        }
    }

    #[test]
    fn no_journal_is_inert() {
        assert!(refuse_on_cve_group(None, "curl", "8.2", Some("8.1")).is_ok());
    }

    #[test]
    fn same_version_rebuild_passes_even_when_unreviewed() {
        let (_d, j) = journal_with(Some("NeedsReview"));
        assert!(refuse_on_cve_group(Some(&j), "curl", "8.2", Some("8.2")).is_ok());
    }

    #[test]
    fn version_change_needs_a_passing_group() {
        let (_d, j) = journal_with(Some("NeedsReview"));
        let r = reason(refuse_on_cve_group(Some(&j), "curl", "8.2", Some("8.1")));
        assert!(r.contains("1 unreviewed") && r.contains("a change from 8.1"), "{r}");
        let r = reason(refuse_on_cve_group(Some(&j), "curl", "8.2", None));
        assert!(r.contains("a first version"), "{r}");

        for ok in ["Clean", "FixedOnBranch", "AcceptedRisk", "Waived"] {
            let (_d, j) = journal_with(Some(ok));
            assert!(refuse_on_cve_group(Some(&j), "curl", "8.2", Some("8.1")).is_ok(), "{ok}");
        }
    }

    #[test]
    fn rejected_and_unscanned_versions_are_refused() {
        let (_d, j) = journal_with(Some("Rejected"));
        assert!(reason(refuse_on_cve_group(Some(&j), "curl", "8.2", Some("8.1"))).contains("REJECTED"));
        let (_d, j) = journal_with(None);
        assert!(reason(refuse_on_cve_group(Some(&j), "curl", "8.2", Some("8.1"))).contains("no CVE scan"));
    }

    #[test]
    fn a_package_without_a_decided_identity_is_refused_with_its_group() {
        let (_d, j) = journal_with(Some("Clean"));
        let conn = autobuilder_cve::open_or_init(&j).unwrap();
        autobuilder_cve::set_matcher_v2(&conn, true, "test").unwrap();
        let r = reason(refuse_on_cve_group(Some(&j), "curl", "8.2", Some("8.1")));
        assert!(r.contains("no decided CVE identity (coverage Unmapped)"), "{r}");
        assert!(r.contains("#/cve/groups/01J0000000000000000000000G"), "{r}");
        autobuilder_cve::set_untracked(&conn, "curl", true, "first party", "sofar").unwrap();
        assert!(refuse_on_cve_group(Some(&j), "curl", "8.2", Some("8.1")).is_ok());
    }

    #[test]
    fn unreadable_journal_fails_closed_with_its_cause() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("journal.sqlite");
        let r = reason(refuse_on_cve_group(Some(&missing), "curl", "8.2", Some("8.1")));
        assert!(r.contains("could not be read"), "{r}");
        assert!(!missing.exists(), "the gate must never create the journal");
    }
}
