//! Export of designer license-scan verdicts as a portable TOML
//! bundle.
//!
//! Unlike rule bundles, scan rows travel WITH their provenance: a
//! verdict is a fact about a specific source sha-set (who scanned
//! it, who resolved it, when), not local history to be re-earned.
//! The (recipe_name, source_sha256s) key is portable across nodes
//! by construction -- the same sha-set means the same bytes were
//! scanned -- and goes stale exactly when the sources change.
//!
//! `needs_review` rows are excluded by default: they carry no
//! decision worth preserving and regenerate on the importing
//! node's first dispatch of the recipe.
//!
//! Export-only for now; the import half lands with the cross-node
//! ingest path.

use serde::{Deserialize, Serialize};

use crate::error::Error;
use crate::journal::{Journal, now_rfc3339_public};
use crate::model::LicenseScanStatus;
use crate::rule_bundle::BundleMeta;

/// `[meta].format` tag every bundle carries. Distinct from the
/// rule-bundle tag so each importer recognizes its own files in
/// the shared exchange folder.
pub const FORMAT_TAG: &str = "designer-license-scan-bundle";
/// Current bundle schema version.
pub const FORMAT_VERSION: u32 = 1;

/// Filename for a full-journal export snapshot inside the bundle
/// dir (data/knowledge/, next to rules.toml).
pub const SNAPSHOT_FILE: &str = "license-scans.toml";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LicenseScanBundle {
    pub meta: BundleMeta,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub license_scans: Vec<LicenseScanEntry>,
}

/// One `license_scans` row in portable form. The journal-local id
/// is dropped; everything else travels, including timestamps and
/// the resolver identity -- the audit trail is the point.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LicenseScanEntry {
    pub recipe_name: String,
    /// Sorted, comma-joined sha256 of every `[[source]]` entry;
    /// "" for recipes with no fetched sources.
    pub source_sha256s: String,
    /// license-mcp journal scan ULID. Resolvable on the importing
    /// node when the license corpus journal travels alongside.
    pub scan_id: String,
    pub aggregate: String,
    pub unknown_unresolved: i64,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub review_reason: Option<String>,
    pub attached_by: String,
    pub attached_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_at: Option<String>,
}

#[derive(Debug, Clone, Copy)]
pub struct LicenseExportOptions {
    pub include_needs_review: bool,
}

impl Default for LicenseExportOptions {
    fn default() -> Self {
        Self { include_needs_review: false }
    }
}

impl LicenseScanBundle {
    /// Zero means an export would produce only a `[meta]` header --
    /// the caller should treat that as an error (usually a wrong
    /// data dir, or a node that has never scanned).
    pub fn scan_count(&self) -> usize {
        self.license_scans.len()
    }

    pub fn to_toml(&self) -> Result<String, Error> {
        toml::to_string(self).map_err(|e| Error::ConfigInvalid {
            field: "license-scan-bundle",
            reason: format!("serialize: {e}"),
        })
    }
}

/// Gather the journal's license-scan verdicts into a bundle.
/// Entries are sorted by (recipe_name, source_sha256s) so a given
/// journal yields a byte-identical bundle (modulo `exported_at`).
pub fn build_license_bundle(
    journal: &Journal,
    opts: LicenseExportOptions,
) -> Result<LicenseScanBundle, Error> {
    let mut entries: Vec<LicenseScanEntry> = journal
        .list_license_scans(None)?
        .into_iter()
        .filter(|r| opts.include_needs_review || r.status != LicenseScanStatus::NeedsReview)
        .map(|r| LicenseScanEntry {
            recipe_name: r.recipe_name,
            source_sha256s: r.source_sha256s,
            scan_id: r.scan_id,
            aggregate: r.aggregate,
            unknown_unresolved: r.unknown_unresolved,
            status: r.status.as_str().to_string(),
            review_reason: r.review_reason,
            attached_by: r.attached_by,
            attached_at: r.attached_at,
            note: r.note,
            resolved_by: r.resolved_by,
            resolved_at: r.resolved_at,
        })
        .collect();
    entries.sort_by(|a, b| {
        (a.recipe_name.as_str(), a.source_sha256s.as_str())
            .cmp(&(b.recipe_name.as_str(), b.source_sha256s.as_str()))
    });
    Ok(LicenseScanBundle {
        meta: BundleMeta {
            format: FORMAT_TAG.to_string(),
            version: FORMAT_VERSION,
            exported_at: now_rfc3339_public(),
        },
        license_scans: entries,
    })
}

/// Build a portable TOML bundle from the journal's current scan
/// verdicts. Convenience over [`build_license_bundle`] +
/// [`LicenseScanBundle::to_toml`].
pub fn export_license_scans(
    journal: &Journal,
    opts: LicenseExportOptions,
) -> Result<String, Error> {
    build_license_bundle(journal, opts)?.to_toml()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rows::NewLicenseScan;

    fn scan_row(name: &str, shas: &str, status: LicenseScanStatus) -> NewLicenseScan {
        NewLicenseScan {
            recipe_name: name.into(),
            source_sha256s: shas.into(),
            scan_id: "01SCAN".into(),
            aggregate: if status == LicenseScanStatus::NeedsReview {
                "NOASSERTION".into()
            } else {
                "MIT".into()
            },
            unknown_unresolved: 2,
            attached_by: "designer-run".into(),
            note: None,
            status,
            review_reason: (status == LicenseScanStatus::NeedsReview)
                .then(|| "noassertion".into()),
        }
    }

    #[test]
    fn needs_review_excluded_by_default_included_on_request() {
        let j = Journal::open_in_memory().unwrap();
        j.insert_license_scan(&scan_row("zlib", "aa", LicenseScanStatus::Auto))
            .unwrap();
        j.insert_license_scan(&scan_row("libfoo", "bb", LicenseScanStatus::NeedsReview))
            .unwrap();

        let bundle = build_license_bundle(&j, LicenseExportOptions::default()).unwrap();
        assert_eq!(bundle.scan_count(), 1);
        assert_eq!(bundle.license_scans[0].recipe_name, "zlib");

        let all = build_license_bundle(
            &j,
            LicenseExportOptions { include_needs_review: true },
        )
        .unwrap();
        assert_eq!(all.scan_count(), 2);
        let nr = all
            .license_scans
            .iter()
            .find(|e| e.recipe_name == "libfoo")
            .unwrap();
        assert_eq!(nr.status, "needs_review");
        assert_eq!(nr.review_reason.as_deref(), Some("noassertion"));
    }

    #[test]
    fn resolved_rows_travel_with_resolver_provenance() {
        let j = Journal::open_in_memory().unwrap();
        let id = j
            .insert_license_scan(&scan_row("bash", "cc", LicenseScanStatus::NeedsReview))
            .unwrap();
        j.resolve_license_scan(&id, "GPL-3.0-or-later", "curator-sub", Some("header match"))
            .unwrap();

        let bundle = build_license_bundle(&j, LicenseExportOptions::default()).unwrap();
        assert_eq!(bundle.scan_count(), 1);
        let e = &bundle.license_scans[0];
        assert_eq!(e.status, "resolved");
        assert_eq!(e.aggregate, "GPL-3.0-or-later");
        assert_eq!(e.resolved_by.as_deref(), Some("curator-sub"));
        assert!(e.resolved_at.is_some());
        assert_eq!(e.note.as_deref(), Some("header match"));
    }

    #[test]
    fn entries_sorted_by_recipe_then_sha_set() {
        let j = Journal::open_in_memory().unwrap();
        j.insert_license_scan(&scan_row("zlib", "aa", LicenseScanStatus::Auto))
            .unwrap();
        j.insert_license_scan(&scan_row("bash", "dd", LicenseScanStatus::Auto))
            .unwrap();
        j.insert_license_scan(&scan_row("bash", "cc", LicenseScanStatus::Attached))
            .unwrap();

        let bundle = build_license_bundle(&j, LicenseExportOptions::default()).unwrap();
        let keys: Vec<(&str, &str)> = bundle
            .license_scans
            .iter()
            .map(|e| (e.recipe_name.as_str(), e.source_sha256s.as_str()))
            .collect();
        assert_eq!(keys, vec![("bash", "cc"), ("bash", "dd"), ("zlib", "aa")]);
    }

    #[test]
    fn toml_round_trips() {
        let j = Journal::open_in_memory().unwrap();
        j.insert_license_scan(&scan_row("zlib", "aa", LicenseScanStatus::Auto))
            .unwrap();
        let text = export_license_scans(&j, LicenseExportOptions::default()).unwrap();
        let back: LicenseScanBundle = toml::from_str(&text).unwrap();
        assert_eq!(back.meta.format, FORMAT_TAG);
        assert_eq!(back.meta.version, FORMAT_VERSION);
        assert_eq!(back.scan_count(), 1);
        assert_eq!(back.license_scans[0].source_sha256s, "aa");
    }

    #[test]
    fn empty_journal_yields_zero_count() {
        let j = Journal::open_in_memory().unwrap();
        let bundle = build_license_bundle(&j, LicenseExportOptions::default()).unwrap();
        assert_eq!(bundle.scan_count(), 0);
    }
}
