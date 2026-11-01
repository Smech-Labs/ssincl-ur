//! Export of designer license-scan verdicts as a portable TOML
//! bundle.
//!
//! Scan rows travel WITH their provenance: a verdict is a fact about
//! a specific source sha-set (who scanned it, who resolved it, when),
//! not local history to be re-earned.
//! The (recipe_name, source_sha256s) key is portable across nodes
//! by construction -- the same sha-set means the same bytes were
//! scanned -- and goes stale exactly when the sources change.
//!
//! `needs_review` rows are excluded by default: they carry no
//! decision worth preserving and regenerate on the importing
//! node's first dispatch of the recipe.
//!
//! The import half ([`import_license_scans`] / [`import_license_dir`])
//! ingests a bundle back into a node's journal: a verdict with no
//! local row is inserted with its provenance preserved; a settled
//! verdict (auto/resolved) carried in for a recipe the importing node
//! still has open as `needs_review` adopts the remote decision in
//! place, but only when the caller passes `trust`: nothing
//! authenticates a bundle, so whoever can write the exchange folder
//! could otherwise settle a local review. Without it those rows are
//! counted in [`LicenseImportOutcome::untrusted`] and left alone. A
//! local human-settled row is never overwritten -- see
//! [`Journal::import_license_scan`].

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::Error;
use crate::journal::{Journal, now_rfc3339};
use crate::model::LicenseScanStatus;
use crate::rows::{ImportLicenseScan, LicenseImportApplied};

/// `[meta].format` tag every bundle carries. Distinct from the
/// rule-bundle tag so each importer recognizes its own files in
/// the shared exchange folder.
pub const FORMAT_TAG: &str = "designer-license-scan-bundle";
/// Current bundle schema version.
pub const FORMAT_VERSION: u32 = 1;

/// Filename for a full-journal export snapshot inside the bundle
/// dir (`/var/lib/dispatcher/knowledge/` on a deployed host).
pub const SNAPSHOT_FILE: &str = "license-scans.toml";

/// The exchange folder: a sibling `knowledge/` directory next to the
/// designer data dir (so `/var/lib/dispatcher/designer` yields
/// `/var/lib/dispatcher/knowledge`). Kept
/// outside the per-machine data dir on purpose -- bundles there are
/// meant to travel between hosts. Falls back to a bare `knowledge/`
/// when the data dir has no parent component.
pub fn default_bundle_dir(data_dir: &Path) -> PathBuf {
    match data_dir.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.join("knowledge"),
        _ => PathBuf::from("knowledge"),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleMeta {
    pub format: String,
    pub version: u32,
    #[serde(default)]
    pub exported_at: String,
}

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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license_hint: Option<String>,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct LicenseExportOptions {
    pub include_needs_review: bool,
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
            license_hint: r.license_hint,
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
            exported_at: now_rfc3339(),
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

/// What an import run did, bucketed by [`LicenseImportApplied`].
/// Labels are `recipe (sha8)` (or bare recipe name for a no-source
/// recipe) so the CLI can name each row.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct LicenseImportOutcome {
    pub inserted: Vec<String>,
    pub superseded: Vec<String>,
    pub skipped: Vec<String>,
    /// Settled remote verdicts over a local `needs_review` row, left
    /// alone because the import was not trusted.
    pub untrusted: Vec<String>,
}

fn label_for(e: &LicenseScanEntry) -> String {
    if e.source_sha256s.is_empty() {
        e.recipe_name.clone()
    } else {
        let head: String = e.source_sha256s.chars().take(8).collect();
        format!("{} ({head})", e.recipe_name)
    }
}

/// Parse a TOML bundle and ingest its verdicts into `journal`.
/// Validates `[meta]` before touching the journal row-by-row.
/// Idempotent: a second import of the same bundle skips every row.
/// `trust` lets a settled verdict replace a local `needs_review` row.
pub fn import_license_scans(
    journal: &Journal,
    text: &str,
    trust: bool,
) -> Result<LicenseImportOutcome, Error> {
    let bundle: LicenseScanBundle = toml::from_str(text).map_err(|e| Error::ConfigInvalid {
        field: "license-scan-bundle",
        reason: format!("parse: {e}"),
    })?;
    if bundle.meta.format != FORMAT_TAG {
        return Err(Error::ConfigInvalid {
            field: "license-scan-bundle [meta].format",
            reason: format!("expected {FORMAT_TAG:?}, got {:?}", bundle.meta.format),
        });
    }
    if bundle.meta.version > FORMAT_VERSION {
        return Err(Error::ConfigInvalid {
            field: "license-scan-bundle [meta].version",
            reason: format!(
                "bundle version {} is newer than supported version {FORMAT_VERSION}",
                bundle.meta.version
            ),
        });
    }

    let mut rows = Vec::with_capacity(bundle.license_scans.len());
    for entry in &bundle.license_scans {
        let status: LicenseScanStatus = entry.status.parse().map_err(|msg: String| {
            Error::ConfigInvalid {
                field: "license-scan-bundle [[license_scans]].status",
                reason: format!("{}: {msg}", entry.recipe_name),
            }
        })?;
        rows.push((entry, status));
    }

    let tx = journal.write_tx()?;
    let mut outcome = LicenseImportOutcome::default();
    for (entry, status) in rows {
        let label = label_for(entry);
        if !trust
            && status != LicenseScanStatus::NeedsReview
            && journal
                .license_scan_for(&entry.recipe_name, &entry.source_sha256s)?
                .is_some_and(|local| local.status == LicenseScanStatus::NeedsReview)
        {
            outcome.untrusted.push(label);
            continue;
        }
        let applied = journal.import_license_scan(&ImportLicenseScan {
            recipe_name: entry.recipe_name.clone(),
            source_sha256s: entry.source_sha256s.clone(),
            scan_id: entry.scan_id.clone(),
            aggregate: entry.aggregate.clone(),
            unknown_unresolved: entry.unknown_unresolved,
            attached_by: entry.attached_by.clone(),
            attached_at: entry.attached_at.clone(),
            note: entry.note.clone(),
            status,
            review_reason: entry.review_reason.clone(),
            resolved_by: entry.resolved_by.clone(),
            resolved_at: entry.resolved_at.clone(),
            license_hint: entry.license_hint.clone(),
        })?;
        match applied {
            LicenseImportApplied::Inserted => outcome.inserted.push(label),
            LicenseImportApplied::Superseded => outcome.superseded.push(label),
            LicenseImportApplied::Skipped => outcome.skipped.push(label),
        }
    }
    tx.commit()?;
    Ok(outcome)
}

/// Import every `*.toml` file in `dir` (sorted by filename),
/// accumulating one outcome. This is what `license-import` runs when
/// handed a directory (or no path at all): untar an export over the
/// data root and adopt the carried verdicts in a single call. Files
/// declaring a different `[meta].format` are someone else's bundle
/// (rules.toml travels next to license-scans.toml) and are skipped; a
/// file with no parseable `[meta].format` still errors below. A
/// missing directory yields an empty outcome.
pub fn import_license_dir(
    journal: &Journal,
    dir: &Path,
    trust: bool,
) -> Result<LicenseImportOutcome, Error> {
    let mut files: Vec<PathBuf> = match std::fs::read_dir(dir) {
        Ok(rd) => rd
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.is_file() && p.extension().is_some_and(|x| x == "toml"))
            .collect(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(LicenseImportOutcome::default());
        }
        Err(e) => return Err(e.into()),
    };
    files.sort();
    let mut acc = LicenseImportOutcome::default();
    for f in &files {
        let text = std::fs::read_to_string(f)?;
        if let Ok(other) = toml::from_str::<toml::Value>(&text) {
            if let Some(fmt) = other
                .get("meta")
                .and_then(|m| m.get("format"))
                .and_then(|v| v.as_str())
            {
                if fmt != FORMAT_TAG {
                    continue;
                }
            }
        }
        let out = import_license_scans(journal, &text, trust).map_err(|e| match e {
            Error::ConfigInvalid { field, reason } => Error::ConfigInvalid {
                field,
                reason: format!("{}: {reason}", f.display()),
            },
            other => other,
        })?;
        acc.inserted.extend(out.inserted);
        acc.superseded.extend(out.superseded);
        acc.skipped.extend(out.skipped);
        acc.untrusted.extend(out.untrusted);
    }
    Ok(acc)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rows::NewLicenseScan;

    #[test]
    fn default_bundle_dir_is_sibling_of_data_dir() {
        assert_eq!(
            default_bundle_dir(Path::new("data/designer")),
            Path::new("data/knowledge")
        );
        assert_eq!(
            default_bundle_dir(Path::new("/srv/ur/data/designer")),
            Path::new("/srv/ur/data/knowledge")
        );
        // No parent component -> bare knowledge/.
        assert_eq!(default_bundle_dir(Path::new("designer")), Path::new("knowledge"));
    }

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
                license_hint: None,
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

    // ---- import half ----

    #[test]
    fn import_into_empty_journal_preserves_verdict_and_provenance() {
        let src = Journal::open_in_memory().unwrap();
        src.insert_license_scan(&scan_row("zlib", "aa", LicenseScanStatus::Auto))
            .unwrap();
        let id = src
            .insert_license_scan(&scan_row("bash", "bb", LicenseScanStatus::NeedsReview))
            .unwrap();
        src.resolve_license_scan(&id, "GPL-3.0-or-later", "curator-sub", Some("header"))
            .unwrap();
        let src_bash = src.license_scan_for("bash", "bb").unwrap().unwrap();

        let text = export_license_scans(&src, LicenseExportOptions::default()).unwrap();

        let dst = Journal::open_in_memory().unwrap();
        let out = import_license_scans(&dst, &text, false).unwrap();
        assert_eq!(out.inserted.len(), 2);
        assert!(out.superseded.is_empty());
        assert!(out.skipped.is_empty());

        let bash = dst.license_scan_for("bash", "bb").unwrap().unwrap();
        assert_eq!(bash.status, LicenseScanStatus::Resolved);
        assert_eq!(bash.aggregate, "GPL-3.0-or-later");
        assert_eq!(bash.resolved_by.as_deref(), Some("curator-sub"));
        // Provenance travels verbatim: same resolver timestamp + attach time.
        assert_eq!(bash.resolved_at, src_bash.resolved_at);
        assert_eq!(bash.attached_at, src_bash.attached_at);
    }

    #[test]
    fn import_supersedes_local_needs_review() {
        // The cross-node case: node A settled m4 (auto); node B still
        // has it open as needs_review for the same source sha-set.
        let src = Journal::open_in_memory().unwrap();
        src.insert_license_scan(&scan_row("m4", "deadbeef", LicenseScanStatus::Auto))
            .unwrap();
        let text = export_license_scans(&src, LicenseExportOptions::default()).unwrap();

        let dst = Journal::open_in_memory().unwrap();
        dst.insert_license_scan(&scan_row("m4", "deadbeef", LicenseScanStatus::NeedsReview))
            .unwrap();
        assert_eq!(
            dst.list_license_scans(Some(LicenseScanStatus::NeedsReview))
                .unwrap()
                .len(),
            1
        );

        let out = import_license_scans(&dst, &text, true).unwrap();
        assert_eq!(out.superseded, vec!["m4 (deadbeef)".to_string()]);

        let m4 = dst.license_scan_for("m4", "deadbeef").unwrap().unwrap();
        assert_eq!(m4.status, LicenseScanStatus::Auto);
        assert_eq!(m4.aggregate, "MIT");
        assert!(m4.review_reason.is_none());
        // No row is left awaiting review.
        assert!(
            dst.list_license_scans(Some(LicenseScanStatus::NeedsReview))
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn an_untrusted_import_leaves_a_local_needs_review_row_and_counts_it() {
        let src = Journal::open_in_memory().unwrap();
        src.insert_license_scan(&scan_row("m4", "deadbeef", LicenseScanStatus::Auto))
            .unwrap();
        let id = src
            .insert_license_scan(&scan_row("bash", "cc", LicenseScanStatus::NeedsReview))
            .unwrap();
        src.resolve_license_scan(&id, "GPL-3.0-or-later", "remote-curator", None)
            .unwrap();
        src.insert_license_scan(&scan_row("zlib", "aa", LicenseScanStatus::Auto))
            .unwrap();
        let text = export_license_scans(&src, LicenseExportOptions::default()).unwrap();

        let dst = Journal::open_in_memory().unwrap();
        for (name, shas) in [("m4", "deadbeef"), ("bash", "cc")] {
            dst.insert_license_scan(&scan_row(name, shas, LicenseScanStatus::NeedsReview))
                .unwrap();
        }
        let out = import_license_scans(&dst, &text, false).unwrap();
        assert_eq!(out.untrusted, vec!["bash (cc)".to_string(), "m4 (deadbeef)".to_string()]);
        assert_eq!(out.inserted, vec!["zlib (aa)".to_string()]);
        assert!(out.superseded.is_empty() && out.skipped.is_empty());
        for (name, shas) in [("m4", "deadbeef"), ("bash", "cc")] {
            let row = dst.license_scan_for(name, shas).unwrap().unwrap();
            assert_eq!(row.status, LicenseScanStatus::NeedsReview, "{name}");
            assert_eq!(row.aggregate, "NOASSERTION", "{name}");
        }
    }

    #[test]
    fn import_dir_passes_trust_through() {
        let src = Journal::open_in_memory().unwrap();
        src.insert_license_scan(&scan_row("m4", "deadbeef", LicenseScanStatus::Auto))
            .unwrap();
        let bundle = export_license_scans(&src, LicenseExportOptions::default()).unwrap();
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("license-scans.toml"), &bundle).unwrap();

        let dst = Journal::open_in_memory().unwrap();
        dst.insert_license_scan(&scan_row("m4", "deadbeef", LicenseScanStatus::NeedsReview))
            .unwrap();
        let out = import_license_dir(&dst, dir.path(), false).unwrap();
        assert_eq!(out.untrusted, vec!["m4 (deadbeef)".to_string()]);
        let out = import_license_dir(&dst, dir.path(), true).unwrap();
        assert_eq!(out.superseded, vec!["m4 (deadbeef)".to_string()]);
        assert!(out.untrusted.is_empty());
        let m4 = dst.license_scan_for("m4", "deadbeef").unwrap().unwrap();
        assert_eq!(m4.status, LicenseScanStatus::Auto);
    }

    #[test]
    fn import_never_overwrites_a_local_settled_row() {
        // Local already settled (auto); a remote resolved verdict for
        // the same key must not silently overwrite a local decision.
        let src = Journal::open_in_memory().unwrap();
        let id = src
            .insert_license_scan(&scan_row("bash", "cc", LicenseScanStatus::NeedsReview))
            .unwrap();
        src.resolve_license_scan(&id, "Apache-2.0", "remote-curator", None)
            .unwrap();
        let text = export_license_scans(&src, LicenseExportOptions::default()).unwrap();

        let dst = Journal::open_in_memory().unwrap();
        dst.insert_license_scan(&scan_row("bash", "cc", LicenseScanStatus::Auto))
            .unwrap();

        let out = import_license_scans(&dst, &text, false).unwrap();
        assert_eq!(out.skipped, vec!["bash (cc)".to_string()]);
        let bash = dst.license_scan_for("bash", "cc").unwrap().unwrap();
        assert_eq!(bash.status, LicenseScanStatus::Auto);
        assert_eq!(bash.aggregate, "MIT");
    }

    #[test]
    fn import_is_idempotent() {
        let src = Journal::open_in_memory().unwrap();
        src.insert_license_scan(&scan_row("zlib", "aa", LicenseScanStatus::Auto))
            .unwrap();
        let text = export_license_scans(&src, LicenseExportOptions::default()).unwrap();

        let dst = Journal::open_in_memory().unwrap();
        let first = import_license_scans(&dst, &text, false).unwrap();
        assert_eq!(first.inserted.len(), 1);
        let second = import_license_scans(&dst, &text, false).unwrap();
        assert!(second.inserted.is_empty());
        assert_eq!(second.skipped, vec!["zlib (aa)".to_string()]);
        // Still exactly one row.
        assert_eq!(dst.list_license_scans(None).unwrap().len(), 1);
    }

    #[test]
    fn import_rejects_wrong_format_tag() {
        let dst = Journal::open_in_memory().unwrap();
        let text = "[meta]\nformat = \"designer-rule-bundle\"\nversion = 1\n\
                    exported_at = \"t\"\n";
        let err = import_license_scans(&dst, text, false).unwrap_err();
        assert!(matches!(err, Error::ConfigInvalid { .. }), "{err}");
    }

    #[test]
    fn import_rejects_newer_version() {
        let dst = Journal::open_in_memory().unwrap();
        let text = format!(
            "[meta]\nformat = \"{FORMAT_TAG}\"\nversion = {}\nexported_at = \"t\"\n",
            FORMAT_VERSION + 1
        );
        let err = import_license_scans(&dst, &text, false).unwrap_err();
        assert!(matches!(err, Error::ConfigInvalid { .. }), "{err}");
    }

    #[test]
    fn import_dir_skips_foreign_bundles_and_ingests_ours() {
        let src = Journal::open_in_memory().unwrap();
        src.insert_license_scan(&scan_row("zlib", "aa", LicenseScanStatus::Auto))
            .unwrap();
        let bundle = export_license_scans(&src, LicenseExportOptions::default()).unwrap();

        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("license-scans.toml"), &bundle).unwrap();
        // A neighbour rule bundle in the same exchange folder must be skipped.
        std::fs::write(
            dir.path().join("rules.toml"),
            "[meta]\nformat = \"designer-rule-bundle\"\nversion = 1\nexported_at = \"t\"\n",
        )
        .unwrap();

        let dst = Journal::open_in_memory().unwrap();
        let out = import_license_dir(&dst, dir.path(), false).unwrap();
        assert_eq!(out.inserted, vec!["zlib (aa)".to_string()]);
        assert_eq!(dst.list_license_scans(None).unwrap().len(), 1);
    }

    #[test]
    fn import_labels_a_multibyte_sha_set_without_panicking() {
        let src = Journal::open_in_memory().unwrap();
        src.insert_license_scan(&scan_row("zlib", "abcdefg\u{e9}h", LicenseScanStatus::Auto))
            .unwrap();
        let text = export_license_scans(&src, LicenseExportOptions::default()).unwrap();
        let dst = Journal::open_in_memory().unwrap();
        let out = import_license_scans(&dst, &text, false).unwrap();
        assert_eq!(out.inserted, vec!["zlib (abcdefg\u{e9})".to_string()]);
    }

    #[test]
    fn a_row_failing_mid_import_leaves_no_row_imported() {
        let src = Journal::open_in_memory().unwrap();
        for name in ["a", "b", "boom"] {
            src.insert_license_scan(&scan_row(name, "aa", LicenseScanStatus::Auto))
                .unwrap();
        }
        let text = export_license_scans(&src, LicenseExportOptions::default()).unwrap();
        let dst = Journal::open_in_memory().unwrap();
        dst.conn()
            .execute_batch(
                "CREATE TEMP TRIGGER boom BEFORE INSERT ON license_scans \
                 WHEN NEW.recipe_name = 'boom' BEGIN SELECT RAISE(ABORT, 'boom'); END",
            )
            .unwrap();
        assert!(import_license_scans(&dst, &text, false).is_err());
        assert!(dst.list_license_scans(None).unwrap().is_empty());
    }

    #[test]
    fn an_invalid_status_is_refused_before_any_row_is_imported() {
        let src = Journal::open_in_memory().unwrap();
        for name in ["a", "b", "c"] {
            src.insert_license_scan(&scan_row(name, "aa", LicenseScanStatus::Auto))
                .unwrap();
        }
        let mut text = export_license_scans(&src, LicenseExportOptions::default()).unwrap();
        let at = text.rfind("status = \"auto\"").unwrap();
        text.replace_range(at..at + "status = \"auto\"".len(), "status = \"bogus\"");
        let dst = Journal::open_in_memory().unwrap();
        let err = import_license_scans(&dst, &text, false).unwrap_err();
        assert!(err.to_string().contains("c: "), "{err}");
        assert!(dst.list_license_scans(None).unwrap().is_empty());
    }

    #[test]
    fn license_hint_survives_an_export_import_round_trip() {
        let src = Journal::open_in_memory().unwrap();
        src.insert_license_scan(&NewLicenseScan {
            license_hint: Some("MIT OR Apache-2.0".into()),
            ..scan_row("zlib", "aa", LicenseScanStatus::Auto)
        })
        .unwrap();
        let text = export_license_scans(&src, LicenseExportOptions::default()).unwrap();
        let dst = Journal::open_in_memory().unwrap();
        import_license_scans(&dst, &text, false).unwrap();
        let row = dst.license_scan_for("zlib", "aa").unwrap().unwrap();
        assert_eq!(row.license_hint.as_deref(), Some("MIT OR Apache-2.0"));
    }

    #[test]
    fn import_rejects_garbage_toml_as_a_parse_error() {
        let dst = Journal::open_in_memory().unwrap();
        let err = import_license_scans(&dst, "not = [toml", false).unwrap_err();
        match err {
            Error::ConfigInvalid { field, reason } => {
                assert_eq!(field, "license-scan-bundle");
                assert!(reason.starts_with("parse: "), "{reason}");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn import_names_the_recipe_and_field_of_an_unknown_status() {
        let src = Journal::open_in_memory().unwrap();
        src.insert_license_scan(&scan_row("zlib", "aa", LicenseScanStatus::Auto))
            .unwrap();
        let text = export_license_scans(&src, LicenseExportOptions::default())
            .unwrap()
            .replace("status = \"auto\"", "status = \"bogus\"");
        let dst = Journal::open_in_memory().unwrap();
        match import_license_scans(&dst, &text, false).unwrap_err() {
            Error::ConfigInvalid { field, reason } => {
                assert_eq!(field, "license-scan-bundle [[license_scans]].status");
                assert!(reason.starts_with("zlib: "), "{reason}");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn import_dir_names_the_file_that_failed() {
        let src = Journal::open_in_memory().unwrap();
        src.insert_license_scan(&scan_row("zlib", "aa", LicenseScanStatus::Auto))
            .unwrap();
        let good = export_license_scans(&src, LicenseExportOptions::default()).unwrap();
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a.toml"), &good).unwrap();
        std::fs::write(dir.path().join("b.toml"), "not = [toml").unwrap();

        let dst = Journal::open_in_memory().unwrap();
        let err = import_license_dir(&dst, dir.path(), false).unwrap_err().to_string();
        assert!(err.contains(&dir.path().join("b.toml").display().to_string()), "{err}");
    }

    #[test]
    fn import_dir_on_a_regular_file_is_an_io_error() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("license-scans.toml");
        std::fs::write(&file, "").unwrap();
        let dst = Journal::open_in_memory().unwrap();
        assert!(matches!(import_license_dir(&dst, &file, false), Err(Error::Io(_))));
    }

    proptest::proptest! {
        #![proptest_config(proptest::test_runner::Config::with_cases(64))]

        #[test]
        fn import_never_panics_on_arbitrary_text(text in ".{0,400}") {
            let dst = Journal::open_in_memory().unwrap();
            let _ = import_license_scans(&dst, &text, false);
        }

        #[test]
        fn an_imported_bundle_exports_back_unchanged(
            rows in proptest::collection::btree_map(
                ("[a-z0-9\\-]{1,12}", "\\PC{0,20}"),
                (0usize..4, proptest::option::of("\\PC{0,20}")),
                0..6,
            )
        ) {
            let statuses = [
                LicenseScanStatus::Auto,
                LicenseScanStatus::Attached,
                LicenseScanStatus::Resolved,
                LicenseScanStatus::NeedsReview,
            ];
            let src = Journal::open_in_memory().unwrap();
            for ((name, shas), (status, hint)) in &rows {
                src.insert_license_scan(&NewLicenseScan {
                    license_hint: hint.clone(),
                    ..scan_row(name, shas, statuses[*status])
                })
                .unwrap();
            }
            let opts = LicenseExportOptions { include_needs_review: true };
            let text = export_license_scans(&src, opts).unwrap();
            let dst = Journal::open_in_memory().unwrap();
            let out = import_license_scans(&dst, &text, false).unwrap();
            proptest::prop_assert_eq!(out.inserted.len(), rows.len());
            let again = build_license_bundle(&dst, opts).unwrap().license_scans;
            let first = build_license_bundle(&src, opts).unwrap().license_scans;
            proptest::prop_assert_eq!(
                toml::to_string(&LicenseScanBundle { meta: blank_meta(), license_scans: again })
                    .unwrap(),
                toml::to_string(&LicenseScanBundle { meta: blank_meta(), license_scans: first })
                    .unwrap()
            );
        }
    }

    fn blank_meta() -> BundleMeta {
        BundleMeta { format: FORMAT_TAG.into(), version: FORMAT_VERSION, exported_at: String::new() }
    }

    #[test]
    fn import_dir_missing_directory_is_empty_not_error() {
        let dst = Journal::open_in_memory().unwrap();
        let out = import_license_dir(&dst, Path::new("/no/such/dir"), false).unwrap();
        assert_eq!(out, LicenseImportOutcome::default());
    }
}
