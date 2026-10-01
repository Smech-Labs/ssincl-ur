//! Attestation-gap sweep: find keyed recipes (those carrying an
//! `upstream-key.asc`) whose current `[[source]].sha256` has no journal
//! attestation, and optionally re-verify + record.
//!
//! One sweep, three hygiene jobs. Dry-run is the *lint* -- a keyed source
//! with no attestation for its current sha is exactly the silent-skip
//! signal. It also catches *bump staleness*: a version bump clones the
//! recipe without re-fetching (`recipe_gen::redo_from_recipe`), so the
//! new sha never gets an attestation and the manifest silently drops it.
//! `--backfill` closes both by re-verifying the source against the
//! recipe's `upstream-key.asc` and recording the fact. See
//! docs/design/upstream-signature-attestation.md.

use std::path::Path;

use crate::error::Error;
use crate::journal::Journal;
use crate::layout::DataDirs;
use crate::rows::SourceAttestationRow;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GapOutcome {
    /// The source's current sha already has a journal attestation.
    Covered,
    /// Keyed but no attestation for the current sha (dry-run finding).
    Gap { reason: String },
    /// Re-verified against `upstream-key.asc` and recorded.
    Backfilled { key_fpr: String },
    /// Re-verify failed (missing sig, wrong key, sha drift, network).
    BackfillFailed { reason: String },
    /// Keyed, but recipe.toml could not be read or parsed; no source is checked.
    Unreadable { reason: String },
}

#[derive(Debug, Clone)]
pub struct GapReport {
    pub name: String,
    pub source_name: String,
    pub sha256: String,
    pub outcome: GapOutcome,
}

/// A recipe's remote sources as `(name, url, sha256)`. Mirrors
/// `promote::remote_sources` but keeps the `url` (needed to re-fetch for
/// a re-verify). In-tree `path =` sources are skipped -- they carry no
/// upstream signature.
fn remote_sources_with_url(recipe_toml: &Path) -> Result<Vec<(String, String, String)>, Error> {
    let text = std::fs::read_to_string(recipe_toml).map_err(|e| Error::ConfigInvalid {
        field: "recipe.toml",
        reason: format!("read {}: {e}", recipe_toml.display()),
    })?;
    let doc: toml::Value = toml::from_str(&text).map_err(|e| Error::ConfigInvalid {
        field: "recipe.toml",
        reason: format!("parse {}: {e}", recipe_toml.display()),
    })?;
    let mut out = Vec::new();
    if let Some(sources) = doc.get("source").and_then(|s| s.as_array()) {
        for (i, src) in sources.iter().enumerate() {
            let url = src.get("url").and_then(|v| v.as_str());
            let sha = src.get("sha256").and_then(|v| v.as_str());
            if let (Some(url), Some(sha)) = (url, sha) {
                let name = src
                    .get("name")
                    .and_then(|v| v.as_str())
                    .map(str::to_string)
                    .unwrap_or_else(|| format!("source{i}"));
                out.push((name, url.to_string(), sha.to_string()));
            }
        }
    }
    Ok(out)
}

/// Scan `names` under `registry_root` for keyed recipes whose remote
/// sources lack a journal attestation for their current sha256. Recipes
/// without an `upstream-key.asc` are skipped entirely (nothing to attest,
/// so no report noise). `backfill = false` reports gaps; `true`
/// re-verifies each gap and records it.
///
/// A journal query error is fatal; a per-source re-verify failure becomes
/// a `BackfillFailed` report row, never an abort.
pub fn scan_attestation_gaps(
    journal: &Journal,
    registry_root: &Path,
    names: &[String],
    backfill: bool,
    dirs: &DataDirs,
) -> Result<Vec<GapReport>, Error> {
    let mut reports = Vec::new();
    for name in names {
        let recipe_dir = registry_root.join("recipes").join(name);
        let recipe_toml = recipe_dir.join("recipe.toml");
        if !recipe_toml.is_file() {
            continue;
        }
        let key_path = recipe_dir.join("upstream-key.asc");
        if !key_path.is_file() {
            // Only keyed recipes claim to verify; keyless ones have
            // nothing to attest.
            continue;
        }
        let sources = match remote_sources_with_url(&recipe_toml) {
            Ok(s) => s,
            Err(e) => {
                reports.push(GapReport {
                    name: name.clone(),
                    source_name: String::new(),
                    sha256: String::new(),
                    outcome: GapOutcome::Unreadable {
                        reason: e.to_string(),
                    },
                });
                continue;
            }
        };
        for (source_name, url, sha) in sources {
            let outcome = if journal.attestation_by_sha256(&sha)?.is_some() {
                GapOutcome::Covered
            } else if !backfill {
                GapOutcome::Gap {
                    reason: "upstream-key.asc present but no attestation for the current source sha"
                        .to_string(),
                }
            } else {
                match crate::recipe_gen::reverify_source(dirs, &source_name, &url, &key_path, &sha) {
                    Ok(att) => {
                        journal.record_source_attestation(&SourceAttestationRow {
                            sha256: att.sha256.clone(),
                            source_name: att.source_name.clone(),
                            verified_by: att.verified_by.clone(),
                            key_fpr: att.key_fpr.clone(),
                            sig_created: att.sig_created.clone(),
                            target_id: None,
                        })?;
                        GapOutcome::Backfilled {
                            key_fpr: att.key_fpr,
                        }
                    }
                    Err(e) => GapOutcome::BackfillFailed {
                        reason: e.to_string(),
                    },
                }
            };
            reports.push(GapReport {
                name: name.clone(),
                source_name,
                sha256: sha,
                outcome,
            });
        }
    }
    Ok(reports)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn write(path: &Path, body: &str) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, body).unwrap();
    }

    fn keyed_recipe(root: &Path, name: &str, sha: &str) {
        let dir = root.join("recipes").join(name);
        write(
            &dir.join("recipe.toml"),
            &format!(
                "[recipe]\nname = \"{name}\"\nversion = \"1.0\"\nrelease = 1\n\
                 description = \"d\"\nlicense_hint = \"MIT\"\n\n\
                 [[source]]\nname = \"main\"\nurl = \"https://example.org/{name}.tar.gz\"\n\
                 sha256 = \"{sha}\"\n"
            ),
        );
        write(
            &dir.join("upstream-key.asc"),
            "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n-----END PGP PUBLIC KEY BLOCK-----\n",
        );
    }

    #[test]
    fn dry_run_reports_keyed_sources_without_attestation() {
        let tmp = tempdir().unwrap();
        let dirs = DataDirs::at(tmp.path().join("designer"));
        crate::init_data_dir(&dirs).unwrap();
        let journal = Journal::open_or_init(&dirs.journal_path).unwrap();

        let root = tmp.path().join("registry");
        let sha = "a".repeat(64);
        keyed_recipe(&root, "gmp", &sha);
        // A keyless recipe is ignored entirely.
        write(
            &root.join("recipes").join("hello").join("recipe.toml"),
            "[recipe]\nname = \"hello\"\nversion = \"1\"\nrelease = 1\n\
             description = \"d\"\nlicense_hint = \"MIT\"\n\n[[source]]\nname = \"main\"\n\
             url = \"https://example.org/hello.tar.gz\"\nsha256 = \"bbb\"\n",
        );

        let names = vec!["gmp".to_string(), "hello".to_string()];
        let reports = scan_attestation_gaps(&journal, &root, &names, false, &dirs).unwrap();
        assert_eq!(reports.len(), 1, "only the keyed recipe is reported");
        assert_eq!(reports[0].name, "gmp");
        assert!(matches!(reports[0].outcome, GapOutcome::Gap { .. }));

        // Once an attestation exists for the sha, it reads as Covered.
        journal
            .record_source_attestation(&SourceAttestationRow {
                sha256: sha.clone(),
                source_name: "main".into(),
                verified_by: "gpg".into(),
                key_fpr: "FPR".into(),
                sig_created: None,
                target_id: None,
            })
            .unwrap();
        let reports = scan_attestation_gaps(&journal, &root, &names, false, &dirs).unwrap();
        assert!(matches!(reports[0].outcome, GapOutcome::Covered));
    }

    #[test]
    fn unparseable_keyed_recipe_is_reported_unreadable() {
        let tmp = tempdir().unwrap();
        let dirs = DataDirs::at(tmp.path().join("designer"));
        crate::init_data_dir(&dirs).unwrap();
        let journal = Journal::open_or_init(&dirs.journal_path).unwrap();
        let root = tmp.path().join("registry");
        keyed_recipe(&root, "gmp", &"a".repeat(64));
        keyed_recipe(&root, "broken", &"b".repeat(64));
        write(&root.join("recipes/broken/recipe.toml"), "this is = not [ toml");

        let names = vec!["broken".to_string(), "gmp".to_string()];
        let reports = scan_attestation_gaps(&journal, &root, &names, false, &dirs).unwrap();
        assert_eq!(reports.len(), 2);
        assert_eq!(reports[0].name, "broken");
        match &reports[0].outcome {
            GapOutcome::Unreadable { reason } => assert!(reason.contains("parse"), "{reason}"),
            other => panic!("expected Unreadable, got {other:?}"),
        }
        assert!(matches!(reports[1].outcome, GapOutcome::Gap { .. }));
    }
}
