//! Export and import of designer rules as a portable TOML bundle.
//!
//! Two rule families travel in one bundle: knowledge rules
//! (mutation / classification, the probation-and-maturity ones) and
//! curation rules (operator deny-lists). The bundle is the unit a
//! downstream installation -- or the wider community -- adopts.
//!
//! Trust is local and never travels. On import every knowledge rule
//! lands as a fresh `candidate` with zeroed scores, regardless of
//! how mature it was in the source: the `insert_rule` path already
//! does exactly that, so an adopted rule re-earns its keep in the
//! importing environment. Ids, timestamps, lifecycle state, scores,
//! and `derived_from_block_id` are dropped on export -- they describe
//! one journal's history, not the rule itself.
//!
//! Import is idempotent over slug, matching `seed_classification_corpus`:
//! a rule whose slug already exists is skipped, not overwritten.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::Error;
use crate::id::{CurationRuleId, RuleId};
use crate::journal::{Journal, now_rfc3339_public};
use crate::model::{
    CurationMatchType, CurationRuleKind, CurationRuleState, RuleKind, RuleState,
};
use crate::rows::{NewCurationRule, NewKnowledgeRule};
use crate::runner::{
    parse_emit_patch_hint, parse_emit_suggestion, parse_rule_mutation_build_deps,
    parse_rule_mutation_set_hardening, parse_rule_mutation_set_serial,
};

/// `[meta].format` tag every bundle carries. Import rejects anything
/// else so a stray TOML file isn't mistaken for a rule bundle.
pub const FORMAT_TAG: &str = "designer-rule-bundle";
/// Current bundle schema version. Import accepts this and any older
/// version; a newer version is rejected (the reader can't be sure it
/// understands later additions).
pub const FORMAT_VERSION: u32 = 1;

/// Filename for a full-journal export snapshot inside the bundle dir.
pub const SNAPSHOT_FILE: &str = "rules.toml";

/// The rule-exchange folder: a sibling `knowledge/` directory next to
/// the designer data dir (so `data/designer` yields `data/knowledge`).
/// Kept outside the per-machine data dir on purpose -- bundles there
/// are meant to be committed and shared. Falls back to a bare
/// `knowledge/` when the data dir has no parent component.
pub fn default_bundle_dir(data_dir: &Path) -> PathBuf {
    match data_dir.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.join("knowledge"),
        _ => PathBuf::from("knowledge"),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleBundle {
    pub meta: BundleMeta,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub knowledge_rules: Vec<KnowledgeRuleEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub curation_rules: Vec<CurationRuleEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleMeta {
    pub format: String,
    pub version: u32,
    #[serde(default)]
    pub exported_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KnowledgeRuleEntry {
    pub slug: String,
    pub description: String,
    pub kind: String,
    /// JSON string, opaque to the journal. Validated at import time.
    pub condition: String,
    /// JSON string, opaque to the journal. Validated at import time.
    pub mutation: String,
    /// Omitted when the rule sits at the implicit "default" class.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub budget_class: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CurationRuleEntry {
    pub slug: String,
    pub kind: String,
    pub match_type: String,
    pub pattern: String,
    pub reason: String,
}

/// Which rule families to export, and whether to include retired
/// rows. Defaults to both families, active rows only.
#[derive(Debug, Clone, Copy)]
pub struct ExportOptions {
    pub knowledge: bool,
    pub curation: bool,
    pub include_retired: bool,
}

impl Default for ExportOptions {
    fn default() -> Self {
        Self { knowledge: true, curation: true, include_retired: false }
    }
}

/// Which rule families to import. Defaults to both.
#[derive(Debug, Clone, Copy)]
pub struct ImportOptions {
    pub knowledge: bool,
    pub curation: bool,
}

impl Default for ImportOptions {
    fn default() -> Self {
        Self { knowledge: true, curation: true }
    }
}

/// What an import did. Inserted slugs carry their new id; skipped
/// slugs were already present in the journal.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImportOutcome {
    pub knowledge_inserted: Vec<(String, RuleId)>,
    pub knowledge_skipped: Vec<String>,
    pub curation_inserted: Vec<(String, CurationRuleId)>,
    pub curation_skipped: Vec<String>,
}

/// Which body field a knowledge-rule shape check rejected. Lets each
/// loader attach its own `field` label to the error.
pub(crate) enum RuleBodyField {
    Condition,
    Mutation,
}

/// Shape-validate a knowledge rule's `condition` + `mutation` bodies
/// against `kind`. Returns the offending field and a slug-prefixed
/// reason on failure. Shared by the bundle importer and the bundled
/// classification-corpus loader so both reject the same typos at load
/// time rather than as silent no-ops when the rule later fires.
pub(crate) fn validate_knowledge_rule_body(
    slug: &str,
    kind: RuleKind,
    condition: &str,
    mutation: &str,
) -> Result<(), (RuleBodyField, String)> {
    serde_json::from_str::<serde_json::Value>(condition)
        .map_err(|e| (RuleBodyField::Condition, format!("{slug}: parse: {e}")))?;
    match kind {
        RuleKind::Classification => {
            let ok = parse_emit_suggestion(mutation).is_ok()
                || parse_emit_patch_hint(mutation).is_ok();
            if !ok {
                return Err((
                    RuleBodyField::Mutation,
                    format!(
                        "{slug}: unrecognized classification body shape; expected \
                         {{emit_suggestion: {{...}}}} or {{emit_patch_hint: {{...}}}}"
                    ),
                ));
            }
        }
        RuleKind::Mutation => {
            let ok = parse_rule_mutation_build_deps(mutation).is_ok()
                || parse_rule_mutation_set_serial(mutation).is_ok()
                || parse_rule_mutation_set_hardening(mutation).is_ok();
            if !ok {
                return Err((
                    RuleBodyField::Mutation,
                    format!(
                        "{slug}: unrecognized mutation body shape; expected \
                         {{add_build_deps: [...]}}, {{set_overrides_build_serial: bool}}, \
                         or {{set_overrides_build_hardening: bool}}"
                    ),
                ));
            }
        }
    }
    Ok(())
}

impl RuleBundle {
    /// Total rules carried, both families. Zero means an export would
    /// produce only a `[meta]` header -- the caller should treat that
    /// as an error (usually a wrong data dir).
    pub fn rule_count(&self) -> usize {
        self.knowledge_rules.len() + self.curation_rules.len()
    }

    /// Serialize to the bundle TOML form.
    pub fn to_toml(&self) -> Result<String, Error> {
        toml::to_string(self).map_err(|e| Error::ConfigInvalid {
            field: "rule-bundle",
            reason: format!("serialize: {e}"),
        })
    }
}

/// Gather the journal's current rules into a [`RuleBundle`]. Rules are
/// sorted by slug so a given journal yields a byte-identical bundle
/// (modulo `exported_at`). Callers that only want the serialized form
/// use [`export_rules`]; callers that need the rule count first (to
/// reject an empty export) build the bundle and inspect it.
pub fn build_bundle(journal: &Journal, opts: ExportOptions) -> Result<RuleBundle, Error> {
    let mut knowledge = Vec::new();
    if opts.knowledge {
        let mut states = vec![RuleState::Candidate, RuleState::Curated];
        if opts.include_retired {
            states.push(RuleState::Retired);
        }
        for state in states {
            for r in journal.list_rules_by_state(state)? {
                knowledge.push(KnowledgeRuleEntry {
                    slug: r.slug,
                    description: r.description,
                    kind: r.kind.as_str().to_string(),
                    condition: r.condition,
                    mutation: r.mutation,
                    budget_class: (r.budget_class != "default").then_some(r.budget_class),
                });
            }
        }
        knowledge.sort_by(|a, b| a.slug.cmp(&b.slug));
    }

    let mut curation = Vec::new();
    if opts.curation {
        let rows = if opts.include_retired {
            journal.list_curation_rules(None)?
        } else {
            journal.list_curation_rules(Some(CurationRuleState::Active))?
        };
        for r in rows {
            curation.push(CurationRuleEntry {
                slug: r.slug,
                kind: r.kind.as_str().to_string(),
                match_type: r.match_type.as_str().to_string(),
                pattern: r.pattern,
                reason: r.reason,
            });
        }
        curation.sort_by(|a, b| a.slug.cmp(&b.slug));
    }

    Ok(RuleBundle {
        meta: BundleMeta {
            format: FORMAT_TAG.to_string(),
            version: FORMAT_VERSION,
            exported_at: now_rfc3339_public(),
        },
        knowledge_rules: knowledge,
        curation_rules: curation,
    })
}

/// Build a portable TOML bundle from the journal's current rules.
/// Convenience over [`build_bundle`] + [`RuleBundle::to_toml`].
pub fn export_rules(journal: &Journal, opts: ExportOptions) -> Result<String, Error> {
    build_bundle(journal, opts)?.to_toml()
}

/// Parse a TOML bundle and insert its rules into `journal`. Knowledge
/// rules land as fresh candidates; curation rules as active. Both are
/// idempotent over slug. Validates the bundle's `[meta]` and every
/// rule body before touching the journal-row-by-row insert path.
pub fn import_rules(
    journal: &Journal,
    text: &str,
    opts: ImportOptions,
) -> Result<ImportOutcome, Error> {
    let bundle: RuleBundle = toml::from_str(text).map_err(|e| Error::ConfigInvalid {
        field: "rule-bundle",
        reason: format!("parse: {e}"),
    })?;
    if bundle.meta.format != FORMAT_TAG {
        return Err(Error::ConfigInvalid {
            field: "rule-bundle [meta].format",
            reason: format!("expected {FORMAT_TAG:?}, got {:?}", bundle.meta.format),
        });
    }
    if bundle.meta.version > FORMAT_VERSION {
        return Err(Error::ConfigInvalid {
            field: "rule-bundle [meta].version",
            reason: format!(
                "bundle version {} is newer than supported version {FORMAT_VERSION}",
                bundle.meta.version
            ),
        });
    }

    let mut outcome = ImportOutcome::default();

    if opts.knowledge {
        for entry in &bundle.knowledge_rules {
            if journal.rule_by_slug(&entry.slug)?.is_some() {
                outcome.knowledge_skipped.push(entry.slug.clone());
                continue;
            }
            let kind: RuleKind = entry.kind.parse().map_err(|msg: String| {
                Error::ConfigInvalid {
                    field: "rule-bundle [[knowledge_rules]].kind",
                    reason: format!("{}: {msg}", entry.slug),
                }
            })?;
            validate_knowledge_rule_body(&entry.slug, kind, &entry.condition, &entry.mutation)
                .map_err(|(which, reason)| Error::ConfigInvalid {
                    field: match which {
                        RuleBodyField::Condition => {
                            "rule-bundle [[knowledge_rules]].condition"
                        }
                        RuleBodyField::Mutation => "rule-bundle [[knowledge_rules]].mutation",
                    },
                    reason,
                })?;
            let id = journal.insert_rule(&NewKnowledgeRule {
                slug: entry.slug.clone(),
                description: entry.description.clone(),
                condition: entry.condition.clone(),
                mutation: entry.mutation.clone(),
                budget_class: entry.budget_class.clone(),
                kind: Some(kind),
                derived_from_block_id: None,
            })?;
            outcome.knowledge_inserted.push((entry.slug.clone(), id));
        }
    }

    if opts.curation {
        let existing: std::collections::HashSet<String> = journal
            .list_curation_rules(None)?
            .into_iter()
            .map(|r| r.slug)
            .collect();
        for entry in &bundle.curation_rules {
            if existing.contains(&entry.slug) {
                outcome.curation_skipped.push(entry.slug.clone());
                continue;
            }
            let kind: CurationRuleKind = entry.kind.parse().map_err(|msg: String| {
                Error::ConfigInvalid {
                    field: "rule-bundle [[curation_rules]].kind",
                    reason: format!("{}: {msg}", entry.slug),
                }
            })?;
            let match_type: CurationMatchType =
                entry.match_type.parse().map_err(|msg: String| Error::ConfigInvalid {
                    field: "rule-bundle [[curation_rules]].match_type",
                    reason: format!("{}: {msg}", entry.slug),
                })?;
            let (id, _rejected) = journal.insert_curation_rule(&NewCurationRule {
                slug: entry.slug.clone(),
                kind,
                match_type,
                pattern: entry.pattern.clone(),
                reason: entry.reason.clone(),
                created_by: "rule-import".to_string(),
            })?;
            outcome.curation_inserted.push((entry.slug.clone(), id));
        }
    }

    Ok(outcome)
}

/// Import every `*.toml` file in `dir` (sorted by filename) into the
/// journal, accumulating one outcome. This is what `rule-import` runs
/// when handed a directory (or no path at all): drop community bundles
/// into the exchange folder and adopt them in a single call. A parse
/// or validation error names the offending file. A missing directory
/// yields an empty outcome -- the caller reports "nothing to import".
pub fn import_dir(
    journal: &Journal,
    dir: &Path,
    opts: ImportOptions,
) -> Result<ImportOutcome, Error> {
    let mut files: Vec<PathBuf> = match std::fs::read_dir(dir) {
        Ok(rd) => rd
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.is_file() && p.extension().is_some_and(|x| x == "toml"))
            .collect(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(ImportOutcome::default());
        }
        Err(e) => return Err(e.into()),
    };
    files.sort();
    let mut acc = ImportOutcome::default();
    for f in &files {
        let text = std::fs::read_to_string(f)?;
        // The exchange folder holds more than one bundle kind
        // (license-scans.toml travels next to rules.toml). A file
        // that declares a DIFFERENT format is someone else's
        // bundle -- skip it. A file with no parseable [meta].format
        // still errors below: the stray-TOML typo guard stands.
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
        let out = import_rules(journal, &text, opts).map_err(|e| match e {
            Error::ConfigInvalid { field, reason } => Error::ConfigInvalid {
                field,
                reason: format!("{}: {reason}", f.display()),
            },
            other => other,
        })?;
        acc.knowledge_inserted.extend(out.knowledge_inserted);
        acc.knowledge_skipped.extend(out.knowledge_skipped);
        acc.curation_inserted.extend(out.curation_inserted);
        acc.curation_skipped.extend(out.curation_skipped);
    }
    Ok(acc)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rows::{NewCurationRule, NewKnowledgeRule};

    fn seed_one_of_each(j: &Journal) {
        j.insert_rule(&NewKnowledgeRule {
            slug: "add-readline".into(),
            description: "link failure -> add readline".into(),
            condition: r#"{"verdict":"fail_link"}"#.into(),
            mutation: r#"{"emit_suggestion":{"name_template":"readline"}}"#.into(),
            budget_class: None,
            kind: Some(RuleKind::Classification),
            derived_from_block_id: None,
        })
        .unwrap();
        j.insert_curation_rule(&NewCurationRule {
            slug: "deny-python".into(),
            kind: CurationRuleKind::Deny,
            match_type: CurationMatchType::Substring,
            pattern: "python".into(),
            reason: "no python anywhere".into(),
            created_by: "operator".into(),
        })
        .unwrap();
    }

    #[test]
    fn export_then_import_round_trips_into_empty_journal() {
        let src = Journal::open_in_memory().unwrap();
        seed_one_of_each(&src);
        let text = export_rules(&src, ExportOptions::default()).unwrap();

        let dst = Journal::open_in_memory().unwrap();
        let out = import_rules(&dst, &text, ImportOptions::default()).unwrap();
        assert_eq!(out.knowledge_inserted.len(), 1);
        assert_eq!(out.curation_inserted.len(), 1);

        let k = dst.rule_by_slug("add-readline").unwrap().unwrap();
        assert_eq!(k.kind, RuleKind::Classification);
        assert_eq!(k.state, RuleState::Candidate);
        let c = dst.list_curation_rules(Some(CurationRuleState::Active)).unwrap();
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].slug, "deny-python");
        assert_eq!(c[0].created_by, "rule-import");
    }

    #[test]
    fn import_resets_curated_rule_to_fresh_candidate() {
        // A mature, well-scored rule in the source must arrive as a
        // zero-score candidate -- trust does not travel.
        let src = Journal::open_in_memory().unwrap();
        let id = src
            .insert_rule(&NewKnowledgeRule {
                slug: "mature-rule".into(),
                description: "x".into(),
                condition: r#"{"verdict":"fail_link"}"#.into(),
                mutation: r#"{"emit_suggestion":{"name_template":"z"}}"#.into(),
                budget_class: None,
                kind: Some(RuleKind::Classification),
                derived_from_block_id: None,
            })
            .unwrap();
        src.promote_rule(&id, "operator").unwrap();
        src.conn()
            .execute(
                "UPDATE knowledge_rules SET successes = 7 WHERE id = ?1",
                rusqlite::params![&id],
            )
            .unwrap();
        let before = src.get_rule(&id).unwrap().unwrap();
        assert_eq!(before.state, RuleState::Curated);
        assert!(before.successes > 0);

        let text = export_rules(&src, ExportOptions::default()).unwrap();
        let dst = Journal::open_in_memory().unwrap();
        import_rules(&dst, &text, ImportOptions::default()).unwrap();

        let after = dst.rule_by_slug("mature-rule").unwrap().unwrap();
        assert_eq!(after.state, RuleState::Candidate);
        assert_eq!(after.successes, 0);
        assert_eq!(after.failures, 0);
        assert!(after.derived_from_block_id.is_none());
    }

    #[test]
    fn import_is_idempotent_over_slug() {
        let src = Journal::open_in_memory().unwrap();
        seed_one_of_each(&src);
        let text = export_rules(&src, ExportOptions::default()).unwrap();
        let dst = Journal::open_in_memory().unwrap();
        let first = import_rules(&dst, &text, ImportOptions::default()).unwrap();
        assert_eq!(first.knowledge_inserted.len(), 1);
        assert_eq!(first.curation_inserted.len(), 1);
        let second = import_rules(&dst, &text, ImportOptions::default()).unwrap();
        assert!(second.knowledge_inserted.is_empty());
        assert!(second.curation_inserted.is_empty());
        assert_eq!(second.knowledge_skipped, vec!["add-readline".to_string()]);
        assert_eq!(second.curation_skipped, vec!["deny-python".to_string()]);
    }

    #[test]
    fn export_is_deterministic_modulo_meta() {
        let src = Journal::open_in_memory().unwrap();
        seed_one_of_each(&src);
        let a = strip_meta(&export_rules(&src, ExportOptions::default()).unwrap());
        let b = strip_meta(&export_rules(&src, ExportOptions::default()).unwrap());
        assert_eq!(a, b);
    }

    fn strip_meta(toml: &str) -> String {
        toml.lines()
            .filter(|l| !l.trim_start().starts_with("exported_at"))
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn export_options_select_families() {
        let src = Journal::open_in_memory().unwrap();
        seed_one_of_each(&src);
        let only_k = export_rules(
            &src,
            ExportOptions { knowledge: true, curation: false, include_retired: false },
        )
        .unwrap();
        let b: RuleBundle = toml::from_str(&only_k).unwrap();
        assert_eq!(b.knowledge_rules.len(), 1);
        assert!(b.curation_rules.is_empty());
    }

    #[test]
    fn import_rejects_wrong_format_tag() {
        let dst = Journal::open_in_memory().unwrap();
        let bad = "[meta]\nformat = \"something-else\"\nversion = 1\n";
        let err = import_rules(&dst, bad, ImportOptions::default()).unwrap_err();
        match err {
            Error::ConfigInvalid { field, .. } => {
                assert_eq!(field, "rule-bundle [meta].format");
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn import_rejects_newer_version() {
        let dst = Journal::open_in_memory().unwrap();
        let bad = format!(
            "[meta]\nformat = \"{FORMAT_TAG}\"\nversion = {}\n",
            FORMAT_VERSION + 1
        );
        let err = import_rules(&dst, &bad, ImportOptions::default()).unwrap_err();
        match err {
            Error::ConfigInvalid { field, .. } => {
                assert_eq!(field, "rule-bundle [meta].version");
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn import_rejects_malformed_mutation_body() {
        let dst = Journal::open_in_memory().unwrap();
        let bad = format!(
            "[meta]\nformat = \"{FORMAT_TAG}\"\nversion = 1\n\n\
             [[knowledge_rules]]\nslug = \"broken\"\ndescription = \"x\"\n\
             kind = \"classification\"\ncondition = '{{\"verdict\":\"fail_link\"}}'\n\
             mutation = '{{\"nonsense\":true}}'\n"
        );
        let err = import_rules(&dst, &bad, ImportOptions::default()).unwrap_err();
        match err {
            Error::ConfigInvalid { field, reason } => {
                assert_eq!(field, "rule-bundle [[knowledge_rules]].mutation");
                assert!(reason.contains("broken"), "got: {reason}");
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn default_bundle_dir_is_sibling_of_data_dir() {
        assert_eq!(
            default_bundle_dir(Path::new("data/designer")),
            Path::new("data/knowledge")
        );
        assert_eq!(
            default_bundle_dir(Path::new("/srv/urlinux/data/designer")),
            Path::new("/srv/urlinux/data/knowledge")
        );
        // No parent component -> bare knowledge/.
        assert_eq!(default_bundle_dir(Path::new("designer")), Path::new("knowledge"));
    }

    #[test]
    fn import_dir_ingests_every_toml_and_ignores_others() {
        let src = Journal::open_in_memory().unwrap();
        seed_one_of_each(&src);
        let bundle = export_rules(&src, ExportOptions::default()).unwrap();

        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("a-rules.toml"), &bundle).unwrap();
        // A second bundle with a distinct slug.
        let other = src
            .insert_rule(&NewKnowledgeRule {
                slug: "second".into(),
                description: "x".into(),
                condition: r#"{"verdict":"fail_build"}"#.into(),
                mutation: r#"{"add_build_deps":["bar"]}"#.into(),
                budget_class: None,
                kind: Some(RuleKind::Mutation),
                derived_from_block_id: None,
            })
            .map(|_| export_rules(&src, ExportOptions::default()).unwrap())
            .unwrap();
        std::fs::write(tmp.path().join("b-rules.toml"), other).unwrap();
        // A non-bundle file that must be ignored.
        std::fs::write(tmp.path().join("notes.md"), "ignore me").unwrap();

        let dst = Journal::open_in_memory().unwrap();
        let out = import_dir(&dst, tmp.path(), ImportOptions::default()).unwrap();
        // a-rules has add-readline + (no second); b-rules has both +
        // second. Idempotency dedupes the shared slugs across files.
        assert!(dst.rule_by_slug("add-readline").unwrap().is_some());
        assert!(dst.rule_by_slug("second").unwrap().is_some());
        assert!(out.knowledge_inserted.iter().any(|(s, _)| s == "second"));
    }

    #[test]
    fn import_dir_skips_foreign_format_bundles() {
        // license-scans.toml lives in the same exchange folder;
        // rule-import must walk past it, not reject the whole dir.
        let src = Journal::open_in_memory().unwrap();
        seed_one_of_each(&src);
        let bundle = export_rules(&src, ExportOptions::default()).unwrap();

        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("rules.toml"), &bundle).unwrap();
        std::fs::write(
            tmp.path().join("license-scans.toml"),
            "[meta]\nformat = \"designer-license-scan-bundle\"\nversion = 1\n",
        )
        .unwrap();

        let dst = Journal::open_in_memory().unwrap();
        let out = import_dir(&dst, tmp.path(), ImportOptions::default()).unwrap();
        assert_eq!(out.knowledge_inserted.len(), 1);
        assert!(dst.rule_by_slug("add-readline").unwrap().is_some());
    }

    #[test]
    fn import_dir_missing_dir_is_empty_outcome() {
        let dst = Journal::open_in_memory().unwrap();
        let out =
            import_dir(&dst, Path::new("/nonexistent/knowledge"), ImportOptions::default())
                .unwrap();
        assert_eq!(out, ImportOutcome::default());
    }

    #[test]
    fn build_bundle_reports_zero_for_empty_journal() {
        let j = Journal::open_in_memory().unwrap();
        let b = build_bundle(&j, ExportOptions::default()).unwrap();
        assert_eq!(b.rule_count(), 0);
    }

    #[test]
    fn build_bundle_counts_both_families() {
        let j = Journal::open_in_memory().unwrap();
        seed_one_of_each(&j);
        let b = build_bundle(&j, ExportOptions::default()).unwrap();
        assert_eq!(b.knowledge_rules.len(), 1);
        assert_eq!(b.curation_rules.len(), 1);
        assert_eq!(b.rule_count(), 2);
    }

    #[test]
    fn budget_class_round_trips_when_non_default() {
        let src = Journal::open_in_memory().unwrap();
        src.insert_rule(&NewKnowledgeRule {
            slug: "expensive".into(),
            description: "x".into(),
            condition: r#"{"verdict":"fail_build"}"#.into(),
            mutation: r#"{"add_build_deps":["foo"]}"#.into(),
            budget_class: Some("expensive_build".into()),
            kind: Some(RuleKind::Mutation),
            derived_from_block_id: None,
        })
        .unwrap();
        let text = export_rules(&src, ExportOptions::default()).unwrap();
        let dst = Journal::open_in_memory().unwrap();
        import_rules(&dst, &text, ImportOptions::default()).unwrap();
        let r = dst.rule_by_slug("expensive").unwrap().unwrap();
        assert_eq!(r.budget_class, "expensive_build");
    }
}
