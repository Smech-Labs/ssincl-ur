//! Load designer's bundled classification-rule corpus into the
//! journal.
//!
//! Used by the `designer seed-classification-corpus` subcommand.
//! Idempotent: rules whose slug already exists in the journal are
//! skipped; new ones land as `kind = classification`, `state =
//! candidate`. Operators promote individual rules via the MCP
//! `rule_promote` tool once they've reviewed them.
//!
//! The corpus text is checked into the repo at
//! `designer/fixtures/classification-corpus.toml`. The TOML form
//! is the source of truth; this loader parses it and re-emits the
//! `condition` and `mutation` fields as the JSON strings the
//! journal columns expect.

use serde::Deserialize;

use crate::error::Error;
use crate::id::RuleId;
use crate::journal::Journal;
use crate::model::RuleKind;
use crate::rows::NewKnowledgeRule;
use crate::runner::{
    parse_emit_patch_hint, parse_emit_suggestion, parse_rule_mutation_build_deps,
    parse_rule_mutation_set_serial,
};

/// Bundled corpus text. Shipped in the binary so a fresh
/// installation doesn't need to chase a file on disk.
pub const BUNDLED_CORPUS: &str =
    include_str!("../fixtures/classification-corpus.toml");

#[derive(Debug, Deserialize)]
struct CorpusFile {
    rules: Vec<CorpusRule>,
}

#[derive(Debug, Deserialize)]
struct CorpusRule {
    slug: String,
    description: String,
    kind: String,
    condition: String,
    mutation: String,
}

/// What happened during a seed run. The TUI / CLI surfaces the
/// counts (and the slugs themselves on demand) so an operator
/// can see at a glance which rules joined the candidate pool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeedOutcome {
    /// Rules newly inserted as candidates, in input order.
    pub inserted: Vec<(String, RuleId)>,
    /// Rules whose slug already existed in the journal; skipped
    /// to keep the call idempotent.
    pub skipped: Vec<String>,
}

/// Load classification rules from `text` (TOML in the fixture
/// schema) into `journal`. Idempotent over rule slug. See
/// [`BUNDLED_CORPUS`] for the in-binary default.
pub fn seed_classification_corpus(
    journal: &Journal,
    text: &str,
) -> Result<SeedOutcome, Error> {
    let file: CorpusFile = toml::from_str(text).map_err(|e| Error::ConfigInvalid {
        field: "classification-corpus.toml",
        reason: format!("parse: {e}"),
    })?;
    let mut outcome = SeedOutcome {
        inserted: Vec::new(),
        skipped: Vec::new(),
    };
    for entry in file.rules {
        if journal.rule_by_slug(&entry.slug)?.is_some() {
            outcome.skipped.push(entry.slug);
            continue;
        }
        let kind: RuleKind = entry
            .kind
            .parse()
            .map_err(|msg: String| Error::ConfigInvalid {
                field: "classification-corpus.toml [rule].kind",
                reason: format!("{}: {msg}", entry.slug),
            })?;
        // Cheap shape validation so a typo in the fixture
        // surfaces as a load-time error rather than a rule that
        // never fires. The matcher + emit parser are the
        // authoritative validators; here we just call them and
        // surface their error with the slug attached.
        serde_json::from_str::<serde_json::Value>(&entry.condition).map_err(|e| {
            Error::ConfigInvalid {
                field: "classification-corpus.toml [rule].condition",
                reason: format!("{}: parse: {e}", entry.slug),
            }
        })?;
        match kind {
            RuleKind::Classification => {
                // Accept either classification body shape:
                //   {emit_suggestion: {...}} -> dependency proposal
                //   {emit_patch_hint: {...}} -> PatchHint block
                let suggestion_ok = parse_emit_suggestion(&entry.mutation).is_ok();
                let patch_hint_ok = parse_emit_patch_hint(&entry.mutation).is_ok();
                if !suggestion_ok && !patch_hint_ok {
                    return Err(Error::ConfigInvalid {
                        field: "classification-corpus.toml [rule].mutation",
                        reason: format!(
                            "{}: unrecognized classification body shape; expected \
                             {{emit_suggestion: {{...}}}} or {{emit_patch_hint: {{...}}}}",
                            entry.slug
                        ),
                    });
                }
            }
            RuleKind::Mutation => {
                // Accept either recognized mutation body shape:
                //   {add_build_deps: [...]}            (or the
                //     legacy {set: {build_deps: [...]}} variant)
                //   {set_overrides_build_serial: bool}
                // Reject if neither parser recognizes the body so
                // a typo surfaces at load time rather than as a
                // silent no-op when the rule fires.
                let deps_ok = parse_rule_mutation_build_deps(&entry.mutation).is_ok();
                let serial_ok = parse_rule_mutation_set_serial(&entry.mutation).is_ok();
                if !deps_ok && !serial_ok {
                    return Err(Error::ConfigInvalid {
                        field: "classification-corpus.toml [rule].mutation",
                        reason: format!(
                            "{}: unrecognized mutation body shape; expected \
                             {{add_build_deps: [...]}} or \
                             {{set_overrides_build_serial: bool}}",
                            entry.slug
                        ),
                    });
                }
            }
        }
        let id = journal.insert_rule(&NewKnowledgeRule {
            slug: entry.slug.clone(),
            description: entry.description,
            condition: entry.condition,
            mutation: entry.mutation,
            budget_class: None,
            kind: Some(kind),
            derived_from_block_id: None,
        })?;
        outcome.inserted.push((entry.slug, id));
    }
    Ok(outcome)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundled_corpus_loads_into_empty_journal() {
        let j = Journal::open_in_memory().unwrap();
        let outcome = seed_classification_corpus(&j, BUNDLED_CORPUS).unwrap();
        // Seven worked-example rules from the design doc, the
        // libNAME-not-found catch added after the mpc / mpfr
        // surfacing, `repro-retry-serial` (kind=mutation), and
        // `repro-ar-nondeterministic` (classification, emit_patch_hint).
        assert_eq!(outcome.inserted.len(), 9);
        assert!(outcome.skipped.is_empty());
        // All landed as candidate state. Most are Classification;
        // `repro-retry-serial` is the lone Mutation.
        for (slug, id) in &outcome.inserted {
            let r = j.get_rule(id).unwrap().unwrap();
            assert_eq!(&r.slug, slug);
            let expected = if slug == "repro-retry-serial" {
                RuleKind::Mutation
            } else {
                RuleKind::Classification
            };
            assert_eq!(r.kind, expected, "slug={slug}");
            assert_eq!(r.state, crate::model::RuleState::Candidate);
        }
    }

    #[test]
    fn seed_is_idempotent() {
        let j = Journal::open_in_memory().unwrap();
        let first = seed_classification_corpus(&j, BUNDLED_CORPUS).unwrap();
        assert_eq!(first.inserted.len(), 9);
        let second = seed_classification_corpus(&j, BUNDLED_CORPUS).unwrap();
        assert!(second.inserted.is_empty());
        assert_eq!(second.skipped.len(), 9);
    }

    #[test]
    fn seed_skips_only_matching_slugs() {
        // Pre-insert one of the corpus slugs; the rest still load.
        let j = Journal::open_in_memory().unwrap();
        j.insert_rule(&NewKnowledgeRule {
            slug: "link-error-lreadline".into(),
            description: "operator-authored".into(),
            condition: r#"{"verdict":"fail_link"}"#.into(),
            mutation: r#"{"emit_suggestion":{"name_template":"readline"}}"#.into(),
            budget_class: None,
            kind: Some(RuleKind::Classification),
            derived_from_block_id: None,
        })
        .unwrap();
        let outcome = seed_classification_corpus(&j, BUNDLED_CORPUS).unwrap();
        assert_eq!(outcome.inserted.len(), 8);
        assert_eq!(outcome.skipped, vec!["link-error-lreadline".to_string()]);
    }

    #[test]
    fn seed_rejects_malformed_condition_json() {
        let j = Journal::open_in_memory().unwrap();
        let bad = r#"
[[rules]]
slug = "broken"
description = "x"
kind = "classification"
condition = "this is not json"
mutation = '{"emit_suggestion":{"name_template":"x"}}'
"#;
        let err = seed_classification_corpus(&j, bad).unwrap_err();
        match err {
            Error::ConfigInvalid { reason, .. } => {
                assert!(reason.contains("broken"), "got: {reason}");
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn seed_rejects_mismatched_kind_and_body() {
        let j = Journal::open_in_memory().unwrap();
        let bad = r#"
[[rules]]
slug = "wrong-shape"
description = "kind=mutation but body is emit_suggestion"
kind = "mutation"
condition = '{"verdict":"fail_link"}'
mutation = '{"emit_suggestion":{"name_template":"x"}}'
"#;
        let err = seed_classification_corpus(&j, bad).unwrap_err();
        match err {
            Error::ConfigInvalid { field, .. } => {
                assert_eq!(field, "classification-corpus.toml [rule].mutation");
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn seed_corpus_rule_conditions_match_a_realistic_log_line() {
        // Smoke test that the fixture's regexes actually fire
        // against the kind of log lines they're written for.
        // Exercising the matcher end-to-end keeps the fixture
        // and the matcher honest about each other.
        use crate::model::AttemptVerdict;
        let j = Journal::open_in_memory().unwrap();
        seed_classification_corpus(&j, BUNDLED_CORPUS).unwrap();
        let rules = j
            .list_rules_by_state(crate::model::RuleState::Candidate)
            .unwrap();
        let by_slug: std::collections::HashMap<&str, &crate::rows::KnowledgeRule> =
            rules.iter().map(|r| (r.slug.as_str(), r)).collect();

        // Pick a representative rule + a log line it must match.
        let pairs = [
            (
                "link-error-generic-l",
                AttemptVerdict::FailLink,
                "ld.lld: error: cannot find -lreadline",
            ),
            (
                "configure-pkg-check-modules-missing",
                AttemptVerdict::FailConfigure,
                "configure: error: No package 'libxml-2.0' found",
            ),
            (
                "configure-header-not-found",
                AttemptVerdict::FailConfigure,
                "checking for readline/readline.h... no",
            ),
            (
                "configure-ac-prog-yacc-missing",
                AttemptVerdict::FailConfigure,
                "checking for yacc... no",
            ),
            (
                // Surfaced by the mpc 1.4.1 build whose
                // AC_CHECK_LIB-style probe emitted this exact line.
                // Without this rule, every libNAME-not-found
                // failure surfaced as a novel_failure with no
                // auto-suggestion -- operator had to hand-edit
                // build_deps every time.
                "configure-libname-not-found",
                AttemptVerdict::FailConfigure,
                "configure: error: libmpfr not found or uses a different ABI",
            ),
            (
                // bzip2-class repro failure: archive created with a
                // non-deterministic ar flag cluster.
                "repro-ar-nondeterministic",
                AttemptVerdict::FailRepro,
                "ar cru libbz2.a blocksort.o huffman.o ",
            ),
        ];
        for (slug, verdict, log) in pairs {
            let r = by_slug.get(slug).expect(slug);
            let cond: serde_json::Value =
                serde_json::from_str(&r.condition).expect("valid JSON");
            let m = crate::runner::rule_condition_matches(&cond, verdict, Some(log));
            assert!(
                m.is_some(),
                "rule {slug:?} should match log {log:?} under verdict {verdict:?}"
            );
        }
    }
}
