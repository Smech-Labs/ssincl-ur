//! Tiers 2 and 3 of the detection ladder: fuzzy-match a file's bytes
//! against a store of license templates.
//!
//! The askalono `Store` wrapper, the `HIGH_CONFIDENCE`/`LOW_CONFIDENCE`
//! thresholds, and the score-classification ladder are owned by
//! `autobuilder-license` -- the shared license engine. This module is now
//! a thin adapter: it re-exports that crate's types under license-mcp's
//! historical names (`TemplateStore`, `StoreMatchOutcome`) and adapts the
//! matcher's argument order. The askalono machinery lives in exactly one
//! place, so the two crates' verdicts cannot drift.
//!
//! Two stores feed the same matcher (per `docs/components/license-mcp.md`):
//!
//! - **Tier 2** -- the builtin SPDX template corpus (whole license texts:
//!   MIT, Apache-2.0, GPL-3.0, ...). Built via [`builtin_store`] from the
//!   corpus `autobuilder-license` maintains.
//! - **Tier 3** -- license-mcp's own curated header snippets, materialized
//!   from the journal as patterns mature through the lifecycle.
//!
//! The store is the variable; the matcher is shared. Tier 3 (header
//! snippets) may eventually want a lower confidence bar than tier 2
//! (whole-file text); when that recalibration lands, the tier-3 call site
//! switches to `autobuilder_license::match_text_with_thresholds` -- no new
//! matcher, no re-duplicated askalono logic.

pub use autobuilder_license::{
    HIGH_CONFIDENCE, LOW_CONFIDENCE, MatchOutcome as StoreMatchOutcome, PreparedText,
    Store as TemplateStore, builtin_store, ranking_store,
};

/// Match `bytes` (a single file's contents) against `store` and classify
/// the score. Tier-2 and tier-3 share this; the caller picks the store.
///
/// Thin wrapper over [`autobuilder_license::match_text`] with license-mcp's
/// historical `(bytes, store)` argument order. Returns
/// [`StoreMatchOutcome::None`] when the store is empty, the bytes are not
/// valid UTF-8, or the best score is below [`LOW_CONFIDENCE`].
pub fn match_store(bytes: &[u8], store: &TemplateStore) -> StoreMatchOutcome {
    autobuilder_license::match_text(store, bytes)
}

/// Like [`match_store`] but over a [`PreparedText`] tokenized once for
/// the whole per-file ladder, so tiers 2 and 3 (and the containment
/// scan) reuse a single tokenization instead of re-tokenizing the same
/// bytes per tier. Verdict-identical to [`match_store`].
pub fn match_store_prepared(prepared: &PreparedText, store: &TemplateStore) -> StoreMatchOutcome {
    autobuilder_license::match_prepared(store, prepared)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The real MIT SPDX template, embedded inline as a controlled
    /// single-template fixture.
    const MIT_TEMPLATE: &str = "\
MIT License

Copyright (c) <year> <copyright holders>

Permission is hereby granted, free of charge, to any person obtaining a copy of this software and
associated documentation files (the \"Software\"), to deal in the Software without restriction, including
without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the
following conditions:

The above copyright notice and this permission notice shall be included in all copies or substantial
portions of the Software.

THE SOFTWARE IS PROVIDED \"AS IS\", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT
LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO
EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER
IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE
USE OR OTHER DEALINGS IN THE SOFTWARE.
";

    /// A realistic in-the-wild MIT LICENSE file -- placeholders filled in,
    /// slight whitespace and wording drift typical of what upstream ships.
    const MIT_REAL_INSTANCE: &str = "\
MIT License

Copyright (c) 2024 Example Project Contributors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the \"Software\"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED \"AS IS\", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
";

    /// A small synthetic "template" distinct enough from MIT that askalono
    /// should not conflate them.
    const SYNTHETIC_PROSE: &str = "\
This is a custom license. You may use this software for any purpose
provided you grant the original author free pizza in perpetuity. The
software is provided with absolutely no guarantees. If it breaks, you
keep both pieces. If it works, you owe pizza. That is the deal.
";

    fn mit_only_store() -> TemplateStore {
        let mut store = TemplateStore::empty();
        store.add("MIT", MIT_TEMPLATE);
        store
    }

    #[test]
    fn empty_store_returns_none_regardless_of_input() {
        let store = TemplateStore::empty();
        assert!(store.is_empty());
        assert_eq!(match_store(b"", &store), StoreMatchOutcome::None);
        assert_eq!(
            match_store(MIT_REAL_INSTANCE.as_bytes(), &store),
            StoreMatchOutcome::None
        );
    }

    #[test]
    fn store_empty_starts_empty_then_add_grows_len() {
        let mut store = TemplateStore::empty();
        assert_eq!(store.len(), 0);
        assert!(store.is_empty());
        store.add("MIT", MIT_TEMPLATE);
        assert_eq!(store.len(), 1);
        assert!(!store.is_empty());
        store.add("Synthetic", SYNTHETIC_PROSE);
        assert_eq!(store.len(), 2);
    }

    #[test]
    fn add_same_spdx_twice_does_not_double_count() {
        let mut store = TemplateStore::empty();
        store.add("MIT", MIT_TEMPLATE);
        store.add("MIT", MIT_TEMPLATE);
        assert_eq!(store.len(), 1, "duplicate adds must be last-write-wins");
    }

    #[test]
    fn real_mit_instance_matches_template_at_high_confidence() {
        let store = mit_only_store();
        match match_store(MIT_REAL_INSTANCE.as_bytes(), &store) {
            StoreMatchOutcome::Found { spdx, score } => {
                assert_eq!(spdx, "MIT");
                assert!(
                    score >= HIGH_CONFIDENCE,
                    "MIT instance scored {score}, expected >= {HIGH_CONFIDENCE}"
                );
            }
            other => panic!("expected Found(MIT), got {other:?}"),
        }
    }

    #[test]
    fn identical_input_and_template_scores_at_or_near_one() {
        let store = mit_only_store();
        match match_store(MIT_TEMPLATE.as_bytes(), &store) {
            StoreMatchOutcome::Found { spdx, score } => {
                assert_eq!(spdx, "MIT");
                assert!(score >= 0.99, "self-match scored {score}");
            }
            other => panic!("expected Found(MIT), got {other:?}"),
        }
    }

    #[test]
    fn unrelated_prose_does_not_match_mit_template() {
        let store = mit_only_store();
        match match_store(SYNTHETIC_PROSE.as_bytes(), &store) {
            StoreMatchOutcome::None => {}
            other => panic!("synthetic prose unexpectedly matched: {other:?}"),
        }
    }

    #[test]
    fn random_short_text_does_not_match() {
        let store = mit_only_store();
        assert_eq!(
            match_store(b"int main(void) { return 0; }", &store),
            StoreMatchOutcome::None
        );
        assert_eq!(match_store(b"hello, world", &store), StoreMatchOutcome::None);
    }

    #[test]
    fn empty_and_whitespace_input_returns_none() {
        let store = mit_only_store();
        assert_eq!(match_store(b"", &store), StoreMatchOutcome::None);
        assert_eq!(match_store(b"   \n\t\n  \n", &store), StoreMatchOutcome::None);
    }

    #[test]
    fn non_utf8_input_returns_none() {
        let store = mit_only_store();
        let mut bytes = MIT_REAL_INSTANCE.as_bytes().to_vec();
        let mid = bytes.len() / 2;
        bytes[mid] = 0xff;
        bytes.insert(mid, 0xfe);
        assert_eq!(match_store(&bytes, &store), StoreMatchOutcome::None);
    }

    #[test]
    fn multiple_templates_pick_the_winner() {
        let mut store = TemplateStore::empty();
        store.add("MIT", MIT_TEMPLATE);
        store.add("Synthetic", SYNTHETIC_PROSE);
        match match_store(MIT_REAL_INSTANCE.as_bytes(), &store) {
            StoreMatchOutcome::Found { spdx, .. } => assert_eq!(spdx, "MIT"),
            other => panic!("expected Found(MIT), got {other:?}"),
        }
    }

    #[test]
    fn outcome_equality_distinguishes_score() {
        let a = StoreMatchOutcome::LowConfidence { spdx: "MIT".into(), score: 0.6 };
        let b = StoreMatchOutcome::LowConfidence { spdx: "MIT".into(), score: 0.7 };
        let c = StoreMatchOutcome::LowConfidence { spdx: "MIT".into(), score: 0.6 };
        assert_ne!(a, b);
        assert_eq!(a, c);
    }

    #[test]
    fn builtin_store_is_populated_from_autobuilder_license_corpus() {
        let store = builtin_store();
        assert!(!store.is_empty());
        assert_eq!(store.len(), autobuilder_license::CORPUS.len());
    }

    #[test]
    fn builtin_store_matches_a_real_world_mit_file() {
        let store = builtin_store();
        match match_store(MIT_REAL_INSTANCE.as_bytes(), &store) {
            StoreMatchOutcome::Found { spdx, score } => {
                assert_eq!(spdx, "MIT");
                assert!(score >= HIGH_CONFIDENCE, "score {score} below high-confidence");
            }
            other => panic!("expected high-confidence MIT, got {other:?}"),
        }
    }

    #[test]
    fn adapter_flips_argument_order_of_match_text() {
        let store = builtin_store();
        assert_eq!(
            match_store(MIT_REAL_INSTANCE.as_bytes(), &store),
            autobuilder_license::match_text(&store, MIT_REAL_INSTANCE.as_bytes())
        );
    }
}
