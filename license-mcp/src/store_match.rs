//! Tiers 2 and 3 of the detection ladder: fuzzy-match a file's
//! bytes against a Store of license templates via askalono.
//!
//! Per `docs/components/license-mcp.md`, two stores feed the
//! same matching machinery:
//!
//! - **Tier 2** -- the builtin SPDX template store (whole license
//!   texts: MIT, Apache-2.0, GPL-3.0, etc.). The corpus is the
//!   one `autobuilder-license` already maintains in
//!   `autobuilder-license/licenses/`; that crate becomes a dep
//!   when the workspace-join lands.
//! - **Tier 3** -- license-mcp's own curated corpus of header
//!   snippets, persisted in the journal as patterns mature
//!   through the candidate -> proposed -> curated lifecycle.
//!
//! The store is the variable; the matcher is shared. Same
//! confidence thresholds apply: HIGH gates an "auto-accept"
//! match, LOW gates a "human review" match, anything below is
//! ignored.
//!
//! The `askalono` dep is wrapped in this module's `TemplateStore`
//! so it does not leak into license-mcp's public API. Callers
//! see `TemplateStore::new()` / `.add()` / `.len()` and the
//! match outcome; the askalono types stay internal.

use askalono::{Store as InnerStore, TextData};

/// Match score at or above which a template hit is treated as
/// authoritative ("auto-accept"). Mirrors the threshold
/// `autobuilder-license` uses so the two crates' verdicts stay
/// consistent when both inspect the same file.
pub const HIGH_CONFIDENCE: f32 = 0.9;

/// Match score at or above which a template hit is surfaced for
/// human review but not auto-accepted. Below this, the file is
/// treated as not-a-license-text and the matcher returns
/// [`StoreMatchOutcome::None`].
pub const LOW_CONFIDENCE: f32 = 0.5;

/// A populated store of license templates.
///
/// Thin wrapper over `askalono::Store` -- exists so license-mcp
/// can swap the matching engine later without breaking callers
/// and so the askalono dep stays internal.
#[derive(Default)]
pub struct TemplateStore {
    inner: InnerStore,
}

impl TemplateStore {
    /// Create an empty store. Add templates with [`add`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Build the tier-2 store from autobuilder-license's bundled SPDX
    /// corpus -- the reviewed plain-text license templates. This is what
    /// the server loads at startup so whole-license-text files match
    /// without an agent round-trip.
    pub fn builtin() -> Self {
        let mut store = Self::new();
        for &(spdx, text) in autobuilder_license::CORPUS {
            store.add(spdx, text);
        }
        store
    }

    /// Insert a template. `spdx` is the canonical SPDX
    /// identifier (or, for tier-3 header snippets, the SPDX
    /// expression the agent decided the snippet represents);
    /// `text` is the verbatim template body askalono will fuzzy-
    /// match against.
    ///
    /// Calling `add` with the same `spdx` twice overwrites the
    /// previous template -- askalono's underlying `add_license`
    /// is last-write-wins.
    pub fn add(&mut self, spdx: &str, text: &str) {
        self.inner
            .add_license(spdx.to_string(), TextData::from(text));
    }

    /// Number of distinct templates loaded.
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// `true` when no templates are loaded.
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }
}

/// Outcome of fuzzy-matching a single file's bytes against a
/// [`TemplateStore`].
///
/// Three variants, intentionally not a `Result`: a low-confidence
/// match is a *state* the caller propagates into the per-file
/// report (and possibly surfaces in the UI as "review this") --
/// not an error to propagate via `?`.
#[derive(Debug, Clone, PartialEq)]
pub enum StoreMatchOutcome {
    /// No template matched at or above [`LOW_CONFIDENCE`], or
    /// the input bytes were not valid UTF-8. The caller falls
    /// through to the next detection tier.
    None,
    /// A template matched between [`LOW_CONFIDENCE`] and
    /// [`HIGH_CONFIDENCE`]. License-mcp records the candidate
    /// SPDX + score so the agent / aggregator can decide
    /// whether the match is good enough -- typical use is to
    /// surface the file for human review, not to auto-accept.
    LowConfidence { spdx: String, score: f32 },
    /// A template matched at or above [`HIGH_CONFIDENCE`].
    /// License-mcp treats this as the file's license verdict
    /// for the current tier.
    Found { spdx: String, score: f32 },
}

/// Match `bytes` (a single file's contents) against `store` and
/// classify the score.
///
/// Tier-2 and tier-3 share this implementation; the caller picks
/// which store goes in.
///
/// Returns [`StoreMatchOutcome::None`] when:
///   - the store is empty (no templates to match against)
///   - the bytes are not valid UTF-8 (askalono operates on `&str`
///     and a non-UTF-8 file would need lossy conversion; for
///     whole-license-text matching the safer call is to fall
///     through to the next tier rather than match against a
///     corrupted decoding)
///   - the best match score is below [`LOW_CONFIDENCE`]
pub fn match_store(bytes: &[u8], store: &TemplateStore) -> StoreMatchOutcome {
    if store.is_empty() {
        return StoreMatchOutcome::None;
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        return StoreMatchOutcome::None;
    };
    // askalono's analyze returns a single best match with score
    // and name. A score of 0.0 with no useful name happens for
    // gibberish / very short inputs; the threshold check below
    // covers both the "below low" and "empty result" cases.
    let m = store.inner.analyze(&TextData::from(text));
    if m.score >= HIGH_CONFIDENCE {
        StoreMatchOutcome::Found {
            spdx: m.name.to_string(),
            score: m.score,
        }
    } else if m.score >= LOW_CONFIDENCE {
        StoreMatchOutcome::LowConfidence {
            spdx: m.name.to_string(),
            score: m.score,
        }
    } else {
        StoreMatchOutcome::None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The real MIT SPDX template, embedded inline so the
    /// scaffold doesn't ship a `licenses/` corpus directory.
    /// This is the same text `autobuilder-license/licenses/
    /// MIT.txt` ships; once the workspace-join lands we will
    /// reuse that corpus instead of duplicating it here.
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

    /// A realistic in-the-wild MIT LICENSE file -- placeholders
    /// filled in, slight whitespace and wording drift typical of
    /// what upstream projects actually ship.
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

    /// A small synthetic "template" that's distinct enough from
    /// MIT that askalono shouldn't conflate them. Used for the
    /// "wrong-template doesn't match" assertion.
    const SYNTHETIC_PROSE: &str = "\
This is a custom license. You may use this software for any purpose
provided you grant the original author free pizza in perpetuity. The
software is provided with absolutely no guarantees. If it breaks, you
keep both pieces. If it works, you owe pizza. That is the deal.
";

    fn mit_only_store() -> TemplateStore {
        let mut store = TemplateStore::new();
        store.add("MIT", MIT_TEMPLATE);
        store
    }

    #[test]
    fn empty_store_returns_none_regardless_of_input() {
        let store = TemplateStore::new();
        assert!(store.is_empty());
        assert_eq!(match_store(b"", &store), StoreMatchOutcome::None);
        assert_eq!(
            match_store(MIT_REAL_INSTANCE.as_bytes(), &store),
            StoreMatchOutcome::None
        );
    }

    #[test]
    fn store_new_starts_empty_then_add_grows_len() {
        let mut store = TemplateStore::new();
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
        let mut store = TemplateStore::new();
        store.add("MIT", MIT_TEMPLATE);
        store.add("MIT", MIT_TEMPLATE);
        assert_eq!(store.len(), 1, "duplicate adds must be last-write-wins");
    }

    #[test]
    fn real_mit_instance_matches_template_at_high_confidence() {
        // The load-bearing tier-2 case: an in-the-wild MIT file
        // matches the SPDX MIT template above HIGH_CONFIDENCE.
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
        // Sanity: feeding the template back to itself must
        // produce a near-perfect score. If this drops below
        // HIGH_CONFIDENCE the underlying askalono behavior has
        // shifted and our thresholds need re-thinking.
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
        // A wholly unrelated text must NOT produce a Found
        // verdict. The synthetic "free pizza" license shares
        // nothing with MIT structurally; askalono should score
        // it well below LOW_CONFIDENCE.
        let store = mit_only_store();
        match match_store(SYNTHETIC_PROSE.as_bytes(), &store) {
            StoreMatchOutcome::None => {}
            StoreMatchOutcome::LowConfidence { spdx, score } => {
                panic!(
                    "synthetic prose surprisingly matched {spdx} at {score}; \
                     either askalono got more permissive or the test prose \
                     is accidentally MIT-ish"
                );
            }
            StoreMatchOutcome::Found { spdx, score } => {
                panic!("synthetic prose matched {spdx} at {score} -- false positive");
            }
        }
    }

    #[test]
    fn random_short_text_does_not_match() {
        let store = mit_only_store();
        assert_eq!(
            match_store(b"int main(void) { return 0; }", &store),
            StoreMatchOutcome::None
        );
        assert_eq!(
            match_store(b"hello, world", &store),
            StoreMatchOutcome::None
        );
    }

    #[test]
    fn empty_input_returns_none() {
        let store = mit_only_store();
        assert_eq!(match_store(b"", &store), StoreMatchOutcome::None);
    }

    #[test]
    fn whitespace_only_input_returns_none() {
        let store = mit_only_store();
        assert_eq!(
            match_store(b"   \n\t\n  \n", &store),
            StoreMatchOutcome::None
        );
    }

    #[test]
    fn non_utf8_input_returns_none() {
        // license-mcp's "scan every file" rule includes binary
        // files. Tier 2 expects whole-text license inputs; a
        // file that isn't valid UTF-8 falls through to None,
        // letting later tiers (or the residue resolver) decide.
        let store = mit_only_store();
        let mut bytes = MIT_REAL_INSTANCE.as_bytes().to_vec();
        // Corrupt the middle with an invalid UTF-8 sequence.
        let mid = bytes.len() / 2;
        bytes[mid] = 0xff;
        bytes.insert(mid, 0xfe);
        assert_eq!(match_store(&bytes, &store), StoreMatchOutcome::None);
    }

    #[test]
    fn multiple_templates_pick_the_winner() {
        // With both MIT and an unrelated template loaded, an MIT
        // input still matches MIT (not the unrelated one).
        let mut store = TemplateStore::new();
        store.add("MIT", MIT_TEMPLATE);
        store.add("Synthetic", SYNTHETIC_PROSE);
        match match_store(MIT_REAL_INSTANCE.as_bytes(), &store) {
            StoreMatchOutcome::Found { spdx, .. } => {
                assert_eq!(
                    spdx, "MIT",
                    "best-match must be MIT, not the unrelated Synthetic template"
                );
            }
            other => panic!("expected Found(MIT), got {other:?}"),
        }
    }

    #[test]
    fn outcome_equality_distinguishes_score() {
        // The PartialEq derive must include score; two LowConfidence
        // outcomes with different scores must NOT compare equal.
        // Pins the enum's behavior so callers can pattern-match
        // safely.
        let a = StoreMatchOutcome::LowConfidence {
            spdx: "MIT".into(),
            score: 0.6,
        };
        let b = StoreMatchOutcome::LowConfidence {
            spdx: "MIT".into(),
            score: 0.7,
        };
        let c = StoreMatchOutcome::LowConfidence {
            spdx: "MIT".into(),
            score: 0.6,
        };
        assert_ne!(a, b);
        assert_eq!(a, c);
    }

    #[test]
    fn deterministic_repeat_runs_yield_identical_outcomes() {
        // Determinism is a stated invariant -- same input + same
        // store + same library version must produce the same
        // verdict. Run the match three times and compare.
        let store = mit_only_store();
        let first = match_store(MIT_REAL_INSTANCE.as_bytes(), &store);
        let second = match_store(MIT_REAL_INSTANCE.as_bytes(), &store);
        let third = match_store(MIT_REAL_INSTANCE.as_bytes(), &store);
        assert_eq!(first, second);
        assert_eq!(second, third);
    }

    #[test]
    fn builtin_store_is_populated_from_autobuilder_license_corpus() {
        // Tier 2 is no longer empty: the server loads the reviewed
        // SPDX corpus from autobuilder-license at startup.
        let store = TemplateStore::builtin();
        assert!(!store.is_empty());
        assert_eq!(store.len(), autobuilder_license::CORPUS.len());
    }

    #[test]
    fn builtin_store_matches_a_real_world_mit_file() {
        // The whole point of wiring tier 2: an in-the-wild MIT LICENSE
        // matches without any agent round-trip.
        let store = TemplateStore::builtin();
        match match_store(MIT_REAL_INSTANCE.as_bytes(), &store) {
            StoreMatchOutcome::Found { spdx, score } => {
                assert_eq!(spdx, "MIT");
                assert!(score >= HIGH_CONFIDENCE, "score {score} below high-confidence");
            }
            other => panic!("expected high-confidence MIT, got {other:?}"),
        }
    }
}
