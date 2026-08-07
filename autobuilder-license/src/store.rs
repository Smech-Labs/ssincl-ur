//! Template store. Wraps an `askalono::Store` populated from the bundled
//! `licenses/<spdx-id>.txt` corpus.
//!
//! The corpus and runtime population are intentional: a checked-in pre-built
//! askalono cache would be an unreviewable binary blob, while a build-time
//! download is reproducibility-hostile. Plain-text templates give us
//! human-reviewable diffs and a deterministic Store.

use std::collections::HashSet;

use askalono::{Store as Inner, TextData};

use crate::corpus::CORPUS;

pub struct Store {
    inner: Inner,
    /// Verbatim text of every template added, used to drop byte-identical
    /// duplicates in [`Store::extend_from_reference_dir`].
    seen_texts: HashSet<String>,
}

impl Store {
    /// Tests use this to inject minimal corpora.
    pub fn empty() -> Self {
        Self {
            inner: Inner::new(),
            seen_texts: HashSet::new(),
        }
    }

    /// `name` should be a canonical SPDX identifier.
    pub fn add(&mut self, name: &str, text: &str) {
        self.inner
            .add_license(name.to_string(), TextData::from(text));
        self.seen_texts.insert(text.to_string());
    }

    /// Like [`Store::add`] but keeps only askalono's n-gram match data,
    /// dropping the normalized and processed text copies. Scoring
    /// ([`crate::rank_prepared`], `analyze`) reads the n-grams alone;
    /// only `optimize_bounds` / `white_out` need the text back. A
    /// ranking-only store built this way costs a fraction of the
    /// resident memory of a full one -- material when a long-lived
    /// server holds a second copy of the whole SPDX list.
    pub fn add_match_only(&mut self, name: &str, text: &str) {
        self.inner
            .add_license(name.to_string(), TextData::from(text).without_text());
        self.seen_texts.insert(text.to_string());
    }

    pub fn len(&self) -> usize {
        self.inner.len()
    }

    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    pub fn inner(&self) -> &Inner {
        &self.inner
    }

    /// Extend the store with every `<spdx-id>.txt` reference text in
    /// `dir` (the operator-seeded SPDX license-list set, see
    /// `make license-corpus`). `deprecated_*` ids and SPDX *exception*
    /// ids are skipped, files are loaded in sorted name order for
    /// determinism, and a missing or unreadable directory is a no-op.
    /// Returns the number of texts loaded.
    ///
    /// SPDX exceptions (`Linux-syscall-note`, `GCC-exception-3.1`, ...)
    /// ship as their own `<id>.txt` in the reference set but are not
    /// standalone licenses: a bare exception id is not a valid SPDX
    /// license expression. Loaded into the matcher they let a source
    /// file whose dominant text is the exception note win an id that
    /// then fails to parse downstream and aborts the whole package
    /// build. The matcher only classifies license *texts*; pairing a
    /// license with its `WITH <exception>` is autobuilder-core's
    /// preamble-reader job.
    ///
    /// Byte-identical texts already in the store are dropped: SPDX ships
    /// the same license body under distinct ids (every `-only`/`-or-later`
    /// pair, plus other equivalents). askalono scores such templates
    /// identically, and its `analyze` resolves the top-score tie with a
    /// parallel *unstable* sort -- a non-deterministic winner that leaks
    /// into manifests and fails the reproducibility gate. Keeping only the
    /// first id for any given text (sorted order, so `-only` wins over
    /// `-or-later`) removes the tie at the source; resolving `-only` vs
    /// `-or-later` is autobuilder-core's preamble-reader job, not the
    /// matcher's.
    pub fn extend_from_reference_dir(&mut self, dir: &std::path::Path) -> usize {
        self.extend_from_reference_dir_inner(dir, false, true)
    }

    /// [`Store::extend_from_reference_dir`] for a *ranking* store rather
    /// than the scan ladder: exception texts are kept and templates are
    /// stored match-data-only.
    ///
    /// The exception skip above exists because a bare exception id is
    /// not a valid license expression and must never become a file's
    /// verdict. A ranking store never produces a verdict -- it offers a
    /// human a shortlist of reference texts to eyeball -- and there the
    /// exceptions are exactly what is wanted: a source file carrying
    /// `BSD-3-Clause WITH PCRE2-exception` needs the reviewer to reach
    /// the `PCRE2-exception` body, and the review UI already composes
    /// the `WITH` rider rather than booking the exception alone.
    pub fn extend_from_reference_dir_for_ranking(&mut self, dir: &std::path::Path) -> usize {
        self.extend_from_reference_dir_inner(dir, true, false)
    }

    fn extend_from_reference_dir_inner(
        &mut self,
        dir: &std::path::Path,
        include_exceptions: bool,
        keep_text: bool,
    ) -> usize {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return 0;
        };
        let mut names: Vec<String> = entries
            .flatten()
            .filter_map(|e| e.file_name().into_string().ok())
            .collect();
        names.sort();
        let mut loaded = 0usize;
        for name in names {
            let Some(id) = name.strip_suffix(".txt") else {
                continue;
            };
            if id.starts_with("deprecated_") {
                continue;
            }
            if !include_exceptions && spdx::exception_id(id).is_some() {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(dir.join(&name)) else {
                continue;
            };
            if self.seen_texts.contains(&text) {
                continue;
            }
            if keep_text {
                self.add(id, &text);
            } else {
                self.add_match_only(id, &text);
            }
            loaded += 1;
        }
        loaded
    }
}

pub fn builtin_store() -> Store {
    let mut store = Store::empty();
    for (name, text) in CORPUS {
        store.add(name, text);
    }
    store
}

/// The bundled corpus as a *ranking* store: match-data only, and the
/// seed for [`Store::extend_from_reference_dir_for_ranking`]. Feeds
/// [`crate::rank_prepared`]; never a scan verdict.
pub fn ranking_store() -> Store {
    let mut store = Store::empty();
    for (name, text) in CORPUS {
        store.add_match_only(name, text);
    }
    store
}
