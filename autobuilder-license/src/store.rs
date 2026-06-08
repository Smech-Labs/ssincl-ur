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

/// A populated license-template store.
pub struct Store {
    inner: Inner,
    /// Verbatim text of every template added, used to drop byte-identical
    /// duplicates in [`Store::extend_from_reference_dir`].
    seen_texts: HashSet<String>,
}

impl Store {
    /// Create an empty store. Tests use this to inject minimal corpora.
    pub fn empty() -> Self {
        Self {
            inner: Inner::new(),
            seen_texts: HashSet::new(),
        }
    }

    /// Add a single template. `name` should be a canonical SPDX identifier.
    pub fn add(&mut self, name: &str, text: &str) {
        self.inner
            .add_license(name.to_string(), TextData::from(text));
        self.seen_texts.insert(text.to_string());
    }

    /// Number of distinct SPDX templates loaded.
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// Whether the store has no templates.
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    /// Borrow the underlying askalono store for analysis.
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
            if spdx::exception_id(id).is_some() {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(dir.join(&name)) else {
                continue;
            };
            if self.seen_texts.contains(&text) {
                continue;
            }
            self.add(id, &text);
            loaded += 1;
        }
        loaded
    }
}

/// Return a [`Store`] populated from the bundled SPDX template corpus.
pub fn builtin_store() -> Store {
    let mut store = Store::empty();
    for (name, text) in CORPUS {
        store.add(name, text);
    }
    store
}
