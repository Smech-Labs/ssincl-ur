//! askalono store built at runtime from plain-text templates: reviewable, no cache blob, no download.

use std::collections::HashSet;

use askalono::{Store as Inner, TextData};

use crate::corpus::CORPUS;
use crate::Error;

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

    /// [`Store::add`] keeping only n-gram match data: enough for scoring, a fraction of the memory,
    /// but `optimize_bounds` / `white_out` need the dropped text.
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

    /// Load every `<spdx-id>.txt` in `dir` in sorted order, skipping `deprecated_*`, exception ids
    /// (not valid verdicts) and byte-identical texts (askalono breaks score ties nondeterministically,
    /// so the first id, `-only` over `-or-later`, wins). Returns the count loaded; an unreadable dir
    /// (including a missing one) or file is an error, a file vanishing mid-scan is skipped.
    pub fn extend_from_reference_dir(&mut self, dir: &std::path::Path) -> Result<usize, Error> {
        self.extend_from_reference_dir_inner(dir, false, true)
    }

    /// [`Store::extend_from_reference_dir`] for a ranking store: match-data only, and exceptions are
    /// kept since a reviewer shortlist never becomes a verdict.
    pub fn extend_from_reference_dir_for_ranking(
        &mut self,
        dir: &std::path::Path,
    ) -> Result<usize, Error> {
        self.extend_from_reference_dir_inner(dir, true, false)
    }

    fn extend_from_reference_dir_inner(
        &mut self,
        dir: &std::path::Path,
        include_exceptions: bool,
        keep_text: bool,
    ) -> Result<usize, Error> {
        let io_err = |path: &std::path::Path, source| Error::Io {
            path: path.to_path_buf(),
            source,
        };
        let entries = std::fs::read_dir(dir).map_err(|e| io_err(dir, e))?;
        let mut names = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|e| io_err(dir, e))?;
            if let Ok(name) = entry.file_name().into_string() {
                names.push(name);
            }
        }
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
            let path = dir.join(&name);
            let text = match std::fs::read_to_string(&path) {
                Ok(text) => text,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(io_err(&path, e)),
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
        Ok(loaded)
    }
}

pub fn builtin_store() -> Store {
    let mut store = Store::empty();
    for (name, text) in CORPUS {
        store.add(name, text);
    }
    store
}

/// The bundled corpus as a match-data-only ranking store for [`crate::rank_prepared`].
pub fn ranking_store() -> Store {
    let mut store = Store::empty();
    for (name, text) in CORPUS {
        store.add_match_only(name, text);
    }
    store
}
