//! Template store. Wraps an `askalono::Store` populated from the bundled
//! `licenses/<spdx-id>.txt` corpus.
//!
//! The corpus and runtime population are intentional: a checked-in pre-built
//! askalono cache would be an unreviewable binary blob, while a build-time
//! download is reproducibility-hostile. Plain-text templates give us
//! human-reviewable diffs and a deterministic Store.

use askalono::{Store as Inner, TextData};

use crate::corpus::CORPUS;

/// A populated license-template store.
pub struct Store {
    inner: Inner,
}

impl Store {
    /// Create an empty store. Tests use this to inject minimal corpora.
    pub fn empty() -> Self {
        Self {
            inner: Inner::new(),
        }
    }

    /// Add a single template. `name` should be a canonical SPDX identifier.
    pub fn add(&mut self, name: &str, text: &str) {
        self.inner
            .add_license(name.to_string(), TextData::from(text));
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
}

/// Return a [`Store`] populated from the bundled SPDX template corpus.
pub fn builtin_store() -> Store {
    let mut store = Store::empty();
    for (name, text) in CORPUS {
        store.add(name, text);
    }
    store
}
