use serde::{Deserialize, Serialize};

/// A recipe identifier. Newtyped so API positions can't be
/// confused with package names or arbitrary strings.
#[derive(
    Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct RecipeName(pub String);

impl RecipeName {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<String> for RecipeName {
    fn from(s: String) -> Self {
        RecipeName(s)
    }
}

impl From<&str> for RecipeName {
    fn from(s: &str) -> Self {
        RecipeName(s.to_string())
    }
}

/// A built-package identifier as it appears in the stage repo.
/// Conventionally "name/subpkg" (matching `pkg-format`'s
/// `Deps::requires` key shape) but kept opaque here.
#[derive(
    Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct PackageName(pub String);

impl PackageName {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<String> for PackageName {
    fn from(s: String) -> Self {
        PackageName(s)
    }
}

impl From<&str> for PackageName {
    fn from(s: &str) -> Self {
        PackageName(s.to_string())
    }
}
