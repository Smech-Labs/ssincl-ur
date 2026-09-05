use std::fmt;

/// Ed25519 public-key fingerprint, format `"ed25519:<64-hex-lowercase>"`.
///
/// Wraps the canonical declared string. Construction via [`parse`]
/// rejects malformed input; `from_pubkey` derives a fingerprint from
/// a [`pkg_sign::PublicKey`] so the catalog parser can compare what
/// the catalog declares against what the orchestrator was launched
/// with.
///
/// [`parse`]: KeyFingerprint::parse
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct KeyFingerprint(String);

impl KeyFingerprint {
    /// Parse a declared `ed25519:<hex>` string. Returns `None` if the
    /// prefix is wrong, the hex length is not 64, or any character is
    /// not an ASCII hex digit.
    pub fn parse(s: &str) -> Option<KeyFingerprint> {
        let rest = s.strip_prefix("ed25519:")?;
        if rest.len() != 64 || !rest.chars().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
        Some(KeyFingerprint(format!(
            "ed25519:{}",
            rest.to_ascii_lowercase()
        )))
    }

    pub fn from_pubkey(pk: &pkg_sign::PublicKey) -> KeyFingerprint {
        KeyFingerprint(format!("ed25519:{}", pkg_sign::encode_pubkey(pk)))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for KeyFingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Target architecture declared in `[catalog].arches`.
///
/// v0 is x86_64 only (aarch64 deferred per project memory).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum Arch {
    X86_64,
}

impl Arch {
    pub fn parse(s: &str) -> Option<Arch> {
        match s {
            "x86_64" => Some(Arch::X86_64),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &str {
        match self {
            Arch::X86_64 => "x86_64",
        }
    }
}

impl fmt::Display for Arch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Stage or release repo name declared in `[[stage_repo]]` /
/// `[[release_repo]]` and referenced by `publishes_to` / `consumes`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RepoName(String);

impl RepoName {
    pub fn new<S: Into<String>>(s: S) -> RepoName {
        RepoName(s.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for RepoName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Recipe-registry or image-registry name declared in
/// `[[recipe_registry]]` / `[[image_registry]]`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RegistryName(String);

impl RegistryName {
    pub fn new<S: Into<String>>(s: S) -> RegistryName {
        RegistryName(s.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for RegistryName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Bootstrap-stage ceiling for a recipe registry, declared in
/// `[[recipe_registry]].stage_max`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    Stage0,
    Stage1,
    Stage2,
    Native,
}

impl Stage {
    pub fn parse(s: &str) -> Option<Stage> {
        match s {
            "stage0" => Some(Stage::Stage0),
            "stage1" => Some(Stage::Stage1),
            "stage2" => Some(Stage::Stage2),
            "native" => Some(Stage::Native),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &str {
        match self {
            Stage::Stage0 => "stage0",
            Stage::Stage1 => "stage1",
            Stage::Stage2 => "stage2",
            Stage::Native => "native",
        }
    }
}

impl fmt::Display for Stage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Registry shape declared in `[[recipe_registry]].shape` and
/// `[[image_registry]].shape`. Mirrors the rule in
/// `docs/design/recipes.md` and `docs/design/images.md`: one shape
/// per registry, no mixing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegistryShape {
    Local,
    Federated,
}

impl RegistryShape {
    pub fn parse(s: &str) -> Option<RegistryShape> {
        match s {
            "local" => Some(RegistryShape::Local),
            "federated" => Some(RegistryShape::Federated),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &str {
        match self {
            RegistryShape::Local => "local",
            RegistryShape::Federated => "federated",
        }
    }
}

impl fmt::Display for RegistryShape {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Pinned reference to a repo snapshot, declared in
/// `[[image_registry]].consumes`. Examples: `"release@2026-05-15"`,
/// `"release@<sha>"`, `"stage:bootstrap-stage1@<run-id>"`.
///
/// This crate keeps the declared string verbatim. Resolving a
/// snapshot to a concrete TUF chain is `pkg-tuf`'s job downstream.
/// [`repo_name`] is provided only so cross-reference validation can
/// check that the named repo is declared.
///
/// [`repo_name`]: RepoSnapshotRef::repo_name
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RepoSnapshotRef(String);

impl RepoSnapshotRef {
    pub fn new<S: Into<String>>(s: S) -> RepoSnapshotRef {
        RepoSnapshotRef(s.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The repo name on the left side of the first `@`. A `stage:`
    /// prefix is stripped; release references return the bare name.
    /// Returns `None` only when that left side is empty -- a leading
    /// `@`, or an empty ref. A ref with no `@` yields the whole
    /// string, which is what `snapshot_id_valid` documents.
    pub fn repo_name(&self) -> Option<&str> {
        let lhs = self.0.split('@').next()?;
        if lhs.is_empty() {
            return None;
        }
        Some(lhs.strip_prefix("stage:").unwrap_or(lhs))
    }

    /// The snapshot identifier on the right of the first `@` -- the
    /// date, sha, or run-id the repo is pinned at (see images.md
    /// `repo_snapshot`). `None` if the ref has no `@`.
    pub fn snapshot_id(&self) -> Option<&str> {
        self.0.split_once('@').map(|(_, rhs)| rhs)
    }

    /// Whether the snapshot identifier is well-formed: present,
    /// non-empty, and a single token of `[A-Za-z0-9._-]` (covers the
    /// date / sha / ULID run-id forms in images.md). A trailing `@`,
    /// a second `@`, or stray punctuation is rejected. A ref with no
    /// `@` returns true here -- absence is reported as DanglingConsumes
    /// upstream. This validates shape only, never existence.
    pub fn snapshot_id_valid(&self) -> bool {
        match self.snapshot_id() {
            None => true,
            Some(id) => {
                !id.is_empty()
                    && id
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
            }
        }
    }
}

impl fmt::Display for RepoSnapshotRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
