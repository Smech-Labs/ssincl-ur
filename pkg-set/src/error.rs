#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid set TOML: {0}")]
    Toml(#[from] toml::de::Error),

    #[error("sets.json (de)serialization: {0}")]
    Json(#[from] serde_json::Error),

    #[error("set name must not be empty")]
    EmptyName,

    // A set's own name is a bare identifier; the '+' is only worn at the
    // reference site. `name = "+dev-tools"` is a mistake, not a nested ref.
    #[error("set name must not carry the '+' sigil: {0}")]
    SigiledName(String),

    // A set is inherently a chain-wide union, so pinning a reference to one
    // repo is meaningless. See package-sets.md "Grammar".
    #[error("set reference must not carry an '@repo' suffix: +{0}")]
    RepoQualifiedRef(String),

    #[error("empty member entry in set +{set}")]
    EmptyMember { set: String },

    // Members are version-blind: the chain answers which N-V-R a name is at,
    // so a member spelling one out would be a pin in curation's clothing.
    #[error("set +{set} member must not carry a version: {member}")]
    VersionedMember { set: String, member: String },

    // Same rule as a nested reference: a set is chain-wide, so a member
    // pinned to one repo is meaningless.
    #[error("set +{set} member must not carry an '@repo' suffix: {member}")]
    RepoQualifiedMember { set: String, member: String },

    // `vim/` names no subpkg and `/minimal` names no package.
    #[error("set +{set} member has an empty name/subpkg coordinate: {member}")]
    EmptyCoordinate { set: String, member: String },

    #[error("unknown set: +{0}")]
    UnknownSet(String),

    #[error("set +{from} references unknown nested set +{referenced}")]
    UnknownNestedSet { from: String, referenced: String },

    // The stack, joined "+a -> +b -> +a", so the loop is legible.
    #[error("cycle in set references: {0}")]
    Cycle(String),

    #[error("set name collides with a package name: {0}")]
    NameCollision(String),
}
