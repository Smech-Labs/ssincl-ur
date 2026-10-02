#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid set TOML: {0}")]
    Toml(#[from] toml::de::Error),

    #[error("sets.json (de)serialization: {0}")]
    Json(#[from] serde_json::Error),

    #[error("set name must not be empty")]
    EmptyName,

    // The '+' is only worn at the reference site, never in a set's own name.
    #[error("set name must not carry the '+' sigil: {0}")]
    SigiledName(String),

    // A set is a chain-wide union, so pinning a reference to one repo is meaningless.
    #[error("invalid set name {name:?}: {reason}")]
    InvalidSetName { name: String, reason: String },

    #[error("set +{set} references an invalid set name +{reference}: {reason}")]
    InvalidSetRef { set: String, reference: String, reason: String },

    #[error("set reference must not carry an '@repo' suffix: +{0}")]
    RepoQualifiedRef(String),

    #[error("empty member entry in set +{set}")]
    EmptyMember { set: String },

    // Members are version-blind: a version here would be a pin in disguise.
    #[error("set +{set} member must not carry a version: {member}")]
    VersionedMember { set: String, member: String },

    // Same rule as a nested reference: a member is chain-wide.
    #[error("set +{set} member must not carry an '@repo' suffix: {member}")]
    RepoQualifiedMember { set: String, member: String },

    // `vim/` names no subpkg and `/minimal` names no package.
    #[error("set +{set} member has an empty name/subpkg coordinate: {member}")]
    EmptyCoordinate { set: String, member: String },

    #[error("set +{set} member {member:?} is not a valid name or name/subpkg: {reason}")]
    InvalidMember { set: String, member: String, reason: String },

    #[error("unknown set: +{0}")]
    UnknownSet(String),

    #[error("set +{from} references unknown nested set +{referenced}")]
    UnknownNestedSet { from: String, referenced: String },

    // The stack, joined "+a -> +b -> +a", so the loop is legible.
    #[error("cycle in set references: {0}")]
    Cycle(String),

    #[error("set +{root} nests more than {limit} levels deep at +{set}")]
    SetTooDeep { root: String, set: String, limit: usize },

    #[error("set name collides with a package name: {0}")]
    NameCollision(String),
}
