use serde::{Deserialize, Serialize};

/// Token audience constant. A PASETO token whose `aud` claim does not
/// equal this value MUST be rejected by the daemon.
pub const TOKEN_AUDIENCE: &str = "autobuilder-pipeline";

/// Role embedded in a PASETO token. A token has exactly one role; a
/// human with multiple roles holds multiple tokens.
///
/// `Curator` is the designer-domain approval role: it decides
/// recipe-level outcomes and authors candidate rules, while the
/// higher-blast-radius rule lifecycle stays with `Admin`. See
/// `docs/design/rbac.md` and `docs/design/autobuilder-pipeline.md#auth-model`.
///
/// `Submitter` sits below `Curator` in the designer domain: it writes
/// candidates and drives builds in closures it created, and decides
/// nothing.
///
/// `Tester` is one test host's credential: it publishes image test results
/// and nothing else, and its `sub` is the host. See
/// `docs/design/image-testing.md`.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Viewer,
    Operator,
    Submitter,
    Curator,
    Admin,
    Signer,
    Tester,
}

/// Scope claim restricting which registries and stage repos a token
/// may touch. Patterns are simple glob: `*` matches everything, `*` at
/// the end matches a prefix (e.g. `dev-*`), bare names match exactly.
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct Scope {
    pub registries: Vec<String>,
    pub stage_repos: Vec<String>,
}

impl Scope {
    pub fn unrestricted() -> Self {
        Scope {
            registries: vec!["*".to_string()],
            stage_repos: vec!["*".to_string()],
        }
    }

    pub fn matches_registry(&self, name: &str) -> bool {
        self.registries.iter().any(|p| glob_match(p, name))
    }

    pub fn matches_stage_repo(&self, name: &str) -> bool {
        self.stage_repos.iter().any(|p| glob_match(p, name))
    }
}

fn glob_match(pattern: &str, name: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    if let Some(prefix) = pattern.strip_suffix('*') {
        return name.starts_with(prefix);
    }
    pattern == name
}

/// Claim set inside a PASETO v4 public token.
///
/// Field names are wire-stable: changing any of these is a major
/// `API_VERSION` bump because token issuance is offline and
/// long-lived tokens must remain parseable. Adding an OPTIONAL field
/// is not such a change -- a token minted before it still verifies --
/// which is what `name` / `email` rely on.
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct TokenClaims {
    /// Subject identifier (operator id, machine id, etc.).
    pub sub: String,
    pub role: Role,
    pub scope: Scope,
    /// Issued-at, unix seconds.
    pub iat: i64,
    /// Expires-at, unix seconds.
    pub exp: i64,
    /// Must equal [`TOKEN_AUDIENCE`].
    pub aud: String,
    /// Human name of the subject. Absent on machine tokens and on any
    /// token minted before this field existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Email of the subject, on the same terms as `name`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
}

impl TokenClaims {
    /// The subject as `Name <email>`, when the token carries both.
    ///
    /// An action that records who took it in something durable outside
    /// the journal -- a promotion commit's author -- requires this and
    /// refuses a token without it. `sub` alone identifies an account,
    /// not a person, and an unattributable commit cannot be fixed after
    /// the fact.
    pub fn identity(&self) -> Option<(&str, &str)> {
        let name = self.name.as_deref().map(str::trim).filter(|s| !s.is_empty())?;
        let email = self.email.as_deref().map(str::trim).filter(|s| !s.is_empty())?;
        Some((name, email))
    }
}
