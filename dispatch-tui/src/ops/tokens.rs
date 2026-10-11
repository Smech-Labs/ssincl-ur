//! Mints the long-lived API token `dispatch token-mint` prints, from this deployment's auth seed (rbac.md).

use crate::error::Error;
use autobuilder_api::Role;
use std::path::Path;

/// Every role, in the order the console cycles them, with the one-line
/// answer to "what is this for". Admin first: it is the dashboard default,
/// and the weakest role that both submits builds and approves proposals.
pub const ROLES: [(Role, &str, &str); 7] = [
    (
        Role::Admin,
        "admin",
        "builds and approvals -- the dashboard default",
    ),
    (
        Role::Operator,
        "operator",
        "builds only: submit, rebuild, converge",
    ),
    (
        Role::Curator,
        "curator",
        "approvals only: proposals, blocks",
    ),
    (
        Role::Submitter,
        "submitter",
        "authoring only: writes and builds its own closures",
    ),
    (Role::Viewer, "viewer", "read-only"),
    (Role::Signer, "signer", "signing-farm callbacks"),
    (
        Role::Tester,
        "tester",
        "image-test results; sub is the host name",
    ),
];

/// 100 days, the `dispatch token-mint` default: nothing refreshes a pasted
/// dashboard token, so every lapse is a "token expired" on every page.
pub const DEFAULT_DAYS: u32 = 100;
const MAX_DAYS: u32 = 3650;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub role: usize,
    pub sub: String,
    pub name: String,
    pub email: String,
    pub days: String,
}

impl Default for Request {
    fn default() -> Self {
        Request {
            role: 0,
            sub: String::new(),
            name: String::new(),
            email: String::new(),
            days: DEFAULT_DAYS.to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Minted {
    pub token: String,
    pub role: &'static str,
    pub sub: String,
    pub days: u32,
    /// Minted, but it will not do everything its role suggests.
    pub warning: Option<String>,
}

/// Validate `req` and mint with the seed under `keys_dir`.
pub fn mint(keys_dir: &Path, req: &Request) -> Result<Minted, Error> {
    let (role, role_name, _) = ROLES[req.role % ROLES.len()];
    let sub = req.sub.trim();
    if sub.is_empty() {
        return Err(Error::refused(
            "sub is empty: name who the token is for (a person, or a host for tester)",
        ));
    }
    if role == Role::Tester && !is_host_name(sub) {
        return Err(Error::refused(format!(
            "a tester token names its host, and '{sub}' is not a host name \
             (lowercase letters, digits, '.' and '-', at most 63)"
        )));
    }
    let days: u32 = req
        .days
        .trim()
        .parse()
        .ok()
        .filter(|d| (1..=MAX_DAYS).contains(d))
        .ok_or_else(|| Error::refused(format!("days must be a number from 1 to {MAX_DAYS}")))?;
    let name = Some(req.name.trim()).filter(|s| !s.is_empty());
    let email = Some(req.email.trim()).filter(|s| !s.is_empty());

    // Quiet: an eprintln would land on the raw-mode screen; the Minted view says it.
    let (seed, legacy) = dispatch_token::keyfile::resolve_signing_seed_quiet(keys_dir).map_err(|e| {
        Error::refused(format!(
            "{e} -- the auth seed is readable by the dispatch user and root only; \
             run dispatch-tui as one of them"
        ))
    })?;
    let token = dispatch_token::mint_identified(
        seed.trim(),
        role,
        sub,
        name,
        email,
        i64::from(days) * 86_400,
    )
    .map_err(|e| Error::Mint(e.to_string()))?;

    let warning = (matches!(role, Role::Curator | Role::Admin)
        && (name.is_none() || email.is_none()))
    .then(|| {
        "no name/email: this token cannot approve a promotion into a git-backed \
             registry (the commit would have no author)"
            .to_string()
    });
    let warning = match (legacy, warning) {
        (None, w) => w,
        (Some(p), w) => Some(
            [format!("signed with the legacy seed {}; auth.seed is missing", p.display())]
                .into_iter()
                .chain(w)
                .collect::<Vec<_>>()
                .join("; "),
        ),
    };
    Ok(Minted {
        token,
        role: role_name,
        sub: sub.to_string(),
        days,
        warning,
    })
}

/// The rule the image-test ingest applies to a tester token's sub:
/// `^[a-z0-9][a-z0-9.-]{0,62}$`.
fn is_host_name(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 63
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'.' || *c == b'-')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("auth.seed"), "11".repeat(32)).unwrap();
        dir
    }

    fn req(role: usize, sub: &str) -> Request {
        Request {
            role,
            sub: sub.into(),
            ..Default::default()
        }
    }

    #[test]
    fn an_admin_token_verifies_against_the_deployment_key() {
        let dir = keys();
        let mut r = req(0, "sofar");
        r.name = "Auke Kok".into();
        r.email = "sofar@foo-projects.org".into();
        let m = mint(dir.path(), &r).unwrap();
        assert_eq!(
            (m.role, m.sub.as_str(), m.days),
            ("admin", "sofar", DEFAULT_DAYS)
        );
        assert!(m.warning.is_none());
        let sk = pkg_sign::PrivateKey::from_seed_hex(&"11".repeat(32)).unwrap();
        let pubhex = pkg_sign::encode_pubkey(&sk.public_key());
        let claims = dispatch_token::PasetoVerifier::from_hex_key(&pubhex)
            .unwrap()
            .verify(&m.token)
            .unwrap();
        assert_eq!(claims.role, Role::Admin);
        assert_eq!(claims.sub, "sofar");
        // iat is backdated by the minter's clock-skew slack.
        let lifetime = claims.exp - claims.iat - i64::from(DEFAULT_DAYS) * 86_400;
        assert!((0..=60).contains(&lifetime), "{lifetime}");
    }

    #[test]
    fn an_approving_role_without_an_author_is_minted_with_a_warning() {
        let m = mint(keys().path(), &req(2, "alice")).unwrap();
        assert!(m.warning.unwrap().contains("no name/email"));
        assert!(
            mint(keys().path(), &req(1, "ci"))
                .unwrap()
                .warning
                .is_none()
        );
    }

    #[test]
    fn refusals_name_the_fix() {
        let dir = keys();
        let e = mint(dir.path(), &req(0, "  ")).unwrap_err().to_string();
        assert!(e.contains("sub is empty"), "{e}");
        let e = mint(dir.path(), &req(6, "Build_Host"))
            .unwrap_err()
            .to_string();
        assert!(e.contains("not a host name"), "{e}");
        assert!(mint(dir.path(), &req(6, "build-ur.lan")).is_ok());
        for days in ["0", "x", "3651", ""] {
            let mut r = req(0, "a");
            r.days = days.into();
            let e = mint(dir.path(), &r).unwrap_err().to_string();
            assert!(e.contains("days must be"), "{days}: {e}");
        }
    }

    #[test]
    fn a_host_name_cannot_start_with_punctuation() {
        let dir = keys();
        for sub in ["-host", ".host"] {
            let e = mint(dir.path(), &req(6, sub)).unwrap_err().to_string();
            assert!(e.contains("not a host name"), "{sub}: {e}");
        }
    }

    #[test]
    fn an_approving_role_needs_both_name_and_email() {
        for (name, email) in [("Alice", ""), ("", "alice@example.org")] {
            let mut r = req(2, "alice");
            r.name = name.into();
            r.email = email.into();
            let w = mint(keys().path(), &r).unwrap().warning;
            assert!(w.is_some_and(|w| w.contains("no name/email")), "{name:?} {email:?}");
        }
    }

    #[test]
    fn a_legacy_seed_is_named_in_the_warning() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("auth-dev.seed.hex"), "11".repeat(32)).unwrap();
        let w = mint(dir.path(), &req(2, "alice")).unwrap().warning.unwrap();
        assert!(w.contains("legacy seed") && w.contains("auth-dev.seed.hex"), "{w}");
        assert!(w.contains("no name/email"), "{w}");
    }

    #[test]
    fn an_unreadable_seed_says_who_can_read_it() {
        let dir = tempfile::tempdir().unwrap();
        let e = mint(dir.path(), &req(0, "a")).unwrap_err().to_string();
        assert!(e.contains("run dispatch-tui as"), "{e}");
    }
}
