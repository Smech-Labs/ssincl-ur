//! Thin wrapper around `dispatch_token::mint_token` for the
//! Viewer-role case. Kept as a named public entry point because the
//! dispatch-web spec documents it (see
//! `docs/components/dispatch-web.md#public-api-surface`).

use autobuilder_api::Role;

use crate::error::Error;

pub fn mint_viewer_token(seed_hex: &str, exp_secs: i64) -> Result<String, Error> {
    dispatch_token::mint_token(seed_hex, Role::Viewer, "dispatch-web", exp_secs)
        .map_err(|e| Error::Server(format!("mint viewer token: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_SEED_HEX: &str =
        "21a0d63be9b11875478252cc443b5bdd9759b214f0df92e160a9b7a7ec6ca933";

    #[test]
    fn mints_a_v4_public_token() {
        let token = mint_viewer_token(TEST_SEED_HEX, 3600).expect("mint");
        assert!(token.starts_with("v4.public."), "got {token}");
    }

    #[test]
    fn surfaces_seed_errors_as_server_error() {
        let err = mint_viewer_token("zzzz", 3600).unwrap_err();
        assert!(matches!(err, Error::Server(_)));
    }
}

/// A viewer credential that stays valid for the life of the process.
///
/// The token used to be minted once at startup and frozen into a
/// `String`. A dispatch-web up longer than the token's lifetime then
/// handed every proxied request an expired credential, and unauthenticated
/// SPA reads started failing until someone restarted the service --
/// silently, because nothing re-checked it. Lengthening the lifetime only
/// moves that cliff; the process holds the seed, so it can simply mint
/// again.
#[derive(Debug)]
pub enum ViewerToken {
    /// Supplied by an operator as `keys/viewer.token`. Cannot be renewed:
    /// there is no seed behind it, only the token itself.
    Fixed(String),
    /// Minted in-process from the auth seed, and re-minted on demand.
    Minted {
        seed_hex: String,
        lifetime_secs: i64,
        cached: std::sync::Mutex<Cached>,
    },
}

#[derive(Debug)]
pub struct Cached {
    token: String,
    /// When to mint the next one. Deliberately well before expiry: a
    /// token handed out at the last moment can lapse mid-flight.
    renew_at: std::time::Instant,
}

impl ViewerToken {
    pub fn fixed(token: String) -> Self {
        ViewerToken::Fixed(token)
    }

    pub fn minted(seed_hex: String, lifetime_secs: i64) -> Result<Self, Error> {
        let token = mint_viewer_token(&seed_hex, lifetime_secs)?;
        Ok(ViewerToken::Minted {
            cached: std::sync::Mutex::new(Cached {
                token,
                renew_at: Self::next_renewal(lifetime_secs),
            }),
            seed_hex,
            lifetime_secs,
        })
    }

    /// Renew at half the lifetime, so a request never carries a token
    /// with less than half its life left.
    fn next_renewal(lifetime_secs: i64) -> std::time::Instant {
        let half = (lifetime_secs.max(2) / 2) as u64;
        std::time::Instant::now() + std::time::Duration::from_secs(half)
    }

    /// The bearer value for an outbound request, minting a fresh one if
    /// the cached token is due for renewal. A mint failure keeps serving
    /// the existing token rather than dropping authorization entirely:
    /// the old one is still valid until its own expiry, which is strictly
    /// better than sending none.
    pub fn bearer(&self) -> String {
        match self {
            ViewerToken::Fixed(t) => t.clone(),
            ViewerToken::Minted {
                seed_hex,
                lifetime_secs,
                cached,
            } => {
                let mut c = match cached.lock() {
                    Ok(c) => c,
                    Err(poisoned) => poisoned.into_inner(),
                };
                if std::time::Instant::now() >= c.renew_at {
                    match mint_viewer_token(seed_hex, *lifetime_secs) {
                        Ok(fresh) => {
                            c.token = fresh;
                            c.renew_at = Self::next_renewal(*lifetime_secs);
                        }
                        Err(e) => eprintln!(
                            "dispatch-web: viewer token renewal failed ({e}); \
                             serving the current one until it expires"
                        ),
                    }
                }
                c.token.clone()
            }
        }
    }
}

#[cfg(test)]
mod renewal_tests {
    use super::*;

    const SEED: &str = "21a0d63be9b11875478252cc443b5bdd9759b214f0df92e160a9b7a7ec6ca933";

    #[test]
    fn a_fixed_token_is_returned_verbatim_and_never_renewed() {
        // An operator-supplied viewer.token has no seed behind it, so it
        // cannot be re-minted; handing back exactly what was given is the
        // only honest behaviour.
        let t = ViewerToken::fixed("v4.public.operator-supplied".into());
        assert_eq!(t.bearer(), "v4.public.operator-supplied");
        assert_eq!(t.bearer(), "v4.public.operator-supplied");
    }

    #[test]
    fn a_minted_token_is_stable_until_it_is_due() {
        let t = ViewerToken::minted(SEED.into(), 24 * 3600).unwrap();
        assert_eq!(t.bearer(), t.bearer(), "must not re-mint on every request");
    }

    #[test]
    fn a_minted_token_renews_once_due() {
        // The bug this exists for: dispatch-web minted once at startup and
        // served that token forever, so a process outliving the lifetime
        // handed out an expired credential and unauthenticated reads began
        // failing with nothing re-checking. A lifetime of 2s renews at 1s.
        let t = ViewerToken::minted(SEED.into(), 2).unwrap();
        let first = t.bearer();
        std::thread::sleep(std::time::Duration::from_millis(1_100));
        let second = t.bearer();
        assert_ne!(first, second, "expected a freshly minted token once due");
    }
}
