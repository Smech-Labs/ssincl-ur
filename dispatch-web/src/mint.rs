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
