# dispatch-token

**Layer:** Autobuilder (auth)
**Status:** MVP, `api_stable = false`. See [`STATUS.toml`](../../dispatch-token/STATUS.toml).

## Purpose

The one implementation of the autobuilder's bearer tokens: mint a PASETO
v4 public token over a `TokenClaims` set, verify one and return its
claims, and decide whether a verified claim set may perform an operation
that needs a given role and scope. It also resolves the signing seed and
the verification key from a deployment's keys dir, so every binary that
mints or verifies finds them the same way. The auth model is in
[`docs/design/autobuilder-pipeline.md`](../design/autobuilder-pipeline.md#auth-model)
and the role lattice in [`docs/design/rbac.md`](../design/rbac.md); the
wire types (`Role`, `Scope`, `TokenClaims`, `TOKEN_AUDIENCE`) live in
[`autobuilder-api`](autobuilder-api.md).

## Position in architecture

- **Depends on:** `autobuilder-api`, `rusty_paseto` 0.7 (`v4_public`
  only), `ed25519-dalek`, `hex`, `serde_json`, `thiserror`. No unsafe
  code.
- **Depended on by:** `dispatcher` (`dispatch token-mint` and request
  auth), `dispatch-web`, `dispatch-tui`, `designer`, and the review APIs
  in `cve-mcp`, `license-mcp`, `malware-mcp` and `upstream-resolver`.

## Public API surface

```rust
// Mint (lib.rs)
pub fn mint_with_claims(seed_hex: &str, claims: &TokenClaims) -> Result<String, Error>;
pub fn mint_token(seed_hex: &str, role: Role, sub: &str, exp_secs: i64) -> Result<String, Error>;
pub fn mint_identified(seed_hex: &str, role: Role, sub: &str,
                       name: Option<&str>, email: Option<&str>, exp_secs: i64)
    -> Result<String, Error>;

// Verify and authorize (verify.rs, re-exported at the crate root)
pub struct PasetoVerifier;                       // holds the 32-byte public key
impl PasetoVerifier {
    pub fn from_hex_key(hex: &str) -> Result<Self, Error>;
    pub fn from_bytes(key: [u8; 32]) -> Self;
    pub fn public_key_bytes(&self) -> [u8; 32];
    pub fn verify(&self, bearer: &str) -> Result<TokenClaims, Error>;
}
pub fn role_satisfies(have: Role, want: Role) -> bool;
pub fn authorize(claims: &TokenClaims, required_role: Role,
                 target_registry: Option<&str>, target_stage_repo: Option<&str>)
    -> AuthorizationDecision;                    // Granted | Denied { reason }

// Key files (keyfile.rs)
pub fn resolve_signing_seed(keys_dir: &Path) -> Result<String, String>;
pub fn resolve_signing_seed_quiet(keys_dir: &Path)
    -> Result<(String, Option<PathBuf>), String>;   // Some = legacy file used
pub fn resolve_verify_key(keys_dir: &Path) -> Result<String, String>;

pub enum Error { SeedHex, SeedLength, Clock, Lifetime, Encode, Sign,
                 VerifyKeyHex, VerifyKeyLength, Verify { reason } }
```

## Key invariants

- **Default claims.** `mint_token` / `mint_identified` set scope
  unrestricted, `aud = TOKEN_AUDIENCE`, `iat = now - 30 s` and
  `exp = now + exp_secs`. A lifetime that is not positive, or overflows,
  is `Error::Lifetime`: a token minted dead is refused rather than
  returned. `mint_with_claims` signs the claims verbatim.
- **Verify order.** An optional `Bearer ` prefix is stripped; a token
  that is not `v4.public.<body>[.<footer>]` with a body of at least 86
  characters is refused before `rusty_paseto` sees it (0.7 panics on a
  short body), and any panic from it is caught and reported as a
  verification failure. Then signature, audience, `exp > now` (strict)
  and `iat <= now + 60 s`. A clock before the epoch fails verification.
- **Role lattice.** Every role satisfies itself. `admin` satisfies
  `curator`, `submitter`, `operator` and `viewer`; `curator` satisfies
  `submitter`; `operator`, `curator` and `submitter` satisfy `viewer`.
  `signer` and `tester` are orthogonal: they satisfy only themselves and
  nothing else satisfies them, `admin` included.
- **Scope.** `authorize` checks the role first, then the registry and
  stage-repo targets against the token's scope globs when the caller
  names them.
- **Key files come from the keys dir only.** The seed is `auth.seed`,
  else the legacy `auth-dev.seed.hex`; the verify key is `auth.pub.hex`,
  else `auth-dev.pub.hex`, else `auth-verify.pub.hex`. Only `NotFound`
  falls through to a legacy name, and using one warns on stderr
  (`resolve_signing_seed_quiet` returns the legacy path instead, for a
  caller that owns the terminal, such as dispatch-tui); an empty or
  unreadable file is an error. There is no flag or hex argument
  to point elsewhere.
- **No secret in `Debug`.** `PasetoVerifier` prints a 16-hex-digit key
  fingerprint.

## Testing

Unit tests in each module: seed and key decode boundaries, the lifetime,
`iat` and `exp` windows, malformed and truncated tokens, the full role
lattice, scope matching, and the mint/verify round trip. `keyfile.rs`
tests run against temporary keys dirs.
