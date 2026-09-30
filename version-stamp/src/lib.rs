//! The single point every Ur Project binary reads its own version from.
//!
//! Depend on this crate and use [`VERSION`] instead of
//! `env!("CARGO_PKG_VERSION")`, which only ever says `0.0.0`: the workspace
//! version is a placeholder, and the version that means something is the git
//! tag. `build.rs` resolves it once here; see `src/pick.rs` for the source order.

#[cfg(test)]
mod pick;

/// The version of this Ur Project build: the release tag in a `make dist`
/// tarball, the `git describe` of the checkout in a dev build.
pub const VERSION: &str = env!("UR_VERSION");

/// `<component>/<version>`, for HTTP User-Agent strings and MCP server info.
pub fn stamp(component: &str) -> String {
    format!("{component}/{VERSION}")
}
