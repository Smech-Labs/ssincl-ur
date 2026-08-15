//! Trigger-owned output paths that packages must not ship.
//!
//! Some triggers in the default ruleset generate a specific file at install
//! time. The classic example is `install-info`, which (re)writes the info-page
//! index `/usr/share/info/dir` whenever a package adds or removes a `.info`
//! file. If any individual package were to ship `dir`, every other info-page-
//! shipping package would conflict on it. The right shape is: drop the file
//! from package manifests entirely, and let the trigger materialize it.
//!
//! This list is intentionally narrow -- only paths the trigger writes as a
//! *single file* (not directories whose contents the trigger merely refreshes).
//! `/usr/share/icons`, for example, contains both packaged theme files and the
//! generated `icon-theme.cache`; the cache itself is owned by the trigger but
//! we cannot mass-ghost the whole tree, so it lives in this list explicitly if
//! and when we add it.
//!
//! Entries here must correspond to a `SandboxSpec::write_paths` entry on some
//! rule in [`default_ruleset`](crate::default_ruleset); the
//! `ghost_paths_have_owning_trigger` integration test enforces that link.

pub fn ghost_paths() -> &'static [&'static str] {
    &[
        "/etc/ld.so.cache",
        "/etc/ld.so.cache~",
        "/usr/lib/gdk-pixbuf-2.0/2.10.0/loaders.cache",
        "/usr/share/info/dir",
    ]
}
