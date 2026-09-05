//! Local deployment-paths endpoint.
//!
//! `GET /local/paths` -- the conventional directories of this deployment,
//! read from `deploy_env::Layout` (the compiled-in constants
//! `docs/design/deployment-layout.md` specifies). Nothing here touches the
//! disk: these are where a repo, a trust anchor and a registry BELONG, not
//! what exists.
//!
//! The topology editor's create forms need them. Without this the SPA had to
//! guess a directory from the existing nodes and fall back to a hard-coded
//! literal when they disagreed -- and that literal was a deployment root the
//! project has since moved off, so the one form that most needed a correct
//! suggestion offered a stale one.

use std::sync::Arc;

use serde::Serialize;

/// Read-side handle: the resolved layout. `None` when dispatch-web was
/// launched without a data-dir.
#[derive(Clone, Default)]
pub struct LocalPaths {
    pub layout: Option<Arc<deploy_env::Layout>>,
}

/// Every directory a create form can suggest into, absolute and
/// prefix-resolved.
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct PathsView {
    /// Stage repo roots: `<statedir>/repos`. A repo sits at `<repos>/<name>`,
    /// or `<repos>/<stream>/<name>` when it belongs to a stream.
    pub repos: String,
    /// Recipe registries: `<statedir>/recipes/<name>`.
    pub recipes: String,
    /// Pinned TUF anchors: `<catalog>/trust/<Name>.root.json`.
    pub trust: String,
}

pub fn load_view(layout: &deploy_env::Layout) -> PathsView {
    PathsView {
        repos: layout.repos().display().to_string(),
        recipes: layout.recipes().display().to_string(),
        trust: layout.catalog().join("trust").display().to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn view_reports_the_conventional_dirs() {
        let v = load_view(&deploy_env::Layout::system());
        assert_eq!(v.repos, "/var/lib/dispatcher/repos");
        assert_eq!(v.recipes, "/var/lib/dispatcher/recipes");
        assert_eq!(v.trust, "/var/lib/dispatcher/catalog/trust");
    }

    #[test]
    fn a_prefixed_layout_reports_prefixed_dirs() {
        let v = load_view(&deploy_env::Layout::under("/tmp/x"));
        assert_eq!(v.repos, "/tmp/x/var/lib/dispatcher/repos");
        assert_eq!(v.trust, "/tmp/x/var/lib/dispatcher/catalog/trust");
    }
}
