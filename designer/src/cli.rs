//! Shared CLI-shim helpers for the three binaries.

use std::path::PathBuf;

/// The subtree the designer binaries own under the state root.
pub const DATA_SUFFIX: &str = "designer";

/// The designer's data dir for a given deployment layout.
///
/// There is no `<data-root>` argument any more: the tree is
/// `/var/lib/dispatcher/designer`, fixed by the deployment layout. The
/// hidden `--root` the test harness passes re-roots the whole tree, not
/// this one subdir, so a spawned binary stays internally consistent.
pub fn data_dir(layout: &deploy_env::Layout) -> PathBuf {
    layout.component(DATA_SUFFIX)
}

/// The installed system's designer data dir.
pub fn implied_data_dir() -> PathBuf {
    data_dir(&deploy_env::Layout::system())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_designer_owns_one_subtree_of_the_state_root() {
        assert_eq!(implied_data_dir(), PathBuf::from("/var/lib/dispatcher/designer"));
    }

    #[test]
    fn a_test_root_reroots_the_designer_tree_too() {
        let l = deploy_env::Layout::under("/stage");
        assert_eq!(data_dir(&l), PathBuf::from("/stage/var/lib/dispatcher/designer"));
    }
}
