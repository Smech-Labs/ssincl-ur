//! Each client rule matches the fingerprint of its newest row in
//! `pkg_format::floor`. A rule changed without a row fails here: the fix is
//! the row (docs/design/manifest-schema-register.md, "Changing a client
//! rule"), with `since` the next minor release, so the floor a repo derives
//! keeps clients older than the change from planning with the old rule.

use pkg_format::floor::{newest, Rule};
use sha2::{Digest, Sha256};

fn fingerprint_of(rule: Rule) -> &'static str {
    newest(rule).unwrap_or_else(|| panic!("{rule:?} has no row")).fingerprint
}

fn changed(rule: Rule, live: &str) -> String {
    format!(
        "{rule:?} changed (live fingerprint {live}, newest row {}); add a row to pkg_format::floor::CHANGES \
         and the register, `since` the next minor release",
        fingerprint_of(rule)
    )
}

#[test]
fn subpkg_expansion_matches_its_newest_row() {
    let live = compose_disk::NON_RUNTIME.join(",");
    assert_eq!(live, fingerprint_of(Rule::SubpkgExpansion), "{}", changed(Rule::SubpkgExpansion, &live));
}

/// The ruleset's Debug rendering covers every field a rule has: globs,
/// command, timeout, sandbox, priority.
#[test]
fn the_trigger_ruleset_matches_its_newest_row() {
    let rendering = format!("{:#?}", triggers_core::default_ruleset());
    let live = format!("sha256:{}", hex::encode(Sha256::digest(rendering.as_bytes())));
    assert_eq!(live, fingerprint_of(Rule::TriggerRuleset), "{}", changed(Rule::TriggerRuleset, &live));
}
