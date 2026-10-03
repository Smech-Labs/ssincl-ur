//! Drift guard for the SPA's refusal explainer.
//!
//! `explainActionError` in `static/bundle.js` turns a designer-api
//! promotion refusal into a reason / facts / next-step dialog by
//! recognizing the prose designer writes. That is a string coupling
//! across a crate boundary, and the failure mode is quiet: reword the
//! refusal in `designer` and the dialog silently drops back to the
//! generic renderer, which is exactly the wall of text the explainer
//! exists to replace.
//!
//! So: assert each anchor phrase still appears in BOTH files. A failure
//! here is not a bug in either crate -- it means the refusal was
//! reworded and the matching recognizer in bundle.js needs the same
//! edit. The anchors are deliberately short and chosen to sit on a
//! single source line of `promote.rs`, since Rust's `\`-continuation
//! makes a longer span unmatchable in the source text.

use std::path::PathBuf;

fn read(rel: &str) -> String {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(rel);
    std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("read {}: {e}", p.display()))
}

#[test]
fn designer_refusal_wording_still_matches_the_spa_recognizers() {
    let promote = read("../designer/src/promote.rs");
    let bundle = read("static/bundle.js");

    // Two anchors per gate: designer's is the format string as written
    // in Rust source, the SPA's is the same phrase as written inside a
    // regex literal. They differ where the message interpolates
    // (`{}`) or the regex escapes (`\(s\)`), so neither list can serve
    // for both files.
    for (gate, in_promote, in_bundle) in [
        (
            "soname-abi",
            "links a newer library interface than the",
            "links a newer library interface than the",
        ),
        ("abi-cascade", "bumps an ABI and", "bumps an ABI and"),
        (
            "rustlib-abi",
            "publishes {}, and {} package(s) in",
            r"publishes (.+?), and (\d+) package\(s\) in",
        ),
        (
            "license_scans (needs review)",
            "the license scan for '{name}' needs review",
            r"the license scan for '([^']+)' needs review",
        ),
        (
            "license_scans (no scan)",
            "no completed license scan recorded for",
            "no completed license scan recorded for",
        ),
        (
            "malware_scans (needs review)",
            "the malware scan for '{name}' needs review",
            r"the malware scan for '([^']+)' needs review",
        ),
        (
            "malware_scans (rejected)",
            "was REJECTED (scan",
            r"was REJECTED \(scan",
        ),
        (
            "malware_scans (no scan)",
            "no malware scan recorded for",
            "no malware scan recorded for",
        ),
    ] {
        assert!(
            promote.contains(in_promote),
            "designer/src/promote.rs no longer says {in_promote:?} -- the {gate} refusal was \
             reworded, so explainActionError's recognizer in dispatch-web/static/bundle.js \
             needs the same edit or the dialog quietly falls back to raw prose"
        );
        assert!(
            bundle.contains(in_bundle),
            "dispatch-web/static/bundle.js lost the {gate} recognizer anchor {in_bundle:?}"
        );
    }
}

/// The license and malware recognizers dispatch on the field name before
/// they look at the prose, so a rename there is silent in a way the
/// prose anchors above would not catch.
#[test]
fn the_field_dispatching_recognizers_name_the_gates_designer_raises() {
    let bundle = read("static/bundle.js");
    for gate in ["license_scans", "malware_scans"] {
        assert!(
            bundle.contains(&format!("p.field !== \"{gate}\"")),
            "bundle.js no longer dispatches a recognizer on field {gate:?}"
        );
    }
}

#[test]
fn refusal_gate_names_are_the_ones_the_explainer_expects() {
    // The gate label on the typed error is what tells the explainer a
    // refusal is worth resolving names for. Two variants carry one:
    // `ConfigInvalid { field }` and `Refused { gate }`, which render
    // identically, so either spelling satisfies the SPA.
    let promote = read("../designer/src/promote.rs");
    for gate in [
        "soname-abi",
        "abi-cascade",
        "rustlib-abi",
        "license_scans",
        "malware_scans",
    ] {
        assert!(
            promote.contains(&format!("gate: \"{gate}\""))
                || promote.contains(&format!("field: \"{gate}\"")),
            "designer no longer raises a refusal labelled {gate:?}"
        );
    }
}

/// What actually reaches the SPA is the rendered message: designer has
/// no typed error on the wire, so `parseActionError` recovers the gate
/// label by regex out of the `config field "..." is missing or invalid:`
/// wrapper. Rename a variant's field and the test above catches it;
/// reword that `#[error(...)]` and nothing else would.
#[test]
fn the_refusal_display_still_carries_the_wrapper_the_spa_parses() {
    let error_rs = read("../designer/src/error.rs");
    let bundle = read("static/bundle.js");
    for wrapper in [
        "config field {field:?} is missing or invalid: {reason}",
        "config field {gate:?} is missing or invalid: {reason}",
    ] {
        assert!(
            error_rs.contains(wrapper),
            "designer/src/error.rs no longer renders {wrapper:?} -- parseActionError in \
             dispatch-web/static/bundle.js recovers the gate label from that wrapper by regex, \
             so every refusal dialog would lose its field and fall back to raw prose"
        );
    }
    assert!(
        bundle.contains(r#"config field "([^"]+)" is (?:missing or invalid|invalid):"#),
        "bundle.js lost the parseActionError wrapper regex"
    );
}
