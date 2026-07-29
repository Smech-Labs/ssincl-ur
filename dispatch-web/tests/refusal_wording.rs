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

#[test]
fn refusal_gate_names_are_the_ones_the_explainer_expects() {
    // The `field` of the typed error is what tells the explainer a
    // refusal is worth resolving names for. These are designer's own
    // constants; a rename lands here before it lands in a dialog.
    let promote = read("../designer/src/promote.rs");
    for gate in ["soname-abi", "abi-cascade", "rustlib-abi"] {
        assert!(
            promote.contains(&format!("field: \"{gate}\"")),
            "designer no longer raises ConfigInvalid {{ field: {gate:?} }}"
        );
    }
}
