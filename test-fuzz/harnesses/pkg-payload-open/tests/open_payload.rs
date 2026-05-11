// Fuzz target: pkg_payload::open(...).verify_only() over adversarial
// tar.zst bytes paired with a fixed reference manifest.
//
// The reference manifest is the 03-symlink fixture (regular file + two
// symlinks); it exercises the regular-file SHA-256 streaming path and the
// symlink/target validation branches inside the reader. Inputs that fail
// zstd decode, tar parse, per-file size bounds, or path-safety checks all
// return Err -- those are the error paths we want to fuzz. The harness
// only fails on panics, which is exactly the contract pkg-payload must
// uphold against attacker-controlled payload bytes.
//
// The manifest is fixed and trusted: in production it arrives via the
// signed metadata pipeline (pkg-tuf -> pkg-sign -> pkg-format). The
// adversarial surface for pkg-payload is the .pkg-data blob, not the
// manifest, so that's what we mutate here.

const REFERENCE_MANIFEST: &[u8] = include_bytes!("../fixtures/manifest.toml");

#[test]
fn open_payload() {
    let manifest = pkg_format::parse(REFERENCE_MANIFEST)
        .expect("reference manifest fixture must parse");
    bolero::check!().for_each(|input: &[u8]| {
        let cursor = std::io::Cursor::new(input);
        let mut reader = pkg_payload::open(cursor, &manifest);
        let _ = reader.verify_only();
    });
}
