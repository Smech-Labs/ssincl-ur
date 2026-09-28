// Fuzz target: pkg_fetch::fuzz::detached_signature, the armored-then-
// binary parse and Binary-type check GpgSig runs on a .sig an upstream (or
// a redirect target) serves. No verification: crypto correctness lives in
// pkg-fetch's unit tests. A panic here would take designer down on a
// hostile .sig.

#[test]
fn detached_signature() {
    bolero::check!().for_each(|input: &[u8]| {
        let _ = pkg_fetch::fuzz::detached_signature(input);
    });
}
