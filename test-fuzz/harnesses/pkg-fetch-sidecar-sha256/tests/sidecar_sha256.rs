// Fuzz target: pkg_fetch::fuzz::sidecar_sha256, the reader Auto runs on a
// sibling .sha256 and on SHA256SUMS -- GNU lines, BSD --tag lines, a bare
// digest. Input: the file name, a newline, then the body.
//
// Anything it returns must be a 64-char lowercase hex digest that the body
// really contains.

#[test]
fn sidecar_sha256() {
    bolero::check!().for_each(|input: &[u8]| {
        let input = String::from_utf8_lossy(input);
        let (filename, body) = input.split_once('\n').unwrap_or((&input, ""));
        if let Some(hex) = pkg_fetch::fuzz::sidecar_sha256(body, filename) {
            assert_eq!(hex.len(), 64);
            assert!(hex.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
            assert!(body.to_ascii_lowercase().contains(&hex));
        }
    });
}
