// Fuzz target: pkg_fetch::fuzz::split_url_filename, which Auto derives its
// sibling .sha256 and SHA256SUMS URLs from. The parts must rebuild a prefix
// of the input that stops before any query or fragment, the name must be
// one non-empty path segment, and the parent must keep the authority.

#[test]
fn split_url_filename() {
    bolero::check!().for_each(|input: &[u8]| {
        let Ok(input) = std::str::from_utf8(input) else {
            return;
        };
        let Some((parent, file)) = pkg_fetch::fuzz::split_url_filename(input) else {
            return;
        };
        assert!(!file.is_empty());
        assert!(!file.contains(['/', '?', '#']), "{input}");
        assert!(input.starts_with(&format!("{parent}/{file}")), "{input}");
        assert!(!parent.contains(['?', '#']), "{input}");
        assert!(parent.contains("://"), "{input}");
    });
}
