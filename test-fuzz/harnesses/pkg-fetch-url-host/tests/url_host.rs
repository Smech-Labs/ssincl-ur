// Fuzz target: pkg_fetch::fuzz::url_host, the host an allowed-hosts policy
// is checked against. Differential against the url crate, which is what
// ureq dials: an accepted URL carries no userinfo, and the host pkg-fetch
// checks is the host url parses, lowercased, IPv6 without brackets.

#[test]
fn url_host() {
    bolero::check!().for_each(|input: &[u8]| {
        let Ok(input) = std::str::from_utf8(input) else {
            return;
        };
        let Ok(host) = pkg_fetch::fuzz::url_host(input) else {
            return;
        };
        let parsed = url::Url::parse(input).expect("url_host accepted what url refuses");
        assert!(parsed.username().is_empty() && parsed.password().is_none(), "{input}");
        let dialled = parsed.host_str().expect("url_host found a host url did not");
        let dialled = dialled.trim_start_matches('[').trim_end_matches(']');
        assert_eq!(host, dialled.to_ascii_lowercase(), "{input}");
    });
}
