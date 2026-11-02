//! Request-side helpers the `*-api` handlers share: the bearer gate,
//! the Authorization header, the capped body read and query decoding.
//! Each api keeps its own response type; a [`Refusal`] maps onto it.

use std::fmt::Display;
use std::io::Read;

pub const MISSING_AUTHORIZATION: &str = "missing Authorization header";

pub const MAX_REQUEST_BODY: u64 = 1 << 20;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub status: u16,
    pub message: String,
}

impl Refusal {
    fn new(status: u16, message: impl Into<String>) -> Refusal {
        Refusal {
            status,
            message: message.into(),
        }
    }
}

/// 401 for an absent or blank header or one `verify` refuses, 403 for
/// claims `permit` refuses. `verify` sees the raw header value.
pub fn guard<C, E: Display>(
    auth_header: Option<&str>,
    verify: impl FnOnce(&str) -> Result<C, E>,
    permit: impl FnOnce(&C) -> Result<(), String>,
) -> Result<C, Refusal> {
    let bearer = match auth_header {
        Some(b) if !b.trim().is_empty() => b,
        _ => return Err(Refusal::new(401, MISSING_AUTHORIZATION)),
    };
    let claims = verify(bearer).map_err(|e| Refusal::new(401, e.to_string()))?;
    permit(&claims).map_err(|reason| Refusal::new(403, reason))?;
    Ok(claims)
}

pub fn authorization(request: &crate::Request<'_>) -> Option<String> {
    request.header("Authorization").map(str::to_string)
}

/// 413 past `cap` bytes, 400 for a read error or invalid UTF-8.
pub fn read_body(reader: impl Read, cap: u64) -> Result<String, Refusal> {
    let mut buf = Vec::new();
    reader
        .take(cap + 1)
        .read_to_end(&mut buf)
        .map_err(|e| Refusal::new(400, format!("could not read request body: {e}")))?;
    if buf.len() as u64 > cap {
        return Err(Refusal::new(413, format!("request body exceeds {cap} bytes")));
    }
    String::from_utf8(buf)
        .map_err(|e| Refusal::new(400, format!("request body is not valid UTF-8: {e}")))
}

pub fn query_param<'a>(query: &'a str, key: &str) -> Option<&'a str> {
    query
        .split('&')
        .find_map(|kv| kv.split_once('=').filter(|(k, _)| *k == key).map(|(_, v)| v))
}

/// Empty is absent; `+` stays a plus, since encodeURIComponent sends a
/// plus as `%2B` and versions carry one unencoded.
pub fn query_param_decoded(query: &str, key: &str) -> Option<String> {
    pct_decode(query_param(query, key).filter(|v| !v.is_empty())?)
}

/// `None` only for invalid UTF-8.
pub fn pct_decode(raw: &str) -> Option<String> {
    String::from_utf8(pct_decode_bytes(raw)).ok()
}

/// A malformed or truncated escape stays literal.
pub fn pct_decode_bytes(raw: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut rest = raw.as_bytes();
    while let [c, tail @ ..] = rest {
        let (byte, next) = match (*c, tail) {
            (b'%', [h, l, after @ ..]) => hex_pair(*h, *l).map_or((*c, tail), |b| (b, after)),
            _ => (*c, tail),
        };
        out.push(byte);
        rest = next;
    }
    out
}

fn hex_pair(hi: u8, lo: u8) -> Option<u8> {
    let nib = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    Some(nib(hi)? * 16 + nib(lo)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gate(auth: Option<&str>) -> Result<String, Refusal> {
        guard(
            auth,
            |b| match b {
                "Bearer good" | "Bearer viewer" => Ok(b.to_string()),
                _ => Err(format!("bad token {b}")),
            },
            |c: &String| match c.as_str() {
                "Bearer good" => Ok(()),
                _ => Err("viewer cannot write".to_string()),
            },
        )
    }

    #[test]
    fn a_missing_or_blank_authorization_header_is_401_without_verifying() {
        for auth in [None, Some(""), Some(" "), Some("  \t")] {
            let r = guard(auth, |_| -> Result<(), String> { panic!("verified {auth:?}") }, |_| Ok(()));
            assert_eq!(r, Err(Refusal::new(401, "missing Authorization header")), "{auth:?}");
        }
    }

    #[test]
    fn a_token_verify_refuses_is_401_with_its_reason_and_skips_permit() {
        let r = guard(Some(" x "), |b| Err::<(), _>(format!("bad [{b}]")), |_| panic!("permitted"));
        assert_eq!(r, Err(Refusal::new(401, "bad [ x ]")));
    }

    #[test]
    fn verified_claims_permit_refuses_are_403_and_granted_ones_pass_through() {
        assert_eq!(gate(Some("Bearer viewer")), Err(Refusal::new(403, "viewer cannot write")));
        assert_eq!(gate(Some("Bearer good")), Ok("Bearer good".to_string()));
        assert_eq!(gate(Some("Bearer nope")), Err(Refusal::new(401, "bad token Bearer nope")));
    }

    #[test]
    fn authorization_reads_the_header_case_insensitively() {
        fn auth(headers: &[(&str, &str)]) -> Option<String> {
            let mut raw = b"GET / HTTP/1.1\r\n".to_vec();
            for (k, v) in headers {
                raw.extend_from_slice(format!("{k}: {v}\r\n").as_bytes());
            }
            raw.extend_from_slice(b"\r\n");
            let mut reader = std::io::BufReader::new(&raw[..]);
            let head = crate::request::read_head(&mut reader).unwrap().unwrap();
            authorization(&crate::request::request(head, &mut reader))
        }
        assert_eq!(auth(&[]), None);
        assert_eq!(auth(&[("X-Other", "a")]), None);
        let first = auth(&[
            ("X-Other", "a"),
            ("authorization", "Bearer t"),
            ("Authorization", "second"),
        ]);
        assert_eq!(first.as_deref(), Some("Bearer t"));
    }

    #[test]
    fn read_body_accepts_exactly_the_cap_and_refuses_one_byte_more() {
        assert_eq!(MAX_REQUEST_BODY, 1 << 20);
        let cap = MAX_REQUEST_BODY as usize;
        assert_eq!(read_body(&b"{}"[..], MAX_REQUEST_BODY).as_deref(), Ok("{}"));
        assert_eq!(read_body(vec![b'a'; cap].as_slice(), MAX_REQUEST_BODY).map(|b| b.len()), Ok(cap));
        for len in [cap + 1, 2 << 20] {
            let r = read_body(vec![b' '; len].as_slice(), MAX_REQUEST_BODY);
            assert_eq!(r, Err(Refusal::new(413, "request body exceeds 1048576 bytes")), "{len}");
        }
        assert_eq!(read_body(&b"abcd"[..], 3), Err(Refusal::new(413, "request body exceeds 3 bytes")));
        assert_eq!(read_body(&b"abc"[..], 3).as_deref(), Ok("abc"));
    }

    #[test]
    fn read_body_refuses_invalid_utf8_and_a_failed_read_with_400() {
        let r = read_body(&[0xffu8, 0xfe][..], MAX_REQUEST_BODY).unwrap_err();
        assert_eq!(r.status, 400);
        assert!(r.message.starts_with("request body is not valid UTF-8: "), "{}", r.message);
        struct Broken;
        impl Read for Broken {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("torn"))
            }
        }
        assert_eq!(read_body(Broken, 8), Err(Refusal::new(400, "could not read request body: torn")));
    }

    #[test]
    fn query_param_takes_the_first_exact_key() {
        assert_eq!(query_param("a=1&limit=7&limit=8", "limit"), Some("7"));
        assert_eq!(query_param("limit=", "limit"), Some(""));
        assert_eq!(query_param("xlimit=1&limit", "limit"), None);
        assert_eq!(query_param("", "limit"), None);
        assert_eq!(query_param("a=b=c", "a"), Some("b=c"));
    }

    #[test]
    fn percent_decoding_survives_malformed_input() {
        let d = |q: &str| query_param_decoded(q, "v");
        assert_eq!(d("v=2.0.16%2Bzstd").as_deref(), Some("2.0.16+zstd"));
        assert_eq!(d("v=plain").as_deref(), Some("plain"));
        assert_eq!(d("v=1.0+git").as_deref(), Some("1.0+git"));
        assert_eq!(d("v=100%").as_deref(), Some("100%"));
        assert_eq!(d("v=a%zzb").as_deref(), Some("a%zzb"));
        assert_eq!(d("v=%4").as_deref(), Some("%4"));
        assert_eq!(d("v=%FF"), None);
        assert_eq!(d("v="), None);
        assert_eq!(d("status=Clean"), None);
        assert_eq!(pct_decode("A%20OR%20B").as_deref(), Some("A OR B"));
        assert_eq!(pct_decode("%zz%2").as_deref(), Some("%zz%2"));
        assert_eq!(pct_decode("%4g%41").as_deref(), Some("%4gA"));
        assert_eq!(pct_decode_bytes("%ff%C3%a9"), [0xff, 0xc3, 0xa9]);
    }

    #[test]
    fn every_byte_escapes_in_either_case() {
        for b in 0..=255u8 {
            assert_eq!(pct_decode_bytes(&format!("%{b:02X}")), [b], "{b}");
            assert_eq!(pct_decode_bytes(&format!("%{b:02x}")), [b], "{b}");
        }
    }

    fn encode_uri_component(s: &str) -> String {
        s.bytes()
            .map(|b| match b {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'!' | b'~' | b'*' | b'\'' | b'(' | b')' => {
                    (b as char).to_string()
                }
                _ => format!("%{b:02X}"),
            })
            .collect()
    }

    proptest::proptest! {
        #[test]
        fn pct_decode_round_trips_encode_uri_component(s in "\\PC*") {
            let e = encode_uri_component(&s);
            proptest::prop_assert_eq!(pct_decode(&e), Some(s.clone()));
            proptest::prop_assert_eq!(query_param_decoded(&format!("a=1&k={e}&b=2"), "k"), Some(s).filter(|v| !v.is_empty()));
        }

        #[test]
        fn pct_decode_never_panics(s in "[%0-9a-fA-FxZ\\x{80}-\\x{10FFFF}]{0,24}") {
            let _ = pct_decode(&s);
        }
    }
}
