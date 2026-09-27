use std::borrow::Cow;

use crate::{Error, Manifest};

/// Parse a manifest without paying for the `[[files]]` table, keeping only
/// the entries the caller asks for.
///
/// A published manifest is almost entirely its file list: across the 19,189
/// manifests of Common's current set, `[[files]]` is 108 MiB of 113 MiB, and
/// dependency resolution reads almost none of it. This finds the canonical
/// framing in the raw bytes, splices the head onto `[signature]` with only
/// the wanted entries in between, and hands the result to the same strict
/// [`crate::parse`]. Everything outside `[[files]]` is parsed and validated
/// exactly as a full parse would.
///
/// Two classes of entry survive:
///
/// - whatever `keep` accepts, by path;
/// - whatever [`crate::provided_abi_token`] reads -- the realname or soname
///   symlink behind a soname this manifest provides without an explicit
///   `abi` attribute. Dropping those would make a provider look bare, and a
///   bare provider satisfies an interface floor unconditionally, so eliding
///   them would silently relax resolution. The invariant is that
///   `provided_abi_token` answers identically against a head parse and a
///   full one.
///
/// What is elided is *not* validated: a duplicate path or a malformed entry
/// among the skipped files goes unreported. A head parse is a planning
/// input, never grounds to lay files down -- the full parse still runs
/// against every manifest that is actually installed.
///
/// Falls back to a full [`crate::parse`] whenever the bytes do not carry the
/// canonical framing (a hand-written fixture, a reordered section), so the
/// answer is always right and only sometimes fast.
pub fn parse_head(bytes: &[u8], keep: &dyn Fn(&str) -> bool) -> Result<Manifest, Error> {
    let Some(f) = framing(bytes) else {
        return crate::parse(bytes);
    };
    let head = crate::parse(&splice(bytes, &f, &[]))?;
    let realnames = abi_realname_prefixes(&head);
    let wanted: Vec<&[u8]> = entries(&bytes[f.files_start..f.sig_start])
        .filter(|e| match entry_path(e) {
            // An entry whose path cannot be read is kept so the full parse
            // reports it, rather than skipped into silence.
            None => true,
            Some(p) => keep(&p) || realnames.iter().any(|s| abi_relevant(&p, s)),
        })
        .collect();
    if wanted.is_empty() {
        return Ok(head);
    }
    crate::parse(&splice(bytes, &f, &wanted))
}

/// Byte offsets of the `[[files]]` run inside a canonically-written manifest:
/// `files_start` is the `[` of the first `[[files]]` header, `sig_start` the
/// `[` of the trailing `[signature]`.
struct Framing {
    files_start: usize,
    sig_start: usize,
}

/// `\n` anchors both markers to a line start. Only a multi-line string can
/// carry a raw newline, so without one a newline followed by `[` is always a
/// table header, never string content. The canonical writer never emits one.
const FILES_HDR: &[u8] = b"\n[[files]]\n";
const SIG_HDR: &[u8] = b"\n[signature]\n";

fn framing(bytes: &[u8]) -> Option<Framing> {
    if find(bytes, 0, b"\"\"\"").is_some() || find(bytes, 0, b"'''").is_some() {
        return None;
    }
    let files_start = find(bytes, 0, FILES_HDR)? + 1;
    let sig_start = rfind(bytes, SIG_HDR)? + 1;
    if sig_start <= files_start {
        return None;
    }
    // Everything between the two has to be file entries and nothing else, or
    // splicing them out would drop a section the caller still needs.
    only_files_tables(&bytes[files_start..sig_start]).then_some(Framing {
        files_start,
        sig_start,
    })
}

fn only_files_tables(region: &[u8]) -> bool {
    let mut i = 0;
    while i < region.len() {
        if region[i] == b'[' && (i == 0 || region[i - 1] == b'\n') {
            if !region[i..].starts_with(b"[[files]]\n") {
                return false;
            }
            i += b"[[files]]\n".len();
        } else {
            i += 1;
        }
    }
    true
}

/// The `[[files]]` tables of `region`, one slice each, header included.
fn entries(region: &[u8]) -> impl Iterator<Item = &[u8]> {
    let mut at = 0;
    std::iter::from_fn(move || {
        if at >= region.len() {
            return None;
        }
        let start = at;
        let next = find(region, start + 1, FILES_HDR).map_or(region.len(), |i| i + 1);
        at = next;
        Some(&region[start..next])
    })
}

/// The `path` of one entry, borrowed when it needs no unescaping.
fn entry_path(entry: &[u8]) -> Option<Cow<'_, str>> {
    let i = find(entry, 0, b"\npath = \"")?;
    let open = i + b"\npath = \"".len();
    decode_basic(&entry[open..closing_quote(entry, open)?])
}

/// Index of the `"` ending a basic string opened at `from`, skipping escapes.
fn closing_quote(bytes: &[u8], from: usize) -> Option<usize> {
    let mut i = from;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i += 2,
            b'"' => return Some(i),
            b'\n' => return None,
            _ => i += 1,
        }
    }
    None
}

fn decode_basic(raw: &[u8]) -> Option<Cow<'_, str>> {
    let s = std::str::from_utf8(raw).ok()?;
    if !s.contains('\\') {
        return Some(Cow::Borrowed(s));
    }
    let mut out = String::with_capacity(s.len());
    let mut it = s.chars();
    while let Some(c) = it.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match it.next()? {
            '"' => out.push('"'),
            '\\' => out.push('\\'),
            'b' => out.push('\u{08}'),
            't' => out.push('\t'),
            'n' => out.push('\n'),
            'f' => out.push('\u{0c}'),
            'r' => out.push('\r'),
            'u' => {
                let hex: String = (0..4).filter_map(|_| it.next()).collect();
                out.push(char::from_u32(u32::from_str_radix(&hex, 16).ok()?)?);
            }
            'U' => {
                let hex: String = (0..8).filter_map(|_| it.next()).collect();
                out.push(char::from_u32(u32::from_str_radix(&hex, 16).ok()?)?);
            }
            _ => return None,
        }
    }
    Some(Cow::Owned(out))
}

/// Sonames this manifest provides with no `abi` attribute, so
/// [`crate::provided_abi_token`] falls back to reading the file list for
/// their realname.
fn abi_realname_prefixes(head: &Manifest) -> Vec<&str> {
    head.deps
        .provides
        .iter()
        .filter(|(cap, attrs)| cap.namespace.as_str() == "soname" && attrs.abi.is_none())
        .map(|(cap, _)| cap.name.as_str())
        .collect()
}

/// True for a path `provided_abi_token` would inspect for `soname`: the
/// realname (`libfoo.so.1.2.3`) or the symlink standing at the soname.
fn abi_relevant(path: &str, soname: &str) -> bool {
    let base = path.rsplit('/').next().unwrap_or(path);
    base == soname
        || base
            .strip_prefix(soname)
            .is_some_and(|rest| rest.starts_with('.'))
}

fn splice(bytes: &[u8], f: &Framing, keep: &[&[u8]]) -> Vec<u8> {
    let kept: usize = keep.iter().map(|e| e.len()).sum();
    let mut out = Vec::with_capacity(f.files_start + kept + (bytes.len() - f.sig_start));
    out.extend_from_slice(&bytes[..f.files_start]);
    for e in keep {
        out.extend_from_slice(e);
    }
    out.extend_from_slice(&bytes[f.sig_start..]);
    out
}

/// Hunts the needle's first byte and compares the rest -- a `windows()` scan
/// over a 17 MiB manifest is not free.
fn find(hay: &[u8], from: usize, needle: &[u8]) -> Option<usize> {
    let mut at = from;
    while at < hay.len() {
        let nl = at + hay[at..].iter().position(|&b| b == needle[0])?;
        if hay[nl..].starts_with(needle) {
            return Some(nl);
        }
        at = nl + 1;
    }
    None
}

fn rfind(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if hay.len() < needle.len() {
        return None;
    }
    (0..=hay.len() - needle.len()).rfind(|&i| hay[i..].starts_with(needle))
}
