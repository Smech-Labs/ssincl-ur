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
    // A newer schema's framing is not this one's; refuse before looking for it.
    crate::schema::REPO.check_range(crate::schema::declared(bytes)?)?;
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

/// Both markers are whole lines, never the first one. Only a multi-line string
/// can carry a raw newline, so without one a line starting with `[` is always
/// a table header, never string content. The canonical writer never emits one.
const FILES_HDR: &[u8] = b"[[files]]\n";
const SIG_HDR: &[u8] = b"[signature]\n";

fn framing(bytes: &[u8]) -> Option<Framing> {
    if find(bytes, b"\"\"\"").is_some() || find(bytes, b"'''").is_some() {
        return None;
    }
    let mut files_start = None;
    let mut first_other = None;
    let mut sig_start = None;
    for (at, line) in lines(bytes).skip(1) {
        if line == FILES_HDR {
            files_start.get_or_insert(at);
        } else if files_start.is_some() && line.first() == Some(&b'[') {
            first_other.get_or_insert(at);
        }
        if line == SIG_HDR {
            sig_start = Some(at);
        }
    }
    // Everything between the two has to be file entries and nothing else, or
    // splicing them out would drop a section the caller still needs.
    let sig_start = sig_start.filter(|&s| first_other == Some(s))?;
    Some(Framing {
        files_start: files_start?,
        sig_start,
    })
}

/// Each line of `bytes`, newline included, with its offset.
fn lines(bytes: &[u8]) -> impl Iterator<Item = (usize, &[u8])> {
    let mut off = 0;
    bytes.split_inclusive(|&b| b == b'\n').map(move |line| {
        let at = off;
        off += line.len();
        (at, line)
    })
}

/// The `[[files]]` tables of `region`, one slice each, header included.
fn entries(region: &[u8]) -> impl Iterator<Item = &[u8]> {
    let mut start = 0;
    lines(region)
        .filter(|&(_, line)| line == FILES_HDR)
        .map(|(at, _)| at)
        .chain(std::iter::once(region.len()))
        .map(move |end| {
            let entry = &region[start..end];
            start = end;
            entry
        })
        .filter(|entry| !entry.is_empty())
}

/// The `path` of one entry, borrowed when it needs no unescaping.
fn entry_path(entry: &[u8]) -> Option<Cow<'_, str>> {
    let i = find(entry, b"\npath = \"")?;
    let open = i + b"\npath = \"".len();
    decode_basic(&entry[open..closing_quote(entry, open)?])
}

/// Index of the `"` ending a basic string opened at `from`, skipping escapes.
fn closing_quote(bytes: &[u8], from: usize) -> Option<usize> {
    let mut escaped = false;
    for (i, &b) in bytes.iter().enumerate().skip(from) {
        match b {
            _ if escaped => escaped = false,
            b'\\' => escaped = true,
            b'"' => return Some(i),
            b'\n' => return None,
            _ => {}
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
    let base = crate::basename(path);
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
fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.iter()
        .enumerate()
        .find(|&(i, &b)| b == needle[0] && hay[i..].starts_with(needle))
        .map(|(i, _)| i)
}
