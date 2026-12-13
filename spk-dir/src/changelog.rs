//! `spk/changelog`, in the Debian changelog format. Only the top entry's
//! header is interpreted: it carries the package name and `version-release`.

use crate::{Error, Result, WriteOptions};

pub(crate) struct Top {
    pub name: String,
    pub version: String,
    pub release: u32,
}

/// Parse the header of the newest entry:
/// `name (version-release) distribution; urgency=medium`.
pub(crate) fn parse_top(text: &str, file: &str) -> Result<Top> {
    let (n, line) = text
        .split('\n')
        .enumerate()
        .map(|(i, l)| (i + 1, l.strip_suffix('\r').unwrap_or(l)))
        .find(|(_, l)| !l.trim().is_empty())
        .ok_or_else(|| Error::invalid(file, "empty changelog"))?;
    let bad = |msg: &str| Error::syntax(file, n, msg);
    let (name, rest) = line
        .split_once(" (")
        .ok_or_else(|| bad("expected `name (version-release) distribution; urgency=...`"))?;
    if name.is_empty() || name.contains(char::is_whitespace) {
        return Err(bad("invalid package name"));
    }
    let (full, rest) = rest.split_once(')').ok_or_else(|| bad("missing `)` after the version"))?;
    if !rest.contains(';') {
        return Err(bad("missing `; urgency=...` after the distribution"));
    }
    let (version, release) = full
        .rsplit_once('-')
        .ok_or_else(|| bad("version must be `version-release`"))?;
    let release: u32 = release
        .parse()
        .map_err(|_| bad(&format!("release `{release}` is not a non-negative integer")))?;
    if version.is_empty() {
        return Err(bad("empty version"));
    }
    Ok(Top { name: name.to_string(), version: version.to_string(), release })
}

pub(crate) fn render(name: &str, version: &str, release: u32, opts: &WriteOptions) -> String {
    format!(
        "{name} ({version}-{release}) {dist}; urgency=medium\n\n  * {msg}\n\n -- {who}  {date}\n",
        dist = opts.distribution,
        msg = opts.changelog_message,
        who = opts.maintainer,
        date = rfc2822(opts.timestamp),
    )
}

/// `text` without its newest entry (everything up to and including that
/// entry's ` -- maintainer  date` trailer line), leading blank lines trimmed.
pub(crate) fn drop_top(text: &str) -> String {
    let mut seen_header = false;
    let mut rest_from = text.len();
    let mut pos = 0;
    for line in text.split_inclusive('\n') {
        pos += line.len();
        if !seen_header {
            if !line.trim().is_empty() {
                seen_header = true;
            }
            continue;
        }
        if line.starts_with(" -- ") {
            rest_from = pos;
            break;
        }
    }
    text[rest_from..].trim_start().to_string()
}

/// The newest entry of a changelog: `(name, version, release, distribution)`.
pub fn top_of(text: &str) -> Result<(String, String, u32, String)> {
    let t = parse_top(text, "changelog")?;
    let line = text.lines().find(|l| !l.trim().is_empty()).unwrap_or("");
    let dist = line.split_once(')').and_then(|(_, r)| r.split(';').next()).map(|s| s.trim().to_string()).unwrap_or_default();
    Ok((t.name, t.version, t.release, dist))
}

/// A new changelog entry to put on top.
pub struct NewEntry<'a> {
    pub version: &'a str,
    pub release: u32,
    pub distribution: &'a str,
    pub urgency: &'a str,
    pub messages: &'a [String],
    /// `Name <email>`.
    pub maintainer: &'a str,
    pub timestamp: i64,
}

/// `old` with `entry` on top. The package name comes from the old top entry, so it cannot drift from
/// `Source:`. The new version-release must differ from the old one, and the maintainer must look like
/// `Name <email>`.
pub fn add_entry(old: &str, entry: &NewEntry) -> Result<String> {
    let top = parse_top(old, "changelog")?;
    if entry.messages.is_empty() || entry.messages.iter().any(|m| m.trim().is_empty()) {
        return Err(Error::invalid("changelog", "a changelog entry needs a non-empty message"));
    }
    let m = entry.maintainer;
    let ok = m.split_once(" <").is_some_and(|(n, e)| !n.trim().is_empty() && e.ends_with('>') && e.contains('@'));
    if !ok {
        return Err(Error::invalid("changelog", "maintainer must look like `Name <email@example.org>`"));
    }
    if !["low", "medium", "high", "emergency", "critical"].contains(&entry.urgency) {
        return Err(Error::invalid("changelog", "urgency must be low, medium, high, emergency or critical"));
    }
    if entry.version.is_empty() || entry.version.contains(char::is_whitespace) || entry.distribution.is_empty() || entry.distribution.contains(char::is_whitespace) {
        return Err(Error::invalid("changelog", "version and distribution must be non-empty words"));
    }
    if entry.version == top.version && entry.release == top.release {
        return Err(Error::invalid("changelog", &format!("{}-{} is already the newest entry", top.version, top.release)));
    }
    let mut out = format!("{} ({}-{}) {}; urgency={}\n\n", top.name, entry.version, entry.release, entry.distribution, entry.urgency);
    for msg in entry.messages {
        let mut lines = msg.lines();
        if let Some(first) = lines.next() {
            out.push_str(&format!("  * {first}\n"));
        }
        for l in lines {
            out.push_str(&format!("    {l}\n"));
        }
    }
    out.push_str(&format!("\n -- {}  {}\n", m, rfc2822(entry.timestamp)));
    let rest = old.trim_start_matches(['\n', '\r']);
    if !rest.is_empty() {
        out.push('\n');
        out.push_str(rest);
    }
    Ok(out)
}

/// Debian changelog date (`date -R` style) for a UNIX timestamp, in UTC.
pub fn rfc2822(ts: i64) -> String {
    const WD: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MO: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let days = ts.div_euclid(86_400);
    let secs = ts.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    let wd = (days + 4).rem_euclid(7) as usize; // 1970-01-01 was a Thursday
    format!(
        "{}, {:02} {} {} {:02}:{:02}:{:02} +0000",
        WD[wd],
        d,
        MO[m - 1],
        y,
        secs / 3600,
        secs % 3600 / 60,
        secs % 60
    )
}

/// Days since 1970-01-01 to (year, month 1..=12, day), proleptic Gregorian.
fn civil_from_days(z: i64) -> (i64, usize, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as usize;
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates() {
        assert_eq!(rfc2822(0), "Thu, 01 Jan 1970 00:00:00 +0000");
        assert_eq!(rfc2822(951_782_400), "Tue, 29 Feb 2000 00:00:00 +0000");
        assert_eq!(rfc2822(951_782_400 + 3_723), "Tue, 29 Feb 2000 01:02:03 +0000");
    }

    #[test]
    fn top_entry() {
        let t = parse_top("\nevolution-data-server (3.56.2-17) rolling; urgency=medium\n\n  * x\n", "changelog").unwrap();
        assert_eq!((t.name.as_str(), t.version.as_str(), t.release), ("evolution-data-server", "3.56.2", 17));
        // version may itself contain '-'; release is after the last one
        let t = parse_top("foo (1.0-rc1-3) rolling; urgency=low\n", "c").unwrap();
        assert_eq!((t.version.as_str(), t.release), ("1.0-rc1", 3));
    }

    #[test]
    fn bad_headers() {
        for t in ["", "foo 1.0-1 rolling; urgency=low", "foo (1.0) rolling; urgency=low", "foo (1.0-x) rolling; urgency=low", "foo (1.0-1) rolling"] {
            assert!(parse_top(t, "c").is_err(), "{t:?}");
        }
    }
}

#[cfg(test)]
mod add_tests {
    use super::*;

    const OLD: &str = "foo (1.0-2) rolling; urgency=medium\n\n  * old\n\n -- A <a@x.org>  Thu, 01 Jan 1970 00:00:00 +0000\n";

    fn entry<'a>(v: &'a str, r: u32, msgs: &'a [String]) -> NewEntry<'a> {
        NewEntry { version: v, release: r, distribution: "rolling", urgency: "medium", messages: msgs, maintainer: "Smech <smech@smech.xyz>", timestamp: 0 }
    }

    #[test]
    fn new_entry_goes_on_top_and_keeps_history() {
        let msgs = vec!["New upstream release.".to_string(), "second\nline".to_string()];
        let new = add_entry(OLD, &entry("1.1", 1, &msgs)).unwrap();
        assert!(new.starts_with("foo (1.1-1) rolling; urgency=medium\n\n  * New upstream release.\n  * second\n    line\n\n -- Smech <smech@smech.xyz>  Thu, 01 Jan 1970"));
        assert!(new.ends_with(OLD));
        assert_eq!(top_of(&new).unwrap(), ("foo".into(), "1.1".into(), 1, "rolling".into()));
    }

    #[test]
    fn refuses_bad_input() {
        let ok = vec!["x".to_string()];
        assert!(add_entry(OLD, &entry("1.0", 2, &ok)).is_err(), "same version-release");
        assert!(add_entry(OLD, &entry("1.0", 3, &[])).is_err(), "no message");
        let mut e = entry("1.0", 3, &ok);
        e.maintainer = "nobody";
        assert!(add_entry(OLD, &e).is_err());
        let mut e = entry("1.0", 3, &ok);
        e.urgency = "whenever";
        assert!(add_entry(OLD, &e).is_err());
    }
}
