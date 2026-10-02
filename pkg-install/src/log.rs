//! `<rootfs>/var/log/pkg.log`: one line per committed transaction, keyed by
//! its history number. Derived from the records and never read back to
//! decide anything. Format in docs/design/history.md, "The log".

use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use pkg_state::{Action, Record};

pub const LOG_PATH: &str = "var/log/pkg.log";

// Longer than any line this module writes, so the last one fits.
const TAIL: u64 = 64 * 1024;

/// Append the line for `seq`, first backfilling any record the log is
/// missing since its last line. An absent or empty log starts at `seq`.
pub(crate) fn append(rootfs: &Path, state: &pkg_state::State, seq: u64) -> Result<(), String> {
    let path = rootfs.join(LOG_PATH);
    // A log ahead of the store (a restored state root) gets this line only.
    let after = match last_logged(&path).map_err(|e| format!("{}: {e}", path.display()))? {
        Some(last) if last < seq => last,
        _ => seq - 1,
    };
    let records = state.records_since(after).map_err(|e| e.to_string())?;
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    let mut f = OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o644)
        .open(&path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    for r in records.iter().filter(|r| r.seq <= seq) {
        f.write_all(line(r).as_bytes())
            .map_err(|e| format!("{}: {e}", path.display()))?;
    }
    Ok(())
}

fn last_logged(path: &Path) -> std::io::Result<Option<u64>> {
    let mut f = match fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let len = f.metadata()?.len();
    f.seek(SeekFrom::Start(len.saturating_sub(TAIL)))?;
    let mut tail = Vec::new();
    f.read_to_end(&mut tail)?;
    let text = String::from_utf8_lossy(&tail);
    Ok(text
        .lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .and_then(seq_of))
}

fn seq_of(line: &str) -> Option<u64> {
    line.split_whitespace().nth(1)?.strip_prefix('#')?.parse().ok()
}

pub(crate) fn line(r: &Record) -> String {
    let count = |a: Action| r.changes.iter().filter(|c| c.action == a).count();
    let mut parts: Vec<String> = Vec::new();
    for (n, what) in [
        (count(Action::Install), "installed"),
        (count(Action::Replace), "replaced"),
        (count(Action::Remove), "removed"),
    ] {
        if n > 0 {
            parts.push(format!("{n} {what}"));
        }
    }
    let roots = |n: usize, what: &str| match n {
        0 => None,
        1 => Some(format!("1 root {what}")),
        n => Some(format!("{n} roots {what}")),
    };
    parts.extend(roots(r.roots.added.len() + r.roots.added_sets.len(), "added"));
    parts.extend(roots(r.roots.removed.len() + r.roots.removed_sets.len(), "removed"));
    if !r.pinned.is_empty() {
        parts.push(format!("{} pinned", r.pinned.len()));
    }

    let mut out = format!("{} #{} {}", escape(&r.time), r.seq, escape(&r.kind));
    if let Some(who) = r.sudo_user.as_ref().or(r.user.as_ref()) {
        out.push(' ');
        out.push_str(&escape(who));
    }
    out.push(':');
    if !parts.is_empty() {
        out.push(' ');
        out.push_str(&parts.join(", "));
    }
    if let Some(cmd) = &r.command {
        out.push_str(" -- ");
        out.push_str(&escape(cmd));
    }
    out.push('\n');
    out
}

// One line per transaction, whatever a field holds.
fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if c.is_control() {
            for b in c.to_string().bytes() {
                out.push_str(&format!("\\x{b:02x}"));
            }
        } else {
            out.push(c);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use pkg_state::{Build, Change, RootsDelta};

    fn record(seq: u64) -> Record {
        let b = |v: &str| Build {
            version: v.into(),
            release: 1,
            arch: "x86_64".into(),
            sha256: "a".repeat(64),
            variant: None,
        };
        let change = |action, from: Option<Build>, to: Option<Build>| Change {
            action,
            name: "p".into(),
            subpkg: "bin".into(),
            from,
            to,
        };
        Record {
            schema: 1,
            seq,
            time: "2026-10-02T14:03:11Z".into(),
            kind: "upgrade".into(),
            command: Some("pkg upgrade".into()),
            user: Some("root".into()),
            sudo_user: Some("sofar".into()),
            rollback_to: None,
            pins_file: None,
            pinned: vec![],
            state_before: String::new(),
            state_after: String::new(),
            changes: vec![
                change(Action::Install, None, Some(b("1"))),
                change(Action::Replace, Some(b("1")), Some(b("2"))),
                change(Action::Replace, Some(b("1")), Some(b("2"))),
                change(Action::Remove, Some(b("1")), None),
            ],
            roots: RootsDelta::default(),
        }
    }

    #[test]
    fn a_line_names_its_record_and_omits_zero_counts() {
        assert_eq!(
            line(&record(48)),
            "2026-10-02T14:03:11Z #48 upgrade sofar: 1 installed, 2 replaced, 1 removed \
             -- pkg upgrade\n"
        );
        let mut r = record(49);
        r.changes.clear();
        r.kind = "roots".into();
        r.sudo_user = None;
        r.command = None;
        r.roots.added = vec!["htop".into()];
        r.roots.added_sets = vec!["console".into()];
        r.roots.removed = vec!["vim".into()];
        assert_eq!(
            line(&r),
            "2026-10-02T14:03:11Z #49 roots root: 2 roots added, 1 root removed\n"
        );
        r.user = None;
        r.pinned = vec!["a".into(), "b".into()];
        assert!(line(&r).contains("#49 roots: 2 roots added, 1 root removed, 2 pinned\n"));
    }

    #[test]
    fn control_characters_cannot_split_a_line() {
        let mut r = record(1);
        r.command = Some("pkg install 'a\nb'\t\u{7f}".into());
        let l = line(&r);
        assert_eq!(l.matches('\n').count(), 1);
        assert!(l.ends_with("-- pkg install 'a\\x0ab'\\x09\\x7f\n"), "{l}");
        assert_eq!(seq_of(&l), Some(1));
    }

    #[test]
    fn the_last_seq_comes_from_the_last_nonblank_line() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("pkg.log");
        assert_eq!(last_logged(&path).unwrap(), None, "absent");
        fs::write(&path, "").unwrap();
        assert_eq!(last_logged(&path).unwrap(), None, "empty");
        fs::write(&path, format!("{}{}\n\n", line(&record(7)), line(&record(9)))).unwrap();
        assert_eq!(last_logged(&path).unwrap(), Some(9));
        fs::write(&path, "garbage\n").unwrap();
        assert_eq!(last_logged(&path).unwrap(), None, "unparseable is a fresh start");
    }
}
