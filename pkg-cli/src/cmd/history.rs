//! `pkg history`: the committed transactions this machine remembers, the
//! numbers `/var/log/pkg.log` lines carry. Read-only and unprivileged.
//! Spec: docs/design/history.md.

use std::path::{Path, PathBuf};

use pkg_state::{Action, Change, History, Record};

use crate::cli::HistoryExportArgs;
use crate::cmd::{Ctx, Error};
use crate::common::offline_pins::{self, Entry, PinsFile, SCHEMA};

fn load(ctx: &Ctx) -> Result<(pkg_state::State, History), Error> {
    let state =
        pkg_state::open_readonly(&ctx.state_root).map_err(|e| Error::State(e.to_string()))?;
    let history = state.history().map_err(|e| Error::State(e.to_string()))?;
    Ok((state, history))
}

/// The newest record, when the live installed set is not what it says the
/// store held after it: something changed the store outside pkg since.
fn drift(state: &pkg_state::State, h: &History) -> Option<u64> {
    let newest = h.newest()?;
    let live = pkg_state::state_digest(state.list().map(|(_, m)| m));
    (live != newest.state_after).then_some(newest.seq)
}

fn touches(r: &Record, name: &str) -> bool {
    let is = |n: &str| n == name || pkg_set::split_package_member(n).0 == name;
    r.changes.iter().any(|c| c.name == name)
        || r.roots.added.iter().chain(&r.roots.removed).any(|n| is(n))
}

pub fn list(ctx: &Ctx, package: Option<&str>, limit: Option<usize>) -> Result<(), Error> {
    let (state, h) = load(ctx)?;
    let records: Vec<&Record> = h
        .records()
        .filter(|r| package.is_none_or(|p| touches(r, p)))
        .take(limit.unwrap_or(usize::MAX))
        .collect();
    let breaks = h.breaks();
    let drift = drift(&state, &h);
    if ctx.json {
        let v = serde_json::json!({
            "ok": true,
            "kind": "history",
            "records": records,
            "breaks": breaks,
            "drift_since": drift,
        });
        println!("{}", serde_json::to_string_pretty(&v).unwrap());
        return Ok(());
    }
    if records.is_empty() {
        println!("no transactions recorded");
    } else {
        print!("{}", table(&records, &breaks));
    }
    if let Some(n) = drift {
        eprintln!(
            "warning: the installed set is not what #{n} left; it was changed outside pkg since"
        );
    }
    Ok(())
}

fn table(records: &[&Record], breaks: &[u64]) -> String {
    let rows: Vec<[String; 6]> = records
        .iter()
        .map(|r| {
            let mark = if breaks.contains(&r.seq) { "!" } else { "" };
            [
                format!("{mark}{}", r.seq),
                display_time(&r.time),
                r.kind.clone(),
                r.who().unwrap_or("-").to_string(),
                r.summary(),
                r.command.clone().unwrap_or_default(),
            ]
        })
        .collect();
    let head = ["#", "time (UTC)", "kind", "user", "changes", "command"];
    let mut width = head.map(str::len);
    for row in &rows {
        for (w, cell) in width.iter_mut().zip(row) {
            *w = (*w).max(cell.len());
        }
    }
    let fmt = |cells: [&str; 6]| {
        let mut line = format!("{:>w$}", cells[0], w = width[0]);
        for (i, c) in cells.iter().enumerate().skip(1) {
            line.push_str("  ");
            if i == 5 {
                line.push_str(c);
            } else {
                line.push_str(&format!("{c:<w$}", w = width[i]));
            }
        }
        line.trim_end().to_string() + "\n"
    };
    let mut out = fmt(head);
    for row in &rows {
        out.push_str(&fmt(row.each_ref().map(String::as_str)));
    }
    if !breaks.is_empty() {
        out.push_str("! the store was changed outside pkg just before this transaction\n");
    }
    out
}

// "2026-10-02T14:03:11Z" -> "2026-10-02 14:03"
fn display_time(t: &str) -> String {
    match (t.get(..10), t.get(11..16)) {
        (Some(d), Some(hm)) => format!("{d} {hm}"),
        _ => t.to_string(),
    }
}

pub fn info(ctx: &Ctx, seq: u64) -> Result<(), Error> {
    let (_, h) = load(ctx)?;
    let r = h.record(seq).ok_or_else(|| no_such(seq, &h))?;
    if ctx.json {
        let v = serde_json::json!({
            "ok": true,
            "kind": "history-record",
            "record": r,
            "snapshot_retained": h.has_snapshot(seq),
            "break_before": h.breaks().contains(&seq),
        });
        println!("{}", serde_json::to_string_pretty(&v).unwrap());
        return Ok(());
    }
    print!("{}", detail(r, h.has_snapshot(seq), h.breaks().contains(&seq)));
    Ok(())
}

fn no_such(seq: u64, h: &History) -> Error {
    let range = match (h.records().last(), h.newest()) {
        (Some(o), Some(n)) => format!("#{} to #{}", o.seq, n.seq),
        _ => "none".into(),
    };
    Error::InvalidArg(format!("no transaction #{seq} is recorded (recorded: {range})"))
}

fn detail(r: &Record, snapshot: bool, broken: bool) -> String {
    let mut out = format!("#{}  {}  {}\n", r.seq, r.kind, r.time);
    if let Some(c) = &r.command {
        out.push_str(&format!("command:  {c}\n"));
    }
    match (&r.user, &r.sudo_user) {
        (Some(u), Some(s)) => out.push_str(&format!("user:     {u} (sudo from {s})\n")),
        (Some(u), None) => out.push_str(&format!("user:     {u}\n")),
        _ => {}
    }
    if let Some(to) = r.rollback_to {
        out.push_str(&format!("rollback: to the state after #{to}\n"));
    }
    if let Some(f) = &r.pins_file {
        out.push_str(&format!(
            "pins:     /etc/pkg/pins.d/{f} ({})\n",
            r.pinned.join(", ")
        ));
    }
    out.push_str(&format!("state:    {} -> {}\n", short(&r.state_before), short(&r.state_after)));
    if broken {
        out.push_str("          (the store was changed outside pkg just before this)\n");
    }
    if !snapshot {
        out.push_str("snapshot: pruned; a rollback here is derived from a later one\n");
    }
    if !r.changes.is_empty() {
        out.push_str("changes:\n");
        let width = r.changes.iter().map(|c| label(c).len()).max().unwrap_or(0);
        for c in &r.changes {
            out.push_str(&format!("  {} {:<width$}  {}\n", sigil(c.action), label(c), sides(c)));
        }
    }
    let roots = &r.roots;
    let named = |sets: &[String], pkgs: &[String]| {
        sets.iter().map(|s| format!("+{s}")).chain(pkgs.iter().cloned()).collect::<Vec<_>>()
    };
    let added = named(&roots.added_sets, &roots.added);
    let removed = named(&roots.removed_sets, &roots.removed);
    if !added.is_empty() {
        out.push_str(&format!("roots added:   {}\n", added.join(", ")));
    }
    if !removed.is_empty() {
        out.push_str(&format!("roots removed: {}\n", removed.join(", ")));
    }
    out
}

fn sigil(a: Action) -> char {
    match a {
        Action::Install => '+',
        Action::Remove => '-',
        Action::Replace => '~',
    }
}

fn label(c: &Change) -> String {
    let variant = c.to.as_ref().or(c.from.as_ref()).and_then(|b| b.variant.as_deref());
    match variant {
        Some(v) => format!("{}/{}/{v}", c.name, c.subpkg),
        None => format!("{}/{}", c.name, c.subpkg),
    }
}

fn sides(c: &Change) -> String {
    let side = |b: &pkg_state::Build| format!("{} ({})", b.label(), &b.sha256[..b.sha256.len().min(12)]);
    match (&c.from, &c.to) {
        (Some(f), Some(t)) => format!("{} -> {}", side(f), side(t)),
        (None, Some(t)) => side(t),
        (Some(f), None) => side(f),
        (None, None) => String::new(),
    }
}

fn short(digest: &str) -> &str {
    let hex = digest.strip_prefix("sha256:").unwrap_or(digest);
    &hex[..hex.len().min(12)]
}

pub fn export(ctx: &Ctx, args: HistoryExportArgs) -> Result<(), Error> {
    let (state, h) = load(ctx)?;
    if h.record(args.seq).is_none() {
        return Err(no_such(args.seq, &h));
    }
    let snap = h.state_after(args.seq).map_err(|e| Error::State(e.to_string()))?;
    let hostname = offline_pins::hostname();
    let pins = pins_file(
        &snap,
        hostname.clone(),
        super::offline::chain_names(ctx),
        PinsFile::keys_of(state.list().map(|(_, m)| m)).into_iter().collect(),
    );
    let path = export_path(args.output.as_deref(), &hostname, args.seq);
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent).map_err(|source| Error::Io {
            path: parent.to_path_buf(),
            source,
        })?;
    }
    std::fs::write(&path, pins.to_toml()?).map_err(|source| Error::Io {
        path: path.clone(),
        source,
    })?;
    if ctx.json {
        let v = serde_json::json!({
            "ok": true,
            "kind": "history-export",
            "seq": args.seq,
            "path": path.display().to_string(),
            "subpkgs": pins.installed.len(),
        });
        println!("{}", serde_json::to_string_pretty(&v).unwrap());
    } else {
        println!(
            "wrote {} ({} subpkg(s), the installed set after #{})",
            path.display(),
            pins.installed.len(),
            args.seq
        );
    }
    Ok(())
}

pub(crate) fn pins_file(
    snap: &pkg_state::Snapshot,
    hostname: String,
    repos: Vec<String>,
    trust_keys: Vec<String>,
) -> PinsFile {
    let mut arches: Vec<&str> = snap.installed.iter().map(|e| e.arch.as_str()).collect();
    arches.sort();
    arches.dedup();
    PinsFile {
        schema: SCHEMA,
        hostname,
        generated: sbom_core::rfc3339(offline_pins::exported_epoch()),
        arch: arches.join(","),
        repos,
        trust_keys,
        installed: snap
            .installed
            .iter()
            .map(|e| Entry {
                name: e.name.clone(),
                subpkg: e.subpkg.clone(),
                version: e.version.clone(),
                release: e.release,
                sha256: e.sha256.clone(),
            })
            .collect(),
    }
}

fn export_path(output: Option<&Path>, hostname: &str, seq: u64) -> PathBuf {
    let default_name = format!("{hostname}.history-{seq}.pins.toml");
    match output {
        None => PathBuf::from(default_name),
        Some(p) if p.is_dir() || p.as_os_str().to_string_lossy().ends_with('/') => {
            p.join(default_name)
        }
        Some(p) => p.to_path_buf(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pkg_state::{Build, RootsDelta};

    fn build(v: &str, d: char) -> Build {
        Build {
            version: v.into(),
            release: 1,
            arch: "x86_64".into(),
            sha256: d.to_string().repeat(64),
            variant: None,
        }
    }

    fn record(seq: u64) -> Record {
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
            state_before: format!("sha256:{}", "1".repeat(64)),
            state_after: format!("sha256:{}", "2".repeat(64)),
            changes: vec![
                Change {
                    action: Action::Replace,
                    name: "openssl".into(),
                    subpkg: "lib".into(),
                    from: Some(build("3.5.1", 'a')),
                    to: Some(build("3.5.2", 'b')),
                },
                Change {
                    action: Action::Install,
                    name: "htop".into(),
                    subpkg: "bin".into(),
                    from: None,
                    to: Some(build("3.4.1", 'c')),
                },
            ],
            roots: RootsDelta {
                added: vec!["htop".into()],
                ..Default::default()
            },
        }
    }

    #[test]
    fn the_table_lines_up_and_marks_breaks() {
        let (a, mut b) = (record(9), record(10));
        b.kind = "roots".into();
        b.changes.clear();
        b.command = None;
        let t = table(&[&b, &a], &[10]);
        assert_eq!(
            t,
            "  #  time (UTC)        kind     user   changes                                command\n\
             !10  2026-10-02 14:03  roots    sofar  1 root added\n  \
             9  2026-10-02 14:03  upgrade  sofar  1 installed, 1 replaced, 1 root added  pkg upgrade\n\
             ! the store was changed outside pkg just before this transaction\n"
        );
    }

    #[test]
    fn detail_shows_both_sides_and_the_roots() {
        let d = detail(&record(48), false, true);
        assert!(d.starts_with("#48  upgrade  2026-10-02T14:03:11Z\n"), "{d}");
        assert!(d.contains("user:     root (sudo from sofar)\n"));
        assert!(d.contains("state:    111111111111 -> 222222222222\n"));
        assert!(d.contains("(the store was changed outside pkg just before this)"));
        assert!(d.contains("snapshot: pruned"));
        assert!(d.contains("  ~ openssl/lib  3.5.1-1 (aaaaaaaaaaaa) -> 3.5.2-1 (bbbbbbbbbbbb)\n"), "{d}");
        assert!(d.contains("  + htop/bin     3.4.1-1 (cccccccccccc)\n"), "{d}");
        assert!(d.contains("roots added:   htop\n"));
    }

    #[test]
    fn a_package_filter_matches_changes_and_roots_by_name() {
        let r = record(1);
        assert!(touches(&r, "openssl"));
        assert!(touches(&r, "htop"));
        assert!(!touches(&r, "open"));
        let mut s = record(2);
        s.changes.clear();
        s.roots.added = vec!["vim/enhanced".into()];
        assert!(touches(&s, "vim"));
    }
}
