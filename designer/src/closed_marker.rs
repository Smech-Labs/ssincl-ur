//! `closures/<name>/closed`: the one thing about a closure's state that
//! the dispatcher reads (docs/design/image-testing.md, "Closure images").
//!
//! The dispatcher lists every closure that has images on disk for test
//! hosts to test, and has no connection to designer to ask which are still
//! open. Designer owns `closures/<name>/`, so it keeps this file there in
//! step with the journal: present while the closure is abandoned or
//! completed, holding that state, and gone once it is active or paused
//! again. A closed closure's images stay on disk until GC removes them;
//! they are only no longer offered for testing.
//!
//! The journal is the source of truth and the marker follows it: the
//! design loop syncs every closure's marker as it goes, so a state change
//! made through the CLI, designer-api or designer-mcp reaches the file
//! within [`EVERY`] of the loop running.

use crate::error::Error;
use crate::journal::Journal;
use crate::layout::DataDirs;
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub const MARKER: &str = "closed";

/// How often [`sync_now_and_then`] syncs.
pub const EVERY: Duration = Duration::from_secs(60);

/// Bring every closure's marker in line with its state. A closure with no
/// directory on disk has nothing to mark. Returns how many markers it
/// wrote or removed.
pub fn sync(dirs: &DataDirs, journal: &Journal) -> Result<usize, Error> {
    let mut changed = 0;
    for c in journal.list_closures()? {
        let dir = dirs.closures.join(&c.name);
        if !dir.is_dir() {
            continue;
        }
        let path = dir.join(MARKER);
        let want = crate::reap::is_terminal(c.state).then(|| format!("{}\n", c.state.as_str()));
        if sync_one(&path, want.as_deref())? {
            changed += 1;
        }
    }
    Ok(changed)
}

/// Write `want` to `path`, or remove it when `None`; `true` when that
/// changed anything.
fn sync_one(path: &Path, want: Option<&str>) -> Result<bool, Error> {
    let have = std::fs::read_to_string(path).ok();
    match (want, have) {
        (None, None) => Ok(false),
        (None, Some(_)) => {
            std::fs::remove_file(path)?;
            Ok(true)
        }
        (Some(w), Some(h)) if w == h => Ok(false),
        (Some(w), _) => {
            let tmp = path.with_extension("tmp");
            std::fs::write(&tmp, w)?;
            std::fs::rename(&tmp, path)?;
            Ok(true)
        }
    }
}

/// [`sync`], at most once every [`EVERY`]; the design loop calls this
/// every pass, which can be every few seconds. A failure is said and left
/// for the next time.
pub fn sync_now_and_then(dirs: &DataDirs, journal: &Journal) {
    static LAST: Mutex<Option<Instant>> = Mutex::new(None);
    {
        let mut last = LAST.lock().unwrap_or_else(|e| e.into_inner());
        if last.is_some_and(|t| t.elapsed() < EVERY) {
            return;
        }
        *last = Some(Instant::now());
    }
    match sync(dirs, journal) {
        Ok(0) => {}
        Ok(n) => eprintln!("designer closed-closure markers: {n} written or removed"),
        Err(e) => eprintln!("designer closed-closure markers: {e}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::layout::init_data_dir;
    use crate::model::ClosureState;
    use crate::rows::NewClosure;

    #[test]
    fn the_marker_follows_the_journal_through_abandon_and_revive() {
        let tmp = tempfile::tempdir().unwrap();
        let dirs = DataDirs::at(tmp.path().join("designer"));
        init_data_dir(&dirs).unwrap();
        let journal = Journal::open_or_init(&dirs.journal_path).unwrap();
        for name in ["gnome", "kde", "nothing-on-disk"] {
            journal.insert_closure(&NewClosure { name: name.into(), spec_path: String::new() }).unwrap();
        }
        std::fs::create_dir_all(dirs.closures.join("gnome").join("images")).unwrap();
        std::fs::create_dir_all(dirs.closures.join("kde").join("images")).unwrap();
        let marker = |n: &str| dirs.closures.join(n).join(MARKER);

        assert_eq!(sync(&dirs, &journal).unwrap(), 0, "open closures carry no marker");
        journal.abandon_closure("gnome", "done", false).unwrap();
        journal.abandon_closure("nothing-on-disk", "done", false).unwrap();
        journal.set_closure_state("kde", ClosureState::Completed, &[ClosureState::Active], None).unwrap();
        assert_eq!(sync(&dirs, &journal).unwrap(), 2);
        assert_eq!(std::fs::read_to_string(marker("gnome")).unwrap(), "abandoned\n");
        assert_eq!(std::fs::read_to_string(marker("kde")).unwrap(), "completed\n");
        assert!(!dirs.closures.join("nothing-on-disk").exists(), "no directory is made to mark");
        assert_eq!(sync(&dirs, &journal).unwrap(), 0, "in step already");

        journal.revive_closure("gnome").unwrap();
        assert_eq!(sync(&dirs, &journal).unwrap(), 1);
        assert!(!marker("gnome").exists());
        assert!(marker("kde").exists());
    }

    #[test]
    fn a_marker_is_written_kept_and_removed_with_the_state() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join(MARKER);
        assert!(sync_one(&p, Some("abandoned\n")).unwrap());
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "abandoned\n");
        assert!(!sync_one(&p, Some("abandoned\n")).unwrap(), "already in step");
        assert!(sync_one(&p, Some("completed\n")).unwrap());
        assert!(sync_one(&p, None).unwrap());
        assert!(!p.exists());
        assert!(!sync_one(&p, None).unwrap());
    }
}
