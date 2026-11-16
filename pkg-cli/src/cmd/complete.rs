use std::collections::BTreeSet;
use std::process::ExitCode;

use clap::Parser;

use crate::cli::{Cli, Command};
use crate::cmd::Ctx;
use crate::common::cached_catalog;

/// Stands in for the word under the cursor, so clap decides whether that word
/// is a package positional (and parses every global flag before it).
const CURSOR: &str = "__pkg_complete_cursor__";

/// Candidates one per line and success, or failure for "not a package word",
/// which sends the script back to the static completion.
pub fn run(line: &str) -> ExitCode {
    let Some(found) = candidates(line) else {
        return ExitCode::FAILURE;
    };
    let mut out = String::new();
    for c in found {
        out.push_str(&c);
        out.push('\n');
    }
    print!("{out}");
    ExitCode::SUCCESS
}

enum Want {
    Install,
    Remove,
}

fn candidates(line: &str) -> Option<Vec<String>> {
    let mut words: Vec<&str> = line.split_whitespace().collect();
    let cur = if line.ends_with(char::is_whitespace) { "" } else { words.pop()? };
    if cur.starts_with('-') || words.is_empty() {
        return None;
    }
    words.push(CURSOR);
    let cli = Cli::try_parse_from(&words).ok()?;
    let at_cursor = |v: &[String]| v.last().is_some_and(|s| s == CURSOR);
    let want = match &cli.command {
        Command::Install(a) if at_cursor(&a.specs) => Want::Install,
        Command::Remove(a) if at_cursor(&a.names) => Want::Remove,
        _ => return None,
    };
    let ctx = Ctx::for_completion(cli);
    let installed = pkg_state::open_readonly(&ctx.state_root).ok();
    let mut inst = Offer::default();
    let mut root_sets = BTreeSet::new();
    if let Some(state) = &installed {
        for (id, _) in state.list() {
            inst.names.insert(id.name.clone());
            inst.ids.insert(format!("{}/{}", id.name, id.subpkg));
        }
        root_sets.extend(state.roots().sets().map(str::to_string));
    }
    Some(match want {
        Want::Remove => {
            let mut offer = inst;
            if let Some(state) = &installed {
                for r in state.roots().packages() {
                    let to = if r.contains('/') { &mut offer.ids } else { &mut offer.names };
                    to.insert(r.to_string());
                }
            }
            offer.sets = root_sets;
            offer.pick(cur, &offer.names)
        }
        Want::Install => {
            let cat = cached_catalog(&ctx);
            let offer = Offer {
                names: cat.names.difference(&inst.names).cloned().collect(),
                ids: cat.ids.difference(&inst.ids).cloned().collect(),
                sets: cat.sets.difference(&root_sets).cloned().collect(),
            };
            offer.pick(cur, &cat.names)
        }
    })
}

#[derive(Default)]
struct Offer {
    names: BTreeSet<String>,
    ids: BTreeSet<String>,
    sets: BTreeSet<String>,
}

impl Offer {
    /// Subpkgs only once a whole package name is typed: a flat list of every
    /// `name/subpkg` would bury the names on a bare tab. `known` is every name
    /// the subpkgs can hang off, including ones not offered themselves.
    fn pick(&self, cur: &str, known: &BTreeSet<String>) -> Vec<String> {
        if let Some(set) = cur.strip_prefix('+') {
            return self.sets.iter().filter(|s| s.starts_with(set)).map(|s| format!("+{s}")).collect();
        }
        if cur.contains('=') {
            return Vec::new();
        }
        let with_prefix = |set: &BTreeSet<String>, p: &str| -> Vec<String> {
            set.range(p.to_string()..).take_while(|s| s.starts_with(p)).cloned().collect()
        };
        if cur.contains('/') {
            return folded(&self.ids, cur);
        }
        let mut out = with_prefix(&self.names, cur);
        if known.contains(cur) {
            out.extend(folded(&self.ids, &format!("{cur}/")));
        }
        if cur.is_empty() {
            out.extend(self.sets.iter().map(|s| format!("+{s}")));
        }
        out
    }
}

/// The ids under `prefix`, each cut after its next `/`: `bash/` offers one
/// `bash/lang/` rather than every locale until `lang/` is typed.
fn folded(ids: &BTreeSet<String>, prefix: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for id in ids.range(prefix.to_string()..).take_while(|s| s.starts_with(prefix)) {
        let cut = match id[prefix.len()..].find('/') {
            Some(i) => &id[..prefix.len() + i + 1],
            None => id.as_str(),
        };
        if out.last().map(String::as_str) != Some(cut) {
            out.push(cut.to_string());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(v: &[&str]) -> BTreeSet<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    fn offer() -> Offer {
        Offer {
            names: set(&["bash", "bash-completion", "zlib"]),
            ids: set(&["bash/bin", "bash/debug", "bash-completion/data", "zlib/lib"]),
            sets: set(&["desktop", "devel"]),
        }
    }

    #[test]
    fn a_partial_name_offers_names_only() {
        assert_eq!(offer().pick("ba", &set(&["bash"])), vec!["bash", "bash-completion"]);
    }

    #[test]
    fn a_whole_name_also_offers_its_subpkgs() {
        let o = offer();
        assert_eq!(
            o.pick("bash", &o.names),
            vec!["bash", "bash-completion", "bash/bin", "bash/debug"]
        );
    }

    #[test]
    fn a_name_not_offered_still_opens_its_subpkgs() {
        let o = Offer { names: set(&["bash-completion"]), ..offer() };
        assert_eq!(
            o.pick("bash", &set(&["bash", "bash-completion"])),
            vec!["bash-completion", "bash/bin", "bash/debug"]
        );
    }

    #[test]
    fn a_slash_offers_that_packages_subpkgs() {
        assert_eq!(offer().pick("bash/d", &BTreeSet::new()), vec!["bash/debug"]);
    }

    #[test]
    fn variants_fold_until_their_directory_is_typed() {
        let o = Offer {
            ids: set(&["bash/bin", "bash/lang/af", "bash/lang/de", "bash/man"]),
            ..offer()
        };
        assert_eq!(o.pick("bash/", &BTreeSet::new()), vec!["bash/bin", "bash/lang/", "bash/man"]);
        assert_eq!(o.pick("bash/lang/", &BTreeSet::new()), vec!["bash/lang/af", "bash/lang/de"]);
    }

    #[test]
    fn a_plus_offers_sets() {
        assert_eq!(offer().pick("+de", &BTreeSet::new()), vec!["+desktop", "+devel"]);
    }

    #[test]
    fn an_empty_word_offers_names_and_sets() {
        assert_eq!(
            offer().pick("", &BTreeSet::new()),
            vec!["bash", "bash-completion", "zlib", "+desktop", "+devel"]
        );
    }

    #[test]
    fn a_version_is_not_completed() {
        assert!(offer().pick("bash=5", &set(&["bash"])).is_empty());
    }

    #[test]
    fn only_package_positionals_are_answered() {
        assert!(candidates("pkg list ").is_none());
        assert!(candidates("pkg install --dry").is_none());
        assert!(candidates("pkg install --trust-key-file ").is_none());
        assert!(candidates("pkg repo remove ").is_none());
        assert!(candidates("").is_none());
    }

    #[test]
    fn globals_and_aliases_reach_the_positional() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().to_str().unwrap();
        let empty = tmp.path().join("none");
        let empty = empty.to_str().unwrap();
        let line = format!("pkg --state-root {root} --repos-dir {empty} --repo {empty} uninstall x ");
        assert_eq!(candidates(&line), Some(Vec::new()));
        let line = format!("pkg --state-root={root} --repos-dir={empty} --repo={empty} add --dry-run ");
        assert_eq!(candidates(&line), Some(Vec::new()));
    }
}
