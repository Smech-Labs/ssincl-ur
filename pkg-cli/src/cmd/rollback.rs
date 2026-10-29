//! `pkg rollback`: converge onto a recorded state -- every subpackage it
//! names at exactly its digest, nothing it does not name, its roots -- and
//! pin what moved so the next upgrade does not quietly undo it.
//! Spec: docs/design/history.md, "Rollback".

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use pkg_install::PayloadStore;
use pkg_resolve::{Goal, PackageId, Selected};
use pkg_state::{History, Snapshot};

use crate::cli::RollbackArgs;
use crate::cmd::{Ctx, Error};
use crate::common::local_pins::{self, LocalPins, Pin};
use crate::common::offline_pins::Entry;
use crate::common::repo::Facet;
use crate::common::upgrade_target::{Format, Target};
use crate::common::{build_chain, payload_store_for};

pub fn run(ctx: &Ctx, args: RollbackArgs) -> Result<(), Error> {
    run_at(ctx, args, Path::new("/"), Path::new("/proc"))
}

/// [`run`], landing the transaction under `rootfs`. Tests pass a scratch
/// directory; the binary always passes `/`.
pub fn run_at(ctx: &Ctx, args: RollbackArgs, rootfs: &Path, proc_dir: &Path) -> Result<(), Error> {
    let state =
        pkg_state::open_readonly(&ctx.state_root).map_err(Error::from)?;
    let h = state.history().map_err(Error::from)?;
    let newest = h
        .newest()
        .ok_or_else(|| Error::State("no transaction is recorded; there is nothing to roll back".into()))?;
    let live = pkg_state::state_digest(state.list().map(|(_, m)| m));
    if live != newest.state_after {
        return Err(Error::State(format!(
            "the installed set is not what #{} left: something changed it outside pkg \
             since, so no recorded state describes where this system is",
            newest.seq
        )));
    }
    let to = args.to.unwrap_or(newest.seq - 1);
    if to >= newest.seq {
        return Err(Error::InvalidArg(format!(
            "#{} is the newest transaction; there is nothing after #{to} to undo",
            newest.seq
        )));
    }
    // Refuses a number outside what history still reaches, naming why.
    let target = h.state_after(to).map_err(Error::from)?;
    let installed: Vec<pkg_format::Manifest> = state.list().map(|(_, m)| m.clone()).collect();
    drop(state);

    // Rollbacks newer than the target are being undone, and their pins
    // with them.
    let undone = undone_pins(&h, to, &ctx.pins_dir);
    // A dry run writes nothing, and runs without root.
    let _lock = (!args.dry_run).then(|| local_pins::lock(&ctx.pins_dir)).transpose()?;
    let mut pins = local_pins::load_for(ctx)?;
    pins.by_name.retain(|_, l| !undone.contains(&l.file));

    let chain = build_chain(ctx, false, Facet::Resolve)?;
    let entries: Vec<Entry> = target.installed.iter().map(Entry::from).collect();
    let located = super::upgrade_to::locate(
        ctx,
        &chain,
        &Target {
            format: Format::Pins,
            entries,
            composition: None,
            build_id: None,
            repos: Vec::new(),
        },
    )?;
    pins.refuse_moves(&located.selected)?;

    let goals = goals(&located.selected, &installed);
    let wanted = pins_for(&target, &pins, local_pins::below_full(&chain));
    let (new_pins, forward) = if args.transient { (Vec::new(), wanted.len()) } else { (wanted, 0) };
    let pinned: Vec<String> = new_pins.iter().map(|p| p.name.clone()).collect();
    if !ctx.json && !args.transient {
        for name in multi_names(&target) {
            println!("{name} is multi-installable; not pinned");
        }
    }

    if !ctx.json {
        println!(
            "rolling back to the state after #{to}: {} subpackage(s), {} to remove{}",
            target.installed.len(),
            goals.iter().filter(|g| matches!(g, Goal::Remove(_) | Goal::RemoveOne(_))).count(),
            if pinned.is_empty() { String::new() } else { format!(", {} name(s) to pin", pinned.len()) }
        );
        for f in &undone {
            println!("undoing the pins of an earlier rollback: {}", f.display());
        }
    }

    let mut plan_fields = serde_json::Map::new();
    plan_fields.insert("rollback_to".into(), to.into());
    plan_fields.insert("pin".into(), pinned.clone().into());
    plan_fields.insert(
        "unpin_files".into(),
        undone.iter().map(|f| f.display().to_string()).collect::<Vec<_>>().into(),
    );

    let pins_dir = ctx.pins_dir.clone();
    let hook_pins = new_pins.clone();
    let written: std::sync::Arc<std::sync::Mutex<Option<u64>>> = Default::default();
    let hook_written = written.clone();
    let before_commit = pkg_install::BeforeCommit(Box::new(move |seq, txn: &mut pkg_state::TxnContext| {
        if hook_pins.is_empty() {
            return Ok(());
        }
        if let Ok(mut w) = hook_written.lock() {
            *w = Some(seq);
        }
        let name = local_pins::rollback_file(seq);
        let pins: Vec<Pin> = hook_pins
            .into_iter()
            .map(|mut p| {
                p.origin = Some(format!("rollback #{seq}"));
                p
            })
            .collect();
        local_pins::write(
            &pins_dir,
            &name,
            &format!("written by pkg rollback --to {to} (transaction #{seq})"),
            &pins,
        )
        .map_err(|e| e.to_string())?;
        txn.pins_file = Some(name);
        Ok(())
    }));
    let context = pkg_state::TxnContext {
        rollback_to: Some(to),
        pinned,
        ..crate::common::history::context("rollback")
    };

    // The record's state_after is whatever got installed, so a rollback that
    // fell short would otherwise commit looking like a success.
    let after = || -> Result<super::upgrade::JsonFields, Error> {
        reached(&ctx.state_root, &target.state, to)?;
        Ok(super::upgrade::JsonFields::new())
    };
    let store: Box<dyn PayloadStore + Sync> = payload_store_for(ctx)?;
    let manifests = crate::common::full_manifests::FullManifests::new(ctx, &located.index)?.trusting(&args.trust)?;
    let run = super::upgrade::ApplyRun {
        dry_run: args.dry_run,
        force: args.force,
        prefetch: true,
        rootfs: rootfs.to_path_buf(),
        proc_dir: proc_dir.to_path_buf(),
        plan_fields,
        kind: "rollback",
        roots: pkg_state::RootsEdit {
            replace: Some(target.roots.clone()),
            ..Default::default()
        },
        before_commit: std::cell::Cell::new(Some(before_commit)),
        after_apply: Some(&after),
        context: Some(context),
        op: crate::common::confirm::Op::Rollback,
        ..Default::default()
    };
    let applied = super::upgrade::apply_goals_with(ctx, &located.index, &manifests, &*store, goals, &run);
    // A failed commit leaves no rollback record, so the pins its hook may
    // have written are already ignored as never committed; drop them now.
    let hook_seq = written.lock().ok().and_then(|w| *w);
    if let (Err(_), Some(seq)) = (&applied, hook_seq) {
        drop_uncommitted_pins(&ctx.state_root, &ctx.pins_dir, seq);
    }
    if applied.is_err() || args.dry_run {
        return applied;
    }
    // Cleanup only: history already says these are undone.
    for f in &undone {
        if let Err(e) = std::fs::remove_file(f) {
            eprintln!("warning: could not remove {}: {e}", f.display());
        }
    }
    if !ctx.json {
        if forward > 0 {
            println!(
                "--transient: nothing pinned; the next `pkg upgrade` moves {forward} package(s) \
                 forward again"
            );
        }
        println!(
            "note: files are rolled back, system state is not -- triggers have run, and \
             data a newer version migrated stays migrated"
        );
    }
    Ok(())
}

/// One converge per target subpackage; one removal per installed subpackage
/// the target does not name. A multi-installable variant is named only by
/// its own build: the kernel installed after the target shares its name and
/// subpkg with the one the target keeps.
fn goals(selected: &[Selected], installed: &[pkg_format::Manifest]) -> Vec<Goal> {
    let named: BTreeSet<(&str, &str)> =
        selected.iter().map(|s| (s.id.name.as_str(), s.id.subpkg.as_str())).collect();
    let builds: BTreeSet<(&str, &str, &str, u32)> = selected
        .iter()
        .map(|s| (s.id.name.as_str(), s.id.subpkg.as_str(), s.version.as_str(), s.release))
        .collect();
    let mut goals: Vec<Goal> = selected.iter().cloned().map(Goal::Converge).collect();
    for m in installed {
        let (name, subpkg) = (m.package.name.as_str(), m.package.subpkg.as_str());
        let kept = if m.multi_installable.enabled {
            builds.contains(&(name, subpkg, m.package.version.as_str(), m.package.release))
        } else {
            named.contains(&(name, subpkg))
        };
        if kept {
            continue;
        }
        goals.push(if m.multi_installable.enabled {
            Goal::RemoveOne(Selected::from_manifest(m))
        } else {
            Goal::Remove(PackageId::new(&m.package.name, &m.package.subpkg))
        });
    }
    goals
}

/// The rollback pins files of every rollback after `to` that still exist.
fn undone_pins(h: &History, to: u64, dir: &Path) -> Vec<PathBuf> {
    h.records()
        .filter(|r| r.seq > to && r.kind == "rollback")
        .filter_map(|r| r.pins_file.as_deref())
        .map(|f| dir.join(f))
        .filter(|p| p.is_file())
        .collect()
}

/// A pin for every target name the chain would move off its target build,
/// unless a remaining pin already holds it there. A multi-installable name
/// gets none: a pin names one build, and `pkg pin` refuses them likewise.
/// The names in `target` installed as variants, which are never pinned.
fn multi_names(target: &Snapshot) -> BTreeSet<&str> {
    target.installed.iter().filter(|e| e.variant.is_some()).map(|e| e.name.as_str()).collect()
}

fn pins_for(
    target: &Snapshot,
    existing: &LocalPins,
    below: impl Fn(&str) -> Option<(String, String)>,
) -> Vec<Pin> {
    let multi = multi_names(target);
    let mut by_name: BTreeMap<&str, Pin> = BTreeMap::new();
    for e in target.installed.iter().filter(|e| !multi.contains(e.name.as_str())) {
        let p = by_name.entry(e.name.as_str()).or_insert_with(|| Pin {
            name: e.name.clone(),
            version: e.version.clone(),
            release: e.release,
            sha256: BTreeMap::new(),
            origin: None,
        });
        p.sha256.insert(e.subpkg.clone(), e.sha256.clone());
    }
    by_name
        .into_values()
        .filter(|p| existing.get(&p.name).is_none())
        .filter(|p| below(&p.name).is_none_or(|(label, _)| label != p.label()))
        .collect()
}

/// Whether the installed set is the one `want` (the state after #`to`)
/// names; checked after the commit, so a rollback that fell short says so.
fn reached(state_root: &Path, want: &str, to: u64) -> Result<(), Error> {
    let state = pkg_state::open_readonly(state_root).map_err(Error::from)?;
    let live = pkg_state::state_digest(state.list().map(|(_, m)| m));
    if live != want {
        return Err(Error::Install(format!(
            "the rollback committed, but the installed set is not the state after #{to}"
        )));
    }
    Ok(())
}

/// Remove the pins file the commit hook wrote for transaction `seq`, unless
/// history has that record: a committed rollback keeps its pins even when a
/// later check failed, or the next upgrade would move those packages again.
fn drop_uncommitted_pins(state_root: &Path, pins_dir: &Path, seq: u64) {
    let committed = pkg_state::open_readonly(state_root)
        .and_then(|s| s.history())
        .is_ok_and(|h| h.record(seq).is_some());
    if !committed {
        let _ = std::fs::remove_file(pins_dir.join(local_pins::rollback_file(seq)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest(name: &str) -> pkg_format::Manifest {
        use pkg_format::*;
        Manifest {
            meta: Default::default(),
            package: PackageHeader {
                name: name.into(),
                subpkg: "bin".into(),
                version: "1.0".into(),
                release: 1,
                arch: "x86_64".into(),
            },
            payload: PayloadRef { algorithm: "tar.zst".into(), sha256: "aa".repeat(32), size: 0 },
            deps: Deps::default(),
            multi_installable: MultiInstallable { enabled: false },
            drops: Drops::default(),
            license: License { spdx: "MIT".into(), files: Vec::new() },
            files: Vec::new(),
            signature: Signature { algorithm: "ed25519".into(), public_key: "00".repeat(32), value: "00".repeat(64) },
        }
    }

    /// A state with one committed transaction installing `name`; its seq.
    fn committed(state_root: &Path, name: &str) -> u64 {
        let mut state = pkg_state::open(state_root).unwrap();
        let mut tx = state.begin_transaction().unwrap();
        tx.add(manifest(name)).unwrap();
        tx.commit().unwrap().expect("a recorded transaction")
    }

    /// T1 (review 2026-10-27): a rollback that commits short of its target
    /// says which state it missed.
    #[test]
    fn a_rollback_short_of_its_target_is_an_error_naming_it() {
        let tmp = tempfile::tempdir().unwrap();
        committed(tmp.path(), "a");
        let state = pkg_state::open_readonly(tmp.path()).unwrap();
        let live = pkg_state::state_digest(state.list().map(|(_, m)| m));
        drop(state);
        reached(tmp.path(), &live, 2).unwrap();
        let e = reached(tmp.path(), "something else", 2).unwrap_err().to_string();
        assert!(e.contains("not the state after #2"), "{e}");
    }

    /// T1: the hook's pins file goes only when its transaction never
    /// committed; a committed rollback whose check failed keeps it.
    #[test]
    fn only_an_uncommitted_rollback_loses_its_pins_file() {
        let tmp = tempfile::tempdir().unwrap();
        let (state_root, pins_dir) = (tmp.path().join("state"), tmp.path().join("pins.d"));
        std::fs::create_dir_all(&pins_dir).unwrap();
        let seq = committed(&state_root, "a");
        for s in [seq, seq + 1] {
            std::fs::write(pins_dir.join(local_pins::rollback_file(s)), "").unwrap();
            drop_uncommitted_pins(&state_root, &pins_dir, s);
        }
        assert!(pins_dir.join(local_pins::rollback_file(seq)).exists(), "committed: kept");
        assert!(!pins_dir.join(local_pins::rollback_file(seq + 1)).exists(), "never committed: removed");
    }

    fn snapshot(entries: &[(&str, &str, &str)]) -> Snapshot {
        Snapshot {
            schema: 1,
            seq: 3,
            state: String::new(),
            roots: Default::default(),
            installed: entries
                .iter()
                .map(|(n, s, v)| pkg_state::Entry {
                    name: n.to_string(),
                    subpkg: s.to_string(),
                    variant: None,
                    version: v.to_string(),
                    release: 1,
                    arch: "x86_64".into(),
                    sha256: format!("{n}{s}{v}"),
                })
                .collect(),
        }
    }

    #[test]
    fn only_names_the_chain_would_move_are_pinned() {
        let t = snapshot(&[("a", "bin", "1"), ("a", "lib", "1"), ("b", "bin", "2"), ("c", "bin", "1")]);
        let below = |n: &str| match n {
            "a" => Some(("2-1".to_string(), "Base".to_string())),
            "b" => Some(("2-1".to_string(), "Base".to_string())),
            _ => None,
        };
        let pins = pins_for(&t, &LocalPins::default(), below);
        let names: Vec<_> = pins.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, ["a", "c"], "b matches the chain; c is pinned by no repo");
        assert_eq!(pins[0].sha256.len(), 2, "every target subpkg's digest");
        assert_eq!(pins[0].label(), "1-1");
    }

    #[test]
    fn goals_converge_the_target_and_remove_the_rest() {
        let sel = |n: &str, s: &str| Selected::new(PackageId::new(n, s), "1", 1, "d");
        let m = |n: &str, s: &str| {
            let mut m = bare_manifest();
            m.package.name = n.into();
            m.package.subpkg = s.into();
            m
        };
        let g = goals(&[sel("a", "bin")], &[m("a", "bin"), m("z", "bin")]);
        let labels: Vec<String> = g.iter().map(crate::cmd::install::goal_label).collect();
        assert_eq!(labels, ["converge a/bin 1-1", "remove z/bin"]);
    }

    fn bare_manifest() -> pkg_format::Manifest {
        pkg_format::Manifest {
            meta: Default::default(),
            package: pkg_format::PackageHeader {
                name: String::new(),
                subpkg: String::new(),
                version: "1".into(),
                release: 1,
                arch: "x86_64".into(),
            },
            payload: pkg_format::PayloadRef {
                algorithm: "tar.zst".into(),
                sha256: "0".repeat(64),
                size: 0,
            },
            deps: Default::default(),
            multi_installable: pkg_format::MultiInstallable { enabled: false },
            drops: Default::default(),
            license: pkg_format::License { spdx: "MIT".into(), files: Vec::new() },
            files: Vec::new(),
            signature: pkg_format::Signature {
                algorithm: "ed25519".into(),
                public_key: "00".repeat(32),
                value: "00".repeat(64),
            },
        }
    }
}
