//! `pkg pin` / `pkg unpin`: local pins in `/etc/pkg/pins.d`. A hold is a pin
//! at the installed build. Spec: docs/design/history.md, "Local pins".

use std::collections::{BTreeMap, BTreeSet};

use crate::cli::{PinArgs, UnpinArgs};
use crate::cmd::{Ctx, Error};
use crate::common::local_pins::{self, LOCAL_FILE, Pin};

pub fn pin(ctx: &Ctx, args: PinArgs) -> Result<(), Error> {
    if args.names.is_empty() {
        return list(ctx);
    }
    let _lock = local_pins::lock(&ctx.pins_dir)?;
    let pins = local_pins::load_for(ctx)?;
    drop_stale(&pins);
    let state =
        pkg_state::open_readonly(&ctx.state_root).map_err(|e| Error::State(e.to_string()))?;
    let mut local = local_pins::read_file(&ctx.pins_dir, LOCAL_FILE)?;
    let mut done = Vec::new();
    for name in &args.names {
        if let Some(l) = pins.get(name).filter(|l| !l.file.ends_with(LOCAL_FILE)) {
            return Err(Error::InvalidArg(format!(
                "{name} is already pinned at {} by {}; `pkg unpin {name}` first",
                l.pin.label(),
                l.file.display()
            )));
        }
        let pin = installed_pin(&state, name)?;
        done.push(format!("{name} at {}", pin.label()));
        local.retain(|p| p.name != *name);
        local.push(pin);
    }
    local.sort_by(|a, b| a.name.cmp(&b.name));
    local_pins::write(&ctx.pins_dir, LOCAL_FILE, "written by pkg pin", &local)?;
    report(ctx, "pinned", &done, &ctx.pins_dir.join(LOCAL_FILE));
    Ok(())
}

/// The pin that holds `name` where it is: every installed subpkg's digest
/// at the one label they share.
fn installed_pin(state: &pkg_state::State, name: &str) -> Result<Pin, Error> {
    let mut labels: BTreeSet<(String, u32)> = BTreeSet::new();
    let mut sha256 = BTreeMap::new();
    for (id, m) in state.list().filter(|(id, _)| id.name == name) {
        if id.variant.is_some() {
            return Err(Error::InvalidArg(format!(
                "{name} is multi-installable; a pin names one build, so it cannot hold \
                 several installed side by side"
            )));
        }
        labels.insert((m.package.version.clone(), m.package.release));
        sha256.insert(m.package.subpkg.clone(), m.payload.sha256.clone());
    }
    let mut labels = labels.into_iter();
    match (labels.next(), labels.next()) {
        (None, _) => Err(Error::InvalidArg(format!(
            "{name} is not installed; `pkg pin` holds an installed package where it is"
        ))),
        (Some(_), Some(_)) => Err(Error::InvalidArg(format!(
            "{name}'s installed subpackages are at different builds; run `pkg upgrade {name}` \
             first, so there is one build to hold"
        ))),
        (Some((version, release)), None) => Ok(Pin {
            name: name.to_string(),
            version,
            release,
            sha256,
            origin: Some("pkg pin".into()),
        }),
    }
}

pub fn unpin(ctx: &Ctx, args: UnpinArgs) -> Result<(), Error> {
    if args.names.is_empty() && !args.all {
        return Err(Error::InvalidArg("name the packages to unpin, or pass --all".into()));
    }
    let _lock = local_pins::lock(&ctx.pins_dir)?;
    let pins = local_pins::load_for(ctx)?;
    drop_stale(&pins);
    let wanted: BTreeSet<&str> = if args.all {
        pins.by_name.keys().map(String::as_str).collect()
    } else {
        args.names.iter().map(String::as_str).collect()
    };
    for name in &wanted {
        if pins.get(name).is_none() {
            return Err(Error::InvalidArg(format!("{name} is not pinned")));
        }
    }
    let files: BTreeSet<&std::path::Path> =
        wanted.iter().map(|n| pins.get(n).unwrap().file.as_path()).collect();
    for file in files {
        let name = file.file_name().and_then(|n| n.to_str()).unwrap_or_default();
        let dir = file.parent().unwrap_or(&ctx.pins_dir);
        let mut kept = local_pins::read_file(dir, name)?;
        kept.retain(|p| !wanted.contains(p.name.as_str()));
        let header = match local_pins::rollback_seq(file) {
            Some(seq) => format!("written by pkg rollback (transaction #{seq})"),
            None => "written by pkg pin".into(),
        };
        local_pins::write(dir, name, &header, &kept)?;
    }
    let done: Vec<String> = wanted.iter().map(|n| n.to_string()).collect();
    report(ctx, "unpinned", &done, &ctx.pins_dir);
    Ok(())
}

/// A rollback's pins whose rollback never committed: the loader already
/// ignores them, and the next writer deletes them.
fn drop_stale(pins: &local_pins::LocalPins) {
    for (file, why) in &pins.ignored {
        match std::fs::remove_file(file) {
            Ok(()) => eprintln!("removed {} ({why})", file.display()),
            Err(e) => eprintln!("warning: could not remove {}: {e}", file.display()),
        }
    }
}

fn report(ctx: &Ctx, verb: &str, done: &[String], at: &std::path::Path) {
    if ctx.json {
        let v = serde_json::json!({ "ok": true, "kind": verb, "names": done, "path": at });
        println!("{}", serde_json::to_string_pretty(&v).unwrap());
    } else {
        println!("{verb} {} ({})", done.join(", "), at.display());
    }
}

fn list(ctx: &Ctx) -> Result<(), Error> {
    let pins = local_pins::load_for(ctx)?;
    // The comparison is a label, never a reason to fail the listing. A repo
    // whose pins cannot be read would read as "no repo pins it".
    let chain = crate::common::label_pin_chain(ctx).ok().filter(|c| c.unbacked().is_empty());
    let held = chain
        .as_ref()
        .map(|c| local_pins::held(&pins, None, local_pins::below_pins(c)))
        .unwrap_or_default();
    let below = |name: &str| -> String {
        match (&chain, held.iter().find(|h| h.name == name)) {
            (None, _) => "chain not reachable".into(),
            (Some(_), None) => "matches the chain".into(),
            (Some(_), Some(h)) => match (&h.chain, &h.repo) {
                (Some(l), Some(r)) => format!("{r} has {l}"),
                _ => "no repo pins it".into(),
            },
        }
    };
    if ctx.json {
        let rows: Vec<_> = pins
            .by_name
            .values()
            .map(|l| {
                serde_json::json!({
                    "name": l.pin.name,
                    "pinned": l.pin.label(),
                    "file": l.file,
                    "origin": l.pin.origin,
                    "chain": below(&l.pin.name),
                })
            })
            .collect();
        let v = serde_json::json!({ "ok": true, "kind": "pins", "pins": rows });
        println!("{}", serde_json::to_string_pretty(&v).unwrap());
        return Ok(());
    }
    if pins.is_empty() {
        println!("no local pins ({})", ctx.pins_dir.display());
        return Ok(());
    }
    for l in pins.by_name.values() {
        println!(
            "{} {}  [{}]  {}  -- {}",
            l.pin.name,
            l.pin.label(),
            below(&l.pin.name),
            l.pin.origin.as_deref().unwrap_or("-"),
            l.file.display()
        );
    }
    Ok(())
}
