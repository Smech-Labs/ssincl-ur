//! `rust_plan`: plan, diff and file a Rust application's crate closure.

use serde_json::{Value, json};

use super::submit::ScratchCandidate;
use super::{Context, arg_attribution, arg_string, wake_designer_if_configured};

pub(crate) fn tool_rust_plan(ctx: &Context<'_>, args: &Value) -> Result<Value, String> {
    // designer-mcp ran cargo on the caller's side; this end only parses what it sent.
    let metadata = match args.get("metadata") {
        Some(Value::String(s)) => s.clone(),
        Some(v @ Value::Object(_)) => v.to_string(),
        _ => {
            return Err("rust_plan: needs `metadata` (cargo metadata JSON) and `lock` (Cargo.lock \
                        text); designer-mcp produces both from app_dir or app_url on the caller's \
                        side"
                .to_string());
        }
    };
    let lock = arg_string(args, "lock")?;
    let closure = arg_string(args, "closure")?;
    if !crate::recipe_gen::is_path_segment(&closure) {
        return Err(format!("rust_plan: closure {closure:?} is not a single path segment"));
    }
    let registry = arg_string(args, "registry")?;

    let dirs = ctx
        .data_dirs
        .as_ref()
        .ok_or_else(|| "rust_plan: designer-mcp was started without a data dir".to_string())?;

    // The root binary is filed only when its non-crates.io source is supplied.
    let app_url = args.get("app_url").and_then(Value::as_str);
    let app_sha = args.get("app_sha256").and_then(Value::as_str);
    let app_source = match (app_url, app_sha) {
        (Some(u), Some(h)) => Some((u, h)),
        (None, None) => None,
        _ => return Err("rust_plan: app_url and app_sha256 must be given together".to_string()),
    };
    let upstream = args
        .get("upstream")
        .and_then(Value::as_str)
        .map(str::to_string)
        .or_else(|| app_url.map(str::to_string))
        .unwrap_or_else(|| "(rust_plan)".to_string());

    // A fresh N-V-R sidesteps stale same-version packages in the shared stage repo.
    let release = match args.get("release").and_then(Value::as_u64) {
        None => 1,
        Some(r) => u32::try_from(r)
            .map_err(|_| format!("rust_plan: release {r} does not fit a u32"))?,
    };

    let attribution = arg_attribution("rust_plan", args)?;
    let mut plan = crate::rust_lock::plan_from_parts(&metadata, &lock).map_err(|e| e.to_string())?;

    // A bare `rust-<crate>` would collapse coexisting semver lines onto one name.
    let names = match ctx.registry_set.root_by_name(&registry) {
        Some(root) => crate::rust_lock::CrateNames::load(root).map_err(|e| format!("rust_plan: {e}"))?,
        None => crate::rust_lock::CrateNames::empty(),
    };
    let names = match ctx.registry_set.stage_repo_root_for(&registry) {
        Some(stage) => names.with_stage_root(stage),
        None => names,
    };
    crate::rust_lock::apply_registry_names(&mut plan, &names);
    // Workspace members declare no homepage, since nothing publishes them.
    if let Some(hp) = args.get("app_homepage").and_then(Value::as_str) {
        crate::rust_lock::apply_internal_homepage(&mut plan, hp);
    }
    // Before plan_diff: a git-tag-stamped workspace version is only a placeholder.
    if let Some(v) = args.get("app_version").and_then(Value::as_str) {
        crate::rust_lock::apply_app_version(&mut plan, v);
    }

    // Classify before writing: a plan filed sight-unseen becomes N withdrawn proposals.
    let rebuild_all = args.get("rebuild_all").and_then(Value::as_bool).unwrap_or(false);
    let diff =
        crate::rust_lock::plan_diff(&plan, &names, app_source.is_some(), release, rebuild_all);
    let digest = diff.digest();
    let apply = args.get("apply").and_then(Value::as_bool).unwrap_or(false);
    let show_unchanged = args.get("show_unchanged").and_then(Value::as_bool).unwrap_or(false);
    let brief = args.get("brief").and_then(Value::as_bool).unwrap_or(false);
    let changes = |d: &crate::rust_lock::PlanDiff| {
        let rows = plan_changes_json(d, show_unchanged);
        if brief { rows.iter().map(|o| json!(change_line(o))).collect() } else { rows }
    };

    if !apply {
        return Ok(json!({
            "closure": closure,
            "registry": registry,
            "apply": false,
            "digest": digest,
            "planned": diff.entries.len(),
            "would_file": diff.filed(),
            "root_filed": app_source.is_some(),
            "counts": diff.counts(),
            "changes": changes(&diff),
            "note": "DRY RUN -- nothing was written and no closure was created. Read `changes`, then re-call with apply=true (pass digest as expect_digest to refuse if the registry moved since). `unchanged`/`superseded` crates are not filed: cargo's lock is a lower bound, so the closure resolves them from canonical. `new-line` adds a second coexisting package for a crate the registry already carries on another semver line. `feature-up` re-cuts a same-version crate whose canonical build lacks features this lock needs, and `abi-up` re-files every registry package that links one -- crate libraries transitively, binaries too -- since the feature change moves its ABI token.",
        }));
    }

    check_expect_digest(args, &digest)?;

    // Outside the data root: submit rejects in-data-root recipe paths.
    let staging = std::env::temp_dir()
        .join(format!("designer-rustplan-{closure}-{}", ulid::Ulid::new()));
    std::fs::create_dir_all(&staging).map_err(|e| e.to_string())?;
    let _staging = ScratchCandidate(staging.clone());

    let (outcomes, applied, carried) = crate::rust_lock::submit_plan(
        dirs,
        ctx.journal,
        &plan,
        &names,
        &crate::rust_lock::SubmitPlanArgs {
            closure_name: &closure,
            registry: &registry,
            staging_dir: &staging,
            app_source,
            release,
            upstream: &upstream,
            attribution: &attribution,
            rebuild_all,
        },
    )
    .map_err(|e| e.to_string())?;
    let woken = wake_designer_if_configured(ctx);

    Ok(json!({
        "closure": closure,
        "registry": registry,
        "apply": true,
        "digest": applied.digest(),
        "planned": applied.entries.len(),
        "submitted": outcomes.len(),
        "root_filed": app_source.is_some(),
        "counts": applied.counts(),
        "changes": changes(&applied),
        "carried": carried,
        "note": "closure created PAUSED; call closure_resume to build (dependencies-first by topo rank). `carried` names were built on the closure's existing same-version candidate, keeping its hand fixes; their release is that candidate's, not the one in `changes`.",
        "designer_woken": woken,
    }))
}

/// Opt-in guard: refuse an apply quoting a digest the plan no longer has.
fn check_expect_digest(args: &Value, digest: &str) -> Result<(), String> {
    match args.get("expect_digest").and_then(Value::as_str) {
        Some(expect) if expect != digest => Err(format!(
            "rust_plan: expect_digest {expect} does not match this plan's digest {digest} -- the \
             registry moved since the dry run, so the diff you approved is not the one that would \
             land. Re-run without apply and read the diff again."
        )),
        _ => Ok(()),
    }
}

/// `unchanged` entries are hidden unless asked for: they bury the lines that matter.
fn plan_changes_json(diff: &crate::rust_lock::PlanDiff, show_unchanged: bool) -> Vec<Value> {
    diff.entries
        .iter()
        .filter(|e| show_unchanged || e.change != crate::rust_lock::PlanChange::Unchanged)
        .map(|e| {
            let mut o = json!({
                "name": e.name,
                "crate": e.crate_name,
                "version": e.version,
                "change": e.change.as_str(),
                "filed": e.change.is_filed(),
            });
            if e.change.is_filed() {
                o["release"] = json!(e.release);
            }
            if let Some(v) = &e.registry_version {
                o["registry_version"] = json!(v);
                o["registry_release"] = json!(e.registry_release);
            }
            if e.is_root {
                o["root"] = json!(true);
            }
            o
        })
        .collect()
}

/// One `changes` row as a line: `rust-foo 1.2.3-2 version-up from 1.2.2-1 root`;
/// a crate that is not filed has no release of its own.
fn change_line(o: &Value) -> String {
    let s = |k: &str| o.get(k).and_then(Value::as_str).unwrap_or("");
    let release = o.get("release").and_then(Value::as_u64).map_or(String::new(), |r| format!("-{r}"));
    let mut line = format!("{} {}{} {}", s("name"), s("version"), release, s("change"));
    if let Some(v) = o.get("registry_version").and_then(Value::as_str) {
        let r = o.get("registry_release").and_then(Value::as_u64).map_or(String::new(), |r| format!("-{r}"));
        line.push_str(&format!(" from {v}{r}"));
    }
    if o.get("root").and_then(Value::as_bool) == Some(true) {
        line.push_str(" root");
    }
    line
}

#[cfg(test)]
mod tests {
    use super::*;

    use serde_json::{Value, json};

    use crate::mcp::test_support::*;

    const PLANNED_META: &str = r#"{
      "workspace_root":"/w",
      "packages":[{"name":"planned","version":"0.1.0","id":"planned 0.1.0 (path+file:///w)",
        "source":null,"manifest_path":"/w/Cargo.toml","targets":[{"kind":["bin"],"name":"planned"}]}],
      "resolve":{"root":"planned 0.1.0 (path+file:///w)",
        "nodes":[{"id":"planned 0.1.0 (path+file:///w)","features":[],"deps":[]}]}
    }"#;
    const PLANNED_LOCK: &str = "version = 4\n\n[[package]]\nname = \"planned\"\nversion = \"0.1.0\"\n";

    fn planned_args(extra: Value) -> Value {
        let mut a = json!({ "metadata": PLANNED_META, "lock": PLANNED_LOCK, "closure": "c", "registry": "dev" });
        for (k, v) in extra.as_object().unwrap() {
            a[k] = v.clone();
        }
        a
    }

    fn rust_plan_text(ctx: &Context<'_>, args: Value) -> String {
        tool_text(&call_with_ctx(ctx, "rust_plan", args))
    }

    #[test]
    fn rust_plan_refuses_bad_arguments_before_planning() {
        let j = fresh();
        let tmp = tempfile::tempdir().unwrap();
        let ctx = submit_ctx(&j, tmp.path());
        let t = rust_plan_text(&ctx, planned_args(json!({ "release": 4294967297u64 })));
        assert!(t.contains("does not fit a u32"), "{t}");
        let t = rust_plan_text(&ctx, planned_args(json!({ "closure": "../x" })));
        assert!(t.contains("not a single path segment"), "{t}");
        for pair in [json!({ "app_url": "https://x/a.tar" }), json!({ "app_sha256": "ab" })] {
            let t = rust_plan_text(&ctx, planned_args(pair));
            assert!(t.contains("must be given together"), "{t}");
        }
        // The server never runs cargo, so a bare tree path is not an input it can use.
        let t = rust_plan_text(&ctx, json!({ "app_dir": "/w", "closure": "c", "registry": "dev" }));
        assert!(t.contains("needs `metadata`"), "{t}");
        assert!(j.closure_by_name("c").unwrap().is_none());
    }

    #[test]
    fn rust_plan_refuses_metadata_naming_a_path_as_a_crate() {
        let j = fresh();
        let tmp = tempfile::tempdir().unwrap();
        let ctx = submit_ctx(&j, tmp.path());
        let hostile = PLANNED_META.replace(r#""kind":["bin"],"name":"planned""#, r#""kind":["bin"],"name":"../../x""#);
        let mut args = planned_args(json!({ "apply": true }));
        args["metadata"] = json!(hostile);
        let t = rust_plan_text(&ctx, args);
        assert!(t.contains("metadata names package"), "{t}");
        assert!(j.closure_by_name("c").unwrap().is_none());
    }

    #[test]
    fn a_brief_change_is_one_line() {
        let o = json!({ "name": "rust-foo", "crate": "foo", "version": "1.2.3", "change": "version-up",
                        "filed": true, "release": 2, "registry_version": "1.2.2", "registry_release": 1, "root": true });
        assert_eq!(change_line(&o), "rust-foo 1.2.3-2 version-up from 1.2.2-1 root");
        let o = json!({ "name": "rust-bar", "version": "0.4.0", "change": "superseded", "filed": false,
                        "registry_version": "0.4.1", "registry_release": 3 });
        assert_eq!(change_line(&o), "rust-bar 0.4.0 superseded from 0.4.1-3");
    }

    #[test]
    fn rust_plan_dry_run_reports_a_digest_and_writes_nothing() {
        let j = fresh();
        let tmp = tempfile::tempdir().unwrap();
        let ctx = submit_ctx(&j, tmp.path());
        let args = planned_args(json!({}));
        let v = call_with_ctx(&ctx, "rust_plan", args.clone());
        let body = payload(&v);
        assert_eq!(body["apply"], false, "{v}");
        assert!(!body["digest"].as_str().unwrap().is_empty());
        assert_eq!(body["root_filed"], false);
        assert!(j.closure_by_name("c").unwrap().is_none());

        let mut stale = args.clone();
        stale["apply"] = json!(true);
        stale["expect_digest"] = json!("not-the-digest");
        let t = rust_plan_text(&ctx, stale);
        assert!(t.contains("does not match"), "{t}");
        assert!(j.closure_by_name("c").unwrap().is_none());

        let mut apply = args;
        apply["closure"] = json!("rust-plan-staging-test");
        apply["apply"] = json!(true);
        let v = call_with_ctx(&ctx, "rust_plan", apply);
        assert_eq!(payload(&v)["apply"], true, "{v}");
        let leftover = std::fs::read_dir(std::env::temp_dir())
            .unwrap()
            .filter_map(|e| e.ok())
            .any(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with("designer-rustplan-rust-plan-staging-test")
            });
        assert!(!leftover, "the staging dir outlived the apply");
    }

    fn diff_fixture() -> crate::rust_lock::PlanDiff {
        use crate::rust_lock::{PlanChange, PlanEntry};
        let e = |name: &str, version: &str, release, change| PlanEntry {
            name: name.to_string(),
            crate_name: name.trim_start_matches("rust-").to_string(),
            version: version.to_string(),
            release,
            registry_version: None,
            registry_release: None,
            is_root: false,
            change,
        };
        crate::rust_lock::PlanDiff {
            entries: vec![
                e("rust-serde", "1.0.231", 1, PlanChange::VersionUp),
                e("rust-cfg-if", "1.0.4", 0, PlanChange::Unchanged),
                e("rust-libc", "0.2.180", 0, PlanChange::Superseded),
                PlanEntry { is_root: true, ..e("myapp", "1.0.0", 5, PlanChange::ReleaseUp) },
            ],
        }
    }

    #[test]
    fn plan_changes_hides_unchanged_entries_unless_asked() {
        let diff = diff_fixture();
        let terse = plan_changes_json(&diff, false);
        assert_eq!(terse.len(), 3, "{terse:?}");
        assert!(!terse.iter().any(|c| c["change"] == "unchanged"));
        // Superseded stays visible: it is a decision not to file something the
        // lock asked for, which the reviewer must see.
        assert!(terse.iter().any(|c| c["change"] == "superseded"));

        let full = plan_changes_json(&diff, true);
        assert_eq!(full.len(), 4);
        assert!(full.iter().any(|c| c["change"] == "unchanged"));
    }

    #[test]
    fn plan_changes_carry_release_only_for_filed_entries() {
        let changes = plan_changes_json(&diff_fixture(), true);
        let by = |n: &str| changes.iter().find(|c| c["name"] == n).unwrap().clone();

        let serde = by("rust-serde");
        assert_eq!(serde["filed"], json!(true));
        assert_eq!(serde["release"], json!(1));
        assert_eq!(serde["crate"], json!("serde"));
        assert!(serde.get("root").is_none());

        // An unfiled entry has no meaningful release -- reporting one invites
        // reading it as "this is what will land".
        let libc = by("rust-libc");
        assert_eq!(libc["filed"], json!(false));
        assert!(libc.get("release").is_none());

        assert_eq!(by("myapp")["root"], json!(true));
    }

    #[test]
    fn plan_changes_report_the_registry_side_when_there_is_one() {
        let mut diff = diff_fixture();
        diff.entries[0].registry_version = Some("1.0.228".into());
        diff.entries[0].registry_release = Some(4);
        let changes = plan_changes_json(&diff, false);
        let serde = changes.iter().find(|c| c["name"] == "rust-serde").unwrap();
        assert_eq!(serde["registry_version"], json!("1.0.228"));
        assert_eq!(serde["registry_release"], json!(4));
        // A crate the registry does not carry says nothing about it.
        let libc = changes.iter().find(|c| c["name"] == "rust-libc").unwrap();
        assert!(libc.get("registry_version").is_none());
    }

    #[test]
    fn expect_digest_refuses_a_stale_apply() {
        let stale = check_expect_digest(&json!({ "expect_digest": "0011223344556677" }), "aabbccddeeff0011");
        let msg = stale.unwrap_err();
        assert!(msg.contains("0011223344556677") && msg.contains("aabbccddeeff0011"), "{msg}");
        assert!(msg.contains("registry moved"), "{msg}");
    }

    #[test]
    fn expect_digest_is_opt_in_and_passes_when_it_matches() {
        assert!(check_expect_digest(&json!({}), "aabbccddeeff0011").is_ok());
        assert!(
            check_expect_digest(&json!({ "expect_digest": "aabbccddeeff0011" }), "aabbccddeeff0011")
                .is_ok()
        );
    }

}
