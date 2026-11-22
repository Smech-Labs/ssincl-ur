//! Filing tools: `redo` and `candidate_submit`.

use registry_layout::RegistryLayout;
use serde_json::{Value, json};

use super::{Context, arg_attribution, arg_string, wake_designer_if_configured};

pub(super) fn tool_redo(ctx: &Context<'_>, args: &Value) -> Result<Value, String> {
    super::for_each_item(args, "name", "names", |a| redo_one(ctx, a))
}

fn redo_one(ctx: &Context<'_>, args: &Value) -> Result<Value, String> {
    let name = arg_string(args, "name")?;
    let registry = arg_string(args, "registry")?;
    for (what, v) in [("name", &name), ("registry", &registry)] {
        if !crate::recipe_gen::is_path_segment(v) {
            return Err(format!("redo: {what} {v:?} is not a single path segment"));
        }
    }
    let closure = arg_string(args, "closure")?;
    let attribution = arg_attribution("redo", args)?;
    let bump_release = args.get("no_release_bump").and_then(Value::as_bool) != Some(true);
    let meta = crate::closure::RedoMeta {
        description: args
            .get("description")
            .and_then(Value::as_str)
            .map(str::to_string),
        homepage: args.get("homepage").and_then(Value::as_str).map(str::to_string),
        summary: args.get("summary").and_then(Value::as_str).map(str::to_string),
    };

    let dirs = ctx
        .data_dirs
        .as_ref()
        .ok_or_else(|| "redo: designer-mcp was started without a data dir".to_string())?;
    let recipes_root = ctx
        .canonical_recipes_root
        .as_deref()
        .ok_or_else(|| "redo: canonical_recipes_root is unconfigured on the server".to_string())?;

    // Registries are siblings of canonical_recipes_root.
    let registry_root = recipes_root
        .parent()
        .ok_or_else(|| format!("redo: {} has no parent dir", recipes_root.display()))?
        .join(&registry);
    let src = registry_root.recipe_dir(&name);
    if !src.join("recipe.toml").is_file() {
        return Err(format!(
            "redo: {}/recipe.toml not found (registry={registry:?}, name={name:?})",
            src.display()
        ));
    }

    let outcome =
        crate::closure::redo_into_closure(
            dirs,
            ctx.journal,
            &closure,
            &name,
            &src,
            None,
            bump_release,
            &meta,
            &attribution,
        )
            .map_err(|e| e.to_string())?;
    let woken = wake_designer_if_configured(ctx);

    Ok(json!({
        "closure": closure,
        "closure_id": outcome.closure_id,
        "target_id": outcome.target_id,
        "name": name,
        "registry": registry,
        "candidate_dir": outcome.candidate_dir.display().to_string(),
        "release_bumped_to": outcome.bumped,
        "reopened": outcome.reopened,
        "prior_state": outcome.prior_state,
        "designer_woken": woken,
    }))
}

/// A staging dir that only exists to be cloned out of; removed on drop.
pub(super) struct ScratchCandidate(pub(super) std::path::PathBuf);

impl Drop for ScratchCandidate {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Stage submitted content under candidates/ (the data-root guard's exemption); every bad file is an error, never a skip.
fn stage_submitted_files(
    dirs: &crate::layout::DataDirs,
    name: &str,
    files: &[Value],
) -> Result<ScratchCandidate, String> {
    use base64::Engine as _;
    use std::path::{Component, Path};

    let dir = dirs
        .candidates
        .join(name)
        .join(format!("submit-{}", ulid::Ulid::new()));
    std::fs::create_dir_all(&dir)
        .map_err(|e| format!("candidate_submit: create {}: {e}", dir.display()))?;
    // From here on the dir is owned by the guard, so an early return cleans up.
    let guard = ScratchCandidate(dir.clone());

    let mut saw_recipe = false;
    for f in files {
        let fname = f
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| "candidate_submit: every files[] entry needs a name".to_string())?;
        let rel = Path::new(fname);
        if rel.is_absolute()
            || rel.components().any(|c| {
                matches!(
                    c,
                    Component::ParentDir | Component::RootDir | Component::Prefix(_)
                )
            })
        {
            return Err(format!("candidate_submit: unsafe path {fname:?}"));
        }
        let text = f.get("text").and_then(Value::as_str);
        let b64 = f.get("b64").and_then(Value::as_str);
        let bytes = match (text, b64) {
            (Some(t), None) => t.as_bytes().to_vec(),
            (None, Some(b)) => base64::engine::general_purpose::STANDARD
                .decode(b)
                .map_err(|e| format!("candidate_submit: {fname} has invalid base64: {e}"))?,
            (Some(_), Some(_)) => {
                return Err(format!("candidate_submit: {fname} has both text and b64"));
            }
            (None, None) => {
                return Err(format!("candidate_submit: {fname} has neither text nor b64"));
            }
        };
        if rel == Path::new("recipe.toml") {
            saw_recipe = true;
        }
        let dest = dir.join(rel);
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("candidate_submit: create {}: {e}", parent.display()))?;
        }
        std::fs::write(&dest, &bytes)
            .map_err(|e| format!("candidate_submit: write {}: {e}", dest.display()))?;
    }
    if !saw_recipe {
        return Err("candidate_submit: files[] must include recipe.toml".to_string());
    }
    Ok(guard)
}

fn arg_credit(args: &Value) -> Result<crate::model::Credit, String> {
    let field = |key: &str| args.get(key).and_then(Value::as_str).filter(|v| !v.trim().is_empty());
    let contributor = field("contributor")
        .map(crate::model::Contributor::parse)
        .transpose()
        .map_err(|e| format!("candidate_submit: {e}"))?;
    let pull_request = field("pull_request")
        .map(crate::model::Credit::parse_pull_request)
        .transpose()
        .map_err(|e| format!("candidate_submit: {e}"))?;
    Ok(crate::model::Credit { contributor, pull_request })
}

pub(crate) fn tool_candidate_submit(ctx: &Context<'_>, args: &Value) -> Result<Value, String> {
    let closure = arg_string(args, "closure")?;
    let name = arg_string(args, "name")?;
    if !crate::recipe_gen::is_path_segment(&name) {
        return Err(format!("candidate_submit: name {name:?} is not a single path segment"));
    }
    let attribution = arg_attribution("candidate_submit", args)?;
    let credit = arg_credit(args)?;

    let dirs = ctx.data_dirs.as_ref().ok_or_else(|| {
        "candidate_submit: designer-mcp was started without a data dir".to_string()
    })?;

    // Content, not a path: designer-api's sandbox hides the caller's filesystem.
    let inline = args.get("files").and_then(Value::as_array);
    let path_arg = args.get("recipe_path").and_then(Value::as_str);
    // Held to the end of the call: dropping it deletes the staged dir.
    let _scratch;
    let (src, default_upstream) = match (inline, path_arg) {
        (Some(_), Some(_)) => {
            return Err(
                "candidate_submit: pass files or recipe_path, not both".to_string()
            );
        }
        (None, None) => {
            return Err(
                "candidate_submit: needs files (the recipe dir's contents) or recipe_path"
                    .to_string(),
            );
        }
        (Some(files), None) => {
            _scratch = stage_submitted_files(dirs, &name, files)?;
            (
                _scratch.0.clone(),
                format!("(candidate_submit of {name} content)"),
            )
        }
        (None, Some(recipe_path)) => {
            let src = std::path::PathBuf::from(recipe_path);
            if !src.is_absolute() {
                return Err(format!(
                    "candidate_submit: recipe_path {recipe_path:?} must be absolute (the server does not share the producer's cwd)"
                ));
            }
            if !src.join("recipe.toml").is_file() {
                return Err(format!(
                    "candidate_submit: {recipe_path}/recipe.toml not found -- designer-api reads this path in its own mount namespace, and /home and /tmp are not in it; submit the recipe as `files` instead"
                ));
            }
            (src, format!("(candidate_submit of {recipe_path})"))
        }
    };
    let src = src.as_path();
    let upstream = args
        .get("upstream")
        .and_then(Value::as_str)
        .map(str::to_string)
        .unwrap_or(default_upstream);

    let outcome = crate::closure::submit_candidate_into_closure(
        dirs,
        ctx.journal,
        &closure,
        &name,
        src,
        &upstream,
        &attribution,
        &credit,
    )
    .map_err(|e| e.to_string())?;
    let woken = if outcome.deduped {
        false
    } else {
        wake_designer_if_configured(ctx)
    };

    Ok(json!({
        "closure": closure,
        "closure_id": outcome.closure_id,
        "target_id": outcome.target_id,
        "name": name,
        "candidate_dir": outcome.candidate_dir.display().to_string(),
        "deduped": outcome.deduped,
        "reopened": outcome.reopened,
        "prior_state": outcome.prior_state,
        "designer_woken": woken,
    }))
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use crate::mcp::Context;
    use crate::mcp::test_support::*;
    use crate::model::TargetState;

    /// Plant a canonical recipe at `<root>/<registry>/recipes/<name>/`
    /// and return the recipes-root (`<root>/<registry>`) that the tool
    /// is handed as `canonical_recipes_root`.
    fn plant_registry_recipe(
        root: &std::path::Path,
        registry: &str,
        name: &str,
        release: u32,
    ) -> std::path::PathBuf {
        let recipes_root = root.join(registry);
        let dir = recipes_root.join("recipes").join(name);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("recipe.toml"),
            format!(
                "[recipe]\nname = {name:?}\nversion = \"1.0.0\"\nrelease = {release}\nlicense_hint = \"MIT\"\n"
            ),
        )
        .unwrap();
        recipes_root
    }

    #[test]
    fn redo_files_target_and_bumps_release() {
        let j = fresh();
        let tmp = tempfile::tempdir().unwrap();
        let dirs = crate::layout::DataDirs::at(tmp.path().join("designer"));
        crate::layout::init_data_dir(&dirs).unwrap();
        let recipes_root = plant_registry_recipe(&tmp.path().join("recipes"), "dev", "widget", 2);

        seed_closure(&j, "rebuild");
        let ctx = Context::read_only(&j)
            .with_data_dirs_inline(dirs)
            .with_canonical_root(recipes_root);
        let v = call_with_ctx(&ctx, "redo", json!({
            "name": "widget",
            "registry": "dev",
            "closure": "rebuild",
        }));
        assert_eq!(v["result"]["isError"], json!(false), "{}", tool_text(&v));
        let p = payload(&v);
        assert_eq!(p["reopened"], json!(false));
        assert_eq!(p["release_bumped_to"], json!(3));
        assert_eq!(p["registry"], json!("dev"));
        assert_eq!(p["name"], json!("widget"));

        // The pre-seeded closure now carries one pending target.
        let closure = j.closure_by_name("rebuild").unwrap().unwrap();
        let target = j
            .target_by_name_in_closure(&closure.id, "widget")
            .unwrap()
            .unwrap();
        assert_eq!(target.state, TargetState::Pending);

        // The candidate clone exists and carries the bumped release;
        // the canonical recipe is untouched.
        let cand = std::path::PathBuf::from(p["candidate_dir"].as_str().unwrap());
        let cand_toml = std::fs::read_to_string(cand.join("recipe.toml")).unwrap();
        assert!(cand_toml.contains("release = 3"), "{cand_toml}");
        let canon = std::fs::read_to_string(
            tmp.path().join("recipes/dev/recipes/widget/recipe.toml"),
        )
        .unwrap();
        assert!(canon.contains("release = 2"), "{canon}");
    }

    #[test]
    fn redo_applies_metadata_to_candidate_only() {
        let j = fresh();
        let tmp = tempfile::tempdir().unwrap();
        let dirs = crate::layout::DataDirs::at(tmp.path().join("designer"));
        crate::layout::init_data_dir(&dirs).unwrap();
        let recipes_root = plant_registry_recipe(&tmp.path().join("recipes"), "dev", "widget", 2);

        seed_closure(&j, "rebuild");
        let ctx = Context::read_only(&j)
            .with_data_dirs_inline(dirs)
            .with_canonical_root(recipes_root);
        let v = call_with_ctx(&ctx, "redo", json!({
            "name": "widget",
            "registry": "dev",
            "closure": "rebuild",
            "description": "doodad for widgeting things",
            "homepage": "https://widget.example.org/",
            "summary": "A widget does widget things.\nAll day long.\n",
        }));
        assert_eq!(v["result"]["isError"], json!(false), "{}", tool_text(&v));
        let p = payload(&v);

        let cand = std::path::PathBuf::from(p["candidate_dir"].as_str().unwrap());
        let cand_toml = std::fs::read_to_string(cand.join("recipe.toml")).unwrap();
        assert!(cand_toml.contains("description = \"doodad for widgeting things\""), "{cand_toml}");
        assert!(cand_toml.contains("homepage = \"https://widget.example.org/\""), "{cand_toml}");
        assert!(cand_toml.contains("summary = \"\"\"\nA widget does widget things."), "{cand_toml}");
        assert!(cand_toml.contains("release = 3"), "{cand_toml}");

        // The canonical recipe is untouched -- promotion stays human-gated.
        let canon = std::fs::read_to_string(
            tmp.path().join("recipes/dev/recipes/widget/recipe.toml"),
        )
        .unwrap();
        assert!(!canon.contains("doodad"), "{canon}");
        assert!(!canon.contains("widget.example.org"), "{canon}");
    }

    #[test]
    fn redo_rejects_bad_metadata() {
        let j = fresh();
        let tmp = tempfile::tempdir().unwrap();
        let dirs = crate::layout::DataDirs::at(tmp.path().join("designer"));
        crate::layout::init_data_dir(&dirs).unwrap();
        let recipes_root = plant_registry_recipe(&tmp.path().join("recipes"), "dev", "widget", 2);

        let ctx = Context::read_only(&j)
            .with_data_dirs_inline(dirs)
            .with_canonical_root(recipes_root);
        for (key, bad) in [
            ("description", "two\nlines"),
            ("description", ""),
            ("homepage", "ftp://nope/"),
            ("summary", "tri \"\"\" ple"),
        ] {
            let v = call_with_ctx(&ctx, "redo", json!({
                "name": "widget",
                "registry": "dev",
                "closure": "rebuild",
                key: bad,
            }));
            assert_eq!(v["result"]["isError"], json!(true), "{key}={bad:?} must be rejected");
        }
    }

    #[test]
    fn redo_reopens_existing_target() {
        let j = fresh();
        let tmp = tempfile::tempdir().unwrap();
        let dirs = crate::layout::DataDirs::at(tmp.path().join("designer"));
        crate::layout::init_data_dir(&dirs).unwrap();
        let recipes_root = plant_registry_recipe(&tmp.path().join("recipes"), "dev", "widget", 1);

        seed_closure(&j, "rebuild");
        let ctx = Context::read_only(&j)
            .with_data_dirs_inline(dirs)
            .with_canonical_root(recipes_root);
        let args = json!({ "name": "widget", "registry": "dev", "closure": "rebuild" });
        let first = payload(&call_with_ctx(&ctx, "redo", args.clone()));
        assert_eq!(first["reopened"], json!(false));

        // Drive the freshly-filed target to a terminal promoted state,
        // then redo again: it must reopen rather than collide on the
        // (closure_id, name) unique key.
        let closure = j.closure_by_name("rebuild").unwrap().unwrap();
        let target = j
            .target_by_name_in_closure(&closure.id, "widget")
            .unwrap()
            .unwrap();
        j.advance_target_state(&target.id, TargetState::Promoted).unwrap();

        let second = payload(&call_with_ctx(&ctx, "redo", args));
        assert_eq!(second["reopened"], json!(true));
        assert_eq!(second["prior_state"], json!("promoted"));
        let reopened = j.get_target(&target.id).unwrap().unwrap();
        assert_eq!(reopened.state, TargetState::Pending);
    }

    #[test]
    fn redo_no_release_bump_keeps_release() {
        let j = fresh();
        let tmp = tempfile::tempdir().unwrap();
        let dirs = crate::layout::DataDirs::at(tmp.path().join("designer"));
        crate::layout::init_data_dir(&dirs).unwrap();
        let recipes_root = plant_registry_recipe(&tmp.path().join("recipes"), "dev", "widget", 5);

        seed_closure(&j, "rebuild");
        let ctx = Context::read_only(&j)
            .with_data_dirs_inline(dirs)
            .with_canonical_root(recipes_root);
        let p = payload(&call_with_ctx(&ctx, "redo", json!({
            "name": "widget",
            "registry": "dev",
            "closure": "rebuild",
            "no_release_bump": true,
        })));
        assert_eq!(p["release_bumped_to"], json!(null));
        let cand = std::path::PathBuf::from(p["candidate_dir"].as_str().unwrap());
        let cand_toml = std::fs::read_to_string(cand.join("recipe.toml")).unwrap();
        assert!(cand_toml.contains("release = 5"), "{cand_toml}");
    }

    #[test]
    fn redo_refuses_when_recipe_missing() {
        let j = fresh();
        let tmp = tempfile::tempdir().unwrap();
        let dirs = crate::layout::DataDirs::at(tmp.path().join("designer"));
        crate::layout::init_data_dir(&dirs).unwrap();
        // Registry exists but has no `widget` recipe.
        let recipes_root = plant_registry_recipe(&tmp.path().join("recipes"), "dev", "gadget", 1);

        let ctx = Context::read_only(&j)
            .with_data_dirs_inline(dirs)
            .with_canonical_root(recipes_root);
        let v = call_with_ctx(&ctx, "redo", json!({
            "name": "widget",
            "registry": "dev",
            "closure": "rebuild",
        }));
        assert_eq!(v["result"]["isError"], json!(true));
        assert!(tool_text(&v).contains("recipe.toml not found"), "{}", tool_text(&v));
    }

    #[test]
    fn redo_refuses_when_canonical_root_unconfigured() {
        let j = fresh();
        let tmp = tempfile::tempdir().unwrap();
        let dirs = crate::layout::DataDirs::at(tmp.path().join("designer"));
        crate::layout::init_data_dir(&dirs).unwrap();
        // data_dirs present, canonical root absent.
        let ctx = Context::read_only(&j).with_data_dirs_inline(dirs);
        let v = call_with_ctx(&ctx, "redo", json!({
            "name": "widget",
            "registry": "dev",
            "closure": "rebuild",
        }));
        assert_eq!(v["result"]["isError"], json!(true));
        assert!(tool_text(&v).contains("canonical_recipes_root"), "{}", tool_text(&v));
    }

    #[test]
    fn redo_refuses_unknown_closure() {
        let j = fresh();
        let tmp = tempfile::tempdir().unwrap();
        let dirs = crate::layout::DataDirs::at(tmp.path().join("designer"));
        crate::layout::init_data_dir(&dirs).unwrap();
        let recipes_root = plant_registry_recipe(&tmp.path().join("recipes"), "dev", "widget", 2);

        // The recipe resolves but the closure was never created: redo
        // must refuse rather than silently auto-create an active closure.
        let ctx = Context::read_only(&j)
            .with_data_dirs_inline(dirs)
            .with_canonical_root(recipes_root);
        let v = call_with_ctx(&ctx, "redo", json!({
            "name": "widget",
            "registry": "dev",
            "closure": "never-made",
        }));
        assert_eq!(v["result"]["isError"], json!(true), "{}", tool_text(&v));
        assert!(tool_text(&v).contains("does not exist"), "{}", tool_text(&v));
        assert!(tool_text(&v).contains("closure_create"), "{}", tool_text(&v));
        assert!(j.closure_by_name("never-made").unwrap().is_none());
    }

    /// Plant an external candidate recipe dir (what upstream-watcher
    /// hands over) and return its absolute path.
    fn plant_candidate(
        root: &std::path::Path,
        name: &str,
        version: &str,
        release: u32,
    ) -> std::path::PathBuf {
        let dir = root.join(name);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("recipe.toml"),
            format!(
                "[recipe]\nname = {name:?}\nversion = {version:?}\nrelease = {release}\nlicense_hint = \"MIT\"\n\n[[source]]\nurl = \"https://example.org/{name}-{version}.tar.gz\"\nsha256 = \"{}\"\n",
                "a".repeat(64)
            ),
        )
        .unwrap();
        dir
    }

    #[test]
    fn candidate_submit_files_target_without_release_bump() {
        let j = fresh();
        let tmp = tempfile::tempdir().unwrap();
        seed_closure(&j, "upstream-bumps");
        let ctx = submit_ctx(&j, tmp.path());
        let src = plant_candidate(&tmp.path().join("work"), "widget", "2.0.0", 1);

        let v = call_with_ctx(&ctx, "candidate_submit", json!({
            "closure": "upstream-bumps",
            "name": "widget",
            "recipe_path": src.display().to_string(),
            "upstream": "https://example.org/widget/releases",
        }));
        assert_eq!(v["result"]["isError"], json!(false), "{}", tool_text(&v));
        let p = payload(&v);
        assert_eq!(p["deduped"], json!(false));
        assert_eq!(p["reopened"], json!(false));

        let closure = j.closure_by_name("upstream-bumps").unwrap().unwrap();
        let target = j
            .target_by_name_in_closure(&closure.id, "widget")
            .unwrap()
            .unwrap();
        assert_eq!(target.state, TargetState::Pending);
        assert_eq!(target.upstream, "https://example.org/widget/releases");

        // Cloned verbatim (release untouched), into designer's own
        // candidates area; the submitted dir is left alone.
        let cand = std::path::PathBuf::from(p["candidate_dir"].as_str().unwrap());
        assert_ne!(cand, src);
        assert!(cand.starts_with(tmp.path().join("designer")));
        let cand_toml = std::fs::read_to_string(cand.join("recipe.toml")).unwrap();
        assert!(cand_toml.contains("version = \"2.0.0\""), "{cand_toml}");
        assert!(cand_toml.contains("release = 1"), "{cand_toml}");
    }

    /// The agent-facing shape: the recipe arrives as content, because
    /// designer-api cannot open a path in the caller's filesystem
    /// (ProtectHome/PrivateTmp/ProtectSystem=strict). Content lands in a
    /// real candidate exactly as a path-submitted dir would.
    #[test]
    fn candidate_submit_files_a_target_from_inline_content() {
        let j = fresh();
        let tmp = tempfile::tempdir().unwrap();
        seed_closure(&j, "upstream-bumps");
        let ctx = submit_ctx(&j, tmp.path());

        let v = call_with_ctx(&ctx, "candidate_submit", json!({
            "closure": "upstream-bumps",
            "name": "widget",
            "files": [
                { "name": "recipe.toml",
                  "text": "[recipe]\nname = \"widget\"\nversion = \"2.0.0\"\nrelease = 1\n" },
                { "name": "patches/0001-x.patch", "text": "--- a\n+++ b\n" },
                // 0xff 0xfe 0x00 -- not UTF-8, so it travels base64.
                { "name": "key.gpg", "b64": "//4A" },
            ],
        }));
        assert_eq!(v["result"]["isError"], json!(false), "{}", tool_text(&v));
        let p = payload(&v);
        assert_eq!(p["deduped"], json!(false));

        let cand = std::path::PathBuf::from(p["candidate_dir"].as_str().unwrap());
        assert!(cand.starts_with(tmp.path().join("designer")));
        let toml = std::fs::read_to_string(cand.join("recipe.toml")).unwrap();
        assert!(toml.contains("version = \"2.0.0\""), "{toml}");
        // Nested sidecars and binary blobs survive the round trip.
        assert_eq!(
            std::fs::read_to_string(cand.join("patches/0001-x.patch")).unwrap(),
            "--- a\n+++ b\n"
        );
        assert_eq!(std::fs::read(cand.join("key.gpg")).unwrap(), [0xff, 0xfe, 0x00]);

        let closure = j.closure_by_name("upstream-bumps").unwrap().unwrap();
        let target = j.target_by_name_in_closure(&closure.id, "widget").unwrap().unwrap();
        assert_eq!(target.state, TargetState::Pending);

        // The staging dir the content was written to is gone; only the
        // clone survives.
        let staged: Vec<_> = std::fs::read_dir(tmp.path().join("designer/candidates/widget"))
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().starts_with("submit-"))
            .collect();
        assert!(staged.is_empty(), "staging dir left behind: {staged:?}");
    }

    /// Inline content dedups on the same (name, version, release) as a
    /// path submit does -- which is why re-filing a fix for a candidate
    /// that already failed has to bump `release`.
    #[test]
    fn candidate_submit_inline_content_dedups_on_nvr() {
        let j = fresh();
        let tmp = tempfile::tempdir().unwrap();
        seed_closure(&j, "upstream-bumps");
        let ctx = submit_ctx(&j, tmp.path());
        let args = |release: u32| json!({
            "closure": "upstream-bumps",
            "name": "widget",
            "files": [{ "name": "recipe.toml", "text": format!(
                "[recipe]\nname = \"widget\"\nversion = \"2.0.0\"\nrelease = {release}\n") }],
        });

        let first = payload(&call_with_ctx(&ctx, "candidate_submit", args(1)));
        assert_eq!(first["deduped"], json!(false));
        let same = payload(&call_with_ctx(&ctx, "candidate_submit", args(1)));
        assert_eq!(same["deduped"], json!(true));
        // A revved release is a different candidate, and reopens.
        let revved = payload(&call_with_ctx(&ctx, "candidate_submit", args(2)));
        assert_eq!(revved["deduped"], json!(false));
        assert_eq!(revved["target_id"], first["target_id"]);
        assert_ne!(revved["candidate_dir"], first["candidate_dir"]);
    }

    #[test]
    fn candidate_submit_rejects_bad_content() {
        let j = fresh();
        let tmp = tempfile::tempdir().unwrap();
        seed_closure(&j, "upstream-bumps");
        let ctx = submit_ctx(&j, tmp.path());
        let recipe = json!({ "name": "recipe.toml", "text": "[recipe]\nname = \"widget\"\n" });
        let call = |extra: Value| {
            let mut a = json!({ "closure": "upstream-bumps", "name": "widget" });
            let o = a.as_object_mut().unwrap();
            for (k, v) in extra.as_object().unwrap() {
                o.insert(k.clone(), v.clone());
            }
            tool_text(&call_with_ctx(&ctx, "candidate_submit", a))
        };

        // Neither form, and both forms, are equally refused.
        assert!(call(json!({})).contains("needs files"), "{}", call(json!({})));
        let both = call(json!({ "files": [recipe.clone()], "recipe_path": "/x" }));
        assert!(both.contains("not both"), "{both}");
        // Content with no recipe.toml is not a recipe.
        let no_toml = call(json!({ "files": [{ "name": "patches/a.patch", "text": "x" }] }));
        assert!(no_toml.contains("must include recipe.toml"), "{no_toml}");
        // A name that would escape the staging dir.
        let escape = call(json!({ "files": [recipe.clone(), { "name": "../evil", "text": "x" }] }));
        assert!(escape.contains("unsafe path"), "{escape}");
        // A blob that is neither text nor b64, and one that is both.
        let empty = call(json!({ "files": [recipe.clone(), { "name": "a" }] }));
        assert!(empty.contains("neither text nor b64"), "{empty}");
        let ambiguous =
            call(json!({ "files": [recipe, { "name": "a", "text": "x", "b64": "eA==" }] }));
        assert!(ambiguous.contains("both text and b64"), "{ambiguous}");

        // Nothing was filed by any of them.
        let closure = j.closure_by_name("upstream-bumps").unwrap().unwrap();
        assert!(j.target_by_name_in_closure(&closure.id, "widget").unwrap().is_none());
    }

    #[test]
    fn candidate_submit_and_redo_refuse_a_name_that_is_not_one_path_segment() {
        let j = fresh();
        let tmp = tempfile::tempdir().unwrap();
        seed_closure(&j, "upstream-bumps");
        let ctx = submit_ctx(&j, tmp.path());
        let before: Vec<_> = std::fs::read_dir(tmp.path()).unwrap().map(|e| e.unwrap().path()).collect();
        for bad in ["../x", "/tmp/x", "a/b", ".."] {
            let recipe = format!("[recipe]\nname = \"{bad}\"\nversion = \"1\"\nrelease = 1\n");
            let v = call_with_ctx(&ctx, "candidate_submit", json!({
                "closure": "upstream-bumps",
                "name": bad,
                "files": [{ "name": "recipe.toml", "text": recipe }],
            }));
            assert!(tool_text(&v).contains("not a single path segment"), "{bad}: {}", tool_text(&v));
            for (name, registry) in [(bad, "dev"), ("widget", bad)] {
                let v = call_with_ctx(&ctx, "redo", json!({
                    "name": name,
                    "registry": registry,
                    "closure": "upstream-bumps",
                }));
                assert!(tool_text(&v).contains("not a single path segment"), "{}", tool_text(&v));
            }
        }
        let after: Vec<_> = std::fs::read_dir(tmp.path()).unwrap().map(|e| e.unwrap().path()).collect();
        assert_eq!(before, after);
        let stray = std::fs::read_dir(tmp.path().join("designer/candidates")).map(|d| d.count()).unwrap_or(0);
        assert_eq!(stray, 0);
        let closure = j.closure_by_name("upstream-bumps").unwrap().unwrap();
        assert!(j.all_targets_in_closure(&closure.id).unwrap().is_empty());
    }

    #[test]
    fn candidate_submit_same_nvr_dedups() {
        let j = fresh();
        let tmp = tempfile::tempdir().unwrap();
        seed_closure(&j, "upstream-bumps");
        let ctx = submit_ctx(&j, tmp.path());
        let src = plant_candidate(&tmp.path().join("work"), "widget", "2.0.0", 1);
        let args = json!({
            "closure": "upstream-bumps",
            "name": "widget",
            "recipe_path": src.display().to_string(),
        });

        let first = payload(&call_with_ctx(&ctx, "candidate_submit", args.clone()));
        assert_eq!(first["deduped"], json!(false));
        let second = payload(&call_with_ctx(&ctx, "candidate_submit", args));
        assert_eq!(second["deduped"], json!(true));
        assert_eq!(second["target_id"], first["target_id"]);
        assert_eq!(second["candidate_dir"], first["candidate_dir"]);
        assert_eq!(second["reopened"], json!(false));
        assert_eq!(second["designer_woken"], json!(false));

        // The dedup must not have reset the target's recipe_path to
        // a second clone.
        let closure = j.closure_by_name("upstream-bumps").unwrap().unwrap();
        let target = j
            .target_by_name_in_closure(&closure.id, "widget")
            .unwrap()
            .unwrap();
        assert_eq!(
            target.recipe_path.as_deref(),
            first["candidate_dir"].as_str()
        );
    }

    #[test]
    fn candidate_submit_credit_lands_on_a_dedup_and_a_new_release_drops_it() {
        let j = fresh();
        let tmp = tempfile::tempdir().unwrap();
        seed_closure(&j, "pr-3");
        let ctx = submit_ctx(&j, tmp.path());
        let src = plant_candidate(&tmp.path().join("work"), "capstone", "5.0.9", 1);
        let base = json!({
            "closure": "pr-3",
            "name": "capstone",
            "recipe_path": src.display().to_string(),
        });
        let first = payload(&call_with_ctx(&ctx, "candidate_submit", base.clone()));
        let tid = crate::id::TargetId::from(first["target_id"].as_str().unwrap().to_string());
        assert!(j.target_credit(&tid).unwrap().is_empty());
        let inspect = || crate::mcp::tool_target_inspect(&j, &json!({ "id": tid.as_str() })).unwrap();
        assert_eq!(inspect()["credit"], Value::Null, "our own work carries no credit");

        let mut credited = base.clone();
        credited["contributor"] = json!("Dan P <1+dp@users.noreply.github.com>");
        credited["pull_request"] = json!("https://code.example/o/r/pulls/3");
        let again = payload(&call_with_ctx(&ctx, "candidate_submit", credited));
        assert_eq!(again["deduped"], json!(true));
        let credit = j.target_credit(&tid).unwrap();
        assert_eq!(credit.contributor.unwrap().email, "1+dp@users.noreply.github.com");
        assert_eq!(credit.pull_request.as_deref(), Some("https://code.example/o/r/pulls/3"));
        assert_eq!(
            inspect()["credit"],
            json!({
                "contributor": { "name": "Dan P", "email": "1+dp@users.noreply.github.com" },
                "pull_request": "https://code.example/o/r/pulls/3",
            }),
            "target_inspect shows the external author",
        );

        plant_candidate(&tmp.path().join("work"), "capstone", "5.0.9", 2);
        let bumped = payload(&call_with_ctx(&ctx, "candidate_submit", base));
        assert_eq!(bumped["deduped"], json!(false));
        assert!(j.target_credit(&tid).unwrap().is_empty(), "a re-file without credit carries none");
    }

    #[test]
    fn candidate_submit_refuses_a_malformed_credit() {
        let j = fresh();
        let tmp = tempfile::tempdir().unwrap();
        seed_closure(&j, "pr-3");
        let ctx = submit_ctx(&j, tmp.path());
        let src = plant_candidate(&tmp.path().join("work"), "capstone", "5.0.9", 1);
        for (key, bad) in [("contributor", "Dan"), ("pull_request", "#3")] {
            let v = call_with_ctx(&ctx, "candidate_submit", json!({
                "closure": "pr-3",
                "name": "capstone",
                "recipe_path": src.display().to_string(),
                key: bad,
            }));
            assert_eq!(v["result"]["isError"], json!(true), "{key}");
            assert!(tool_text(&v).contains(key), "{}", tool_text(&v));
        }
        let closure = j.closure_by_name("pr-3").unwrap().unwrap();
        assert!(j.target_by_name_in_closure(&closure.id, "capstone").unwrap().is_none());
    }

    #[test]
    fn candidate_submit_new_nvr_reopens_target() {
        let j = fresh();
        let tmp = tempfile::tempdir().unwrap();
        seed_closure(&j, "upstream-bumps");
        let ctx = submit_ctx(&j, tmp.path());
        let work = tmp.path().join("work");
        let src = plant_candidate(&work, "widget", "2.0.0", 1);
        let args = |path: &std::path::Path| json!({
            "closure": "upstream-bumps",
            "name": "widget",
            "recipe_path": path.display().to_string(),
        });

        let first = payload(&call_with_ctx(&ctx, "candidate_submit", args(&src)));

        // A newer upstream version arrives: same name, new NVR.
        let src2 = plant_candidate(&work, "widget", "2.1.0", 1);
        let second = payload(&call_with_ctx(&ctx, "candidate_submit", args(&src2)));
        assert_eq!(second["deduped"], json!(false));
        assert_eq!(second["reopened"], json!(true));
        assert_eq!(second["prior_state"], json!("pending"));
        assert_eq!(second["target_id"], first["target_id"]);

        let closure = j.closure_by_name("upstream-bumps").unwrap().unwrap();
        let target = j
            .target_by_name_in_closure(&closure.id, "widget")
            .unwrap()
            .unwrap();
        let cand_toml = std::fs::read_to_string(
            std::path::Path::new(target.recipe_path.as_deref().unwrap()).join("recipe.toml"),
        )
        .unwrap();
        assert!(cand_toml.contains("version = \"2.1.0\""), "{cand_toml}");
    }

    #[test]
    fn candidate_submit_rejects_name_mismatch() {
        let j = fresh();
        let tmp = tempfile::tempdir().unwrap();
        let ctx = submit_ctx(&j, tmp.path());
        let src = plant_candidate(&tmp.path().join("work"), "widget", "2.0.0", 1);
        let v = call_with_ctx(&ctx, "candidate_submit", json!({
            "closure": "upstream-bumps",
            "name": "gadget",
            "recipe_path": src.display().to_string(),
        }));
        assert_eq!(v["result"]["isError"], json!(true));
        assert!(tool_text(&v).contains("named \"widget\""), "{}", tool_text(&v));
    }

    #[test]
    fn candidate_submit_rejects_relative_path() {
        let j = fresh();
        let tmp = tempfile::tempdir().unwrap();
        let ctx = submit_ctx(&j, tmp.path());
        let v = call_with_ctx(&ctx, "candidate_submit", json!({
            "closure": "upstream-bumps",
            "name": "widget",
            "recipe_path": "work/widget",
        }));
        assert_eq!(v["result"]["isError"], json!(true));
        assert!(tool_text(&v).contains("must be absolute"), "{}", tool_text(&v));
    }

    #[test]
    fn candidate_submit_refuses_when_recipe_missing() {
        let j = fresh();
        let tmp = tempfile::tempdir().unwrap();
        let ctx = submit_ctx(&j, tmp.path());
        let v = call_with_ctx(&ctx, "candidate_submit", json!({
            "closure": "upstream-bumps",
            "name": "widget",
            "recipe_path": tmp.path().join("nosuch").display().to_string(),
        }));
        assert_eq!(v["result"]["isError"], json!(true));
        assert!(tool_text(&v).contains("recipe.toml not found"), "{}", tool_text(&v));
    }

    #[test]
    fn candidate_submit_requires_data_dir() {
        let j = fresh();
        let tmp = tempfile::tempdir().unwrap();
        let src = plant_candidate(&tmp.path().join("work"), "widget", "2.0.0", 1);
        let ctx = Context::read_only(&j);
        let v = call_with_ctx(&ctx, "candidate_submit", json!({
            "closure": "upstream-bumps",
            "name": "widget",
            "recipe_path": src.display().to_string(),
        }));
        assert_eq!(v["result"]["isError"], json!(true));
        assert!(tool_text(&v).contains("without a data dir"), "{}", tool_text(&v));
    }

    #[test]
    fn candidate_submit_refuses_unknown_closure() {
        let j = fresh();
        let tmp = tempfile::tempdir().unwrap();
        let ctx = submit_ctx(&j, tmp.path());
        let src = plant_candidate(&tmp.path().join("work"), "widget", "2.0.0", 1);

        // No seed_closure: the named campaign does not exist yet.
        let v = call_with_ctx(&ctx, "candidate_submit", json!({
            "closure": "never-made",
            "name": "widget",
            "recipe_path": src.display().to_string(),
        }));
        assert_eq!(v["result"]["isError"], json!(true), "{}", tool_text(&v));
        assert!(tool_text(&v).contains("does not exist"), "{}", tool_text(&v));
        assert!(tool_text(&v).contains("closure_create"), "{}", tool_text(&v));
        assert!(j.closure_by_name("never-made").unwrap().is_none());
    }

}
