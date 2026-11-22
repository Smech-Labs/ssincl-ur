//! `source_diff`: diff a candidate's remote sources against its canonical baseline.

use registry_layout::RegistryLayout;
use serde_json::{Value, json};

use crate::id::{ProposalId, TargetId};

use super::Context;

pub(crate) fn tool_source_diff(ctx: &Context<'_>, args: &Value) -> Result<Value, String> {
    let journal = ctx.journal;
    let proposal_id = args.get("proposal_id").and_then(|v| v.as_str());
    let target_id = args.get("target_id").and_then(|v| v.as_str());
    let path = args.get("path").and_then(|v| v.as_str());

    let (package, candidate_dir) = match (proposal_id, target_id) {
        (Some(pid), None) => {
            let id = ProposalId::from(pid);
            let p = journal
                .get_proposal(&id)
                .map_err(|e| format!("sqlite: {e}"))?
                .ok_or_else(|| format!("proposal {pid:?} not found"))?;
            let target = journal
                .get_target(&p.target_id)
                .map_err(|e| format!("sqlite: {e}"))?
                .ok_or_else(|| format!("target {:?} not found", p.target_id))?;
            let attempt = journal
                .get_attempt(&p.winning_attempt_id)
                .map_err(|e| format!("sqlite: {e}"))?
                .ok_or_else(|| format!("winning attempt {:?} not found", p.winning_attempt_id))?;
            (target.name, attempt.recipe_path)
        }
        (None, Some(tid)) => {
            let id = TargetId::from(tid);
            let target = journal
                .get_target(&id)
                .map_err(|e| format!("sqlite: {e}"))?
                .ok_or_else(|| format!("target {tid:?} not found"))?;
            let cand = target
                .recipe_path
                .ok_or_else(|| format!("target {tid:?} has no candidate recipe_path yet"))?;
            (target.name, cand)
        }
        _ => {
            return Err("provide exactly one of 'proposal_id' or 'target_id'".to_string());
        }
    };

    let Some(dispatcher) = ctx.dispatcher.as_ref() else {
        return Err(
            "designer-mcp was started without a dispatcher; source_diff disabled".to_string(),
        );
    };
    let canonical_root = ctx.canonical_recipes_root.as_deref().ok_or_else(|| {
        "source_diff: canonical_recipes_root is unconfigured on the server".to_string()
    })?;

    let new_recipe = std::path::PathBuf::from(&candidate_dir).join("recipe.toml");
    let new_sources = crate::promote::remote_sources(&new_recipe).map_err(|e| e.to_string())?;

    let old_recipe = canonical_root
        .recipe_dir(&package)
        .join("recipe.toml");
    let has_baseline = old_recipe.exists();
    let old_sources = if has_baseline {
        crate::promote::remote_sources(&old_recipe).map_err(|e| e.to_string())?
    } else {
        Vec::new()
    };

    let mut notes: Vec<String> = Vec::new();
    if !has_baseline {
        notes.push(format!(
            "no canonical baseline for {package:?}; a new recipe has nothing to diff against"
        ));
    }
    // Pair sources by name; collect the ones whose sha actually moved.
    let mut changed: Vec<(String, String, String)> = Vec::new();
    for (name, new_sha) in &new_sources {
        match old_sources.iter().find(|(n, _)| n == name) {
            None => {
                if has_baseline {
                    notes.push(format!("source {name:?} has no canonical baseline; not diffed"));
                }
            }
            Some((_, old_sha)) if old_sha == new_sha => {
                notes.push(format!("source {name:?} unchanged ({new_sha})"));
            }
            Some((_, old_sha)) => changed.push((name.clone(), old_sha.clone(), new_sha.clone())),
        }
    }

    let mut sources: Vec<Value> = Vec::new();
    if let Some(path) = path {
        if changed.len() != 1 {
            return Err(format!(
                "path diff needs exactly one changed source; {} changed ({}). Re-run without \
                 'path' for the diffstat.",
                changed.len(),
                changed
                    .iter()
                    .map(|(n, _, _)| n.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        let (name, old_sha, new_sha) = &changed[0];
        let file = dispatcher
            .client
            .source_diff_file(old_sha, new_sha, path)
            .map_err(|e| e.to_string())?;
        sources.push(json!({
            "name": name,
            "old_sha": old_sha,
            "new_sha": new_sha,
            "file": serde_json::to_value(&file).unwrap_or(Value::Null),
        }));
    } else {
        for (name, old_sha, new_sha) in &changed {
            let stat = dispatcher
                .client
                .source_diff_stat(old_sha, new_sha)
                .map_err(|e| e.to_string())?;
            sources.push(json!({
                "name": name,
                "old_sha": old_sha,
                "new_sha": new_sha,
                "stat": serde_json::to_value(&stat).unwrap_or(Value::Null),
            }));
        }
    }

    Ok(json!({
        "package": package,
        "old_recipe": has_baseline.then(|| old_recipe.display().to_string()),
        "new_recipe": new_recipe.display().to_string(),
        "sources": sources,
        "notes": notes,
    }))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use crate::id::TargetId;
    use crate::journal::Journal;
    use crate::mcp::test_support::*;
    use crate::mcp::{Context, DispatcherCtx};
    use crate::model::TargetState;
    use crate::rows::{NewAttempt, NewTarget};

    fn spawn_stub_200(socket: std::path::PathBuf, body: &str) {
        use std::io::{Read as _, Write as _};
        use std::os::unix::net::UnixListener;
        use std::sync::mpsc::sync_channel;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let resp_bytes: Vec<u8> = resp.into_bytes();
        let (ready_tx, ready_rx) = sync_channel::<()>(1);
        std::thread::spawn(move || {
            let listener = UnixListener::bind(&socket).unwrap();
            ready_tx.send(()).unwrap();
            if let Ok((mut conn, _)) = listener.accept() {
                let mut buf = vec![0u8; 65536];
                let _ = conn.read(&mut buf);
                let _ = conn.write_all(&resp_bytes);
                let _ = conn.flush();
            }
        });
        ready_rx.recv().unwrap();
    }

    fn recipe_with_source(name: &str, version: &str, sha: &str) -> String {
        format!(
            "[recipe]\nname = \"{name}\"\nversion = \"{version}\"\nrelease = 1\n\
             license_hint = \"GPL-3.0-or-later\"\n\n[[source]]\nname = \"main\"\n\
             url = \"https://example.com/{name}-{version}.tar.gz\"\nsha256 = \"{sha}\"\n"
        )
    }

    /// Seed a proposal whose candidate recipe carries `new_sha`, with a
    /// canonical baseline carrying `old_sha` when `Some`. Returns the
    /// kept-alive tempdir, the canonical root, and the proposal/target.
    fn seed_source_diff(
        j: &Journal,
        old_sha: Option<&str>,
        new_sha: &str,
    ) -> (
        tempfile::TempDir,
        std::path::PathBuf,
        crate::id::ProposalId,
        TargetId,
    ) {
        let tmp = tempfile::tempdir().unwrap();
        let cand = tmp.path().join("candidate").join("m4");
        std::fs::create_dir_all(&cand).unwrap();
        std::fs::write(
            cand.join("recipe.toml"),
            recipe_with_source("m4", "1.4.21", new_sha),
        )
        .unwrap();
        let canon = tmp.path().join("canonical");
        std::fs::create_dir_all(canon.join("recipes")).unwrap();
        if let Some(old_sha) = old_sha {
            std::fs::create_dir_all(canon.join("recipes").join("m4")).unwrap();
            std::fs::write(
                canon.join("recipes").join("m4").join("recipe.toml"),
                recipe_with_source("m4", "1.4.20", old_sha),
            )
            .unwrap();
        }
        let c = seed_closure(j, "stage1");
        let t = j
            .insert_target(&NewTarget {
                closure_id: c,
                name: "m4".into(),
                upstream: "https://example.com/m4.tar.gz".into(),
                topo_rank: 0,
                recipe_path: Some(cand.to_str().unwrap().into()),
            })
            .unwrap();
        let a = j
            .insert_attempt(&NewAttempt {
                target_id: t.clone(),
                parent_id: None,
                recipe_path: cand.to_str().unwrap().into(),
                mutation: "{}".into(),
                budget_class: None,
            })
            .unwrap();
        j.attempt_finish(&a, crate::model::AttemptVerdict::Pass, None, None)
            .unwrap();
        let p = j
            .propose_promotion(&crate::rows::NewProposal {
                target_id: t.clone(),
                winning_attempt_id: a,
                rationale: "bump".into(),
            })
            .unwrap();
        j.advance_target_state(&t, TargetState::Proposed).unwrap();
        (tmp, canon, p, t)
    }

    const SD_OLD: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    const SD_NEW: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    fn sd_ctx<'a>(j: &'a Journal, canon: &std::path::Path, socket: std::path::PathBuf) -> Context<'a> {
        let client = crate::dispatcher::DispatcherClient::new(socket, "tok");
        let dctx = DispatcherCtx { client, stage_repo: "stage-dev".into() };
        Context::read_only(j)
            .with_canonical_root(canon)
            .with_dispatcher_inline(dctx)
    }

    #[test]
    fn source_diff_returns_stat_for_changed_source() {
        let tmp = tempfile::tempdir().unwrap();
        let socket = tmp.path().join("d.sock");
        let stat = format!(
            r#"{{"old_sha":"{SD_OLD}","new_sha":"{SD_NEW}","entries":[{{"path":"configure.ac","status":"modified","added_lines":3,"removed_lines":1,"old_bytes":10,"new_bytes":12,"binary":false}}],"files_changed":1,"added_lines":3,"removed_lines":1}}"#
        );
        spawn_stub_200(socket.clone(), &stat);

        let j = fresh();
        let (_keep, canon, p, _t) = seed_source_diff(&j, Some(SD_OLD), SD_NEW);
        let ctx = sd_ctx(&j, &canon, socket);
        let v = call_with_ctx(&ctx, "source_diff", json!({ "proposal_id": p.as_str() }));
        let body = payload(&v);
        assert_eq!(body["package"], "m4");
        let sources = body["sources"].as_array().unwrap();
        assert_eq!(sources.len(), 1);
        assert_eq!(sources[0]["name"], "main");
        assert_eq!(sources[0]["old_sha"], SD_OLD);
        assert_eq!(sources[0]["stat"]["files_changed"], 1);
        assert!(body["notes"].as_array().unwrap().is_empty());
    }

    #[test]
    fn source_diff_path_returns_unified_diff() {
        let tmp = tempfile::tempdir().unwrap();
        let socket = tmp.path().join("d.sock");
        let file = r#"{"path":"configure.ac","status":"modified","old_bytes":10,"new_bytes":12,"diff":"@@ -1 +1 @@\n-a\n+b\n"}"#;
        spawn_stub_200(socket.clone(), file);

        let j = fresh();
        let (_keep, canon, p, _t) = seed_source_diff(&j, Some(SD_OLD), SD_NEW);
        let ctx = sd_ctx(&j, &canon, socket);
        let v = call_with_ctx(
            &ctx,
            "source_diff",
            json!({ "proposal_id": p.as_str(), "path": "configure.ac" }),
        );
        let body = payload(&v);
        let sources = body["sources"].as_array().unwrap();
        assert_eq!(sources.len(), 1);
        assert!(sources[0]["file"]["diff"].as_str().unwrap().contains("+b"));
    }

    #[test]
    fn source_diff_unchanged_source_is_noted_not_diffed() {
        let tmp = tempfile::tempdir().unwrap();
        let socket = tmp.path().join("d.sock"); // never connected
        let j = fresh();
        let (_keep, canon, p, _t) = seed_source_diff(&j, Some(SD_OLD), SD_OLD);
        let ctx = sd_ctx(&j, &canon, socket);
        let v = call_with_ctx(&ctx, "source_diff", json!({ "proposal_id": p.as_str() }));
        let body = payload(&v);
        assert!(body["sources"].as_array().unwrap().is_empty());
        let notes = body["notes"].as_array().unwrap();
        assert!(notes.iter().any(|n| n.as_str().unwrap().contains("unchanged")));
    }

    #[test]
    fn source_diff_new_recipe_without_baseline_diffs_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let socket = tmp.path().join("d.sock");
        let j = fresh();
        let (_keep, canon, p, _t) = seed_source_diff(&j, None, SD_NEW);
        let ctx = sd_ctx(&j, &canon, socket);
        let v = call_with_ctx(&ctx, "source_diff", json!({ "proposal_id": p.as_str() }));
        let body = payload(&v);
        assert!(body["old_recipe"].is_null());
        assert!(body["sources"].as_array().unwrap().is_empty());
        assert!(
            body["notes"]
                .as_array()
                .unwrap()
                .iter()
                .any(|n| n.as_str().unwrap().contains("no canonical baseline"))
        );
    }

    #[test]
    fn source_diff_requires_a_dispatcher() {
        let j = fresh();
        let (_keep, canon, p, _t) = seed_source_diff(&j, Some(SD_OLD), SD_NEW);
        let ctx = Context::read_only(&j).with_canonical_root(&canon);
        let v = call_with_ctx(&ctx, "source_diff", json!({ "proposal_id": p.as_str() }));
        assert_eq!(v["result"]["isError"], true);
        assert!(tool_text(&v).contains("without a dispatcher"), "{}", tool_text(&v));
    }

    #[test]
    fn source_diff_requires_exactly_one_id() {
        let j = fresh();
        let (_keep, canon, _p, _t) = seed_source_diff(&j, Some(SD_OLD), SD_NEW);
        let tmp = tempfile::tempdir().unwrap();
        let ctx = sd_ctx(&j, &canon, tmp.path().join("d.sock"));
        let v = call_with_ctx(&ctx, "source_diff", json!({}));
        assert_eq!(v["result"]["isError"], true);
        assert!(tool_text(&v).contains("exactly one"), "{}", tool_text(&v));
    }

    #[test]
    fn source_diff_by_target_id_reads_the_targets_candidate() {
        let tmp = tempfile::tempdir().unwrap();
        let j = fresh();
        let (_keep, canon, _p, t) = seed_source_diff(&j, Some(SD_OLD), SD_OLD);
        let ctx = sd_ctx(&j, &canon, tmp.path().join("d.sock"));
        let body = payload(&call_with_ctx(&ctx, "source_diff", json!({ "target_id": t.as_str() })));
        assert_eq!(body["package"], "m4");
        assert!(body["notes"][0].as_str().unwrap().contains("unchanged"), "{body}");
    }

    #[test]
    fn source_diff_by_target_id_refuses_an_unknown_or_recipe_less_target() {
        let tmp = tempfile::tempdir().unwrap();
        let j = fresh();
        let (_keep, canon, _p, _t) = seed_source_diff(&j, Some(SD_OLD), SD_NEW);
        let c = j.closure_by_name("stage1").unwrap().unwrap().id;
        let bare = j
            .insert_target(&NewTarget {
                closure_id: c,
                name: "bare".into(),
                upstream: "u".into(),
                topo_rank: 0,
                recipe_path: None,
            })
            .unwrap();
        let ctx = sd_ctx(&j, &canon, tmp.path().join("d.sock"));
        let t = tool_text(&call_with_ctx(&ctx, "source_diff", json!({ "target_id": "01NOPE" })));
        assert!(t.contains("not found"), "{t}");
        let t = tool_text(&call_with_ctx(&ctx, "source_diff", json!({ "target_id": bare.as_str() })));
        assert!(t.contains("has no candidate recipe_path"), "{t}");
    }

    #[test]
    fn source_diff_requires_a_canonical_root() {
        let tmp = tempfile::tempdir().unwrap();
        let j = fresh();
        let (_keep, _canon, p, _t) = seed_source_diff(&j, Some(SD_OLD), SD_NEW);
        let client = crate::dispatcher::DispatcherClient::new(tmp.path().join("d.sock"), "tok");
        let ctx = Context::read_only(&j)
            .with_dispatcher_inline(DispatcherCtx { client, stage_repo: "stage-dev".into() });
        let t = tool_text(&call_with_ctx(&ctx, "source_diff", json!({ "proposal_id": p.as_str() })));
        assert!(t.contains("canonical_recipes_root is unconfigured"), "{t}");
    }

    #[test]
    fn source_diff_path_refuses_more_than_one_changed_source() {
        let tmp = tempfile::tempdir().unwrap();
        let j = fresh();
        let (_keep, canon, p, t) = seed_source_diff(&j, Some(SD_OLD), SD_NEW);
        let two = |sha: &str| {
            format!(
                "{}\n[[source]]\nname = \"extra\"\nurl = \"https://example.com/e.tar\"\n\
                 sha256 = \"{sha}\"\n",
                recipe_with_source("m4", "1", sha)
            )
        };
        std::fs::write(canon.join("recipes/m4/recipe.toml"), two(SD_OLD)).unwrap();
        let cand = j.get_target(&t).unwrap().unwrap().recipe_path.unwrap();
        std::fs::write(std::path::Path::new(&cand).join("recipe.toml"), two(SD_NEW)).unwrap();
        let ctx = sd_ctx(&j, &canon, tmp.path().join("d.sock"));
        let v = call_with_ctx(
            &ctx,
            "source_diff",
            json!({ "proposal_id": p.as_str(), "path": "configure.ac" }),
        );
        let t = tool_text(&v);
        assert!(t.contains("needs exactly one changed source; 2 changed (main, extra)"), "{t}");
    }

}
