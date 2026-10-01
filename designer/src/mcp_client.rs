//! designer's tool -> endpoint table.
//!
//! The socket, the token, the fail-closed startup and the JSON-RPC glue
//! live in [`mcp_api_client`]; all that is component-specific is which
//! endpoint answers which tool.

use mcp_api_client::{Call, RouteError, Surface, enc, get, post, query, req};
use serde_json::{Value, json};

/// Tools with no designer-api endpoint, so unreachable in client mode.
/// `attempt_replay` needs a dispatcher handle designer-api does not have.
pub const UNROUTABLE: &[&str] = &["attempt_replay"];

pub fn surface() -> Surface {
    Surface {
        server_name: crate::mcp::SERVER_NAME,
        server_version: crate::mcp::SERVER_VERSION,
        protocol_version: crate::mcp::PROTOCOL_VERSION,
        tools_list: crate::mcp::tools_list_result,
        unroutable: UNROUTABLE,
        route,
        custom: None,
        probe: "/designer/v1/closures",
    }
}

/// `recipe_lint` is the one tool whose arguments are not the endpoint's
/// body. The tool takes `text` or `path`; the endpoint takes `toml`
/// plus the recipe directory's sidecars as `files`. With `path` those
/// sidecars are on the caller's disk, which the server cannot reach, so
/// they are read here and sent along.
fn recipe_lint_body(a: &Value) -> Result<Value, RouteError> {
    if let Some(text) = a.get("text").and_then(Value::as_str) {
        return Ok(json!({ "toml": text, "source": "text" }));
    }
    let path = req(a, "path")?;
    let pb = std::path::Path::new(&path);
    let (recipe, dir) = if pb.is_dir() {
        (pb.join("recipe.toml"), pb.to_path_buf())
    } else {
        let dir = pb
            .parent()
            .map(std::path::Path::to_path_buf)
            .unwrap_or_else(|| std::path::PathBuf::from("."));
        (pb.to_path_buf(), dir)
    };
    let toml = std::fs::read_to_string(&recipe)
        .map_err(|e| RouteError::Arg(format!("read {}: {e}", recipe.display())))?;
    Ok(json!({
        "toml": toml,
        "files": sidecars(&dir),
        "source": recipe.display().to_string(),
    }))
}

/// `candidate_submit` names a recipe directory, and designer-api cannot
/// open it. The service runs `ProtectHome=yes`, `PrivateTmp=yes` and
/// `ProtectSystem=strict`, so the caller's `/home` and `/tmp` are not in
/// its mount namespace and a perfectly readable path comes back as "not
/// found". The directory is therefore read here and sent as content --
/// the same reason [`recipe_lint_body`] exists.
///
/// Strict where the lint adapter is lenient: a file this cannot read is
/// an error, never a skip. A dropped sidecar makes a lint less
/// thorough; a dropped `.patch` files a candidate that builds something
/// else entirely.
///
/// A caller that already has content (a producer running server-side)
/// passes `files` itself and is left alone.
fn candidate_submit_body(a: &Value) -> Result<Value, RouteError> {
    let mut body = a.clone();
    if body.get("files").is_some() {
        return Ok(body);
    }
    let path = req(a, "recipe_path")?;
    let pb = std::path::Path::new(&path);
    let dir = if pb.file_name() == Some(std::ffi::OsStr::new("recipe.toml")) {
        pb.parent().unwrap_or_else(|| std::path::Path::new(".")).to_path_buf()
    } else {
        pb.to_path_buf()
    };
    if !dir.join("recipe.toml").is_file() {
        return Err(RouteError::Arg(format!(
            "candidate_submit: {}/recipe.toml not found",
            dir.display()
        )));
    }
    let files = recipe_dir_files(&dir)?;
    let obj = body
        .as_object_mut()
        .ok_or_else(|| RouteError::Arg("candidate_submit: arguments must be an object".into()))?;
    obj.remove("recipe_path");
    // The endpoint defaulted `upstream` from the path it was handed;
    // keep that provenance now that it never sees one.
    obj.entry("upstream")
        .or_insert_with(|| json!(format!("(candidate_submit of {})", dir.display())));
    obj.insert("files".into(), Value::Array(files));
    Ok(body)
}

/// Every file under a recipe directory, recursively, named relative to
/// it. UTF-8 travels as `text`, anything else as base64 `b64`, so a
/// binary in-tree source file is carried rather than silently dropped.
/// Size caps and anything that is not a regular file are hard errors:
/// see the strictness note on [`candidate_submit_body`]. Sorted, so the
/// same directory always produces the same body.
fn recipe_dir_files(dir: &std::path::Path) -> Result<Vec<Value>, RouteError> {
    use base64::Engine as _;
    const MAX_FILE: u64 = 1 << 20;
    const MAX_TOTAL: u64 = 8 << 20;

    let bad = |m: String| RouteError::Arg(format!("candidate_submit: {m}"));
    let mut out = Vec::new();
    let mut total: u64 = 0;
    let mut stack = vec![(dir.to_path_buf(), String::new())];

    while let Some((d, prefix)) = stack.pop() {
        let entries =
            std::fs::read_dir(&d).map_err(|e| bad(format!("read {}: {e}", d.display())))?;
        for entry in entries {
            let entry = entry.map_err(|e| bad(format!("read {}: {e}", d.display())))?;
            let name = entry.file_name().to_string_lossy().to_string();
            let rel = if prefix.is_empty() {
                name
            } else {
                format!("{prefix}/{name}")
            };
            let path = entry.path();
            let meta = std::fs::symlink_metadata(&path)
                .map_err(|e| bad(format!("stat {}: {e}", path.display())))?;
            if meta.is_dir() {
                stack.push((path, rel));
                continue;
            }
            if !meta.is_file() {
                return Err(bad(format!("{rel} is not a regular file")));
            }
            if meta.len() > MAX_FILE {
                return Err(bad(format!("{rel} is {} bytes, over the {MAX_FILE}-byte per-file cap", meta.len())));
            }
            total += meta.len();
            if total > MAX_TOTAL {
                return Err(bad(format!(
                    "recipe dir exceeds the {MAX_TOTAL}-byte total cap at {rel} -- is {} really a recipe directory?",
                    dir.display()
                )));
            }
            let bytes =
                std::fs::read(&path).map_err(|e| bad(format!("read {}: {e}", path.display())))?;
            match String::from_utf8(bytes) {
                Ok(text) => out.push(json!({ "name": rel, "text": text })),
                Err(e) => out.push(json!({
                    "name": rel,
                    "b64": base64::engine::general_purpose::STANDARD.encode(e.as_bytes()),
                })),
            }
        }
    }
    out.sort_by(|x, y| x["name"].as_str().cmp(&y["name"].as_str()));
    Ok(out)
}

/// Every readable UTF-8 file beside the recipe, one level into
/// subdirectories, named relative to the recipe directory. Anything
/// unreadable or not UTF-8 is skipped rather than failing the lint --
/// the endpoint only looks at the ones it knows.
fn sidecars(dir: &std::path::Path) -> Vec<Value> {
    const MAX: u64 = 1 << 20;
    let mut out = Vec::new();
    let mut push = |name: String, p: &std::path::Path| {
        if p.metadata().map(|m| m.len() > MAX).unwrap_or(true) {
            return;
        }
        if let Ok(text) = std::fs::read_to_string(p) {
            out.push(json!({ "name": name, "text": text }));
        }
    };
    let Ok(entries) = std::fs::read_dir(dir) else {
        return out;
    };
    for e in entries.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        let path = e.path();
        if path.is_dir() {
            if let Ok(sub) = std::fs::read_dir(&path) {
                for s in sub.flatten() {
                    let p = s.path();
                    if p.is_file() {
                        push(
                            format!("{name}/{}", s.file_name().to_string_lossy()),
                            &p,
                        );
                    }
                }
            }
        } else if name != "recipe.toml" {
            push(name, &path);
        }
    }
    out
}

/// Map one tool call onto the endpoint that answers it. This table is
/// the whole of what a client-mode session can reach.
pub(crate) fn route(name: &str, a: &Value) -> Result<Call, RouteError> {
    const V1: &str = "/designer/v1";
    match name {
        // -- reads ------------------------------------------------
        "closure_list" => get(format!("{V1}/closures")),
        "closure_status" => get(format!("{V1}/closures/{}", enc(&req(a, "name")?))),
        "proposal_list" => get(format!("{V1}/proposals{}", query(a, &["state"]))),
        "proposal_inspect" => get(format!("{V1}/proposals/{}", enc(&req(a, "id")?))),
        "block_list" => get(format!("{V1}/blocks{}", query(a, &["state"]))),
        "block_inspect" => get(format!("{V1}/blocks/{}", enc(&req(a, "id")?))),
        "target_inspect" => get(format!("{V1}/targets/{}", enc(&req(a, "id")?))),
        "attempt_inspect" => get(format!("{V1}/attempts/{}", enc(&req(a, "id")?))),
        "attempt_log_tail" => get(format!(
            "{V1}/attempts/{}/log{}",
            enc(&req(a, "id")?),
            query(a, &["bytes"])
        )),
        "closure_test_diff" => get(format!(
            "{V1}/closure-test-diff{}",
            query(a, &["baseline", "current"])
        )),
        "source_diff" => get(format!(
            "{V1}/source-diff{}",
            query(a, &["proposal_id", "target_id", "path"])
        )),
        "build_floor" => get(format!("{V1}/build-floor{}", query(a, &["repo"]))),
        "journal_query" => post(format!("{V1}/journal/query"), a),

        // -- decisions --------------------------------------------
        "proposal_decide" => post(format!("{V1}/proposals/{}/decide", enc(&req(a, "id")?)), a),
        "block_resolve" => post(format!("{V1}/blocks/{}/resolve", enc(&req(a, "id")?)), a),

        // -- closure and target control ---------------------------
        "closure_create" => post(format!("{V1}/closures/{}/create", enc(&req(a, "name")?)), a),
        "closure_pause" => post(format!("{V1}/closures/{}/pause", enc(&req(a, "name")?)), a),
        "closure_resume" => post(format!("{V1}/closures/{}/resume", enc(&req(a, "name")?)), a),
        "closure_abandon" => {
            post(format!("{V1}/closures/{}/abandon", enc(&req(a, "name")?)), a)
        }
        "closure_reap" => post(format!("{V1}/closures/{}/reap", enc(&req(a, "name")?)), a),
        "target_retry" => post(format!("{V1}/targets/{}/retry", enc(&req(a, "id")?)), a),
        "target_abandon" => post(format!("{V1}/targets/{}/abandon", enc(&req(a, "id")?)), a),
        "target_revert_accept" => {
            post(format!("{V1}/targets/{}/revert-accept", enc(&req(a, "id")?)), a)
        }
        "seed_attach_upstream" => post(
            format!("{V1}/targets/{}/attach-upstream", enc(&req(a, "target_id")?)),
            a,
        ),

        // -- recipe surface ---------------------------------------
        "redo" => post(format!("{V1}/recipes/redo"), a),
        "recipe_lint" => post(format!("{V1}/recipes/lint"), &recipe_lint_body(a)?),
        "candidate_submit" => post(
            format!("{V1}/candidates/submit"),
            &candidate_submit_body(a)?,
        ),
        // Routable only because designer-api is reached over a unix socket:
        // the server reads `app_dir` off the same filesystem the caller
        // staged it on. The endpoint fences it to the data root.
        "rust_plan" => post(format!("{V1}/rust-plan"), a),

        other if UNROUTABLE.contains(&other) => Err(RouteError::NoEndpoint),
        _ => Err(RouteError::Unknown),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// Fill every string property the tool declares, so `route` sees a
    /// plausible call regardless of which args it reaches for.
    fn dummy_args(tool: &Value) -> Value {
        let mut args = serde_json::Map::new();
        if let Some(props) = tool
            .get("inputSchema")
            .and_then(|s| s.get("properties"))
            .and_then(Value::as_object)
        {
            for (k, spec) in props {
                let ty = spec.get("type").and_then(Value::as_str).unwrap_or("string");
                // An array property gets an empty array: enough for a
                // route that only asks whether content was supplied
                // (candidate_submit) without touching the filesystem.
                if ty == "array" {
                    args.insert(k.clone(), json!([]));
                } else if ty == "string" {
                    args.insert(k.clone(), json!("x"));
                }
            }
        }
        Value::Object(args)
    }

    #[test]
    fn every_advertised_tool_routes_to_an_endpoint() {
        let listed = mcp_api_client::tools_list(&surface());
        let tools = listed["tools"].as_array().unwrap();
        assert!(!tools.is_empty());
        for t in tools {
            let name = t["name"].as_str().unwrap();
            let args = dummy_args(t);
            match route(name, &args) {
                Ok(c) => assert!(
                    c.path.starts_with("/designer/v1/"),
                    "{name} routed to {:?}",
                    c.path
                ),
                Err(RouteError::Arg(m)) => panic!("{name}: {m}"),
                Err(RouteError::NoEndpoint) => panic!("{name} advertised but unroutable"),
                Err(RouteError::Unknown) => panic!("{name} advertised but not in route()"),
            }
        }
    }

    /// Regression: `rust_plan` sat in UNROUTABLE, so every Rust-root row
    /// in upstream-watcher died on "not available over the API" each sweep.
    /// It is routable because designer-api is only ever reached over a unix
    /// socket, so the caller staged `app_dir` on the server's own
    /// filesystem; the endpoint fences it to the data root.
    #[test]
    fn rust_plan_routes_to_the_planner_endpoint() {
        let app = "/var/lib/dispatcher/state/upstream-watcher/work/librsvg/src/x";
        let args = json!({ "app_dir": app, "closure": "common-bumps", "registry": "common" });
        let c = route("rust_plan", &args).unwrap();
        assert_eq!(c.method, "POST");
        assert_eq!(c.path, "/designer/v1/rust-plan");
        let body = c.body.unwrap();
        assert_eq!(body["app_dir"], app);
        assert_eq!(body["closure"], "common-bumps");
    }

    #[test]
    fn unroutable_tools_are_not_advertised() {
        let listed = mcp_api_client::tools_list(&surface());
        let names: Vec<&str> = listed["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        for u in UNROUTABLE {
            assert!(!names.contains(u), "{u} should not be advertised");
            assert!(matches!(
                route(u, &json!({})),
                Err(RouteError::NoEndpoint)
            ));
        }
        // The journal-backed surface really does carry them, so the
        // filter is doing work rather than passing a list through.
        let full = crate::mcp::tools_list_result();
        let all: Vec<&str> = full["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        for u in UNROUTABLE {
            assert!(all.contains(u), "{u} missing from the journal surface");
        }
    }

    #[test]
    fn an_id_cannot_invent_a_route_segment() {
        let c = route("target_inspect", &json!({ "id": "../../rules/r1/promote" })).unwrap();
        assert_eq!(
            c.path,
            "/designer/v1/targets/..%2F..%2Frules%2Fr1%2Fpromote"
        );
        assert!(!c.path.contains("/promote"));
    }

    #[test]
    fn query_params_are_escaped_and_omitted_when_absent() {
        let c = route("proposal_list", &json!({ "state": "needs review" })).unwrap();
        assert_eq!(c.path, "/designer/v1/proposals?state=needs%20review");
        let c = route("proposal_list", &json!({})).unwrap();
        assert_eq!(c.path, "/designer/v1/proposals");
    }

    #[test]
    fn a_missing_required_arg_is_a_tool_error_not_a_bad_request() {
        assert!(matches!(
            route("target_inspect", &json!({})),
            Err(RouteError::Arg(_))
        ));
        assert!(matches!(route("nope", &json!({})), Err(RouteError::Unknown)));
    }

    #[test]
    fn decisions_post_their_arguments_as_the_body() {
        let c = route("proposal_decide", &json!({ "id": "p1", "decision": "approve" })).unwrap();
        assert_eq!(c.method, "POST");
        assert_eq!(c.path, "/designer/v1/proposals/p1/decide");
        assert_eq!(c.body.unwrap()["decision"], "approve");
    }

    /// Regression: `candidate_submit` used to route to the web editor's
    /// `candidates/{closure}/{name}/save`, which reads `files:[{name,text}]`
    /// off an already-existing candidate dir. A bump carries neither, so
    /// every upstream-watcher handoff died on `400 no files to save`.
    #[test]
    fn candidate_submit_routes_to_the_producer_endpoint_not_the_editor_save() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("recipe.toml"), "[recipe]\nname = \"nginx\"\n").unwrap();
        let args = json!({
            "closure": "dev-bumps",
            "name": "nginx",
            "recipe_path": dir.path().to_str().unwrap(),
            "origin": "upstream-watcher",
        });
        let c = route("candidate_submit", &args).unwrap();
        assert_eq!(c.method, "POST");
        assert_eq!(c.path, "/designer/v1/candidates/submit");
        assert!(!c.path.ends_with("/save"), "{}", c.path);
        let body = c.body.unwrap();
        assert_eq!(body["origin"], "upstream-watcher");
        // The path was resolved here, not forwarded for the server to open.
        assert!(body.get("recipe_path").is_none());
        assert_eq!(body["files"][0]["name"], "recipe.toml");
    }

    /// designer-api runs ProtectHome/PrivateTmp, so a `recipe_path` it
    /// was handed verbatim would fail as "not found" for any caller
    /// working out of a home directory. The dir is read on this side and
    /// travels as content instead.
    #[test]
    fn candidate_submit_sends_the_recipe_dir_as_content() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("recipe.toml"), "[recipe]\nname = \"nft\"\n").unwrap();
        std::fs::create_dir(dir.path().join("patches")).unwrap();
        std::fs::write(dir.path().join("patches/0001-x.patch"), "--- a\n+++ b\n").unwrap();
        // A sidecar that is not UTF-8 rides along base64-encoded rather
        // than being dropped on the floor.
        std::fs::write(dir.path().join("upstream-key.gpg"), [0xff, 0xfe, 0x00]).unwrap();

        let c = route(
            "candidate_submit",
            &json!({"closure": "c", "name": "nft", "recipe_path": dir.path().to_str().unwrap()}),
        )
        .unwrap();
        let files = c.body.unwrap()["files"].as_array().unwrap().clone();
        let named = |n: &str| files.iter().find(|f| f["name"] == n).cloned();

        assert_eq!(files.len(), 3, "{files:?}");
        assert!(named("recipe.toml").unwrap()["text"].as_str().unwrap().contains("nft"));
        // Nested sidecars keep their path relative to the recipe root.
        assert_eq!(
            named("patches/0001-x.patch").unwrap()["text"],
            "--- a\n+++ b\n"
        );
        let key = named("upstream-key.gpg").unwrap();
        assert!(key.get("text").is_none());
        assert_eq!(key["b64"], "//4A");
    }

    /// Strict where the lint adapter is lenient: submitting a recipe
    /// whose sidecar could not be read would build something other than
    /// what the caller staged, so it refuses rather than skipping.
    #[test]
    fn candidate_submit_refuses_a_dir_with_no_recipe() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("patches.txt"), "stray").unwrap();
        let err = route(
            "candidate_submit",
            &json!({"closure": "c", "name": "x", "recipe_path": dir.path().to_str().unwrap()}),
        )
        .unwrap_err();
        assert!(matches!(err, RouteError::Arg(m) if m.contains("recipe.toml not found")));
    }

    fn submit_err(dir: &std::path::Path) -> String {
        match route(
            "candidate_submit",
            &json!({"closure": "c", "name": "x", "recipe_path": dir.to_str().unwrap()}),
        ) {
            Err(RouteError::Arg(m)) => m,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn candidate_submit_refuses_a_symlink_or_fifo_in_the_recipe_dir() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("recipe.toml"), "[recipe]\n").unwrap();
        std::os::unix::fs::symlink("/etc/hostname", dir.path().join("leak")).unwrap();
        let m = submit_err(dir.path());
        assert!(m.contains("leak is not a regular file"), "{m}");

        std::fs::remove_file(dir.path().join("leak")).unwrap();
        let made = std::process::Command::new("mkfifo").arg(dir.path().join("pipe")).status();
        assert!(made.unwrap().success());
        let m = submit_err(dir.path());
        assert!(m.contains("pipe is not a regular file"), "{m}");
    }

    #[test]
    fn candidate_submit_enforces_the_per_file_and_total_caps() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("recipe.toml"), "[recipe]\n").unwrap();
        std::fs::write(dir.path().join("big"), vec![b'a'; (1 << 20) + 1]).unwrap();
        let m = submit_err(dir.path());
        assert!(m.contains("big is 1048577 bytes, over the 1048576-byte per-file cap"), "{m}");

        std::fs::remove_file(dir.path().join("big")).unwrap();
        for i in 0..9 {
            std::fs::write(dir.path().join(format!("f{i}")), vec![b'a'; 1 << 20]).unwrap();
        }
        let m = submit_err(dir.path());
        assert!(m.contains("total cap"), "{m}");
    }

    /// A producer that already has content in hand is left alone.
    #[test]
    fn candidate_submit_passes_supplied_files_through() {
        let files = json!([{ "name": "recipe.toml", "text": "[recipe]\n" }]);
        let c = route(
            "candidate_submit",
            &json!({"closure": "c", "name": "x", "files": files}),
        )
        .unwrap();
        let body = c.body.unwrap();
        assert_eq!(body["files"], files);
        assert!(body.get("upstream").is_none());
    }

    #[test]
    fn reads_are_gets_with_no_body() {
        for name in ["closure_list", "block_list", "proposal_list"] {
            let c = route(name, &json!({})).unwrap();
            assert_eq!(c.method, "GET", "{name}");
            assert!(c.body.is_none(), "{name}");
        }
    }

    #[test]
    fn recipe_lint_by_path_sends_the_toml_and_its_sidecars() {
        let dir = std::env::temp_dir().join(format!("rl-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("patches")).unwrap();
        std::fs::write(dir.join("recipe.toml"), "name = \"zlib\"\n").unwrap();
        std::fs::write(dir.join("patches/fix.patch"), "--- a\n").unwrap();
        std::fs::write(dir.join("upstream-key.asc"), "KEY\n").unwrap();

        let c = route("recipe_lint", &json!({ "path": dir.display().to_string() })).unwrap();
        let body = c.body.unwrap();
        assert_eq!(body["toml"], "name = \"zlib\"\n");
        let names: Vec<&str> = body["files"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["name"].as_str().unwrap())
            .collect();
        assert!(names.contains(&"patches/fix.patch"), "{names:?}");
        assert!(names.contains(&"upstream-key.asc"), "{names:?}");
        // The recipe itself travels as `toml`, not a second time as a file.
        assert!(!names.contains(&"recipe.toml"), "{names:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn recipe_lint_by_path_omits_oversize_and_non_utf8_sidecars() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("recipe.toml"), "name = \"zlib\"\n").unwrap();
        std::fs::write(dir.path().join("huge.txt"), vec![b'a'; (1 << 20) + 1]).unwrap();
        std::fs::write(dir.path().join("key.gpg"), [0xff, 0xfe, 0x00]).unwrap();
        std::fs::write(dir.path().join("ok.txt"), "fine").unwrap();

        let c = route("recipe_lint", &json!({ "path": dir.path().join("recipe.toml").to_str().unwrap() }))
            .unwrap();
        let body = c.body.unwrap();
        let names: Vec<&str> =
            body["files"].as_array().unwrap().iter().map(|f| f["name"].as_str().unwrap()).collect();
        assert_eq!(names, vec!["ok.txt"]);
    }

    #[test]
    fn recipe_lint_by_a_bare_filename_reads_it_from_the_cwd() {
        match route("recipe_lint", &json!({ "path": "no-such-recipe-here.toml" })) {
            Err(RouteError::Arg(m)) => assert!(m.contains("read no-such-recipe-here.toml"), "{m}"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn recipe_lint_by_text_needs_no_filesystem() {
        let c = route("recipe_lint", &json!({ "text": "name = \"x\"" })).unwrap();
        let body = c.body.unwrap();
        assert_eq!(body["toml"], "name = \"x\"");
        assert!(body.get("files").is_none());
    }

    #[test]
    fn recipe_lint_with_neither_input_names_the_missing_one() {
        match route("recipe_lint", &json!({})) {
            Err(RouteError::Arg(m)) => assert!(m.contains("\"path\""), "{m}"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn recipe_lint_by_path_reports_an_unreadable_recipe() {
        match route("recipe_lint", &json!({ "path": "/nonexistent/recipe.toml" })) {
            Err(RouteError::Arg(m)) => assert!(m.contains("read "), "{m}"),
            other => panic!("{other:?}"),
        }
    }
}
