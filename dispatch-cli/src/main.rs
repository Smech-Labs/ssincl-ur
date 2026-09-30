//! `dispatch-cli` -- thin client over the dispatch daemon's HTTP API.
//!
//! Talks to a UDS path resolved from (in order) `--socket PATH`,
//! `$DISPATCH_SOCKET`, the dispatch-client socket, or the daemon's own. Auth tokens (PASETO v4 public)
//! come from (in order) `--token-file PATH`, `--token TOKEN`, or
//! `$DISPATCH_TOKEN`, or are omitted for endpoints that don't require
//! auth. Prefer `--token-file` / `$DISPATCH_TOKEN`: `--token` exposes
//! the secret via `/proc/<pid>/cmdline`, `ps`, and shell history, and
//! warns when used.
//!
//! The verb list and every option live in `help()` (`dispatch-cli --help`).
//!
//! `rebuild` is an operator-workflow alias over `submit`: one recipe
//! through the queue. The wire shape and server handling are identical
//! to `submit --registry NAME --recipe NAME`; the distinct subcommand
//! exists so the operator-visible verb matches the workflow (see
//! `docs/design/rebuilds.md`).
//!
//! `log` and `events` consume the daemon's SSE streams over chunked
//! transfer encoding. Without `--follow`, an idle read timeout
//! converts "the daemon has nothing more to say right now" into a
//! graceful exit (this is how snapshot-only behaviour falls out of
//! the always-live-tailing /events endpoint).
//!
//! Transport is the shared `uds-http` foundation crate. Buffered
//! requests error on read timeout or unclean EOF (no silent
//! truncation); only the SSE streaming path treats a timeout as a
//! graceful end of stream.

use std::ops::ControlFlow;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use autobuilder_api::{
    API_VERSION, ApiError, BuildMode, JobSubmitRequest, RecipeName, RegistryName, StageRepoName,
};

mod error;

use error::Error;

fn main() -> ExitCode {
    reset_sigpipe();
    let args: Vec<String> = std::env::args().collect();
    let exe = args
        .first()
        .map(String::as_str)
        .unwrap_or("dispatch-cli")
        .to_string();
    let cmd = args.get(1).map(String::as_str).unwrap_or("");

    // Checked before dispatch so `<cmd> --help` can never run the command.
    if wants_help(&args) {
        println!("{}", help(&exe));
        return ExitCode::SUCCESS;
    }

    let result = match cmd {
        "version" | "-V" | "--version" => print_version(),
        "submit" => submit(&args),
        "rebuild" => rebuild(&args),
        "converge" => converge(&args),
        "round" => round(&args),
        "closed-check" => closed_check(&args),
        "cancel" => cancel(&args),
        "runs" => runs(&args),
        "jobs" => jobs(&args),
        "job" => job(&args),
        "log" => log(&args),
        "events" => events(&args),
        "registries" => registries(&args),
        "layout" => layout(&args),
        "" => Err(Error::Usage(usage(&exe))),
        other => Err(Error::Usage(format!(
            "unknown subcommand '{other}'. {}",
            usage(&exe)
        ))),
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(Error::Usage(msg)) => {
            eprintln!("{exe}: {msg}");
            ExitCode::from(2)
        }
        Err(e) => {
            eprintln!("{exe}: {e}");
            ExitCode::from(1)
        }
    }
}

/// SIG_DFL so a closed pipe kills us like grep, instead of println! panicking on EPIPE.
fn reset_sigpipe() {
    // Safety: signal(2) with SIG_DFL has no preconditions; called once before any I/O.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
}

fn usage(exe: &str) -> String {
    format!(
        "usage: {exe} <submit|rebuild|converge|round|closed-check|cancel|runs|jobs|job|log|events|registries|layout|version> [args]\n\
         see `{exe} --help` for every command's options"
    )
}

/// `help` only as the command; `-h`/`--help` anywhere except as a flag's value.
fn wants_help(args: &[String]) -> bool {
    matches!(args.get(1).map(String::as_str), Some("help" | "--help" | "-h"))
        || walk(args).iter().any(|a| {
            matches!(a, Arg::Flag { name: "--help", .. } | Arg::Positional("-h"))
        })
}

fn help(exe: &str) -> String {
    format!(
        "{exe} -- client for the dispatcher API

usage: {exe} <command> [options]

Options go after the command. Every command takes:
  --socket PATH       default $DISPATCH_SOCKET, else
                        {client} (group dispatch-client)
                      when it exists, else
                        {daemon} (the dispatch account only)
  --token-file PATH   default $DISPATCH_TOKEN (--token TOKEN also works,
                      but shows the token in `ps`)

Mint a token with `sudo -u dispatch dispatch token-mint --help`.

Builds:
  submit --registry NAME --recipe NAME [--stage-repo NAME] [--mode release|bootstrap]
  submit --recipe-path PATH --stage-repo NAME
                      scratch build: never promoted, output under
                      /var/cache/dispatcher/scratch-repos/<job-id>/
  rebuild --registry NAME --recipe NAME [--mode release|bootstrap]
  converge [--registry NAME]
                      build whatever in the registry is buildable
  round [--registry NAME] [--stage1 REPO] [--stage2 REPO]
  closed-check --registry NAME [--repo NAME]
  cancel JOB_ID

Inspection:
  runs
  jobs [--run RUN_ID] [--state STATE]
  job JOB_ID
  log JOB_ID [--follow]
  events JOB_ID [--follow] [--after CURSOR] [--limit N]
  registries
  layout [show|audit]
  version

Layout changes:
  layout add-repo NAME --root PATH --trust-root PATH [--realizes R] [--primary]
                  [--floor F] [--kind K] [--url URL]
  layout set-repo NAME [--realizes R] [--floor F] [--kind K] [--primary true|false]
                  [--watch-upstream on|off] [--watch-cve on|off] [--watch-bump on|off]
  layout add-registry NAME --git-url URL --local-path PATH [--consumes REPOS] [--mode M]
  layout set-registry NAME [--consumes REPOS] [--mode M]
  layout set-primary REGISTRY REPO
  layout rm-repo NAME
  layout rm-registry NAME
  layout reload-trust
                      re-read the signing keys in the daemon's trust_key_dir",
        client = CLIENT_SOCKET.display(),
        daemon = DAEMON_SOCKET.display(),
    )
}

fn print_version() -> Result<(), Error> {
    println!(
        "dispatch-cli {} (wire api v{})",
        version_stamp::VERSION,
        API_VERSION
    );
    Ok(())
}

fn submit(args: &[String]) -> Result<(), Error> {
    let registry = parse_flag(args, "--registry")?;
    let recipe = parse_flag(args, "--recipe")?;
    let recipe_path = parse_flag(args, "--recipe-path")?;
    let stage_repo = parse_flag(args, "--stage-repo")?;
    let mode = parse_mode(args)?;

    // Two valid shapes; the server enforces both, but a CLI-side
    // check gives a clearer error before the round trip.
    let req = match (registry.as_deref(), recipe_path.as_deref()) {
        (Some(reg), None) => JobSubmitRequest {
            registry: Some(RegistryName::from(reg)),
            recipe: Some(RecipeName::from(
                recipe
                    .ok_or_else(|| Error::Usage("submit --registry requires --recipe NAME".into()))?
                    .as_str(),
            )),
            recipe_path: None,
            stage_repo: stage_repo.map(|s| StageRepoName::from(s.as_str())),
            closure_store: None,
            mode,
            attestations: Vec::new(),
        },
        (None, Some(path)) => {
            let stage_repo = stage_repo.ok_or_else(|| {
                Error::Usage(
                    "submit --recipe-path requires --stage-repo NAME (scratch builds have no \
                     registry to derive a default from)"
                        .into(),
                )
            })?;
            if recipe.is_some() {
                return Err(Error::Usage(
                    "submit --recipe-path must not set --recipe (the recipe identity comes \
                     from recipe.toml at the path)"
                        .into(),
                ));
            }
            // Resolve to an absolute path so the daemon doesn't have
            // to interpret the CLI's cwd.
            let abs = std::path::PathBuf::from(&path);
            let abs = if abs.is_absolute() {
                abs
            } else {
                std::env::current_dir()
                    .map(|cwd| cwd.join(&abs))
                    .unwrap_or(abs)
            };
            JobSubmitRequest {
                registry: None,
                recipe: None,
                recipe_path: Some(abs.display().to_string()),
                stage_repo: Some(StageRepoName::from(stage_repo.as_str())),
                closure_store: None,
                mode,
                attestations: Vec::new(),
            }
        }
        (Some(_), Some(_)) => {
            return Err(Error::Usage(
                "submit takes exactly one of --registry or --recipe-path, not both".into(),
            ));
        }
        (None, None) => {
            return Err(Error::Usage(
                "submit requires --registry NAME or --recipe-path PATH".into(),
            ));
        }
    };

    post_job_submit(&req)
}

/// Rebuild one recipe in a registry. Thin operator-workflow verb
/// over `submit --registry NAME --recipe NAME`; the wire shape is
/// identical, only the CLI grammar is narrower (no scratch path,
/// recipe is required). Server-side, this lands on
/// `LocalScheduler::dispatch_single_recipe` and mints a single-job
/// run; reverse-dep cascades are autobuilder-rebuild's job.
fn rebuild(args: &[String]) -> Result<(), Error> {
    let registry = parse_flag(args, "--registry")?
        .ok_or_else(|| Error::Usage("rebuild requires --registry NAME".into()))?;
    let recipe = parse_flag(args, "--recipe")?
        .ok_or_else(|| Error::Usage("rebuild requires --recipe NAME".into()))?;
    let mode = parse_mode(args)?;
    let req = JobSubmitRequest {
        registry: Some(RegistryName::from(registry.as_str())),
        recipe: Some(RecipeName::from(recipe.as_str())),
        recipe_path: None,
        stage_repo: None,
        closure_store: None,
        mode,
        attestations: Vec::new(),
    };
    post_job_submit(&req)
}

/// Run one registry -> stage-repo convergence pass on demand. The
/// autonomous daemon driver runs the same pass on a timer; this verb
/// is for a manual kick or to observe the plan. `--registry NAME`
/// scopes to one registry; omit it to converge every configured
/// registry. Prints a one-line summary plus the full JSON report
/// (dispatched runs + built/buildable/blocked counts).
fn converge(args: &[String]) -> Result<(), Error> {
    let registry = parse_flag(args, "--registry")?;
    let body = serde_json::to_vec(&serde_json::json!({ "registry": registry }))?;
    let (status, resp) =
        call_timeout("POST", "/api/v1/converge", Some(&body), true, HEAVY_CALL_TIMEOUT)?;
    check_status(status, &resp)?;
    let v: serde_json::Value = serde_json::from_slice(&resp)?;
    let count = |k: &str| v.get(k).and_then(|n| n.as_u64()).unwrap_or(0);
    let dispatched = v
        .get("dispatched")
        .and_then(|d| d.as_array())
        .map(|a| a.len())
        .unwrap_or(0);
    println!(
        "converge: dispatched {dispatched} recipe(s) ({} built, {} buildable, {} blocked)",
        count("built"),
        count("buildable"),
        count("blocked"),
    );
    println!("{}", serde_json::to_string_pretty(&v)?);
    Ok(())
}

/// Evaluate one bootstrap rebuild round on demand: gate stage2 on
/// stage1 being complete + closed, fixed-point-check stage1 == stage2,
/// and on a pass emit a signed attestation. The building itself is the
/// convergence loop's job; this verifies and attests. Idempotent --
/// until both legs converge it just reports progress, so it is safe to
/// poll. `--registry`, `--stage1`, `--stage2` default to the canonical
/// bootstrap names. Prints a one-line summary plus the full JSON.
fn round(args: &[String]) -> Result<(), Error> {
    let registry = parse_flag(args, "--registry")?.unwrap_or_else(|| "bootstrap".into());
    let stage1 = parse_flag(args, "--stage1")?.unwrap_or_else(|| "bootstrap-stage1".into());
    let stage2 = parse_flag(args, "--stage2")?.unwrap_or_else(|| "bootstrap-stage2".into());
    let body = serde_json::to_vec(&serde_json::json!({
        "registry": registry,
        "stage1": stage1,
        "stage2": stage2,
    }))?;
    let (status, resp) =
        call_timeout("POST", "/api/v1/round", Some(&body), true, HEAVY_CALL_TIMEOUT)?;
    check_status(status, &resp)?;
    let v: serde_json::Value = serde_json::from_slice(&resp)?;
    println!("round: {}", round_summary(&v));
    println!("{}", serde_json::to_string_pretty(&v)?);
    Ok(())
}

/// Resolve a registry's build closure against one stage repo's native
/// outputs and report whether it is closed (self-hosting) or which
/// capabilities escape. Read-only; safe to run against any registry.
/// `--registry` is required; `--repo` defaults server-side to the
/// registry's `default_stage_repo`. Prints a one-line verdict plus the
/// full JSON (the escape list when not closed).
fn closed_check(args: &[String]) -> Result<(), Error> {
    let registry = parse_flag(args, "--registry")?
        .ok_or_else(|| Error::Usage("closed-check requires --registry <name>".into()))?;
    let mut path = format!("/api/v1/closed-check?registry={}", enc(&registry));
    if let Some(repo) = parse_flag(args, "--repo")? {
        path.push_str(&format!("&repo={}", enc(&repo)));
    }
    let (status, resp) =
        call_timeout("GET", &path, None, true, HEAVY_CALL_TIMEOUT)?;
    check_status(status, &resp)?;
    let v: serde_json::Value = serde_json::from_slice(&resp)?;
    println!("{}", closed_check_line(&registry, &v));
    println!("{}", serde_json::to_string_pretty(&v)?);
    Ok(())
}

fn closed_check_line(registry: &str, v: &serde_json::Value) -> String {
    let repo = v.get("repo").and_then(|x| x.as_str()).unwrap_or("?");
    if v.get("closed").and_then(|x| x.as_bool()).unwrap_or(false) {
        format!("closed-check: {registry} is CLOSED against {repo} (self-hosting)")
    } else {
        let n = v.get("escape_count").and_then(|x| x.as_u64()).unwrap_or(0);
        format!("closed-check: {registry} NOT closed against {repo}: {n} escape(s)")
    }
}

/// Render a one-line operator summary from the externally-tagged
/// `RoundOutcome` JSON (mirrors `RoundOutcome::summary` server-side; the
/// CLI stays loosely typed against the wire, like `converge`).
fn round_summary(v: &serde_json::Value) -> String {
    let obj = match v.as_object().and_then(|o| o.iter().next()) {
        Some((tag, body)) => (tag.as_str(), body),
        None => return "unrecognized outcome".to_string(),
    };
    let n = |k: &str| obj.1.get(k).and_then(|x| x.as_u64()).unwrap_or(0);
    match obj.0 {
        "Stage1Incomplete" => {
            format!("stage1 building: {} built, {} remaining", n("built"), n("remaining"))
        }
        "NotClosed" => "stage1 closure escapes the registry (not self-hosting)".to_string(),
        "Stage2Incomplete" => {
            format!("stage2 building: {} built, {} remaining", n("built"), n("remaining"))
        }
        "Diverged" => format!("fixed-point FAILED: {} target(s) diverged", n("fail_count")),
        "FixedPoint" => format!("fixed-point PASSED over {} targets", n("total")),
        other => format!("unrecognized outcome '{other}'"),
    }
}

fn parse_mode(args: &[String]) -> Result<BuildMode, Error> {
    let mode_str = parse_flag(args, "--mode")?.unwrap_or_else(|| "release".into());
    match mode_str.as_str() {
        "release" => Ok(BuildMode::Release),
        "bootstrap" => Ok(BuildMode::Bootstrap),
        other => Err(Error::Usage(format!(
            "--mode must be 'release' or 'bootstrap', got '{other}'"
        ))),
    }
}

/// Shared POST /api/v1/jobs body for submit / rebuild.
/// Prints the run id on the first line + the pretty-printed Run on
/// stdout so the operator can grep for run_id and inspect the rest.
fn post_job_submit(req: &JobSubmitRequest) -> Result<(), Error> {
    let body = serde_json::to_vec(req)?;
    let (status, resp) = call("POST", "/api/v1/jobs", Some(&body), true)?;
    check_status(status, &resp)?;
    let v: serde_json::Value = serde_json::from_slice(&resp)?;
    let id = v.get("id").and_then(|s| s.as_str()).unwrap_or("?");
    println!("dispatched: run_id={id}");
    println!("{}", serde_json::to_string_pretty(&v)?);
    Ok(())
}

/// DELETE /api/v1/jobs/{id} cancels the run containing the job.
fn cancel(args: &[String]) -> Result<(), Error> {
    let id = first_positional(args).ok_or_else(|| Error::Usage("cancel requires JOB_ID".into()))?;
    let (status, resp) = call("DELETE", &format!("/api/v1/jobs/{}", enc(&id)), None, true)?;
    check_status(status, &resp)?;
    println!("cancelled: {id}");
    Ok(())
}

fn runs(_args: &[String]) -> Result<(), Error> {
    // The daemon doesn't expose a top-level /runs collection in v0;
    // it surfaces runs via the stage-repo passthrough and via jobs'
    // `run_id`. Until /api/v1/runs lands, derive the run set by
    // listing jobs and deduplicating run_id values.
    let (status, resp) = call("GET", "/api/v1/jobs", None, true)?;
    check_status(status, &resp)?;
    let jobs: serde_json::Value = serde_json::from_slice(&resp)?;
    let mut seen = std::collections::BTreeSet::new();
    if let Some(arr) = jobs.as_array() {
        for j in arr {
            if let Some(rid) = j.get("run_id").and_then(|s| s.as_str()) {
                seen.insert(rid.to_string());
            }
        }
    }
    if seen.is_empty() {
        println!("(no runs)");
    } else {
        for rid in &seen {
            println!("{rid}");
        }
    }
    Ok(())
}

fn jobs(args: &[String]) -> Result<(), Error> {
    let mut query = Vec::new();
    if let Some(run) = parse_flag(args, "--run")? {
        // The daemon's JobFilter exposes this field as `run_id`;
        // we keep the user-facing flag as the shorter `--run`.
        query.push(format!("run_id={}", enc(&run)));
    }
    if let Some(state) = parse_flag(args, "--state")? {
        query.push(format!("state={}", enc(&state)));
    }
    let mut path = String::from("/api/v1/jobs");
    if !query.is_empty() {
        path.push('?');
        path.push_str(&query.join("&"));
    }
    let (status, resp) = call("GET", &path, None, true)?;
    check_status(status, &resp)?;
    let v: serde_json::Value = serde_json::from_slice(&resp)?;
    if let Some(arr) = v.as_array() {
        if arr.is_empty() {
            println!("(no jobs)");
        } else {
            for j in arr {
                println!("{}", job_line(j));
            }
        }
    } else {
        println!("{}", serde_json::to_string_pretty(&v)?);
    }
    Ok(())
}

/// One-line summary of a job JSON object for the `jobs` listing.
/// Missing fields render as `?`.
fn job_line(j: &serde_json::Value) -> String {
    let id = j.get("id").and_then(|x| x.as_str()).unwrap_or("?");
    let state = j.get("state").and_then(|x| x.as_str()).unwrap_or("?");
    let recipe = j.get("recipe").and_then(|x| x.as_str()).unwrap_or("?");
    format!("{id}  {recipe:<24} {state}")
}

fn job(args: &[String]) -> Result<(), Error> {
    let id = first_positional(args).ok_or_else(|| Error::Usage("job requires JOB_ID".into()))?;
    let (status, resp) = call("GET", &format!("/api/v1/jobs/{}", enc(&id)), None, true)?;
    check_status(status, &resp)?;
    let v: serde_json::Value = serde_json::from_slice(&resp)?;
    println!("{}", serde_json::to_string_pretty(&v)?);
    Ok(())
}

/// Idle read timeout for non-`--follow` SSE consumers. Long enough
/// to outlast a slow replay; short enough that "the daemon has
/// nothing else to say" doesn't keep the user waiting.
const SSE_IDLE_TIMEOUT: Duration = Duration::from_secs(2);

/// `uds-http` always arms a socket read timeout; for `--follow`
/// (block until the daemon closes or SIGINT) use one that is
/// effectively forever.
const SSE_FOLLOW_TIMEOUT: Duration = Duration::from_secs(60 * 60 * 24 * 365);

fn log(args: &[String]) -> Result<(), Error> {
    let id = first_positional(args).ok_or_else(|| Error::Usage("log requires JOB_ID".into()))?;
    let follow = has_flag(args, "--follow");
    let mut path = format!("/api/v1/jobs/{}/log", enc(&id));
    if follow {
        path.push_str("?live=true");
    }
    stream_sse(&path, follow, |line| println!("{line}"))
}

fn events(args: &[String]) -> Result<(), Error> {
    let id = first_positional(args).ok_or_else(|| Error::Usage("events requires JOB_ID".into()))?;
    let follow = has_flag(args, "--follow");
    let after = parse_flag(args, "--after")?;
    let limit = parse_flag(args, "--limit")?;

    let mut query = Vec::new();
    if let Some(c) = after {
        query.push(format!("after={}", enc(&c)));
    }
    if let Some(n) = limit {
        query.push(format!("limit={}", enc(&n)));
    }
    let mut path = format!("/api/v1/jobs/{}/events", enc(&id));
    if !query.is_empty() {
        path.push('?');
        path.push_str(&query.join("&"));
    }
    stream_sse(&path, follow, |payload| println!("{}", render_event(payload)))
}

/// Pretty-print a JSON JobEvent; anything else passes through verbatim.
fn render_event(payload: &str) -> String {
    serde_json::from_str::<serde_json::Value>(payload)
        .ok()
        .and_then(|v| serde_json::to_string_pretty(&v).ok())
        .unwrap_or_else(|| payload.to_string())
}

/// Open an SSE stream against the daemon and call `emit` on each
/// event payload as it arrives.
///
/// `follow = false` sets a short idle read timeout: the daemon's
/// /events endpoint always live-tails, so without a timeout the
/// snapshot-only case would never terminate after the replay
/// catches up. uds-http's SSE mode treats a timeout as graceful
/// end of stream and the function returns.
///
/// `follow = true` blocks until the daemon closes the connection
/// (in practice, until SIGINT). Each event that arrives gets
/// emitted live.
fn stream_sse(path: &str, follow: bool, mut emit: impl FnMut(&str)) -> Result<(), Error> {
    let socket = resolve_socket()?;
    let token = resolve_token()?;
    let auth = format!("Bearer {token}");
    let headers = [("authorization", auth.as_str())];
    let timeout = if follow {
        SSE_FOLLOW_TIMEOUT
    } else {
        SSE_IDLE_TIMEOUT
    };
    let client = uds_http::Client::new(&socket).timeout(timeout);
    match client.sse(path, &headers, |ev| {
        emit(ev);
        ControlFlow::Continue(())
    }) {
        Ok(()) => Ok(()),
        // sse() reports a non-2xx as a bare status, dropping the
        // body. Re-fetch buffered (short timeout) to recover the
        // daemon's structured code/message for the error surface.
        Err(uds_http::Error::Status(status)) => {
            let client = uds_http::Client::new(&socket).timeout(SSE_IDLE_TIMEOUT);
            match client.request("GET", path, &headers, None) {
                Ok(resp) if !(200..300).contains(&resp.status) => {
                    check_status(resp.status, &resp.body)
                }
                _ => Err(Error::Api {
                    status,
                    code: String::new(),
                    message: String::new(),
                }),
            }
        }
        Err(e) => Err(e.into()),
    }
}

fn registries(_args: &[String]) -> Result<(), Error> {
    let (status, resp) = call("GET", "/api/v1/registries", None, true)?;
    check_status(status, &resp)?;
    let v: serde_json::Value = serde_json::from_slice(&resp)?;
    println!("{}", serde_json::to_string_pretty(&v)?);
    Ok(())
}

/// `layout show` (default) and `layout export` print GET /api/v1/layout;
/// the other verbs read or mutate the topology (docs/design/topology-layout-api.md).
fn layout(args: &[String]) -> Result<(), Error> {
    let sub = positional(args, 0).unwrap_or_else(|| "show".into());
    match sub.as_str() {
        "show" | "export" => {
            let (status, resp) = call("GET", "/api/v1/layout", None, true)?;
            check_status(status, &resp)?;
            let v: serde_json::Value = serde_json::from_slice(&resp)?;
            println!("{}", serde_json::to_string_pretty(&v)?);
            Ok(())
        }
        "set-repo" => layout_set_repo(args),
        "set-registry" => layout_set_registry(args),
        "add-repo" => layout_add_repo(args),
        "add-registry" => layout_add_registry(args),
        "set-primary" => layout_set_primary(args),
        "rm-repo" => layout_delete(args, "repos"),
        "rm-registry" => layout_delete(args, "registries"),
        "reload-trust" => {
            let (status, resp) = call("POST", "/api/v1/layout/reload-trust", None, true)?;
            check_status(status, &resp)?;
            let v: serde_json::Value = serde_json::from_slice(&resp)?;
            println!("{}", serde_json::to_string_pretty(&v)?);
            Ok(())
        }
        "audit" => {
            let (status, resp) = call("GET", "/api/v1/layout/audit", None, true)?;
            check_status(status, &resp)?;
            let v: serde_json::Value = serde_json::from_slice(&resp)?;
            println!("{}", serde_json::to_string_pretty(&v)?);
            Ok(())
        }
        other => Err(Error::Usage(format!(
            "unknown layout subcommand '{other}' (expected show|export|audit|set-repo|set-registry|\
             add-repo|add-registry|set-primary|rm-repo|rm-registry|reload-trust)"
        ))),
    }
}

/// `layout rm-repo NAME` / `layout rm-registry NAME` -- DELETE a node
/// (Admin). Refused by the server while the node is still referenced.
fn layout_delete(args: &[String], kind: &str) -> Result<(), Error> {
    let name = positional(args, 1).ok_or_else(|| {
        Error::Usage(format!("layout rm-{} NAME", if kind == "repos" { "repo" } else { "registry" }))
    })?;
    let (status, resp) = call("DELETE", &format!("/api/v1/layout/{kind}/{}", enc(&name)), None, true)?;
    check_status(status, &resp)?;
    let v: serde_json::Value = serde_json::from_slice(&resp)?;
    println!("{}", serde_json::to_string_pretty(&v)?);
    Ok(())
}

/// `layout add-repo NAME --root PATH --trust-root PATH [--realizes REG]
/// [--primary] [--floor REPO] [--kind seed|native] [--url URL]` -- create a
/// draft stage repo (Admin). No signing key: it cannot publish until one is
/// installed into trust_key_dir and `layout reload-trust` runs.
fn layout_add_repo(args: &[String]) -> Result<(), Error> {
    let name = positional(args, 1).ok_or_else(|| {
        Error::Usage(
            "layout add-repo NAME --root PATH --trust-root PATH [--realizes REG] [--primary] \
             [--floor REPO] [--kind seed|native] [--url URL]"
                .into(),
        )
    })?;
    let root = parse_flag(args, "--root")?
        .ok_or_else(|| Error::Usage("layout add-repo requires --root PATH".into()))?;
    let trust = parse_flag(args, "--trust-root")?
        .ok_or_else(|| Error::Usage("layout add-repo requires --trust-root PATH".into()))?;
    let mut body = serde_json::Map::new();
    body.insert("name".into(), name.clone().into());
    body.insert("root".into(), root.into());
    body.insert("trust_root_path".into(), trust.into());
    if let Some(v) = parse_flag(args, "--realizes")? {
        body.insert("realizes".into(), v.into());
    }
    if let Some(v) = parse_flag(args, "--floor")? {
        body.insert("buildroot_repo".into(), v.into());
    }
    if let Some(v) = parse_flag(args, "--kind")? {
        body.insert("kind".into(), v.into());
    }
    if let Some(v) = parse_flag(args, "--url")? {
        body.insert("url".into(), v.into());
    }
    if has_flag(args, "--primary") {
        body.insert("primary".into(), true.into());
    }
    let payload = serde_json::to_vec(&serde_json::Value::Object(body))?;
    let (status, resp) = call("POST", "/api/v1/layout/repos", Some(&payload), true)?;
    check_status(status, &resp)?;
    let v: serde_json::Value = serde_json::from_slice(&resp)?;
    println!("{}", serde_json::to_string_pretty(&v)?);
    Ok(())
}

/// `layout add-registry NAME --git-url URL --local-path PATH [--consumes a,b]
/// [--mode release|bootstrap]` -- create a registry (Admin). Standalone is
/// fine: it is a draft until a repo realizes it. A registry has no floor --
/// the floor lives on the realizing repo.
fn layout_add_registry(args: &[String]) -> Result<(), Error> {
    let name = positional(args, 1).ok_or_else(|| {
        Error::Usage(
            "layout add-registry NAME --git-url URL --local-path PATH [--consumes a,b] \
             [--mode release|bootstrap]"
                .into(),
        )
    })?;
    let git_url = parse_flag(args, "--git-url")?
        .ok_or_else(|| Error::Usage("layout add-registry requires --git-url URL".into()))?;
    let local_path = parse_flag(args, "--local-path")?
        .ok_or_else(|| Error::Usage("layout add-registry requires --local-path PATH".into()))?;
    let mut body = serde_json::Map::new();
    body.insert("name".into(), name.clone().into());
    body.insert("git_url".into(), git_url.into());
    body.insert("local_path".into(), local_path.into());
    if let Some(v) = parse_flag(args, "--consumes")? {
        let list: Vec<serde_json::Value> = if v.is_empty() {
            Vec::new()
        } else {
            v.split(',').map(|s| s.trim().into()).collect()
        };
        body.insert("consumes".into(), serde_json::Value::Array(list));
    }
    if let Some(v) = parse_flag(args, "--mode")? {
        body.insert("default_mode".into(), v.into());
    }
    let payload = serde_json::to_vec(&serde_json::Value::Object(body))?;
    let (status, resp) = call("POST", "/api/v1/layout/registries", Some(&payload), true)?;
    check_status(status, &resp)?;
    let v: serde_json::Value = serde_json::from_slice(&resp)?;
    println!("{}", serde_json::to_string_pretty(&v)?);
    Ok(())
}

/// `layout set-primary REGISTRY REPO` -- atomically make REPO the sole
/// primary realizer of REGISTRY (the wave "promote" op; Admin).
fn layout_set_primary(args: &[String]) -> Result<(), Error> {
    let registry = positional(args, 1);
    let repo = positional(args, 2);
    let (registry, repo) = match (registry, repo) {
        (Some(r), Some(p)) => (r, p),
        _ => return Err(Error::Usage("layout set-primary REGISTRY REPO".into())),
    };
    let body = serde_json::json!({ "repo": repo });
    let payload = serde_json::to_vec(&body)?;
    let (status, resp) = call(
        "POST",
        &format!("/api/v1/layout/registries/{}/primary", enc(&registry)),
        Some(&payload),
        true,
    )?;
    check_status(status, &resp)?;
    let v: serde_json::Value = serde_json::from_slice(&resp)?;
    println!("{}", serde_json::to_string_pretty(&v)?);
    Ok(())
}

/// `layout set-registry NAME [--consumes a,b] [--mode release|bootstrap]` --
/// PATCH one registry's consume edges / mode (Admin token). `--consumes`
/// replaces the whole list; pass "" to clear. A registry has no floor; set it
/// on the realizing repo with `layout set-repo --floor`.
fn layout_set_registry(args: &[String]) -> Result<(), Error> {
    let name = positional(args, 1).ok_or_else(|| {
        Error::Usage(
            "layout set-registry NAME [--consumes a,b] [--mode release|bootstrap]"
                .into(),
        )
    })?;
    let mut patch = serde_json::Map::new();
    if let Some(v) = parse_flag(args, "--consumes")? {
        let list: Vec<serde_json::Value> = if v.is_empty() {
            Vec::new()
        } else {
            v.split(',').map(|s| s.trim().into()).collect()
        };
        patch.insert("consumes".into(), serde_json::Value::Array(list));
    }
    if let Some(v) = parse_flag(args, "--mode")? {
        patch.insert("default_mode".into(), v.into());
    }
    if patch.is_empty() {
        return Err(Error::Usage(
            "layout set-registry needs at least one of --consumes/--mode".into(),
        ));
    }
    let body = serde_json::to_vec(&serde_json::Value::Object(patch))?;
    let (status, resp) = call("PATCH", &format!("/api/v1/layout/registries/{}", enc(&name)), Some(&body), true)?;
    check_status(status, &resp)?;
    let v: serde_json::Value = serde_json::from_slice(&resp)?;
    println!("{}", serde_json::to_string_pretty(&v)?);
    Ok(())
}

/// `layout set-repo NAME [--primary BOOL] [--floor REPO] [--realizes REG]
/// [--kind seed|native] [--watch-* on|off]` -- PATCH one stage repo's routing (Admin token).
/// Only the flags given are changed.
fn layout_set_repo(args: &[String]) -> Result<(), Error> {
    let name = positional(args, 1).ok_or_else(|| {
        Error::Usage(
            "layout set-repo NAME [--primary BOOL] [--floor REPO] [--realizes REG] [--kind seed|native] \
             [--watch-upstream on|off] [--watch-cve on|off] [--watch-bump on|off]"
                .into(),
        )
    })?;
    let mut patch = serde_json::Map::new();
    if let Some(v) = parse_flag(args, "--realizes")? {
        patch.insert("realizes".into(), v.into());
    }
    if let Some(v) = parse_flag(args, "--floor")? {
        patch.insert("buildroot_repo".into(), v.into());
    }
    if let Some(v) = parse_flag(args, "--kind")? {
        patch.insert("kind".into(), v.into());
    }
    if let Some(v) = parse_flag(args, "--primary")? {
        let b: bool = v
            .parse()
            .map_err(|_| Error::Usage("--primary must be true or false".into()))?;
        patch.insert("primary".into(), b.into());
    }
    for (flag, key) in [
        ("--watch-upstream", "watch_upstream"),
        ("--watch-cve", "watch_cve"),
        ("--watch-bump", "watch_bump"),
    ] {
        if let Some(v) = parse_flag(args, flag)? {
            let b = match v.as_str() {
                "on" | "true" | "yes" => true,
                "off" | "false" | "no" => false,
                _ => return Err(Error::Usage(format!("{flag} must be on or off"))),
            };
            patch.insert(key.into(), b.into());
        }
    }
    if patch.is_empty() {
        return Err(Error::Usage(
            "layout set-repo needs at least one of --primary/--floor/--realizes/--kind/--watch-*"
                .into(),
        ));
    }
    let body = serde_json::to_vec(&serde_json::Value::Object(patch))?;
    let (status, resp) = call("PATCH", &format!("/api/v1/layout/repos/{}", enc(&name)), Some(&body), true)?;
    check_status(status, &resp)?;
    let v: serde_json::Value = serde_json::from_slice(&resp)?;
    println!("{}", serde_json::to_string_pretty(&v)?);
    Ok(())
}

/// Buffered request against the daemon. Read timeouts and unclean
/// EOF are hard errors -- a partial body is never presented as a
/// successful response.
fn call(
    method: &str,
    path: &str,
    body: Option<&[u8]>,
    need_auth: bool,
) -> Result<(u16, Vec<u8>), Error> {
    let socket = resolve_socket()?;
    let mut headers: Vec<(String, String)> = Vec::new();
    if need_auth {
        let tok = resolve_token()?;
        headers.push(("authorization".into(), format!("Bearer {tok}")));
    }
    if body.is_some() {
        headers.push(("content-type".into(), "application/json".into()));
    }
    let header_refs: Vec<(&str, &str)> = headers
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let resp = uds_http::Client::new(&socket).request(method, path, &header_refs, body)?;
    Ok((resp.status, resp.body))
}

/// Read timeout for endpoints whose server-side work can outlast the
/// default: `closed-check` re-reads a whole stage repo and resolves every
/// recipe's closure; `round` re-reads two stage repos and diffs every
/// target; `converge` resolves the full registry closure. The default
/// timeout expires mid-work and the UDS read returns EAGAIN.
const HEAVY_CALL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(300);

/// `call` with a custom read timeout, for the heavy endpoints above.
/// Mirrors `call`'s body handling so POSTs (`round`, `converge`) can use
/// it, not just GETs (`closed-check`).
fn call_timeout(
    method: &str,
    path: &str,
    body: Option<&[u8]>,
    need_auth: bool,
    timeout: std::time::Duration,
) -> Result<(u16, Vec<u8>), Error> {
    let socket = resolve_socket()?;
    let mut headers: Vec<(String, String)> = Vec::new();
    if need_auth {
        let tok = resolve_token()?;
        headers.push(("authorization".into(), format!("Bearer {tok}")));
    }
    if body.is_some() {
        headers.push(("content-type".into(), "application/json".into()));
    }
    let header_refs: Vec<(&str, &str)> = headers
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let resp = uds_http::Client::new(&socket)
        .timeout(timeout)
        .request(method, path, &header_refs, body)?;
    Ok((resp.status, resp.body))
}

fn resolve_socket() -> Result<PathBuf, Error> {
    let args: Vec<String> = std::env::args().collect();
    if let Some(s) = parse_flag(&args, "--socket")? {
        return Ok(PathBuf::from(s));
    }
    if let Ok(s) = std::env::var("DISPATCH_SOCKET") {
        if !s.is_empty() {
            return Ok(PathBuf::from(s));
        }
    }
    Ok(default_socket(|p| p.exists()))
}

static CLIENT_SOCKET: std::sync::LazyLock<PathBuf> =
    std::sync::LazyLock::new(|| deploy_env::Layout::system().client_socket("dispatch-api"));
static DAEMON_SOCKET: std::sync::LazyLock<PathBuf> =
    std::sync::LazyLock::new(|| deploy_env::Layout::system().socket("api"));

/// The group-reachable socket when dispatcher.socket is up, else the
/// daemon's own, which only the dispatch account can connect to.
fn default_socket(exists: impl Fn(&std::path::Path) -> bool) -> PathBuf {
    if exists(&CLIENT_SOCKET) {
        CLIENT_SOCKET.clone()
    } else {
        DAEMON_SOCKET.clone()
    }
}

fn resolve_token() -> Result<String, Error> {
    let args: Vec<String> = std::env::args().collect();
    if let Some(p) = parse_flag(&args, "--token-file")? {
        let raw = std::fs::read_to_string(&p)
            .map_err(|source| Error::TokenFile { path: PathBuf::from(&p), source })?;
        return Ok(raw.trim().to_string());
    }
    if let Some(t) = parse_flag(&args, "--token")? {
        eprintln!(
            "dispatch-cli: warning: --token exposes the bearer token via /proc/<pid>/cmdline, `ps`, and shell history; prefer --token-file PATH or $DISPATCH_TOKEN"
        );
        return Ok(t);
    }
    if let Ok(t) = std::env::var("DISPATCH_TOKEN") {
        if !t.is_empty() {
            return Ok(t);
        }
    }
    Err(Error::NoToken)
}

const BOOLEAN_FLAGS: &[&str] = &["--follow", "--help"];

#[derive(Debug, PartialEq)]
enum Arg<'a> {
    Flag { name: &'a str, value: Option<&'a str> },
    Positional(&'a str),
}

/// Classify argv after the subcommand. A `--flag` takes the next token as
/// its value unless it is boolean or the next token is itself a `--flag`.
fn walk(args: &[String]) -> Vec<Arg<'_>> {
    let mut out = Vec::new();
    let mut it = args.iter().skip(2).map(String::as_str).peekable();
    while let Some(a) = it.next() {
        if !a.starts_with("--") {
            out.push(Arg::Positional(a));
        } else if let Some((name, value)) = a.split_once('=') {
            out.push(Arg::Flag { name, value: Some(value) });
        } else if BOOLEAN_FLAGS.contains(&a) {
            out.push(Arg::Flag { name: a, value: None });
        } else {
            let value = it.next_if(|n| !n.starts_with("--"));
            out.push(Arg::Flag { name: a, value });
        }
    }
    out
}

/// The value of `--flag VALUE` or `--flag=VALUE`; a flag with no value is a usage error.
fn parse_flag(args: &[String], flag: &str) -> Result<Option<String>, Error> {
    for a in walk(args) {
        if let Arg::Flag { name, value } = a {
            if name == flag {
                return value
                    .map(|v| Some(v.to_string()))
                    .ok_or_else(|| Error::Usage(format!("{flag} requires a value")));
            }
        }
    }
    Ok(None)
}

fn has_flag(args: &[String], flag: &str) -> bool {
    walk(args)
        .iter()
        .any(|a| matches!(a, Arg::Flag { name, .. } if *name == flag))
}

/// The `n`th argument after the subcommand that is neither a flag nor a flag's value.
fn positional(args: &[String], n: usize) -> Option<String> {
    walk(args)
        .into_iter()
        .filter_map(|a| match a {
            Arg::Positional(p) => Some(p.to_string()),
            Arg::Flag { .. } => None,
        })
        .nth(n)
}

fn first_positional(args: &[String]) -> Option<String> {
    positional(args, 0)
}

/// Percent-encode one path segment or query value (RFC 3986 unreserved set kept).
fn enc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Turn a non-2xx response into a typed Error by parsing the
/// daemon's `ApiError` body when possible. On parse failure, fall
/// back to a generic `Error::Api` with an empty code and the raw
/// body as the message.
fn check_status(status: u16, body: &[u8]) -> Result<(), Error> {
    if (200..300).contains(&status) {
        return Ok(());
    }
    if let Ok(err) = serde_json::from_slice::<ApiError>(body) {
        return Err(Error::Api {
            status,
            code: err.code,
            message: err.message,
        });
    }
    Err(Error::Api {
        status,
        code: String::new(),
        message: String::from_utf8_lossy(body).to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(rest: &[&str]) -> Vec<String> {
        let mut v = vec!["dispatch-cli".to_string(), "submit".to_string()];
        v.extend(rest.iter().map(|s| s.to_string()));
        v
    }

    #[test]
    fn round_summary_maps_each_outcome_tag() {
        let s = |j: serde_json::Value| round_summary(&j);
        assert!(s(serde_json::json!({"Stage1Incomplete": {"built": 3, "remaining": 2}}))
            .contains("stage1 building: 3 built, 2 remaining"));
        assert!(s(serde_json::json!({"NotClosed": "foo -> libbar"})).contains("not self-hosting"));
        assert!(s(serde_json::json!({"Stage2Incomplete": {"built": 1, "remaining": 4}}))
            .contains("stage2 building: 1 built, 4 remaining"));
        assert!(s(serde_json::json!({"Diverged": {"fail_count": 7, "report": "..."}}))
            .contains("FAILED: 7 target"));
        assert!(s(serde_json::json!({"FixedPoint": {"total": 198, "attestation": "/x.toml"}}))
            .contains("PASSED over 198 targets"));
    }

    #[test]
    fn parse_flag_finds_space_form() {
        let a = argv(&["--registry", "dev"]);
        assert_eq!(parse_flag(&a, "--registry").unwrap().as_deref(), Some("dev"));
    }

    #[test]
    fn parse_flag_finds_equals_form() {
        let a = argv(&["--registry=dev"]);
        assert_eq!(parse_flag(&a, "--registry").unwrap().as_deref(), Some("dev"));
    }

    #[test]
    fn parse_flag_returns_none_when_absent() {
        let a = argv(&["--mode", "release"]);
        assert!(parse_flag(&a, "--registry").unwrap().is_none());
    }

    #[test]
    fn parse_flag_skips_program_and_subcommand() {
        let mut a = vec!["dispatch-cli".to_string(), "--registry".to_string()];
        a.push("oops".to_string());
        // --registry here is the *subcommand*, not a flag we should pick up.
        assert!(parse_flag(&a, "--registry").unwrap().is_none());
    }

    fn argv_log(rest: &[&str]) -> Vec<String> {
        let mut v = vec!["dispatch-cli".to_string(), "log".to_string()];
        v.extend(rest.iter().map(|s| s.to_string()));
        v
    }

    #[test]
    fn first_positional_finds_id_before_flags() {
        let a = argv_log(&["JOB-1", "--follow"]);
        assert_eq!(first_positional(&a).as_deref(), Some("JOB-1"));
    }

    #[test]
    fn first_positional_finds_id_after_boolean_flag() {
        let a = argv_log(&["--follow", "JOB-1"]);
        assert_eq!(first_positional(&a).as_deref(), Some("JOB-1"));
    }

    #[test]
    fn first_positional_finds_id_after_valued_flag_pair() {
        let a = argv_log(&["--after", "42", "JOB-1"]);
        assert_eq!(first_positional(&a).as_deref(), Some("JOB-1"));
    }

    #[test]
    fn first_positional_finds_id_after_equals_form() {
        let a = argv_log(&["--after=42", "JOB-1"]);
        assert_eq!(first_positional(&a).as_deref(), Some("JOB-1"));
    }

    #[test]
    fn first_positional_returns_none_when_only_flags() {
        let a = argv_log(&["--follow"]);
        assert!(first_positional(&a).is_none());
    }

    /// Mirrors how the daemon wire types look; just a parse check so
    /// regressions in autobuilder-api surface here at compile time.
    #[test]
    fn job_submit_request_registry_shape_roundtrips() {
        let req = JobSubmitRequest {
            registry: Some(RegistryName::from("dev")),
            recipe: Some(RecipeName::from("hello")),
            recipe_path: None,
            stage_repo: None,
            closure_store: None,
            mode: BuildMode::Release,
            attestations: Vec::new(),
        };
        let bytes = serde_json::to_vec(&req).unwrap();
        let back: JobSubmitRequest = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(req, back);
    }

    #[test]
    fn parse_mode_defaults_to_release() {
        let a = argv(&[]);
        assert_eq!(parse_mode(&a).unwrap(), BuildMode::Release);
    }

    #[test]
    fn parse_mode_accepts_bootstrap_and_release() {
        assert_eq!(
            parse_mode(&argv(&["--mode", "bootstrap"])).unwrap(),
            BuildMode::Bootstrap
        );
        assert_eq!(
            parse_mode(&argv(&["--mode", "release"])).unwrap(),
            BuildMode::Release
        );
    }

    #[test]
    fn parse_mode_rejects_unknown_value() {
        let err = parse_mode(&argv(&["--mode", "weekend"])).unwrap_err();
        assert!(
            matches!(err, Error::Usage(ref msg) if msg.contains("weekend")),
            "expected usage error, got: {err:?}"
        );
    }

    #[test]
    fn job_submit_request_scratch_shape_roundtrips() {
        let req = JobSubmitRequest {
            registry: None,
            recipe: None,
            recipe_path: Some("/home/me/wherever".into()),
            stage_repo: Some(StageRepoName::from("scratch")),
            closure_store: None,
            mode: BuildMode::Release,
            attestations: Vec::new(),
        };
        let bytes = serde_json::to_vec(&req).unwrap();
        let back: JobSubmitRequest = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(req, back);
    }

    #[test]
    fn has_flag_detects_presence_and_absence() {
        assert!(has_flag(&argv_log(&["JOB-1", "--follow"]), "--follow"));
        assert!(!has_flag(&argv_log(&["JOB-1"]), "--follow"));
        // Skips the program name and subcommand, so a flag-named
        // subcommand is not a match.
        assert!(!has_flag(
            &["dispatch-cli".into(), "--follow".into()],
            "--follow"
        ));
    }

    #[test]
    fn check_status_passes_2xx_and_rejects_others() {
        assert!(check_status(200, b"").is_ok());
        assert!(check_status(299, b"").is_ok());
        let err =
            check_status(404, br#"{"status":404,"code":"not_found","message":"nope"}"#).unwrap_err();
        assert!(matches!(
            err,
            Error::Api { status: 404, ref code, .. } if code == "not_found"
        ));
        // 3xx and 1xx are not success.
        assert!(check_status(301, b"").is_err());
        assert!(check_status(100, b"").is_err());
    }

    #[test]
    fn check_status_falls_back_when_body_is_not_an_api_error() {
        let err = check_status(500, b"plain text boom").unwrap_err();
        assert!(matches!(
            err,
            Error::Api { status: 500, ref code, ref message }
                if code.is_empty() && message == "plain text boom"
        ));
    }

    #[test]
    fn sse_follow_timeout_is_one_year() {
        assert_eq!(SSE_FOLLOW_TIMEOUT.as_secs(), 60 * 60 * 24 * 365);
        assert_eq!(SSE_FOLLOW_TIMEOUT.as_secs(), 31_536_000);
    }

    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex, MutexGuard, OnceLock};

    use uds_http::{HttpResponse, serve_unix};

    type Responder = Arc<dyn Fn(&str, &str) -> (u16, String) + Send + Sync>;

    // DISPATCH_SOCKET / DISPATCH_TOKEN are process-global; serialize every
    // env-touching test through one lock (recovering a poisoned lock so one
    // failing test does not cascade).
    fn env_lock() -> MutexGuard<'static, ()> {
        static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        LOCK.get_or_init(|| Mutex::new(()))
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    fn ok_responder() -> Responder {
        Arc::new(|method: &str, url: &str| {
            let path = url.split('?').next().unwrap_or("");
            match (method, path) {
                ("POST", "/api/v1/jobs") => (200, r#"{"id":"run-xyz"}"#.into()),
                ("GET", "/api/v1/jobs") => (200, "[]".into()),
                ("POST", "/api/v1/converge") => (
                    200,
                    r#"{"dispatched":[],"built":0,"buildable":0,"blocked":0}"#.into(),
                ),
                ("GET", "/api/v1/registries") => (200, r#"{"registries":[]}"#.into()),
                ("GET", "/api/v1/layout") => (200, r#"{"registries":[],"repos":[]}"#.into()),
                ("PATCH", p)
                    if p.starts_with("/api/v1/layout/repos/")
                        || p.starts_with("/api/v1/layout/registries/") =>
                {
                    (200, r#"{"registries":[],"repos":[]}"#.into())
                }
                ("POST", "/api/v1/layout/repos") => (200, r#"{"registries":[],"repos":[]}"#.into()),
                ("POST", "/api/v1/layout/registries") => {
                    (200, r#"{"registries":[],"repos":[]}"#.into())
                }
                ("POST", p) if p.ends_with("/primary") => {
                    (200, r#"{"registries":[],"repos":[]}"#.into())
                }
                ("GET", "/api/v1/layout/audit") => (200, "[]".into()),
                ("POST", "/api/v1/layout/reload-trust") => {
                    (200, r#"{"registries":[],"repos":[]}"#.into())
                }
                ("DELETE", p) if p.starts_with("/api/v1/layout/") => {
                    (200, r#"{"registries":[],"repos":[]}"#.into())
                }
                ("GET", "/api/v1/closed-check") => (
                    200,
                    r#"{"repo":"stage-dev","closed":true,"escape_count":0,"escapes":[]}"#.into(),
                ),
                (_, p) if p.starts_with("/api/v1/jobs/") => {
                    (200, r#"{"id":"job-1","state":"succeeded"}"#.into())
                }
                _ => (404, r#"{"code":"not_found","message":"x"}"#.into()),
            }
        })
    }

    fn with_daemon(responder: Responder, body: impl FnOnce()) -> Vec<String> {
        with_daemon_bodies(responder, body).into_iter().map(|(r, _)| r).collect()
    }

    fn with_daemon_bodies(responder: Responder, body: impl FnOnce()) -> Vec<(String, String)> {
        let _g = env_lock();
        let tmp = tempfile::tempdir().unwrap();
        let socket = tmp.path().join("d.sock");
        let seen: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
        let rec = Arc::clone(&seen);
        let resp = Arc::clone(&responder);
        let handle = serve_unix(&socket, 2, move |req| {
            let method = req.method().as_str().to_string();
            let url = req.url().to_string();
            let mut payload = String::new();
            let _ = std::io::Read::read_to_string(req.as_reader(), &mut payload);
            rec.lock().unwrap().push((format!("{method} {url}"), payload));
            let (status, b) = resp(&method, &url);
            HttpResponse::json(status, b)
        })
        .unwrap();

        unsafe {
            std::env::set_var("DISPATCH_SOCKET", &socket);
            std::env::set_var("DISPATCH_TOKEN", "test-token");
        }
        body();
        unsafe {
            std::env::remove_var("DISPATCH_SOCKET");
            std::env::remove_var("DISPATCH_TOKEN");
        }

        handle.shutdown();
        seen.lock().unwrap().clone()
    }

    fn saw(seen: &[String], needle: &str) -> bool {
        seen.iter().any(|r| r == needle)
    }

    #[test]
    fn rebuild_posts_a_job() {
        let seen = with_daemon(ok_responder(), || {
            rebuild(&argv(&["--registry", "core", "--recipe", "make"])).unwrap();
        });
        assert!(saw(&seen, "POST /api/v1/jobs"), "{seen:?}");
    }

    fn sent_json(seen: &[(String, String)], req: &str) -> serde_json::Value {
        let (_, body) = seen.iter().find(|(r, _)| r == req).unwrap_or_else(|| panic!("{req} not in {seen:?}"));
        serde_json::from_str(body).unwrap()
    }

    #[test]
    fn submit_recipe_path_sends_an_absolute_path_and_the_stage_repo() {
        let seen = with_daemon_bodies(ok_responder(), || {
            submit(&argv(&["--recipe-path", "rel/dir", "--stage-repo", "scratch"])).unwrap();
        });
        let v = sent_json(&seen, "POST /api/v1/jobs");
        let want = std::env::current_dir().unwrap().join("rel/dir");
        assert_eq!(v["recipe_path"], want.display().to_string());
        assert_eq!(v["stage_repo"], "scratch");
        assert!(v.get("registry").is_none_or(|r| r.is_null()), "{v}");
        assert!(v.get("recipe").is_none_or(|r| r.is_null()), "{v}");
    }

    #[test]
    fn submit_recipe_path_keeps_an_absolute_path() {
        let seen = with_daemon_bodies(ok_responder(), || {
            submit(&argv(&["--recipe-path", "/abs/dir", "--stage-repo", "scratch"])).unwrap();
        });
        assert_eq!(sent_json(&seen, "POST /api/v1/jobs")["recipe_path"], "/abs/dir");
    }

    #[test]
    fn layout_add_repo_sends_every_optional_flag_under_its_wire_key() {
        let seen = with_daemon_bodies(ok_responder(), || {
            layout(&argv(&[
                "add-repo", "R", "--root", "/r", "--trust-root", "/t.json", "--realizes", "reg",
                "--floor", "F", "--kind", "seed", "--url", "http://u", "--primary",
            ]))
            .unwrap();
        });
        assert_eq!(
            sent_json(&seen, "POST /api/v1/layout/repos"),
            serde_json::json!({
                "name": "R", "root": "/r", "trust_root_path": "/t.json", "realizes": "reg",
                "buildroot_repo": "F", "kind": "seed", "url": "http://u", "primary": true,
            })
        );
    }

    #[test]
    fn layout_add_repo_omits_absent_optional_flags() {
        let seen = with_daemon_bodies(ok_responder(), || {
            layout(&argv(&["add-repo", "R", "--root", "/r", "--trust-root", "/t.json"])).unwrap();
        });
        assert_eq!(
            sent_json(&seen, "POST /api/v1/layout/repos"),
            serde_json::json!({"name": "R", "root": "/r", "trust_root_path": "/t.json"})
        );
    }

    #[test]
    fn layout_set_repo_sends_every_flag_under_its_wire_key() {
        let seen = with_daemon_bodies(ok_responder(), || {
            layout(&argv(&[
                "set-repo", "B", "--realizes", "reg", "--floor", "F", "--kind", "native",
                "--primary", "false", "--watch-upstream", "yes", "--watch-cve", "no", "--watch-bump", "on",
            ]))
            .unwrap();
        });
        assert_eq!(
            sent_json(&seen, "PATCH /api/v1/layout/repos/B"),
            serde_json::json!({
                "realizes": "reg", "buildroot_repo": "F", "kind": "native", "primary": false,
                "watch_upstream": true, "watch_cve": false, "watch_bump": true,
            })
        );
    }

    #[test]
    fn layout_set_repo_rejects_a_non_bool_primary() {
        assert!(matches!(
            layout(&argv(&["set-repo", "B", "--primary", "yes"])),
            Err(Error::Usage(ref m)) if m.contains("true or false")
        ));
    }

    #[test]
    fn layout_set_registry_clears_consumes_and_sets_mode() {
        let seen = with_daemon_bodies(ok_responder(), || {
            layout(&argv(&["set-registry", "c", "--consumes", "", "--mode", "bootstrap"])).unwrap();
        });
        assert_eq!(
            sent_json(&seen, "PATCH /api/v1/layout/registries/c"),
            serde_json::json!({"consumes": [], "default_mode": "bootstrap"})
        );
    }

    #[test]
    fn layout_add_registry_trims_consumes_and_keeps_empty_entries() {
        let seen = with_daemon_bodies(ok_responder(), || {
            layout(&argv(&[
                "add-registry", "x", "--git-url", "g", "--local-path", "/l", "--consumes", " a , b,",
                "--mode", "release",
            ]))
            .unwrap();
        });
        assert_eq!(
            sent_json(&seen, "POST /api/v1/layout/registries"),
            serde_json::json!({
                "name": "x", "git_url": "g", "local_path": "/l", "consumes": ["a", "b", ""],
                "default_mode": "release",
            })
        );
    }

    #[test]
    fn layout_set_primary_sends_the_repo() {
        let seen = with_daemon_bodies(ok_responder(), || {
            layout(&argv(&["set-primary", "reg", "R"])).unwrap();
        });
        assert_eq!(
            sent_json(&seen, "POST /api/v1/layout/registries/reg/primary"),
            serde_json::json!({"repo": "R"})
        );
    }

    #[test]
    fn converge_and_round_send_their_registry_and_defaults() {
        let round_ok: Responder = Arc::new(|method: &str, url: &str| match (method, url) {
            ("POST", "/api/v1/round") => (200, r#"{"FixedPoint":{"total":1}}"#.into()),
            _ => ok_responder()(method, url),
        });
        let seen = with_daemon_bodies(round_ok, || {
            converge(&argv(&[])).unwrap();
            round(&argv(&[])).unwrap();
        });
        assert_eq!(sent_json(&seen, "POST /api/v1/converge"), serde_json::json!({"registry": null}));
        assert_eq!(
            sent_json(&seen, "POST /api/v1/round"),
            serde_json::json!({
                "registry": "bootstrap", "stage1": "bootstrap-stage1", "stage2": "bootstrap-stage2",
            })
        );
    }

    #[test]
    fn converge_posts_to_converge_endpoint() {
        let seen = with_daemon(ok_responder(), || {
            converge(&argv(&[])).unwrap();
        });
        assert!(saw(&seen, "POST /api/v1/converge"), "{seen:?}");
    }

    #[test]
    fn runs_lists_jobs() {
        let seen = with_daemon(ok_responder(), || {
            runs(&argv(&[])).unwrap();
        });
        assert!(saw(&seen, "GET /api/v1/jobs"), "{seen:?}");
    }

    #[test]
    fn job_gets_the_job_by_id() {
        let seen = with_daemon(ok_responder(), || {
            job(&argv(&["job-42"])).unwrap();
        });
        assert!(saw(&seen, "GET /api/v1/jobs/job-42"), "{seen:?}");
    }

    #[test]
    fn closed_check_requires_registry_flag() {
        assert!(matches!(closed_check(&argv(&[])), Err(Error::Usage(_))));
    }

    #[test]
    fn closed_check_builds_registry_and_repo_query() {
        let seen = with_daemon(ok_responder(), || {
            closed_check(&argv(&["--registry", "dev", "--repo", "stage-dev"])).unwrap();
        });
        assert!(
            seen.iter().any(|r| r.contains("GET /api/v1/closed-check?")
                && r.contains("registry=dev")
                && r.contains("repo=stage-dev")),
            "{seen:?}"
        );
    }

    #[test]
    fn closed_check_omits_repo_when_absent() {
        let seen = with_daemon(ok_responder(), || {
            closed_check(&argv(&["--registry", "dev"])).unwrap();
        });
        assert!(
            seen.iter()
                .any(|r| r.contains("/api/v1/closed-check?registry=dev") && !r.contains("repo=")),
            "{seen:?}"
        );
    }

    #[test]
    fn registries_gets_the_registries_endpoint() {
        let seen = with_daemon(ok_responder(), || {
            registries(&argv(&[])).unwrap();
        });
        assert!(saw(&seen, "GET /api/v1/registries"), "{seen:?}");
    }

    #[test]
    fn layout_show_gets_the_layout_endpoint() {
        // argv prefixes ["dispatch-cli","submit"], so index 2 is the
        // subcommand; bare `layout` defaults to `show`.
        let seen = with_daemon(ok_responder(), || {
            layout(&argv(&[])).unwrap();
        });
        assert!(saw(&seen, "GET /api/v1/layout"), "{seen:?}");
        let seen = with_daemon(ok_responder(), || {
            layout(&argv(&["export"])).unwrap();
        });
        assert!(saw(&seen, "GET /api/v1/layout"), "{seen:?}");
    }

    #[test]
    fn layout_rejects_unknown_subcommand() {
        assert!(matches!(
            layout(&argv(&["bogus"])),
            Err(Error::Usage(_))
        ));
    }

    #[test]
    fn layout_set_repo_watch_flag_rejects_a_bad_value() {
        assert!(matches!(
            layout(&argv(&["set-repo", "Base", "--watch-bump", "maybe"])),
            Err(Error::Usage(_))
        ));
    }

    #[test]
    fn layout_set_repo_accepts_watch_flags() {
        let seen = with_daemon(ok_responder(), || {
            layout(&argv(&["set-repo", "Base", "--watch-bump", "off", "--watch-cve", "on"])).unwrap();
        });
        assert!(
            seen.iter().any(|r| r.contains("PATCH /api/v1/layout/repos/Base")),
            "{seen:?}"
        );
    }

    #[test]
    fn layout_set_repo_patches_the_repo_endpoint() {
        let seen = with_daemon(ok_responder(), || {
            layout(&argv(&["set-repo", "Base", "--floor", "Buildroot-2.1", "--primary", "true"]))
                .unwrap();
        });
        assert!(
            seen.iter().any(|r| r.contains("PATCH /api/v1/layout/repos/Base")),
            "{seen:?}"
        );
    }

    #[test]
    fn layout_set_repo_requires_a_name_and_at_least_one_flag() {
        assert!(matches!(layout(&argv(&["set-repo"])), Err(Error::Usage(_))));
        assert!(matches!(
            layout(&argv(&["set-repo", "--floor", "X"])),
            Err(Error::Usage(_))
        ));
        assert!(matches!(layout(&argv(&["set-repo", "Base"])), Err(Error::Usage(_))));
    }

    #[test]
    fn layout_set_registry_patches_the_registry_endpoint() {
        let seen = with_daemon(ok_responder(), || {
            layout(&argv(&["set-registry", "common", "--consumes", "base,extras"])).unwrap();
        });
        assert!(
            seen.iter().any(|r| r.contains("PATCH /api/v1/layout/registries/common")),
            "{seen:?}"
        );
    }

    #[test]
    fn layout_set_registry_requires_a_name_and_at_least_one_flag() {
        assert!(matches!(layout(&argv(&["set-registry"])), Err(Error::Usage(_))));
        assert!(matches!(layout(&argv(&["set-registry", "common"])), Err(Error::Usage(_))));
    }

    #[test]
    fn layout_add_repo_posts_to_the_repos_endpoint() {
        let seen = with_daemon(ok_responder(), || {
            layout(&argv(&[
                "add-repo",
                "Buildroot-2.6",
                "--root",
                "/data/repo/Buildroot-2.6",
                "--trust-root",
                "/t/Buildroot-2.6.root.json",
                "--realizes",
                "buildroot",
            ]))
            .unwrap();
        });
        assert!(seen.iter().any(|r| r.contains("POST /api/v1/layout/repos")), "{seen:?}");
    }

    #[test]
    fn layout_add_repo_requires_root_and_trust_root() {
        assert!(matches!(layout(&argv(&["add-repo", "X"])), Err(Error::Usage(_))));
        assert!(matches!(
            layout(&argv(&["add-repo", "X", "--root", "/r"])),
            Err(Error::Usage(_))
        ));
    }

    #[test]
    fn layout_add_registry_posts_to_the_registries_endpoint() {
        let seen = with_daemon(ok_responder(), || {
            layout(&argv(&[
                "add-registry",
                "extras",
                "--git-url",
                "file:///r/extras",
                "--local-path",
                "/data/recipes/extras",
                "--consumes",
                "base,common",
            ]))
            .unwrap();
        });
        assert!(seen.iter().any(|r| r.contains("POST /api/v1/layout/registries")), "{seen:?}");
    }

    #[test]
    fn layout_add_registry_requires_git_url_and_local_path() {
        assert!(matches!(layout(&argv(&["add-registry", "x"])), Err(Error::Usage(_))));
        assert!(matches!(
            layout(&argv(&["add-registry", "x", "--git-url", "u"])),
            Err(Error::Usage(_))
        ));
    }

    #[test]
    fn layout_set_primary_posts_to_the_primary_endpoint() {
        let seen = with_daemon(ok_responder(), || {
            layout(&argv(&["set-primary", "buildroot", "Buildroot-2.6"])).unwrap();
        });
        assert!(
            seen.iter().any(|r| r.contains("POST /api/v1/layout/registries/buildroot/primary")),
            "{seen:?}"
        );
    }

    #[test]
    fn layout_set_primary_requires_registry_and_repo() {
        assert!(matches!(layout(&argv(&["set-primary"])), Err(Error::Usage(_))));
        assert!(matches!(
            layout(&argv(&["set-primary", "buildroot"])),
            Err(Error::Usage(_))
        ));
    }

    #[test]
    fn layout_rm_repo_and_rm_registry_hit_delete_endpoints() {
        let seen = with_daemon(ok_responder(), || {
            layout(&argv(&["rm-repo", "Buildroot-2.6"])).unwrap();
            layout(&argv(&["rm-registry", "extras"])).unwrap();
        });
        assert!(seen.iter().any(|r| r.contains("DELETE /api/v1/layout/repos/Buildroot-2.6")), "{seen:?}");
        assert!(seen.iter().any(|r| r.contains("DELETE /api/v1/layout/registries/extras")), "{seen:?}");
    }

    #[test]
    fn layout_rm_requires_a_name() {
        assert!(matches!(layout(&argv(&["rm-repo"])), Err(Error::Usage(_))));
        assert!(matches!(layout(&argv(&["rm-registry"])), Err(Error::Usage(_))));
    }

    #[test]
    fn layout_reload_trust_posts_to_the_reload_endpoint() {
        let seen = with_daemon(ok_responder(), || {
            layout(&argv(&["reload-trust"])).unwrap();
        });
        assert!(saw(&seen, "POST /api/v1/layout/reload-trust"), "{seen:?}");
    }

    #[test]
    fn layout_reload_trust_surfaces_the_conflict_without_a_key_dir() {
        let conflict: Responder = Arc::new(|_: &str, _: &str| {
            (409, r#"{"status":409,"code":"conflict","message":"no `trust_key_dir` is configured"}"#.into())
        });
        let mut err = None;
        with_daemon(conflict, || {
            err = Some(layout(&argv(&["reload-trust"])).unwrap_err());
        });
        let err = err.unwrap();
        assert!(matches!(err, Error::Api { status: 409, .. }), "{err:?}");
        assert!(err.to_string().contains("no `trust_key_dir` is configured"), "{err}");
    }

    #[test]
    fn layout_audit_gets_the_layout_audit_endpoint() {
        let seen = with_daemon(ok_responder(), || {
            layout(&argv(&["audit"])).unwrap();
        });
        assert!(seen.iter().any(|r| r.contains("GET /api/v1/layout/audit")), "{seen:?}");
    }

    #[test]
    fn jobs_appends_query_string_built_from_flags() {
        // Kills both the `jobs` body (no request) and the `if !query.is_empty()`
        // guard (which, deleted, drops the query and hits the bare path).
        let seen = with_daemon(ok_responder(), || {
            jobs(&argv(&["--run", "R7", "--state", "failed"])).unwrap();
        });
        assert!(
            seen.iter().any(|r| r.contains("/api/v1/jobs?")
                && r.contains("run_id=R7")
                && r.contains("state=failed")),
            "{seen:?}"
        );
    }

    #[test]
    fn jobs_without_flags_hits_the_bare_path() {
        let seen = with_daemon(ok_responder(), || {
            jobs(&argv(&[])).unwrap();
        });
        assert!(saw(&seen, "GET /api/v1/jobs"), "{seen:?}");
    }

    #[test]
    fn log_streams_the_log_endpoint() {
        let seen = with_daemon(ok_responder(), || {
            log(&argv(&["job-9"])).unwrap();
        });
        assert!(saw(&seen, "GET /api/v1/jobs/job-9/log"), "{seen:?}");
    }

    #[test]
    fn events_appends_query_and_streams_events_endpoint() {
        // Kills the `events` body and the `if !query.is_empty()` guard.
        let seen = with_daemon(ok_responder(), || {
            events(&argv(&["job-3", "--after", "C5", "--limit", "9"])).unwrap();
        });
        assert!(
            seen.iter().any(|r| r.contains("/api/v1/jobs/job-3/events?")
                && r.contains("after=C5")
                && r.contains("limit=9")),
            "{seen:?}"
        );
    }

    #[test]
    fn stream_sse_surfaces_structured_error_on_non_2xx() {
        // SSE returns non-2xx -> stream_sse re-fetches buffered to recover the
        // daemon's structured code/message. The `!(200..300).contains(..)`
        // guard, forced false or with the `!` deleted, would drop the body and
        // surface an empty code; assert the real code survives.
        let always_404: Responder = Arc::new(|_: &str, _: &str| {
            (404, r#"{"status":404,"code":"upstream_fail","message":"boom"}"#.into())
        });
        let mut err = None;
        with_daemon(always_404, || {
            err = Some(stream_sse("/api/v1/jobs/J/log", false, |_| {}).unwrap_err());
        });
        match err.unwrap() {
            Error::Api { code, .. } => assert_eq!(code, "upstream_fail"),
            other => panic!("expected Error::Api with structured code, got {other:?}"),
        }
    }

    #[test]
    fn stream_sse_keeps_status_error_when_refetch_is_2xx() {
        // SSE 404 then a 2xx buffered re-fetch. Real code takes the `_ =>` arm
        // (guard false) and returns Err; the guard-forced-true / `!`-deleted
        // mutants would run check_status on the 2xx body and return Ok.
        let n = Arc::new(AtomicUsize::new(0));
        let flapping: Responder = Arc::new(move |_: &str, _: &str| {
            if n.fetch_add(1, Ordering::Relaxed) == 0 {
                (404, r#"{"code":"x","message":"y"}"#.into())
            } else {
                (200, "{}".into())
            }
        });
        let mut res = None;
        with_daemon(flapping, || {
            res = Some(stream_sse("/api/v1/jobs/J/log", false, |_| {}));
        });
        assert!(
            res.unwrap().is_err(),
            "a 2xx buffered re-fetch must not mask the SSE status error"
        );
    }

    #[test]
    fn round_summary_marks_unrecognized_shapes() {
        assert_eq!(round_summary(&serde_json::json!("FixedPoint")), "unrecognized outcome");
        assert_eq!(round_summary(&serde_json::json!({})), "unrecognized outcome");
        assert_eq!(round_summary(&serde_json::json!({"Weird": {}})), "unrecognized outcome 'Weird'");
        assert_eq!(round_summary(&serde_json::json!({"FixedPoint": {}})), "fixed-point PASSED over 0 targets");
    }

    #[test]
    fn closed_check_line_reports_escapes_and_missing_fields() {
        let v = serde_json::json!({"repo": "s", "closed": false, "escape_count": 3});
        assert_eq!(closed_check_line("r", &v), "closed-check: r NOT closed against s: 3 escape(s)");
        let v = serde_json::json!({"repo": "s", "closed": true});
        assert_eq!(closed_check_line("r", &v), "closed-check: r is CLOSED against s (self-hosting)");
        assert_eq!(
            closed_check_line("r", &serde_json::json!({})),
            "closed-check: r NOT closed against ?: 0 escape(s)"
        );
    }

    #[test]
    fn render_event_pretty_prints_json_and_passes_other_text_through() {
        assert_eq!(render_event(r#"{"a":1}"#), "{\n  \"a\": 1\n}");
        assert_eq!(render_event("not json {"), "not json {");
    }

    #[test]
    fn runs_dedupes_run_ids_and_tolerates_non_array_bodies() {
        let jobs_body = |body: &'static str| -> Responder { Arc::new(move |_: &str, _: &str| (200, body.into())) };
        with_daemon(jobs_body(r#"[{"run_id":"r1"},{"run_id":"r1"},{"id":"no-run"}]"#), || {
            runs(&argv(&[])).unwrap();
        });
        with_daemon(jobs_body(r#"{"not":"an array"}"#), || {
            runs(&argv(&[])).unwrap();
            jobs(&argv(&[])).unwrap();
        });
        with_daemon(jobs_body(r#"[{"id":"j","recipe":"r","state":"s"}]"#), || {
            jobs(&argv(&[])).unwrap();
        });
    }

    #[test]
    fn log_follow_asks_for_the_live_stream() {
        let seen = with_daemon(ok_responder(), || {
            log(&argv(&["job-9", "--follow"])).unwrap();
        });
        assert!(saw(&seen, "GET /api/v1/jobs/job-9/log?live=true"), "{seen:?}");
    }

    #[test]
    fn job_line_renders_id_recipe_state_and_marks_missing_fields() {
        let j = serde_json::json!({"id": "j1", "state": "running", "recipe": "make"});
        assert_eq!(job_line(&j), format!("j1  {:<24} running", "make"));

        let bare = serde_json::json!({});
        assert_eq!(job_line(&bare), format!("?  {:<24} ?", "?"));
    }

    #[test]
    fn resolve_socket_reads_dispatch_socket_env() {
        let _g = env_lock();
        unsafe { std::env::set_var("DISPATCH_SOCKET", "/run/d.sock") };
        let got = resolve_socket();
        unsafe { std::env::remove_var("DISPATCH_SOCKET") };
        assert_eq!(got.unwrap(), PathBuf::from("/run/d.sock"));
    }

    #[test]
    fn resolve_socket_ignores_empty_env() {
        let _g = env_lock();
        unsafe { std::env::set_var("DISPATCH_SOCKET", "") };
        let got = resolve_socket();
        unsafe { std::env::remove_var("DISPATCH_SOCKET") };
        assert_eq!(got.unwrap(), default_socket(|p| p.exists()));
    }

    #[test]
    fn default_socket_prefers_the_client_socket() {
        assert_eq!(
            default_socket(|_| true),
            PathBuf::from("/run/dispatch-api/dispatch-api.sock")
        );
        assert_eq!(default_socket(|_| false), PathBuf::from("/run/dispatcher/api.sock"));
    }

    #[test]
    fn help_anywhere_in_argv_wins() {
        let a = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert!(wants_help(&a(&["dispatch-cli", "--help"])));
        assert!(wants_help(&a(&["dispatch-cli", "cancel", "-h"])));
        assert!(wants_help(&a(&["dispatch-cli", "help"])));
        assert!(!wants_help(&a(&["dispatch-cli", "jobs"])));
    }

    #[test]
    fn help_is_not_taken_from_a_flag_value() {
        let a = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert!(!wants_help(&a(&["dispatch-cli", "submit", "--registry", "r", "--recipe", "help"])));
        assert!(!wants_help(&a(&["dispatch-cli", "submit", "--token-file", "-h"])));
        assert!(!wants_help(&a(&["dispatch-cli", "cancel", "help"])));
        assert!(wants_help(&a(&["dispatch-cli", "submit", "--recipe", "--help"])));
        assert!(wants_help(&a(&["dispatch-cli", "log", "--follow", "--help"])));
    }

    #[test]
    fn parse_flag_refuses_a_following_flag_as_its_value() {
        let err = submit(&argv(&["--registry", "--recipe", "foo"])).unwrap_err();
        assert!(matches!(err, Error::Usage(ref m) if m.contains("--registry requires a value")), "{err:?}");
    }

    #[test]
    fn parse_flag_refuses_a_trailing_flag_with_no_value() {
        let err = layout(&argv(&["set-repo", "X", "--floor"])).unwrap_err();
        assert!(matches!(err, Error::Usage(ref m) if m.contains("--floor requires a value")), "{err:?}");
        let err = layout(&argv(&["set-repo", "X", "--primary", "--floor", "F"])).unwrap_err();
        assert!(matches!(err, Error::Usage(ref m) if m.contains("--primary requires a value")), "{err:?}");
    }

    #[test]
    fn parse_flag_keeps_an_empty_value() {
        assert_eq!(parse_flag(&argv(&["--consumes", ""]), "--consumes").unwrap().as_deref(), Some(""));
        assert_eq!(parse_flag(&argv(&["--consumes="]), "--consumes").unwrap().as_deref(), Some(""));
    }

    #[test]
    fn primary_is_only_a_flag_in_flag_position() {
        assert!(has_flag(&argv(&["X", "--root", "R", "--primary"]), "--primary"));
        assert!(!has_flag(&argv(&["X", "--url=--primary"]), "--primary"));
    }

    #[test]
    fn layout_subcommand_and_name_skip_leading_flags() {
        let a = argv(&["--socket", "/s", "set-repo", "--token-file", "/t", "Base"]);
        assert_eq!(positional(&a, 0).as_deref(), Some("set-repo"));
        assert_eq!(positional(&a, 1).as_deref(), Some("Base"));
        assert_eq!(positional(&argv(&["--socket", "/s"]), 0), None);
    }

    fn argv_token() -> impl proptest::strategy::Strategy<Value = String> {
        proptest::prop_oneof![
            proptest::sample::select(vec!["--follow", "--help", "-h", "help", "--registry", "--primary", ""])
                .prop_map(String::from),
            "--[a-z]{0,4}(=[a-z-]{0,4})?",
            "[a-z-]{0,6}",
            proptest::string::string_regex(".{0,6}").unwrap(),
        ]
    }

    use proptest::strategy::Strategy as _;

    proptest::proptest! {
        #[test]
        fn argv_walk_accounts_for_every_token(rest in proptest::collection::vec(argv_token(), 0..10)) {
            let mut a = vec!["dispatch-cli".to_string(), "submit".to_string()];
            a.extend(rest);
            let toks = &a[2..];
            let mut i = 0;
            for w in walk(&a) {
                match w {
                    Arg::Positional(p) => {
                        proptest::prop_assert!(!p.starts_with("--"));
                        proptest::prop_assert_eq!(toks[i].as_str(), p);
                        i += 1;
                    }
                    Arg::Flag { name, value: None } => {
                        proptest::prop_assert_eq!(toks[i].as_str(), name);
                        i += 1;
                    }
                    Arg::Flag { name, value: Some(v) } => {
                        if toks[i] == format!("{name}={v}") {
                            i += 1;
                        } else {
                            proptest::prop_assert_eq!(toks[i].as_str(), name);
                            proptest::prop_assert_eq!(toks[i + 1].as_str(), v);
                            proptest::prop_assert!(!v.starts_with("--"));
                            i += 2;
                        }
                    }
                }
            }
            proptest::prop_assert_eq!(i, toks.len());
            let _ = wants_help(&a);
            let _ = parse_flag(&a, "--registry");
            let _ = first_positional(&a);
        }
    }

    #[test]
    fn enc_keeps_unreserved_and_escapes_the_rest() {
        assert_eq!(enc("Base-2.6_x~"), "Base-2.6_x~");
        assert_eq!(enc("a/../b?c&d#e f\r\n"), "a%2F..%2Fb%3Fc%26d%23e%20f%0D%0A");
        assert_eq!(enc("\u{e9}"), "%C3%A9");
    }

    #[test]
    fn names_with_reserved_characters_stay_in_their_segment() {
        let seen = with_daemon(ok_responder(), || {
            layout(&argv(&["rm-repo", "a/../registries/b"])).unwrap();
            jobs(&argv(&["--state", "x&run_id=y"])).unwrap();
            let _ = closed_check(&argv(&["--registry", "r#1", "--repo", "s p"]));
        });
        assert!(saw(&seen, "DELETE /api/v1/layout/repos/a%2F..%2Fregistries%2Fb"), "{seen:?}");
        assert!(saw(&seen, "GET /api/v1/jobs?state=x%26run_id%3Dy"), "{seen:?}");
        assert!(saw(&seen, "GET /api/v1/closed-check?registry=r%231&repo=s%20p"), "{seen:?}");
    }

    #[test]
    fn resolve_token_reads_dispatch_token_env() {
        let _g = env_lock();
        unsafe { std::env::set_var("DISPATCH_TOKEN", "abc123") };
        let got = resolve_token();
        unsafe { std::env::remove_var("DISPATCH_TOKEN") };
        assert_eq!(got.unwrap(), "abc123");
    }

    #[test]
    fn resolve_token_rejects_empty_env() {
        let _g = env_lock();
        unsafe { std::env::set_var("DISPATCH_TOKEN", "") };
        let got = resolve_token();
        unsafe { std::env::remove_var("DISPATCH_TOKEN") };
        assert!(matches!(got, Err(Error::NoToken)), "{got:?}");
    }
}
