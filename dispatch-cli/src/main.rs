//! `dispatch-cli` -- thin client over the dispatch daemon's HTTP API.
//!
//! Talks to a UDS path resolved from (in order) `--socket PATH`,
//! `$DISPATCH_SOCKET`, or errors out. Auth tokens (PASETO v4 public)
//! come from `--token TOKEN`, `$DISPATCH_TOKEN`, or are omitted for
//! endpoints that don't require auth.
//!
//! v0 subcommands:
//!
//! - `submit --registry NAME [--recipe NAME] [--mode release|bootstrap]`
//! - `runs`
//! - `jobs [--run RUN_ID] [--state STATE]`
//! - `job ID`
//! - `log JOB_ID [--follow]`
//! - `events JOB_ID [--follow] [--after CURSOR] [--limit N]`
//! - `registries`
//! - `version`
//!
//! `log` and `events` consume the daemon's SSE streams over chunked
//! transfer encoding. Without `--follow`, an idle read timeout
//! converts "the daemon has nothing more to say right now" into a
//! graceful exit (this is how snapshot-only behaviour falls out of
//! the always-live-tailing /events endpoint).

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use autobuilder_api::{API_VERSION, ApiError, BuildMode, JobSubmitRequest, RecipeName, RegistryName};

mod error;
mod http;
mod sse;

use error::Error;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let exe = args
        .first()
        .map(String::as_str)
        .unwrap_or("dispatch-cli")
        .to_string();
    let cmd = args.get(1).map(String::as_str).unwrap_or("");

    let result = match cmd {
        "version" | "-V" | "--version" => print_version(),
        "submit" => submit(&args),
        "runs" => runs(&args),
        "jobs" => jobs(&args),
        "job" => job(&args),
        "log" => log(&args),
        "events" => events(&args),
        "registries" => registries(&args),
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

fn usage(exe: &str) -> String {
    format!(
        "usage: {exe} <submit|runs|jobs|job|log|events|registries|version> [args]\n\
         see `{exe} <cmd> --help` (planned) for per-command options"
    )
}

fn print_version() -> Result<(), Error> {
    println!("dispatch-cli {} (wire api v{})", env!("CARGO_PKG_VERSION"), API_VERSION);
    Ok(())
}

// --- subcommand bodies ---------------------------------------------

fn submit(args: &[String]) -> Result<(), Error> {
    let registry = parse_flag(args, "--registry").ok_or_else(|| {
        Error::Usage("submit requires --registry NAME".into())
    })?;
    let recipe = parse_flag(args, "--recipe");
    let mode_str = parse_flag(args, "--mode").unwrap_or_else(|| "release".into());
    let mode = match mode_str.as_str() {
        "release" => BuildMode::Release,
        "bootstrap" => BuildMode::Bootstrap,
        other => {
            return Err(Error::Usage(format!(
                "--mode must be 'release' or 'bootstrap', got '{other}'"
            )));
        }
    };

    let req = JobSubmitRequest {
        registry: RegistryName::from(registry.as_str()),
        recipe: recipe.map(|r| RecipeName::from(r.as_str())),
        mode,
    };
    let body = serde_json::to_vec(&req)?;
    let (status, resp) = call("POST", "/api/v1/jobs", Some(&body), true)?;
    check_status(status, &resp)?;
    // Response is a Run JSON. Pretty-print id + state for humans.
    let v: serde_json::Value = serde_json::from_slice(&resp)?;
    let id = v.get("id").and_then(|s| s.as_str()).unwrap_or("?");
    println!("dispatched: run_id={id}");
    println!("{}", serde_json::to_string_pretty(&v)?);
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
    if let Some(run) = parse_flag(args, "--run") {
        query.push(format!("run={run}"));
    }
    if let Some(state) = parse_flag(args, "--state") {
        query.push(format!("state={state}"));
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
                let id = j.get("id").and_then(|x| x.as_str()).unwrap_or("?");
                let state = j.get("state").and_then(|x| x.as_str()).unwrap_or("?");
                let recipe = j.get("recipe").and_then(|x| x.as_str()).unwrap_or("?");
                let layer = j.get("layer").and_then(|x| x.as_i64()).unwrap_or(-1);
                println!("{id}  L{layer:<2} {recipe:<24} {state}");
            }
        }
    } else {
        println!("{}", serde_json::to_string_pretty(&v)?);
    }
    Ok(())
}

fn job(args: &[String]) -> Result<(), Error> {
    let id = args.get(2).ok_or_else(|| Error::Usage("job requires JOB_ID".into()))?;
    let (status, resp) = call("GET", &format!("/api/v1/jobs/{id}"), None, true)?;
    check_status(status, &resp)?;
    let v: serde_json::Value = serde_json::from_slice(&resp)?;
    println!("{}", serde_json::to_string_pretty(&v)?);
    Ok(())
}

/// Idle read timeout for non-`--follow` SSE consumers. Long enough
/// to outlast a slow replay; short enough that "the daemon has
/// nothing else to say" doesn't keep the user waiting.
const SSE_IDLE_TIMEOUT: Duration = Duration::from_secs(2);

fn log(args: &[String]) -> Result<(), Error> {
    let id = args
        .get(2)
        .ok_or_else(|| Error::Usage("log requires JOB_ID".into()))?
        .clone();
    let follow = has_flag(args, "--follow");
    let mut path = format!("/api/v1/jobs/{id}/log");
    if follow {
        path.push_str("?live=true");
    }
    let (status, resp) = call_streaming(
        "GET",
        &path,
        None,
        true,
        if follow { None } else { Some(SSE_IDLE_TIMEOUT) },
    )?;
    check_status(status, &resp)?;
    // Each SSE event's data is one log line (no trailing newline).
    for ev in sse::parse(&resp) {
        println!("{ev}");
    }
    Ok(())
}

fn events(args: &[String]) -> Result<(), Error> {
    let id = args
        .get(2)
        .ok_or_else(|| Error::Usage("events requires JOB_ID".into()))?
        .clone();
    let follow = has_flag(args, "--follow");
    let after = parse_flag(args, "--after");
    let limit = parse_flag(args, "--limit");

    let mut query = Vec::new();
    if let Some(c) = after {
        query.push(format!("after={c}"));
    }
    if let Some(n) = limit {
        query.push(format!("limit={n}"));
    }
    let mut path = format!("/api/v1/jobs/{id}/events");
    if !query.is_empty() {
        path.push('?');
        path.push_str(&query.join("&"));
    }
    let (status, resp) = call_streaming(
        "GET",
        &path,
        None,
        true,
        if follow { None } else { Some(SSE_IDLE_TIMEOUT) },
    )?;
    check_status(status, &resp)?;
    for ev in sse::parse(&resp) {
        // Each event is a JSON-encoded JobEvent. Pretty-print so
        // operators can read state transitions at a glance.
        match serde_json::from_str::<serde_json::Value>(&ev) {
            Ok(v) => println!("{}", serde_json::to_string_pretty(&v)?),
            Err(_) => println!("{ev}"),
        }
    }
    Ok(())
}

fn registries(_args: &[String]) -> Result<(), Error> {
    let (status, resp) = call("GET", "/api/v1/registries", None, true)?;
    check_status(status, &resp)?;
    let v: serde_json::Value = serde_json::from_slice(&resp)?;
    println!("{}", serde_json::to_string_pretty(&v)?);
    Ok(())
}

// --- transport / auth ----------------------------------------------

fn call(
    method: &str,
    path: &str,
    body: Option<&[u8]>,
    need_auth: bool,
) -> Result<(u16, Vec<u8>), Error> {
    call_streaming(method, path, body, need_auth, None)
}

fn call_streaming(
    method: &str,
    path: &str,
    body: Option<&[u8]>,
    need_auth: bool,
    read_timeout: Option<Duration>,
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
    let header_refs: Vec<(&str, &str)> =
        headers.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    http::request_with_timeout(&socket, method, path, &header_refs, body, read_timeout)
}

fn resolve_socket() -> Result<PathBuf, Error> {
    // CLI flag takes precedence over env.
    let args: Vec<String> = std::env::args().collect();
    if let Some(s) = parse_flag(&args, "--socket") {
        return Ok(PathBuf::from(s));
    }
    if let Ok(s) = std::env::var("DISPATCH_SOCKET") {
        if !s.is_empty() {
            return Ok(PathBuf::from(s));
        }
    }
    Err(Error::NoSocket)
}

fn resolve_token() -> Result<String, Error> {
    let args: Vec<String> = std::env::args().collect();
    if let Some(t) = parse_flag(&args, "--token") {
        return Ok(t);
    }
    if let Ok(t) = std::env::var("DISPATCH_TOKEN") {
        if !t.is_empty() {
            return Ok(t);
        }
    }
    Err(Error::NoToken)
}

/// Pull a `--flag VALUE` or `--flag=VALUE` argument out of argv,
/// skipping the program name and subcommand. Returns None if absent.
fn parse_flag(args: &[String], flag: &str) -> Option<String> {
    let mut it = args.iter().skip(2);
    while let Some(a) = it.next() {
        if a == flag {
            return it.next().cloned();
        }
        if let Some(rest) = a.strip_prefix(&format!("{flag}=")) {
            return Some(rest.to_string());
        }
    }
    None
}

/// True iff `flag` appears as a bare argument anywhere after the
/// subcommand. Used for boolean switches like `--follow`.
fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().skip(2).any(|a| a == flag)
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

// Tiny smoke test in lieu of a richer suite. Just confirm the
// argument parser pulls flags in the shape the subcommands expect.
#[cfg(test)]
mod tests {
    use super::*;

    fn argv(rest: &[&str]) -> Vec<String> {
        let mut v = vec!["dispatch-cli".to_string(), "submit".to_string()];
        v.extend(rest.iter().map(|s| s.to_string()));
        v
    }

    #[test]
    fn parse_flag_finds_space_form() {
        let a = argv(&["--registry", "dev"]);
        assert_eq!(parse_flag(&a, "--registry").as_deref(), Some("dev"));
    }

    #[test]
    fn parse_flag_finds_equals_form() {
        let a = argv(&["--registry=dev"]);
        assert_eq!(parse_flag(&a, "--registry").as_deref(), Some("dev"));
    }

    #[test]
    fn parse_flag_returns_none_when_absent() {
        let a = argv(&["--mode", "release"]);
        assert!(parse_flag(&a, "--registry").is_none());
    }

    #[test]
    fn parse_flag_skips_program_and_subcommand() {
        let mut a = vec!["dispatch-cli".to_string(), "--registry".to_string()];
        a.push("oops".to_string());
        // --registry here is the *subcommand*, not a flag we should pick up.
        assert!(parse_flag(&a, "--registry").is_none());
    }

    /// Mirrors how the daemon wire types look; just a parse check so
    /// regressions in autobuilder-api surface here at compile time.
    #[test]
    fn job_submit_request_roundtrips() {
        let req = JobSubmitRequest {
            registry: RegistryName::from("dev"),
            recipe: Some(RecipeName::from("hello")),
            mode: BuildMode::Release,
        };
        let bytes = serde_json::to_vec(&req).unwrap();
        let back: JobSubmitRequest = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(req, back);
    }
}

