//! `license-opinion` -- file an advisory LLM opinion on every open
//! review item of the license scans awaiting review.
//!
//! An operator-side client, run from a user timer under the account
//! whose Claude login pays for it. It reads designer-api for the
//! needs_review scans and license-api for their evidence, asks
//! `claude -p` in batches, and files each answer through license-api's
//! Curator-gated opinion endpoint. license-api itself never calls a
//! model, and nothing an opinion says is booked without a human.

use std::collections::HashSet;
use std::io::Write as _;
use std::path::PathBuf;
use std::process::{Command, ExitCode, Stdio};

use license_mcp::opinion::{self, Item};
use mcp_api_client::{ApiClient, Call, cli};
use serde_json::{Value, json};

const LICENSE_SOCKET: &str = "/run/license-api/license-api.sock";
const DESIGNER_SOCKET: &str = "/run/designer-api/designer-api.sock";

struct Opts {
    socket: PathBuf,
    token_file: Option<PathBuf>,
    designer_socket: PathBuf,
    designer_token_file: Option<PathBuf>,
    max: usize,
    batch: usize,
    model: Option<String>,
    claude: String,
    dry_run: bool,
}

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        Some("run") => match parse(args) {
            Ok(o) => match run(&o) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("license-opinion: {e}");
                    ExitCode::FAILURE
                }
            },
            Err(e) => {
                eprintln!("license-opinion: {e}\n\n{USAGE}");
                ExitCode::from(2)
            }
        },
        Some("version") | Some("--version") => {
            println!("license-opinion {}", version_stamp::VERSION);
            ExitCode::SUCCESS
        }
        Some("help") | Some("--help") | Some("-h") | None => {
            eprintln!("{USAGE}");
            ExitCode::SUCCESS
        }
        Some(other) => {
            eprintln!("license-opinion: unknown subcommand {other:?}\n\n{USAGE}");
            ExitCode::from(2)
        }
    }
}

fn parse(mut args: impl Iterator<Item = String>) -> Result<Opts, String> {
    let mut o = Opts {
        socket: LICENSE_SOCKET.into(),
        token_file: None,
        designer_socket: DESIGNER_SOCKET.into(),
        designer_token_file: None,
        max: 60,
        batch: 6,
        model: None,
        claude: "claude".into(),
        dry_run: false,
    };
    while let Some(a) = args.next() {
        let mut val = || args.next().ok_or(format!("{a} needs a value"));
        let num = |v: String| v.parse::<usize>().map_err(|_| format!("{v:?} is not a count"));
        match a.as_str() {
            "--socket" => o.socket = val()?.into(),
            "--token-file" => o.token_file = Some(val()?.into()),
            "--designer-socket" => o.designer_socket = val()?.into(),
            "--designer-token-file" => o.designer_token_file = Some(val()?.into()),
            "--max" => o.max = num(val()?)?,
            "--batch" => o.batch = num(val()?)?.max(1),
            "--model" => o.model = Some(val()?),
            "--claude" => o.claude = val()?,
            "--dry-run" => o.dry_run = true,
            other => return Err(format!("unknown argument {other:?}")),
        }
    }
    Ok(o)
}

fn connect(socket: &std::path::Path, file: Option<&PathBuf>, name: &str, probe: &str) -> Result<ApiClient, String> {
    let path = file.cloned().or_else(|| cli::default_token_file(name)).ok_or("no token file")?;
    ApiClient::connect(socket, cli::read_token(&path)?, probe)
}

fn run(o: &Opts) -> Result<(), String> {
    let designer = connect(
        &o.designer_socket,
        o.designer_token_file.as_ref(),
        "designer-token",
        "/designer/v1/license-scans?status=needs_review",
    )?;
    let license = connect(&o.socket, o.token_file.as_ref(), "license-token", "/license/v1/corpus_stats")?;

    let scans = designer.call(&Call {
        method: "GET",
        path: "/designer/v1/license-scans?status=needs_review".into(),
        body: None,
    })?;
    let mut seen = HashSet::new();
    let mut items: Vec<Item> = Vec::new();
    for s in scans["license_scans"].as_array().into_iter().flatten() {
        let Some(scan_id) = s["scan_id"].as_str() else { continue };
        let detail = match license.call(&Call {
            method: "GET",
            path: format!("/license/v1/scans/{scan_id}"),
            body: None,
        }) {
            Ok(d) => d,
            Err(e) => {
                eprintln!("license-opinion: scan {scan_id} ({}): {e}", s["recipe"]);
                continue;
            }
        };
        items.extend(opinion::collect_items(&detail, &mut seen));
        if items.len() >= o.max {
            break;
        }
    }
    items.truncate(o.max);
    eprintln!("license-opinion: {} review item(s) without an opinion", items.len());

    for it in &mut items {
        if let Ok(r) = license.call(&Call {
            method: "POST",
            path: "/license/v1/reference/rank".into(),
            body: Some(json!({ "snippet": it.snippet, "limit": 5 })),
        }) {
            it.candidates = r["candidates"]
                .as_array()
                .into_iter()
                .flatten()
                // An exception id alone is never the answer, and on a GNU
                // header they crowd the real bodies off the shortlist.
                .filter(|c| c["exception"].as_bool() != Some(true))
                .filter_map(|c| Some((c["spdx"].as_str()?.to_string(), c["score"].as_f64()?)))
                .collect();
        }
    }

    let (mut filed, mut failed) = (0usize, 0usize);
    for batch in items.chunks(o.batch) {
        let prompt = opinion::batch_prompt(batch);
        if o.dry_run {
            println!("{prompt}");
            continue;
        }
        let reply = match ask(o, &prompt) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("license-opinion: batch of {}: {e}", batch.len());
                failed += batch.len();
                continue;
            }
        };
        let (model, answers) = match opinion::parse_reply(&reply, batch.len()) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("license-opinion: batch of {}: {e}", batch.len());
                failed += batch.len();
                continue;
            }
        };
        failed += batch.len() - answers.len();
        for a in answers {
            let it = &batch[a.item];
            match license.call(&Call {
                method: "POST",
                path: format!("/license/v1/unknowns/{}/opinion", it.unknown_id),
                body: Some(json!({
                    "spdx": a.spdx,
                    "confidence": a.confidence,
                    "rationale": a.rationale,
                    "model": model,
                })),
            }) {
                Ok(_) => {
                    filed += 1;
                    println!(
                        "{:<48} {} ({:.0}%)",
                        it.labels[0],
                        a.spdx.as_deref().unwrap_or("no license"),
                        a.confidence * 100.0
                    );
                }
                Err(e) => {
                    failed += 1;
                    eprintln!("license-opinion: {}: {e}", it.labels[0]);
                }
            }
        }
    }
    eprintln!("license-opinion: filed {filed}, failed {failed}");
    if failed > 0 && filed == 0 {
        return Err("no opinion could be filed".into());
    }
    Ok(())
}

/// One `claude -p` call. The prompt goes in on stdin; the run is
/// tool-less, keeps no session, reads no MCP servers, and starts in an
/// empty directory so no project CLAUDE.md is loaded.
fn ask(o: &Opts, prompt: &str) -> Result<Value, String> {
    let cwd = std::env::temp_dir();
    let mut cmd = Command::new(&o.claude);
    cmd.current_dir(&cwd)
        .args(["-p", "--output-format", "json", "--tools", "", "--no-session-persistence"])
        .args(["--strict-mcp-config", "--system-prompt", opinion::SYSTEM_PROMPT])
        .args(["--json-schema", &opinion::reply_schema()]);
    if let Some(m) = &o.model {
        cmd.args(["--model", m]);
    }
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn {}: {e}", o.claude))?;
    child
        .stdin
        .take()
        .ok_or("no stdin")?
        .write_all(prompt.as_bytes())
        .map_err(|e| format!("write prompt: {e}"))?;
    let out = child.wait_with_output().map_err(|e| format!("wait: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "{} exited {}: {}",
            o.claude,
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    serde_json::from_slice(&out.stdout).map_err(|e| format!("reply is not JSON: {e}"))
}

const USAGE: &str = "\
license-opinion -- advisory LLM opinions on the license review queue

For every needs_review license scan (designer-api), asks `claude -p`
about each open review item that has no opinion yet, and files the
answer with license-api. Advisory only: nothing is booked.

usage:
    license-opinion run [--max N] [--batch N] [--model M] [--claude PATH] [--dry-run]
                        [--socket PATH] [--token-file PATH]
                        [--designer-socket PATH] [--designer-token-file PATH]
        --max        items per run (default 60)
        --batch      items per claude call (default 6)
        --model      passed to claude --model (default: claude's own)
        --dry-run    print the prompts; ask and file nothing
        tokens default to license-token / designer-token under
        $XDG_CONFIG_HOME/ur (or ~/.config/ur, or the legacy urlinux/)
    license-opinion version";
