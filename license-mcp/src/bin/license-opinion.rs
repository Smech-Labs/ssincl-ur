//! `license-opinion` -- file an advisory LLM opinion on every open
//! review item of the license scans awaiting review.
//!
//! An operator-side client, run from a user timer under the account
//! whose model access pays for it. It reads designer-api for the
//! needs_review scans and license-api for their evidence, asks a
//! tool-less model (`opinion_llm`) in batches, and files each answer
//! through license-api's
//! Submitter-gated opinion endpoint. license-api itself never calls a
//! model, and nothing an opinion says is booked without a human.

#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::path::PathBuf;
use std::process::ExitCode;

use license_mcp::opinion::{self, Item};
use mcp_api_client::{ApiClient, Call, cli};
use serde_json::json;

const LICENSE_SOCKET: &str = "/run/license-api/license-api.sock";
const DESIGNER_SOCKET: &str = "/run/designer-api/designer-api.sock";

#[derive(Debug)]
struct Opts {
    socket: PathBuf,
    token_file: Option<PathBuf>,
    designer_socket: PathBuf,
    designer_token_file: Option<PathBuf>,
    max: usize,
    batch: usize,
    llm: opinion_llm::Llm,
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
        llm: opinion_llm::Llm::from_env(std::time::Duration::from_secs(300))?,
        dry_run: false,
    };
    while let Some(a) = args.next() {
        let mut val = || args.next().ok_or(format!("{a} needs a value"));
        if o.llm.take_flag(&a, &mut val)? {
            continue;
        }
        let num = |v: String| v.parse::<usize>().map_err(|_| format!("{v:?} is not a count"));
        match a.as_str() {
            "--socket" => o.socket = val()?.into(),
            "--token-file" => o.token_file = Some(val()?.into()),
            "--designer-socket" => o.designer_socket = val()?.into(),
            "--designer-token-file" => o.designer_token_file = Some(val()?.into()),
            "--max" => o.max = num(val()?)?,
            "--batch" => o.batch = num(val()?)?.max(1),
            "--timeout" => o.llm.timeout = std::time::Duration::from_secs(num(val()?)?.max(1) as u64),
            "--dry-run" => o.dry_run = true,
            other => return Err(format!("unknown argument {other:?}")),
        }
    }
    o.llm.check()?;
    Ok(o)
}

fn connect(socket: &std::path::Path, file: Option<&PathBuf>, name: &str, probe: &str) -> Result<ApiClient, String> {
    let path = file.cloned().or_else(|| cli::default_token_file(name)).ok_or("no token file")?;
    ApiClient::connect(socket, cli::read_token(&path)?, probe)
}

fn ask(o: &Opts, prompt: &str, batch: usize) -> Result<(String, Vec<opinion::Answer>), String> {
    let reply = o.llm.ask(&opinion::system_prompt(), &opinion::reply_schema(), prompt)?;
    Ok((reply.model, opinion::parse_reply(&reply.output, batch)?))
}

fn run(o: &Opts) -> Result<(), String> {
    let designer = connect(
        &o.designer_socket,
        o.designer_token_file.as_ref(),
        "designer-token",
        "/designer/v1/license-scans?status=needs_review",
    )?;
    let license = connect(&o.socket, o.token_file.as_ref(), "license-token", "/license/v1/corpus_stats")?;

    let all = designer.call(&Call {
        method: "GET",
        path: "/designer/v1/license-scans".into(),
        body: None,
    })?;
    // Best effort: without the proposal list the scans are still read,
    // only not gated-first.
    let gated = match designer.call(&Call {
        method: "GET",
        path: "/designer/v1/proposals?state=pending&limit=1000&brief=true".into(),
        body: None,
    }) {
        Ok(p) => opinion::pending_targets(&p),
        Err(e) => {
            eprintln!("license-opinion: pending proposals: {e}");
            HashSet::new()
        }
    };
    let mut seen = HashSet::new();
    let mut per_scan: Vec<Vec<Item>> = Vec::new();
    for (recipe, scan_id) in opinion::gated_first(opinion::current_review_scans(&all), &gated) {
        let detail = match license.call(&Call {
            method: "GET",
            path: format!("/license/v1/scans/{scan_id}"),
            body: None,
        }) {
            Ok(d) => d,
            Err(e) => {
                eprintln!("license-opinion: scan {scan_id} ({recipe}): {e}");
                continue;
            }
        };
        let found = opinion::collect_items(&detail, &mut seen);
        if !found.is_empty() {
            per_scan.push(found);
        }
        // Round-robin takes at most one item per scan per pass, so scans
        // beyond `max` that have items could never be reached this run.
        if per_scan.len() >= o.max {
            break;
        }
    }
    let mut items = opinion::round_robin(per_scan, o.max);
    eprintln!("license-opinion: {} review item(s) without an opinion", items.len());

    for it in &mut items {
        let ranked = license.call(&Call {
            method: "POST",
            path: "/license/v1/reference/rank".into(),
            body: Some(json!({ "snippet": it.snippet, "limit": 5 })),
        });
        match ranked {
            Err(e) => eprintln!("license-opinion: rank {}: {e}", it.labels[0]),
            Ok(r) => it.candidates = r["candidates"]
                .as_array()
                .into_iter()
                .flatten()
                // An exception id alone is never the answer, and on a GNU
                // header they crowd the real bodies off the shortlist.
                .filter(|c| c["exception"].as_bool() != Some(true))
                .filter_map(|c| Some((c["spdx"].as_str()?.to_string(), c["score"].as_f64()?)))
                .collect(),
        }
    }

    let (mut filed, mut failed) = (0usize, 0usize);
    for batch in items.chunks(o.batch) {
        let prompt = opinion::batch_prompt(batch);
        if o.dry_run {
            println!("{prompt}");
            continue;
        }
        let (model, mut answers) = match ask(o, &prompt, batch.len()) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("license-opinion: batch of {}: {e}", batch.len());
                failed += batch.len();
                continue;
            }
        };
        let refused: Vec<(usize, String)> = answers
            .iter()
            .filter_map(|a| Some((a.item, opinion::spdx_refusal(a.spdx.as_deref()?)?)))
            .collect();
        answers.retain(|a| !refused.iter().any(|(i, _)| *i == a.item));
        if !refused.is_empty() {
            let items: Vec<Item> = refused.iter().map(|(i, _)| batch[*i].clone()).collect();
            let notes: Vec<String> = refused.iter().map(|(_, r)| r.clone()).collect();
            match ask(o, &opinion::retry_prompt(&items, &notes), items.len()) {
                Ok((_, retried)) => {
                    for mut a in retried {
                        match a.spdx.as_deref().and_then(opinion::spdx_refusal) {
                            Some(r) => eprintln!("license-opinion: {}: refused twice: {r}", batch[refused[a.item].0].labels[0]),
                            None => {
                                a.item = refused[a.item].0;
                                answers.push(a);
                            }
                        }
                    }
                }
                Err(e) => eprintln!("license-opinion: retry of {}: {e}", items.len()),
            }
        }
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

const USAGE: &str = "\
license-opinion -- advisory LLM opinions on the license review queue

For every needs_review license scan (designer-api), asks a tool-less
model about each open review item that has no opinion yet, and files the
answer with license-api. Advisory only: nothing is booked.

usage:
    license-opinion run [--max N] [--batch N] [--timeout S] [--dry-run]
                        [--llm exec|claude] [--llm-cmd CMD] [--model M]
                        [--socket PATH] [--token-file PATH]
                        [--designer-socket PATH] [--designer-token-file PATH]
        --max        items per run (default 60)
        --batch      items per model call (default 6)
        --timeout    seconds before a model call is killed (default 300)
        --llm        exec: any command, prompt on stdin, JSON on stdout;
                     claude: the Claude Code CLI (default; env UR_LLM)
        --llm-cmd    the command, split on whitespace, {model} replaced
                     (default for claude: claude; env UR_LLM_CMD)
        --model      the model to ask for (env UR_LLM_MODEL)
        --dry-run    print the prompts; ask and file nothing
        tokens default to license-token / designer-token under
        $XDG_CONFIG_HOME/dispatch (or ~/.config/dispatch)
    license-opinion version";

#[cfg(test)]
mod tests {
    use super::*;

    fn opts(args: &[&str]) -> Result<Opts, String> {
        parse(args.iter().map(|s| s.to_string()))
    }

    #[test]
    fn defaults_are_the_documented_ones() {
        let o = opts(&[]).unwrap();
        assert_eq!(o.socket, PathBuf::from(LICENSE_SOCKET));
        assert_eq!(o.designer_socket, PathBuf::from(DESIGNER_SOCKET));
        assert_eq!((o.max, o.batch, o.llm.timeout.as_secs()), (60, 6, 300));
        assert!(o.token_file.is_none() && o.designer_token_file.is_none());
        assert!(!o.dry_run);
    }

    #[test]
    fn an_llm_that_cannot_run_is_refused_at_parse() {
        let e = opts(&["--llm", "exec"]).err().unwrap();
        assert!(e.contains("--llm-cmd"), "{e}");
        let e = opts(&["--llm", "exec", "--llm-cmd", "ollama run {model}"]).err().unwrap();
        assert!(e.contains("model"), "{e}");
        assert!(opts(&["--llm", "exec", "--llm-cmd", "ollama run {model}", "--model", "m"]).is_ok());
    }

    #[test]
    fn every_flag_is_read() {
        let o = opts(&[
            "--socket", "/s", "--token-file", "/t", "--designer-socket", "/ds",
            "--designer-token-file", "/dt", "--max", "7", "--batch", "3", "--model", "m",
            "--llm", "exec", "--llm-cmd", "/bin/c", "--timeout", "9", "--dry-run",
        ])
        .unwrap();
        assert_eq!(o.socket, PathBuf::from("/s"));
        assert_eq!(o.token_file, Some(PathBuf::from("/t")));
        assert_eq!(o.designer_socket, PathBuf::from("/ds"));
        assert_eq!(o.designer_token_file, Some(PathBuf::from("/dt")));
        assert_eq!((o.max, o.batch, o.llm.timeout.as_secs()), (7, 3, 9));
        assert_eq!(o.llm.model.as_deref(), Some("m"));
        assert_eq!((o.llm.backend, o.llm.cmd.as_deref()), (opinion_llm::Backend::Exec, Some("/bin/c")));
        assert!(o.dry_run);
    }

    #[test]
    fn a_zero_batch_or_timeout_is_clamped_to_one() {
        let o = opts(&["--batch", "0", "--timeout", "0"]).unwrap();
        assert_eq!((o.batch, o.llm.timeout.as_secs()), (1, 1));
    }

    #[test]
    fn bad_arguments_are_refused() {
        assert!(opts(&["--max"]).unwrap_err().contains("needs a value"));
        assert!(opts(&["--max", "lots"]).unwrap_err().contains("not a count"));
        assert!(opts(&["--batch", "-1"]).unwrap_err().contains("not a count"));
        assert!(opts(&["--nonesuch"]).unwrap_err().contains("unknown argument"));
        assert!(opts(&["stray"]).unwrap_err().contains("unknown argument"));
    }
}
