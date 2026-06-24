//! CLI glue shared by the `*-api` review binaries (cve-api, license-api,
//! designer-api, upstream-resolver-api): the `serve`/`version`/`help`
//! subcommand dispatch and the common serve flag preamble. Each binary
//! keys its serve body off the parsed [`ServeFlags`]; the data-dir / key /
//! journal wiring that follows stays per-binary.

use std::process::ExitCode;

/// Standard `*-api` subcommand dispatch. `serve` receives the arguments
/// that follow the `serve` subcommand; `version` / `help` (and a bare
/// invocation) are handled here, an unknown subcommand exits 2.
pub fn api_main<I, F>(bin: &str, version: &str, usage: &str, mut args: I, serve: F) -> ExitCode
where
    I: Iterator<Item = String>,
    F: FnOnce(I) -> ExitCode,
{
    match args.next().as_deref() {
        Some("serve") => serve(args),
        Some("version") | Some("--version") => {
            println!("{bin} {version}");
            ExitCode::SUCCESS
        }
        Some("help") | Some("--help") | Some("-h") | None => {
            eprintln!("{usage}");
            ExitCode::SUCCESS
        }
        Some(other) => {
            eprintln!("{bin}: unknown subcommand {other:?}\n\n{usage}");
            ExitCode::from(2)
        }
    }
}

/// The flags every `*-api serve` accepts. The positional argument (the
/// data dir / root) is `data_dir`; resolving it into a concrete path is
/// per-binary.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ServeFlags {
    pub data_dir: Option<String>,
    pub socket: Option<String>,
    pub verify_key_hex: Option<String>,
    pub verify_key_file: Option<String>,
}

/// Parse the common serve preamble. On an unknown `--flag` prints a
/// `{bin} serve: unknown flag ...` message plus `usage` and returns
/// `Err(ExitCode::from(2))`. A later positional overrides an earlier one,
/// matching the previous per-binary loops.
pub fn parse_serve_flags<I: Iterator<Item = String>>(
    bin: &str,
    usage: &str,
    mut args: I,
) -> Result<ServeFlags, ExitCode> {
    let mut flags = ServeFlags::default();
    while let Some(a) = args.next() {
        match a.as_str() {
            "--socket" => flags.socket = args.next(),
            "--auth-verify-key-hex" => flags.verify_key_hex = args.next(),
            "--auth-verify-key-file" => flags.verify_key_file = args.next(),
            other if other.starts_with("--") => {
                eprintln!("{bin} serve: unknown flag {other:?}\n\n{usage}");
                return Err(ExitCode::from(2));
            }
            other => flags.data_dir = Some(other.to_string()),
        }
    }
    Ok(flags)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    fn argv(parts: &[&str]) -> std::vec::IntoIter<String> {
        parts.iter().map(|s| s.to_string()).collect::<Vec<_>>().into_iter()
    }

    #[test]
    fn api_main_runs_serve_with_remaining_args() {
        let seen: Cell<Option<Vec<String>>> = Cell::new(None);
        api_main("b", "1", "u", argv(&["serve", "/data", "--socket", "s"]), |rest| {
            seen.set(Some(rest.collect()));
            ExitCode::SUCCESS
        });
        assert_eq!(
            seen.take(),
            Some(vec!["/data".to_string(), "--socket".to_string(), "s".to_string()])
        );
    }

    #[test]
    fn api_main_version_help_unknown_skip_serve() {
        for cmd in [vec!["version"], vec!["--help"], vec![], vec!["bogus"]] {
            let called = Cell::new(false);
            api_main("b", "1", "u", argv(&cmd), |_| {
                called.set(true);
                ExitCode::SUCCESS
            });
            assert!(!called.get(), "serve must not run for {cmd:?}");
        }
    }

    #[test]
    fn parse_serve_flags_collects_all_fields() {
        let f = parse_serve_flags(
            "b",
            "u",
            argv(&[
                "/root",
                "--socket",
                "/s.sock",
                "--auth-verify-key-hex",
                "deadbeef",
                "--auth-verify-key-file",
                "/k.hex",
            ]),
        )
        .unwrap();
        assert_eq!(
            f,
            ServeFlags {
                data_dir: Some("/root".into()),
                socket: Some("/s.sock".into()),
                verify_key_hex: Some("deadbeef".into()),
                verify_key_file: Some("/k.hex".into()),
            }
        );
    }

    #[test]
    fn parse_serve_flags_rejects_unknown_flag() {
        assert!(parse_serve_flags("b", "u", argv(&["--nope"])).is_err());
    }

    #[test]
    fn parse_serve_flags_last_positional_wins() {
        let f = parse_serve_flags("b", "u", argv(&["a", "b"])).unwrap();
        assert_eq!(f.data_dir, Some("b".into()));
    }
}
