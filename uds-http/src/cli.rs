use std::process::ExitCode;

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

/// Only --root, a hidden test-only re-root of the FHS tree.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ServeFlags {
    pub root: Option<String>,
}

impl ServeFlags {
    /// The deployment layout these flags select.
    pub fn layout(&self) -> deploy_env::Layout {
        deploy_env::Layout::from_root_arg(self.root.as_ref().map(std::path::PathBuf::from))
    }
}

/// Parse the common serve preamble. On an unknown flag or a stray
/// positional, prints a `{bin} serve: ...` message plus `usage` and
/// returns `Err(ExitCode::from(2))`.
pub fn parse_serve_flags<I: Iterator<Item = String>>(
    bin: &str,
    usage: &str,
    args: I,
) -> Result<ServeFlags, ExitCode> {
    serve_flags(args).map_err(|msg| {
        eprintln!("{bin} serve: {msg}\n\n{usage}");
        ExitCode::from(2)
    })
}

fn serve_flags<I: Iterator<Item = String>>(mut args: I) -> Result<ServeFlags, String> {
    let mut flags = ServeFlags::default();
    while let Some(a) = args.next() {
        match a.as_str() {
            "--root" => match args.next() {
                Some(v) => flags.root = Some(v),
                None => return Err("--root needs a path".into()),
            },
            other if other.starts_with("--") => {
                return Err(format!("unknown flag {other:?}"));
            }
            other => {
                return Err(format!(
                    "unexpected argument {other:?} -- paths are not configurable; see \
                     /etc/dispatcher"
                ));
            }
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
        api_main("b", "1", "u", argv(&["serve", "--root", "/stage"]), |rest| {
            seen.set(Some(rest.collect()));
            ExitCode::SUCCESS
        });
        assert_eq!(
            seen.take(),
            Some(vec!["--root".to_string(), "/stage".to_string()])
        );
    }

    #[test]
    fn api_main_version_help_unknown_skip_serve() {
        let usage_error = ExitCode::from(2);
        for (cmd, want) in [
            (vec!["version"], ExitCode::SUCCESS),
            (vec!["--help"], ExitCode::SUCCESS),
            (vec![], ExitCode::SUCCESS),
            (vec!["bogus"], usage_error),
        ] {
            let called = Cell::new(false);
            let got = api_main("b", "1", "u", argv(&cmd), |_| {
                called.set(true);
                ExitCode::FAILURE
            });
            assert!(!called.get(), "serve must not run for {cmd:?}");
            assert_eq!(got, want, "{cmd:?}");
        }
    }

    #[test]
    fn serve_flag_errors_are_usage_errors() {
        for cmd in [&["/data"][..], &["--root"], &["--nope"]] {
            assert_eq!(parse_serve_flags("b", "u", argv(cmd)), Err(ExitCode::from(2)), "{cmd:?}");
        }
    }

    #[test]
    fn serve_flag_errors_name_what_was_wrong() {
        let err = |cmd: &[&str]| serve_flags(argv(cmd)).unwrap_err();
        assert_eq!(err(&["--root"]), "--root needs a path");
        assert_eq!(err(&["--nope"]), "unknown flag \"--nope\"");
        assert!(err(&["/data"]).starts_with("unexpected argument \"/data\""), "{}", err(&["/data"]));
    }

    #[test]
    fn parse_serve_flags_takes_the_hidden_root() {
        let f = parse_serve_flags("b", "u", argv(&["--root", "/stage"])).unwrap();
        assert_eq!(f, ServeFlags { root: Some("/stage".into()) });
        assert_eq!(f.layout(), deploy_env::Layout::under("/stage"));
    }

    #[test]
    fn no_flags_is_the_system_layout() {
        let f = parse_serve_flags("b", "u", argv(&[])).unwrap();
        assert_eq!(f, ServeFlags::default());
        assert_eq!(f.layout(), deploy_env::Layout::system());
    }

    #[test]
    fn last_root_wins() {
        let f = parse_serve_flags("b", "u", argv(&["--root", "/a", "--root", "/b"])).unwrap();
        assert_eq!(f.root, Some("/b".into()));
    }
}
