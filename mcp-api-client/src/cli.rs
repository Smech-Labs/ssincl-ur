//! The `serve` front end every `*-mcp` binary shares.
//!
//! Two flags, both pointing at things outside the component's state
//! tree: the socket to talk to and the file holding one token. There is
//! deliberately no way to name a data root -- a client-mode MCP server
//! has no business opening a journal, and leaving a path argument in
//! place would make the boundary advisory rather than structural.

use std::path::PathBuf;
use std::process::ExitCode;

use crate::{ApiClient, Surface};

#[derive(Debug)]
pub struct Flags {
    pub socket: PathBuf,
    pub token_file: Option<PathBuf>,
}

pub fn parse_flags<I: Iterator<Item = String>>(
    mut args: I,
    default_socket: &str,
) -> Result<Flags, String> {
    let mut socket = PathBuf::from(default_socket);
    let mut token_file = None;
    while let Some(arg) = args.next() {
        let mut value = |name: &str| {
            args.next()
                .ok_or_else(|| format!("{name} requires a path argument"))
        };
        match arg.as_str() {
            "--socket" => socket = PathBuf::from(value("--socket")?),
            "--token-file" => token_file = Some(PathBuf::from(value("--token-file")?)),
            other if other.starts_with("--") => {
                return Err(format!("unknown flag {other:?}"));
            }
            other => {
                return Err(format!(
                    "unexpected argument {other:?} -- this server takes no paths; \
                     it reaches its journal through the API"
                ));
            }
        }
    }
    Ok(Flags { socket, token_file })
}

/// `$XDG_CONFIG_HOME/ur/<name>` else `~/.config/ur/<name>`.
/// An empty variable counts as unset; treating "" as a prefix yields a
/// relative path and a baffling error.
///
/// Falls back to the pre-rename `urlinux/` directory when that one has
/// the token and the new one does not, so an operator whose tokens were
/// written before the rename keeps working without moving files.
pub fn default_token_file(name: &str) -> Option<PathBuf> {
    let non_empty = |k: &str| std::env::var_os(k).filter(|v| !v.is_empty());
    let config = non_empty("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| non_empty("HOME").map(|h| PathBuf::from(h).join(".config")))?;
    let current = config.join("ur").join(name);
    if current.exists() {
        return Some(current);
    }
    let legacy = config.join("urlinux").join(name);
    if legacy.exists() {
        return Some(legacy);
    }
    Some(current)
}

pub fn read_token(path: &std::path::Path) -> Result<String, String> {
    let token = std::fs::read_to_string(path)
        .map_err(|e| format!("read token {}: {e}", path.display()))?
        .trim()
        .to_string();
    if token.is_empty() {
        return Err(format!("token file {} is empty", path.display()));
    }
    Ok(token)
}

/// The whole of a `*-mcp serve`: parse, load the token, connect, serve.
///
/// Every failure before serving is fatal. A session that cannot
/// authenticate has nothing to offer, and dying at startup makes a bad
/// token or a stopped service obvious instead of surfacing later as
/// every tool call failing.
pub fn serve<I: Iterator<Item = String>>(
    args: I,
    surface: &Surface,
    default_socket: &str,
    token_name: &str,
    usage: &str,
) -> ExitCode {
    let bin = surface.server_name;
    let flags = match parse_flags(args, default_socket) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("{bin} serve: {e}\n\n{usage}");
            return ExitCode::from(2);
        }
    };
    let Some(token_file) = flags.token_file.or_else(|| default_token_file(token_name)) else {
        eprintln!(
            "{bin} serve: no --token-file and neither XDG_CONFIG_HOME nor HOME is set"
        );
        return ExitCode::FAILURE;
    };
    let token = match read_token(&token_file) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("{bin} serve: {e}");
            return ExitCode::FAILURE;
        }
    };
    let client = match ApiClient::connect(&flags.socket, token, surface.probe) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{bin} serve: {e}");
            return ExitCode::FAILURE;
        }
    };
    // stderr only: stdout carries JSON-RPC framing.
    eprintln!(
        "{bin} serve: ready (protocol {}, via {})",
        surface.protocol_version,
        flags.socket.display()
    );
    if let Err(e) = crate::serve_stdio(&client, surface) {
        eprintln!("{bin} serve: {e}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(parts: &[&str]) -> std::vec::IntoIter<String> {
        parts.iter().map(|s| s.to_string()).collect::<Vec<_>>().into_iter()
    }

    #[test]
    fn defaults_apply_when_no_flags_are_given() {
        let f = parse_flags(argv(&[]), "/run/x/x.sock").unwrap();
        assert_eq!(f.socket, PathBuf::from("/run/x/x.sock"));
        assert!(f.token_file.is_none());
    }

    #[test]
    fn both_flags_are_read() {
        let f = parse_flags(argv(&["--socket", "/s", "--token-file", "/t"]), "/d").unwrap();
        assert_eq!(f.socket, PathBuf::from("/s"));
        assert_eq!(f.token_file, Some(PathBuf::from("/t")));
    }

    #[test]
    fn a_flag_without_its_value_is_an_error() {
        assert!(parse_flags(argv(&["--socket"]), "/d").is_err());
        assert!(parse_flags(argv(&["--token-file"]), "/d").is_err());
    }

    #[test]
    fn unknown_flags_and_stray_paths_are_refused() {
        // A data root used to be positional. Accepting one now would
        // let a caller point the client back at a journal.
        let e = parse_flags(argv(&["/var/lib/dispatcher"]), "/d").unwrap_err();
        assert!(e.contains("unexpected argument"), "{e}");
        let e = parse_flags(argv(&["--root", "/x"]), "/d").unwrap_err();
        assert!(e.contains("unknown flag"), "{e}");
    }

    #[test]
    fn an_empty_or_missing_token_file_is_refused() {
        let dir = std::env::temp_dir().join("mcp-api-client-test");
        std::fs::create_dir_all(&dir).unwrap();
        let empty = dir.join("empty");
        std::fs::write(&empty, "   \n").unwrap();
        assert!(read_token(&empty).unwrap_err().contains("is empty"));
        assert!(read_token(&dir.join("nope")).unwrap_err().contains("read token"));
        let good = dir.join("good");
        std::fs::write(&good, "  v4.public.abc\n").unwrap();
        assert_eq!(read_token(&good).unwrap(), "v4.public.abc");
        let _ = std::fs::remove_dir_all(&dir);
    }

    static ENV: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn a_repeated_flag_takes_the_last_value_and_a_flag_like_value_is_a_value() {
        let f = parse_flags(argv(&["--socket", "/a", "--socket", "/b"]), "/d").unwrap();
        assert_eq!(f.socket, PathBuf::from("/b"));
        let f = parse_flags(argv(&["--token-file", "--socket"]), "/d").unwrap();
        assert_eq!(f.token_file, Some(PathBuf::from("--socket")));
        assert_eq!(f.socket, PathBuf::from("/d"));
    }

    fn surface() -> Surface {
        fn tools() -> serde_json::Value {
            serde_json::json!({ "tools": [] })
        }
        fn route(_: &str, _: &serde_json::Value) -> Result<crate::Call, crate::RouteError> {
            Err(crate::RouteError::Unknown)
        }
        Surface {
            server_name: "t",
            server_version: "0",
            protocol_version: "2025-03-26",
            tools_list: tools,
            unroutable: &[],
            route,
            custom: None,
            probe: "/v1/probe",
        }
    }

    fn run(args: &[&str], socket: &str) -> ExitCode {
        serve(argv(args), &surface(), socket, "t-token", "usage: t serve")
    }

    #[test]
    fn serve_fails_before_serving_on_bad_flags_token_or_probe() {
        assert_eq!(run(&["--bogus"], "/d"), ExitCode::from(2));
        let dir = crate::client_tests::temp_dir("serve");
        let missing = dir.join("nope");
        assert_eq!(run(&["--token-file", missing.to_str().unwrap()], "/d"), ExitCode::FAILURE);

        let tok = dir.join("tok");
        std::fs::write(&tok, "v4.public.abc\n").unwrap();
        let s = crate::client_tests::stub(vec![(401, "{}")]);
        let code = run(&["--token-file", tok.to_str().unwrap()], s.socket.to_str().unwrap());
        assert_eq!(code, ExitCode::FAILURE);
        assert_eq!(s.seen.lock().unwrap().len(), 1, "the probe must be sent");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn serve_without_a_token_file_or_any_config_home_fails() {
        let _g = ENV.lock().unwrap_or_else(|e| e.into_inner());
        let home = std::env::var_os("HOME");
        let xdg = std::env::var_os("XDG_CONFIG_HOME");
        unsafe {
            std::env::remove_var("HOME");
            std::env::remove_var("XDG_CONFIG_HOME");
        }
        assert_eq!(default_token_file("t-token"), None);
        let code = run(&[], "/d");
        unsafe {
            if let Some(h) = home {
                std::env::set_var("HOME", h);
            }
            if let Some(x) = xdg {
                std::env::set_var("XDG_CONFIG_HOME", x);
            }
        }
        assert_eq!(code, ExitCode::FAILURE);
    }

    #[test]
    fn token_path_prefers_ur_and_falls_back_to_the_pre_rename_dir() {
        let _g = ENV.lock().unwrap_or_else(|e| e.into_inner());
        let root = std::env::temp_dir().join(format!("mcp-cfg-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("urlinux")).unwrap();
        std::fs::write(root.join("urlinux/designer-token"), "old\n").unwrap();
        unsafe { std::env::set_var("XDG_CONFIG_HOME", &root) };

        // Only the pre-rename directory has it.
        assert_eq!(
            default_token_file("designer-token"),
            Some(root.join("urlinux/designer-token"))
        );

        // Once the new one has it, the new one wins.
        std::fs::create_dir_all(root.join("ur")).unwrap();
        std::fs::write(root.join("ur/designer-token"), "new\n").unwrap();
        assert_eq!(
            default_token_file("designer-token"),
            Some(root.join("ur/designer-token"))
        );

        // Neither has it: the reported path is the new one, so the
        // "not found" error names where the operator should write it.
        assert_eq!(
            default_token_file("cve-token"),
            Some(root.join("ur/cve-token"))
        );

        unsafe { std::env::remove_var("XDG_CONFIG_HOME") };
        let _ = std::fs::remove_dir_all(&root);
    }
}
