//! The `serve` front end every `*-mcp` binary shares. There is
//! deliberately no flag naming a data root: the client never opens a journal.

use std::path::PathBuf;
use std::process::ExitCode;

use crate::{ApiClient, Surface};

#[derive(Debug)]
struct Flags {
    socket: PathBuf,
    token_file: Option<PathBuf>,
}

fn parse_flags<I: Iterator<Item = String>>(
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

/// `$XDG_CONFIG_HOME/dispatch/<name>` else `~/.config/dispatch/<name>` (an
/// empty variable counts as unset): the tokens are dispatch's, so they live
/// under its name. A token still under the old `ur/` or `urlinux/` dir is
/// used with a warning naming where it belongs.
pub fn default_token_file(name: &str) -> Option<PathBuf> {
    let non_empty = |k: &str| std::env::var_os(k).filter(|v| !v.is_empty());
    let config = non_empty("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| non_empty("HOME").map(|h| PathBuf::from(h).join(".config")))?;
    let current = config.join("dispatch").join(name);
    if current.exists() {
        return Some(current);
    }
    for old in ["ur", "urlinux"] {
        let legacy = config.join(old).join(name);
        if legacy.exists() {
            eprintln!(
                "warning: using token {}; move it to {}",
                legacy.display(),
                current.display()
            );
            return Some(legacy);
        }
    }
    Some(current)
}

/// Refuses a file group or others can read, as ssh does with a key.
pub fn read_token(path: &std::path::Path) -> Result<String, String> {
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(path)
        .map_err(|e| format!("read token {}: {e}", path.display()))?
        .permissions()
        .mode();
    if mode & 0o077 != 0 {
        return Err(format!(
            "token file {} is mode {:o}, open to group or others; chmod 600 {}",
            path.display(),
            mode & 0o777,
            path.display()
        ));
    }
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

#[derive(Debug)]
struct CallArgs {
    flags: Flags,
    tool: String,
    args: serde_json::Map<String, serde_json::Value>,
}

/// `[--socket P] [--token-file P] <tool> [key=string | key:=json]...`, the
/// httpie convention, so `release=1.0` stays a string and `paused:=true` is
/// a bool.
fn parse_call<I: Iterator<Item = String>>(
    args: I,
    default_socket: &str,
) -> Result<CallArgs, String> {
    let mut args = args.peekable();
    let mut leading = Vec::new();
    while let Some(a) = args.next_if(|a| a.starts_with("--")) {
        leading.push(a);
        if let Some(v) = args.next() {
            leading.push(v);
        }
    }
    let flags = parse_flags(leading.into_iter(), default_socket)?;
    let tool = args.next().ok_or("needs a tool name")?;
    let mut map = serde_json::Map::new();
    for a in args {
        // The first '=' decides, so a string value may itself hold ":=".
        let Some((k, v)) = a.split_once('=') else {
            return Err(format!("argument {a:?} is not key=value or key:=json"));
        };
        let (key, value) = match k.strip_suffix(':') {
            Some(k) => {
                let json = serde_json::from_str(v)
                    .map_err(|e| format!("{k}:= takes JSON, got {v:?}: {e}"))?;
                (k, json)
            }
            None => (k, serde_json::Value::String(v.to_string())),
        };
        if key.is_empty() {
            return Err(format!("argument {a:?} has no key"));
        }
        if map.insert(key.to_string(), value).is_some() {
            return Err(format!("argument {key:?} given twice"));
        }
    }
    Ok(CallArgs { flags, tool, args: map })
}

/// One tool call from a shell, as the person running it: a path argument
/// such as `candidate_submit`'s `recipe_path` is read here, with their
/// permissions, and the result is printed as JSON.
pub fn call<I: Iterator<Item = String>>(
    args: I,
    surface: &Surface,
    default_socket: &str,
    token_name: &str,
    usage: &str,
) -> ExitCode {
    let bin = surface.server_name;
    let c = match parse_call(args, default_socket) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{bin} call: {e}\n\n{usage}");
            return ExitCode::from(2);
        }
    };
    let Some(token_file) = c.flags.token_file.or_else(|| default_token_file(token_name)) else {
        eprintln!("{bin} call: no --token-file and neither XDG_CONFIG_HOME nor HOME is set");
        return ExitCode::FAILURE;
    };
    let client = match read_token(&token_file)
        .and_then(|t| ApiClient::connect(&c.flags.socket, t, surface.probe))
    {
        Ok(client) => client,
        Err(e) => {
            eprintln!("{bin} call: {e}");
            return ExitCode::FAILURE;
        }
    };
    match crate::run_tool(&client, surface, &c.tool, &serde_json::Value::Object(c.args)) {
        None => {
            eprintln!("{bin} call: unknown tool {:?}", c.tool);
            ExitCode::from(2)
        }
        Some(Ok(v)) => {
            println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
            ExitCode::SUCCESS
        }
        Some(Err(e)) => {
            eprintln!("{bin} call {}: {e}", c.tool);
            ExitCode::FAILURE
        }
    }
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
        // A positional data root would point the client back at a journal.
        let e = parse_flags(argv(&["/var/lib/dispatcher"]), "/d").unwrap_err();
        assert!(e.contains("unexpected argument"), "{e}");
        let e = parse_flags(argv(&["--root", "/x"]), "/d").unwrap_err();
        assert!(e.contains("unknown flag"), "{e}");
    }

    #[test]
    fn an_empty_or_missing_token_file_is_refused() {
        let dir = crate::client_tests::temp_dir("tok");
        let empty = dir.join("empty");
        std::fs::write(&empty, "   \n").unwrap();
        set_mode(&empty, 0o600);
        assert!(read_token(&empty).unwrap_err().contains("is empty"));
        assert!(read_token(&dir.join("nope")).unwrap_err().contains("read token"));
        let good = dir.join("good");
        std::fs::write(&good, "  v4.public.abc\n").unwrap();
        set_mode(&good, 0o600);
        assert_eq!(read_token(&good).unwrap(), "v4.public.abc");
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn set_mode(p: &std::path::Path, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn a_token_file_open_to_group_or_others_is_refused() {
        let dir = crate::client_tests::temp_dir("tokmode");
        let tok = dir.join("t");
        std::fs::write(&tok, "v4.public.abc\n").unwrap();
        for mode in [0o644, 0o640, 0o604, 0o660] {
            set_mode(&tok, mode);
            let e = read_token(&tok).unwrap_err();
            assert!(e.contains(&format!("chmod 600 {}", tok.display())), "{mode:o}: {e}");
        }
        set_mode(&tok, 0o400);
        assert_eq!(read_token(&tok).unwrap(), "v4.public.abc");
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
        set_mode(&tok, 0o600);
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
    fn call_args_are_strings_unless_given_as_json() {
        let c = parse_call(
            argv(&["--socket", "/s", "t_tool", "release=1.0", "paused:=true", "n:=3", "x="]),
            "/d",
        )
        .unwrap();
        assert_eq!(c.flags.socket, PathBuf::from("/s"));
        assert_eq!(c.tool, "t_tool");
        assert_eq!(
            serde_json::Value::Object(c.args),
            serde_json::json!({ "release": "1.0", "paused": true, "n": 3, "x": "" })
        );
        assert_eq!(parse_call(argv(&["t"]), "/d").unwrap().flags.socket, PathBuf::from("/d"));
        let c = parse_call(argv(&["t", "note=x:=1", "flags=CFLAGS:=-O2", "n:=3"]), "/d").unwrap();
        assert_eq!(
            serde_json::Value::Object(c.args),
            serde_json::json!({ "note": "x:=1", "flags": "CFLAGS:=-O2", "n": 3 })
        );
    }

    #[test]
    fn malformed_call_args_are_refused() {
        for (args, want) in [
            (&[][..], "needs a tool name"),
            (&["--socket", "/s"][..], "needs a tool name"),
            (&["t", "bare"][..], "not key=value"),
            (&["t", "=v"][..], "has no key"),
            (&["t", "a=1", "a:=2"][..], "given twice"),
            (&["t", "a:=nope"][..], "takes JSON"),
            (&["--root", "/x", "t"][..], "unknown flag"),
        ] {
            let e = parse_call(argv(args), "/d").unwrap_err();
            assert!(e.contains(want), "{args:?}: {e}");
        }
    }

    #[test]
    fn call_prints_the_routed_result_and_fails_on_an_api_error() {
        fn route(name: &str, a: &serde_json::Value) -> Result<crate::Call, crate::RouteError> {
            match name {
                "t_post" => crate::post("/v1/t".into(), a),
                "t_local" => Err(crate::RouteError::NoEndpoint),
                _ => Err(crate::RouteError::Unknown),
            }
        }
        let s = Surface { route, ..surface() };
        let dir = crate::client_tests::temp_dir("call");
        let tok = dir.join("tok");
        std::fs::write(&tok, "v4.public.abc\n").unwrap();
        set_mode(&tok, 0o600);
        let t = tok.to_str().unwrap();
        let run = |args: &[&str], stub: &crate::client_tests::Stub| {
            let mut v = vec!["--socket", stub.socket.to_str().unwrap(), "--token-file", t];
            v.extend_from_slice(args);
            call(argv(&v), &s, "/d", "t-token", "usage")
        };

        let ok = crate::client_tests::stub(vec![(200, "{}"), (200, "{\"ok\":1}")]);
        assert_eq!(run(&["t_post", "name=hello", "paused:=false"], &ok), ExitCode::SUCCESS);
        let sent = ok.seen.lock().unwrap()[1].clone();
        assert!(sent.starts_with("POST /v1/t"), "{sent}");
        assert!(sent.contains(r#""name":"hello""#) && sent.contains(r#""paused":false"#), "{sent}");

        let bad = crate::client_tests::stub(vec![(200, "{}"), (403, r#"{"error":"not yours"}"#)]);
        assert_eq!(run(&["t_post"], &bad), ExitCode::FAILURE);
        let unknown = crate::client_tests::stub(vec![(200, "{}")]);
        assert_eq!(run(&["nope"], &unknown), ExitCode::from(2));
        let local = crate::client_tests::stub(vec![(200, "{}")]);
        assert_eq!(run(&["t_local"], &local), ExitCode::FAILURE);
        let missing = argv(&["--token-file", "/nonexistent", "t_post"]);
        assert_eq!(call(missing, &s, "/d", "t", "u"), ExitCode::FAILURE);
        assert_eq!(call(argv(&[]), &s, "/d", "t", "u"), ExitCode::from(2));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn token_path_prefers_dispatch_and_falls_back_to_the_old_dirs() {
        let _g = ENV.lock().unwrap_or_else(|e| e.into_inner());
        let root = std::env::temp_dir().join(format!("mcp-cfg-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        unsafe { std::env::set_var("XDG_CONFIG_HOME", &root) };

        // Oldest first: each newer directory wins over the ones before it.
        for dir in ["urlinux", "ur", "dispatch"] {
            std::fs::create_dir_all(root.join(dir)).unwrap();
            std::fs::write(root.join(dir).join("designer-token"), "t\n").unwrap();
            assert_eq!(
                default_token_file("designer-token"),
                Some(root.join(dir).join("designer-token"))
            );
        }

        // Nowhere: report the new path so the error says where to write it.
        assert_eq!(
            default_token_file("cve-token"),
            Some(root.join("dispatch/cve-token"))
        );

        unsafe { std::env::remove_var("XDG_CONFIG_HOME") };
        let _ = std::fs::remove_dir_all(&root);
    }
}
