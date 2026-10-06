//! The systemctl shell-outs against a fake on PATH; its own test binary because PATH is process-wide.

mod common;

use dispatch_tui::ops::services::{self, Verb};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

const FAKE: &str = r#"#!/bin/sh
echo "$*" >> "$DIR/calls"
case "$*" in
  list-unit-files*)
    [ -e "$DIR/empty" ] && exit 0
    printf 'b.service enabled enabled\ngetty@.service enabled enabled\na.service disabled enabled\n' ;;
  "show *.service *.timer"*)
    [ -e "$DIR/empty" ] && exit 0
    printf 'Id=b.service\nDescription=Ur Project b\n\nId=other.service\nDescription=Someone else\n\nId=a.service\nDescription=Ur Project a\n' ;;
  show*)
    printf 'Id=b.service\nDescription=Ur Project b\nActiveState=active\nSubState=running\n\nId=a.service\nDescription=Ur Project a\nActiveState=inactive\nSubState=dead\n' ;;
  *restart*)
    echo "Failed to restart a.service: Interactive authentication required." >&2
    exit 1 ;;
  *start*) exit 0 ;;
esac
"#;

fn calls(dir: &Path) -> Vec<String> {
    let text = std::fs::read_to_string(dir.join("calls")).unwrap_or_default();
    std::fs::remove_file(dir.join("calls")).ok();
    text.lines().map(str::to_string).collect()
}

fn script(dir: &Path, name: &str, body: &str) -> std::path::PathBuf {
    let p = dir.join(name);
    std::fs::write(&p, body).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    p
}

#[test]
fn the_systemctl_shell_outs() {
    let d = tempfile::tempdir().unwrap();
    script(
        d.path(),
        "systemctl",
        &FAKE.replace("$DIR", &d.path().display().to_string()),
    );
    unsafe { std::env::set_var("PATH", d.path()) };

    let units = services::units().unwrap();
    let ids: Vec<&str> = units.iter().map(|u| u.id.as_str()).collect();
    assert_eq!(ids, ["a.service", "b.service"]);
    let c = calls(d.path());
    assert_eq!(c.len(), 3, "{c:?}");
    assert!(c[0].starts_with("list-unit-files"), "{c:?}");
    assert!(
        c[1].starts_with("show *.service *.timer b.service a.service --property=Id,Description"),
        "{c:?}"
    );
    assert!(c[2].starts_with("show a.service b.service --property="), "{c:?}");

    let a = &units[0];
    services::control(Verb::Start, a).unwrap();
    assert_eq!(calls(d.path()), ["--no-ask-password --no-block start a.service"]);
    let e = services::control(Verb::Restart, a).unwrap_err().to_string();
    assert!(e.contains("Interactive authentication required"), "{e}");
    assert!(e.contains("50-dispatch-tui.rules"), "{e}");
    assert_eq!(calls(d.path()), ["--no-ask-password --no-block restart a.service"]);

    std::fs::write(d.path().join("empty"), "").unwrap();
    assert!(services::units().unwrap().is_empty());
    assert_eq!(calls(d.path()).len(), 2, "no show of an empty id list");

    std::fs::remove_file(d.path().join("empty")).unwrap();
    let layout = deploy_env::Layout::under(d.path());
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = dispatch_tui::cli::run(
        &["services".to_string()],
        &common::Fake::new(),
        &layout,
        &mut dispatch_tui::cli::Io { out: &mut out, err: &mut err },
    );
    let (out, err) = (String::from_utf8(out).unwrap(), String::from_utf8(err).unwrap());
    assert_eq!(code, std::process::ExitCode::SUCCESS, "{out}{err}");
    let lines: Vec<&str> = out.lines().collect();
    assert!(lines[0].starts_with("UNIT") && lines[0].ends_with("DESCRIPTION"), "{out}");
    assert!(lines[1].starts_with("a ") && lines[1].contains("Ur Project a"), "{out}");
    assert!(lines[2].starts_with("b ") && lines[2].contains("Ur Project b"), "{out}");
    assert!(out.contains("SOCKET"), "{out}");
    calls(d.path());

    std::fs::remove_file(d.path().join("systemctl")).unwrap();
    assert!(services::units().is_err());
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = dispatch_tui::cli::run(
        &["services".to_string()],
        &common::Fake::new(),
        &layout,
        &mut dispatch_tui::cli::Io { out: &mut out, err: &mut err },
    );
    assert_eq!(code, std::process::ExitCode::FAILURE);
    assert!(String::from_utf8(err).unwrap().starts_with("dispatch-tui: "));

    // Named for an allowlisted binary: nothing else is asked its version.
    let chatty = script(
        d.path(),
        "dispatch",
        "#!/bin/sh\necho 'dispatch 1.2.3'\ni=0\nwhile [ $i -lt 3000 ]; do\n  echo 'padding padding padding padding padding padding'\n  i=$((i+1))\ndone\n",
    );
    let mut u = services::parse_show("Id=chatty.service\nDescription=Ur Project chatty\n").remove(0);
    u.exec_path = chatty.display().to_string();
    let t = std::time::Instant::now();
    assert_eq!(services::build_of(&u).installed.as_deref(), Some("1.2.3"));
    assert!(t.elapsed() < std::time::Duration::from_secs(1), "{:?}", t.elapsed());
}
