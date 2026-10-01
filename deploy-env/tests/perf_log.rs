use std::path::PathBuf;

use deploy_env::perf_log;

const PERF_LOG_VAR: &str = "UR_PERF_LOG";

fn scratch(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("deploy-env-perf-log-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join(name);
    let _ = std::fs::remove_file(&p);
    p
}

fn set(v: &std::ffi::OsStr) {
    // SAFETY: this test binary has a single test, so no other thread reads the environment.
    unsafe { std::env::set_var(PERF_LOG_VAR, v) };
}

#[test]
fn perf_log_appends_only_when_the_variable_names_a_writable_file() {
    let log = scratch("perf.log");
    std::fs::write(&log, "pre-existing\n").unwrap();
    set(log.as_os_str());
    perf_log("first line");
    perf_log("second line");
    let text = std::fs::read_to_string(&log).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 3, "{text:?}");
    assert_eq!(lines[0], "pre-existing");
    for (got, want) in lines[1..].iter().zip(["first line", "second line"]) {
        let (ms, rest) = got.split_once(' ').unwrap();
        assert!(!ms.is_empty() && ms.bytes().all(|b| b.is_ascii_digit()), "{got:?}");
        assert!(ms.parse::<u128>().unwrap() > 0, "{got:?}");
        assert_eq!(rest, want);
    }

    set("".as_ref());
    perf_log("dropped");
    assert_eq!(std::fs::read_to_string(&log).unwrap(), text);

    let missing_dir = scratch("absent").join("no-such-dir").join("perf.log");
    set(missing_dir.as_os_str());
    perf_log("swallowed");
    assert!(!missing_dir.exists());

    // SAFETY: as above.
    unsafe { std::env::remove_var(PERF_LOG_VAR) };
    perf_log("dropped too");
    assert_eq!(std::fs::read_to_string(&log).unwrap(), text);
}
