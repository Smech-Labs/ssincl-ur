// SPDX-License-Identifier: GPL-3.0-or-later
use std::{fs, os::unix::fs::symlink, process::{Command, Output}};
use tempfile::TempDir;

const DAY: u64 = 86_400;

struct Fixture(TempDir);

impl Fixture {
    fn new() -> Self {
        let f = Self(tempfile::tempdir().unwrap());
        f.candidate("generation-1", "first lock");
        fs::write(f.0.path().join("job"), concat!(
            "fail=$1; shift\n",
            "for arg do last=$arg; done\n",
            "printf '%s\\n' \"$last\" >> calls\n",
            "test \"$last\" != \"$fail\"\n",
        )).unwrap();
        f
    }

    fn candidate(&self, generation: &str, lock: &str) {
        let base = self.0.path().join(generation);
        fs::create_dir(&base).unwrap();
        fs::write(base.join("dag.toml"), "first dag").unwrap();
        fs::write(base.join("stage0.lock"), lock).unwrap();
        let pointer = self.0.path().join("candidate");
        if pointer.is_symlink() {
            fs::remove_file(&pointer).unwrap();
        }
        symlink(base, pointer).unwrap();
    }

    fn tick(&self, interval: &str, now: u64, fail: &str) -> Output {
        let config = self.0.path().join("cycle.toml");
        fs::write(&config, format!(r#"
interval_days = {interval}
state_dir = "state"
candidate_base = "candidate"
package_import = ["/bin/sh", "job", "{fail}", "import"]
stage0_command = ["/bin/sh", "job", "{fail}"]
"#)).unwrap();
        Command::new(env!("CARGO_BIN_EXE_ssincl-cycle"))
            .arg(config).args(["--now", &now.to_string()]).output().unwrap()
    }

    fn success(&self, interval: &str, now: u64) -> String {
        let out = self.tick(interval, now, "none");
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).unwrap()
    }

    fn calls(&self) -> Vec<String> {
        fs::read_to_string(self.0.path().join("calls")).unwrap_or_default()
            .lines().map(str::to_owned).collect()
    }

    fn count(&self, call: &str) -> usize {
        self.calls().iter().filter(|s| *s == call).count()
    }

    fn state(&self) -> serde_json::Value {
        serde_json::from_slice(&fs::read(self.0.path().join("state/cycle.json")).unwrap()).unwrap()
    }
}

#[test]
fn daily_import_reuses_unchanged_toolchain_and_builds_a_new_candidate() {
    let f = Fixture::new();
    f.success("1", 0);
    f.success("1", DAY - 1);
    assert!(f.success("1", DAY).contains("toolchain unchanged"));
    assert_eq!(f.calls(), ["import", "keygen", "fetch", "build", "--selftest", "import"]);
    f.candidate("generation-2", "changed lock");
    f.success("1", 2 * DAY);
    assert_eq!(f.count("build"), 2);
    f.candidate("generation-3", "changed lock");
    assert!(f.success("1", 3 * DAY).contains("toolchain unchanged"));
    assert_eq!(f.count("build"), 2, "moving identical pins is not an update");
}

#[test]
fn checks_interval_limits_and_thirty_day_boundary() {
    let f = Fixture::new();
    for days in ["0", "31", "true", "2.5"] {
        assert_eq!(f.tick(days, 0, "none").status.code(), Some(2));
    }
    assert!(f.calls().is_empty());
    f.success("30", 0);
    f.success("30", 30 * DAY - 1);
    assert_eq!(f.count("import"), 1);
    f.success("30", 30 * DAY);
    assert_eq!(f.count("import"), 2);
    assert_eq!(f.state()["window"]["started_at"], 30 * DAY);
}

#[test]
fn retrying_toolchain_does_not_shift_its_next_window_relative_to_packages() {
    let f = Fixture::new();
    assert_eq!(f.tick("1", 0, "--selftest").status.code(), Some(1));
    assert!(f.state()["last_validated"].is_null());
    f.success("1", 3600);
    assert_eq!(f.count("import"), 1);
    assert_eq!(f.state()["window"]["started_at"], 0);
    f.candidate("generation-2", "changed lock");
    f.success("1", DAY);
    assert_eq!(f.count("import"), 2);
    assert_eq!(f.count("build"), 3, "new toolchain must be decided on the same boundary");
    assert_eq!(f.state()["window"]["started_at"], DAY);
}

#[test]
fn retrying_import_does_not_shift_its_next_window_relative_to_toolchain() {
    let f = Fixture::new();
    assert_eq!(f.tick("1", 0, "import").status.code(), Some(1));
    f.success("1", 3600);
    assert_eq!(f.count("--selftest"), 1);
    f.candidate("generation-2", "changed lock");
    f.success("1", DAY);
    assert_eq!(f.count("--selftest"), 2);
    assert_eq!(f.count("import"), 3, "import must run on the same boundary as toolchain");
}

#[test]
fn retries_keep_original_candidate_when_the_approved_pointer_advances() {
    let f = Fixture::new();
    assert_eq!(f.tick("1", 0, "--selftest").status.code(), Some(1));
    f.candidate("generation-2", "changed lock");
    f.success("1", 3600);
    let state = f.state();
    assert!(state["last_validated"]["base"].as_str().unwrap().ends_with("generation-1"));
    f.success("1", DAY);
    assert!(f.state()["last_validated"]["base"].as_str().unwrap().ends_with("generation-2"));
}

#[test]
fn in_place_changes_to_a_validated_candidate_are_refused() {
    let f = Fixture::new();
    f.success("1", 0);
    fs::write(f.0.path().join("generation-1/stage0.lock"), "changed lock").unwrap();
    let out = f.tick("1", DAY, "none");
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("new candidate directory"));
    assert_eq!(f.count("build"), 1);
}

#[test]
fn a_broken_toolchain_does_not_hold_the_next_intake_window_open() {
    let f = Fixture::new();
    assert_eq!(f.tick("1", 0, "--selftest").status.code(), Some(1));
    f.candidate("generation-2", "fixed lock");
    f.success("1", DAY);
    assert_eq!(f.count("import"), 2);
    let state = f.state();
    assert_eq!(state["window"]["started_at"], DAY);
    assert!(state["last_validated"]["base"].as_str().unwrap().ends_with("generation-2"));
}

#[test]
fn lock_prevents_overlapping_runs() {
    let f = Fixture::new();
    let state = f.0.path().join("state");
    fs::create_dir(&state).unwrap();
    let lock = fs::File::create(state.join("cycle.lock")).unwrap();
    lock.lock().unwrap();
    f.success("1", 0);
    assert!(f.calls().is_empty());
}
