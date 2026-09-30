use std::collections::BTreeSet;
use std::path::PathBuf;

use pkg_sandbox::{Command, NetMode};

use crate::canonical::is_reserved_env_key;
use crate::error::Error;

/// A declared, sandbox-runnable build recipe.
///
/// `source_tree` must be an absolute path: every phase runs in a fresh
/// sandbox and the path is interpreted in the sandbox's own filesystem
/// view; relative paths are ambiguous and rejected at validation.
///
/// `env` is layered on top of the canonical reproducibility-friendly
/// base (e.g. `SOURCE_DATE_EPOCH`, `LANG=C.UTF-8`) inside `run`. Per-key
/// duplicates are rejected.
///
/// `net` is plan-wide. The runner tightens it per phase: `Loopback` is
/// honored for `Configure` only; `Build` and `Install` always run with
/// `NetMode::None`. `Check` always runs with `NetMode::Loopback` -- it
/// runs after the reproducibility gate, so a private lo cannot reach the
/// artifact, and test suites that stand up a shim daemon on 127.0.0.1
/// need it. `NetMode::Full` is allowed but is a reproducibility-CI flag,
/// not a hard reject.
#[derive(Debug, Clone)]
pub struct BuildPlan {
    /// Path of the unpacked source tree as the build phases see
    /// it. When `work_dir` is set, this is the *in-sandbox* path
    /// (typically `/build`) and is the same across hosts and
    /// repro-gate attempts. When `work_dir` is None, it's the
    /// host path the caller picked.
    pub source_tree: PathBuf,
    pub phases: Vec<Phase>,
    pub env: Vec<(String, String)>,
    pub net: NetMode,
    pub sysroot: Option<PathBuf>,
    /// Optional host directory pkg-sandbox should pivot into the
    /// sandbox at `/build`. When set, pkg-build uses post-pivot
    /// paths (`/build`, `/build/staging/<rel>`) for the in-sandbox
    /// view of DESTDIR, working_dir, and landlock fs_allow -- so
    /// every string the build embeds in delivered files is host-
    /// invariant. The staging path the caller hands to `run`
    /// stays host-side (used for the post-build `walk_staging`).
    pub work_dir: Option<PathBuf>,
}

/// A single, non-fatal test-suite run against an already-built tree.
///
/// Unlike a [`BuildPlan`] phase, [`run_check`](crate::run_check) never
/// turns a non-zero exit into an error: the package's own test suite is
/// advisory data, not a build gate. The caller (the autobuilder, post
/// reproducibility-gate) renders `command` from the build-system probe's
/// `check` block and points `work_dir`/`source_tree` at the retained
/// build tree. `command` carries any working-directory shim itself (the
/// probe wrapper cds into `$build_dir`), so pkg-build runs it verbatim.
#[derive(Debug, Clone)]
pub struct CheckPlan {
    /// In-sandbox source tree path the suite runs in (matches a
    /// `BuildPlan.source_tree`: `/build` when `work_dir` is set).
    pub source_tree: PathBuf,
    pub command: Command,
    pub env: Vec<(String, String)>,
    /// Inert. The check run resolves to `NetMode::Loopback` regardless,
    /// exactly as a `Phase::Check` would. Kept so the struct still mirrors
    /// `BuildPlan` field-for-field.
    pub net: NetMode,
    pub sysroot: Option<PathBuf>,
    /// Host directory pkg-sandbox pivots to `/build` (the retained
    /// build tree). Mirrors `BuildPlan.work_dir`.
    pub work_dir: Option<PathBuf>,
    pub hostname: Option<String>,
    /// Host directory the pivot scratch mountpoint is created under.
    /// Mirrors `SandboxSpec::scratch_base`; `None` leaves it on
    /// `std::env::temp_dir()`. A runner that drives many checks should
    /// name a filesystem it controls -- see the field docs on
    /// `pkg_sandbox::SandboxSpec::scratch_base` for why /tmp is a trap.
    pub scratch_base: Option<PathBuf>,
}

/// One phase of a build plan.
///
/// Configure/Build/Check/Install carry a `pkg_sandbox::Command`. `Lua`
/// is the escape hatch for cases the four standard phases cannot express.
#[derive(Debug, Clone)]
pub enum Phase {
    /// Configure-style phase. May use `NetMode::Loopback` if the plan asks.
    Configure(Command),
    /// Compile phase. Network is forced off regardless of plan.net.
    Build(Command),
    /// Test phase. Always gets a private loopback (`NetMode::Loopback`)
    /// regardless of plan.net -- lifted from None so suites can run a
    /// shim daemon on 127.0.0.1, clamped from Full because the host
    /// network stays out of reach.
    Check(Command),
    /// Install phase. Network is forced off; the phase env gets
    /// `DESTDIR=<staging>` overlaid on top of the canonical+plan env.
    Install(Command),
    /// Runs host-side in a memory- and instruction-capped pkg-lua sandbox;
    /// no landlock/seccomp and no timeout beyond the instruction cap.
    Lua(LuaScript),
}

impl Phase {
    pub fn name(&self) -> &'static str {
        match self {
            Phase::Configure(_) => "configure",
            Phase::Build(_) => "build",
            Phase::Check(_) => "check",
            Phase::Install(_) => "install",
            Phase::Lua(_) => "lua",
        }
    }
}

/// A named Lua script run by [`Phase::Lua`].
#[derive(Debug, Clone)]
pub struct LuaScript {
    pub name: String,
    pub source: String,
}

impl BuildPlan {
    /// Static validation of plan shape. Does not touch the filesystem
    /// or attempt to execute anything.
    pub fn validate(&self) -> Result<(), Error> {
        if self.phases.is_empty() {
            return Err(Error::EmptyPhases);
        }
        if !self.source_tree.is_absolute() {
            return Err(Error::SourceTreeNotAbsolute(self.source_tree.clone()));
        }
        for (i, phase) in self.phases.iter().enumerate() {
            let cmd = match phase {
                Phase::Configure(c) | Phase::Build(c) | Phase::Check(c) | Phase::Install(c) => {
                    Some(c)
                }
                Phase::Lua(_) => None,
            };
            if let Some(cmd) = cmd {
                if cmd.program.as_os_str().is_empty() {
                    return Err(Error::EmptyProgram {
                        phase_index: i,
                        phase_name: phase.name(),
                    });
                }
            }
        }
        validate_env(&self.env)
    }
}

impl CheckPlan {
    /// Same env and program rules as [`BuildPlan::validate`], for the lone check command.
    pub fn validate(&self) -> Result<(), Error> {
        if self.command.program.as_os_str().is_empty() {
            return Err(Error::EmptyProgram {
                phase_index: 0,
                phase_name: "check",
            });
        }
        validate_env(&self.env)
    }
}

fn validate_env(env: &[(String, String)]) -> Result<(), Error> {
    let mut seen = BTreeSet::new();
    for (i, (k, v)) in env.iter().enumerate() {
        if k.is_empty() {
            return Err(Error::EnvKeyEmpty { index: i });
        }
        if k.contains('=') || k.contains('\0') {
            return Err(Error::EnvKeyInvalid { key: k.clone() });
        }
        if v.contains('\0') {
            return Err(Error::EnvValueInvalid { key: k.clone() });
        }
        if !seen.insert(k.clone()) {
            return Err(Error::EnvDuplicate { key: k.clone() });
        }
        if is_reserved_env_key(k) {
            return Err(Error::EnvOverridesReserved { key: k.clone() });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cmd(program: &str) -> Command {
        Command::new(program)
    }

    fn minimal_plan() -> BuildPlan {
        BuildPlan {
            source_tree: PathBuf::from("/src"),
            phases: vec![Phase::Build(cmd("/usr/bin/make"))],
            env: Vec::new(),
            net: NetMode::None,
            sysroot: None,
            work_dir: None,
        }
    }

    #[test]
    fn minimal_plan_validates() {
        minimal_plan().validate().unwrap();
    }

    #[test]
    fn empty_phases_rejected() {
        let mut p = minimal_plan();
        p.phases.clear();
        assert!(matches!(p.validate(), Err(Error::EmptyPhases)));
    }

    #[test]
    fn relative_source_tree_rejected() {
        let mut p = minimal_plan();
        p.source_tree = PathBuf::from("src");
        match p.validate() {
            Err(Error::SourceTreeNotAbsolute(got)) => assert_eq!(got, PathBuf::from("src")),
            other => panic!("expected SourceTreeNotAbsolute, got {other:?}"),
        }
    }

    #[test]
    fn empty_program_rejected_in_each_command_phase() {
        for (mk, expected_name) in [
            (Phase::Configure(cmd("")) as Phase, "configure"),
            (Phase::Build(cmd("")), "build"),
            (Phase::Check(cmd("")), "check"),
            (Phase::Install(cmd("")), "install"),
        ] {
            let mut p = minimal_plan();
            p.phases = vec![mk];
            match p.validate() {
                Err(Error::EmptyProgram {
                    phase_index: 0,
                    phase_name,
                }) => assert_eq!(phase_name, expected_name),
                other => panic!("expected EmptyProgram for {expected_name}, got {other:?}"),
            }
        }
    }

    #[test]
    fn lua_only_plan_validates() {
        let mut p = minimal_plan();
        p.phases = vec![Phase::Lua(LuaScript {
            name: "post-install".into(),
            source: "-- noop\n".into(),
        })];
        p.validate().unwrap();
    }

    #[test]
    fn empty_env_key_rejected() {
        let mut p = minimal_plan();
        p.env = vec![("".into(), "v".into())];
        assert!(matches!(p.validate(), Err(Error::EnvKeyEmpty { index: 0 })));
    }

    #[test]
    fn env_key_with_equals_rejected() {
        let mut p = minimal_plan();
        p.env = vec![("A=B".into(), "v".into())];
        match p.validate() {
            Err(Error::EnvKeyInvalid { key }) => assert_eq!(key, "A=B"),
            other => panic!("expected EnvKeyInvalid, got {other:?}"),
        }
    }

    #[test]
    fn env_key_with_nul_rejected() {
        let mut p = minimal_plan();
        p.env = vec![("A\0B".into(), "v".into())];
        match p.validate() {
            Err(Error::EnvKeyInvalid { key }) => assert_eq!(key, "A\0B"),
            other => panic!("expected EnvKeyInvalid, got {other:?}"),
        }
    }

    #[test]
    fn env_value_with_nul_rejected() {
        let mut p = minimal_plan();
        p.env = vec![("A".into(), "v\0w".into())];
        match p.validate() {
            Err(Error::EnvValueInvalid { key }) => assert_eq!(key, "A"),
            other => panic!("expected EnvValueInvalid, got {other:?}"),
        }
    }

    #[test]
    fn duplicate_env_key_rejected() {
        let mut p = minimal_plan();
        p.env = vec![("A".into(), "1".into()), ("A".into(), "2".into())];
        match p.validate() {
            Err(Error::EnvDuplicate { key }) => assert_eq!(key, "A"),
            other => panic!("expected EnvDuplicate, got {other:?}"),
        }
    }

    #[test]
    fn phase_names_are_stable() {
        assert_eq!(Phase::Configure(cmd("/x")).name(), "configure");
        assert_eq!(Phase::Build(cmd("/x")).name(), "build");
        assert_eq!(Phase::Check(cmd("/x")).name(), "check");
        assert_eq!(Phase::Install(cmd("/x")).name(), "install");
        assert_eq!(
            Phase::Lua(LuaScript {
                name: "n".into(),
                source: "".into()
            })
            .name(),
            "lua"
        );
    }

    #[test]
    fn reserved_env_keys_are_rejected() {
        for key in [
            "LC_ALL", "LANG", "TZ", "PATH", "HOME", "PWD", "DESTDIR", "RANLIB",
        ] {
            let mut p = minimal_plan();
            p.env = vec![(key.into(), "x".into())];
            match p.validate() {
                Err(Error::EnvOverridesReserved { key: got }) => assert_eq!(got, key),
                other => panic!("expected EnvOverridesReserved for {key}, got {other:?}"),
            }
        }
    }

    #[test]
    fn non_reserved_env_keys_are_accepted() {
        let mut p = minimal_plan();
        p.env = vec![
            ("CFLAGS".into(), "-O2".into()),
            ("SOURCE_DATE_EPOCH".into(), "0".into()),
            ("CC".into(), "clang".into()),
            ("ARFLAGS".into(), "cr".into()),
            ("AR_FLAGS".into(), "cr".into()),
        ];
        p.validate().unwrap();
    }

    fn minimal_check_plan() -> CheckPlan {
        CheckPlan {
            source_tree: PathBuf::from("/build"),
            command: cmd("/usr/bin/make"),
            env: Vec::new(),
            net: NetMode::None,
            sysroot: None,
            work_dir: None,
            hostname: None,
            scratch_base: None,
        }
    }

    #[test]
    fn check_plan_env_rules_match_build_plan() {
        let cases: Vec<Vec<(String, String)>> = vec![
            vec![("PATH".into(), "/x".into())],
            vec![("LANG".into(), "de_DE".into())],
            vec![("DESTDIR".into(), "/s".into())],
            vec![("A".into(), "1".into()), ("A".into(), "2".into())],
            vec![("A".into(), "v\0w".into())],
            vec![("".into(), "v".into())],
            vec![("A=B".into(), "v".into())],
        ];
        for env in cases {
            let mut b = minimal_plan();
            b.env = env.clone();
            let mut c = minimal_check_plan();
            c.env = env.clone();
            let (be, ce) = (b.validate().unwrap_err(), c.validate().unwrap_err());
            assert_eq!(format!("{be:?}"), format!("{ce:?}"), "env {env:?}");
        }
    }

    #[test]
    fn check_plan_empty_program_rejected() {
        let mut c = minimal_check_plan();
        c.command = cmd("");
        assert!(matches!(
            c.validate(),
            Err(Error::EmptyProgram { phase_index: 0, phase_name: "check" })
        ));
    }

    #[test]
    fn minimal_check_plan_validates() {
        let mut c = minimal_check_plan();
        c.env = vec![("SOURCE_DATE_EPOCH".into(), "1".into())];
        c.validate().unwrap();
    }

    #[test]
    fn netmode_full_is_accepted_with_a_flag_comment_only() {
        let mut p = minimal_plan();
        p.net = NetMode::Full;
        p.validate().unwrap();
    }
}
