use std::collections::BTreeSet;
use std::path::PathBuf;

use pkg_sandbox::{BindMount, Command, NetMode};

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
/// honored for `Configure` only; `Build`, `Check`, and `Install` always
/// run with `NetMode::None`. `NetMode::Full` is allowed but is a
/// reproducibility-CI flag, not a hard reject.
#[derive(Debug, Clone)]
pub struct BuildPlan {
    /// Path of the unpacked source tree as the build phases see it.
    /// When `bind_mounts` maps a host work directory into the
    /// sandbox at a canonical target (typically `/build`), this is
    /// the *in-namespace* path -- the same on every host, so any
    /// flag text or recorded cwd that includes it stays
    /// reproducible. Without `bind_mounts`, it is the host path
    /// directly.
    pub source_tree: PathBuf,
    pub phases: Vec<Phase>,
    pub env: Vec<(String, String)>,
    pub net: NetMode,
    /// Optional pre-assembled sysroot. See SandboxSpec::sysroot;
    /// pkg-build threads this into spec.sysroot.
    pub sysroot: Option<PathBuf>,
    /// Bind-mounts the sandbox applies in the child's mount
    /// namespace. The autobuilder populates a single entry that
    /// maps the host's per-job work directory onto a canonical
    /// in-namespace path (e.g. `/build`), so embedded build paths
    /// (CFLAGS argument text, libtool `.la` files, pkg-config
    /// `.pc`, `getcwd()` captures, DWARF `__FILE__` macros) become
    /// host-invariant. Empty for callers that don't need the
    /// remapping; pkg-build then uses host paths directly and the
    /// behaviour matches the pre-bind-mounts world.
    pub bind_mounts: Vec<BindMount>,
}

/// One phase of a build plan.
///
/// Configure/Build/Check/Install carry a `pkg_sandbox::Command`. `Lua`
/// is the escape hatch for cases the four standard phases cannot
/// express; the inner `LuaScript` is a placeholder until `pkg-lua` is
/// implemented and `LuaScript` becomes a re-export of that crate's
/// script type.
#[derive(Debug, Clone)]
pub enum Phase {
    /// Configure-style phase. May use `NetMode::Loopback` if the plan asks.
    Configure(Command),
    /// Compile phase. Network is forced off regardless of plan.net.
    Build(Command),
    /// Test phase. Network is forced off regardless of plan.net.
    Check(Command),
    /// Install phase. Network is forced off; the phase env gets
    /// `DESTDIR=<staging>` overlaid on top of the canonical+plan env.
    Install(Command),
    /// Lua escape hatch. Not implemented yet -- runs return
    /// `Error::LuaUnimplemented` until `pkg-lua` exposes a Script API.
    Lua(LuaScript),
}

impl Phase {
    /// Lowercase phase name: `"configure"`, `"build"`, `"check"`,
    /// `"install"`, or `"lua"`. Used in log banners and error
    /// messages.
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

/// Placeholder for a Lua phase script.
///
/// Will be replaced by a re-export from `pkg-lua` once that crate
/// exposes a Script API.
#[derive(Debug, Clone)]
pub struct LuaScript {
    /// Human-readable script name; appears in log banners.
    pub name: String,
    /// Lua source code to execute.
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
        let mut seen = BTreeSet::new();
        for (i, (k, v)) in self.env.iter().enumerate() {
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
            bind_mounts: Vec::new(),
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
            "LANG", "TZ", "PATH", "DESTDIR", "ARFLAGS", "AR_FLAGS", "RANLIB",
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
        ];
        p.validate().unwrap();
    }

    #[test]
    fn netmode_full_is_accepted_with_a_flag_comment_only() {
        let mut p = minimal_plan();
        p.net = NetMode::Full;
        p.validate().unwrap();
    }
}
