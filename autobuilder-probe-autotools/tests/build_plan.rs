//! Build-plan shape, ownership claims, and determinism.

use std::path::PathBuf;

use autobuilder_core::{BuildEnv, PathPattern, Probe};
use autobuilder_probe_autotools::probe;
use pkg_build::Phase;
use pkg_sandbox::NetMode;

fn env() -> BuildEnv {
    BuildEnv {
        extra_env: Vec::new(),
        source_date_epoch: 1_700_000_000,
        arch: "x86_64".to_string(),
        staging: PathBuf::from("/staging"),
        sysroot: None,
        probe_args: Vec::new(),
        libdir: "lib64".into(),
        serial: false,
    }
}

#[test]
fn build_plan_has_configure_build_install_in_order() {
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    assert_eq!(p.phases.len(), 3);
    assert!(matches!(p.phases[0], Phase::Configure(_)));
    assert!(matches!(p.phases[1], Phase::Build(_)));
    assert!(matches!(p.phases[2], Phase::Install(_)));
}

#[test]
fn build_plan_source_tree_is_absolute_and_validates() {
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    p.validate().expect("plan must validate");
    assert_eq!(p.source_tree, PathBuf::from("/src/foo"));
}

#[test]
fn build_plan_net_is_none() {
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    assert!(matches!(p.net, NetMode::None));
}

#[test]
fn build_plan_env_carries_source_date_epoch() {
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    let sde = p
        .env
        .iter()
        .find(|(k, _)| k == "SOURCE_DATE_EPOCH")
        .expect("SOURCE_DATE_EPOCH must be propagated");
    assert_eq!(sde.1, "1700000000");
}

#[test]
fn build_plan_env_layers_extra_env_after_source_date_epoch() {
    // Non-conflicting extra env passes through verbatim.
    let mut e = env();
    e.extra_env
        .push(("MY_CUSTOM_VAR".to_string(), "yes".to_string()));
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &e);
    assert!(
        p.env
            .iter()
            .any(|(k, v)| k == "MY_CUSTOM_VAR" && v == "yes")
    );
}

#[test]
fn build_plan_injects_file_prefix_map_into_cflags_by_default() {
    // With no user CFLAGS, the probe still emits CFLAGS carrying
    // its `-ffile-prefix-map=<src>=. -g -O2` reproducibility default.
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    let cflags = p
        .env
        .iter()
        .find(|(k, _)| k == "CFLAGS")
        .expect("CFLAGS must be set");
    assert_eq!(cflags.1, "-ffile-prefix-map=/src/foo=. -g -O2");
}

#[test]
fn build_plan_injects_file_prefix_map_into_cxxflags_by_default() {
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    let cxxflags = p
        .env
        .iter()
        .find(|(k, _)| k == "CXXFLAGS")
        .expect("CXXFLAGS must be set");
    assert_eq!(cxxflags.1, "-ffile-prefix-map=/src/foo=. -g -O2");
}

#[test]
fn build_plan_injects_build_id_sha1_into_ldflags_by_default() {
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    let ldflags = p
        .env
        .iter()
        .find(|(k, _)| k == "LDFLAGS")
        .expect("LDFLAGS must be set");
    assert_eq!(ldflags.1, "-Wl,--build-id=sha1");
}

#[test]
fn build_plan_user_cflags_are_appended_to_probe_default() {
    let mut e = env();
    e.extra_env
        .push(("CFLAGS".to_string(), "-Werror -fno-omit-frame-pointer".to_string()));
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &e);
    let cflags = p
        .env
        .iter()
        .find(|(k, _)| k == "CFLAGS")
        .expect("CFLAGS must be set");
    // Probe default first (so user can override -O-level etc.);
    // user value second.
    assert_eq!(
        cflags.1,
        "-ffile-prefix-map=/src/foo=. -Werror -fno-omit-frame-pointer"
    );
    // The probe must NOT also emit a duplicate verbatim CFLAGS entry.
    let n = p.env.iter().filter(|(k, _)| k == "CFLAGS").count();
    assert_eq!(n, 1, "CFLAGS appears once, composed");
}

#[test]
fn build_plan_user_cxxflags_are_appended_to_probe_default() {
    let mut e = env();
    e.extra_env
        .push(("CXXFLAGS".to_string(), "-Werror -std=c++20".to_string()));
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &e);
    let cxxflags = p
        .env
        .iter()
        .find(|(k, _)| k == "CXXFLAGS")
        .expect("CXXFLAGS must be set");
    assert_eq!(cxxflags.1, "-ffile-prefix-map=/src/foo=. -Werror -std=c++20");
    // User CXXFLAGS is composed, not passed through as a duplicate.
    let n = p.env.iter().filter(|(k, _)| k == "CXXFLAGS").count();
    assert_eq!(n, 1, "CXXFLAGS appears once, composed");
}

#[test]
fn build_plan_user_ldflags_are_appended_to_probe_default() {
    let mut e = env();
    e.extra_env
        .push(("LDFLAGS".to_string(), "-Wl,-z,now".to_string()));
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &e);
    let ldflags = p
        .env
        .iter()
        .find(|(k, _)| k == "LDFLAGS")
        .expect("LDFLAGS must be set");
    assert_eq!(ldflags.1, "-Wl,--build-id=sha1 -Wl,-z,now");
    let n = p.env.iter().filter(|(k, _)| k == "LDFLAGS").count();
    assert_eq!(n, 1);
}

#[test]
fn build_plan_is_deterministic() {
    let a = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    let b = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    assert_eq!(a.source_tree, b.source_tree);
    assert_eq!(a.env, b.env);
    assert_eq!(a.phases.len(), b.phases.len());
    for (pa, pb) in a.phases.iter().zip(b.phases.iter()) {
        match (pa, pb) {
            (Phase::Configure(ca), Phase::Configure(cb))
            | (Phase::Build(ca), Phase::Build(cb))
            | (Phase::Install(ca), Phase::Install(cb)) => {
                assert_eq!(ca, cb);
            }
            _ => panic!("phase shape diverged"),
        }
    }
}

#[test]
fn configure_phase_invokes_source_tree_configure_with_fhs_prefixes() {
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    let cmd = match &p.phases[0] {
        Phase::Configure(c) => c,
        _ => unreachable!(),
    };
    assert_eq!(cmd.program, PathBuf::from("/src/foo/configure"));
    assert!(cmd.args.iter().any(|a| a == "--prefix=/usr"));
    assert!(cmd.args.iter().any(|a| a == "--sysconfdir=/etc"));
    assert!(cmd.args.iter().any(|a| a == "--localstatedir=/var"));
    // Default env returns libdir=lib64 (urlinux x86_64 convention).
    assert!(cmd.args.iter().any(|a| a == "--libdir=/usr/lib64"));
}

#[test]
fn configure_phase_threads_env_libdir() {
    let mut e = env();
    e.libdir = "lib".into();
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &e);
    let cmd = match &p.phases[0] {
        Phase::Configure(c) => c,
        _ => unreachable!(),
    };
    assert!(cmd.args.iter().any(|a| a == "--libdir=/usr/lib"));
    assert!(!cmd.args.iter().any(|a| a == "--libdir=/usr/lib64"));
}

#[test]
fn configure_phase_passes_build_and_host_triples_from_env_arch() {
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    let cmd = match &p.phases[0] {
        Phase::Configure(c) => c,
        _ => unreachable!(),
    };
    assert!(cmd.args.iter().any(|a| a == "--build=x86_64-pc-linux-gnu"));
    assert!(cmd.args.iter().any(|a| a == "--host=x86_64-pc-linux-gnu"));
}

#[test]
fn install_phase_runs_make_install() {
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    let cmd = match &p.phases[2] {
        Phase::Install(c) => c,
        _ => unreachable!(),
    };
    assert_eq!(cmd.program, PathBuf::from("/usr/bin/make"));
    assert_eq!(
        cmd.args,
        vec![
            "DESTDIR=/staging".to_string(),
            "-j4".to_string(),
            "install".to_string(),
        ]
    );
}

#[test]
fn build_phase_uses_minus_j4_by_default() {
    // Parallel-by-default: cuts gcc / glibc wall-clock by 5-8x.
    // Reproducibility gate catches races; designer's
    // `repro-retry-serial` mutation rule then forces serial on
    // a per-recipe basis.
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    let cmd = match &p.phases[1] {
        Phase::Build(c) => c,
        _ => unreachable!(),
    };
    assert_eq!(cmd.program, PathBuf::from("/usr/bin/make"));
    assert_eq!(cmd.args, vec!["-j4".to_string()]);
}

#[test]
fn build_and_install_phases_omit_minus_j_when_env_serial_is_true() {
    // The repro-retry-serial path: designer flips env.serial
    // and the probe collapses to plain `make` + `make install`.
    let mut e = env();
    e.serial = true;
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &e);
    let build = match &p.phases[1] {
        Phase::Build(c) => c,
        _ => unreachable!(),
    };
    assert!(
        build.args.is_empty(),
        "serial build must omit -j; got {:?}",
        build.args
    );
    let install = match &p.phases[2] {
        Phase::Install(c) => c,
        _ => unreachable!(),
    };
    assert_eq!(install.args, vec!["DESTDIR=/staging".to_string(), "install".to_string()]);
}

#[test]
fn configure_phase_appends_probe_args_after_defaults() {
    let mut e = env();
    e.probe_args = vec!["--disable-shared".to_string(), "--with-foo=bar".to_string()];
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &e);
    let cmd = match &p.phases[0] {
        Phase::Configure(c) => c,
        _ => unreachable!(),
    };
    let last_two = &cmd.args[cmd.args.len() - 2..];
    assert_eq!(
        last_two,
        &["--disable-shared".to_string(), "--with-foo=bar".to_string()]
    );
    assert!(cmd.args.iter().any(|a| a == "--prefix=/usr"));
}

#[test]
fn configure_phase_empty_probe_args_is_no_op() {
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    let cmd = match &p.phases[0] {
        Phase::Configure(c) => c,
        _ => unreachable!(),
    };
    assert!(cmd.args.last().unwrap().starts_with("--host="));
}

#[test]
fn owned_files_covers_fhs_install_roots() {
    let claims = probe().owned_files(&PathBuf::from("/src/foo"));
    assert!(claims.contains(&PathPattern::new("/usr/**")));
    assert!(claims.contains(&PathPattern::new("/etc/**")));
    assert!(claims.contains(&PathPattern::new("/var/**")));
}
