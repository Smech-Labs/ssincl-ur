use std::path::PathBuf;

use autobuilder_core::fixtures::build_env as env;
use autobuilder_core::{Probe, ProbePolicy};
use autobuilder_probe_gem::probe;
use pkg_build::Phase;
use pkg_sandbox::NetMode;

fn plan() -> pkg_build::BuildPlan {
    probe().build_plan(&PathBuf::from("/src/foo"), &env())
}

/// The install phase is a wrapper: `/bin/sh -c <script>`.
fn install_script(p: &pkg_build::BuildPlan) -> String {
    let cmd = match &p.phases[0] {
        Phase::Install(c) => c,
        _ => unreachable!(),
    };
    assert_eq!(cmd.program, PathBuf::from("/bin/sh"));
    assert_eq!(cmd.args[0], "-c");
    cmd.args[1].clone()
}

#[test]
fn plan_is_install_only() {
    let p = plan();
    assert_eq!(p.phases.len(), 1);
    assert!(matches!(p.phases[0], Phase::Install(_)));
}

#[test]
fn plan_validates() {
    plan().validate().unwrap();
}

#[test]
fn plan_net_is_none() {
    assert!(matches!(plan().net, NetMode::None));
}

/// data.tar.gz is rebuilt from the (patched) tree: every file and symlink
/// but the spec and the scratch dir, sorted, with every header field a
/// build could vary pinned; checksums and signatures are not carried.
#[test]
fn install_rebuilds_the_gem_from_the_tree_reproducibly() {
    let s = install_script(&plan());
    let (pack, _) = s.split_once(" && exec ").expect(&s);
    assert_eq!(
        pack,
        "cd '/src/foo' && mkdir .gem-build && \
         find . -path ./.gem-build -prune -o -path ./metadata.gz -o \\( -type f -o -type l \\) -print \
         | sed 's,^[.]/,,' | LC_ALL=C sort > .gem-build/files && \
         tar --format=ustar --no-recursion --verbatim-files-from --mtime=@'1700000000' \
         --owner=0 --group=0 --numeric-owner -cf .gem-build/data.tar -T .gem-build/files && \
         gzip -9n .gem-build/data.tar && \
         tar --format=ustar --mtime=@'1700000000' --owner=0 --group=0 --numeric-owner \
         -cf .gem-build/source.gem metadata.gz -C .gem-build data.tar.gz"
    );
    assert!(!s.contains("checksums.yaml.gz") && !s.contains(".sig"), "{s}");
}

#[test]
fn install_runs_gem_install_locally_into_the_build_root() {
    let s = install_script(&plan());
    let exec = s.split(" && exec ").nth(1).expect(&s);
    assert_eq!(
        exec,
        "'/usr/bin/gem' 'install' '--local' '--ignore-dependencies' '--no-document' \
         '--no-user-install' '--build-root' '/staging' '/src/foo/.gem-build/source.gem' '--'"
    );
}

#[test]
fn probe_args_reach_every_extconf_after_the_separator() {
    let mut e = env();
    e.probe_args = vec!["--use-system-libraries".to_string()];
    let s = install_script(&probe().build_plan(&PathBuf::from("/src/foo"), &e));
    assert!(s.ends_with("'--' '--use-system-libraries'"), "{s}");
}

/// mkmf merges CFLAGS/LDFLAGS from the environment into the Makefile it
/// writes, so the exported floor is the whole lever for a C extension.
#[test]
fn plan_env_exports_the_floor_mkmf_reads() {
    let p = plan();
    let get = |k: &str| {
        p.env
            .iter()
            .find(|(key, _)| key == k)
            .map(|(_, v)| v.clone())
            .unwrap_or_default()
    };
    let cflags = get("CFLAGS");
    assert!(cflags.contains("-frandom-seed=demo-1.0"), "{cflags}");
    assert!(cflags.contains("-fstack-protector-strong"), "{cflags}");
    assert!(get("LDFLAGS").contains("--build-id=sha1"), "{}", get("LDFLAGS"));
    assert!(!p.env.iter().any(|(k, _)| k == "MAKEFLAGS"), "MAKEFLAGS breaks rubygems' make call");
}

#[test]
fn plan_propagates_source_date_epoch() {
    assert!(plan()
        .env
        .iter()
        .any(|(k, v)| k == "SOURCE_DATE_EPOCH" && v == "1700000000"));
}

/// A .gem ships no test suite to run against the installed tree.
#[test]
fn declares_no_check_phase() {
    assert!(ProbePolicy::active()
        .check_phase_for("gem", &PathBuf::from("/src/foo"), &env())
        .is_none());
}

/// First, because a gem's payload can carry any other probe's marker.
#[test]
fn ranks_first() {
    assert_eq!(ProbePolicy::active().probe_order().first().map(String::as_str), Some("gem"));
}

#[test]
fn plan_is_deterministic() {
    let a = plan();
    let b = plan();
    assert_eq!(a.env, b.env);
    assert_eq!(install_script(&a), install_script(&b));
}
