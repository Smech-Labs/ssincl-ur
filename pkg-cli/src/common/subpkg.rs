//! Bare-name expansion.
//!
//! There is no "main" subpkg in the data model. `bin` is a content class
//! (things under `/usr/bin`) assigned by autobuilder-classify, so a package
//! shipping no executables has no `bin` subpkg at all. Defaulting a bare name
//! to `<name>/bin` therefore refused zlib, bash-completion, linux-kernel-stable
//! and every rustlib crate, and surfaced as a resolver constraint conflict
//! rather than a readable error.
//!
//! A bare name expands to the package's runtime content: every subpkg the repo
//! carries for that name, minus build-derived output, development content, and
//! server daemons. All three are named explicitly when wanted, which is what
//! recipe `[deps]` tokens already require.

use std::collections::BTreeSet;

use pkg_resolve::{Goal, PackageId, PackageSpec, RepoIndex};

use crate::cmd::Error;

/// Every installed `name/subpkg`, the set [`expand_installed`] expands against.
pub fn installed_ids(state: &pkg_state::State) -> BTreeSet<PackageId> {
    state
        .list()
        .map(|(id, _)| PackageId::new(id.name.clone(), id.subpkg.clone()))
        .collect()
}

/// Subpkg classes a bare name never expands to: build-derived output (debug
/// symbols, sources, docs, translations), development content (headers, static
/// archives), and listening daemons.
///
/// `server` is here because a daemon is the one content class whose mere
/// presence changes what the machine is. Installing samba for `smbclient`, or
/// openssh for `ssh`, should not also land smbd or sshd -- and until this list
/// grew the entry, splitting them out (samba, krb5, openssh, nfs-utils all do)
/// bought nothing: the bare name took the `server` subpkg straight back. Ask
/// for `<name>/server` by name, or add `server` to `[install] include_subpkgs`
/// to opt a machine back in wholesale.
///
/// The four interpreter classes are here for the same reason, and
/// `naming.md` ("Interpreter-requiring scripts in an otherwise-compiled
/// package") already states the contract they were split to get: "whoever
/// wants the script installs `<name>/python` and accepts python3 with it".
/// That only holds if a bare name declines them -- otherwise the split is
/// the `server` story over again, and it was: gnome-shell, mutter and
/// power-profiles-daemon each split one script out, and a bare name took it
/// straight back, so a GNOME image carried all of CPython (98 MB compressed,
/// measured on live-usb 2026-09-21) for three helper scripts totalling 74 KB.
///
/// `bash` buys nothing while bash provides `/usr/bin/sh`, and no package
/// currently ships a `bash` subpkg. It is listed because the table in
/// naming.md lists it, and a minimal composition that satisfies `sh` from a
/// lighter shell is the case it exists for.
const NON_RUNTIME: &[&str] = &[
    "debug",
    "debugsrc",
    "source",
    "man",
    "doc",
    "info",
    "lang",
    "dev",
    "staticdev",
    "server",
    "python",
    "perl",
    "bash",
    "lua",
];

/// A subpkg may carry a variant suffix (`lang/af`, `lang/de`), so the class
/// is the part before the first slash -- matching on the whole string let
/// every per-locale `lang/<locale>` subpkg through as runtime content.
pub fn is_runtime(subpkg: &str) -> bool {
    let class = subpkg.split('/').next().unwrap_or(subpkg);
    !NON_RUNTIME.contains(&class)
}

/// Split `name` or `name/subpkg`. A subpkg keeps any variant suffix, so
/// `coreutils/lang/af` splits into `coreutils` and `lang/af`.
///
/// One implementation with pkg-set's member split, because it is one grammar:
/// a set member IS a spec an operator could have typed
/// (docs/design/package-sets.md).
pub fn split_subpkg(arg: &str) -> (&str, Option<&str>) {
    pkg_set::split_package_member(arg)
}

/// Is a set member present in a listing described by its package `names` and
/// its `name/subpkg` `ids`? A bare name counts when any subpkg of it is there;
/// a coordinate counts only when that exact subpkg is, which is the whole
/// point of naming one.
///
/// One implementation because `list --collapse=sets` and `list-sets` report
/// the same fraction of the same set and must never disagree about it.
pub fn member_present(member: &str, names: &BTreeSet<String>, ids: &BTreeSet<String>) -> bool {
    match split_subpkg(member) {
        (name, None) => names.contains(name),
        (_, Some(_)) => ids.contains(member),
    }
}

/// Split `spec` or `spec=version`.
pub fn split_version(arg: &str) -> (&str, Option<&str>) {
    match arg.split_once('=') {
        Some((n, v)) => (n, Some(v)),
        None => (arg, None),
    }
}

/// Every id a repo-side `arg` names: itself when it carries an explicit
/// subpkg, else the runtime subpkgs the index carries for the name.
///
/// Like [`expand_installed`], the error is a bare sentence so callers can add
/// their own context before choosing an [`Error`] variant.
pub fn expand_repo(
    idx: &RepoIndex,
    arg: &str,
    repos: &[String],
    include: &[String],
) -> Result<Vec<PackageId>, String> {
    let (name, subpkg) = split_subpkg(arg);
    let present: BTreeSet<&str> = idx
        .ids()
        .filter(|id| id.name == name)
        .map(|id| id.subpkg.as_str())
        .collect();
    if present.is_empty() {
        return Err(no_package_msg(name, repos));
    }
    match subpkg {
        // An explicit subpkg is validated against the repo, not passed
        // through: a name the index does not carry as `name/subpkg` becomes a
        // zero-candidate resolver goal, which the resolver reports as the
        // package conflicting with itself -- unreadable. Name what is on offer.
        Some(s) if present.contains(s) => Ok(vec![PackageId::new(name, s)]),
        Some(s) => Err(format!(
            "{name} has no subpackage {s}; it ships {}",
            present.iter().map(|p| format!("{name}/{p}")).collect::<Vec<_>>().join(", ")
        )),
        None => select_runtime(name, &present, include),
    }
}

/// Every installed id a state-side `arg` names. A bare name means every
/// installed subpkg of it, unfiltered: removing or querying a package covers
/// the debug and dev subpkgs an earlier install pulled in.
///
/// The error is the bare `"<what> is not installed"` sentence; callers pick the
/// [`Error`] variant and append whatever their command wants to say about it.
pub fn expand_installed(
    installed: &BTreeSet<PackageId>,
    arg: &str,
) -> Result<Vec<PackageId>, String> {
    let (name, subpkg) = split_subpkg(arg);
    if let Some(s) = subpkg {
        let id = PackageId::new(name, s);
        if !installed.contains(&id) {
            return Err(format!("{id} is not installed"));
        }
        return Ok(vec![id]);
    }
    let hits: Vec<PackageId> = installed.iter().filter(|id| id.name == name).cloned().collect();
    if hits.is_empty() {
        return Err(format!("{name} is not installed"));
    }
    Ok(hits)
}

/// "no package named X" naming the repos actually searched, so a multi-repo
/// system does not read as if a single repo was consulted.
fn no_package_msg(name: &str, repos: &[String]) -> String {
    match repos {
        [] => format!("no package named {name} in repo"),
        [one] => format!("no package named {name} in repo {one}"),
        many => format!(
            "no package named {name} in any enabled repo (searched: {})",
            many.join(", ")
        ),
    }
}

/// Install goals for `specs`, each `name`, `name/subpkg`, or either with
/// `=version` appended. A bare name contributes one goal per runtime subpkg.
/// `repos` labels the searched repos for a not-found error (see [`repo_labels`](crate::common::repo_labels)).
pub fn expand_goals(
    idx: &RepoIndex,
    specs: &[String],
    repos: &[String],
    include: &[String],
) -> Result<Vec<Goal>, Error> {
    let mut goals = Vec::new();
    for spec in specs {
        let (nameish, version) = split_version(spec);
        for id in expand_repo(idx, nameish, repos, include).map_err(Error::InvalidArg)? {
            goals.push(Goal::Install(match version {
                Some(v) => PackageSpec::exact(id, v),
                None => PackageSpec::any(id),
            }));
        }
    }
    Ok(goals)
}

/// Bare-name expansion: the name's runtime subpkgs, plus any present subpkg an
/// `include` selector (from `[install] include_subpkgs`) covers -- so a system
/// configured for `man`/`lang/zh_CN` pulls those in without naming them. A
/// name whose only content is dev/debug still errors when nothing is selected.
pub(crate) fn select_runtime(
    name: &str,
    present: &BTreeSet<&str>,
    include: &[String],
) -> Result<Vec<PackageId>, String> {
    // `present` is non-empty: expand_repo rejects an unknown name before here.
    let chosen: BTreeSet<&str> = present
        .iter()
        .copied()
        .filter(|s| is_runtime(s) || include.iter().any(|sel| crate::common::config::selects(sel, s)))
        .collect();
    // Every subpkg is dev or debug output and the config selects none of it:
    // there is no content to mean by the bare name, so say what is on offer.
    if chosen.is_empty() {
        return Err(format!(
            "{name} has no runtime subpackage; name one explicitly ({})",
            present.iter().map(|s| format!("{name}/{s}")).collect::<Vec<_>>().join(", ")
        ));
    }
    Ok(chosen.iter().map(|s| PackageId::new(name, *s)).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use pkg_format::{
        Deps, Drops, License, Manifest, MultiInstallable, PackageHeader, PayloadRef, Signature,
    };

    fn idx(name: &str, subpkgs: &[&str]) -> RepoIndex {
        let mut idx = RepoIndex::new();
        for s in subpkgs {
            idx.insert(Manifest {
                meta: Default::default(),
                package: PackageHeader {
                    name: name.into(),
                    subpkg: (*s).into(),
                    version: "1.0".into(),
                    release: 1,
                    arch: "x86_64".into(),
                },
                payload: PayloadRef {
                    algorithm: "tar.zst".into(),
                    sha256: "00".repeat(32),
                    size: 0,
                },
                deps: Deps::default(),
                multi_installable: MultiInstallable { enabled: false },
                drops: Drops::default(),
                license: License { spdx: "MIT".into(), files: Vec::new() },
                files: Vec::new(),
                signature: Signature {
                    algorithm: "ed25519".into(),
                    public_key: "00".repeat(32),
                    value: "00".repeat(64),
                },
            });
        }
        idx
    }

    fn subpkgs(ids: &[PackageId]) -> Vec<&str> {
        ids.iter().map(|id| id.subpkg.as_str()).collect()
    }

    #[test]
    fn bin_is_not_special() {
        assert!(is_runtime("bin"));
        assert!(is_runtime("lib"));
        assert!(is_runtime("data"));
        assert!(is_runtime("rustlib"));
        assert!(is_runtime("boot"));
        assert!(is_runtime("mod"));
    }

    #[test]
    fn derived_dev_and_server_classes_are_not_runtime() {
        for s in [
            "debug", "debugsrc", "source", "man", "doc", "info", "lang", "dev", "staticdev",
            "server",
        ] {
            assert!(!is_runtime(s), "{s} should not be runtime");
        }
    }

    /// naming.md's table, and the whole point of splitting a stray script out:
    /// the interp edge follows the script, and a bare name declines it. Taking
    /// it back is what made gnome-shell's split buy nothing.
    #[test]
    fn a_bare_name_declines_an_interpreter_subpkg() {
        for s in ["python", "perl", "bash", "lua"] {
            assert!(!is_runtime(s), "{s} should not be runtime");
        }
        // A variant suffix is still judged by its class.
        assert!(!is_runtime("python/tests"));
        // Naming it is how you ask for it.
        assert_eq!(subpkgs(&split_only("mutter", "python")), ["python"]);
    }

    /// Two crates carry this list and only one of them is consulted by a
    /// descriptor-driven compose, so drift would be silent and would show up
    /// as an image whose size depends on which code path selected it.
    #[test]
    fn the_two_non_runtime_lists_agree() {
        let mut ours = NON_RUNTIME.to_vec();
        let mut theirs = compose_disk::NON_RUNTIME.to_vec();
        ours.sort_unstable();
        theirs.sort_unstable();
        assert_eq!(ours, theirs, "pkg-cli and compose-disk NON_RUNTIME differ");
    }

    fn split_only(name: &str, sub: &str) -> Vec<PackageId> {
        vec![PackageId::new(name, sub)]
    }

    // Installing samba for smbclient must not also land smbd: a daemon is
    // asked for by name, or via `[install] include_subpkgs`.
    #[test]
    fn bare_name_never_takes_the_server_daemon() {
        // `python` is in the fixture because samba really ships one, and it
        // is declined for its own reason -- see the interpreter test above.
        let i = idx("samba", &["bin", "data", "lib", "python", "server"]);
        assert_eq!(subpkgs(&expand_repo(&i, "samba", &[], &[]).unwrap()), ["bin", "data", "lib"]);
        // Named explicitly, it installs.
        assert_eq!(subpkgs(&expand_repo(&i, "samba/server", &[], &[]).unwrap()), ["server"]);
        // include_subpkgs opts a machine back in wholesale -- and only for
        // the class named, so `python` stays declined.
        assert_eq!(
            subpkgs(&expand_repo(&i, "samba", &[], &["server".to_string()]).unwrap()),
            ["bin", "data", "lib", "server"]
        );
        // Both classes, for a machine that wants the daemon and the bindings.
        assert_eq!(
            subpkgs(
                &expand_repo(&i, "samba", &[], &["server".to_string(), "python".to_string()])
                    .unwrap()
            ),
            ["bin", "data", "lib", "python", "server"]
        );
    }

    // The bug: bash-completion ships data + dev and no bin at all.
    #[test]
    fn bare_name_without_bin_resolves_to_data() {
        let i = idx("bash-completion", &["data", "dev"]);
        assert_eq!(subpkgs(&expand_repo(&i, "bash-completion", &[], &[]).unwrap()), ["data"]);
    }

    #[test]
    fn library_only_package_resolves_to_lib() {
        let i = idx("zlib", &["debug", "debugsrc", "dev", "lib", "man", "staticdev"]);
        assert_eq!(subpkgs(&expand_repo(&i, "zlib", &[], &[]).unwrap()), ["lib"]);
    }

    // The case the upgrade.rs comment records: boot + data + mod, no bin.
    #[test]
    fn kernel_expands_to_every_runtime_subpkg() {
        let i = idx(
            "linux-kernel-stable",
            &["boot", "data", "debug", "debugsrc", "dev", "mod", "source"],
        );
        assert_eq!(
            subpkgs(&expand_repo(&i, "linux-kernel-stable", &[], &[]).unwrap()),
            ["boot", "data", "mod"]
        );
    }

    // Every locale is its own subpkg, so a class-only match would have let
    // all ~40 of coreutils' translations into a bare-name install.
    #[test]
    fn per_locale_lang_variants_are_not_runtime() {
        assert!(!is_runtime("lang/af"));
        assert!(!is_runtime("lang/de"));
        let i = idx("coreutils", &["bin", "data", "lang/af", "lang/de", "man"]);
        assert_eq!(subpkgs(&expand_repo(&i, "coreutils", &[], &[]).unwrap()), ["bin", "data"]);
    }

    #[test]
    fn explicit_lang_variant_is_still_installable() {
        let i = idx("coreutils", &["bin", "lang/de"]);
        assert_eq!(subpkgs(&expand_repo(&i, "coreutils/lang/de", &[], &[]).unwrap()), ["lang/de"]);
    }

    #[test]
    fn multi_content_package_keeps_bin_and_data() {
        let i = idx("openssl", &["bin", "data", "debug", "dev", "lib", "staticdev"]);
        assert_eq!(subpkgs(&expand_repo(&i, "openssl", &[], &[]).unwrap()), ["bin", "data", "lib"]);
    }

    #[test]
    fn include_pulls_in_configured_nonruntime_subpkgs() {
        let i = idx("openssl", &["bin", "data", "debug", "dev", "lib", "man"]);
        // Bare class `man` and an exact `lang` (absent here) selector: only the
        // present, selected non-runtime subpkg joins the runtime set. `debug`
        // and `dev` stay out because nothing selects them.
        let include = ["man".to_string(), "lang/zh_CN".to_string()];
        assert_eq!(
            subpkgs(&expand_repo(&i, "openssl", &[], &include).unwrap()),
            ["bin", "data", "lib", "man"]
        );
    }

    #[test]
    fn include_variant_selector_is_exact() {
        let i = idx("coreutils", &["bin", "lang/af", "lang/zh_CN"]);
        // lang/* is non-runtime, so the bare name would drop both locales; the
        // config asks for zh_CN only.
        let include = ["lang/zh_CN".to_string()];
        assert_eq!(
            subpkgs(&expand_repo(&i, "coreutils", &[], &include).unwrap()),
            ["bin", "lang/zh_CN"]
        );
    }

    #[test]
    fn include_can_satisfy_an_otherwise_dev_only_name() {
        let i = idx("libfoo", &["dev", "man"]);
        let include = ["man".to_string()];
        assert_eq!(subpkgs(&expand_repo(&i, "libfoo", &[], &include).unwrap()), ["man"]);
    }

    #[test]
    fn explicit_subpkg_that_exists_is_taken() {
        let i = idx("zlib", &["lib", "dev"]);
        assert_eq!(subpkgs(&expand_repo(&i, "zlib/dev", &[], &[]).unwrap()), ["dev"]);
    }

    #[test]
    fn explicit_subpkg_the_repo_lacks_is_refused_by_name() {
        // Not passed through as a zero-candidate goal (which the resolver
        // reports as `zlib/nope requires '*' but zlib/nope blocks it`).
        let i = idx("zlib", &["lib", "dev"]);
        let e = expand_repo(&i, "zlib/nope", &[], &[]).unwrap_err();
        assert!(e.contains("no subpackage nope"), "{e}");
        assert!(e.contains("zlib/lib") && e.contains("zlib/dev"), "{e}");
    }

    #[test]
    fn unknown_name_names_itself() {
        let i = idx("zlib", &["lib"]);
        assert!(expand_repo(&i, "ghost", &[], &[]).unwrap_err().contains("no package named ghost"));
        // Same clean error when a subpkg is spelled out on an unknown name --
        // the missing name is reported, not a self-conflict on ghost/bin.
        assert!(expand_repo(&i, "ghost/bin", &[], &[]).unwrap_err().contains("no package named ghost"));
    }

    #[test]
    fn not_found_names_the_searched_repos() {
        let i = idx("zlib", &["lib"]);
        // One repo: named inline.
        let one = expand_repo(&i, "ghost", &["Base".to_string()], &[]).unwrap_err();
        assert_eq!(one, "no package named ghost in repo Base");
        // Several: the whole enabled set is listed, so it does not read as if a
        // single repo was searched.
        let many =
            expand_repo(&i, "ghost", &["Base".to_string(), "Common".to_string()], &[]).unwrap_err();
        assert!(many.contains("any enabled repo"), "{many}");
        assert!(many.contains("Base, Common"), "{many}");
    }

    #[test]
    fn dev_only_package_lists_what_is_on_offer() {
        let i = idx("libfoo", &["dev", "staticdev"]);
        let e = expand_repo(&i, "libfoo", &[], &[]).unwrap_err();
        assert!(e.contains("no runtime subpackage"), "{e}");
        assert!(e.contains("libfoo/dev"), "{e}");
        assert!(e.contains("libfoo/staticdev"), "{e}");
    }

    #[test]
    fn goals_carry_the_version_to_every_expanded_subpkg() {
        let i = idx("openssl", &["bin", "lib", "dev"]);
        let goals = expand_goals(&i, &["openssl=3.5.7".to_string()], &[], &[]).unwrap();
        assert_eq!(goals.len(), 2);
        let want = PackageSpec::exact(PackageId::new("openssl", "bin"), "3.5.7").constraint;
        for g in &goals {
            let Goal::Install(spec) = g else { panic!("expected install goal") };
            assert_eq!(spec.constraint, want);
        }
    }

    #[test]
    fn installed_bare_name_covers_dev_and_debug() {
        let installed: BTreeSet<PackageId> = ["bin", "debug", "dev", "lib"]
            .iter()
            .map(|s| PackageId::new("openssl", *s))
            .collect();
        assert_eq!(
            subpkgs(&expand_installed(&installed, "openssl").unwrap()),
            ["bin", "debug", "dev", "lib"]
        );
    }

    #[test]
    fn installed_rejects_a_name_that_is_absent() {
        let installed: BTreeSet<PackageId> = [PackageId::new("zlib", "lib")].into_iter().collect();
        assert_eq!(expand_installed(&installed, "ghost").unwrap_err(), "ghost is not installed");
        assert_eq!(
            expand_installed(&installed, "zlib/dev").unwrap_err(),
            "zlib/dev is not installed"
        );
        assert!(expand_installed(&installed, "zlib/lib").is_ok());
    }

    #[test]
    fn version_and_subpkg_split_independently() {
        assert_eq!(split_version("openssl/lib=3.5.7"), ("openssl/lib", Some("3.5.7")));
        assert_eq!(split_subpkg("openssl/lib"), ("openssl", Some("lib")));
        assert_eq!(split_subpkg("openssl"), ("openssl", None));
    }
}
