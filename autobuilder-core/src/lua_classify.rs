//! Classify-time `overrides.lua` invocation.
//!
//! Distinct from `pkg_build::Phase::Lua` (an in-sandbox build-plan
//! escape hatch that runs per probe, with no host API installed and
//! no visibility past that one probe's staging tree). This module runs
//! *after* every probe's build has finished, against the merged file
//! pool across all of them (`merge_output_files`), with the full
//! `pkg_lua::HostApi` surface installed -- `source_tree()`,
//! `detected_systems()`, `emit_package()`, `emit_warning()`,
//! `emit_license()`. It is the "classify pass" `docs/design/build.md`
//! describes: a recipe whose staging tree the default glob classifier
//! cannot split usefully (a multi-library upstream like boost, where
//! the library name is embedded mid-filename -- `libboost_system.so`
//! -- rather than isolated in its own path segment, so the existing
//! `<L>`-capture glob rules can't extract it) uses `overrides.lua` to
//! walk `source_tree()` with real string matching and call
//! `emit_package()` once per component.
//!
//! Scope of this first pass: file classification (`emit_package`'s
//! `files` argument) and per-subpackage `requires` (merged into
//! `OverridesToml::subpackage_requires`, the same field a recipe's own
//! `[deps].subpackage_requires` feeds). `emit_package`'s
//! `provides`/`conflicts` and `emit_license` are captured but not yet
//! threaded into the manifest/license pipeline -- see the warnings
//! each produces.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::rc::Rc;

use pkg_format::{Deps, FileEntry};

use crate::error::Error;
use crate::tree::LuaScript;

/// Mirrors `pkg_build::run::LUA_MEMORY_CAP_BYTES` /
/// `LUA_INSTRUCTION_CAP` (the in-sandbox `Phase::Lua` caps) so
/// `overrides.lua` behaves under the same budget regardless of which
/// phase runs it.
const LUA_MEMORY_CAP_BYTES: usize = 64 * 1024 * 1024;
const LUA_INSTRUCTION_CAP: u64 = 100_000_000;

/// What a classify-time `overrides.lua` run produced.
#[derive(Debug, Default, Clone)]
pub struct LuaClassifyResult {
    /// Subpackage name -> claimed files, from `emit_package` calls.
    pub packages: BTreeMap<String, Vec<FileEntry>>,
    /// Subpackage name -> extra `requires` tokens, from each
    /// `emit_package` call's `deps.requires` keys. Bare tokens (no
    /// `/`), matching `OverridesToml::subpackage_requires`'s existing
    /// convention for a sibling-subpackage edge.
    pub subpackage_requires: BTreeMap<String, Vec<String>>,
    /// Non-fatal observations: explicit `emit_warning` calls, plus a
    /// note for every `deps.provides`/`deps.conflicts` or
    /// `emit_license` call this pass does not yet wire through.
    pub warnings: Vec<String>,
}

/// Accumulates `HostApi` callback effects. Wrapped in `Rc<RefCell<_>>`
/// so `install_host_api` can clone a handle for each registered
/// closure while this function keeps its own handle to read the
/// result back after `sandbox.run()` returns.
#[derive(Debug, Default)]
struct ClassifyHost {
    script_name: String,
    all_files: Vec<FileEntry>,
    detected: Vec<String>,
    packages: BTreeMap<String, Vec<FileEntry>>,
    subpackage_requires: BTreeMap<String, Vec<String>>,
    warnings: Vec<String>,
    /// First `emit_package` call naming a path absent from
    /// `all_files`. Checked after `run()` returns and turned into a
    /// hard `Error::LuaClassifyUnknownPath` -- the same "typo or an
    /// uninstalled/excluded file is a build error, never a silent
    /// no-op" policy `[[permissions]]` path matching already applies
    /// (see `docs/design/recipes.md`). `emit_package` itself has no
    /// `Result` to return through the Lua FFI boundary, so the script
    /// keeps running and this is surfaced once, after the fact.
    unknown_path: Option<(String, String)>, // (package name, path)
    bad_name: Option<(String, &'static str)>,
    claimed_by: BTreeMap<String, String>,
    duplicate_claim: Option<(String, String, String)>, // (path, first name, second name)
}

// Mirrors pkg_format's check_subpkg plus the [A-Za-z0-9._+-] component charset; the name becomes a host payload path.
fn subpkg_name_problem(name: &str) -> Option<&'static str> {
    if name.is_empty() {
        return Some("empty");
    }
    if name.len() > 256 {
        return Some("longer than 256 bytes");
    }
    for comp in name.split('/') {
        if comp.is_empty() {
            return Some("leading, trailing or doubled '/'");
        }
        if comp == "." || comp == ".." {
            return Some("'.' or '..' component");
        }
        if !comp
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '-'))
        {
            return Some("character outside [A-Za-z0-9._+-/]");
        }
    }
    None
}

impl pkg_lua::HostApi for ClassifyHost {
    fn source_tree(&self) -> Vec<FileEntry> {
        self.all_files.clone()
    }

    fn detected_systems(&self) -> Vec<String> {
        self.detected.clone()
    }

    fn emit_package(&mut self, name: &str, files: &[PathBuf], deps: &Deps) {
        if let Some(why) = subpkg_name_problem(name) {
            if self.bad_name.is_none() {
                self.bad_name = Some((name.to_string(), why));
            }
            return;
        }
        for p in files {
            let path_str = p.to_string_lossy();
            match self.all_files.iter().find(|f| f.path() == path_str.as_ref()) {
                Some(entry) => {
                    let first = self
                        .claimed_by
                        .entry(path_str.to_string())
                        .or_insert_with(|| name.to_string());
                    if first != name && self.duplicate_claim.is_none() {
                        self.duplicate_claim =
                            Some((path_str.to_string(), first.clone(), name.to_string()));
                    }
                    self.packages
                        .entry(name.to_string())
                        .or_default()
                        .push(entry.clone());
                }
                None => {
                    if self.unknown_path.is_none() {
                        self.unknown_path = Some((name.to_string(), path_str.into_owned()));
                    }
                }
            }
        }
        if !deps.requires.is_empty() {
            let tokens = self
                .subpackage_requires
                .entry(name.to_string())
                .or_default();
            for cap in deps.requires.keys() {
                tokens.push(cap.name.clone());
            }
        }
        if !deps.provides.is_empty() || !deps.conflicts.is_empty() {
            self.warnings.push(format!(
                "{}: emit_package({name:?}) declared provides/conflicts, which this classify pass does not yet apply to the manifest -- requires only",
                self.script_name
            ));
        }
    }

    fn emit_warning(&mut self, msg: &str) {
        self.warnings.push(format!("{}: {msg}", self.script_name));
    }

    fn emit_license(&mut self, spdx: &str, files: &[PathBuf]) {
        self.warnings.push(format!(
            "{}: emit_license({spdx:?}, {} file(s)) is captured but not yet applied -- license_hint remains the sole aggregate source",
            self.script_name,
            files.len()
        ));
    }
}

/// Run `script` (a recipe's `overrides.lua`) with the classify-time
/// `HostApi` installed, against the merged file pool `all_files` and
/// the list of probe names that applied (`detected`).
///
/// Returns the accumulated `emit_package`/`emit_warning`/
/// `emit_license` effects. A script that never calls `emit_package`
/// (using `overrides.lua` purely for an in-sandbox build phase, or not
/// at all for classify) yields an empty `packages` map -- the caller
/// then leaves the glob classifier's output untouched.
pub fn run_lua_classify(
    script: &LuaScript,
    all_files: &[FileEntry],
    detected: &[String],
) -> Result<LuaClassifyResult, Error> {
    let host = Rc::new(RefCell::new(ClassifyHost {
        script_name: script.name.clone(),
        all_files: all_files.to_vec(),
        detected: detected.to_vec(),
        ..Default::default()
    }));

    let mut sandbox = pkg_lua::LuaSandbox::create(LUA_MEMORY_CAP_BYTES, LUA_INSTRUCTION_CAP)
        .map_err(|source| Error::LuaClassify {
            script: script.name.clone(),
            source,
        })?;
    sandbox
        .open_safe_stdlib()
        .map_err(|source| Error::LuaClassify {
            script: script.name.clone(),
            source,
        })?;
    sandbox
        .install_host_api(host.clone())
        .map_err(|source| Error::LuaClassify {
            script: script.name.clone(),
            source,
        })?;
    sandbox
        .run(&script.source)
        .map_err(|source| Error::LuaClassify {
            script: script.name.clone(),
            source,
        })?;

    // `sandbox` (and with it every closure holding a clone of `host`)
    // is still alive here, but the closures don't hold their own
    // borrow across calls -- `Rc::try_unwrap` only needs the *sandbox*
    // dropped first to reclaim sole ownership.
    drop(sandbox);
    let host = Rc::try_unwrap(host)
        .expect("no other Rc<ClassifyHost> handle outlives the sandbox that held it")
        .into_inner();

    if let Some((name, reason)) = host.bad_name {
        return Err(Error::LuaClassifyBadName {
            script: script.name.clone(),
            name,
            reason,
        });
    }
    if let Some((path, first, second)) = host.duplicate_claim {
        return Err(Error::LuaClassifyDuplicateClaim {
            script: script.name.clone(),
            path,
            first,
            second,
        });
    }
    if let Some((name, path)) = host.unknown_path {
        return Err(Error::LuaClassifyUnknownPath {
            script: script.name.clone(),
            name,
            path,
        });
    }

    Ok(LuaClassifyResult {
        packages: host.packages,
        subpackage_requires: host.subpackage_requires,
        warnings: host.warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use pkg_format::{RegularFile, SymlinkEntry};

    fn regular(path: &str) -> FileEntry {
        FileEntry::Regular(RegularFile {
            path: path.to_string(),
            mode: 0o644,
            sha256: "0".repeat(64),
            size: 0,
            uid: 0,
            gid: 0,
            build_id: None,
        })
    }

    fn symlink(path: &str, target: &str) -> FileEntry {
        FileEntry::Symlink(SymlinkEntry {
            path: path.to_string(),
            target: target.to_string(),
            uid: 0,
            gid: 0,
        })
    }

    fn script(source: &str) -> LuaScript {
        LuaScript {
            name: "overrides.lua".to_string(),
            source: source.to_string(),
        }
    }

    #[test]
    fn no_emit_package_yields_empty_result() {
        let files = vec![regular("/usr/lib/libboost_system.so.1.90.0")];
        let result = run_lua_classify(&script("-- no-op"), &files, &[]).unwrap();
        assert!(result.packages.is_empty());
        assert!(result.subpackage_requires.is_empty());
        assert!(result.warnings.is_empty());
    }

    #[test]
    fn emit_package_claims_named_files() {
        let files = vec![
            regular("/usr/lib/libboost_system.so.1.90.0"),
            regular("/usr/lib/libboost_thread.so.1.90.0"),
        ];
        let src = r#"
            local tree = source_tree()
            for i = 1, #tree do
                local path = tree[i].path
                local lib = path:match("libboost_(%a+)%.so")
                if lib then
                    emit_package(lib, {path})
                end
            end
        "#;
        let result = run_lua_classify(&script(src), &files, &[]).unwrap();
        assert_eq!(result.packages.len(), 2);
        assert_eq!(result.packages["system"].len(), 1);
        assert_eq!(result.packages["thread"].len(), 1);
        assert_eq!(
            result.packages["system"][0].path(),
            "/usr/lib/libboost_system.so.1.90.0"
        );
    }

    /// Mirrors the real boost `overrides.lua` script's three-way
    /// filename branch (versioned .so.N -> <lib>/lib, unversioned .so
    /// symlink -> <lib>/dev, static archive -> <lib>/staticdev),
    /// against a realistic mixed file list including headers and an
    /// unrelated library that must NOT be claimed.
    #[test]
    fn boost_style_per_component_split_matches_real_script_shape() {
        let files = vec![
            regular("/usr/lib/libboost_system.so.1.90.0"),
            regular("/usr/lib/libboost_system.a"),
            symlink("/usr/lib/libboost_system.so", "libboost_system.so.1.90.0"),
            regular("/usr/lib/libboost_thread.so.1.90.0"),
            regular("/usr/include/boost/system/error_code.hpp"),
            regular("/usr/lib/libunrelated.so.1"),
        ];
        let src = r#"
            local tree = source_tree()
            for i = 1, #tree do
                local entry = tree[i]
                local path = entry.path
                local base = path:match("([^/]+)$")
                if base then
                    local lib = base:match("^libboost_([%a_]+)%.so%.")
                    if lib then
                        emit_package(lib .. "/lib", {path})
                    else
                        lib = base:match("^libboost_([%a_]+)%.so$")
                        if lib then
                            emit_package(lib .. "/dev", {path})
                        else
                            lib = base:match("^libboost_([%a_]+)%.a$")
                            if lib then
                                emit_package(lib .. "/staticdev", {path})
                            end
                        end
                    end
                end
            end
        "#;
        let result = run_lua_classify(&script(src), &files, &[]).unwrap();
        assert_eq!(result.packages["system/lib"][0].path(), "/usr/lib/libboost_system.so.1.90.0");
        assert_eq!(result.packages["system/dev"][0].path(), "/usr/lib/libboost_system.so");
        assert_eq!(result.packages["system/staticdev"][0].path(), "/usr/lib/libboost_system.a");
        assert_eq!(result.packages["thread/lib"][0].path(), "/usr/lib/libboost_thread.so.1.90.0");
        // Headers and unrelated libs are never claimed -- they stay in
        // whatever the glob classifier already put them in.
        assert!(!result.packages.values().flatten().any(|f| f.path().contains("error_code.hpp")));
        assert!(!result.packages.values().flatten().any(|f| f.path().contains("libunrelated")));
    }

    #[test]
    fn emit_package_requires_become_subpackage_requires() {
        let files = vec![regular("/usr/lib/libboost_thread.so")];
        let src = r#"
            emit_package("thread", {"/usr/lib/libboost_thread.so"}, { requires = { system = "" } })
        "#;
        let result = run_lua_classify(&script(src), &files, &[]).unwrap();
        assert_eq!(
            result.subpackage_requires.get("thread"),
            Some(&vec!["system".to_string()])
        );
    }

    #[test]
    fn emit_package_unknown_path_is_a_hard_error() {
        let files = vec![regular("/usr/lib/libboost_system.so")];
        let src = r#"emit_package("bogus", {"/usr/lib/does-not-exist.so"})"#;
        let err = run_lua_classify(&script(src), &files, &[]).unwrap_err();
        match err {
            Error::LuaClassifyUnknownPath { name, path, .. } => {
                assert_eq!(name, "bogus");
                assert_eq!(path, "/usr/lib/does-not-exist.so");
            }
            other => panic!("expected LuaClassifyUnknownPath, got {other:?}"),
        }
    }

    #[test]
    fn emit_package_rejects_path_unsafe_names() {
        let files = vec![regular("/usr/lib/libx.so")];
        for lua_name in [
            r#""../x""#,
            r#""/abs/x""#,
            r#""a//b""#,
            r#""a/./b""#,
            r#""a/""#,
            r#""""#,
            r#""a\nb""#,
            r#""a b""#,
        ] {
            let src = format!(r#"emit_package({lua_name}, {{"/usr/lib/libx.so"}})"#);
            match run_lua_classify(&script(&src), &files, &[]) {
                Err(Error::LuaClassifyBadName { .. }) => {}
                other => panic!("{lua_name}: expected LuaClassifyBadName, got {other:?}"),
            }
        }
    }

    #[test]
    fn a_path_claimed_by_two_packages_is_a_hard_error() {
        let files = vec![regular("/usr/lib/libx.so.1")];
        let src = r#"
            emit_package("b/lib", {"/usr/lib/libx.so.1"})
            emit_package("a/lib", {"/usr/lib/libx.so.1"})
        "#;
        match run_lua_classify(&script(src), &files, &[]) {
            Err(Error::LuaClassifyDuplicateClaim { path, first, second, .. }) => {
                assert_eq!(path, "/usr/lib/libx.so.1");
                assert_eq!((first.as_str(), second.as_str()), ("b/lib", "a/lib"));
            }
            other => panic!("expected LuaClassifyDuplicateClaim, got {other:?}"),
        }
    }

    #[test]
    fn emit_package_accepts_slash_namespaced_names() {
        let files = vec![regular("/usr/lib/libx.so")];
        let src = r#"emit_package("lang/en_GB+x-1.0", {"/usr/lib/libx.so"})"#;
        let result = run_lua_classify(&script(src), &files, &[]).unwrap();
        assert_eq!(result.packages["lang/en_GB+x-1.0"].len(), 1);
    }

    #[test]
    fn provides_and_conflicts_warn_while_requires_still_apply() {
        let files = vec![regular("/usr/lib/libx.so")];
        let src = r#"
            emit_package("x", {"/usr/lib/libx.so"}, {
                requires = { y = "" }, provides = { z = "" }, conflicts = { w = "" } })
        "#;
        let result = run_lua_classify(&script(src), &files, &[]).unwrap();
        assert_eq!(result.subpackage_requires["x"], vec!["y".to_string()]);
        assert_eq!(result.warnings.len(), 1, "{:?}", result.warnings);
        assert!(result.warnings[0].starts_with("overrides.lua: emit_package(\"x\") declared provides/conflicts"));
    }

    #[test]
    fn emit_license_is_captured_as_a_warning() {
        let src = r#"emit_license("MIT", {"/a", "/b"})"#;
        let result = run_lua_classify(&script(src), &[], &[]).unwrap();
        assert_eq!(result.warnings.len(), 1);
        assert!(result.warnings[0].contains("emit_license(\"MIT\", 2 file(s))"), "{:?}", result.warnings);
    }

    #[test]
    fn a_runaway_script_maps_to_lua_classify_with_the_script_name() {
        match run_lua_classify(&script("while true do end"), &[], &[]) {
            Err(Error::LuaClassify { script, .. }) => assert_eq!(script, "overrides.lua"),
            other => panic!("expected LuaClassify, got {other:?}"),
        }
        match run_lua_classify(&script("this is not lua"), &[], &[]) {
            Err(Error::LuaClassify { script, .. }) => assert_eq!(script, "overrides.lua"),
            other => panic!("expected LuaClassify, got {other:?}"),
        }
    }

    #[test]
    fn emit_warning_is_captured() {
        let src = r#"emit_warning("hello from lua")"#;
        let result = run_lua_classify(&script(src), &[], &[]).unwrap();
        assert_eq!(result.warnings, vec!["overrides.lua: hello from lua".to_string()]);
    }

    #[test]
    fn detected_systems_round_trips() {
        let src = r#"
            local systems = detected_systems()
            if #systems ~= 1 or systems[1] ~= "cmake" then
                error("unexpected detected_systems: " .. #systems)
            end
        "#;
        run_lua_classify(&script(src), &[], &["cmake".to_string()]).unwrap();
    }

    #[test]
    fn script_syntax_error_is_reported() {
        let err = run_lua_classify(&script("this is not lua("), &[], &[]).unwrap_err();
        assert!(matches!(err, Error::LuaClassify { .. }));
    }

    #[test]
    fn the_memory_cap_admits_an_eight_mib_string() {
        let src = r#"
            local s = string.rep("x", 8 * 1024 * 1024)
            emit_warning(tostring(#s))
        "#;
        let result = run_lua_classify(&script(src), &[], &[]).unwrap();
        assert_eq!(result.warnings, vec!["overrides.lua: 8388608".to_string()]);
    }

    #[test]
    fn subpkg_name_length_cap_is_256_bytes() {
        assert_eq!(subpkg_name_problem(&"a".repeat(256)), None);
        assert_eq!(subpkg_name_problem(&"a".repeat(257)), Some("longer than 256 bytes"));
    }

    #[test]
    fn provides_alone_or_conflicts_alone_each_warn() {
        let files = vec![regular("/usr/lib/libx.so")];
        for deps in ["{ provides = { z = \"\" } }", "{ conflicts = { w = \"\" } }"] {
            let src = format!(r#"emit_package("x", {{"/usr/lib/libx.so"}}, {deps})"#);
            let result = run_lua_classify(&script(&src), &files, &[]).unwrap();
            assert_eq!(result.warnings.len(), 1, "{deps}: {:?}", result.warnings);
        }
        let src = r#"emit_package("x", {"/usr/lib/libx.so"}, { requires = { y = "" } })"#;
        let result = run_lua_classify(&script(src), &files, &[]).unwrap();
        assert!(result.warnings.is_empty(), "{:?}", result.warnings);
    }
}
