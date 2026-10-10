//! Integration tests for `LuaSandbox::install_host_api`.
//!
//! A `RecordingHost` impl captures every emit_* call and answers
//! `source_tree` / `detected_systems` from a static fixture; each
//! test drives a lua script that exercises one or more HostApi
//! methods and asserts the captured shape on the Rust side.

use pkg_format::{Capability, Deps, DirectoryEntry, FileEntry, ProvideAttrs, RegularFile, SymlinkEntry};
use pkg_lua::{HostApi, LuaSandbox};
use std::cell::RefCell;
use std::path::PathBuf;
use std::rc::Rc;

const ONE_MIB: usize = 1 << 20;
const ONE_BILLION: u64 = 1 << 30;

#[derive(Debug, Default)]
struct RecordingHost {
    fixture_tree: Vec<FileEntry>,
    fixture_systems: Vec<String>,
    warnings: Vec<String>,
    licenses: Vec<(String, Vec<PathBuf>)>,
    packages: Vec<(String, Vec<PathBuf>, Deps)>,
}

impl HostApi for RecordingHost {
    fn source_tree(&self) -> Vec<FileEntry> {
        self.fixture_tree.clone()
    }
    fn detected_systems(&self) -> Vec<String> {
        self.fixture_systems.clone()
    }
    fn emit_package(&mut self, name: &str, files: &[PathBuf], deps: &Deps) {
        self.packages.push((name.to_owned(), files.to_vec(), deps.clone()));
    }
    fn emit_warning(&mut self, msg: &str) {
        self.warnings.push(msg.to_owned());
    }
    fn emit_license(&mut self, spdx: &str, files: &[PathBuf]) {
        self.licenses.push((spdx.to_owned(), files.to_vec()));
    }
}

/// One `source_tree` entry per `FileEntry` variant, so a marshalling
/// test covers all three arms in a single call.
fn one_of_each_variant() -> Vec<FileEntry> {
    vec![
        FileEntry::Regular(RegularFile {
            path: "/usr/bin/foo".into(),
            mode: 0o755,
            sha256: "abcd".repeat(16),
            size: 4096,
            uid: 0,
            gid: 0,
            build_id: None,
        }),
        FileEntry::Symlink(SymlinkEntry {
            path: "/usr/bin/foo-alias".into(),
            target: "foo".into(),
            uid: 0,
            gid: 0,
        }),
        FileEntry::Directory(DirectoryEntry {
            path: "/usr/share/foo".into(),
            mode: 0o755,
            uid: 0,
            gid: 0,
        }),
    ]
}

fn fresh_sandbox(host: Rc<RefCell<RecordingHost>>) -> LuaSandbox {
    let mut sb = LuaSandbox::create(ONE_MIB, ONE_BILLION).expect("create");
    sb.install_host_api(host).expect("install_host_api");
    sb
}

#[test]
fn emit_warning_round_trips_a_string() {
    let host = Rc::new(RefCell::new(RecordingHost::default()));
    let mut sb = fresh_sandbox(host.clone());
    sb.run("emit_warning('something looks off')").unwrap();
    assert_eq!(host.borrow().warnings, vec!["something looks off".to_string()]);
}

#[test]
fn emit_warning_accepts_repeated_calls() {
    let host = Rc::new(RefCell::new(RecordingHost::default()));
    let mut sb = fresh_sandbox(host.clone());
    sb.run(
        "emit_warning('first')\n\
         emit_warning('second')\n\
         emit_warning('third')",
    )
    .unwrap();
    assert_eq!(
        host.borrow().warnings,
        vec!["first".to_string(), "second".to_string(), "third".to_string()],
    );
}

#[test]
fn emit_license_round_trips_spdx_and_paths() {
    let host = Rc::new(RefCell::new(RecordingHost::default()));
    let mut sb = fresh_sandbox(host.clone());
    sb.run("emit_license('Apache-2.0', {'/usr/share/doc/foo/LICENSE'})").unwrap();
    sb.run(
        "emit_license('MIT OR Apache-2.0', \
            {'/usr/share/doc/bar/COPYING', '/usr/share/doc/bar/LICENSE-MIT'})",
    )
    .unwrap();
    let h = host.borrow();
    assert_eq!(h.licenses.len(), 2);
    assert_eq!(h.licenses[0].0, "Apache-2.0");
    assert_eq!(h.licenses[0].1, vec![PathBuf::from("/usr/share/doc/foo/LICENSE")]);
    assert_eq!(h.licenses[1].0, "MIT OR Apache-2.0");
    assert_eq!(
        h.licenses[1].1,
        vec![
            PathBuf::from("/usr/share/doc/bar/COPYING"),
            PathBuf::from("/usr/share/doc/bar/LICENSE-MIT"),
        ],
    );
}

#[test]
fn emit_package_round_trips_name_files_and_full_deps() {
    let host = Rc::new(RefCell::new(RecordingHost::default()));
    let mut sb = fresh_sandbox(host.clone());
    sb.run(
        "emit_package('foo', \
            {'/usr/bin/foo', '/usr/lib/libfoo.so.1'}, \
            { \
              requires = { ['bar/bin'] = '>=1.2', ['libc/bin'] = '*' }, \
              provides = { ['foo/bin'] = {} }, \
              conflicts = { ['old-foo/bin'] = '<2.0' } \
            })",
    )
    .unwrap();
    let h = host.borrow();
    assert_eq!(h.packages.len(), 1);
    let (name, files, deps) = &h.packages[0];
    assert_eq!(name, "foo");
    assert_eq!(
        files,
        &vec![PathBuf::from("/usr/bin/foo"), PathBuf::from("/usr/lib/libfoo.so.1")]
    );
    assert_eq!(deps.requires.get(&Capability::package("bar/bin")).map(String::as_str), Some(">=1.2"));
    assert_eq!(deps.requires.get(&Capability::package("libc/bin")).map(String::as_str), Some("*"));
    assert!(deps.provides.contains_key(&Capability::package("foo/bin")));
    assert_eq!(deps.provides.get(&Capability::package("foo/bin")), Some(&ProvideAttrs::default()));
    assert_eq!(deps.conflicts.get(&Capability::package("old-foo/bin")).map(String::as_str), Some("<2.0"));
}

#[test]
fn emit_package_treats_omitted_deps_as_empty() {
    // Lua does not enforce arity: `emit_package('foo', {})` calls into
    // the closure with two args; arg 3 is LUA_TNONE, distinct from
    // nil. Both must short-circuit to an empty Deps -- mixing them up
    // would either drop a real deps arg silently or reject an
    // omitted one.
    let host = Rc::new(RefCell::new(RecordingHost::default()));
    let mut sb = fresh_sandbox(host.clone());
    sb.run("emit_package('foo', {'/usr/bin/foo'})").unwrap();
    let h = host.borrow();
    let (_, _, deps) = &h.packages[0];
    assert!(deps.requires.is_empty());
    assert!(deps.provides.is_empty());
    assert!(deps.conflicts.is_empty());
}

#[test]
fn emit_package_treats_nil_deps_as_empty() {
    let host = Rc::new(RefCell::new(RecordingHost::default()));
    let mut sb = fresh_sandbox(host.clone());
    sb.run("emit_package('foo', {'/usr/bin/foo'}, nil)").unwrap();
    let h = host.borrow();
    let (_, _, deps) = &h.packages[0];
    assert!(deps.requires.is_empty());
    assert!(deps.provides.is_empty());
    assert!(deps.conflicts.is_empty());
}

#[test]
fn emit_package_treats_missing_deps_subtables_as_empty() {
    let host = Rc::new(RefCell::new(RecordingHost::default()));
    let mut sb = fresh_sandbox(host.clone());
    sb.run(
        "emit_package('foo', {'/usr/bin/foo'}, \
            { requires = { ['bar/main'] = '*' } })",
    )
    .unwrap();
    let h = host.borrow();
    let (_, _, deps) = &h.packages[0];
    assert_eq!(deps.requires.len(), 1);
    assert!(deps.provides.is_empty());
    assert!(deps.conflicts.is_empty());
}

#[test]
fn detected_systems_returns_a_sequence_of_strings() {
    let host = Rc::new(RefCell::new(RecordingHost {
        fixture_systems: vec!["autotools".into(), "cmake".into(), "pkgconfig".into()],
        ..Default::default()
    }));
    let mut sb = fresh_sandbox(host.clone());
    // Validate each element via direct indexing and length.
    sb.run(
        "local s = detected_systems()\n\
         if #s ~= 3 then (nil)() end\n\
         if s[1] ~= 'autotools' or s[2] ~= 'cmake' or s[3] ~= 'pkgconfig' then (nil)() end",
    )
    .expect("script should validate detected_systems shape");
}

#[test]
fn source_tree_marshals_each_variant_under_a_nonempty_call_stack() {
    // Calling `source_tree` with extra args pushes them onto the
    // closure's incoming stack BEFORE we build the outer table.
    // That dislodges absolute index 2 from being "the inner record
    // table" -- making the `set_field(-2, ...)` and
    // `raw_seti(-2, ...)` math actually depend on the negative
    // sign rather than coinciding with whatever ends up at idx 2.
    let host = Rc::new(RefCell::new(RecordingHost {
        fixture_tree: one_of_each_variant(),
        ..Default::default()
    }));
    let mut sb = fresh_sandbox(host.clone());

    sb.run(
        "local t = source_tree(99, 100, 'three', {})\n\
         if #t ~= 3 then (nil)() end\n\
         if t[1].type ~= 'regular' or t[1].path ~= '/usr/bin/foo' then (nil)() end\n\
         if t[2].type ~= 'symlink' or t[2].target ~= 'foo' then (nil)() end\n\
         if t[3].type ~= 'directory' or t[3].mode ~= 493 then (nil)() end",
    )
    .expect("script should validate source_tree shape under extra-arg stack");
}

#[test]
fn source_tree_marshals_each_variant() {
    let host = Rc::new(RefCell::new(RecordingHost {
        fixture_tree: one_of_each_variant(),
        ..Default::default()
    }));
    let mut sb = fresh_sandbox(host.clone());

    let sha = "abcd".repeat(16);
    sb.run(&format!(
        "local t = source_tree()\n\
         if #t ~= 3 then (nil)() end\n\
         \n\
         if t[1].type ~= 'regular' then (nil)() end\n\
         if t[1].path ~= '/usr/bin/foo' then (nil)() end\n\
         if t[1].mode ~= 493 then (nil)() end\n\
         if t[1].size ~= 4096 then (nil)() end\n\
         if t[1].sha256 ~= '{sha}' then (nil)() end\n\
         if t[1].target ~= nil then (nil)() end\n\
         \n\
         if t[2].type ~= 'symlink' then (nil)() end\n\
         if t[2].path ~= '/usr/bin/foo-alias' then (nil)() end\n\
         if t[2].target ~= 'foo' then (nil)() end\n\
         if t[2].mode ~= nil or t[2].sha256 ~= nil or t[2].size ~= nil then (nil)() end\n\
         \n\
         if t[3].type ~= 'directory' then (nil)() end\n\
         if t[3].path ~= '/usr/share/foo' then (nil)() end\n\
         if t[3].mode ~= 493 then (nil)() end\n\
         if t[3].sha256 ~= nil or t[3].size ~= nil or t[3].target ~= nil then (nil)() end",
    ))
    .expect("script should validate source_tree shape");
}

#[test]
fn emit_warning_rejects_non_string_with_a_runtime_error() {
    let host = Rc::new(RefCell::new(RecordingHost::default()));
    let mut sb = fresh_sandbox(host.clone());
    let err = sb.run("emit_warning({})").unwrap_err();
    assert!(matches!(err, pkg_lua::Error::Runtime(_)), "got {err:?}");
    assert!(host.borrow().warnings.is_empty());
}

#[test]
fn emit_license_rejects_non_table_files_with_a_runtime_error() {
    let host = Rc::new(RefCell::new(RecordingHost::default()));
    let mut sb = fresh_sandbox(host.clone());
    let err = sb.run("emit_license('MIT', '/just/a/string')").unwrap_err();
    assert!(matches!(err, pkg_lua::Error::Runtime(_)), "got {err:?}");
    assert!(host.borrow().licenses.is_empty());
}

#[test]
fn emit_package_rejects_non_string_element_in_files() {
    let host = Rc::new(RefCell::new(RecordingHost::default()));
    let mut sb = fresh_sandbox(host.clone());
    let err = sb.run("emit_package('foo', {'/a', 42, '/b'}, nil)").unwrap_err();
    let pkg_lua::Error::Runtime(msg) = &err else { panic!("got {err:?}") };
    assert!(msg.contains("argument 2 element"), "{msg}");
    assert!(host.borrow().packages.is_empty());
}

#[test]
fn emit_package_rejects_non_table_non_nil_deps() {
    let host = Rc::new(RefCell::new(RecordingHost::default()));
    let mut sb = fresh_sandbox(host.clone());
    let err = sb.run("emit_package('foo', {}, 42)").unwrap_err();
    assert!(matches!(err, pkg_lua::Error::Runtime(_)), "got {err:?}");
    assert!(host.borrow().packages.is_empty());
}

#[test]
fn emit_package_rejects_non_table_requires_subtable() {
    let host = Rc::new(RefCell::new(RecordingHost::default()));
    let mut sb = fresh_sandbox(host.clone());
    let err = sb
        .run("emit_package('foo', {}, { requires = 'not-a-table' })")
        .unwrap_err();
    assert!(matches!(err, pkg_lua::Error::Runtime(_)), "got {err:?}");
    assert!(host.borrow().packages.is_empty());
}

#[test]
fn emit_package_rejects_non_table_conflicts_subtable() {
    let host = Rc::new(RefCell::new(RecordingHost::default()));
    let mut sb = fresh_sandbox(host.clone());
    let err = sb
        .run("emit_package('foo', {}, { conflicts = 42 })")
        .unwrap_err();
    assert!(matches!(err, pkg_lua::Error::Runtime(_)), "got {err:?}");
    assert!(host.borrow().packages.is_empty());
}

#[test]
fn emit_package_rejects_non_table_provides_subtable() {
    let host = Rc::new(RefCell::new(RecordingHost::default()));
    let mut sb = fresh_sandbox(host.clone());
    let err = sb
        .run("emit_package('foo', {}, { provides = 'no good' })")
        .unwrap_err();
    assert!(matches!(err, pkg_lua::Error::Runtime(_)), "got {err:?}");
    assert!(host.borrow().packages.is_empty());
}

#[test]
fn emit_license_rejects_non_utf8_bytes_in_files() {
    // lua strings are 8-bit-clean; '\xff' is a single byte that is
    // not the start of a valid UTF-8 sequence. The marshalling
    // boundary rejects it instead of silently producing a String
    // with replacement characters or invalid UTF-8.
    let host = Rc::new(RefCell::new(RecordingHost::default()));
    let mut sb = fresh_sandbox(host.clone());
    let err = sb.run("emit_license('MIT', { '\\255bad' })").unwrap_err();
    assert!(matches!(err, pkg_lua::Error::Runtime(_)), "got {err:?}");
    assert!(host.borrow().licenses.is_empty());
}

#[test]
fn host_state_is_observable_to_caller_after_run() {
    // The whole point of the Rc<RefCell<_>> handle: the caller hands a
    // clone to install_host_api, the script mutates host state via
    // emit_*, and the caller reads it back through their clone.
    let host = Rc::new(RefCell::new(RecordingHost::default()));
    {
        let mut sb = fresh_sandbox(host.clone());
        sb.run(
            "emit_warning('w1')\n\
             emit_warning('w2')\n\
             emit_package('foo', {'/usr/bin/foo'}, nil)",
        )
        .unwrap();
        // sb drops here
    }
    let h = host.borrow();
    assert_eq!(h.warnings.len(), 2);
    assert_eq!(h.packages.len(), 1);
}

/// The blocker, observed from the one angle a test can see it. Pre-fix,
/// a validation failure inside a marshalling helper called
/// `sys::lua_error` directly, and the resulting longjmp reset the stack
/// pointer past every Rust frame in between -- the helper's own
/// half-filled accumulator, the registered closure, and `catch_unwind`'s
/// frame -- running no destructors. The leaked memory itself is not
/// observable in-process, but the destructors are: a guard held across
/// the failing call must still drop.
#[test]
fn a_validation_failure_unwinds_rust_frames_instead_of_jumping_past_them() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static DROPPED: AtomicUsize = AtomicUsize::new(0);

    struct DropGuard;
    impl Drop for DropGuard {
        fn drop(&mut self) {
            DROPPED.fetch_add(1, Ordering::SeqCst);
        }
    }

    let mut sb = LuaSandbox::create(ONE_MIB, ONE_BILLION).expect("create");
    sb.register("validates", |ctx| {
        // Owned, live across the failure -- exactly the shape of
        // `require_path_list`'s partially-filled Vec<PathBuf>.
        let _guard = DropGuard;
        let n = ctx.arg_count();
        if n != 1 {
            return Err(format!("validates(x): expected 1 argument, got {n}"));
        }
        Ok(0)
    })
    .expect("register");

    let err = sb.run("validates()").unwrap_err();
    assert!(matches!(err, pkg_lua::Error::Runtime(_)), "got {err:?}");
    assert_eq!(
        DROPPED.load(Ordering::SeqCst),
        1,
        "the guard held across a failing host call must be dropped, not \
         abandoned by a longjmp"
    );

    // The same failure repeated -- the sandbox is still usable and the
    // drop happens every time, not just on the first trip.
    let err = sb.run("validates(1, 2)").unwrap_err();
    assert!(matches!(err, pkg_lua::Error::Runtime(_)), "got {err:?}");
    assert_eq!(DROPPED.load(Ordering::SeqCst), 2);

    sb.run("validates('ok')").expect("valid call still succeeds");
    assert_eq!(DROPPED.load(Ordering::SeqCst), 3, "success drops it too");
}

/// The reported trigger, driven through the real host API: a
/// mid-iteration failure while `require_path_list` has already
/// accumulated validated entries. Asserts the visible contract -- error
/// surfaced, nothing recorded, sandbox reusable -- since the
/// accumulator's fate is only assertable via the drop test above.
#[test]
fn mid_iteration_validation_failure_leaves_the_sandbox_usable() {
    let host = Rc::new(RefCell::new(RecordingHost::default()));
    let mut sb = fresh_sandbox(host.clone());

    let err = sb.run("emit_package('foo', {'/a', 42, '/b'}, nil)").unwrap_err();
    let pkg_lua::Error::Runtime(msg) = &err else { panic!("got {err:?}") };
    assert!(msg.contains("argument 2 element"), "{msg}");
    assert!(host.borrow().packages.is_empty());

    // Same shape one level down: a non-string value partway through a
    // deps sub-table, where the accumulator is a BTreeMap.
    let err = sb
        .run("emit_package('foo', {}, {requires = {a = '1', b = 2}})")
        .unwrap_err();
    assert!(matches!(err, pkg_lua::Error::Runtime(_)), "got {err:?}");
    assert!(host.borrow().packages.is_empty());

    sb.run("emit_package('foo', {'/a'}, nil)").expect("still usable");
    assert_eq!(host.borrow().packages.len(), 1);
}


#[test]
fn deps_tables_are_read_raw_so_no_metamethod_runs() {
    let host = Rc::new(RefCell::new(RecordingHost::default()));
    let mut sb = LuaSandbox::create(ONE_MIB, ONE_BILLION).expect("create");
    sb.open_safe_stdlib().expect("open_safe_stdlib");
    sb.install_host_api(host.clone()).expect("install_host_api");
    sb.run(
        "local boom = {__index = function() error('boom') end}\n\
         for _ = 1, 100 do\n\
           emit_package('n', {'/a'}, setmetatable({}, boom))\n\
           emit_package('m', {}, {requires = setmetatable({}, boom)})\n\
         end",
    )
    .expect("an __index on deps is never consulted");
    let h = host.borrow();
    assert_eq!(h.packages.len(), 200);
    assert!(h.packages.iter().all(|(_, _, deps)| *deps == Deps::default()));
}

#[test]
fn source_tree_past_the_memory_cap_fails_as_memory_and_recovers() {
    let big: Vec<FileEntry> = (0..4096)
        .map(|i| {
            FileEntry::Symlink(SymlinkEntry {
                path: format!("/usr/lib/{i:0>200}"),
                target: "x".repeat(200),
                uid: 0,
                gid: 0,
            })
        })
        .collect();
    let host = Rc::new(RefCell::new(RecordingHost {
        fixture_tree: big,
        ..Default::default()
    }));
    let mut sb = LuaSandbox::create(256 * 1024, ONE_BILLION).expect("create");
    sb.install_host_api(host.clone()).expect("install_host_api");
    for _ in 0..3 {
        let err = sb.run("local t = source_tree()").unwrap_err();
        assert!(matches!(err, pkg_lua::Error::MemoryDuringRun), "got {err:?}");
    }
    host.borrow_mut().fixture_tree = one_of_each_variant();
    sb.run("if #source_tree() ~= 3 then (nil)() end")
        .expect("sandbox usable after a refused source_tree");
}

#[test]
fn array_shaped_deps_tables_are_rejected() {
    let host = Rc::new(RefCell::new(RecordingHost::default()));
    let mut sb = fresh_sandbox(host.clone());
    for script in [
        "emit_package('foo', {}, {provides = {'foo/bin'}})",
        "emit_package('foo', {}, {requires = {'bar'}})",
        "emit_package('foo', {}, {conflicts = {'bar'}})",
        "emit_package('foo', {}, {requires = {bar = 1}})",
    ] {
        let err = sb.run(script).unwrap_err();
        assert!(matches!(err, pkg_lua::Error::Runtime(_)), "{script}: got {err:?}");
    }
    assert!(host.borrow().packages.is_empty());
    sb.run("emit_package('foo', {}, {requires = {bar = '1'}})")
        .expect("a valid call after the rejections");
    assert_eq!(host.borrow().packages.len(), 1);
}

#[test]
fn non_string_name_and_spdx_are_rejected() {
    let host = Rc::new(RefCell::new(RecordingHost::default()));
    let mut sb = fresh_sandbox(host.clone());
    for script in ["emit_package(42, {})", "emit_license({}, {})"] {
        let err = sb.run(script).unwrap_err();
        assert!(matches!(err, pkg_lua::Error::Runtime(_)), "{script}: got {err:?}");
    }
    let h = host.borrow();
    assert!(h.packages.is_empty() && h.licenses.is_empty());
}

#[test]
fn empty_capability_names_are_rejected() {
    let host = Rc::new(RefCell::new(RecordingHost::default()));
    let mut sb = fresh_sandbox(host.clone());
    for field in ["requires", "conflicts", "provides"] {
        let script = format!("emit_package('foo', {{}}, {{{field} = {{[''] = '1'}}}})");
        let err = sb.run(&script).unwrap_err();
        assert!(matches!(err, pkg_lua::Error::Runtime(_)), "{field}: got {err:?}");
    }
    assert!(host.borrow().packages.is_empty());
}

#[test]
fn file_lists_must_be_sequences() {
    let host = Rc::new(RefCell::new(RecordingHost::default()));
    let mut sb = fresh_sandbox(host.clone());
    for script in [
        "emit_package('x', {a = '/p'})",
        "emit_package('x', {'/a', x = '/b'})",
        "emit_package('x', {[1] = '/a', [3] = '/c'})",
        "emit_license('MIT', {[2] = '/b'})",
    ] {
        let err = sb.run(script).unwrap_err();
        assert!(matches!(err, pkg_lua::Error::Runtime(_)), "{script}: got {err:?}");
    }
    let h = host.borrow();
    assert!(h.packages.is_empty() && h.licenses.is_empty());
}

#[test]
fn file_lists_arrive_in_index_order_whatever_the_insertion_order() {
    let host = Rc::new(RefCell::new(RecordingHost::default()));
    let mut sb = fresh_sandbox(host.clone());
    sb.run(
        "local t = {}\n\
         local i = 200\n\
         while i > 0 do t[i] = '/f' .. i; i = i - 1 end\n\
         emit_package('x', t)",
    )
    .unwrap();
    let h = host.borrow();
    let want: Vec<PathBuf> = (1..=200).map(|i| PathBuf::from(format!("/f{i}"))).collect();
    assert_eq!(h.packages[0].1, want);
}

#[test]
fn pairs_order_is_identical_across_fresh_sandboxes() {
    let order = || {
        let host = Rc::new(RefCell::new(RecordingHost::default()));
        let mut sb = LuaSandbox::create(ONE_MIB, ONE_BILLION).expect("create");
        sb.open_safe_stdlib().expect("open_safe_stdlib");
        sb.install_host_api(host.clone()).expect("install_host_api");
        sb.run(
            "local t = {}\n\
             for _, k in ipairs({'alpha', 'bravo', 'charlie', 'delta', 'echo',\n\
                                 'foxtrot', 'golf', 'hotel'}) do t[k] = true end\n\
             local seen = {}\n\
             for k in pairs(t) do seen[#seen + 1] = k end\n\
             emit_warning(table.concat(seen, ','))",
        )
        .unwrap();
        host.borrow().warnings.clone()
    };
    let first = order();
    for _ in 0..8 {
        assert_eq!(order(), first);
    }
}
