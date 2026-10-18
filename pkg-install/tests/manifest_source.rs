//! The seam that lets a caller resolve against head-only manifests: the
//! engine takes file lists and canonical bytes from a `ManifestSource`, never
//! off the resolution index.

mod common;

use std::borrow::Cow;
use std::collections::BTreeMap;

use common::{MapStore, build_payload, sha256_hex};
use pkg_format::{
    Deps, Drops, FileEntry, License, Manifest, MultiInstallable, PackageHeader, PayloadRef,
    RegularFile, Signature,
};
use pkg_install::{Goal, ManifestSource, PackageSpec, Selected};
use pkg_resolve::{PackageId, RepoIndex};
use tempfile::tempdir;

fn manifest(name: &str, abs_path: &str, content: &[u8]) -> Manifest {
    Manifest {
        meta: Default::default(),
        package: PackageHeader {
            name: name.into(),
            subpkg: "bin".into(),
            version: "1.0.0".into(),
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
        license: License {
            spdx: "MIT".into(),
            files: vec![],
        },
        files: vec![FileEntry::Regular(RegularFile {
            path: abs_path.into(),
            mode: 0o755,
            sha256: sha256_hex(content),
            size: content.len() as u64,
            uid: 0,
            gid: 0,
            build_id: None,
        })],
        signature: Signature {
            algorithm: "ed25519".into(),
            public_key: "00".repeat(32),
            value: "00".repeat(64),
        },
    }
}

fn manifest_at(name: &str, version: &str, abs_path: &str, content: &[u8]) -> Manifest {
    let mut m = manifest(name, abs_path, content);
    m.package.version = version.into();
    m
}

/// What a head-only index looks like: the manifest with its file list gone.
fn headless(m: &Manifest) -> Manifest {
    let mut h = m.clone();
    h.files.clear();
    h
}

#[derive(Default)]
struct Source(BTreeMap<String, Manifest>);

impl Source {
    fn of(manifests: &[Manifest]) -> Self {
        Self(manifests.iter().map(|m| (m.payload.sha256.clone(), m.clone())).collect())
    }
}

impl ManifestSource for Source {
    fn full(&self, selected: &Selected) -> Option<Cow<'_, Manifest>> {
        self.0.get(&selected.digest).map(Cow::Borrowed)
    }
}

struct Empty;

impl ManifestSource for Empty {
    fn full(&self, _: &Selected) -> Option<Cow<'_, Manifest>> {
        None
    }
}

/// Answers with a real manifest that is not the one asked for.
struct WrongArtifact(Manifest);

impl ManifestSource for WrongArtifact {
    fn full(&self, _: &Selected) -> Option<Cow<'_, Manifest>> {
        Some(Cow::Borrowed(&self.0))
    }
}

fn goal() -> Vec<Goal> {
    vec![Goal::Install(PackageSpec::any(PackageId::new("hello", "bin")))]
}

/// The whole point: plan and apply off an index with no file lists, and end
/// up with exactly what a full index would have produced.
#[test]
fn a_head_only_index_installs_identically() {
    let content = b"#!/bin/sh\necho hello\n";
    let (full, payload) = build_payload(
        manifest("hello", "/usr/bin/hello", content),
        "/usr/bin/hello",
        content,
    );
    let store = MapStore::new();
    store.insert(full.payload.sha256.clone(), payload);

    let heads = RepoIndex::from_manifests([headless(&full)]);
    let source = Source::of(std::slice::from_ref(&full));
    let (state_root, rootfs, proc_dir) =
        (tempdir().unwrap(), tempdir().unwrap(), tempdir().unwrap());
    let mut engine = pkg_install::Engine::open_full(
        state_root.path(),
        &heads,
        &source,
        &store,
        rootfs.path().to_path_buf(),
        proc_dir.path().to_path_buf(),
    )
    .unwrap();

    let plan = engine.plan(&goal()).unwrap();
    // meta_sha256 is the canonical-bytes hash, and the head manifest's bytes
    // are not the manifest's bytes -- this is the value that goes wrong
    // silently if the engine reads the index instead of the source.
    assert_eq!(
        plan.fetches[0].meta_sha256,
        sha256_hex(&pkg_format::canonical_bytes(&full))
    );
    assert_ne!(
        plan.fetches[0].meta_sha256,
        sha256_hex(&pkg_format::canonical_bytes(&headless(&full)))
    );

    engine.apply(plan).unwrap();
    assert_eq!(std::fs::read(rootfs.path().join("usr/bin/hello")).unwrap(), content);

    // And the file list reached pkg-state, which is what pkg verify, pkg
    // repair and the removal unlink walk read back.
    let state = pkg_state::open_readonly(state_root.path()).unwrap();
    let (_, committed) = state.list().next().expect("one package installed");
    assert_eq!(committed.files, full.files);
}

/// A full index is its own source, so the ordinary call path is unchanged.
#[test]
fn a_repo_index_is_its_own_manifest_source() {
    let content = b"x";
    let (full, _) = build_payload(
        manifest("hello", "/usr/bin/hello", content),
        "/usr/bin/hello",
        content,
    );
    let idx = RepoIndex::from_manifests([full.clone()]);
    let sel = Selected::from_manifest(&full);
    assert_eq!(idx.full(&sel).map(|m| m.into_owned()), Some(full));
}

#[test]
fn a_source_that_cannot_answer_fails_the_plan_loudly() {
    let content = b"x";
    let (full, _) = build_payload(
        manifest("hello", "/usr/bin/hello", content),
        "/usr/bin/hello",
        content,
    );
    let heads = RepoIndex::from_manifests([headless(&full)]);
    let (state_root, rootfs, proc_dir) =
        (tempdir().unwrap(), tempdir().unwrap(), tempdir().unwrap());
    let store = MapStore::new();
    let engine = pkg_install::Engine::open_full(
        state_root.path(),
        &heads,
        &Empty,
        &store,
        rootfs.path().to_path_buf(),
        proc_dir.path().to_path_buf(),
    )
    .unwrap();
    assert!(matches!(
        engine.plan(&goal()),
        Err(pkg_install::Error::ManifestMissing(_))
    ));
}

/// `Selected` identifies a package by payload content, so a source answering
/// with a different artifact is refused rather than installed.
#[test]
fn a_source_answering_with_another_artifact_is_refused() {
    let content = b"x";
    let (full, _) = build_payload(
        manifest("hello", "/usr/bin/hello", content),
        "/usr/bin/hello",
        content,
    );
    let other = b"different";
    let (impostor, _) = build_payload(
        manifest("hello", "/usr/bin/hello", other),
        "/usr/bin/hello",
        other,
    );
    assert_ne!(full.payload.sha256, impostor.payload.sha256);

    let heads = RepoIndex::from_manifests([headless(&full)]);
    let (state_root, rootfs, proc_dir) =
        (tempdir().unwrap(), tempdir().unwrap(), tempdir().unwrap());
    let store = MapStore::new();
    let wrong = WrongArtifact(impostor);
    let engine = pkg_install::Engine::open_full(
        state_root.path(),
        &heads,
        &wrong,
        &store,
        rootfs.path().to_path_buf(),
        proc_dir.path().to_path_buf(),
    )
    .unwrap();
    assert!(matches!(
        engine.plan(&goal()),
        Err(pkg_install::Error::ManifestDigestMismatch { .. })
    ));
}

/// The post-state suppression must read file lists from the source too.
///
/// `scan_remove_blockers` decides a loaded module is being overwritten rather
/// than taken away by asking whether the post-state still ships the `.ko` at
/// that path. Asking the resolution index makes that unanswerable at
/// `Facet::Resolve`, where `[[files]]` is stripped -- so a kernel rebuild that
/// keeps every path refused, and `needs_reboot` came back empty.
#[test]
fn post_state_suppression_survives_a_head_only_index() {
    let ko = "/usr/lib/modules/7.1.5-stable/kernel/arch/x86/kvm/kvm-intel.ko";
    let (state_root, rootfs, proc_dir) =
        (tempdir().unwrap(), tempdir().unwrap(), tempdir().unwrap());

    let old_content = b"module rel 4";
    let old = manifest_at("linux-kernel-stable", "7.1.5", ko, old_content);
    let staged = rootfs.path().join(ko.trim_start_matches('/'));
    std::fs::create_dir_all(staged.parent().unwrap()).unwrap();
    std::fs::write(&staged, old_content).unwrap();
    {
        let mut state = pkg_state::open(state_root.path()).unwrap();
        let mut tx = state.begin_transaction().unwrap();
        tx.add(old).unwrap();
        tx.commit().unwrap();
    }
    std::fs::write(proc_dir.path().join("modules"), "kvm_intel 462848 0 - Live 0xff\n").unwrap();

    // The rebuild: a new release shipping the very same .ko path.
    let new_content = b"module rel 5";
    let (new, payload) = build_payload(
        manifest_at("linux-kernel-stable", "7.1.6", ko, new_content),
        ko,
        new_content,
    );
    let store = MapStore::new();
    store.insert(new.payload.sha256.clone(), payload);

    // Exactly the production wiring: resolve against heads, take complete
    // manifests from the source.
    let heads = RepoIndex::from_manifests([headless(&new)]);
    let source = Source::of(std::slice::from_ref(&new));
    let mut engine = pkg_install::Engine::open_full(
        state_root.path(),
        &heads,
        &source,
        &store,
        rootfs.path().to_path_buf(),
        proc_dir.path().to_path_buf(),
    )
    .unwrap();

    let plan = engine
        .plan(&[Goal::Converge(Selected::from_manifest(&new))])
        .unwrap();
    assert_eq!(plan.closure.upgrade.len(), 1);
    assert!(
        plan.gc_checks.is_empty(),
        "the post-state ships the .ko at the same path: {:?}",
        plan.gc_checks
    );

    let result = engine.apply(plan).unwrap();
    assert_eq!(std::fs::read(&staged).unwrap(), new_content);
    assert_eq!(result.needs_reboot.len(), 1);
    assert_eq!(result.needs_reboot[0].module, "kvm_intel");
}

/// Counts every `full` call, to hold apply to one fetch per package.
struct Counting<'a>(&'a Source, std::cell::Cell<usize>);

impl ManifestSource for Counting<'_> {
    fn full(&self, selected: &Selected) -> Option<Cow<'_, Manifest>> {
        self.1.set(self.1.get() + 1);
        self.0.full(selected)
    }
}

#[test]
fn apply_asks_the_source_once_per_incoming_package() {
    let content = b"#!/bin/sh\necho hello\n";
    let (full, payload) = build_payload(
        manifest("hello", "/usr/bin/hello", content),
        "/usr/bin/hello",
        content,
    );
    let store = MapStore::new();
    store.insert(full.payload.sha256.clone(), payload);
    let heads = RepoIndex::from_manifests([headless(&full)]);
    let source = Source::of(std::slice::from_ref(&full));
    let counting = Counting(&source, std::cell::Cell::new(0));
    let (state_root, rootfs, proc_dir) =
        (tempdir().unwrap(), tempdir().unwrap(), tempdir().unwrap());
    let mut engine = pkg_install::Engine::open_full(
        state_root.path(),
        &heads,
        &counting,
        &store,
        rootfs.path().to_path_buf(),
        proc_dir.path().to_path_buf(),
    )
    .unwrap();

    let plan = engine.plan(&goal()).unwrap();
    counting.1.set(0);
    engine.apply(plan).unwrap();

    assert_eq!(counting.1.get(), 1);
    assert!(rootfs.path().join("usr/bin/hello").exists());
}

struct SameDigestOtherName(Manifest);

impl ManifestSource for SameDigestOtherName {
    fn full(&self, _: &Selected) -> Option<Cow<'_, Manifest>> {
        Some(Cow::Borrowed(&self.0))
    }
}

// A signed manifest for another name carrying the same payload would bring
// its own modes, deps and state record in under the selected package.
#[test]
fn a_same_digest_manifest_for_another_name_is_refused() {
    let content = b"#!/bin/sh\necho hello\n";
    let (full, payload) =
        build_payload(manifest("hello", "/usr/bin/hello", content), "/usr/bin/hello", content);
    let store = MapStore::new();
    store.insert(full.payload.sha256.clone(), payload);
    let mut impostor = full.clone();
    impostor.package.name = "impostor".into();
    if let FileEntry::Regular(r) = &mut impostor.files[0] {
        r.mode = 0o4755;
    }
    let heads = RepoIndex::from_manifests([full.clone()]);
    let src = SameDigestOtherName(impostor);
    let (state_root, rootfs, proc_dir) = (tempdir().unwrap(), tempdir().unwrap(), tempdir().unwrap());
    let mut engine = pkg_install::Engine::open_full(
        state_root.path(),
        &heads,
        &src,
        &store,
        rootfs.path().to_path_buf(),
        proc_dir.path().to_path_buf(),
    )
    .unwrap();
    let goal = Goal::Install(PackageSpec::any(PackageId::new("hello", "bin")));
    let refused = engine.plan(&[goal]).and_then(|plan| engine.apply(plan));
    assert!(
        matches!(refused, Err(pkg_install::Error::ManifestIdentityMismatch { .. })),
        "{refused:?}"
    );
    assert!(!rootfs.path().join("usr/bin/hello").exists());
}

/// Records `prefetch` and `full` calls in order.
struct Recording<'a>(&'a Source, std::cell::RefCell<Vec<String>>);

impl ManifestSource for Recording<'_> {
    fn full(&self, selected: &Selected) -> Option<Cow<'_, Manifest>> {
        self.1.borrow_mut().push(format!("full {}", selected.id));
        self.0.full(selected)
    }

    fn prefetch(&self, wanted: &[&Selected]) {
        let mut ids: Vec<String> = wanted.iter().map(|s| s.id.to_string()).collect();
        ids.sort();
        self.1.borrow_mut().push(format!("prefetch {}", ids.join(" ")));
    }
}

/// A remote source pays a round trip per `full`; told the whole incoming set
/// up front, it can fetch them together.
#[test]
fn a_plan_hands_the_source_every_incoming_package_before_the_first_ask() {
    let (a, b) = (b"#!/bin/sh\necho a\n", b"#!/bin/sh\necho b\n");
    let (fa, _) = build_payload(manifest("alpha", "/usr/bin/alpha", a), "/usr/bin/alpha", a);
    let (fb, _) = build_payload(manifest("beta", "/usr/bin/beta", b), "/usr/bin/beta", b);
    let heads = RepoIndex::from_manifests([headless(&fa), headless(&fb)]);
    let source = Source::of(&[fa, fb]);
    let recording = Recording(&source, Default::default());
    let store = MapStore::new();
    let (state_root, rootfs, proc_dir) =
        (tempdir().unwrap(), tempdir().unwrap(), tempdir().unwrap());
    let engine = pkg_install::Engine::open_full(
        state_root.path(),
        &heads,
        &recording,
        &store,
        rootfs.path().to_path_buf(),
        proc_dir.path().to_path_buf(),
    )
    .unwrap();

    engine
        .plan(&[
            Goal::Install(PackageSpec::any(PackageId::new("alpha", "bin"))),
            Goal::Install(PackageSpec::any(PackageId::new("beta", "bin"))),
        ])
        .unwrap();

    let calls = recording.1.into_inner();
    assert_eq!(calls[0], "prefetch alpha/bin beta/bin", "{calls:?}");
    assert_eq!(calls.iter().filter(|c| c.starts_with("prefetch")).count(), 1, "{calls:?}");
}
