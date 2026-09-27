//! End-to-end loop test: publish-shaped on-disk layout -> pkg-cli's
//! `repo::load` + `FilesystemStore` -> pkg-install plan + apply.
//!
//! Closes the "publish -> fetch -> install" gap with a single,
//! deterministic on-disk fixture: writes one manifest and one
//! `.pkg-data` blob into the canonical layout from
//! `docs/design/repo.md`, then drives `pkg-install` against pkg-cli's
//! consumers and asserts the file lands on a tmp rootfs.

mod support;

use std::os::unix::fs::PermissionsExt;
use std::process::Command;

use pkg_cli::common::{repo, store::FilesystemStore};
use pkg_format::{
    Deps, Drops, FileEntry, License, Manifest, MultiInstallable, PackageHeader, PayloadRef,
    RegularFile, Signature,
};
use pkg_install::{Engine, Goal, PackageSpec};
use pkg_resolve::PackageId;
use pkg_tuf::{Sig, Signed, Snapshot as TufRoleSnapshot, Targets, Timestamp};
use sha2::{Digest, Sha256};
use support::{pkg_bin, write_manifest_canonical, write_payload_canonical};

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

fn manifest_with_one_file(
    name: &str,
    version: &str,
    abs_path: &str,
    content: &[u8],
) -> Manifest {
    Manifest {
        meta: Default::default(),
        package: PackageHeader {
            name: name.into(),
            subpkg: "bin".into(),
            version: version.into(),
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

fn build_payload(mut manifest: Manifest, abs_path: &str, content: &[u8]) -> (Manifest, Vec<u8>) {
    let staging = tempfile::tempdir().unwrap();
    let rel = abs_path.trim_start_matches('/');
    let staged = staging.path().join(rel);
    std::fs::create_dir_all(staged.parent().unwrap()).unwrap();
    std::fs::write(&staged, content).unwrap();

    let mut buf: Vec<u8> = Vec::new();
    pkg_payload::write_payload(staging.path(), &manifest, &mut buf).unwrap();
    manifest.payload.size = buf.len() as u64;
    manifest.payload.sha256 = sha256_hex(&buf);
    (manifest, buf)
}

#[test]
fn install_loop_against_canonical_repo_layout() {
    let tmp = tempfile::tempdir().unwrap();
    let repo_root = tmp.path().join("repo");
    let state_root = tmp.path().join("state");
    let rootfs = tmp.path().join("rootfs");
    let proc_dir = tmp.path().join("proc");
    std::fs::create_dir_all(&repo_root).unwrap();
    std::fs::create_dir_all(&state_root).unwrap();
    std::fs::create_dir_all(&rootfs).unwrap();
    std::fs::create_dir_all(&proc_dir).unwrap();

    let content = b"#!/bin/sh\necho hello-canonical\n";
    let (manifest, payload_bytes) = build_payload(
        manifest_with_one_file("hello", "1.0.0", "/usr/bin/hello", content),
        "/usr/bin/hello",
        content,
    );

    write_manifest_canonical(&repo_root, &manifest);
    write_payload_canonical(&repo_root, &manifest.payload.sha256, &payload_bytes);

    let repo_idx = repo::load(&repo_root, repo::Facet::Full).unwrap();
    let store = FilesystemStore {
        dir: repo_root.clone(),
    };

    let mut engine = Engine::open_with(
        &state_root,
        &repo_idx,
        &store,
        rootfs.clone(),
        proc_dir.clone(),
    )
    .unwrap();

    let plan = engine
        .plan(&[Goal::Install(PackageSpec::any(PackageId::new(
            "hello", "bin",
        )))])
        .unwrap();
    assert_eq!(plan.fetches.len(), 1);
    assert_eq!(plan.fetches[0].data_sha256, manifest.payload.sha256);

    let result = engine.apply(plan).unwrap();
    assert_eq!(result.installed.len(), 1);

    let extracted = rootfs.join("usr/bin/hello");
    assert_eq!(std::fs::read(&extracted).unwrap(), content);
    let mode = std::fs::metadata(&extracted).unwrap().permissions().mode() & 0o7777;
    assert_eq!(mode, 0o755);
}

#[test]
fn search_finds_manifest_in_canonical_layout_via_binary() {
    let tmp = tempfile::tempdir().unwrap();
    let repo_root = tmp.path().join("repo");
    std::fs::create_dir_all(&repo_root).unwrap();

    let m = manifest_with_one_file("libfoo", "2.1.0", "/usr/share/libfoo/marker", b"x");
    write_manifest_canonical(&repo_root, &m);

    let out = Command::new(pkg_bin())
        .arg("--repos-dir")
        .arg(support::empty_repos_dir())
        .args([
            "--repo",
            repo_root.to_str().unwrap(),
            "search",
            "libfoo",
        ])
        .output()
        .expect("spawn pkg");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    // Collapsed by default: one row for the package, with the runtime
    // subpackage classes in brackets.
    assert!(stdout.contains("libfoo  2.1.0  [/bin]"), "stdout: {}", stdout);
}

fn write_valid_tuf_dir(dir: &std::path::Path) {
    std::fs::create_dir_all(dir).unwrap();
    let expires = "2099-01-01T00:00:00Z".to_string();
    let targets = Signed {
        signed: Targets::new(1, expires.clone()),
        signatures: Vec::<Sig>::new(),
    };
    let snapshot = Signed {
        signed: TufRoleSnapshot::new(1, expires.clone()),
        signatures: Vec::<Sig>::new(),
    };
    let timestamp = Signed {
        signed: Timestamp::new(1, expires),
        signatures: Vec::<Sig>::new(),
    };
    std::fs::write(dir.join("targets.json"), targets.to_json_bytes().unwrap()).unwrap();
    std::fs::write(dir.join("snapshot.json"), snapshot.to_json_bytes().unwrap()).unwrap();
    std::fs::write(dir.join("timestamp.json"), timestamp.to_json_bytes().unwrap()).unwrap();
}

/// A 32-raw-byte Ed25519 key for `--sign-key`. A bundle's TUF metadata is
/// signed as the bundle is written, so every `bundle create` needs one; the
/// default is the `pkg keygen` build key, which a test must not depend on.
fn sign_key(dir: &std::path::Path) -> std::path::PathBuf {
    let path = dir.join("bundle.key");
    let (_, key) = pkg_sign::generate();
    std::fs::write(&path, key.as_bytes()).unwrap();
    path
}

#[test]
fn bundle_create_reads_blobs_from_canonical_layout() {
    // Regression: `bundle create` must resolve payload blobs through the
    // same canonical->flat layout FilesystemStore uses, not the flat
    // `<dir>/<sha>.pkg-data` path only. Here only the canonical
    // `<dir>/data/<sha[:2]>/<sha[2:4]>/<sha>` blob exists, matching what
    // dispatcher's FilesystemPublisher writes -- the old hardcoded flat
    // read failed with NotFound.
    let tmp = tempfile::tempdir().unwrap();
    let repo_root = tmp.path().join("repo");
    let tuf_dir = tmp.path().join("tuf");
    std::fs::create_dir_all(&repo_root).unwrap();

    let content = b"canonical-bundle-payload";
    let (manifest, payload_bytes) = build_payload(
        manifest_with_one_file("hello", "1.0.0", "/usr/bin/hello", content),
        "/usr/bin/hello",
        content,
    );
    write_manifest_canonical(&repo_root, &manifest);
    write_payload_canonical(&repo_root, &manifest.payload.sha256, &payload_bytes);
    write_valid_tuf_dir(&tuf_dir);

    let out_path = tmp.path().join("hello.pkgtar");
    let key = sign_key(tmp.path());
    let out = Command::new(pkg_bin())
        .arg("--repos-dir")
        .arg(support::empty_repos_dir())
        .args([
            "--repo",
            repo_root.to_str().unwrap(),
            "bundle",
            "create",
            "--output",
            out_path.to_str().unwrap(),
            "--closure",
            "hello",
            "--tuf-dir",
            tuf_dir.to_str().unwrap(),
            "--sign-key",
            key.to_str().unwrap(),
        ])
        .output()
        .expect("spawn pkg");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out_path.exists(), "bundle output not written");

    // The emitted bundle round-trips: the canonical blob was captured.
    let f = std::fs::File::open(&out_path).unwrap();
    let mut reader = pkg_tar::read_bundle(f).unwrap();
    let extract_root = tmp.path().join("extracted");
    std::fs::create_dir_all(&extract_root).unwrap();
    reader.extract_to_repo(&extract_root).unwrap();
    let blob = repo_layout::data_path(&extract_root, &manifest.payload.sha256).unwrap();
    assert_eq!(std::fs::read(&blob).unwrap(), payload_bytes);
}

#[test]
fn bundle_create_reads_blobs_from_a_configured_path_repo() {
    // Regression: bundle create read blobs from --payload-dir alone, so a
    // closure resolved through a configured chain -- a `pkg build` output
    // repo in repos.d -- could not be bundled. --repo points at an empty
    // dir here, which is where the old code looked.
    let tmp = tempfile::tempdir().unwrap();
    let repo_root = tmp.path().join("local");
    let empty = tmp.path().join("empty");
    let repos_d = tmp.path().join("repos.d");
    let tuf_dir = tmp.path().join("tuf");
    for d in [&repo_root, &empty, &repos_d] {
        std::fs::create_dir_all(d).unwrap();
    }
    let content = b"built-locally";
    let (manifest, payload_bytes) = build_payload(
        manifest_with_one_file("hello", "1.0.0", "/usr/bin/hello", content),
        "/usr/bin/hello",
        content,
    );
    write_manifest_canonical(&repo_root, &manifest);
    write_payload_canonical(&repo_root, &manifest.payload.sha256, &payload_bytes);
    write_valid_tuf_dir(&tuf_dir);
    std::fs::write(
        repos_d.join("10-local.toml"),
        format!(
            "name = \"local\"\npath = \"{}\"\npriority = 10\nenabled = true\n",
            repo_root.display()
        ),
    )
    .unwrap();

    let out_path = tmp.path().join("hello.pkgtar");
    let key = sign_key(tmp.path());
    let out = Command::new(pkg_bin())
        .arg("--repos-dir")
        .arg(&repos_d)
        .args([
            "--repo",
            empty.to_str().unwrap(),
            "bundle",
            "create",
            "--output",
            out_path.to_str().unwrap(),
            "--closure",
            "hello",
            "--tuf-dir",
            tuf_dir.to_str().unwrap(),
            "--sign-key",
            key.to_str().unwrap(),
        ])
        .output()
        .expect("spawn pkg");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let f = std::fs::File::open(&out_path).unwrap();
    let mut reader = pkg_tar::read_bundle(f).unwrap();
    let extract_root = tmp.path().join("extracted");
    std::fs::create_dir_all(&extract_root).unwrap();
    reader.extract_to_repo(&extract_root).unwrap();
    let blob = repo_layout::data_path(&extract_root, &manifest.payload.sha256).unwrap();
    assert_eq!(std::fs::read(&blob).unwrap(), payload_bytes);
}

#[test]
fn bundle_create_without_a_closure_bundles_everything_the_repo_ships() {
    // The contributor flow: build into one repo dir, chain it, bundle it --
    // no --closure to spell out. A real signed repo, published the way
    // `pkg build` publishes, so targets.json is what the roots come from.
    let tmp = tempfile::tempdir().unwrap();
    let repo_root = tmp.path().join("local");
    let empty = tmp.path().join("empty");
    let repos_d = tmp.path().join("repos.d");
    for d in [&repo_root, &empty, &repos_d] {
        std::fs::create_dir_all(d).unwrap();
    }
    let content = b"built-locally";
    let (manifest, payload_bytes) = build_payload(
        manifest_with_one_file("hello", "1.0.0", "/usr/bin/hello", content),
        "/usr/bin/hello",
        content,
    );
    let payload_path = tmp.path().join("hello.pkg-data");
    std::fs::write(&payload_path, &payload_bytes).unwrap();
    let item = repo_server::PublishItem {
        name: "hello".into(),
        subpkg: "bin".into(),
        version: "1.0.0".into(),
        release: 1,
        arch: "x86_64".into(),
        claimed_sha256: manifest.payload.sha256.clone(),
        manifest_bytes: pkg_format::canonical_bytes(&manifest),
        payload_path,
    };
    let mut current = std::collections::BTreeMap::new();
    current.insert(
        "hello".to_string(),
        repo_server::Nvr {
            version: "1.0.0".into(),
            release: 1,
        },
    );
    let (_, key) = pkg_sign::generate();
    let signer = pkg_tuf::Signer::new(key).unwrap();
    repo_server::Repo::open(&repo_root)
        .unwrap()
        .publish_layer(
            &[item],
            Some(&repo_server::PinSet {
                current,
                ..Default::default()
            }),
            Some(&signer),
        )
        .unwrap();
    std::fs::write(
        repos_d.join("10-local.toml"),
        format!(
            "name = \"local\"\npath = \"{}\"\npriority = 10\nenabled = true\n",
            repo_root.display()
        ),
    )
    .unwrap();

    let out_path = tmp.path().join("all.pkgtar");
    let key = sign_key(tmp.path());
    let out = Command::new(pkg_bin())
        .arg("--repos-dir")
        .arg(&repos_d)
        .args([
            "--repo",
            empty.to_str().unwrap(),
            "bundle",
            "create",
            "--output",
            out_path.to_str().unwrap(),
            "--tuf-dir",
            repo_root.join("metadata").to_str().unwrap(),
            "--sign-key",
            key.to_str().unwrap(),
        ])
        .output()
        .expect("spawn pkg");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let f = std::fs::File::open(&out_path).unwrap();
    let reader = pkg_tar::read_bundle(f).unwrap();
    let names: Vec<String> = reader
        .manifests()
        .iter()
        .map(|m| format!("{}/{}", m.package.name, m.package.subpkg))
        .collect();
    assert_eq!(names, ["hello/bin"]);
}

/// Publish `<name>/bin 1.0.0-1` carrying `content` into a signed repo at
/// `repo_root`, the way `pkg build` publishes.
fn publish_pkg(repo_root: &std::path::Path, name: &str, content: &[u8]) {
    publish_with_deps(repo_root, name, content, pkg_format::Deps::default());
}

/// Publish one named subpackage of `name` into `repo_root`, so a repo can
/// carry several subpkgs of one package -- `bin`, `debug`, `lang/de` -- the
/// way a real build's output does. Repeated calls accumulate: each publishes
/// under the same name-level pin.
fn publish_subpkg(repo_root: &std::path::Path, name: &str, subpkg: &str, content: &[u8]) {
    std::fs::create_dir_all(repo_root).unwrap();
    let abs_path = format!("/usr/lib/{name}/{}", subpkg.replace('/', "-"));
    let (mut manifest, payload_bytes) = build_payload(
        manifest_with_one_file(name, "1.0.0", &abs_path, content),
        &abs_path,
        content,
    );
    manifest.package.subpkg = subpkg.to_string();
    // build_payload signed nothing; the bundle path verifies signatures, and
    // these tests reach it through --no-verify or an explicit key.
    let payload_path =
        repo_root.with_extension(format!("{name}.{}.pkg-data", subpkg.replace('/', "-")));
    std::fs::write(&payload_path, &payload_bytes).unwrap();
    let item = repo_server::PublishItem {
        name: name.into(),
        subpkg: subpkg.into(),
        version: "1.0.0".into(),
        release: 1,
        arch: "x86_64".into(),
        claimed_sha256: manifest.payload.sha256.clone(),
        manifest_bytes: pkg_format::canonical_bytes(&manifest),
        payload_path,
    };
    let mut current = std::collections::BTreeMap::new();
    current.insert(
        name.to_string(),
        repo_server::Nvr {
            version: "1.0.0".into(),
            release: 1,
        },
    );
    // One key across calls: the root enrolls the first publish's key and
    // refuses any other.
    let key = pkg_sign::PrivateKey::from_seed_hex(&"42".repeat(32)).unwrap();
    let signer = pkg_tuf::Signer::new(key).unwrap();
    repo_server::Repo::open(repo_root)
        .unwrap()
        .publish_layer(
            &[item],
            Some(&repo_server::PinSet {
                current,
                ..Default::default()
            }),
            Some(&signer),
        )
        .unwrap();
}

/// As [`publish_pkg`], with dependency edges on the published manifest.
fn publish_with_deps(
    repo_root: &std::path::Path,
    name: &str,
    content: &[u8],
    deps: pkg_format::Deps,
) {
    std::fs::create_dir_all(repo_root).unwrap();
    let abs_path = format!("/usr/bin/{name}");
    let (mut manifest, payload_bytes) = build_payload(
        manifest_with_one_file(name, "1.0.0", &abs_path, content),
        &abs_path,
        content,
    );
    manifest.deps = deps;
    let payload_path = repo_root.with_extension(format!("{name}.pkg-data"));
    std::fs::write(&payload_path, &payload_bytes).unwrap();
    let item = repo_server::PublishItem {
        name: name.into(),
        subpkg: "bin".into(),
        version: "1.0.0".into(),
        release: 1,
        arch: "x86_64".into(),
        claimed_sha256: manifest.payload.sha256.clone(),
        manifest_bytes: pkg_format::canonical_bytes(&manifest),
        payload_path,
    };
    let mut current = std::collections::BTreeMap::new();
    current.insert(
        name.to_string(),
        repo_server::Nvr {
            version: "1.0.0".into(),
            release: 1,
        },
    );
    let (_, key) = pkg_sign::generate();
    let signer = pkg_tuf::Signer::new(key).unwrap();
    repo_server::Repo::open(repo_root)
        .unwrap()
        .publish_layer(
            &[item],
            Some(&repo_server::PinSet {
                current,
                ..Default::default()
            }),
            Some(&signer),
        )
        .unwrap();
}

fn bundled_names(bundle: &std::path::Path) -> Vec<String> {
    let reader = pkg_tar::read_bundle(std::fs::File::open(bundle).unwrap()).unwrap();
    reader
        .manifests()
        .iter()
        .map(|m| format!("{}/{}", m.package.name, m.package.subpkg))
        .collect()
}

#[test]
fn bundle_create_from_repo_dir_needs_no_repos_d_entry() {
    // The one-step contributor flow: no drop-in, no --tuf-dir, no --closure.
    let tmp = tempfile::tempdir().unwrap();
    let local = tmp.path().join("local");
    let empty = tmp.path().join("empty");
    let repos_d = tmp.path().join("repos.d");
    for d in [&empty, &repos_d] {
        std::fs::create_dir_all(d).unwrap();
    }
    publish_pkg(&local, "hello", b"built-locally");

    let out_path = tmp.path().join("all.pkgtar");
    let key = sign_key(tmp.path());
    let out = Command::new(pkg_bin())
        .arg("--repos-dir")
        .arg(&repos_d)
        .args([
            "--repo",
            empty.to_str().unwrap(),
            "bundle",
            "create",
            "--from-repo-dir",
            local.to_str().unwrap(),
            "--output",
            out_path.to_str().unwrap(),
            "--sign-key",
            key.to_str().unwrap(),
        ])
        .output()
        .expect("spawn pkg");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(bundled_names(&out_path), ["hello/bin"]);
}

#[test]
fn a_bundle_spanning_two_repos_lists_every_manifest_in_its_metadata() {
    // The bug: the source repo's targets.json was embedded verbatim, so a
    // closure spanning the chain travelled with the other repo's packages
    // unlisted -- and the repo a `bundle install` populates reads that list
    // as its current set, leaving them invisible there.
    let tmp = tempfile::tempdir().unwrap();
    let local = tmp.path().join("local");
    let other = tmp.path().join("other");
    let empty = tmp.path().join("empty");
    let repos_d = tmp.path().join("repos.d");
    for d in [&empty, &repos_d] {
        std::fs::create_dir_all(d).unwrap();
    }
    publish_pkg(&local, "hello", b"ours");
    publish_pkg(&other, "tool", b"theirs");
    std::fs::write(
        repos_d.join("10-other.toml"),
        format!(
            "name = \"other\"\npath = \"{}\"\npriority = 10\nenabled = true\n",
            other.display()
        ),
    )
    .unwrap();

    let out_path = tmp.path().join("both.pkgtar");
    let key = sign_key(tmp.path());
    let out = Command::new(pkg_bin())
        .arg("--repos-dir")
        .arg(&repos_d)
        .args([
            "--repo",
            empty.to_str().unwrap(),
            "bundle",
            "create",
            "--from-repo-dir",
            local.to_str().unwrap(),
            "--closure",
            "hello",
            "--closure",
            "tool",
            "--output",
            out_path.to_str().unwrap(),
            "--sign-key",
            key.to_str().unwrap(),
        ])
        .output()
        .expect("spawn pkg");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mut names = bundled_names(&out_path);
    names.sort();
    assert_eq!(names, ["hello/bin", "tool/bin"]);

    // What the receiving side reads as its current set.
    let extract = tmp.path().join("extracted");
    let f = std::fs::File::open(&out_path).unwrap();
    pkg_tar::read_bundle(f)
        .unwrap()
        .extract_to_repo(&extract)
        .unwrap();
    let targets: serde_json::Value =
        serde_json::from_slice(&std::fs::read(extract.join("metadata/targets.json")).unwrap())
            .unwrap();
    let mut listed: Vec<&str> = targets["signed"]["targets"]
        .as_object()
        .unwrap()
        .keys()
        .map(|k| k.as_str())
        .collect();
    listed.sort();
    assert_eq!(
        listed,
        [
            "pkgs/hello/bin/1.0.0/1/x86_64/pkg-meta",
            "pkgs/tool/bin/1.0.0/1/x86_64/pkg-meta"
        ]
    );
}

#[test]
fn a_root_the_chain_resolves_to_another_build_is_refused() {
    // Two repos carry hello 1.0.0-1 built to different bytes. Only `other` is
    // configured, so the chain resolves its build -- the same N-V-R as the
    // one `local` signs, which a version comparison would have waved through.
    let tmp = tempfile::tempdir().unwrap();
    let local = tmp.path().join("local");
    let other = tmp.path().join("other");
    let empty = tmp.path().join("empty");
    let repos_d = tmp.path().join("repos.d");
    for d in [&empty, &repos_d] {
        std::fs::create_dir_all(d).unwrap();
    }
    publish_pkg(&local, "hello", b"ours");
    publish_pkg(&other, "hello", b"theirs");
    std::fs::write(
        repos_d.join("10-other.toml"),
        format!(
            "name = \"other\"\npath = \"{}\"\npriority = 10\nenabled = true\n",
            other.display()
        ),
    )
    .unwrap();

    let out_path = tmp.path().join("all.pkgtar");
    let key = sign_key(tmp.path());
    let out = Command::new(pkg_bin())
        .arg("--repos-dir")
        .arg(&repos_d)
        .args([
            "--repo",
            empty.to_str().unwrap(),
            "bundle",
            "create",
            "--tuf-dir",
            local.join("metadata").to_str().unwrap(),
            "--output",
            out_path.to_str().unwrap(),
            "--sign-key",
            key.to_str().unwrap(),
        ])
        .output()
        .expect("spawn pkg");
    assert!(!out.status.success(), "a shadowed root must be refused");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("hello/bin 1.0.0-1 (the chain resolves another build: 1.0.0-1)"),
        "stderr: {stderr}"
    );
    assert!(!out_path.exists(), "no bundle may be written");
}

#[test]
fn a_bundle_carries_what_it_names_and_full_closure_adds_the_rest() {
    // Handing over what you built should not ship the distribution's libc
    // behind it, so expansion is opt-in.
    let tmp = tempfile::tempdir().unwrap();
    let local = tmp.path().join("local");
    let other = tmp.path().join("other");
    let empty = tmp.path().join("empty");
    let repos_d = tmp.path().join("repos.d");
    for d in [&empty, &repos_d] {
        std::fs::create_dir_all(d).unwrap();
    }
    let mut requires = std::collections::BTreeMap::new();
    requires.insert(
        pkg_format::Capability::soname("libdemo.so.1"),
        String::new(),
    );
    publish_with_deps(
        &local,
        "app",
        b"ours",
        pkg_format::Deps {
            requires,
            ..Default::default()
        },
    );
    let mut provides = std::collections::BTreeMap::new();
    provides.insert(
        pkg_format::Capability::soname("libdemo.so.1"),
        pkg_format::ProvideAttrs::default(),
    );
    publish_with_deps(
        &other,
        "libdemo",
        b"theirs",
        pkg_format::Deps {
            provides,
            ..Default::default()
        },
    );
    std::fs::write(
        repos_d.join("10-other.toml"),
        format!(
            "name = \"other\"\npath = \"{}\"\npriority = 10\nenabled = true\n",
            other.display()
        ),
    )
    .unwrap();

    let key = sign_key(tmp.path());
    let bundle = |out_path: &std::path::Path, extra: &[&str]| {
        let mut args = vec![
            "--repo",
            empty.to_str().unwrap(),
            "bundle",
            "create",
            "--from-repo-dir",
            local.to_str().unwrap(),
            "--closure",
            "app",
            "--output",
            out_path.to_str().unwrap(),
            "--sign-key",
            key.to_str().unwrap(),
        ];
        args.extend_from_slice(extra);
        let out = Command::new(pkg_bin())
            .arg("--repos-dir")
            .arg(&repos_d)
            .args(&args)
            .output()
            .expect("spawn pkg");
        assert!(
            out.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };

    let named = tmp.path().join("named.pkgtar");
    bundle(&named, &[]);
    assert_eq!(bundled_names(&named), ["app/bin"]);

    let full = tmp.path().join("full.pkgtar");
    bundle(&full, &["--full-closure"]);
    let mut names = bundled_names(&full);
    names.sort();
    assert_eq!(names, ["app/bin", "libdemo/bin"]);
}

/// Bundle `names` out of `repo_root` into `out_path`, signed with `key`.
fn bundle_from(repo_root: &std::path::Path, out_path: &std::path::Path, key: &std::path::Path) {
    let repos_d = out_path.with_extension("repos.d");
    std::fs::create_dir_all(&repos_d).unwrap();
    let out = Command::new(pkg_bin())
        .arg("--repos-dir")
        .arg(&repos_d)
        .args([
            "--repo",
            repo_root.to_str().unwrap(),
            "bundle",
            "create",
            "--from-repo-dir",
            repo_root.to_str().unwrap(),
            "--output",
            out_path.to_str().unwrap(),
            "--sign-key",
            key.to_str().unwrap(),
        ])
        .output()
        .expect("spawn pkg");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// `bundle install`, always `--dry-run`: a real apply targets rootfs `/`, so
/// the plan is what a test can assert. Returns stdout.
fn install_plan(bundle: &std::path::Path, state_root: &std::path::Path, extra: &[&str]) -> String {
    let repos_d = state_root.with_extension("repos.d");
    std::fs::create_dir_all(&repos_d).unwrap();
    let mut args: Vec<&str> = vec![
        "--state-root",
        state_root.to_str().unwrap(),
        // These tests ask which subpackages the plan names, so they want the
        // flat list rather than the collapsed default.
        "--collapse=none",
        "bundle",
        "install",
        bundle.to_str().unwrap(),
        "--no-verify",
        "--dry-run",
    ];
    args.extend_from_slice(extra);
    let out = Command::new(pkg_bin())
        .arg("--repos-dir")
        .arg(&repos_d)
        .args(&args)
        .output()
        .expect("spawn pkg");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

#[test]
fn bundle_install_plans_the_base_names_not_every_subpkg() {
    // The bundle carries hello/bin, hello/debug and hello/lang/de. A bare
    // name means runtime content, so only hello/bin is installed -- the same
    // rule `pkg install hello` follows.
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let key = sign_key(tmp.path());
    for (subpkg, content) in [("bin", b"b".as_slice()), ("debug", b"d"), ("lang/de", b"l")] {
        publish_subpkg(&repo, "hello", subpkg, content);
    }
    let bundle = tmp.path().join("hello.pkgtar");
    bundle_from(&repo, &bundle, &key);
    assert_eq!(bundled_names(&bundle).len(), 3, "all three travel");

    let state = tmp.path().join("state");
    let plan = install_plan(&bundle, &state, &[]);
    assert!(plan.contains("hello/bin"), "plan: {plan}");
    assert!(
        !plan.contains("hello/debug"),
        "debug is not runtime: {plan}"
    );
    assert!(
        !plan.contains("lang/de"),
        "translations are not runtime: {plan}"
    );
}

#[test]
fn bundle_install_spec_narrows_and_full_closure_widens() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let key = sign_key(tmp.path());
    for (subpkg, content) in [("bin", b"b".as_slice()), ("debug", b"d"), ("lang/de", b"l")] {
        publish_subpkg(&repo, "hello", subpkg, content);
    }
    let bundle = tmp.path().join("hello.pkgtar");
    bundle_from(&repo, &bundle, &key);
    let state = tmp.path().join("state");

    let narrowed = install_plan(&bundle, &state, &["--spec", "hello/debug"]);
    assert!(narrowed.contains("hello/debug"), "plan: {narrowed}");
    assert!(!narrowed.contains("hello/bin"), "plan: {narrowed}");

    let everything = install_plan(&bundle, &state, &["--full-closure"]);
    for id in ["hello/bin", "hello/debug", "hello/lang/de"] {
        assert!(everything.contains(id), "{id} missing from: {everything}");
    }
}

#[test]
fn bundle_install_refuses_a_manifest_no_trusted_key_signed() {
    // Nothing installed to learn a key from, and none given: the per-manifest
    // signature is the only trust on this path, so it stops.
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let key = sign_key(tmp.path());
    publish_subpkg(&repo, "hello", "bin", b"ours");
    let bundle = tmp.path().join("hello.pkgtar");
    bundle_from(&repo, &bundle, &key);

    let state = tmp.path().join("state");
    std::fs::create_dir_all(&state).unwrap();
    let repos_d = tmp.path().join("none");
    std::fs::create_dir_all(&repos_d).unwrap();
    let out = Command::new(pkg_bin())
        .arg("--repos-dir")
        .arg(&repos_d)
        .args([
            "--state-root",
            state.to_str().unwrap(),
            "bundle",
            "install",
            bundle.to_str().unwrap(),
            "--dry-run",
        ])
        .output()
        .expect("spawn pkg");
    assert!(!out.status.success(), "an unvouched bundle must be refused");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("trust-key") || stderr.contains("not signed by any trusted key"),
        "stderr: {stderr}"
    );
}

#[test]
fn bundle_create_without_a_key_names_keygen() {
    // A bundle's metadata is signed as the bundle is written, so a machine
    // with no build key is told which command makes one -- rather than
    // failing somewhere inside the write.
    let tmp = tempfile::tempdir().unwrap();
    let local = tmp.path().join("local");
    let empty = tmp.path().join("empty");
    let repos_d = tmp.path().join("repos.d");
    let config = tmp.path().join("config");
    for d in [&empty, &repos_d, &config] {
        std::fs::create_dir_all(d).unwrap();
    }
    publish_pkg(&local, "hello", b"ours");

    let out_path = tmp.path().join("all.pkgtar");
    let out = Command::new(pkg_bin())
        .env("XDG_CONFIG_HOME", &config)
        .arg("--repos-dir")
        .arg(&repos_d)
        .args([
            "--repo",
            empty.to_str().unwrap(),
            "bundle",
            "create",
            "--from-repo-dir",
            local.to_str().unwrap(),
            "--output",
            out_path.to_str().unwrap(),
        ])
        .output()
        .expect("spawn pkg");
    assert!(!out.status.success(), "a bundle needs a signing key");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("pkg keygen"), "stderr: {stderr}");
    assert!(!out_path.exists(), "no bundle may be written");
}

#[test]
fn dry_run_install_with_only_repo_flag_uses_canonical_root_for_blobs() {
    // --payload-dir omitted: Ctx defaults to --repo, and the plan
    // should still surface a FetchSpec pointing at the canonical blob.
    let tmp = tempfile::tempdir().unwrap();
    let repo_root = tmp.path().join("repo");
    let state_root = tmp.path().join("state");
    std::fs::create_dir_all(&repo_root).unwrap();
    std::fs::create_dir_all(&state_root).unwrap();
    let _ = pkg_state::open(&state_root).unwrap();

    let content = b"payload-content";
    let (manifest, payload_bytes) = build_payload(
        manifest_with_one_file("libbar", "0.5.0", "/usr/share/libbar/marker", content),
        "/usr/share/libbar/marker",
        content,
    );
    write_manifest_canonical(&repo_root, &manifest);
    write_payload_canonical(&repo_root, &manifest.payload.sha256, &payload_bytes);

    let out = Command::new(pkg_bin())
        .arg("--repos-dir")
        .arg(support::empty_repos_dir())
        .args([
            "--json",
            "--repo",
            repo_root.to_str().unwrap(),
            "--state-root",
            state_root.to_str().unwrap(),
            "install",
            "--dry-run",
            "libbar",
        ])
        .output()
        .expect("spawn pkg");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["install"][0]["name"], "libbar");
    assert_eq!(v["install"][0]["version"], "0.5.0");
    assert_eq!(v["fetches"][0]["sha256"], manifest.payload.sha256);
}
