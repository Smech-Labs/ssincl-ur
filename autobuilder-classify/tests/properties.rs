//! Property tests for the spec invariants.
//!
//!   - Every file lands in exactly one subpackage (total-count invariant).
//!   - Empty subpackages are never emitted.
//!   - Prepended override rules win on first-match-wins for any path they
//!     match, regardless of how many default rules come after.

use std::collections::HashSet;

use autobuilder_classify::{
    default_classifier, from_overrides, ClassifyOverrides, Rule,
};
use pkg_format::{DirectoryEntry, FileEntry, RegularFile, SymlinkEntry};
use proptest::prelude::*;

fn path_strategy() -> impl Strategy<Value = String> {
    prop_oneof![
        Just("/usr/lib64/libfoo.so.1".to_string()),
        Just("/usr/lib/libssl.so.3".to_string()),
        Just("/usr/lib64/libfoo.a".to_string()),
        Just("/usr/lib64/pkgconfig/zlib.pc".to_string()),
        Just("/usr/include/foo.h".to_string()),
        Just("/usr/share/man/man1/foo.1".to_string()),
        Just("/usr/share/doc/foo/README".to_string()),
        Just("/usr/share/locale/en_US/LC_MESSAGES/foo.mo".to_string()),
        Just("/usr/share/locale/de/LC_MESSAGES/foo.mo".to_string()),
        Just("/usr/bin/foo".to_string()),
        Just("/usr/sbin/foo".to_string()),
        Just("/etc/foo.conf".to_string()),
        Just("/var/lib/foo/state".to_string()),
        Just("/opt/foo/bin/x".to_string()),
        "/[a-z]{1,6}(/[a-z0-9_]{1,6}){0,4}".prop_map(|s| s),
    ]
}

fn file_strategy() -> impl Strategy<Value = FileEntry> {
    path_strategy().prop_flat_map(|p| {
        prop_oneof![
            Just(FileEntry::Regular(RegularFile {
                path: p.clone(),
                mode: 0o644,
                sha256: "0".repeat(64),
                size: 0,
                uid: 0,
                gid: 0,
                build_id: None,
            })),
            Just(FileEntry::Symlink(SymlinkEntry {
                path: p.clone(),
                target: "anywhere".to_string(),
                uid: 0,
                gid: 0,
            })),
            Just(FileEntry::Directory(DirectoryEntry {
                path: p.clone(),
                mode: 0o755,
                uid: 0,
                gid: 0,
            })),
        ]
    })
}

fn elf_file_strategy() -> impl Strategy<Value = FileEntry> {
    prop_oneof![
        Just("/usr/lib64/security/pam_unix.so".to_string()),
        Just("/usr/lib64/gconv/UTF-16.so".to_string()),
        Just("/usr/lib64/bash/mkdir".to_string()),
        Just("/usr/lib64/e2initrd_helper".to_string()),
        Just("/usr/x86_64-pc-linux-gnu/bin/ar".to_string()),
        Just("/usr/bin/foo".to_string()),
        Just("/usr/share/doc/foo/README".to_string()),
        Just("/etc/foo.conf".to_string()),
        "/[a-z]{1,6}(/[a-z0-9_]{1,6}){0,4}".prop_map(|s| s),
    ]
    .prop_map(|p| {
        FileEntry::Regular(RegularFile {
            path: p,
            mode: 0o755,
            sha256: "0".repeat(64),
            size: 0,
            uid: 0,
            gid: 0,
            build_id: Some("abcdef0123456789".to_string()),
        })
    })
}

proptest! {
    #[test]
    fn no_elf_regular_reaches_data(files in proptest::collection::vec(elf_file_strategy(), 0..30)) {
        // elf_file_strategy marks arch objects with a build-id; feed that as
        // the content-derived arch-object set, mirroring production.
        let arch: HashSet<String> = files
            .iter()
            .filter_map(|f| match f {
                FileEntry::Regular(r) if r.build_id.is_some() => Some(r.path.clone()),
                _ => None,
            })
            .collect();
        let c = default_classifier().with_arch_objects(arch);
        let out = c.classify(&files);
        if let Some(bucket) = out.get("data") {
            for e in bucket {
                if let FileEntry::Regular(r) = e {
                    prop_assert!(
                        r.build_id.is_none(),
                        "arch object {} leaked into data", r.path
                    );
                }
            }
        }
    }

    #[test]
    fn total_count_invariant(files in proptest::collection::vec(file_strategy(), 0..50)) {
        let c = default_classifier();
        let out = c.classify(&files);
        let total: usize = out.values().map(Vec::len).sum();
        prop_assert_eq!(total, files.len());
    }

    #[test]
    fn no_empty_buckets_emitted(files in proptest::collection::vec(file_strategy(), 0..50)) {
        let c = default_classifier();
        let out = c.classify(&files);
        for (k, v) in &out {
            prop_assert!(!v.is_empty(), "bucket {} was emitted empty", k);
        }
    }

    #[test]
    fn every_path_in_exactly_one_bucket(files in proptest::collection::vec(file_strategy(), 0..50)) {
        let c = default_classifier();
        let out = c.classify(&files);
        for f in &files {
            let count: usize = out
                .values()
                .map(|bucket| bucket.iter().filter(|e| e.path() == f.path()).count())
                .sum();
            let want: usize = files.iter().filter(|e| e.path() == f.path()).count();
            prop_assert_eq!(count, want);
        }
    }

    #[test]
    fn prepended_rule_wins_for_any_matching_path(
        files in proptest::collection::vec(file_strategy(), 0..50)
    ) {
        let base = default_classifier();
        let overrides = ClassifyOverrides {
            prepend: vec![Rule::fixed("/opt/**", "extras")],
            ..Default::default()
        };
        let c = from_overrides(&base, &overrides);
        let out = c.classify(&files);

        // A trailing `**` segment matches zero or more segments, so `/opt/**`
        // claims the bare `/opt` as well as everything under it -- see
        // glob.rs, which pins that for `/usr/include`. Modelling the rule as
        // `starts_with("/opt/")` alone made a lone `/opt` entry look like a
        // leak when the classifier was doing exactly what the glob says.
        let under_opt = |p: &str| p == "/opt" || p.starts_with("/opt/");

        let opt_inputs: Vec<&FileEntry> = files.iter().filter(|f| under_opt(f.path())).collect();
        let in_extras = out.get("extras").map(|v| v.len()).unwrap_or(0);
        prop_assert_eq!(in_extras, opt_inputs.len());

        for (bucket, entries) in &out {
            if bucket == "extras" {
                continue;
            }
            for e in entries {
                prop_assert!(
                    !under_opt(e.path()),
                    "/opt path {} leaked into bucket {}", e.path(), bucket
                );
            }
        }
    }
}
