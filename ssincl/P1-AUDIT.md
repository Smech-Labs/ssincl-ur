# P1 audit: `pkg-meta` call sites (Ur fork @ 94135da5)

Plan v0.3 §6.2: every reference sorted as codec / adapter / repo contract / view /
fixture-doc. Only the first four are migration work; comment-only hits in
those buckets still need their wording updated.

Total references: 1411

| Bucket | References |
|---|---|
| fixture/doc | 555 |
| view | 241 |
| view (comment only) | 229 |
| repo contract (comment only) | 148 |
| repo contract | 112 |
| adapter | 47 |
| adapter (comment only) | 32 |
| codec | 27 |
| codec (comment only) | 20 |

## Per crate

| Crate | codec | adapter | repo contract | view | other | comment-only | fixture/doc |
|---|---|---|---|---|---|---|---|
| docs | 0 | 0 | 0 | 0 | 0 | 0 | 279 |
| pkg-cli | 0 | 0 | 0 | 69 | 0 | 87 | 78 |
| dispatcher | 0 | 0 | 50 | 0 | 0 | 60 | 37 |
| dispatch-web | 0 | 0 | 0 | 84 | 0 | 53 | 5 |
| designer | 0 | 0 | 0 | 51 | 0 | 71 | 0 |
| dispatch-tui | 0 | 0 | 0 | 37 | 0 | 18 | 60 |
| repo-server | 0 | 0 | 1 | 0 | 0 | 48 | 45 |
| pkg-format | 23 | 0 | 0 | 0 | 0 | 16 | 6 |
| pkg-sysroot | 0 | 34 | 0 | 0 | 0 | 10 | 1 |
| repo-layout | 0 | 0 | 25 | 0 | 0 | 14 | 0 |
| pkg-tuf | 0 | 0 | 23 | 0 | 0 | 3 | 4 |
| repo-search | 0 | 0 | 3 | 0 | 0 | 13 | 13 |
| pkg-fetch-blob | 0 | 0 | 5 | 0 | 0 | 5 | 11 |
| pkg-tar | 4 | 0 | 0 | 0 | 0 | 4 | 9 |
| bump-watcher | 0 | 5 | 0 | 0 | 0 | 6 | 3 |
| compose-disk | 0 | 0 | 5 | 0 | 0 | 5 | 1 |
| cve-watcher | 0 | 4 | 0 | 0 | 0 | 4 | 0 |
| autobuilder-core | 0 | 0 | 0 | 0 | 0 | 3 | 0 |
| pkg-build | 0 | 0 | 0 | 0 | 0 | 3 | 0 |
| sbom-core | 0 | 3 | 0 | 0 | 0 | 0 | 0 |
| autobuilder-api | 0 | 1 | 0 | 0 | 0 | 1 | 0 |
| autobuilder-crate | 0 | 0 | 0 | 0 | 0 | 2 | 0 |
| pkg-install | 0 | 0 | 0 | 0 | 0 | 2 | 0 |
| test-fuzz | 0 | 0 | 0 | 0 | 0 | 0 | 2 |
| autobuilder-deps | 0 | 0 | 0 | 0 | 0 | 1 | 0 |
| test-corpus | 0 | 0 | 0 | 0 | 0 | 0 | 1 |

## Migration work (non-comment code references)

- `autobuilder-api/openapi.yaml:936` [adapter] `into pkg-meta + pkg-data in a stage repo; compose turns one`
- `bump-watcher/src/watch.rs:618` [adapter] `std::fs::write(dir.join("pkg-meta"), pkg_format::write(&m)).unwrap();`
- `bump-watcher/src/watch.rs:728` [adapter] `std::fs::write(dir.join("pkg-meta"), pkg_format::write(&m)).unwrap();`
- `bump-watcher/src/watch.rs:934` [adapter] `std::fs::write(dir.join("pkg-meta"), pkg_format::write(&m)).unwrap();`
- `bump-watcher/src/watch.rs:1179` [adapter] `let src = recon.layers[1].repo.join("pkgs/perl-Parse-Yapp/data/1.21/2/noarch/pkg-meta");`
- `bump-watcher/src/watch.rs:1185` [adapter] `std::fs::write(dst.join("pkg-meta"), meta).unwrap();`
- `compose-disk/src/repo.rs:171` [repo contract] `key.starts_with("pkgs/") && key.ends_with("/pkg-meta")`
- `compose-disk/src/repo.rs:296` [repo contract] `assert!(is_pkg_meta_target("pkgs/bash/bin/5.3/1/x86_64/pkg-meta"));`
- `compose-disk/src/repo.rs:302` [repo contract] `assert!(!is_pkg_meta_target("pkg-meta"));`
- `compose-disk/src/repo.rs:370` [repo contract] `format!("pkgs/{name}/bin/{version}/{release}/x86_64/pkg-meta")`
- `compose-disk/src/repo.rs:465` [repo contract] `assert!(matches!(&r, Err(Error::RepoParse { path, .. }) if path.ends_with("pkg-meta")));`
- `cve-watcher/src/promoted.rs:61` [adapter] `} else if path.file_name().and_then(|s| s.to_str()) == Some("pkg-meta") {`
- `cve-watcher/src/promoted.rs:108` [adapter] `std::fs::write(leaf.join("pkg-meta"), b"not a valid manifest").unwrap();`
- `cve-watcher/src/promoted.rs:151` [adapter] `std::fs::write(leaf.join("pkg-meta"), pkg_meta(name, version, release)).unwrap();`
- `cve-watcher/src/promoted.rs:197` [adapter] `let meta = dir.path().join("pkgs/zsh/bin/5.9/1/x86_64/pkg-meta");`
- `designer/src/abi_index.rs:730` [view] `if parts.len() != 7 || parts[0] != "pkgs" || parts[6] != "pkg-meta" {`
- `designer/src/abi_index.rs:827` [view] `if n < 5 || parts[n - 1] != "pkg-meta" {`
- `designer/src/abi_index.rs:1387` [view] `fs::write(dir.join("pkg-meta"), pkg_format::write(m)).unwrap();`
- `designer/src/abi_index.rs:1638` [view] `let path = tmp.path().join("pkg-meta");`
- `designer/src/abi_index.rs:1655` [view] `let path = tmp.path().join("pkg-meta");`
- `designer/src/abi_index.rs:1678` [view] `let path = tmp.path().join("pkg-meta");`
- `designer/src/abi_index.rs:1705` [view] `let path = tmp.path().join("pkg-meta");`
- `designer/src/abi_index.rs:1741` [view] `let path = tmp.path().join("pkg-meta");`
- `designer/src/abi_index.rs:1761` [view] `let path = tmp.path().join("pkg-meta");`
- `designer/src/abi_index.rs:2008` [view] `format!("\"pkgs/{recipe}/{sub}/{ver}/{rel}/x86_64/pkg-meta\":{{}}")`
- `designer/src/abi_index.rs:2061` [view] `"{{\"schema\":1,\"targets\":{{\"pkgs/gnome-desktop/lib/{v}/{r}/x86_64/pkg-meta\":{{}}}}}}"`
- `designer/src/abi_index.rs:2113` [view] `"{{\"targets\":{{\"pkgs/foo/lib/{v}/1/x86_64/pkg-meta\":{{}}}}}}"`
- `designer/src/abi_index.rs:2218` [view] `fs::write(dir.join("pkg-meta"), "not a pkg-meta\n").unwrap();`
- `designer/src/abi_index.rs:2257` [view] `std::fs::write(dir.join("pkg-meta"), pkg_format::write(&m)).unwrap();`
- `designer/src/closure_images.rs:509` [view] `let meta = rdir.join(&a).join("pkg-meta");`
- `designer/src/closure_images.rs:768` [view] `std::fs::write(dir.join("pkg-meta"), pkg_format::write(&m)).unwrap();`
- `designer/src/closure_images.rs:838` [view] `json!({ "signed": { "targets": { "pkgs/glibc/lib/2.42/1/x86_64/pkg-meta": {} } } }).to_string(),`
- `designer/src/manifest_scan.rs:19` [view] `.join("pkg-meta")`
- `designer/src/manifest_scan.rs:45` [view] `PathBuf::from("/srv/stage-dev/pkgs/m4/bin/1.4.19/1/x86_64/pkg-meta")`
- `designer/src/mcp/schema.rs:59` [view] `"Inspect one attempt by ULID: every column on the row, plus `diff`, the full review diff (mutation chain, recipe file diffs, each subpackage`
- `designer/src/mcp/schema.rs:70` [view] `"What an attempt's build installs, read from its published pkg-meta (closure store, else its job's scratch dir, else the stage repo), before`
- `designer/src/promote.rs:1155` [view] `"accept refused: '{name}' has pkg-meta in the closure store ({}) but none of \`
- `designer/src/promote.rs:3909` [view] `fs::write(dir.join("pkg-meta"), pkg_format::write(&m)).unwrap();`
- `designer/src/promote.rs:3962` [view] `fs::write(dir.join("pkg-meta"), pkg_format::write(&m)).unwrap();`
- `designer/src/promote.rs:4038` [view] `fs::write(dir.join("pkg-meta"), pkg_format::write(&m)).unwrap();`
- `designer/src/promote.rs:4237` [view] `.join("bin/1.0/1/x86_64/pkg-meta");`
- `designer/src/promote.rs:4349` [view] `.join("pkgs/gnupg/bin/2.5.20/1/x86_64/pkg-meta");`
- `designer/src/promote.rs:4350` [view] `fs::write(&meta, "this is not a pkg-meta\n").unwrap();`
- `designer/src/promote.rs:5459` [view] `fs::write(dir.join("pkg-meta"), pkg_format::write(&m)).unwrap();`
- `designer/src/proposal_diff.rs:451` [view] `subpackages.push(json!({ "subpkg": m.subpkg, "arch": m.arch, "note": "pkg-meta too large to read" }));`
- `designer/src/proposal_diff.rs:776` [view] `(None, None, Some(format!("pkg-meta too large to diff ({mb}+ MB)")))`
- `designer/src/proposal_diff.rs:783` [view] `Some(unified(&b.text, &n.text, "pkg-meta"))`
- `designer/src/proposal_diff.rs:844` [view] `if parts.len() != 5 || parts[4] != "pkg-meta" {`
- `designer/src/proposal_diff.rs:1242` [view] `"--- a/{label}\n+++ b/{label}\n@@ pkg-meta too large for inline diff: {old_lines} -> {new_lines} lines @@\n"`
- `designer/src/proposal_diff.rs:1493` [view] `std::fs::write(dir.join("pkg-meta"), body).unwrap();`
- `designer/src/proposal_diff.rs:1809` [view] `std::fs::write(dir.join("pkg-meta"), body).unwrap();`
- `designer/src/proposal_diff.rs:2017` [view] `std::fs::write(dir.join("pkg-meta"), body).unwrap();`
- `designer/src/proposal_diff.rs:2070` [view] `let out = unified(small, &huge, "pkg-meta");`
- `designer/src/proposal_diff.rs:2077` [view] `let out = unified("a\nb\n", "a\nc\n", "pkg-meta");`
- `designer/src/proposal_diff.rs:2093` [view] `std::fs::write(dir.join("pkg-meta"), "x".repeat(MAX_PKG_META_BYTES as usize + 16)).unwrap();`
- `designer/src/reap.rs:446` [view] `"designer: WARNING skipping unparseable pkg-meta {} while resolving {name}: {e}",`
- `designer/src/reap.rs:457` [view] `if f.file_name().and_then(|s| s.to_str()) == Some("pkg-meta") {`
- `designer/src/reap.rs:833` [view] `fs::write(dir.join("pkg-meta"), body).unwrap();`
- `designer/src/reap.rs:900` [view] `.join("pkgs/m4/bin/1.4.19/2/x86_64/pkg-meta")`
- `designer/src/reap.rs:919` [view] `assert!(store.join("pkgs/m4/bin/1.4.19/2/x86_64/pkg-meta").is_file());`
- `designer/src/reap.rs:938` [view] `assert!(store.join("pkgs/m4/bin/1.4.19/2/x86_64/pkg-meta").is_file());`
- `designer/src/reap.rs:1027` [view] `"{{\"signed\":{{\"targets\":{{\"pkgs/accountsservice/bin/{v}/{r}/x86_64/pkg-meta\":{{}}}}}}}}"`
- `designer/src/reap.rs:1089` [view] `assert!(store.join("pkgs/m4/bin/1.4.19/1/x86_64/pkg-meta").is_file());`
- `designer/src/runner.rs:2673` [view] `std::fs::write(dir.join("pkg-meta"), pkg_format::write(&m)).unwrap();`
- `designer/src/rust_lock.rs:2861` [view] `std::fs::write(meta.join("pkg-meta"), "").unwrap();`
- `designer/src/rustlib_drift.rs:263` [view] `fs::write(dir.join("pkg-meta"), pkg_format::write(&m)).unwrap();`
- `dispatch-tui/src/cli.rs:87` [view] `delete any pkg-meta left of it, and re-sign with the`
- `dispatch-tui/src/cli.rs:91` [view] `pkg-meta are all gone from disk. A build with any`
- `dispatch-tui/src/cli.rs:1135` [view] `outln!(io, "verify found no pkg-meta missing from disk");`
- `dispatch-tui/src/cli.rs:1305` [view] `"retain {}: evicted {} pkg-meta key(s) of {} build(s){}. Run `dispatch-tui gc {}` \`
- `dispatch-tui/src/cli.rs:1420` [view] `pkg-meta, stubs and records stay"`
- `dispatch-tui/src/ops/compare.rs:704` [view] `"{round} holds two pkg-meta with different content at this coordinate"`
- `dispatch-tui/src/ops/compare.rs:739` [view] `Ok(t) if t.is_file() && p.file_name().is_some_and(|n| n == "pkg-meta") => {`
- `dispatch-tui/src/ops/retract.rs:49` [view] `.strip_suffix("/pkg-meta")?`
- `dispatch-tui/src/ops/retract.rs:250` [view] `"{nvra} still has pkg-meta on disk for {}, and a retraction removes \`
- `dispatch-tui/src/ops/retract.rs:265` [view] `"drops {} pkg-meta key(s) ({}) from archive.json, and re-signs targets, \`
- `dispatch-tui/src/ops/retract.rs:278` [view] `"deletes the pkg-meta still on disk for {}",`
- `dispatch-tui/src/ops/retract.rs:326` [view] `"a pkg-meta for {nvra} appeared on disk since the plan was made. \`
- `dispatch-tui/src/ops/rollback.rs:262` [view] `"retract {} {} on {} ({keys} pkg-meta)",`
- `dispatch-tui/src/ops/verify.rs:481` [view] `.map(|k| k.strip_prefix("pkgs/").unwrap_or(k).strip_suffix("/pkg-meta").unwrap_or(k))`
- `dispatch-tui/src/ops/verify.rs:1054` [view] `.filter(|k| k.starts_with("pkgs/") && k.ends_with("/pkg-meta"))`
- `dispatch-tui/src/ops/verify.rs:1259` [view] `Ok(t) if t.is_file() && p.file_name().is_some_and(|n| n == "pkg-meta") => {`
- `dispatch-tui/src/ui/bless.rs:509` [view] `std::fs::write(dir.join("pkg-meta"), crate::ui::compare_tab_tests::meta("z")).unwrap();`
- `dispatch-tui/src/ui/compare.rs:805` [view] `triple.unreadable.push("/r/pkg-meta".into());`
- `dispatch-tui/src/ui/mod.rs:1711` [view] `std::fs::write(dir.join("pkg-meta"), pkg_format::write(&manifest(name, bytes))).unwrap();`
- `dispatch-tui/src/ui/mod.rs:1957` [view] `.join("repos/Buildroot-9.2/pkgs/perl/bin/1.0/1/x86_64/pkg-meta"),`
- `dispatch-tui/src/ui/mod.rs:2076` [view] `std::fs::write(dup.join("pkg-meta"), meta("other")).unwrap();`
- `dispatch-tui/src/ui/mod.rs:2080` [view] `assert!(p.contains("buildroot-9.3 holds two pkg-meta with different content"), "{p}");`
- `dispatch-tui/src/ui/mod.rs:2129` [view] `std::fs::write(dir.join("pkg-meta"), super::compare_tab_tests::meta("z")).unwrap();`
- `dispatch-tui/src/ui/mod.rs:2258` [view] `std::fs::write(dir.join("pkg-meta"), super::compare_tab_tests::meta("MOVED")).unwrap();`
- `dispatch-tui/src/ui/retain.rs:360` [view] `"{}{}{} pkg-meta key(s) of {} build(s) evicted in {}{}",`
- `dispatch-tui/src/ui/retain.rs:389` [view] `"their payloads go at the next gc; pkg-meta, stubs and records stay, \`
- `dispatch-tui/src/ui/retain.rs:695` [view] `assert!(frame(&t).contains("1 pkg-meta key(s) of 1 build(s) evicted in Sandcastle-Base"));`
- `dispatch-tui/src/ui/rollback.rs:837` [view] `key: format!("pkgs/glibc/lib/2.44/{r}/x86_64/pkg-meta"),`
- `dispatch-tui/src/ui/verify.rs:479` [view] `"{}{missing} pkg-meta missing from disk -- x plans their retraction{}",`
- `dispatch-tui/src/ui/verify.rs:498` [view] `"{}retract {} build(s) whose pkg-meta are gone from disk?{}",`
- `dispatch-tui/src/ui/verify.rs:676` [view] `const GONE: &str = "pkgs/openssl/lib/4.0.1/1/x86_64/pkg-meta";`
- `dispatch-tui/src/ui/verify.rs:716` [view] `"drops 1 pkg-meta key(s) (lib) from archive.json, and re-signs targets, \`
- `dispatch-tui/src/ui/verify.rs:746` [view] `assert!(plain.contains("1 pkg-meta missing from disk"), "{plain}");`
- `dispatch-tui/src/ui/verify.rs:767` [view] `"openssl-3.0.0-1.x86_64 in Sandcastle-Base: still has pkg-meta on disk \`
- `dispatch-tui/src/ui/verify.rs:1042` [view] `let (_d, mut v) = advanceable(&["pkgs/zstd/bin/1.0/1/x86_64/pkg-meta"]);`
- `dispatch-tui/src/ui/verify.rs:1047` [view] `assert!(f.contains("pkgs/zstd/bin/1.0/1/x86_64/pkg-meta"), "{f}");`
- `dispatch-tui/src/ui/verify.rs:1109` [view] `const KEPT: &str = "pkgs/openssl/lib/3.5.7/1/x86_64/pkg-meta";`
- `dispatch-web/perf-sweep.sh:27` [view] `printf '%-28s %s pkg-meta\n' "$(basename "$r")" \`
- `dispatch-web/perf-sweep.sh:28` [view] `"$(find "$r" -name pkg-meta 2>/dev/null | wc -l)"`
- `dispatch-web/perf-sweep.sh:59` [view] `s=$(find "$p" -name pkg-meta -printf '%s\n' 2>/dev/null | awk '{s+=$1} END {print s+0}')`
- `dispatch-web/perf-sweep.sh:62` [view] `nvr=$(find "$D/repo/$repo/pkgs/$big" -name pkg-meta 2>/dev/null | head -1 | \`
- `dispatch-web/perf-sweep.sh:63` [view] `sed -E 's|.*/([^/]+)/([0-9]+)/[^/]+/pkg-meta|\1/\2|')`
- `dispatch-web/perf-sweep.sh:68` [view] `m=$(find "$D/repo/scratch/$job" -name pkg-meta 2>/dev/null | head -1)`
- `dispatch-web/perf-sweep.sh:71` [view] `nvr=$(echo "$m" | sed -E "s|.*/scratch/$job/pkgs/([^/]+)/.*/([^/]+)/([0-9]+)/[^/]+/pkg-meta|\1/\2/\3|")`
- `dispatch-web/src/federation.rs:317` [view] `Ok(_) if e.file_name() == "pkg-meta" => *n += 1,`
- `dispatch-web/src/federation.rs:379` [view] `std::fs::write(v.join("pkgs/bash/bin/5.2/1/x86_64/pkg-meta"), b"x").unwrap();`
- `dispatch-web/src/federation.rs:383` [view] `v.join("pkgs/acl/lang/en\\x40boldquot/2/3/noarch/pkg-meta"),`
- `dispatch-web/src/packages.rs:140` [view] `} else if p.file_name().and_then(|s| s.to_str()) == Some("pkg-meta") {`
- `dispatch-web/src/packages.rs:608` [view] `"pkgs/hello/bin/1.0.0/1/x86_64/pkg-meta":   {"length": 917,  "hashes": {"sha256": "aa"}},`
- `dispatch-web/src/packages.rs:609` [view] `"pkgs/m4/bin/1.4.19/1/x86_64/pkg-meta":     {"length": 1825, "hashes": {"sha256": "bb"}},`
- `dispatch-web/src/packages.rs:610` [view] `"pkgs/m4/doc/1.4.19/1/x86_64/pkg-meta":      {"length": 995,  "hashes": {"sha256": "cc"}},`
- `dispatch-web/src/packages.rs:611` [view] `"pkgs/m4/lang/bg/1.4.19/1/x86_64/pkg-meta":  {"length": 1032, "hashes": {"sha256": "dd"}}`
- `dispatch-web/src/packages.rs:623` [view] `"pkgs/glibc-compat/bin/2.31/1/x86_64/pkg-meta": {"length": 100, "hashes": {"sha256": "ee"}}`
- `dispatch-web/src/packages.rs:635` [view] `"pkgs/glibc-compat/bin/2.39/1/x86_64/pkg-meta": {"length": 200, "hashes": {"sha256": "ff"}}`
- `dispatch-web/src/packages.rs:671` [view] `r#"{{"signed":{{"_type":"targets","version":1,"expires":"2099-01-01T00:00:00Z","targets":{{"pkgs/zlib/lib/1.3/1/x86_64/pkg-meta":{{"length":`
- `dispatch-web/src/packages.rs:813` [view] `"pkgs/a/bin/1.0/1/x86_64/pkg-meta": {"length": 10, "hashes": {"sha256": "ff"}},`
- `dispatch-web/src/packages.rs:842` [view] `"pkgs/x/bin/1.0.0/1/x86_64/pkg-meta": {"length": 1, "hashes": {"sha256": "a"}},`
- `dispatch-web/src/packages.rs:843` [view] `"pkgs/x/bin/1.0.0/2/x86_64/pkg-meta": {"length": 1, "hashes": {"sha256": "b"}},`
- `dispatch-web/src/packages.rs:844` [view] `"pkgs/x/bin/0.9.0/1/x86_64/pkg-meta": {"length": 1, "hashes": {"sha256": "c"}}`
- `dispatch-web/src/packages.rs:878` [view] `r#"{{"signed":{{"_type":"targets","version":1,"expires":"2099-01-01T00:00:00Z","targets":{{"pkgs/elfutils/{on_disk_json}/0.190/1/x86_64/pkg-`
- `dispatch-web/src/packages.rs:898` [view] `let key = "pkgs/hello/bin/1.0.0/1/x86_64/pkg-meta";`
- `dispatch-web/src/packages.rs:950` [view] `let p = tmp.path().join("pkg-meta");`
- `dispatch-web/src/packages.rs:951` [view] `let other = tmp.path().join("other-pkg-meta");`
- `dispatch-web/src/packages.rs:973` [view] `let p = tmp.path().join("pkg-meta");`
- `dispatch-web/src/packages.rs:989` [view] `let p = tmp.path().join("pkg-meta");`
- `dispatch-web/src/packages.rs:1000` [view] `let p = tmp.path().join("pkg-meta");`
- `dispatch-web/src/packages.rs:1025` [view] `.join("pkg-meta");`
- `dispatch-web/src/repos.rs:724` [view] `"pkgs/hello/bin/1.0.0/1/x86_64/pkg-meta": {"length": 1, "hashes": {"sha256": "aa"}},`
- `dispatch-web/src/repos.rs:725` [view] `"pkgs/hello/doc/1.0.0/1/noarch/pkg-meta":  {"length": 1, "hashes": {"sha256": "bb"}}`
- `dispatch-web/src/repos.rs:737` [view] `"pkgs/m4/bin/1.4.19/1/x86_64/pkg-meta":     {"length": 1, "hashes": {"sha256": "cc"}},`
- `dispatch-web/src/repos.rs:738` [view] `"pkgs/m4/lang/bg/1.4.19/1/x86_64/pkg-meta":  {"length": 1, "hashes": {"sha256": "dd"}},`
- `dispatch-web/src/repos.rs:739` [view] `"pkgs/m4/lang/cs/1.4.19/1/x86_64/pkg-meta":  {"length": 1, "hashes": {"sha256": "ee"}}`
- `dispatch-web/src/repos.rs:819` [view] `"pkgs/m4/bin/1.4.20/1/x86_64/pkg-meta":{}}}}"#,`
- `dispatch-web/src/repos.rs:826` [view] `"pkgs/m4/bin/1.4.18/1/x86_64/pkg-meta":{},`
- `dispatch-web/src/repos.rs:827` [view] `"pkgs/m4/bin/1.4.19/1/x86_64/pkg-meta":{},`
- `dispatch-web/src/repos.rs:828` [view] `"pkgs/m4/bin/1.4.20/1/x86_64/pkg-meta":{}}}"#,`
- `dispatch-web/src/repos.rs:849` [view] `"pkgs/m4/bin/1.4.19/1/x86_64/pkg-meta",`
- `dispatch-web/src/repos.rs:850` [view] `"pkgs/m4/man/1.4.19/1/x86_64/pkg-meta",`
- `dispatch-web/src/repos.rs:851` [view] `"pkgs/bc/bin/1.08.2/1/x86_64/pkg-meta",`
- `dispatch-web/src/repos.rs:1229` [view] `"pkgs/m4/bin/1.4.19/1/x86_64/pkg-meta",`
- `dispatch-web/src/repos.rs:1230` [view] `"pkgs/m4/lang/bg/1.4.19/1/x86_64/pkg-meta",`
- `dispatch-web/src/repos.rs:1231` [view] `"pkgs/m4/lang/bg/1.4.19/2/x86_64/pkg-meta",`
- `dispatch-web/src/repos.rs:1232` [view] `"pkgs/m4/lang/cs/1.4.19/1/x86_64/pkg-meta",`
- `dispatch-web/src/scratch.rs:487` [view] `&job.join("pkgs/patch/bin/2.8/1/x86_64/pkg-meta"),`
- `dispatch-web/src/scratch.rs:491` [view] `&job.join("pkgs/patch/doc/2.8/1/x86_64/pkg-meta"),`
- `dispatch-web/src/scratch.rs:495` [view] `&job.join("pkgs/tar/lang/fr/1.35/1/x86_64/pkg-meta"),`
- `dispatch-web/src/scratch.rs:538` [view] `.join("0.190/1/noarch/pkg-meta"),`
- `dispatch-web/src/scratch.rs:552` [view] `&tmp.path().join("01KS00A/pkgs/foo/bin/1/1/x86_64/pkg-meta"),`
- `dispatch-web/src/scratch.rs:556` [view] `&tmp.path().join("01KS99Z/pkgs/foo/bin/1/1/x86_64/pkg-meta"),`
- `dispatch-web/src/scratch.rs:560` [view] `&tmp.path().join("01KS50M/pkgs/foo/bin/1/1/x86_64/pkg-meta"),`
- `dispatch-web/src/scratch.rs:572` [view] `&tmp.path().join("01KSWANT/pkgs/tar/lang/fr/1.35/1/x86_64/pkg-meta"),`
- `dispatch-web/src/scratch.rs:576` [view] `&tmp.path().join("01KSOTHR/pkgs/foo/bin/1/1/x86_64/pkg-meta"),`
- `dispatch-web/src/scratch.rs:593` [view] `&tmp.path().join("01KSOTHR/pkgs/foo/bin/1/1/x86_64/pkg-meta"),`
- `dispatch-web/src/scratch.rs:619` [view] `&tmp.path().join("01KSJOB/pkgs/foo/bin/1/1/x86_64/pkg-meta"),`
- `dispatch-web/src/scratch.rs:626` [view] `&tmp.path().join("01KSJOB/wrong/foo/bin/1/1/x86_64/pkg-meta"),`
- `dispatch-web/src/scratch.rs:642` [view] `write(&store.join("pkgs/bash/bin/5.3/6/x86_64/pkg-meta"), VALID_PKG_META);`
- `dispatch-web/src/scratch.rs:645` [view] `&store.join("pkgs/libxcrypt/lib/4.5.2/10/x86_64/pkg-meta"),`
- `dispatch-web/src/scratch.rs:664` [view] `&closures.join("other/store/pkgs/bash/bin/5.3/6/x86_64/pkg-meta"),`
- `dispatch-web/src/scratch.rs:677` [view] `write(&store.join("pkgs/bash/bin/5.3/6/x86_64/pkg-meta"), VALID_PKG_META);`
- `dispatch-web/src/scratch.rs:679` [view] `&store.join("pkgs/libxcrypt/lib/4.5.2/10/x86_64/pkg-meta"),`
- `dispatch-web/src/scratch.rs:693` [view] `write(&store.join("pkgs/bash/bin/5.3/6/x86_64/pkg-meta"), VALID_PKG_META);`
- `dispatch-web/src/scratch.rs:694` [view] `write(&store.join("pkgs/bash/doc/5.3/6/x86_64/pkg-meta"), VALID_PKG_META);`
- `dispatch-web/src/scratch.rs:695` [view] `write(&store.join("pkgs/bash/bin/5.3/7/x86_64/pkg-meta"), VALID_PKG_META);`
- `dispatch-web/src/scratch.rs:696` [view] `write(&store.join("pkgs/libxcrypt/lib/4.5.2/10/x86_64/pkg-meta"), VALID_PKG_META);`
- `dispatch-web/src/scratch.rs:775` [view] `write(&store.join("pkgs/bash/bin/5.3/6/x86_64/pkg-meta"), VALID_PKG_META);`
- `dispatch-web/src/scratch.rs:784` [view] `&store.join("pkgs/libxcrypt/lib/4.5.2/10/x86_64/pkg-meta"),`
- `dispatch-web/src/scratch.rs:825` [view] `write(&store.join("pkgs/bash/bin/5.3/6/x86_64/pkg-meta"), VALID_PKG_META);`
- `dispatch-web/src/scratch.rs:827` [view] `write(&store.join("pkgs/libxcrypt/lib/4.5.2/10/x86_64/pkg-meta"), VALID_PKG_META);`
- `dispatch-web/src/scratch.rs:829` [view] `write(&store.join("pkgs/zlib/lib/1.3/1/x86_64/pkg-meta"), VALID_PKG_META);`
- `dispatch-web/src/scratch.rs:841` [view] `write(&store.join("pkgs/bash/bin/5.3/6/x86_64/pkg-meta"), VALID_PKG_META);`
- `dispatch-web/src/scratch.rs:844` [view] `write(&store.join("pkgs/zlib/lib/1.3/1/x86_64/pkg-meta"), VALID_PKG_META);`
- `dispatch-web/src/search.rs:533` [view] `pkg_dir.join("pkg-meta"),`
- `dispatch-web/src/search.rs:764` [view] `r#"{"signed":{"targets":{"pkgs/zlib/lib/1.3/1/x86_64/pkg-meta":{}}}}"#,`
- `dispatch-web/src/search.rs:813` [view] `r#"{"signed":{"targets":{"pkgs/gnome-control-center/bin/48.7/1/x86_64/pkg-meta":{}}}}"#,`
- `dispatch-web/src/server.rs:2829` [view] `std::fs::write(meta.join("pkg-meta"), "").unwrap();`
- `dispatch-web/src/server.rs:3280` [view] `r#"{"signed":{"_type":"targets","version":1,"expires":"2099-01-01T00:00:00Z","targets":{"pkgs/hello/bin/1.0.0/1/x86_64/pkg-meta":{"length":1`
- `dispatch-web/src/server.rs:3364` [view] `.join("pkgs/gawk/bin/5.3/1/x86_64/pkg-meta");`
- `dispatch-web/src/sonames.rs:182` [view] `.join("pkg-meta");`
- `dispatch-web/src/stages.rs:595` [view] `"\"pkgs/pkg{i}/bin/1.0.0/1/x86_64/pkg-meta\": {{\"length\": 1, \"hashes\": {{\"sha256\": \"aa\"}}}}"`
- `dispatch-web/src/trust.rs:511` [view] `"pkgs/a/bin/1/1/x86_64/pkg-meta": {"length": 10, "hashes": {"sha256": "ab"}},`
- `dispatch-web/src/trust.rs:512` [view] `"pkgs/b/bin/1/1/x86_64/pkg-meta": {"length": 20, "hashes": {"sha256": "cd"}}`
- `dispatcher/src/base_sync.rs:416` [repo contract] `"{}: {url} lists no pkg-meta in targets.json or current.json -- refusing to \`
- `dispatcher/src/base_sync.rs:689` [repo contract] `let err = write_atomic_mkdir(&blocker.join("a/pkg-meta"), b"x", "Base").unwrap_err();`
- `dispatcher/src/base_sync.rs:780` [repo contract] `subpkg_class("pkgs/acl/lang/en/2.4.0/3/noarch/pkg-meta"),`
- `dispatcher/src/base_sync.rs:784` [repo contract] `subpkg_class("pkgs/foo/bin/1.0.0/1/x86_64/pkg-meta"),`
- `dispatcher/src/base_sync.rs:795` [repo contract] `let key = format!("pkgs/foo/{c}/1.0.0/1/x86_64/pkg-meta");`
- `dispatcher/src/base_sync.rs:800` [repo contract] `let key = format!("pkgs/foo/{c}/1.0.0/1/x86_64/pkg-meta");`
- `dispatcher/src/base_sync.rs:810` [repo contract] `"pkgs/../x/pkg-meta",`
- `dispatcher/src/base_sync.rs:811` [repo contract] `"pkgs/../../../home/x/pkg-meta",`
- `dispatcher/src/base_sync.rs:812` [repo contract] `"/pkgs/foo/pkg-meta",`
- `dispatcher/src/base_sync.rs:813` [repo contract] `"pkgs/foo\0/pkg-meta",`
- `dispatcher/src/base_sync.rs:817` [repo contract] `assert!(is_plain_key("pkgs/m4/bin/1.0/1/x86_64/pkg-meta"));`
- `dispatcher/src/base_sync.rs:818` [repo contract] `assert!(is_plain_key("pkgs/gettext/lang/en\\x40boldquot/1.0/1/noarch/pkg-meta"));`
- `dispatcher/src/base_sync.rs:847` [repo contract] `let live_key = "pkgs/foo/bin/1.0.0/1/x86_64/pkg-meta";`
- `dispatcher/src/base_sync.rs:848` [repo contract] `let stale_key = "pkgs/bar/bin/2.0.0/1/x86_64/pkg-meta";`
- `dispatcher/src/base_sync.rs:863` [repo contract] `assert!(view.join(live_key).exists(), "live pkg-meta kept");`
- `dispatcher/src/base_sync.rs:864` [repo contract] `assert!(!view.join(stale_key).exists(), "stale pkg-meta dropped");`
- `dispatcher/src/base_sync.rs:1046` [repo contract] `assert!(!targets.contains("/pkg-meta"), "fixture must be past the split");`
- `dispatcher/src/base_sync.rs:1053` [repo contract] `assert!(cfg.stage_repos[0].root.join("pkgs/m4/bin/1.0/1/x86_64/pkg-meta").is_file());`
- `dispatcher/src/base_sync.rs:1158` [repo contract] `assert!(report.failures[0].message.contains("lists no pkg-meta"), "{}", report.failures[0].message);`
- `dispatcher/src/closed_check.rs:203` [repo contract] `} else if path.file_name().is_some_and(|n| n == "pkg-meta") {`
- `dispatcher/src/closed_check.rs:493` [repo contract] `let bad = d.path().join("pkgs/bad/bin/1/1/x86_64/pkg-meta");`
- `dispatcher/src/convergence.rs:510` [repo contract] `let meta = leaf.join(a).join("pkg-meta");`
- `dispatcher/src/convergence.rs:777` [repo contract] `} else if p.file_name().and_then(|n| n.to_str()) == Some("pkg-meta") {`
- `dispatcher/src/convergence.rs:1588` [repo contract] `std::fs::write(dir.join("pkg-meta"), manifest_with_pkgconfig(&["glib-2.0"])).unwrap();`
- `dispatcher/src/convergence.rs:1604` [repo contract] `let meta = tmp.path().join("pkg-meta");`
- `dispatcher/src/convergence.rs:1617` [repo contract] `let meta = root.join("pkgs/glib/dev/2.84.0/1/x86_64/pkg-meta");`
- `dispatcher/src/convergence.rs:1640` [repo contract] `let meta = tmp.path().join("pkgs/glib/dev/2.84.0/1/x86_64/pkg-meta");`
- `dispatcher/src/convergence.rs:1658` [repo contract] `std::fs::write(dir.join("pkg-meta"), manifest_with_pkgconfig(&["glib-2.0"])).unwrap();`
- `dispatcher/src/convergence.rs:2347` [repo contract] `std::fs::write(dir.join("pkg-meta"), "").unwrap();`
- `dispatcher/src/floor_cache.rs:485` [repo contract] `write(&buildroot.join("pkgs").join(rel).join("pkg-meta"), bytes);`
- `dispatcher/src/floor_cache.rs:595` [repo contract] `assert_ne!(k1, k3, "changed pkg-meta -> new key");`
- `dispatcher/src/main.rs:1281` [repo contract] `let suffix = format!("/{version}/{release}/{arch}/pkg-meta");`
- `dispatcher/src/main.rs:1357` [repo contract] `"pkgs/m4/bin/1.4.19/1/x86_64/pkg-meta": {t},`
- `dispatcher/src/main.rs:1358` [repo contract] `"pkgs/m4/bin/1.4.19/1/aarch64/pkg-meta": {t},`
- `dispatcher/src/main.rs:1359` [repo contract] `"pkgs/bzip2/bin/1.0.8/1/x86_64/pkg-meta": {t}`
- `dispatcher/src/main.rs:1368` [repo contract] `vec!["pkgs/m4/bin/1.4.19/1/x86_64/pkg-meta".to_string()]`
- `dispatcher/src/pin_reconcile.rs:974` [repo contract] `format!("pkgs/{n}/bin/{v}/{r}/x86_64/pkg-meta"),`
- `dispatcher/src/pin_reconcile.rs:1231` [repo contract] `"pkgs/acl/bin/2.3.2/7/x86_64/pkg-meta": {},`
- `dispatcher/src/pin_reconcile.rs:1232` [repo contract] `"pkgs/acl/lib/2.3.2/7/x86_64/pkg-meta": {},`
- `dispatcher/src/pin_reconcile.rs:1233` [repo contract] `"pkgs/attr/bin/2.5.2/3/x86_64/pkg-meta": {},`
- `dispatcher/src/pin_reconcile.rs:1256` [repo contract] `"pkgs/acl/bin/2.3.2/6/x86_64/pkg-meta": {"custom": {"evicted": "2026-10-31T00:00:00Z"}},`
- `dispatcher/src/pin_reconcile.rs:1257` [repo contract] `"pkgs/acl/bin/2.3.2/7/x86_64/pkg-meta": {"custom": {"payload_size": 1}},`
- `dispatcher/src/pin_reconcile.rs:1343` [repo contract] `let key = format!("pkgs/{n}/{sub}/{v}/{r}/x86_64/pkg-meta");`
- `dispatcher/src/search_index.rs:146` [repo contract] `dir.join("pkg-meta"),`
- `dispatcher/src/worker_compose.rs:729` [repo contract] `if entry.file_type()?.is_file() && (ext == "toml" || ext == "pkg-meta") {`
- `dispatcher/src/worker_pipeline.rs:2035` [repo contract] `let meta = arch.path().join("pkg-meta");`
- `dispatcher/src/worker_pipeline.rs:3566` [repo contract] `reason: "path-immutability violation at pkgs/libxcrypt/bin/4.5.2/1/x86_64/pkg-meta".into(),`
- `dispatcher/src/worker_pipeline.rs:3676` [repo contract] `} else if p.file_name().is_some_and(|n| n == "pkg-meta") {`
- `dispatcher/src/worker_pipeline.rs:3712` [repo contract] `assert!(current.contains_key("pkgs/m4/bin/1.4.21/1/x86_64/pkg-meta"), "{:?}", current.keys());`
- `dispatcher/src/worker_pipeline.rs:3727` [repo contract] `assert_eq!(pkg_metas(&scratch).len(), 1, "the pkg-meta lands under the job's scratch dir");`
- `pkg-cli/scripts/pkg-build-demo.sh:154` [view] `carried=$(zstd -dc "$bundle" | tar -t | grep -c 'pkg-meta$')`
- `pkg-cli/scripts/pkg-build-demo.sh:156` [view] `zstd -dc "$bundle" | tar -t | grep 'pkg-meta$' | grep -v '/lang/' | sed 's/^/  /'`
- `pkg-cli/src/cli.rs:93` [view] `help = "Directory containing pkg-meta manifests (*.pkg-meta) for the repo index"`
- `pkg-cli/src/cli.rs:488` [view] `const PROV_TRUST_KEY_HELP: &str = "A key a pkg-meta given by PATH may be signed with, beyond the keys \`
- `pkg-cli/src/cli.rs:490` [view] `the pkg-meta it attests.";`
- `pkg-cli/src/cli.rs:509` [view] `configured repos publish; its pkg-meta is read from --repo or \`
- `pkg-cli/src/cli.rs:510` [view] `fetched) or a PATH to a published pkg-meta. Either way the \`
- `pkg-cli/src/cli.rs:551` [view] `configured repos publish) or a PATH to a published pkg-meta; \`
- `pkg-cli/src/cli.rs:594` [view] `the configured repos publish; its pkg-meta is read from --repo \`
- `pkg-cli/src/cli.rs:595` [view] `or fetched) or a PATH to a published pkg-meta. Either way the \`
- `pkg-cli/src/cli.rs:1316` [view] `help = "Either a path to a pkg-meta TOML file (if the arg names an \`
- `pkg-cli/src/cmd/build.rs:543` [view] `"replace: retracted {} pkg-meta",`
- `pkg-cli/src/cmd/build.rs:799` [view] `assert!(out.join("pkgs/which/bin/1.0/9/x86_64/pkg-meta").is_file());`
- `pkg-cli/src/cmd/bundle.rs:580` [view] `("pkgs/which/bin/2.25/9/x86_64/pkg-meta", "aa"),`
- `pkg-cli/src/cmd/bundle.rs:581` [view] `("pkgs/which/lang/de/2.25/9/noarch/pkg-meta", "bb"),`
- `pkg-cli/src/cmd/bundle.rs:629` [view] `"pkgs/glibc/lib/2.44/2/x86_64/pkg-meta",`
- `pkg-cli/src/cmd/bundle.rs:630` [view] `"pkgs/hello/bin/1.0/1/x86_64/pkg-meta"`
- `pkg-cli/src/cmd/bundle.rs:633` [view] `let entry = &targets.signed.targets["pkgs/hello/bin/1.0/1/x86_64/pkg-meta"];`
- `pkg-cli/src/cmd/provenance/mod.rs:108` [view] `.map_err(|e| prov(format!("pkg-meta {} public_key: {e}", meta_path.display())))?;`
- `pkg-cli/src/cmd/provenance/mod.rs:110` [view] `.map_err(|e| prov(format!("pkg-meta {} signature: {e}", meta_path.display())))?;`
- `pkg-cli/src/cmd/provenance/mod.rs:112` [view] `.map_err(|e| prov(format!("pkg-meta {} signature INVALID: {e}", meta_path.display())))?;`
- `pkg-cli/src/cmd/provenance/mod.rs:134` [view] `"pkg-meta {} is not {what}; refusing to anchor on it",`
- `pkg-cli/src/cmd/provenance/mod.rs:141` [view] `"pkg-meta {} is signed by {}, which is not a trusted signer \`
- `pkg-cli/src/cmd/provenance/mod.rs:373` [view] `problems.push(format!("{}:{}/{} pkg-meta path: {e}", input.repo, input.name, input.subpkg));`
- `pkg-cli/src/cmd/provenance/mod.rs:382` [view] `"{}:{}/{} pkg-meta corrupt: want {} got {}",`
- `pkg-cli/src/cmd/provenance/mod.rs:392` [view] `"{}:{}/{} pkg-meta MISSING ({})",`
- `pkg-cli/src/cmd/provenance/mod.rs:720` [view] `"{target} is not installed, not published by any configured repo, nor a pkg-meta path"`
- `pkg-cli/src/cmd/provenance/mod.rs:849` [view] `"{what} {target}: pkg-meta not found locally under {} nor served by any configured \`
- `pkg-cli/src/cmd/provenance/mod.rs:1505` [view] `assert!(m.contains("INCOMPLETE") && m.contains("Base:zlib/lib pkg-meta corrupt: want"), "{m}");`
- `pkg-cli/src/cmd/provenance/mod.rs:1510` [view] `assert!(m.contains("Base:zlib/lib pkg-meta MISSING"), "{m}");`
- `pkg-cli/src/cmd/provenance/mod.rs:1797` [view] `let p = root.join("Base/pkgs/zstd/bin/1.5.7/2/x86_64/pkg-meta");`
- `pkg-cli/src/cmd/provenance/mod.rs:1800` [view] `Some("http://h/Sandcastle/Base/pkgs/zstd/bin/1.5.7/2/x86_64/pkg-meta".into())`
- `pkg-cli/src/cmd/provenance/mod.rs:1818` [view] `Some("http://h/Sandcastle/Common/pkgs/gdk-pixbuf/lang/be%5Cx40latin/2.44.8/3/noarch/pkg-meta".into())`
- `pkg-cli/src/cmd/provenance/mod.rs:1887` [view] `f.fetch(&tree_root.join("Common/pkgs/x/bin/1/1/x86_64/pkg-meta")),`
- `pkg-cli/src/cmd/provenance/mod.rs:1895` [view] `dead.fetch(&tree_root.join("Base/pkgs/x/bin/1/1/x86_64/pkg-meta")),`
- `pkg-cli/src/cmd/provenance/mod.rs:1907` [view] `assert!(sha_named(Path::new("/x/pkgs/foo/bin/1/1/x86_64/pkg-meta")).is_none());`
- `pkg-cli/src/cmd/provenance/mod.rs:2048` [view] `let rel = "Base/pkgs/x/bin/1/1/x86_64/pkg-meta";`
- `pkg-cli/src/cmd/provenance/mod.rs:2058` [view] `let rel = "Base/pkgs/x/bin/1/1/x86_64/pkg-meta";`
- `pkg-cli/src/cmd/provenance/mod.rs:2753` [view] `assert!(o.diverged[0].1.contains("published pkg-meta absent"), "{}", o.diverged[0].1);`
- `pkg-cli/src/cmd/provenance/mod.rs:2762` [view] `let meta = tmp.path().join("pkg-meta");`
- `pkg-cli/src/cmd/provenance/rebuild.rs:450` [view] `"payload sha differs and published pkg-meta absent: want {} got {}",`
- `pkg-cli/src/cmd/provenance/rebuild.rs:538` [view] `let _ = writeln!(s, "    UNVERIFIED {c}: payload matched but published pkg-meta absent or unreadable");`
- `pkg-cli/src/cmd/provenance/rebuild.rs:614` [view] `if let Some(refusal) = schema_refusal(&format!("the published pkg-meta of {what}"), &e) {`
- `pkg-cli/src/cmd/provenance/rebuild.rs:777` [view] `.map_err(|e| prov(format!("{}:{}/{} pkg-meta path: {e}", input.repo, input.name, input.subpkg)))?;`
- `pkg-cli/src/cmd/provenance/rebuild.rs:781` [view] `"{}:{}/{} pkg-meta sha mismatch: want {} got {}",`
- `pkg-cli/src/cmd/provenance/rebuild.rs:791` [view] `schema_refusal(&what, &e).unwrap_or_else(|| prov(format!("{what} parse pkg-meta: {e}")))`
- `pkg-cli/src/cmd/provenance/rebuild.rs:795` [view] `"{}:{}/{} pkg-meta names payload {} but record pins {}",`
- `pkg-cli/src/common/cache.rs:452` [view] `let meta = file_at(&a.path().join("Base/pkgs/x/bin/1/1/x86_64/pkg-meta"), 100, 300, now);`
- `pkg-cli/src/common/cache.rs:476` [view] `let entry = a.path().join("pkg-meta");`
- `pkg-cli/src/common/cache.rs:480` [view] `let name = format!("pkg-meta.{}.{seq}.partial", std::process::id());`
- `pkg-cli/src/common/full_manifests.rs:372` [view] `if !path.is_file() || (ext != "toml" && ext != "pkg-meta") {`
- `pkg-cli/src/common/mod.rs:2568` [view] `skip("pkgs/foo/bin/1/1/x86_64/pkg-meta", None),`
- `pkg-cli/src/common/mod.rs:2569` [view] `skip("pkgs/foo/lib/1/1/x86_64/pkg-meta", Some(3)),`
- `pkg-cli/src/common/mod.rs:2570` [view] `skip("pkgs/foo/doc/1/1/x86_64/pkg-meta", Some(2)),`
- `pkg-cli/src/common/mod.rs:2571` [view] `skip("pkgs/bar/bin/1/1/x86_64/pkg-meta", None),`
- `pkg-cli/src/common/repo.rs:332` [view] `} else if ft.is_file() && path.file_name().is_some_and(|s| s == "pkg-meta") {`
- `pkg-cli/src/common/repo.rs:428` [view] `if ext != "toml" && ext != "pkg-meta" {`
- `pkg-cli/src/common/repo.rs:721` [view] `let p = dir.join("pkg-meta");`
- `pkg-cli/src/common/repo.rs:932` [view] `std::fs::write(bad_dir.join("pkg-meta"), b"this is not valid toml : : :").unwrap();`
- `pkg-cli/src/common/repo.rs:956` [view] `std::fs::write(bad_dir.join("pkg-meta"), b"truncated = ").unwrap();`
- `pkg-cli/src/common/repo.rs:964` [view] `assert!(err.contains("pkgs/libfoo/bin/1.3.0/1/x86_64/pkg-meta"), "tiered={tiered}: {err}");`
- `pkg-cli/src/common/repo.rs:1043` [view] `tmp.path().join("libmeta.pkg-meta"),`
- `pkg-cli/src/common/repo.rs:1054` [view] `"a flat .pkg-meta manifest must be indexed"`
- `pkg-cli/src/common/repo.rs:1085` [view] `write_targets_pointer(tmp.path(), &["pkgs/openssl/bin/3.5.6/1/x86_64/pkg-meta"]);`
- `pkg-cli/src/common/repo.rs:1104` [view] `"pkgs/libfoo/bin/1.0.0/1/x86_64/pkg-meta",`
- `pkg-cli/src/common/repo.rs:1127` [view] `r#"{"schema":1,"targets":{"pkgs/libfoo/bin/1.0.0/1/x86_64/pkg-meta":{"length":0,"hashes":{}}}}"#,`
- `pkg-cli/src/common/repo.rs:1177` [view] `write_targets_pointer(tmp.path(), &["pkgs/ghost/bin/1.0.0/1/x86_64/pkg-meta"]);`
- `pkg-cli/src/common/repo.rs:1317` [view] `write_targets_pointer(tmp.path(), &["pkgs/libfoo/bin/1.0.0/1/x86_64/pkg-meta"]);`
- `pkg-cli/src/common/repo.rs:1366` [view] `load(tmp.path(), Facet::Full).expect("stray non-pkg-meta file must not fail the walk");`
- `pkg-fetch-blob/src/tuf_client.rs:1426` [repo contract] `"pkgs/foo/bin/1.0.0/1/x86_64/pkg-meta", // matches both predicates`
- `pkg-fetch-blob/src/tuf_client.rs:1428` [repo contract] `"metadata/snapshot/pkg-meta",           // suffix only`
- `pkg-fetch-blob/src/tuf_client.rs:1431` [repo contract] `assert_eq!(got.len(), 1, "only pkgs/.../pkg-meta qualifies: {got:?}");`
- `pkg-fetch-blob/src/tuf_client.rs:1432` [repo contract] `assert!(got[0].starts_with("pkgs/") && got[0].ends_with("/pkg-meta"));`
- `pkg-fetch-blob/src/tuf_client.rs:1458` [repo contract] `let key = "pkgs/foo/bin/1.0.0/1/x86_64/pkg-meta";`
- `pkg-format/Cargo.toml:8` [codec] `description = "TOML manifest schema, parser, writer, and canonical-bytes serializer for Ur Project pkg-meta."`
- `pkg-format/examples/import_to_stage_repo.rs:147` [codec] `errors.push(format!("{name}: read existing pkg-meta {pkg_meta_dst:?}: {e}"));`
- `pkg-format/examples/import_to_stage_repo.rs:158` [codec] `errors.push(format!("{name}: write pkg-meta {pkg_meta_dst:?}: {e}"));`
- `pkg-format/examples/import_to_stage_repo.rs:171` [codec] `println!("pkg-meta unchanged:        {skipped_existing}");`
- `pkg-format/examples/import_to_stage_repo.rs:172` [codec] `println!("pkg-meta overwritten:      {updated}");`
- `pkg-format/src/contents.rs:26` [codec] `"(no pkg-meta found -- {} does not exist or is not a directory)",`
- `pkg-format/src/contents.rs:115` [codec] `"(no pkg-meta found -- {} does not exist or is not a directory)\n",`
- `pkg-format/src/contents.rs:158` [codec] `let mut body = format!("(no parseable pkg-meta found under {})\n", root.display());`
- `pkg-format/src/contents.rs:383` [codec] `std::fs::write(p.join("pkg-meta"), body).unwrap();`
- `pkg-format/src/contents.rs:519` [codec] `std::fs::write(p.join("pkg-meta"), body).unwrap();`
- `pkg-format/src/contents.rs:549` [codec] `assert!(body.contains("no parseable pkg-meta"), "got: {body}");`
- `pkg-format/src/contents.rs:595` [codec] `std::fs::write(good.join("pkg-meta"), minimal_meta("bin", "1.0.0")).unwrap();`
- `pkg-format/src/contents.rs:598` [codec] `std::fs::write(bad.join("pkg-meta"), "not valid TOML !!").unwrap();`
- `pkg-format/src/contents.rs:616` [codec] `body.contains("no parseable pkg-meta"),`
- `pkg-format/src/contents.rs:656` [codec] `assert!(body.contains("no parseable pkg-meta"), "{body}");`
- `pkg-format/src/contents.rs:678` [codec] `std::fs::write(p.join("pkg-meta"), body).unwrap();`
- `pkg-format/src/contents.rs:792` [codec] `std::fs::write(p.join("pkg-meta"), body_toml).unwrap();`
- `pkg-format/src/contents.rs:809` [codec] `std::fs::write(p.join("pkg-meta"), body_toml).unwrap();`
- `pkg-format/src/contents.rs:832` [codec] `std::fs::write(p.join("pkg-meta"), "not valid TOML !!").unwrap();`
- `pkg-format/src/contents.rs:834` [codec] `assert!(body.contains("no parseable pkg-meta"), "{body}");`
- `pkg-format/src/contents.rs:884` [codec] `let bad = format!("{root}/pkgs/hello/zz/1.0.0/1/x86_64/pkg-meta");`
- `pkg-format/src/contents.rs:906` [codec] `std::fs::write(good.join("pkg-meta"), "not valid TOML !!").unwrap();`
- `pkg-format/src/contents.rs:908` [codec] `let bad = format!("{root}/pkgs/hello/bin/1.0.0/1/badarch/pkg-meta");`
- `pkg-sysroot/Cargo.toml:8` [adapter] `description = "Assemble a sysroot tree from a stage repo's pkg-meta + payload set. Reads a stage repo's content-addressed layout, extracts r`
- `pkg-sysroot/src/assemble.rs:777` [adapter] `fs::write(d.join("pkg-meta"), b"x").unwrap();`
- `pkg-sysroot/src/assemble.rs:782` [adapter] `pkgs.join("m4/lang/bg/1.4.19/2/x86_64/pkg-meta"),`
- `pkg-sysroot/src/assemble.rs:797` [adapter] `fs::write(d.join("pkg-meta"), b"x").unwrap();`
- `pkg-sysroot/src/assemble.rs:802` [adapter] `pkgs.join("libxcrypt/lib/4.5.2/11/x86_64/pkg-meta"),`
- `pkg-sysroot/src/assemble.rs:816` [adapter] `fs::write(d.join("pkg-meta"), b"x").unwrap();`
- `pkg-sysroot/src/assemble.rs:821` [adapter] `pkgs.join("util-linux/bin/2.42.10/1/x86_64/pkg-meta"),`
- `pkg-sysroot/src/assemble.rs:836` [adapter] `fs::write(d.join("pkg-meta"), b"x").unwrap();`
- `pkg-sysroot/src/assemble.rs:841` [adapter] `pkgs.join("z/bin/1.0/1/x86_64/pkg-meta"),`
- `pkg-sysroot/src/assemble.rs:856` [adapter] `fs::write(d.join("pkg-meta"), b"x").unwrap();`
- `pkg-sysroot/src/assemble.rs:859` [adapter] `assert_eq!(unpinned, pkgs.join("openssl/lib/4.0.1/14/x86_64/pkg-meta"));`
- `pkg-sysroot/src/assemble.rs:865` [adapter] `pkgs.join("openssl/lib/3.5.6/14/x86_64/pkg-meta"),`
- `pkg-sysroot/src/assemble.rs:878` [adapter] `fs::write(d.join("pkg-meta"), b"x").unwrap();`
- `pkg-sysroot/src/assemble.rs:897` [adapter] `fs::write(d.join("pkg-meta"), b"x").unwrap();`
- `pkg-sysroot/src/assemble.rs:907` [adapter] `assert_eq!(soft, repo.join("pkgs/openssl/lib/4.0.1/1/x86_64/pkg-meta"));`
- `pkg-sysroot/src/assemble.rs:919` [adapter] `fs::write(d.join("pkg-meta"), b"x").unwrap();`
- `pkg-sysroot/src/assemble.rs:924` [adapter] `assert_eq!(got, repo.join("pkgs/openssl/lib/3.5.6/14/x86_64/pkg-meta"));`
- `pkg-sysroot/src/assemble.rs:951` [adapter] `fs::write(d.join("pkg-meta"), b"x").unwrap();`
- `pkg-sysroot/src/assemble.rs:955` [adapter] `assert_eq!(got, pkgs.join("openssl/lib/3.5.6/11/x86_64/pkg-meta"));`
- `pkg-sysroot/src/assemble.rs:966` [adapter] `fs::write(d.join("pkg-meta"), b"x").unwrap();`
- `pkg-sysroot/src/assemble.rs:975` [adapter] `assert_eq!(got, pkgs.join("x/bin/1.0/1/x86_64/pkg-meta"));`
- `pkg-sysroot/src/assemble.rs:1000` [adapter] `fs::write(leaf.join("1.0/1/aarch64/pkg-meta"), "").unwrap();`
- `pkg-sysroot/src/assemble.rs:1188` [adapter] `fs::write(meta_dir.join("pkg-meta"), pkg_format::write(&manifest)).unwrap();`
- `pkg-sysroot/src/assemble.rs:1267` [adapter] `fs::write(meta_dir.join("pkg-meta"), pkg_format::write(&manifest)).unwrap();`
- `pkg-sysroot/src/assemble.rs:1303` [adapter] `fs::write(d.join("pkg-meta"), b"x").unwrap();`
- `pkg-sysroot/src/assemble.rs:1305` [adapter] `assert_eq!(find_manifest(&pkgs, "foo", "bin", Some(&pin)).unwrap(), d.join("pkg-meta"));`
- `pkg-sysroot/src/assemble.rs:1460` [adapter] `repo.join("pkgs/demo/bin/1.0.0/1/x86_64/pkg-meta")`
- `pkg-sysroot/src/assemble.rs:1527` [adapter] `fs::copy(repo.join("pkgs/demo/bin/1.0.0/1/x86_64/pkg-meta"), escape.join("pkg-meta"))`
- `pkg-sysroot/src/assemble.rs:1547` [adapter] `fs::copy(repo.join("pkgs/demo/bin/1.0.0/1/x86_64/pkg-meta"), other.join("pkg-meta"))`
- `pkg-sysroot/src/assemble.rs:1703` [adapter] `fs::write(d.join("pkg-meta"), b"x").unwrap();`
- `pkg-sysroot/src/assemble.rs:1753` [adapter] `fs::write(d.join("pkg-meta"), b"x").unwrap();`
- `pkg-sysroot/src/expand.rs:907` [adapter] `std::fs::write(d.join("pkg-meta"), b"x").unwrap();`
- `pkg-sysroot/src/layout.rs:83` [adapter] `let pkg_meta = a.path().join("pkg-meta");`
- `pkg-sysroot/src/layout.rs:172` [adapter] `if arches.flatten().any(|a| a.path().join("pkg-meta").is_file()) {`
- `pkg-tar/Cargo.toml:8` [codec] `description = ".pkgtar offline bundle reader and writer: closure of pkg-meta + content-addressed data blobs + frozen TUF snapshot."`
- `pkg-tar/src/read.rs:241` [codec] `if !rest.ends_with("/pkg-meta") {`
- `pkg-tar/src/read.rs:565` [codec] `reject_unsafe_rel("pkgs/foo/bin/1.0/1/x86_64/pkg-meta").unwrap();`
- `pkg-tar/src/read.rs:566` [codec] `for bad in ["..", "pkgs/../../etc", "/etc/passwd", "./pkg-meta", "a\0b"] {`
- `pkg-tuf/examples/regen_tuf_corpus.rs:180` [repo contract] `"hello/bin/1.0.0/1/x86_64/pkg-meta".to_string(),`
- `pkg-tuf/examples/regen_tuf_corpus.rs:320` [repo contract] `"hello/bin/0.9.0/1/x86_64/pkg-meta".to_string(),`
- `pkg-tuf/examples/regen_tuf_corpus.rs:417` [repo contract] `"hello/bin/1.0.0/1/x86_64/pkg-meta".to_string(),`
- `pkg-tuf/examples/regen_tuf_corpus.rs:459` [repo contract] `"hello/bin/1.0.0/1/x86_64/pkg-meta".to_string(),`
- `pkg-tuf/src/current.rs:19` [repo contract] `&& key.ends_with("/pkg-meta")`
- `pkg-tuf/src/current.rs:99` [repo contract] `"pkgs/acl/bin/2.4.0/1/x86_64/pkg-meta",`
- `pkg-tuf/src/current.rs:105` [repo contract] `assert!(got.contains_key("pkgs/acl/bin/2.4.0/1/x86_64/pkg-meta"));`
- `pkg-tuf/src/current.rs:114` [repo contract] `let t = targets_with(&["pkgs/stale/bin/1/1/x86_64/pkg-meta"]);`
- `pkg-tuf/src/current.rs:115` [repo contract] `let map = br#"{"schema":1,"targets":{"pkgs/acl/bin/2.4.0/1/x86_64/pkg-meta":{"length":7,"hashes":{"sha256":"bb"}}}}"#;`
- `pkg-tuf/src/current.rs:118` [repo contract] `assert!(got.contains_key("pkgs/acl/bin/2.4.0/1/x86_64/pkg-meta"));`
- `pkg-tuf/src/current.rs:119` [repo contract] `assert!(!got.contains_key("pkgs/stale/bin/1/1/x86_64/pkg-meta"));`
- `pkg-tuf/src/current.rs:127` [repo contract] `let t = targets_with(&["pkgs/acl/bin/2.4.0/1/x86_64/pkg-meta"]);`
- `pkg-tuf/src/current.rs:134` [repo contract] `let t = targets_with(&["pkgs/acl/bin/2.4.0/1/x86_64/pkg-meta"]);`
- `pkg-tuf/src/current.rs:176` [repo contract] `let t = targets_with(&["pkgs/stale/bin/1/1/x86_64/pkg-meta", CURRENT_TARGET_KEY]);`
- `pkg-tuf/src/current.rs:182` [repo contract] `assert!(is_pkg_meta_key("pkgs/acl/bin/2.4.0/1/x86_64/pkg-meta"));`
- `pkg-tuf/src/current.rs:191` [repo contract] `"pkgs/../x/pkg-meta",`
- `pkg-tuf/src/current.rs:192` [repo contract] `"pkgs/../../../home/x/pkg-meta",`
- `pkg-tuf/src/current.rs:193` [repo contract] `"pkgs/./acl/pkg-meta",`
- `pkg-tuf/src/current.rs:194` [repo contract] `"pkgs//acl/pkg-meta",`
- `pkg-tuf/src/current.rs:195` [repo contract] `"pkgs/acl/bin/2.4.0/1/x86_64/../pkg-meta",`
- `pkg-tuf/src/current.rs:196` [repo contract] `"pkgs/acl\0/pkg-meta",`
- `pkg-tuf/src/current.rs:200` [repo contract] `assert!(is_pkg_meta_key("pkgs/gettext/lang/en\\x40boldquot/1.0/1/noarch/pkg-meta"));`
- `pkg-tuf/src/current.rs:201` [repo contract] `assert!(is_pkg_meta_key("pkgs/a..b/bin/1/1/x86_64/pkg-meta"));`
- `repo-layout/src/lib.rs:245` [repo contract] `.join("pkg-meta"))`
- `repo-layout/src/lib.rs:329` [repo contract] `"pkgs/{name}/{subpkg}/{version}/{release}/{arch}/pkg-meta"`
- `repo-layout/src/lib.rs:378` [repo contract] `if segs.last().copied()? != "pkg-meta" {`
- `repo-layout/src/lib.rs:676` [repo contract] `} else if path.file_name().and_then(|s| s.to_str()) == Some("pkg-meta") {`
- `repo-layout/src/lib.rs:695` [repo contract] `assert_eq!(url_path("pkgs/bash/bin/5.2/1/x86_64/pkg-meta"), "pkgs/bash/bin/5.2/1/x86_64/pkg-meta");`
- `repo-layout/src/lib.rs:697` [repo contract] `assert_eq!(url_path(&key), "pkgs/acl/lang/en%5Cx40boldquot/2.4.0/3/noarch/pkg-meta");`
- `repo-layout/src/lib.rs:1185` [repo contract] `let _ = parse_pkgs_target_key(&format!("pkgs/n/{s}/1/1/x86_64/pkg-meta"));`
- `repo-layout/src/lib.rs:1206` [repo contract] `assert!(parse_pkgs_target_key("pkgs/a//1/1/x86_64/pkg-meta").is_none());`
- `repo-layout/src/lib.rs:1207` [repo contract] `assert!(parse_pkgs_target_key("pkgs/a/lang//1/1/x86_64/pkg-meta").is_none());`
- `repo-layout/src/lib.rs:1225` [repo contract] `"/srv/repo/pkgs/attr/lang/en\\x40boldquot/2.5.2/1/noarch/pkg-meta"`
- `repo-layout/src/lib.rs:1272` [repo contract] `assert_eq!(dir.join("noarch").join("pkg-meta"), meta);`
- `repo-layout/src/lib.rs:1296` [repo contract] `PathBuf::from("/srv/repo/pkgs/gcc/lib/14.2.0/3/x86_64/pkg-meta")`
- `repo-layout/src/lib.rs:1346` [repo contract] `"pkgs/attr/{on_disk}/2.5.2/1/noarch/pkg-meta"`
- `repo-layout/src/lib.rs:1361` [repo contract] `assert!(parse_pkgs_target_key("pkgs/a/bin//1/x86_64/pkg-meta").is_none());`
- `repo-layout/src/lib.rs:1363` [repo contract] `assert!(parse_pkgs_target_key("pkgs/a/lang@bad/1/1/x86_64/pkg-meta").is_none());`
- `repo-layout/src/lib.rs:1375` [repo contract] `tmp_path(Path::new("/x/pkg-meta")),`
- `repo-layout/src/lib.rs:1376` [repo contract] `PathBuf::from("/x/pkg-meta.tmp")`
- `repo-layout/src/lib.rs:1458` [repo contract] `std::fs::write(deep.join("pkg-meta"), b"a").unwrap();`
- `repo-layout/src/lib.rs:1459` [repo contract] `std::fs::write(shallow.join("pkg-meta"), b"b").unwrap();`
- `repo-layout/src/lib.rs:1461` [repo contract] `std::fs::create_dir_all(root.join("pkgs/foo/bin/1.0/1/pkg-meta")).unwrap(); // decoy dir`
- `repo-layout/src/lib.rs:1465` [repo contract] `let mut want = vec![deep.join("pkg-meta"), shallow.join("pkg-meta")];`
- `repo-layout/src/lib.rs:1486` [repo contract] `std::fs::write(good.join("pkg-meta"), b"a").unwrap();`
- `repo-layout/src/lib.rs:1495` [repo contract] `assert_eq!(oks, [&good.join("pkg-meta")]);`
- `repo-layout/src/lib.rs:1507` [repo contract] `assert!(parse_pkgs_target_key("pkgs/a/1/1/x86_64/pkg-meta").is_none());`
- `repo-layout/src/lib.rs:1508` [repo contract] `assert!(parse_pkgs_target_key("pkgs/pkg-meta").is_none());`
- `repo-search/src/index.rs:146` [repo contract] `for path in find_files(repo_root, "pkg-meta")? {`
- `repo-search/src/index.rs:185` [repo contract] `|k| Path::new(k).starts_with(repo_root) && k.ends_with("pkg-meta"),`
- `repo-search/src/main.rs:38` [repo contract] `--repo-root PATH     published pkg-meta    (default <root>/repos)`
- `repo-server/src/lib.rs:1001` [repo contract] `let suffix = format!("/{version}/{release}/{arch}/pkg-meta");`
- `sbom-core/src/cyclonedx.rs:309` [adapter] `assert!(g["value"].as_str().unwrap().contains("projected from the signed pkg-meta"));`
- `sbom-core/src/lib.rs:80` [adapter] `"projected from the signed pkg-meta manifests of exactly this set; \`
- `sbom-core/src/spdx.rs:309` [adapter] `assert!(c.contains("projected from the signed pkg-meta"), "{c}");`
