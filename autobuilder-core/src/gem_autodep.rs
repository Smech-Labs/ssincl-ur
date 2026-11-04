//! Post-build autodep for the `gem` namespace. See docs/design/autobuilder.md,
//! generator 3 ("Ruby gems").
//!
//! rubygems writes every installed gem's spec into
//! `/usr/<libdir>/ruby/gems/<V>/specifications/` (ruby's own default gems one
//! level down, in `default/`). Each spec provides `gem:<name>`, its version
//! carried as the provide's `abi`, and each runtime dependency it declares
//! becomes a `gem:<dep>` require on the same subpackage, its requirement
//! translated to pkg's constraint form.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use pkg_format::{Capability, FileEntry, Manifest, Namespace, ProvideAttrs};

const GEM_SPEC_MAX_BYTES: u64 = 1024 * 1024;

#[derive(Debug, PartialEq, Eq)]
struct GemSpec {
    name: String,
    version: String,
    /// Dependency name -> pkg constraint (`""` for any version).
    runtime_deps: BTreeMap<String, String>,
}

/// Stamp `gem:` provides and requires onto the emitted manifests. A require
/// the same subpackage provides is dropped: ruby's open-uri spec requires
/// uri, which ruby ships beside it. One a sibling provides stays, so that
/// installing this subpackage alone still pulls the sibling in.
pub fn apply_gem_autodep(manifests: &mut [Manifest], staging_root: &Path) {
    for m in manifests.iter_mut() {
        let specs = shipped_specs(&m.files, staging_root);
        let package_gems: BTreeSet<&str> = specs.iter().map(|s| s.name.as_str()).collect();
        for spec in &specs {
            m.deps.provides.insert(
                gem(&spec.name),
                ProvideAttrs {
                    abi: Some(spec.version.clone()),
                },
            );
            for (dep, constraint) in &spec.runtime_deps {
                if !package_gems.contains(dep.as_str()) {
                    m.deps
                        .requires
                        .entry(gem(dep))
                        .or_insert_with(|| constraint.clone());
                }
            }
        }
    }
}

fn gem(name: &str) -> Capability {
    Capability::new(
        Namespace::new("gem").expect("gem is a valid namespace"),
        name,
    )
}

/// One spec per gem name, the highest version winning: ruby can ship a gem
/// both as a default gem and as a newer bundled copy.
fn shipped_specs(files: &[FileEntry], staging_root: &Path) -> Vec<GemSpec> {
    let mut newest: BTreeMap<String, GemSpec> = BTreeMap::new();
    let parsed = files
        .iter()
        .filter_map(|f| match f {
            FileEntry::Regular(r) if is_spec_path(&r.path) => Some(r.path.as_str()),
            _ => None,
        })
        .filter_map(|path| {
            let on_disk = crate::pipeline::resolve_in_root(staging_root, path)?;
            if std::fs::metadata(&on_disk).ok()?.len() > GEM_SPEC_MAX_BYTES {
                return None;
            }
            parse_spec(&std::fs::read_to_string(on_disk).ok()?)
        });
    for spec in parsed {
        if newest
            .get(&spec.name)
            .is_none_or(|kept| gem_version_cmp(&spec.version, &kept.version).is_gt())
        {
            newest.insert(spec.name.clone(), spec);
        }
    }
    newest.into_values().collect()
}

/// `Gem::Version#<=>`: digit and letter runs compared in turn, a number
/// above a string, a missing segment as 0.
fn gem_version_cmp(a: &str, b: &str) -> Ordering {
    fn segs(v: &str) -> Vec<&[u8]> {
        v.split(|c: char| !c.is_ascii_alphanumeric())
            .flat_map(|part| {
                part.as_bytes()
                    .chunk_by(|x, y| x.is_ascii_digit() == y.is_ascii_digit())
            })
            .collect()
    }
    let (a, b) = (segs(a), segs(b));
    (0..a.len().max(b.len()))
        .map(|i| {
            let x = a.get(i).copied().unwrap_or(b"0");
            let y = b.get(i).copied().unwrap_or(b"0");
            match (x[0].is_ascii_digit(), y[0].is_ascii_digit()) {
                (true, true) => {
                    let x = &x[x.iter().take_while(|&&c| c == b'0').count()..];
                    let y = &y[y.iter().take_while(|&&c| c == b'0').count()..];
                    x.len().cmp(&y.len()).then(x.cmp(y))
                }
                (true, false) => Ordering::Greater,
                (false, true) => Ordering::Less,
                (false, false) => x.cmp(y),
            }
        })
        .find(|o| o.is_ne())
        .unwrap_or(Ordering::Equal)
}

/// Anchored at `/usr/<libdir>`, so the debug subpackage's mirror under
/// `/usr/lib/debug/usr/...` is not mistaken for an installed gem.
fn is_spec_path(path: &str) -> bool {
    let c: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    let tail = match c.as_slice() {
        ["usr", "lib" | "lib64", "ruby", "gems", v, "specifications", tail @ ..]
            if !v.is_empty() =>
        {
            tail
        }
        _ => return false,
    };
    let file = match tail {
        [file] | ["default", file] => file,
        _ => return false,
    };
    file.strip_suffix(".gemspec")
        .is_some_and(|stem| !stem.is_empty())
}

/// Reads the form `Gem::Specification#to_ruby` writes, line by line; nothing
/// is evaluated. Only `add_runtime_dependency` is an edge: the installing
/// rubygems writes every runtime dependency that way, while the bare
/// `add_dependency` survives only in pre-2.0 specs, whose fallback branch
/// lists development dependencies under the same call.
fn parse_spec(text: &str) -> Option<GemSpec> {
    let mut name = None;
    let mut version = None;
    let mut runtime_deps = BTreeMap::new();
    for line in text.lines().map(str::trim) {
        if let Some(rest) = line.strip_prefix("s.name = ") {
            name = name.or(frozen_string(rest));
        } else if let Some(rest) = line.strip_prefix("s.version = ") {
            version = version.or(frozen_string(rest));
        } else if let Some(rest) = line.strip_prefix("s.add_runtime_dependency(%q<") {
            if let Some((dep, reqs)) = rest.split_once('>').filter(|(d, _)| is_gem_name(d)) {
                runtime_deps.insert(dep.to_string(), constraint(reqs));
            }
        }
    }
    let name = name.filter(|n| is_gem_name(n))?;
    let version = version.filter(|v| is_gem_name(v))?;
    Some(GemSpec {
        name,
        version,
        runtime_deps,
    })
}

/// The requirement list after the dependency name (`.freeze, ["~> 2.0".freeze])`)
/// as a pkg constraint. One requirement pkg cannot express drops the whole
/// list to any version: a looser edge, never a wrong one.
fn constraint(rest: &str) -> String {
    let list = rest
        .split_once('[')
        .and_then(|(_, r)| r.split_once(']'))
        .map(|(l, _)| l);
    let atoms: Option<Vec<String>> = list.and_then(|l| {
        l.split(',')
            .map(str::trim)
            .filter(|r| !r.is_empty())
            .map(|r| frozen_string(r).and_then(|req| requirement(&req)))
            .collect::<Option<Vec<Vec<String>>>>()
            .map(|v| v.into_iter().flatten().collect())
    });
    atoms.map(|a| a.join(", ")).unwrap_or_default()
}

/// One rubygems requirement as pkg atoms. rpmvercmp orders `1.2.0` above
/// `1.2` and `4.0.0.pre` above `4.0.0`, where rubygems does neither, so a
/// lower bound becomes `>=` its numeric floor and `<`, `<=`, `!=` become no
/// atom: each is looser than rubygems, never stricter.
fn requirement(req: &str) -> Option<Vec<String>> {
    let (op, version) = ["~>", ">=", "<=", "!=", ">", "<", "="]
        .iter()
        .find_map(|op| req.strip_prefix(op).map(|v| (*op, v.trim())))
        .unwrap_or(("=", req.trim()));
    if !is_gem_name(version) || !version.starts_with(|c: char| c.is_ascii_digit()) {
        return None;
    }
    let lower = || floor(version).map(|f| format!(">={f}"));
    Some(match op {
        "<" | "<=" | "!=" => vec![],
        "~>" => lower()
            .into_iter()
            .chain([format!("<{}", bump(version)?)])
            .collect(),
        _ => lower().into_iter().collect(),
    })
}

/// The leading numeric segments without trailing zeros; `None` for zero.
fn floor(version: &str) -> Option<String> {
    let mut segs: Vec<&str> = version
        .split('.')
        .take_while(|s| s.chars().all(|c| c.is_ascii_digit()))
        .collect();
    while segs.last().is_some_and(|s| s.chars().all(|c| c == '0')) {
        segs.pop();
    }
    (!segs.is_empty()).then(|| segs.join("."))
}

/// `Gem::Version#bump`: drop any prerelease tail and the last segment
/// (unless it is the only one), then increment what is left.
fn bump(version: &str) -> Option<String> {
    let mut segs: Vec<u64> = version
        .split('.')
        .take_while(|s| s.chars().all(|c| c.is_ascii_digit()))
        .map(|s| s.parse().ok())
        .collect::<Option<_>>()?;
    if segs.len() > 1 {
        segs.pop();
    }
    let last = segs.last_mut()?;
    *last = last.checked_add(1)?;
    Some(
        segs.iter()
            .map(u64::to_string)
            .collect::<Vec<_>>()
            .join("."),
    )
}

fn frozen_string(rest: &str) -> Option<String> {
    let body = rest.strip_prefix('"')?;
    let (value, tail) = body.split_once('"')?;
    matches!(tail, "" | ".freeze").then(|| value.to_string())
}

/// rubygems' own name rule, which version strings also satisfy.
fn is_gem_name(s: &str) -> bool {
    !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use pkg_format::{
        Deps, Drops, License, MultiInstallable, PackageHeader, PayloadRef, RegularFile, Signature,
        SymlinkEntry,
    };
    use tempfile::TempDir;

    const SPECS: &str = "/usr/lib/ruby/gems/4.0.0/specifications";

    const ASCIIDOCTOR: &str = r#"# -*- encoding: utf-8 -*-
# stub: asciidoctor 2.0.26 ruby lib

Gem::Specification.new do |s|
  s.name = "asciidoctor".freeze
  s.version = "2.0.26".freeze

  s.required_rubygems_version = Gem::Requirement.new(">= 0".freeze) if s.respond_to? :required_rubygems_version=
  s.summary = "An implementation of the AsciiDoc text processor".freeze

  s.add_development_dependency(%q<minitest>.freeze, ["~> 5.22.0".freeze])
  s.add_development_dependency(%q<rake>.freeze, ["~> 12.3.0".freeze])
end
"#;

    const IRB: &str = r#"Gem::Specification.new do |s|
  s.name = "irb".freeze
  s.version = "1.16.0".freeze
  s.add_runtime_dependency(%q<reline>.freeze, [">= 0.4.2".freeze])
  s.add_runtime_dependency(%q<rdoc>.freeze, [">= 4.0.0".freeze])
  s.add_runtime_dependency(%q<pp>.freeze, [">= 0.6.0".freeze])
end
"#;

    fn spec(name: &str, version: &str, deps: &[&str]) -> String {
        let mut s = format!("  s.name = \"{name}\".freeze\n  s.version = \"{version}\".freeze\n");
        for d in deps {
            s.push_str(&format!(
                "  s.add_runtime_dependency(%q<{d}>.freeze, [\">= 0\".freeze])\n"
            ));
        }
        s
    }

    fn manifest(subpkg: &str, files: Vec<FileEntry>) -> Manifest {
        Manifest {
            meta: Default::default(),
            package: PackageHeader {
                name: "ruby".into(),
                subpkg: subpkg.into(),
                version: "4.0.9".into(),
                release: 1,
                arch: "x86_64".into(),
            },
            payload: PayloadRef {
                algorithm: "tar.zst".into(),
                sha256: "0".repeat(64),
                size: 0,
            },
            deps: Deps::default(),
            multi_installable: MultiInstallable::default(),
            drops: Drops::default(),
            license: License {
                spdx: "Ruby".into(),
                files: vec![],
            },
            files,
            signature: Signature {
                algorithm: "ed25519".into(),
                public_key: "0".repeat(64),
                value: "0".repeat(128),
            },
        }
    }

    fn regular(path: &str) -> FileEntry {
        FileEntry::Regular(RegularFile {
            path: path.to_string(),
            ..Default::default()
        })
    }

    fn write(root: &Path, path: &str, body: &str) -> FileEntry {
        let p = root.join(path.trim_start_matches('/'));
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, body).unwrap();
        regular(path)
    }

    fn provides(m: &Manifest) -> Vec<(String, Option<String>)> {
        m.deps
            .provides
            .iter()
            .map(|(c, a)| (c.to_string(), a.abi.clone()))
            .collect()
    }

    fn requires(m: &Manifest) -> Vec<(String, String)> {
        m.deps
            .requires
            .iter()
            .map(|(c, v)| (c.to_string(), v.clone()))
            .collect()
    }

    #[test]
    fn spec_path_is_anchored_at_the_gem_home() {
        assert!(is_spec_path(
            "/usr/lib/ruby/gems/4.0.0/specifications/asciidoctor-2.0.26.gemspec"
        ));
        assert!(is_spec_path(
            "/usr/lib64/ruby/gems/4.0.0/specifications/default/json-2.9.1.gemspec"
        ));
        for p in [
            "/usr/lib/debug/usr/lib/ruby/gems/4.0.0/specifications/x-1.gemspec",
            "/usr/lib/ruby/gems/4.0.0/specifications/x-1.rb",
            "/usr/lib/ruby/gems/4.0.0/specifications/.gemspec",
            "/usr/lib/ruby/gems/4.0.0/specifications/other/x-1.gemspec",
            "/usr/lib/ruby/gems/4.0.0/gems/x-1/x.gemspec",
            "/usr/share/ruby/gems/4.0.0/specifications/x-1.gemspec",
            "/usr/lib/ruby/gems/specifications/x-1.gemspec",
        ] {
            assert!(!is_spec_path(p), "{p}");
        }
    }

    #[test]
    fn parses_the_generated_spec() {
        assert_eq!(
            parse_spec(ASCIIDOCTOR),
            Some(GemSpec {
                name: "asciidoctor".into(),
                version: "2.0.26".into(),
                runtime_deps: BTreeMap::new(),
            })
        );
        let irb = parse_spec(IRB).unwrap();
        assert_eq!(
            irb.runtime_deps
                .iter()
                .map(|(d, c)| (d.as_str(), c.as_str()))
                .collect::<Vec<_>>(),
            [
                ("pp", ">=0.6"),
                ("rdoc", ">=4"),
                ("reline", ">=0.4.2")
            ]
        );
    }

    #[test]
    fn bare_add_dependency_is_not_an_edge() {
        let old =
            "  s.name = \"old\"\n  s.version = \"1.0\"\n  s.add_dependency(%q<rake>, [\">= 0\"])\n";
        let spec = parse_spec(old).unwrap();
        assert_eq!(spec.version, "1.0");
        assert!(spec.runtime_deps.is_empty());
    }

    #[test]
    fn a_spec_without_a_clean_name_or_version_is_skipped() {
        assert_eq!(parse_spec("  s.version = \"1.0\".freeze\n"), None);
        assert_eq!(parse_spec("  s.name = \"x\".freeze\n"), None);
        assert_eq!(
            parse_spec("  s.name = \"a b\".freeze\n  s.version = \"1\".freeze\n"),
            None
        );
        assert_eq!(
            parse_spec("  s.name = name\n  s.version = \"1\".freeze\n"),
            None
        );
        assert_eq!(
            parse_spec("  s.name = \"x\".dup\n  s.version = \"1\".freeze\n"),
            None
        );
        let bad_dep = "  s.name = \"x\"\n  s.version = \"1\"\n  s.add_runtime_dependency(%q<a b>.freeze, [])\n";
        assert!(parse_spec(bad_dep).unwrap().runtime_deps.is_empty());
    }

    #[test]
    fn a_gem_provides_itself_at_its_version() {
        let root = TempDir::new().unwrap();
        let f = write(
            root.path(),
            &format!("{SPECS}/asciidoctor-2.0.26.gemspec"),
            ASCIIDOCTOR,
        );
        let mut ms = vec![
            manifest("data", vec![f]),
            manifest("bin", vec![regular("/usr/bin/asciidoctor")]),
        ];
        apply_gem_autodep(&mut ms, root.path());
        assert_eq!(
            provides(&ms[0]),
            [("gem:asciidoctor".into(), Some("2.0.26".into()))]
        );
        assert!(requires(&ms[0]).is_empty());
        assert!(provides(&ms[1]).is_empty());
    }

    #[test]
    fn runtime_deps_carry_their_requirement() {
        let root = TempDir::new().unwrap();
        let f = write(root.path(), &format!("{SPECS}/irb-1.16.0.gemspec"), IRB);
        let mut ms = vec![manifest("data", vec![f])];
        apply_gem_autodep(&mut ms, root.path());
        assert_eq!(
            requires(&ms[0]),
            [
                ("gem:pp".into(), ">=0.6".into()),
                ("gem:rdoc".into(), ">=4".into()),
                ("gem:reline".into(), ">=0.4.2".into()),
            ]
        );
    }

    #[test]
    fn a_require_only_a_sibling_satisfies_is_kept() {
        let root = TempDir::new().unwrap();
        let open_uri = write(
            root.path(),
            &format!("{SPECS}/default/open-uri-0.5.0.gemspec"),
            &spec("open-uri", "0.5.0", &["uri", "stringio"]),
        );
        let uri = write(
            root.path(),
            &format!("{SPECS}/default/uri-1.0.3.gemspec"),
            &spec("uri", "1.0.3", &[]),
        );
        let mut ms = vec![manifest("data", vec![open_uri]), manifest("lib", vec![uri])];
        apply_gem_autodep(&mut ms, root.path());
        assert_eq!(
            requires(&ms[0]),
            [
                ("gem:stringio".into(), String::new()),
                ("gem:uri".into(), String::new())
            ]
        );
        assert_eq!(provides(&ms[1]), [("gem:uri".into(), Some("1.0.3".into()))]);
    }

    #[test]
    fn a_require_the_same_subpackage_satisfies_is_dropped() {
        let root = TempDir::new().unwrap();
        let open_uri = write(
            root.path(),
            &format!("{SPECS}/default/open-uri-0.5.0.gemspec"),
            &spec("open-uri", "0.5.0", &["uri", "stringio"]),
        );
        let uri = write(
            root.path(),
            &format!("{SPECS}/default/uri-1.0.3.gemspec"),
            &spec("uri", "1.0.3", &[]),
        );
        let mut ms = vec![manifest("lib", vec![open_uri, uri])];
        apply_gem_autodep(&mut ms, root.path());
        assert_eq!(requires(&ms[0]), [("gem:stringio".into(), String::new())]);
    }

    #[test]
    fn a_default_and_a_bundled_copy_provide_the_newest_in_either_order() {
        let root = TempDir::new().unwrap();
        let old = write(
            root.path(),
            &format!("{SPECS}/default/json-2.9.1.gemspec"),
            &spec("json", "2.9.1", &["old-only"]),
        );
        let new = write(
            root.path(),
            &format!("{SPECS}/json-2.15.2.gemspec"),
            &spec("json", "2.15.2", &["new-only"]),
        );
        for files in [vec![old.clone(), new.clone()], vec![new, old]] {
            let mut ms = vec![manifest("data", files)];
            apply_gem_autodep(&mut ms, root.path());
            assert_eq!(provides(&ms[0]), [("gem:json".into(), Some("2.15.2".into()))]);
            assert_eq!(requires(&ms[0]), [("gem:new-only".into(), String::new())]);
        }
    }

    #[test]
    fn gem_versions_compare_like_rubygems() {
        use Ordering::*;
        for (a, b, want) in [
            ("2.15.2", "2.9.1", Greater),
            ("1.2", "1.2.0", Equal),
            ("1.02", "1.2", Equal),
            ("1.0.a", "1.0", Less),
            ("1.0.beta", "1.0.alpha", Greater),
            ("1.0.1", "1.0.a", Greater),
            ("1.0b1", "1.0.b.1", Equal),
            ("10", "9", Greater),
        ] {
            assert_eq!(gem_version_cmp(a, b), want, "{a} vs {b}");
            assert_eq!(gem_version_cmp(b, a), want.reverse(), "{b} vs {a}");
        }
    }

    #[test]
    fn unreadable_symlinked_or_oversized_specs_provide_nothing() {
        let root = TempDir::new().unwrap();
        let missing = regular(&format!("{SPECS}/gone-1.gemspec"));
        let link = FileEntry::Symlink(SymlinkEntry {
            path: format!("{SPECS}/link-1.gemspec"),
            target: "irb-1.16.0.gemspec".into(),
            ..Default::default()
        });
        write(root.path(), &format!("{SPECS}/irb-1.16.0.gemspec"), IRB);
        let big = write(
            root.path(),
            &format!("{SPECS}/big-1.gemspec"),
            &format!(
                "{}{}",
                spec("big", "1", &[]),
                " ".repeat(GEM_SPEC_MAX_BYTES as usize)
            ),
        );
        let mut ms = vec![manifest("data", vec![missing, link, big])];
        apply_gem_autodep(&mut ms, root.path());
        assert!(provides(&ms[0]).is_empty());
        assert!(requires(&ms[0]).is_empty());
    }

    #[test]
    fn an_explicit_requirement_keeps_its_constraint() {
        let root = TempDir::new().unwrap();
        let f = write(root.path(), &format!("{SPECS}/irb-1.16.0.gemspec"), IRB);
        let mut m = manifest("data", vec![f]);
        m.deps.requires.insert(gem("rdoc"), ">= 6".into());
        let mut ms = vec![m];
        apply_gem_autodep(&mut ms, root.path());
        assert!(requires(&ms[0]).contains(&("gem:rdoc".into(), ">= 6".into())));
    }

    #[test]
    fn requirements_translate_to_pkg_constraints() {
        let c = |reqs: &str| constraint(&format!(".freeze, [{reqs}])"));
        assert_eq!(c(r#"">= 0".freeze"#), "");
        assert_eq!(c(r#"">= 0.0".freeze"#), "");
        assert_eq!(c(r#""~> 2.0".freeze"#), ">=2, <3");
        assert_eq!(c(r#""~> 2.0.1".freeze"#), ">=2.0.1, <2.1");
        assert_eq!(c(r#""~> 2".freeze"#), ">=2, <3");
        assert_eq!(c(r#""~> 0.1".freeze"#), ">=0.1, <1");
        assert_eq!(c(r#""~> 0.0".freeze"#), "<1");
        assert_eq!(c(r#""~> 1.0.0.beta".freeze"#), ">=1, <1.1");
        assert_eq!(c(r#"">= 3.4.4".freeze"#), ">=3.4.4");
        assert_eq!(c(r#"">= 2.7.0".freeze, "< 4.0.0".freeze"#), ">=2.7");
        assert_eq!(c(r#""= 1.2".freeze"#), ">=1.2");
        assert_eq!(c(r#""1.2".freeze"#), ">=1.2");
        assert_eq!(c(r#""!= 1.5".freeze"#), "");
        assert_eq!(c(r#""> 1".freeze, "<= 2".freeze"#), ">=1");
    }

    #[test]
    fn an_inexpressible_requirement_drops_the_list_to_any_version() {
        let c = |reqs: &str| constraint(&format!(".freeze, [{reqs}])"));
        assert_eq!(c(r#"">= 1".freeze, "~> x".freeze"#), "");
        assert_eq!(c(r#""=~ 1".freeze"#), "");
        assert_eq!(c(r#""~> a".freeze"#), "");
        assert_eq!(c(r#"requirement"#), "");
        assert_eq!(constraint(".freeze)"), "");
        assert_eq!(c(r#""~> 18446744073709551615".freeze"#), "");
        assert_eq!(c(r#""~> 1.18446744073709551615.0".freeze"#), "");
    }

    #[test]
    fn every_translated_constraint_parses_and_matches_like_rubygems() {
        let cases = [
            ("~> 2.0", "2.5.2", true),
            ("~> 2.0", "3.0", false),
            ("~> 2.0", "1.9", false),
            ("~> 2.0.1", "2.0.9", true),
            ("~> 2.0.1", "2.1.0", false),
            ("~> 2", "2.99", true),
            ("~> 2", "3.0", false),
            (">= 3.4.4", "3.4.4", true),
            (">= 3.4.4", "3.4.10", true),
            (">= 3.4.4", "3.4.3", false),
            ("= 1.2", "1.2", true),
            ("= 1.2", "1.2.0", true),
            ("1.2", "1.2.0", true),
            ("<= 2", "2.0", true),
            ("< 4.0.0", "4.0.0.pre", true),
            (">= 1.2.0", "1.2", true),
            ("> 1.0.beta", "1.0", true),
            ("~> 2.0", "2", true),
            ("~> 1.0.0.beta", "1.0.0", true),
        ];
        for (req, version, want) in cases {
            let pkg = constraint(&format!(".freeze, [\"{req}\".freeze])"));
            let parsed = pkg_resolve::VersionConstraint::parse(&pkg).unwrap();
            assert_eq!(parsed.matches(version), want, "{req} vs {version} -> {pkg}");
        }
    }

    mod props {
        use super::super::*;
        use proptest::prelude::*;

        /// rubygems' own `Gem::Requirement` check for one requirement.
        fn gem_satisfies(op: &str, req: &str, v: &str) -> bool {
            let ord = gem_version_cmp(v, req);
            match op {
                "=" => ord.is_eq(),
                "!=" => ord.is_ne(),
                ">" => ord.is_gt(),
                "<" => ord.is_lt(),
                ">=" => ord.is_ge(),
                "<=" => ord.is_le(),
                _ => {
                    let release = v.split('.').take_while(|s| s.bytes().all(|c| c.is_ascii_digit()));
                    let release = release.collect::<Vec<_>>().join(".");
                    ord.is_ge()
                        && bump(req).is_some_and(|b| gem_version_cmp(&release, &b).is_lt())
                }
            }
        }

        fn version() -> impl Strategy<Value = String> {
            (
                proptest::collection::vec(0u8..12, 1..5),
                proptest::option::of(prop_oneof!["a", "pre", "beta", "rc"]),
            )
                .prop_map(|(segs, tail)| {
                    let mut v: Vec<String> = segs.iter().map(u8::to_string).collect();
                    v.extend(tail);
                    v.join(".")
                })
        }

        proptest! {
            #[test]
            fn parsers_never_panic_on_arbitrary_text(text in ".{0,300}", req in ".{0,40}") {
                let _ = parse_spec(&text);
                let pkg = constraint(&text);
                prop_assert!(pkg_resolve::VersionConstraint::parse(&pkg).is_ok(), "{pkg}");
                let _ = requirement(&req);
                let _ = bump(&req);
            }

            #[test]
            fn a_translated_requirement_is_never_stricter_than_rubygems(
                op in prop_oneof!["=", "!=", ">", "<", ">=", "<=", "~>"],
                req in version(),
                other in version(),
                near in 0u8..5,
            ) {
                // Mostly a near variant of req: the pairs where rpmvercmp and
                // rubygems disagree differ only by a zero or a tail.
                let provider = match near {
                    0 => other,
                    1 => format!("{req}.0"),
                    2 => format!("{req}.pre"),
                    3 => req.trim_end_matches(|c: char| c.is_ascii_alphabetic() || c == '.').to_string(),
                    _ => req.trim_end_matches(".0").to_string(),
                };
                let pkg = constraint(&format!(".freeze, [\"{op} {req}\".freeze])"));
                let parsed = pkg_resolve::VersionConstraint::parse(&pkg).unwrap();
                if gem_satisfies(&op, &req, &provider) {
                    prop_assert!(parsed.matches(&provider), "{op} {req} vs {provider} -> {pkg}");
                }
            }
        }
    }
}
