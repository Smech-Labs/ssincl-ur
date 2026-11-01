//! Post-build autodep for the `gem` namespace. See docs/design/autobuilder.md,
//! generator 3 ("Ruby gems").
//!
//! rubygems writes every installed gem's spec into
//! `/usr/<libdir>/ruby/gems/<V>/specifications/` (ruby's own default gems one
//! level down, in `default/`). Each spec provides `gem:<name>`, its version
//! carried as the provide's `abi`, and each runtime dependency it declares
//! becomes an unconstrained `gem:<dep>` require on the same subpackage.

use std::collections::BTreeSet;
use std::path::Path;

use pkg_format::{Capability, FileEntry, Manifest, Namespace, ProvideAttrs};

const GEM_SPEC_MAX_BYTES: u64 = 1024 * 1024;

#[derive(Debug, PartialEq, Eq)]
struct GemSpec {
    name: String,
    version: String,
    runtime_deps: BTreeSet<String>,
}

/// Stamp `gem:` provides and requires onto the emitted manifests. A require
/// any subpackage of this package provides is dropped: ruby's open-uri spec
/// requires uri, which ruby ships itself.
pub fn apply_gem_autodep(manifests: &mut [Manifest], staging_root: &Path) {
    let specs: Vec<Vec<GemSpec>> = manifests
        .iter()
        .map(|m| shipped_specs(&m.files, staging_root))
        .collect();
    let package_gems: BTreeSet<&str> = specs.iter().flatten().map(|s| s.name.as_str()).collect();
    for (m, specs) in manifests.iter_mut().zip(&specs) {
        for spec in specs {
            m.deps.provides.insert(
                gem(&spec.name),
                ProvideAttrs {
                    abi: Some(spec.version.clone()),
                },
            );
            for dep in &spec.runtime_deps {
                if !package_gems.contains(dep.as_str()) {
                    m.deps.requires.entry(gem(dep)).or_default();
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

fn shipped_specs(files: &[FileEntry], staging_root: &Path) -> Vec<GemSpec> {
    files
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
        })
        .collect()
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
    let mut runtime_deps = BTreeSet::new();
    for line in text.lines().map(str::trim) {
        if let Some(rest) = line.strip_prefix("s.name = ") {
            name = name.or(frozen_string(rest));
        } else if let Some(rest) = line.strip_prefix("s.version = ") {
            version = version.or(frozen_string(rest));
        } else if let Some(rest) = line.strip_prefix("s.add_runtime_dependency(%q<") {
            if let Some(dep) = rest
                .split_once('>')
                .map(|(d, _)| d)
                .filter(|d| is_gem_name(d))
            {
                runtime_deps.insert(dep.to_string());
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
                runtime_deps: BTreeSet::new(),
            })
        );
        let irb = parse_spec(IRB).unwrap();
        assert_eq!(
            irb.runtime_deps
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            ["pp", "rdoc", "reline"]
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
    fn runtime_deps_are_unconstrained_requires() {
        let root = TempDir::new().unwrap();
        let f = write(root.path(), &format!("{SPECS}/irb-1.16.0.gemspec"), IRB);
        let mut ms = vec![manifest("data", vec![f])];
        apply_gem_autodep(&mut ms, root.path());
        assert_eq!(
            requires(&ms[0]),
            [
                ("gem:pp".into(), String::new()),
                ("gem:rdoc".into(), String::new()),
                ("gem:reline".into(), String::new()),
            ]
        );
    }

    #[test]
    fn a_require_the_package_satisfies_is_dropped_across_subpackages() {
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
        assert_eq!(requires(&ms[0]), [("gem:stringio".into(), String::new())]);
        assert_eq!(provides(&ms[1]), [("gem:uri".into(), Some("1.0.3".into()))]);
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
}
