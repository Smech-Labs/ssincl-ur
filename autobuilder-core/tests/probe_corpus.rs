//! Shared real-manifest probe corpus: build-system marker files taken from
//! the source tarballs the live farm built, with the farm's probe choice as
//! the expectation. How to add a case: docs/components/autobuilder-probes.md.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use autobuilder_core::{
    BuildEnv, Probe, RunConfig, RustCrateType, UpstreamTree, cache_path, detect,
    detect_applying,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tempfile::{TempDir, tempdir};

const MIN_CASES: usize = 10;

// Too few live packages build with these to reach the minimum; their per-probe tests stay synthetic.
const NO_LIVE_POSITIVES: &[&str] = &["go", "gradle", "maven", "npm", "setuptools", "yarn"];

#[derive(Deserialize)]
struct Index {
    case: Vec<Case>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct Case {
    package: String,
    version: String,
    tree: String,
    source_sha256: String,
    source_url: String,
    live_probe: String,
    #[serde(default)]
    live_applying: Option<Vec<String>>,
    #[serde(default)]
    preferred: Option<String>,
    #[serde(default)]
    disabled: Vec<String>,
    #[serde(default)]
    makefile: Option<String>,
    #[serde(default)]
    crate_type: Option<String>,
    #[serde(default)]
    subdir: Option<String>,
    applying: Option<Vec<String>>,
    winner: Option<String>,
    #[serde(default)]
    pending: Option<String>,
    #[serde(default)]
    note: Option<String>,
}

impl Case {
    fn id(&self) -> String {
        format!("{}-{}", self.package, self.version)
    }
}

fn corpus_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/probe-corpus")
}

fn load_index() -> Vec<Case> {
    let text = fs::read_to_string(corpus_dir().join("index.toml")).expect("read index.toml");
    toml::from_str::<Index>(&text).expect("parse index.toml").case
}

fn probes() -> Vec<Box<dyn Probe>> {
    autobuilder_probes::default_probes()
}

fn copy_tree(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let dest = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &dest);
        } else {
            fs::copy(entry.path(), &dest).unwrap();
        }
    }
}

// Copied out of the workspace so rustcrate's parent walk for a [workspace] root cannot reach ours.
fn materialize(case: &Case) -> TempDir {
    let src = corpus_dir().join(&case.tree);
    assert!(src.is_dir(), "{}: tree {} missing", case.id(), case.tree);
    let tmp = tempdir().unwrap();
    copy_tree(&src, &tmp.path().join("src"));
    tmp
}

fn build_root(tmp: &TempDir, case: &Case) -> PathBuf {
    let root = tmp.path().join("src");
    match &case.subdir {
        Some(sub) => root.join(sub),
        None => root,
    }
}

fn tar_gz(root: &Path, prefix: &str) -> Vec<u8> {
    let mut ar = tar::Builder::new(Vec::new());
    ar.mode(tar::HeaderMode::Deterministic);
    ar.append_dir_all(prefix, root).unwrap();
    let raw = ar.into_inner().unwrap();
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    enc.write_all(&raw).unwrap();
    enc.finish().unwrap()
}

fn recipe_toml(case: &Case, sha: &str) -> String {
    let mut r = format!(
        "[recipe]\nname = \"{}\"\nversion = \"{}\"\nrelease = 1\nlicense_hint = \"MIT\"\n\n\
         [[source]]\nname = \"main\"\nurl = \"https://example.invalid/{}.tar.gz\"\nsha256 = \"{sha}\"\n\n",
        case.package, case.version, case.tree
    );
    if case.preferred.is_some() || !case.disabled.is_empty() {
        r.push_str("[probes]\n");
        if let Some(p) = &case.preferred {
            r.push_str(&format!("preferred = \"{p}\"\n"));
        }
        if !case.disabled.is_empty() {
            let list: Vec<String> = case.disabled.iter().map(|d| format!("\"{d}\"")).collect();
            r.push_str(&format!("disabled = [{}]\n", list.join(", ")));
        }
        r.push('\n');
    }
    if case.makefile.is_some() || case.subdir.is_some() {
        r.push_str("[build]\n");
        if let Some(m) = &case.makefile {
            r.push_str(&format!("makefile = \"{m}\"\n"));
        }
        if let Some(s) = &case.subdir {
            r.push_str(&format!("subdir = \"{s}\"\n"));
        }
        r.push('\n');
    }
    if let Some(ct) = &case.crate_type {
        r.push_str(&format!("[rust]\ncrate_type = \"{ct}\"\n"));
    }
    r
}

// The real pipeline selection path: overrides, filters and policy order, no build.
fn select(case: &Case, tmp: &TempDir) -> Result<Option<String>, String> {
    let work = tempdir().unwrap();
    let archive = tar_gz(&tmp.path().join("src"), &case.tree);
    let sha = format!("{:x}", Sha256::digest(&archive));
    let cache_root = work.path().join("cache");
    let cached = cache_path(&cache_root, &sha).unwrap();
    fs::create_dir_all(cached.parent().unwrap()).unwrap();
    fs::write(&cached, &archive).unwrap();
    let recipe_root = work.path().join("recipe");
    fs::create_dir_all(&recipe_root).unwrap();
    fs::write(recipe_root.join("recipe.toml"), recipe_toml(case, &sha)).unwrap();
    let tree = UpstreamTree::load(&recipe_root).map_err(|e| format!("recipe: {e}"))?;
    let config = RunConfig {
        work_root: work.path().join("work"),
        cache_root,
        scratch_base: None,
        sysroot: None,
        identity_hint: None,
        closure_manifests: Vec::new(),
        seccomp: autobuilder_core::SeccompDenyAction::Fatal,
        strip: autobuilder_core::StripPolicy::Off,
        license_reference_dir: None,
        cve_journal_path: None,
        debugsrc: None,
    };
    let names = detect(&tree, &probes(), &config).map_err(|e| format!("detect: {e}"))?;
    Ok(names.into_iter().next())
}

fn crate_type(case: &Case) -> Option<RustCrateType> {
    match case.crate_type.as_deref()? {
        "lib" => Some(RustCrateType::Lib),
        "bin" => Some(RustCrateType::Bin),
        "cdylib" => Some(RustCrateType::Cdylib),
        other => panic!("{}: unknown crate_type {other}", case.id()),
    }
}

fn plan_debug(probe: &dyn Probe, root: &Path, case: &Case) -> (usize, String) {
    let env = BuildEnv {
        source_date_epoch: 1,
        pkg_name: case.package.clone(),
        pkg_version: case.version.clone(),
        pkg_release: "1".into(),
        arch: "x86_64".into(),
        staging: PathBuf::from("/staging"),
        libdir: "lib".into(),
        host_source_tree: Some(root.to_path_buf()),
        rust_crate_type: crate_type(case),
        ..Default::default()
    };
    let plan = probe.build_plan(Path::new("/build/src"), &env);
    (plan.phases.len(), format!("{plan:?}"))
}

struct Observed {
    applying: BTreeSet<String>,
    winner: String,
}

fn observe(case: &Case) -> Observed {
    let tmp = materialize(case);
    let root = build_root(&tmp, case);
    let probes = probes();
    let applying = detect_applying(&probes, &root)
        .unwrap()
        .iter()
        .map(|p| p.name().to_string())
        .collect();
    let winner = match select(case, &tmp) {
        Ok(Some(w)) => w,
        Ok(None) => "none".to_string(),
        Err(e) => format!("error: {e}"),
    };
    if let Some(p) = probes.iter().find(|p| p.name() == winner) {
        let (phases, first) = plan_debug(p.as_ref(), &root, case);
        let (_, second) = plan_debug(p.as_ref(), &root, case);
        assert!(phases > 0, "{}: {winner} plan has no phases", case.id());
        assert_eq!(first, second, "{}: {winner} plan is not deterministic", case.id());
    }
    Observed { applying, winner }
}

fn check(case: &Case) -> Option<String> {
    let seen = observe(case);
    let got_applying = seen.applying.iter().cloned().collect::<Vec<_>>();
    let (Some(applying), Some(winner)) = (&case.applying, &case.winner) else {
        return Some(format!(
            "{}: no expectation; observed applying = {got_applying:?}, winner = \"{}\"",
            case.id(),
            seen.winner
        ));
    };
    let want: BTreeSet<String> = applying.iter().cloned().collect();
    if want != seen.applying || *winner != seen.winner {
        return Some(format!(
            "{}: expected applying {applying:?} winner \"{winner}\", observed {got_applying:?} winner \"{}\"",
            case.id(),
            seen.winner
        ));
    }
    None
}

fn run_cases(filter: impl Fn(&Case) -> bool) {
    let cases = load_index();
    let failures: Vec<String> = cases.iter().filter(|c| filter(c)).filter_map(check).collect();
    assert!(failures.is_empty(), "{} case(s) failed:\n{}", failures.len(), failures.join("\n"));
}

#[test]
fn corpus_matches_expected_selection() {
    run_cases(|c| c.pending.is_none());
}

#[test]
#[ignore = "pending make change: GNUmakefile/makefile/Makefile order"]
fn corpus_pending_make() {
    run_cases(|c| c.pending.as_deref() == Some("make"));
}

#[test]
#[ignore = "pending pep517 change: decline a tool-only pyproject.toml"]
fn corpus_pending_pep517() {
    run_cases(|c| c.pending.as_deref() == Some("pep517"));
}

#[test]
fn every_case_tree_exists_and_is_indexed_once() {
    let cases = load_index();
    let mut used = BTreeSet::new();
    let mut ids = BTreeSet::new();
    for c in &cases {
        assert!(corpus_dir().join(&c.tree).is_dir(), "{}: missing tree {}", c.id(), c.tree);
        assert!(ids.insert(c.id()), "{}: duplicate case", c.id());
        assert_eq!(c.source_sha256.len(), 64, "{}: source_sha256", c.id());
        used.insert(c.tree.clone());
    }
    for entry in fs::read_dir(corpus_dir()).unwrap() {
        let entry = entry.unwrap();
        if entry.file_type().unwrap().is_dir() {
            let name = entry.file_name().to_string_lossy().into_owned();
            assert!(used.contains(&name), "tree {name} has no case");
        }
    }
}

#[test]
fn every_case_agrees_with_the_live_farm_or_says_why() {
    for c in load_index() {
        let Some(winner) = &c.winner else { continue };
        if let (Some(live), Some(applying), None) = (&c.live_applying, &c.applying, &c.pending) {
            let mut want: BTreeSet<&str> = applying
                .iter()
                .map(String::as_str)
                .filter(|p| !c.disabled.iter().any(|d| d == p))
                .filter(|p| !(*p == "cargo" && c.crate_type.as_deref() == Some("lib")))
                .collect();
            if c.makefile.is_some() {
                want.insert("make");
            }
            let live: BTreeSet<&str> = live.iter().map(String::as_str).collect();
            assert_eq!(want, live, "{}: applying set differs from the farm log", c.id());
        }
        if *winner != c.live_probe {
            assert!(
                c.pending.is_some() || c.note.is_some(),
                "{}: winner {winner} differs from live {} without a note",
                c.id(),
                c.live_probe
            );
        }
    }
}

#[test]
fn corpus_has_ten_positives_and_negatives_per_probe() {
    let cases = load_index();
    let mut pos: BTreeMap<String, usize> = BTreeMap::new();
    let mut neg: BTreeMap<String, usize> = BTreeMap::new();
    for p in probes() {
        pos.insert(p.name().to_string(), 0);
        neg.insert(p.name().to_string(), 0);
    }
    for c in cases.iter().filter(|c| c.pending.is_none()) {
        let applying = c.applying.as_ref().expect("settled case has applying");
        for (name, n) in pos.iter_mut() {
            if applying.contains(name) {
                *n += 1;
            } else {
                *neg.get_mut(name).unwrap() += 1;
            }
        }
    }
    for (name, n) in &pos {
        if !NO_LIVE_POSITIVES.contains(&name.as_str()) {
            assert!(*n >= MIN_CASES, "{name}: {n} positives, want >= {MIN_CASES}");
        }
        assert!(neg[name] >= MIN_CASES, "{name}: {} negatives, want >= {MIN_CASES}", neg[name]);
    }
}

