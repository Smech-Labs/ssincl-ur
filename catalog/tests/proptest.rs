//! Property tests over the two string inputs load() interprets itself:
//! tuf_root_path confinement and the image_registry consumes ref.

mod common;

use catalog::Error;
use common::Fixture;
use proptest::prelude::*;

fn arb_trust_path() -> impl Strategy<Value = String> {
    let seg = prop::sample::select(vec![
        "trust",
        "stage-bootstrap.root.json",
        "release.root.json",
        "..",
        ".",
        "",
        "x",
    ]);
    (any::<bool>(), prop::collection::vec(seg, 0..5))
        .prop_map(|(abs, segs)| format!("{}{}", if abs { "/" } else { "" }, segs.join("/")))
}

// Independent of std::path: "." and empty segments collapse, except a leading ".".
fn lexically_confined(p: &str) -> bool {
    if p.starts_with('/') || p == "." || p.starts_with("./") {
        return false;
    }
    let segs: Vec<&str> = p.split('/').filter(|s| !s.is_empty() && *s != ".").collect();
    segs.first() == Some(&"trust") && !segs.contains(&"..")
}

fn normalized(p: &str) -> Vec<&str> {
    p.split('/').filter(|s| !s.is_empty() && *s != ".").collect()
}

fn with_stage_path(path: &str) -> Result<catalog::Catalog, Error> {
    let mut fx = Fixture::build();
    let toml = fx.catalog_toml.replacen(
        "tuf_root_path = \"trust/stage-bootstrap.root.json\"",
        &format!("tuf_root_path = \"{path}\""),
        1,
    );
    fx.replace_catalog(toml);
    catalog::load(fx.root(), &fx.owner_pk, 1)
}

fn with_consumes(consumes: &str) -> Result<catalog::Catalog, Error> {
    let mut fx = Fixture::build();
    let toml = fx.catalog_toml.replacen(
        "consumes = \"release@2026-05-15\"",
        &format!("consumes = \"{consumes}\""),
        1,
    );
    fx.replace_catalog(toml);
    catalog::load(fx.root(), &fx.owner_pk, 1)
}

fn consumes_accepted(c: &str) -> bool {
    let Some((lhs, id)) = c.split_once('@') else {
        return false;
    };
    let repo = lhs.strip_prefix("stage:").unwrap_or(lhs);
    !lhs.is_empty()
        && (repo == "release" || repo == "bootstrap")
        && !id.is_empty()
        && id.bytes().all(|b| b.is_ascii_alphanumeric() || b"-._".contains(&b))
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn trust_root_loads_only_from_a_confined_existing_path(path in arb_trust_path()) {
        let res = with_stage_path(&path);
        if !lexically_confined(&path) {
            prop_assert!(matches!(res, Err(Error::TrustRootOutsideTrustDir(_))), "{path:?}: {res:?}");
        } else {
            let segs = normalized(&path);
            // A trailing "/" or "/." after the file asks for a directory: ENOTDIR.
            let exists = segs.len() == 2
                && (segs[1] == "stage-bootstrap.root.json" || segs[1] == "release.root.json")
                && path.ends_with(segs[1]);
            prop_assert_eq!(res.is_ok(), exists, "{:?}: {:?}", path, res);
        }
    }

    #[test]
    fn consumes_loads_iff_declared_repo_and_valid_snapshot(
        consumes in "(stage:)?(release|bootstrap|phantom|)?[@a-z0-9:./ _-]{0,8}",
    ) {
        let res = with_consumes(&consumes);
        prop_assert_eq!(res.is_ok(), consumes_accepted(&consumes), "{:?}: {:?}", consumes, res);
        if let Err(e) = res {
            prop_assert!(
                matches!(e, Error::DanglingConsumes { .. } | Error::InvalidConsumesSnapshot { .. }),
                "{consumes:?}: {e:?}"
            );
        }
    }
}
