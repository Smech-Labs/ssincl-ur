//! Who ships a soname inside one closure store.
//!
//! The soname-abi promotion gate refuses a candidate that links a library
//! interface no repo in its promotion path offers yet, and the refusal
//! names the soname. The operator's next question is always the same one:
//! is the package that ships it already sitting in this closure, waiting
//! for review? Accepting that one first clears the gate, because a staged
//! batch flushes together.
//!
//! The journal cannot answer it -- the relationship lives in the
//! candidates' `pkg-meta`, not in any table -- and guessing a recipe name
//! out of the soname answers it for 1 candidate in 48 on a live KDE/GNOME
//! closure (`libKF6ConfigCore.so.6` is shipped by `kconfig`). So: walk the
//! store and read it.
//!
//! Deliberately no ABI token and no newest-N-V-R selection, both of which
//! the gate already did with designer's own pointer-aware implementation.
//! All this adds is the provider's *identity*, and no N-V-R choice can
//! change that -- every release of `kconfig` is still `kconfig`. Answering
//! "is the floor met" here would mean re-deriving a gate verdict from a
//! second, worse copy of the gate, which is the one thing the review
//! surface must never do.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

/// soname -> the recipes in one closure whose candidate build declares a
/// provide for it. More than one is unusual but real (a library split
/// across two recipes mid-migration), and listing both beats picking.
pub type SonameProviders = BTreeMap<String, Vec<String>>;

/// The `pkg-meta` capability namespace a soname provide lives in.
const SONAME_NS: &str = "soname";

/// Cheap pre-filter for [`declares_soname_provide`]. Matches the section
/// header the canonical writer emits (`[deps.provides.soname]`) and a
/// dotted-key spelling of the same table.
const SONAME_PROVIDE_NEEDLE: &[u8] = b"provides.soname";

/// Every soname provided by a candidate in `closure`'s store.
///
/// A closure with no published build (absent store) yields an empty map,
/// same as it yields a zero footprint: nothing to say, not an error.
pub fn closure_soname_providers(closures_root: &Path, closure: &str) -> SonameProviders {
    let pkgs = closures_root.join(closure).join("store").join("pkgs");
    let mut out = SonameProviders::new();
    if !pkgs.is_dir() {
        return out;
    }
    for path in repo_layout::pkg_meta_paths(&pkgs).filter_map(Result::ok) {
        let Ok(bytes) = std::fs::read(&path) else {
            continue;
        };
        if !declares_soname_provide(&bytes) {
            continue;
        }
        let Ok(m) = pkg_format::parse(&bytes) else {
            continue;
        };
        if m.package.name.is_empty() {
            continue;
        }
        for cap in m.deps.provides.keys() {
            if cap.namespace.as_str() != SONAME_NS {
                continue;
            }
            let who = out.entry(cap.name.clone()).or_default();
            if !who.contains(&m.package.name) {
                who.push(m.package.name.clone());
            }
        }
    }
    for who in out.values_mut() {
        who.sort();
    }
    out
}

/// Whether a manifest is worth parsing. 87 of the 5786 manifests in a live
/// 514-member closure declare a soname provide, and the TOML parse of the
/// other 5699 costs an order of magnitude more than the substring scan
/// that skips them.
fn declares_soname_provide(bytes: &[u8]) -> bool {
    bytes
        .windows(SONAME_PROVIDE_NEEDLE.len())
        .any(|w| w == SONAME_PROVIDE_NEEDLE)
}

/// Same bargain as the closure footprints next door: the walk is the whole
/// cost, the journal offers no validity key that moves when a member
/// publishes, so entries expire on time instead. A provider that appears
/// mid-review shows up within the TTL.
const PROVIDERS_TTL: Duration = Duration::from_secs(60);

/// Abandoned and reaped closures leave their entry behind. The cap only
/// exists so that cannot grow without bound on a long-lived server.
const PROVIDERS_CACHE_MAX_ENTRIES: usize = 256;

struct ProvidersEntry {
    value: SonameProviders,
    computed_at: Instant,
}

static PROVIDERS_CACHE: LazyLock<Mutex<HashMap<PathBuf, ProvidersEntry>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Memoized [`closure_soname_providers`]. A miss or an aged entry is
/// walked inline: unlike the closures list this is one closure per
/// request, and a stale answer here would name a provider that is no
/// longer there.
pub fn cached_closure_soname_providers(closures_root: &Path, closure: &str) -> SonameProviders {
    let key = closures_root.join(closure);
    if let Ok(cache) = PROVIDERS_CACHE.lock() {
        if let Some(entry) = cache.get(&key) {
            if entry.computed_at.elapsed() < PROVIDERS_TTL {
                return entry.value.clone();
            }
        }
    }
    let value = closure_soname_providers(closures_root, closure);
    if let Ok(mut cache) = PROVIDERS_CACHE.lock() {
        if cache.len() >= PROVIDERS_CACHE_MAX_ENTRIES {
            cache.clear();
        }
        cache.insert(
            key,
            ProvidersEntry { value: value.clone(), computed_at: Instant::now() },
        );
    }
    value
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    /// A canonical manifest with the given soname provides. Parsed from
    /// the skeleton and rendered back through pkg-format's own writer, so
    /// the pre-filter below is asserted against the real on-disk spelling
    /// rather than against a literal this test made up.
    const SKELETON: &[u8] = br#"[package]
name    = "x"
subpkg  = "lib"
version = "1.0"
release = 1
arch    = "x86_64"

[payload]
algorithm = "tar.zst"
sha256    = "0000000000000000000000000000000000000000000000000000000000000000"
size      = 1

[deps.requires]
[deps.provides]
[deps.conflicts]

[multi-installable]
enabled = false

[drops.sysusers]
[drops.tmpfiles]
[drops.preset]

[license]
spdx  = "NOASSERTION"
files = []

[signature]
algorithm  = "ed25519"
public_key = "0000000000000000000000000000000000000000000000000000000000000000"
value      = "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
"#;

    fn meta(name: &str, subpkg: &str, provides: &[(&str, Option<&str>)]) -> Vec<u8> {
        let mut m = pkg_format::parse(SKELETON).expect("skeleton parses");
        m.package.name = name.to_string();
        m.package.subpkg = subpkg.to_string();
        for (soname, abi) in provides {
            m.deps.provides.insert(
                pkg_format::Capability::soname(*soname),
                pkg_format::ProvideAttrs { abi: abi.map(str::to_string) },
            );
        }
        pkg_format::write(&m)
    }

    fn store(root: &Path, closure: &str, name: &str, subpkg: &str, body: &[u8]) -> PathBuf {
        let p = root
            .join(closure)
            .join("store")
            .join("pkgs")
            .join(name)
            .join(subpkg)
            .join("1.0")
            .join("1")
            .join("x86_64")
            .join("pkg-meta");
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, body).unwrap();
        p
    }

    /// The pre-filter is a substring scan against what pkg-format's own
    /// writer emits. If the canonical spelling of the table ever changes,
    /// the scan would silently skip every provider -- so the needle is
    /// asserted against a rendered manifest, not against a literal.
    #[test]
    fn the_prefilter_accepts_what_the_canonical_writer_emits() {
        let body = meta("kconfig", "lib", &[("libKF6ConfigCore.so.6", Some("30.0"))]);
        assert!(
            declares_soname_provide(&body),
            "pre-filter missed a canonically written soname provide: {}",
            String::from_utf8_lossy(&body)
        );
        let none = meta("kconfig", "data", &[]);
        assert!(!declares_soname_provide(&none));
    }

    #[test]
    fn a_soname_maps_to_the_recipe_that_ships_it() {
        let tmp = tempfile::tempdir().unwrap();
        store(
            tmp.path(),
            "c",
            "kconfig",
            "lib",
            &meta(
                "kconfig",
                "lib",
                &[("libKF6ConfigCore.so.6", Some("30.0")), ("libKF6ConfigGui.so.6", Some("30.0"))],
            ),
        );
        store(
            tmp.path(),
            "c",
            "karchive",
            "lib",
            &meta("karchive", "lib", &[("libKF6Archive.so.6", Some("30.0"))]),
        );
        let p = closure_soname_providers(tmp.path(), "c");
        assert_eq!(p.get("libKF6ConfigCore.so.6").map(Vec::as_slice), Some(&["kconfig".to_string()][..]));
        assert_eq!(p.get("libKF6Archive.so.6").map(Vec::as_slice), Some(&["karchive".to_string()][..]));
        assert_eq!(p.len(), 3, "both of kconfig's sonames and karchive's");
    }

    /// The whole point of the endpoint: the name cannot be guessed from
    /// the soname, so the map has to come from the manifest.
    #[test]
    fn the_provider_name_need_not_resemble_the_soname() {
        let tmp = tempfile::tempdir().unwrap();
        store(
            tmp.path(),
            "c",
            "gdk-pixbuf",
            "lib",
            &meta("gdk-pixbuf", "lib", &[("libgdk_pixbuf-2.0.so.0", Some("4400.8"))]),
        );
        let p = closure_soname_providers(tmp.path(), "c");
        assert_eq!(
            p.get("libgdk_pixbuf-2.0.so.0").map(Vec::as_slice),
            Some(&["gdk-pixbuf".to_string()][..])
        );
    }

    /// Two recipes claiming one soname is a real mid-migration shape. The
    /// answer is both names, not an arbitrary winner.
    #[test]
    fn two_recipes_claiming_one_soname_are_both_reported() {
        let tmp = tempfile::tempdir().unwrap();
        store(tmp.path(), "c", "new-lib", "lib", &meta("new-lib", "lib", &[("libfoo.so.1", None)]));
        store(tmp.path(), "c", "old-lib", "lib", &meta("old-lib", "lib", &[("libfoo.so.1", None)]));
        assert_eq!(
            closure_soname_providers(tmp.path(), "c").get("libfoo.so.1").map(Vec::as_slice),
            Some(&["new-lib".to_string(), "old-lib".to_string()][..])
        );
    }

    /// An unparseable manifest is skipped, not fatal: one bad candidate
    /// must not blank the map for every other member.
    #[test]
    fn an_unparseable_manifest_does_not_lose_the_rest() {
        let tmp = tempfile::tempdir().unwrap();
        store(tmp.path(), "c", "broken", "lib", b"provides.soname = not toml {{{");
        store(tmp.path(), "c", "kconfig", "lib", &meta("kconfig", "lib", &[("libk.so.6", None)]));
        let p = closure_soname_providers(tmp.path(), "c");
        assert_eq!(p.get("libk.so.6").map(Vec::as_slice), Some(&["kconfig".to_string()][..]));
        assert_eq!(p.len(), 1);
    }

    #[test]
    fn the_cache_answers_a_repeat_within_the_ttl() {
        let tmp = tempfile::tempdir().unwrap();
        store(tmp.path(), "c", "kconfig", "lib", &meta("kconfig", "lib", &[("libk.so.6", None)]));
        let first = cached_closure_soname_providers(tmp.path(), "c");
        store(tmp.path(), "c", "karchive", "lib", &meta("karchive", "lib", &[("liba.so.6", None)]));
        assert_eq!(cached_closure_soname_providers(tmp.path(), "c"), first);
        assert_eq!(closure_soname_providers(tmp.path(), "c").len(), 2);
    }

    #[test]
    fn two_closures_do_not_share_a_cache_entry() {
        let tmp = tempfile::tempdir().unwrap();
        store(tmp.path(), "one", "kconfig", "lib", &meta("kconfig", "lib", &[("libk.so.6", None)]));
        store(tmp.path(), "two", "karchive", "lib", &meta("karchive", "lib", &[("liba.so.6", None)]));
        let one = cached_closure_soname_providers(tmp.path(), "one");
        let two = cached_closure_soname_providers(tmp.path(), "two");
        assert!(one.contains_key("libk.so.6") && !one.contains_key("liba.so.6"));
        assert!(two.contains_key("liba.so.6") && !two.contains_key("libk.so.6"));
    }

    #[test]
    fn one_closure_name_under_two_roots_does_not_share_a_cache_entry() {
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        store(a.path(), "same", "kconfig", "lib", &meta("kconfig", "lib", &[("libk.so.6", None)]));
        assert!(cached_closure_soname_providers(a.path(), "same").contains_key("libk.so.6"));
        assert!(cached_closure_soname_providers(b.path(), "same").is_empty());
    }

    #[test]
    fn the_prefilter_survives_non_utf8_and_truncated_input() {
        assert!(!declares_soname_provide(&[0xff, 0xfe, 0x00]));
        assert!(!declares_soname_provide(b""));
        assert!(!declares_soname_provide(b"provides.sona"));
        let mut odd = vec![0xffu8, 0xfe];
        odd.extend_from_slice(b"[deps.provides.soname]");
        assert!(declares_soname_provide(&odd));
    }

    #[test]
    fn a_closure_with_no_store_yields_an_empty_map() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(closure_soname_providers(tmp.path(), "never-built").is_empty());
    }
}
