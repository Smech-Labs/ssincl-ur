//! Export/import the curated subset of the watch DB.
//!
//! Watch-by-default means the bulk of the registry is rebuilt by the
//! backfill on every machine -- only the human decisions are durable:
//! manual backend assignments (Anitya remaps, index fallbacks, tracks)
//! and disable decisions. [`export_curation`] dumps exactly those rows
//! to a TOML catalog (the format `make export` carries, compatible with
//! the old overrides catalog); [`import_curation`] re-applies it after a
//! fresh `reconcile`, so curation survives a machine hop -- and so a
//! reconcile-into-empty-DB no longer silently drops the remaps.

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::db::{Db, RowSource, WatchState};
use crate::error::Error;

/// One curated recipe's decision. Mirrors the old overrides catalog
/// keys; `disabled`/`reason` capture the opt-out the DB model added.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CurationEntry {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub github: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub anitya: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub index: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pattern: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub track: Option<String>,
    /// Per-recipe version pack Lua snippet (dotted -> url form).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pack: Option<String>,
    /// Per-recipe version unpack Lua snippet (url form -> dotted).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unpack: Option<String>,
    /// Workspace member a Rust root plans from, when it does not follow
    /// from the recipe name (or the root manifest is a virtual workspace).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rust_member: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub distro: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub disabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

fn is_false(b: &bool) -> bool {
    !*b
}

pub type Catalog = BTreeMap<String, CurationEntry>;

/// Render the curated rows (manual backend assignments + disabled rows)
/// as a TOML catalog. Auto-inferred, never-disabled rows are omitted --
/// the backfill rebuilds them.
pub fn export_curation(db: &Db) -> Result<String, Error> {
    let mut catalog: Catalog = BTreeMap::new();
    for r in db.list()? {
        let manual = r.source == RowSource::Manual;
        let disabled = r.state == WatchState::Disabled;
        if !manual && !disabled {
            continue;
        }
        let mut e = CurationEntry::default();
        if manual {
            match r.backend.as_str() {
                "github" => e.github = r.backend_param.clone(),
                "anitya" => {
                    e.anitya = r.backend_param.clone();
                    // Default distro is implicit; only carry an override.
                    if let Some(d) = &r.backend_extra {
                        if d != "Fedora" {
                            e.distro = Some(d.clone());
                        }
                    }
                }
                "index" => {
                    e.index = r.backend_param.clone();
                    e.pattern = r.backend_extra.clone();
                }
                _ => {}
            }
            e.track = r.track.clone();
            e.pack = r.pack.clone();
            e.unpack = r.unpack.clone();
            e.rust_member = r.rust_member.clone();
        }
        if disabled {
            e.disabled = true;
            e.reason = r.disable_reason.clone();
        }
        catalog.insert(r.name, e);
    }
    toml::to_string(&catalog).map_err(|source| Error::Serialize { source })
}

/// What an import did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ImportReport {
    /// Recipes whose curation was applied.
    pub applied: Vec<String>,
    /// Recipes in the catalog with no row in the DB (not in the
    /// registry) -- skipped, not an error.
    pub skipped: Vec<String>,
}

/// Apply a curation `text` (TOML catalog) onto `db`. Rows must already
/// exist (run after `reconcile`); a catalog entry with no row is
/// skipped. Backend assignment is applied before a disable so a
/// disabled row keeps its backend.
pub fn import_curation(db: &Db, text: &str, path: &Path) -> Result<ImportReport, Error> {
    let catalog: Catalog = toml::from_str(text).map_err(|source| Error::Parse {
        path: path.to_path_buf(),
        source,
    })?;
    for (name, e) in &catalog {
        let bad = |field: &str, m: String| Error::WatchFile {
            path: path.to_path_buf(),
            message: format!("{name} {field}: {m}"),
        };
        for (field, src) in [("pack", &e.pack), ("unpack", &e.unpack)] {
            if let Some(s) = src {
                version_line::validate(s).map_err(|m| bad(field, m))?;
            }
        }
        if let Some(t) = &e.track {
            version_line::Track::parse(t).map_err(|m| bad("track", m))?;
        }
        if let (Some(url), Some(p)) = (&e.index, &e.pattern) {
            crate::index::compile(p, url).map_err(|m| bad("pattern", m.to_string()))?;
        }
    }
    db.transaction(|| apply_catalog(db, catalog))
}

fn apply_catalog(db: &Db, catalog: Catalog) -> Result<ImportReport, Error> {
    let mut report = ImportReport::default();
    for (name, e) in catalog {
        if db.get(&name)?.is_none() {
            report.skipped.push(name);
            continue;
        }
        if let Some(repo) = &e.github {
            db.set_backend(&name, "github", Some(repo), None, e.track.as_deref())?;
        } else if let Some(pkg) = &e.anitya {
            let distro = e.distro.clone().unwrap_or_else(|| "Fedora".into());
            db.set_backend(&name, "anitya", Some(pkg), Some(&distro), e.track.as_deref())?;
        } else if let Some(url) = &e.index {
            db.set_backend(&name, "index", Some(url), e.pattern.as_deref(), e.track.as_deref())?;
        } else if let Some(t) = &e.track {
            db.set_track(&name, t)?;
        }
        if e.pack.is_some() || e.unpack.is_some() {
            db.set_transforms(&name, e.pack.as_deref(), e.unpack.as_deref())?;
        }
        if let Some(m) = &e.rust_member {
            db.set_rust_member(&name, Some(m))?;
        }
        if e.disabled {
            db.disable(&name, e.reason.as_deref().unwrap_or(""))?;
        }
        report.applied.push(name);
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::UpstreamRow;

    fn watched(db: &Db, name: &str) {
        db.insert_if_absent(&UpstreamRow::discovered(
            name,
            format!("/r/{name}"),
            WatchState::Watched,
            "anitya",
            Some(name.into()),
            None,
            "now",
        ))
        .unwrap();
    }

    #[test]
    fn export_carries_only_manual_and_disabled_rows() {
        let db = Db::open_in_memory().unwrap();
        // auto + watched -> omitted (backfill rebuilds it).
        watched(&db, "zlib");
        // manual remap + track.
        watched(&db, "gnupg");
        db.set_backend("gnupg", "anitya", Some("gnupg2"), Some("Fedora"), Some("return v.minor % 2 == 0"))
            .unwrap();
        // manual index + pattern.
        watched(&db, "isl");
        db.set_backend("isl", "index", Some("https://x/"), Some("isl-(.+)\\.tar"), None)
            .unwrap();
        // disabled with a reason.
        db.insert_if_absent(&UpstreamRow::discovered(
            "filesystem",
            "/r/filesystem",
            WatchState::Unwatchable,
            "none",
            None,
            None,
            "now",
        ))
        .unwrap();
        db.disable("filesystem", "synthetic, no upstream").unwrap();

        let text = export_curation(&db).unwrap();
        let cat: Catalog = toml::from_str(&text).unwrap();
        assert!(!cat.contains_key("zlib"), "auto row leaked into export");
        assert_eq!(cat["gnupg"].anitya.as_deref(), Some("gnupg2"));
        assert_eq!(cat["gnupg"].track.as_deref(), Some("return v.minor % 2 == 0"));
        assert!(cat["gnupg"].distro.is_none(), "default distro should be implicit");
        assert_eq!(cat["isl"].index.as_deref(), Some("https://x/"));
        assert_eq!(cat["isl"].pattern.as_deref(), Some("isl-(.+)\\.tar"));
        assert!(cat["filesystem"].disabled);
        assert_eq!(cat["filesystem"].reason.as_deref(), Some("synthetic, no upstream"));
    }

    #[test]
    fn import_reapplies_onto_a_fresh_reconcile_and_round_trips() {
        // A fresh DB where reconcile inferred the wrong (by-name) backends.
        let fresh = Db::open_in_memory().unwrap();
        watched(&fresh, "gnupg"); // inferred anitya "gnupg" (wrong)
        watched(&fresh, "isl");
        watched(&fresh, "filesystem");
        let catalog = "[gnupg]\nanitya = \"gnupg2\"\ntrack = \"return v.minor % 2 == 0\"\n\n\
                       [isl]\nindex = \"https://x/\"\npattern = \"isl-(.+)\\\\.tar\"\n\n\
                       [filesystem]\ndisabled = true\nreason = \"synthetic\"\n\n\
                       [absent]\nanitya = \"nope\"\n";
        let rep = import_curation(&fresh, catalog, Path::new("c.toml")).unwrap();
        assert_eq!(rep.skipped, vec!["absent"]);
        assert_eq!(rep.applied.len(), 3);

        let gnupg = fresh.get("gnupg").unwrap().unwrap();
        assert_eq!(gnupg.backend_param.as_deref(), Some("gnupg2"));
        assert_eq!(gnupg.track.as_deref(), Some("return v.minor % 2 == 0"));
        assert_eq!(gnupg.source, RowSource::Manual);
        let fs = fresh.get("filesystem").unwrap().unwrap();
        assert_eq!(fs.state, WatchState::Disabled);
        assert_eq!(fs.disable_reason.as_deref(), Some("synthetic"));

        // Round-trip: export of the re-curated DB parses back equal.
        let exported = export_curation(&fresh).unwrap();
        let cat: Catalog = toml::from_str(&exported).unwrap();
        assert_eq!(cat["gnupg"].anitya.as_deref(), Some("gnupg2"));
        assert_eq!(cat["isl"].pattern.as_deref(), Some("isl-(.+)\\.tar"));
        assert!(cat["filesystem"].disabled);
    }

    /// The member a Rust root plans from is curation, not something a
    /// reconcile can re-derive: `librsvg-pixbuf-loader` packages
    /// `pixbufloader-svg`, and nothing links those two names. It has to
    /// survive a rebuild the way pack/unpack do.
    #[test]
    fn rust_member_round_trips_through_the_catalog() {
        let db = Db::open_in_memory().unwrap();
        watched(&db, "librsvg-pixbuf-loader");
        db.set_backend(
            "librsvg-pixbuf-loader",
            "index",
            Some("https://download.gnome.org/sources/librsvg/2.58/"),
            None,
            None,
        )
        .unwrap();
        db.set_rust_member("librsvg-pixbuf-loader", Some("gdk-pixbuf-loader"))
            .unwrap();

        let exported = export_curation(&db).unwrap();
        let fresh = Db::open_in_memory().unwrap();
        watched(&fresh, "librsvg-pixbuf-loader");
        import_curation(&fresh, &exported, Path::new("c.toml")).unwrap();
        let row = fresh.get("librsvg-pixbuf-loader").unwrap().unwrap();
        assert_eq!(row.rust_member.as_deref(), Some("gdk-pixbuf-loader"));
    }

    #[test]
    fn pack_unpack_round_trip_through_the_catalog() {
        let db = Db::open_in_memory().unwrap();
        watched(&db, "sqlite");
        db.set_backend("sqlite", "anitya", Some("sqlite"), Some("Fedora"), None)
            .unwrap();
        let pack = "return string.format('%d%02d%02d00', v.major, v.minor, v.patch)";
        db.set_transforms("sqlite", Some(pack), Some("return v.raw"))
            .unwrap();

        let exported = export_curation(&db).unwrap();
        let fresh = Db::open_in_memory().unwrap();
        watched(&fresh, "sqlite");
        import_curation(&fresh, &exported, Path::new("c.toml")).unwrap();
        let row = fresh.get("sqlite").unwrap().unwrap();
        assert_eq!(row.pack.as_deref(), Some(pack));
        assert_eq!(row.unpack.as_deref(), Some("return v.raw"));
        assert_eq!(row.source, RowSource::Manual);
    }

    #[test]
    fn a_lone_pack_or_unpack_still_applies() {
        let db = Db::open_in_memory().unwrap();
        watched(&db, "sqlite");
        watched(&db, "7zip");
        let catalog = "[sqlite]\npack = \"return v.raw\"\n\n[7zip]\nunpack = \"return v.raw\"\n";
        import_curation(&db, catalog, Path::new("c.toml")).unwrap();
        let sqlite = db.get("sqlite").unwrap().unwrap();
        assert_eq!(sqlite.pack.as_deref(), Some("return v.raw"));
        assert_eq!(sqlite.unpack, None);
        let sevenzip = db.get("7zip").unwrap().unwrap();
        assert_eq!(sevenzip.pack, None);
        assert_eq!(sevenzip.unpack.as_deref(), Some("return v.raw"));
    }

    #[test]
    fn an_enabled_row_exports_without_a_disabled_key() {
        let db = Db::open_in_memory().unwrap();
        watched(&db, "gnupg");
        db.set_backend("gnupg", "anitya", Some("gnupg2"), None, None).unwrap();
        let text = export_curation(&db).unwrap();
        assert_eq!(text, "[gnupg]\nanitya = \"gnupg2\"\n");
    }

    #[test]
    fn import_rejects_a_syntactically_broken_pack() {
        let db = Db::open_in_memory().unwrap();
        watched(&db, "sqlite");
        let catalog = "[sqlite]\nanitya = \"sqlite\"\npack = \"return v.major ==\"\n";
        let err = import_curation(&db, catalog, Path::new("c.toml")).unwrap_err();
        assert!(format!("{err}").contains("pack"), "{err}");
    }

    #[test]
    fn import_with_one_bad_entry_applies_nothing() {
        let db = Db::open_in_memory().unwrap();
        watched(&db, "aaa");
        watched(&db, "zzz");
        let before = db.get("aaa").unwrap().unwrap();
        let catalog = "[aaa]\ngithub = \"o/aaa\"\n\n[zzz]\nanitya = \"zzz\"\ntrack = \"return v.major ==\"\n";
        let err = import_curation(&db, catalog, Path::new("c.toml")).unwrap_err();
        assert!(format!("{err}").contains("zzz track"), "{err}");
        assert_eq!(db.get("aaa").unwrap().unwrap(), before);
    }

    #[test]
    fn a_failing_apply_rolls_back_earlier_entries() {
        let db = Db::open_in_memory().unwrap();
        watched(&db, "aaa");
        let before = db.get("aaa").unwrap().unwrap();
        let r: Result<(), Error> = db.transaction(|| {
            db.set_backend("aaa", "github", Some("o/aaa"), None, None)?;
            Err(Error::NoWatches)
        });
        assert!(r.is_err());
        assert_eq!(db.get("aaa").unwrap().unwrap(), before);
    }
}
