//! Stub recipe writer.
//!
//! Designer doesn't have a real recipe generator yet, but the
//! `add-seed --from-url` flow needs *some* recipe on disk so the
//! runner can dispatch the seed immediately. The "stub" is the
//! minimum the autobuilder will accept: a recipe.toml with name +
//! version + release, a sources.toml pointing at the operator's
//! URL with the verified sha256 + size, and an empty patches/series.
//!
//! The autobuilder probes auto-detect the build system (autotools /
//! cmake / meson / cargo / ...) so a stub like this is usable for
//! any project with a standard layout. Projects that need
//! overrides.toml, build_deps, or patches fail their first attempt
//! and the operator iterates from a real candidate dir.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use ulid::Ulid;

use crate::error::Error;
use crate::layout::DataDirs;

/// Inputs for a stub recipe. All fields come from designer's
/// `add-seed --from-url` flow: name + version + release from CLI
/// args (or filename inference); url + sha256 + size from pkg-fetch.
#[derive(Debug, Clone)]
pub struct StubRecipe<'a> {
    pub name: &'a str,
    pub version: &'a str,
    pub release: u32,
    pub url: &'a str,
    pub sha256: &'a str,
    pub size: u64,
    /// Optional one-line description. Empty if the operator didn't
    /// provide one.
    pub description: &'a str,
    /// Required SPDX license expression. Operators must supply a
    /// real value -- the scaffolder refuses an empty string. No
    /// placeholder ("UNKNOWN", "TBD") is written; that just
    /// pushes the problem downstream. autobuilder-license still
    /// re-scans on every build and may propose a refinement; this
    /// hint is the authoritative starting point.
    pub license_hint: &'a str,
}

/// Verification policy for [`fetch_and_write_stub`]: matches the
/// `--verify` flag on `designer add-seed --from-url` and the
/// equivalent `verify` field on `seed_attach_upstream`. When the
/// caller supplied an explicit sha256, that always takes
/// precedence and this enum is ignored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyMode<'a> {
    /// Probe `.sha256` and sibling `SHA256SUMS`. Sha256-only --
    /// GPG verification is per-recipe and always explicit via
    /// the `Gpg` variant.
    Auto,
    /// Operator opted out; the fetched bytes' hash is recorded
    /// but no comparison is made.
    None,
    /// Detached PGP signature verification. The pubkey travels
    /// with the recipe (it lands at
    /// `<candidate_dir>/upstream-key.asc`) so re-verification at
    /// any later point is self-contained. `sig_url` defaults to
    /// `<url>.sig` when `None`.
    Gpg {
        /// ASCII-armored public key as a string. Designer stages
        /// it to a tempfile for the pkg-fetch call, then copies
        /// it into the candidate directory on success.
        pubkey_armored: &'a str,
        sig_url: Option<&'a str>,
    },
}

/// Parameters for [`fetch_and_write_stub`]. Bundled into a struct
/// so the binary's `add-seed --from-url` and the MCP tool
/// `seed_attach_upstream` can share the helper without growing a
/// long argument list at the call site.
#[derive(Debug, Clone)]
pub struct FetchSpec<'a> {
    pub name: &'a str,
    pub url: &'a str,
    /// Operator-supplied sha256 hex. When `Some`, takes
    /// precedence over `verify`.
    pub sha256: Option<&'a str>,
    pub verify: VerifyMode<'a>,
    /// Override the version inferred from the URL. `None` falls
    /// back to [`parse_name_version_from_url`].
    pub version: Option<&'a str>,
    /// Free-form one-liner. Empty string when absent.
    pub description: &'a str,
    /// SPDX license expression. Required: empty or
    /// whitespace-only is rejected up front so the stub on disk
    /// is never license-less.
    pub license_hint: &'a str,
}

/// Result of [`fetch_and_write_stub`]: the absolute candidate
/// directory path (write to `targets.recipe_path`), the verified
/// sha256, and the verified size in bytes.
#[derive(Debug, Clone)]
pub struct FetchAndWriteOutcome {
    pub candidate_dir: PathBuf,
    pub sha256: String,
    pub size: u64,
}

/// Fetch + verify a tarball via pkg-fetch, then write a stub
/// recipe under `<dirs.candidates>/<name>/<ulid>/`. The tarball
/// itself lives temporarily under `<dirs.work>/<ulid>.bin` and is
/// removed once the sha256 + size have been recorded (designer
/// doesn't need the bytes on disk after that point; the build
/// runner re-fetches via the recipe's sources.toml).
///
/// Shared between `designer add-seed --from-url` and the
/// `seed_attach_upstream` MCP tool.
pub fn fetch_and_write_stub(
    dirs: &DataDirs,
    spec: &FetchSpec<'_>,
) -> Result<FetchAndWriteOutcome, Error> {
    if spec.license_hint.trim().is_empty() {
        return Err(Error::ConfigInvalid {
            field: "license_hint",
            reason: "an SPDX license expression is required; \
                     the scaffolder refuses to write a recipe with \
                     no license (no 'UNKNOWN' placeholder either -- \
                     supply a real value)"
                .to_string(),
        });
    }
    std::fs::create_dir_all(&dirs.work)?;

    // Per-recipe trust path: the pubkey is supplied inline by the
    // caller (the MCP agent looked it up from a keyserver / project
    // release page). Stage it to a tempfile so pkg-fetch's
    // path-based GpgSig API has a key to read; after a successful
    // verify we'll copy the same bytes into the candidate
    // directory so the recipe carries its own trust artifact.
    let mut staged_pubkey_path: Option<std::path::PathBuf> = None;
    let mut staged_pubkey_armored: Option<&str> = None;
    let derived_sig_url: String;
    let verification = match (spec.sha256, spec.verify) {
        (Some(sha), _) => pkg_fetch::Verification::KnownSha256 { sha256: sha },
        (None, VerifyMode::Auto) => pkg_fetch::Verification::Auto,
        (None, VerifyMode::None) => pkg_fetch::Verification::None,
        (None, VerifyMode::Gpg { pubkey_armored, sig_url }) => {
            let key_path = dirs.work.join(format!("{}-key.asc", Ulid::new()));
            std::fs::write(&key_path, pubkey_armored)?;
            staged_pubkey_path = Some(key_path);
            staged_pubkey_armored = Some(pubkey_armored);
            let sig_url_ref = match sig_url {
                Some(u) => u,
                None => {
                    derived_sig_url = format!("{}.sig", spec.url);
                    &derived_sig_url
                }
            };
            pkg_fetch::Verification::GpgSig {
                sig_url: sig_url_ref,
                keyring: staged_pubkey_path.as_ref().unwrap(),
            }
        }
    };

    let work_path = dirs.work.join(format!("{}.bin", Ulid::new()));
    let result = pkg_fetch::fetch(&pkg_fetch::FetchRequest {
        url: spec.url,
        verification,
        destination: &work_path,
        max_bytes: None,
    });
    let _ = std::fs::remove_file(&work_path);
    // Clean up the staged key in either outcome; on success the
    // armored bytes are independently re-written into the
    // candidate dir below.
    if let Some(p) = staged_pubkey_path.as_ref() {
        let _ = std::fs::remove_file(p);
    }
    let fetched = result.map_err(|e| Error::ConfigInvalid {
        field: "fetch",
        reason: format!("{e}"),
    })?;

    let (parsed_name, parsed_version) = parse_name_version_from_url(spec.url)
        .unwrap_or_else(|| (spec.name.to_string(), "0.0.0".into()));
    let version_str = spec.version.unwrap_or(&parsed_version);
    let _ = parsed_name; // courtesy "name mismatch" warning lives in the binary

    let stub = StubRecipe {
        name: spec.name,
        version: version_str,
        release: 1,
        url: spec.url,
        sha256: &fetched.sha256,
        size: fetched.size,
        description: spec.description,
        license_hint: spec.license_hint,
    };
    let candidate_dir = write_stub(dirs, &stub)?;

    // Trust artifact lives in the recipe: future re-verification
    // doesn't need a keyserver round-trip or a central keystore.
    if let Some(armored) = staged_pubkey_armored {
        std::fs::write(candidate_dir.join("upstream-key.asc"), armored)?;
    }

    Ok(FetchAndWriteOutcome {
        candidate_dir,
        sha256: fetched.sha256,
        size: fetched.size,
    })
}

/// Write a stub recipe into a fresh candidate directory under
/// `<dirs.candidates>/<name>/<ulid>/`. Returns the absolute path
/// to the candidate directory; designer writes that into the
/// target row's `recipe_path` so the runner picks it up.
pub fn write_stub(dirs: &DataDirs, recipe: &StubRecipe<'_>) -> Result<PathBuf, Error> {
    if recipe.license_hint.trim().is_empty() {
        return Err(Error::ConfigInvalid {
            field: "license_hint",
            reason: "stub recipes must carry a real SPDX license \
                     expression; the scaffolder does not write a \
                     placeholder"
                .to_string(),
        });
    }
    let candidate_dir = make_candidate_dir(dirs, recipe.name)?;
    std::fs::create_dir_all(candidate_dir.join("patches"))?;

    // Recipe shape is serialized through `toml`, never hand-templated:
    // every field (name/version/url/sha256/description/license_hint) is
    // externally influenced (CLI / MCP seed_attach_upstream / operator
    // free text), so toml's escaping is the only safe writer. The static
    // comment headers below carry no interpolated data.
    #[derive(serde::Serialize)]
    struct RecipeDoc<'a> {
        recipe: RecipeHeader<'a>,
        build_deps: BuildDeps,
    }
    #[derive(serde::Serialize)]
    struct RecipeHeader<'a> {
        name: &'a str,
        version: &'a str,
        release: u32,
        description: &'a str,
        license_hint: &'a str,
    }
    #[derive(serde::Serialize)]
    struct BuildDeps {
        needed: Vec<String>,
        host_only: Vec<String>,
    }
    // `[[source]]` (singular) and only name/url/sha256/unpack_to: the
    // consumer's RawSource carries `deny_unknown_fields`, and verified
    // size lives in the journal at add-seed time, not on disk.
    #[derive(serde::Serialize)]
    struct SourcesDoc<'a> {
        source: Vec<SourceEntry<'a>>,
    }
    #[derive(serde::Serialize)]
    struct SourceEntry<'a> {
        name: &'a str,
        url: &'a str,
        sha256: &'a str,
        unpack_to: &'a str,
    }

    const RECIPE_TOML_HEADER: &str = "\
# Auto-generated stub recipe written by `designer add-seed --from-url`.
# The autobuilder probes will detect the actual build system on
# unpack. Operator-extended overrides.toml / patches / build_deps
# land in newer candidate directories under
# data/designer/candidates/<name>/ as designer iterates.
#
# [build_deps].needed defaults to `filesystem`, the mandatory baseline:
# every non-stage0 recipe must reach it (transitively) so the build runs
# in a hermetic sysroot and prunes the FHS dirs `filesystem` owns instead
# of fabricating them -- exactly what the promote gate enforces
# (promote.rs). Seeding it here means a fresh stub is promotable on its
# first green build; designer (or the operator) appends the package's
# real build/link deps as it iterates. A genuine stage0 recipe is the
# only case that drops this, and stage0 is seeded out-of-band.";

    const SOURCES_TOML_HEADER: &str = "\
# Auto-generated by `designer add-seed --from-url`. The URL
# + sha256 reflect what pkg-fetch verified at add-seed time; the
# autobuilder re-fetches and re-verifies on every build.";

    let recipe_doc = RecipeDoc {
        recipe: RecipeHeader {
            name: recipe.name,
            version: recipe.version,
            release: recipe.release,
            description: recipe.description,
            license_hint: recipe.license_hint,
        },
        build_deps: BuildDeps {
            needed: vec!["filesystem".to_string()],
            host_only: Vec::new(),
        },
    };
    let recipe_body = toml::to_string(&recipe_doc).map_err(|e| Error::ConfigInvalid {
        field: "recipe.toml",
        reason: format!("serializing stub recipe.toml: {e}"),
    })?;
    let recipe_toml = format!("{RECIPE_TOML_HEADER}\n\n{recipe_body}");

    let sources_doc = SourcesDoc {
        source: vec![SourceEntry {
            name: recipe.name,
            url: recipe.url,
            sha256: recipe.sha256,
            unpack_to: ".",
        }],
    };
    let sources_body = toml::to_string(&sources_doc).map_err(|e| Error::ConfigInvalid {
        field: "sources.toml",
        reason: format!("serializing stub sources.toml: {e}"),
    })?;
    let sources_toml = format!("{SOURCES_TOML_HEADER}\n\n{sources_body}");
    let _ = recipe.size; // verified at attach time; not needed on disk

    write_atomic(&candidate_dir.join("recipe.toml"), recipe_toml.as_bytes())?;
    write_atomic(&candidate_dir.join("sources.toml"), sources_toml.as_bytes())?;
    // `patches = []` not an empty file: autobuilder-patch's
    // `PatchSeries` makes `patches` a required field, so an empty
    // file fails parsing with "missing field `patches`".
    // UpstreamTree::load would also accept a missing file, but
    // writing `patches = []` round-trips cleanly and serves as a
    // visible "no patches yet" marker for a human inspecting the
    // candidate dir.
    write_atomic(
        &candidate_dir.join("patches").join("series"),
        b"patches = []\n",
    )?;

    Ok(candidate_dir)
}

/// Try to extract a `(name, version)` pair from a URL's filename
/// component. Recognizes the common shape `<name>-<version>.<ext>`:
///
/// - `foo-1.0.tar.xz`         -> (foo, 1.0)
/// - `flex-2.6.4.tar.gz`      -> (flex, 2.6.4)
/// - `bash-5.3.tar.gz`        -> (bash, 5.3)
/// - `m4-1.4.19.tar.xz`       -> (m4, 1.4.19)
///
/// Returns `None` for unrecognized shapes (GitHub
/// `refs/tags/v2.6.4.tar.gz`-style or hashed CDN filenames). The
/// caller falls back to the `--name` / `--version` CLI args.
pub fn parse_name_version_from_url(url: &str) -> Option<(String, String)> {
    let filename = url
        .split_once('?')
        .map(|(a, _)| a)
        .unwrap_or(url)
        .rsplit('/')
        .next()?;
    let stem = strip_archive_ext(filename)?;
    // Split on the LAST '-' followed by a digit (so "libxml2-2.13.5"
    // and "foo-bar-1.0" both parse: name="libxml2"/"foo-bar",
    // version="2.13.5"/"1.0").
    let bytes = stem.as_bytes();
    for i in (1..bytes.len()).rev() {
        if bytes[i - 1] == b'-' && bytes[i].is_ascii_digit() {
            let name = &stem[..i - 1];
            let version = &stem[i..];
            if !name.is_empty() && !version.is_empty() {
                return Some((name.to_string(), version.to_string()));
            }
        }
    }
    None
}

fn strip_archive_ext(filename: &str) -> Option<&str> {
    for ext in [
        ".tar.gz",
        ".tar.xz",
        ".tar.bz2",
        ".tar.zst",
        ".tgz",
        ".txz",
        ".zip",
    ] {
        if let Some(stem) = filename.strip_suffix(ext) {
            return Some(stem);
        }
    }
    None
}

/// Clone an existing recipe directory into a fresh candidate dir
/// with `dep` appended to `[build_deps].needed`. Used by the
/// `suggestion_accept` MCP flow: when the operator accepts a
/// "this target needs X" suggestion, designer materializes the
/// mutated recipe so the next attempt picks it up.
///
/// Behavior:
/// - `[build_deps].needed` is parsed, `dep` is appended if absent,
///   then sorted + deduped. Idempotent: accepting the same
///   suggestion twice produces the same set.
/// - Missing `[build_deps]` section is created.
/// - Every other file / subdirectory in `src_recipe_dir` is
///   cloned verbatim into the candidate dir, so files designer
///   doesn't know about (overrides.toml, multi-arch shards, etc.)
///   land in the mutated candidate without designer having to
///   track them by name.
/// - The new directory lives at
///   `<dirs.candidates>/<name>/<ulid>/` -- a fresh ULID per call,
///   so older candidates stay readable for audit.
///
/// Errors when `src_recipe_dir/recipe.toml` is missing or the file
/// isn't valid TOML. Other recipe shape oddities (unknown keys,
/// non-array `needed`, etc.) surface as `Error::ConfigInvalid`.
/// Clone `src_recipe_dir` into a fresh candidate directory and
/// set `[build] serial = true` in its `overrides.toml`. Used by
/// the `repro-retry-serial` curated mutation rule: when a build
/// trips the reproducibility gate (`AttemptVerdict::FailRepro`)
/// we suspect parallel make race; retrying with serial either
/// resolves it (parallel was the cause) or fails again (the
/// race is somewhere else and surfaces as a novel block).
///
/// If `overrides.toml` doesn't exist in the source, one is
/// created with just the `[build]` table. If it does, the
/// `[build]` table is added or updated in place (other tables
/// pass through unchanged).
///
/// Idempotent: a candidate whose overrides.toml already has
/// `[build] serial = true` re-emits the same TOML in a fresh
/// candidate dir.
pub fn set_overrides_build_serial(
    dirs: &DataDirs,
    src_recipe_dir: &Path,
    name: &str,
    serial: bool,
) -> Result<PathBuf, Error> {
    let (candidate_dir, mut doc) = clone_and_load_overrides(dirs, src_recipe_dir, name)?;
    let table = overrides_root_table(&mut doc, &candidate_dir)?;
    let build = table
        .entry("build".to_string())
        .or_insert_with(|| toml::Value::Table(toml::value::Table::new()));
    let build_tbl = build.as_table_mut().ok_or_else(|| Error::ConfigInvalid {
        field: "overrides.toml [build]",
        reason: format!(
            "[build] in {} is not a table",
            candidate_dir.join("overrides.toml").display()
        ),
    })?;
    build_tbl.insert("serial".to_string(), toml::Value::Boolean(serial));
    write_overrides_doc(&candidate_dir, &doc)?;
    Ok(candidate_dir)
}

/// Stamp `[probe_args].<probe>` into a fresh candidate's
/// overrides.toml. Used by the `add_probe_args` / `set_probe_args`
/// mutation rules to pass extra flags to a probe's primary
/// invocation (autotools `configure`, the `cmake` command, etc).
///
/// `probe_args` maps a probe name (matching `Probe::name()`) to its
/// argument list. When `replace` is true each probe's list is
/// overwritten; otherwise the new args are appended to any existing
/// list, dropping duplicates while preserving order (configure /
/// cmake flag order can be significant, so we do not sort).
///
/// Mirrors `set_overrides_build_serial`: same existence gate, same
/// clone-then-mutate-the-copy discipline, same idempotency (a
/// candidate whose overrides already carry every requested arg
/// re-emits byte-identical TOML in a fresh dir, which the runner's
/// no-progress guard then catches).
pub fn stamp_probe_args(
    dirs: &DataDirs,
    src_recipe_dir: &Path,
    name: &str,
    probe_args: &BTreeMap<String, Vec<String>>,
    replace: bool,
) -> Result<PathBuf, Error> {
    let (candidate_dir, mut doc) = clone_and_load_overrides(dirs, src_recipe_dir, name)?;
    let table = overrides_root_table(&mut doc, &candidate_dir)?;
    let pa = table
        .entry("probe_args".to_string())
        .or_insert_with(|| toml::Value::Table(toml::value::Table::new()));
    let pa_tbl = pa.as_table_mut().ok_or_else(|| Error::ConfigInvalid {
        field: "overrides.toml [probe_args]",
        reason: format!(
            "[probe_args] in {} is not a table",
            candidate_dir.join("overrides.toml").display()
        ),
    })?;
    for (probe, args) in probe_args {
        let mut merged: Vec<String> = if replace {
            Vec::new()
        } else {
            match pa_tbl.get(probe) {
                Some(toml::Value::Array(existing)) => existing
                    .iter()
                    .map(|v| {
                        v.as_str().map(str::to_string).ok_or(Error::ConfigInvalid {
                            field: "overrides.toml [probe_args]",
                            reason: "every existing entry must be a string".into(),
                        })
                    })
                    .collect::<Result<_, _>>()?,
                Some(_) => {
                    return Err(Error::ConfigInvalid {
                        field: "overrides.toml [probe_args]",
                        reason: format!("[probe_args].{probe} is not an array of strings"),
                    });
                }
                None => Vec::new(),
            }
        };
        for a in args {
            if !merged.iter().any(|e| e == a) {
                merged.push(a.clone());
            }
        }
        pa_tbl.insert(
            probe.clone(),
            toml::Value::Array(merged.into_iter().map(toml::Value::String).collect()),
        );
    }
    write_overrides_doc(&candidate_dir, &doc)?;
    Ok(candidate_dir)
}

/// Existence-gate the source recipe, clone it into a fresh candidate
/// dir, ensure `patches/series` exists, then read and parse the
/// candidate's `overrides.toml` (defaulting to an empty table when
/// the source carried none). Shared by every overrides-stamping
/// mutation helper.
fn clone_and_load_overrides(
    dirs: &DataDirs,
    src_recipe_dir: &Path,
    name: &str,
) -> Result<(PathBuf, toml::Value), Error> {
    // recipe.toml is the existence gate -- a candidate without
    // it isn't a real candidate.
    if !src_recipe_dir.join("recipe.toml").is_file() {
        return Err(Error::ConfigInvalid {
            field: "recipe.toml",
            reason: format!(
                "{} has no recipe.toml; refusing to mutate overrides",
                src_recipe_dir.display()
            ),
        });
    }

    // Clone first; mutate the cloned overrides.toml in place.
    let candidate_dir = make_candidate_dir(dirs, name)?;
    clone_dir_contents(src_recipe_dir, &candidate_dir)?;
    let patches_dir = candidate_dir.join("patches");
    std::fs::create_dir_all(&patches_dir)?;
    let series = patches_dir.join("series");
    if !series.exists() {
        write_atomic(&series, b"")?;
    }

    let overrides_path = candidate_dir.join("overrides.toml");
    let existing = match std::fs::read(&overrides_path) {
        Ok(b) => Some(b),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => {
            return Err(Error::Io(std::io::Error::new(
                e.kind(),
                format!("read {}: {e}", overrides_path.display()),
            )));
        }
    };
    let doc: toml::Value = match existing.as_deref() {
        Some(bytes) => {
            let text = std::str::from_utf8(bytes).map_err(|_| Error::ConfigInvalid {
                field: "overrides.toml",
                reason: format!("{} is not UTF-8", overrides_path.display()),
            })?;
            toml::from_str(text).map_err(|e| Error::ConfigInvalid {
                field: "overrides.toml",
                reason: format!("parse {}: {e}", overrides_path.display()),
            })?
        }
        None => toml::Value::Table(toml::value::Table::new()),
    };
    Ok((candidate_dir, doc))
}

fn overrides_root_table<'a>(
    doc: &'a mut toml::Value,
    candidate_dir: &Path,
) -> Result<&'a mut toml::value::Table, Error> {
    doc.as_table_mut().ok_or_else(|| Error::ConfigInvalid {
        field: "overrides.toml",
        reason: format!(
            "{} root is not a table",
            candidate_dir.join("overrides.toml").display()
        ),
    })
}

fn write_overrides_doc(candidate_dir: &Path, doc: &toml::Value) -> Result<(), Error> {
    write_atomic(
        &candidate_dir.join("overrides.toml"),
        toml::to_string_pretty(doc)
            .map_err(|e| Error::ConfigInvalid {
                field: "overrides.toml",
                reason: format!("serialize: {e}"),
            })?
            .as_bytes(),
    )
}

pub fn add_build_dep(
    dirs: &DataDirs,
    src_recipe_dir: &Path,
    name: &str,
    dep: &str,
) -> Result<PathBuf, Error> {
    let src_recipe_path = src_recipe_dir.join("recipe.toml");
    let bytes = std::fs::read(&src_recipe_path)?;
    let text = std::str::from_utf8(&bytes).map_err(|_| Error::ConfigInvalid {
        field: "recipe.toml",
        reason: format!("{} is not UTF-8", src_recipe_path.display()),
    })?;
    let mut doc: toml::Value = toml::from_str(text).map_err(|e| Error::ConfigInvalid {
        field: "recipe.toml",
        reason: format!("parse {}: {e}", src_recipe_path.display()),
    })?;
    mutate_build_deps(&mut doc, dep)?;

    let candidate_dir = make_candidate_dir(dirs, name)?;
    // Mirror the source recipe dir verbatim first, then overwrite
    // recipe.toml with the mutated version. Cloning everything is
    // safer than enumerating known files -- the autobuilder grows
    // new recipe artifacts over time (overrides.toml, multi-arch
    // shards, etc.) and designer should not silently drop them.
    clone_dir_contents(src_recipe_dir, &candidate_dir)?;
    // Ensure the patches subdir exists even if the source didn't
    // ship it: the autobuilder probes a uniform shape.
    let patches_dir = candidate_dir.join("patches");
    std::fs::create_dir_all(&patches_dir)?;
    let series = patches_dir.join("series");
    if !series.exists() {
        write_atomic(&series, b"")?;
    }
    // Now overwrite recipe.toml with the mutated TOML.
    write_atomic(
        &candidate_dir.join("recipe.toml"),
        toml::to_string_pretty(&doc)
            .map_err(|e| Error::ConfigInvalid {
                field: "recipe.toml",
                reason: format!("serialize: {e}"),
            })?
            .as_bytes(),
    )?;
    Ok(candidate_dir)
}

/// Clone an existing curated recipe directory into a fresh
/// candidate dir for a `designer redo` flow. Returns the absolute
/// path to the new candidate.
///
/// Behavior:
/// - Validates `src_recipe_dir/recipe.toml` exists and parses as
///   TOML. Anything else (missing file, non-UTF8, malformed) errors
///   before any filesystem changes.
/// - Creates `<dirs.candidates>/<name>/<ulid>/` (fresh ULID so older
///   redo attempts remain on disk for audit).
/// - Clones every file under `src_recipe_dir` verbatim via
///   `clone_dir_contents`; symlinks and other non-file entries are
///   skipped, matching `add_build_dep`'s behavior.
/// - Ensures `patches/series` exists in the candidate -- the
///   autobuilder probes a uniform shape.
///
/// Designer mutates the *copy*, never the canonical recipe; the
/// "designer never writes outside data/designer/" invariant is
/// preserved because the destination lives under `dirs.candidates`.
pub fn redo_from_recipe(
    dirs: &DataDirs,
    name: &str,
    src_recipe_dir: &Path,
) -> Result<PathBuf, Error> {
    let src_recipe_path = src_recipe_dir.join("recipe.toml");
    let bytes = std::fs::read(&src_recipe_path)?;
    let text = std::str::from_utf8(&bytes).map_err(|_| Error::ConfigInvalid {
        field: "recipe.toml",
        reason: format!("{} is not UTF-8", src_recipe_path.display()),
    })?;
    // Parse-only validation; we keep the file byte-identical in the
    // candidate. Errors here surface as the operator's misconfig
    // rather than a partially-written candidate dir.
    let _doc: toml::Value = toml::from_str(text).map_err(|e| Error::ConfigInvalid {
        field: "recipe.toml",
        reason: format!("parse {}: {e}", src_recipe_path.display()),
    })?;

    let candidate_dir = make_candidate_dir(dirs, name)?;
    clone_dir_contents(src_recipe_dir, &candidate_dir)?;

    let patches_dir = candidate_dir.join("patches");
    std::fs::create_dir_all(&patches_dir)?;
    let series = patches_dir.join("series");
    if !series.exists() {
        write_atomic(&series, b"")?;
    }
    Ok(candidate_dir)
}

/// Recursively copy every file in `src` into `dst`, preserving
/// directory structure. `dst` is created if absent. Used by
/// `add_build_dep` to clone an existing recipe directory before
/// rewriting recipe.toml.
fn clone_dir_contents(src: &Path, dst: &Path) -> Result<(), Error> {
    std::fs::create_dir_all(dst)?;
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        let from = entry.path();
        let to = dst.join(entry.file_name());
        if kind.is_dir() {
            clone_dir_contents(&from, &to)?;
        } else if kind.is_file() {
            // Atomic per-file: tmp + rename inside the destination
            // dir (must be on the same filesystem). Designer's
            // candidates/ tree always lives under data/designer/
            // so this is safe.
            let bytes = std::fs::read(&from)?;
            write_atomic(&to, &bytes)?;
        }
        // Symlinks and other special entries are ignored -- recipes
        // are expected to be plain files / dirs.
    }
    Ok(())
}

/// True when two recipe directories have byte-identical contents:
/// the same set of relative file paths, each with identical bytes.
/// Mirrors `clone_dir_contents` traversal -- regular files and
/// subdirectories only; symlinks and special entries are ignored,
/// exactly as the clone path drops them. The runner's no-progress
/// guard uses this to detect a curated mutation that changed
/// nothing, which would otherwise loop until the budget cap.
pub(crate) fn recipe_contents_equal(a: &Path, b: &Path) -> Result<bool, Error> {
    let mut ma = BTreeMap::new();
    let mut mb = BTreeMap::new();
    collect_recipe_files(a, PathBuf::new(), &mut ma)?;
    collect_recipe_files(b, PathBuf::new(), &mut mb)?;
    Ok(ma == mb)
}

fn collect_recipe_files(
    dir: &Path,
    rel: PathBuf,
    out: &mut BTreeMap<PathBuf, Vec<u8>>,
) -> Result<(), Error> {
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        let from = entry.path();
        let rel_child = rel.join(entry.file_name());
        if kind.is_dir() {
            collect_recipe_files(&from, rel_child, out)?;
        } else if kind.is_file() {
            out.insert(rel_child, std::fs::read(&from)?);
        }
    }
    Ok(())
}

/// Mutate `doc` in place: ensure `[build_deps].needed` contains
/// `dep`. Creates the section if absent. Rejects malformed shapes
/// (non-array `needed`, etc.) so a recipe with a corrupt
/// build_deps key surfaces a clear error rather than silently
/// reshaping the schema.
fn mutate_build_deps(doc: &mut toml::Value, dep: &str) -> Result<(), Error> {
    let root = doc.as_table_mut().ok_or(Error::ConfigInvalid {
        field: "recipe.toml",
        reason: "top-level must be a table".into(),
    })?;
    let bd = root
        .entry("build_deps".to_string())
        .or_insert_with(|| toml::Value::Table(toml::map::Map::new()));
    let bd_table = bd.as_table_mut().ok_or(Error::ConfigInvalid {
        field: "recipe.toml[build_deps]",
        reason: "must be a table".into(),
    })?;
    let needed = bd_table
        .entry("needed".to_string())
        .or_insert_with(|| toml::Value::Array(Vec::new()));
    let arr = needed.as_array_mut().ok_or(Error::ConfigInvalid {
        field: "recipe.toml[build_deps].needed",
        reason: "must be an array of strings".into(),
    })?;
    // Collect to Vec<String> for sort + dedup; reject non-string
    // entries up front for the same reason as above.
    let mut names: Vec<String> = Vec::with_capacity(arr.len() + 1);
    for v in arr.iter() {
        let s = v.as_str().ok_or(Error::ConfigInvalid {
            field: "recipe.toml[build_deps].needed",
            reason: "every entry must be a string".into(),
        })?;
        names.push(s.to_string());
    }
    names.push(dep.to_string());
    names.sort();
    names.dedup();
    *arr = names.into_iter().map(toml::Value::String).collect();
    Ok(())
}

/// Build a fresh candidate dir path: `<dirs.candidates>/<name>/<ulid>`,
/// canonicalised to an absolute path.
///
/// The dispatcher's job-config validator rejects non-absolute
/// `recipe_path` values at dispatch time. `DataDirs::at` accepts a
/// relative root (e.g. `data/designer/`), so without this step the
/// candidate dir would inherit that relativity and any rule-mutated
/// target would refuse to dispatch. `std::path::absolute` only
/// touches the path string (prepends CWD if needed); it does not
/// require the path to exist, which matters because the candidate
/// dir is created later by the caller.
fn make_candidate_dir(dirs: &DataDirs, name: &str) -> Result<PathBuf, Error> {
    let candidate_dir = dirs.candidates.join(name).join(Ulid::new().to_string());
    Ok(std::path::absolute(&candidate_dir)?)
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp_path = PathBuf::from(tmp);
    std::fs::write(&tmp_path, bytes)?;
    std::fs::rename(&tmp_path, path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn write_stub_creates_three_files_in_candidate_dir() {
        let tmp = tempdir().unwrap();
        let dirs = DataDirs::at(tmp.path().join("designer"));
        crate::init_data_dir(&dirs).unwrap();
        let recipe = StubRecipe {
            name: "m4",
            version: "1.4.19",
            release: 1,
            url: "https://ftp.gnu.org/gnu/m4/m4-1.4.19.tar.xz",
            sha256: "63aede5c6d33b6d9b13511cd0be2cac046f2e70fd0a07aa9573a04a82783af96",
            size: 1654908,
            description: "GNU m4 macro processor",
            license_hint: "GPL-3.0-or-later",
        };
        let dir = write_stub(&dirs, &recipe).unwrap();
        assert!(dir.starts_with(&dirs.candidates));
        assert!(dir.join("recipe.toml").is_file());
        assert!(dir.join("sources.toml").is_file());
        assert!(dir.join("patches/series").is_file());
        let body = std::fs::read_to_string(dir.join("recipe.toml")).unwrap();
        assert!(body.contains("name = \"m4\""));
        assert!(body.contains("version = \"1.4.19\""));
        assert!(body.contains("release = 1"));
        assert!(
            body.contains("license_hint = \"GPL-3.0-or-later\""),
            "license_hint must land verbatim in the generated recipe.toml: {body}"
        );
        // The stub must declare `filesystem` so its first green build is
        // promotable -- an empty needed fabricates filesystem-owned FHS
        // dirs and the promote gate refuses after a full build cycle.
        assert!(
            body.contains("needed = [\"filesystem\"]"),
            "stub must default [build_deps].needed to [\"filesystem\"]: {body}"
        );
        let sources = std::fs::read_to_string(dir.join("sources.toml")).unwrap();
        assert!(sources.contains("[[source]]"),
            "sources.toml must use the singular `[[source]]` table \
             (matches autobuilder-core's parser): {sources}");
        assert!(!sources.contains("[[sources]]"),
            "plural `[[sources]]` would fail autobuilder-core's parser: {sources}");
        // size is verification metadata; not part of the schema
        // autobuilder-core accepts, so it must NOT be written to
        // sources.toml.
        assert!(!sources.contains("size"),
            "sources.toml must not carry a `size` field: {sources}");

        // Cross-check the whole shape via the dispatcher's actual
        // loader. UpstreamTree::load is what the dispatcher calls
        // when it reads a candidate dir; if it accepts what
        // designer wrote, the recipe-shape contract holds
        // end-to-end. This catches sources.toml AND
        // patches/series schema bugs in one pass.
        let tree = autobuilder_core::UpstreamTree::load(&dir)
            .expect("autobuilder-core must accept designer's candidate dir");
        assert_eq!(tree.sources.sources.len(), 1);
        assert_eq!(tree.sources.sources[0].name, "m4");
        assert_eq!(
            tree.sources.sources[0].remote_url(),
            Some("https://ftp.gnu.org/gnu/m4/m4-1.4.19.tar.xz")
        );
        assert_eq!(
            tree.sources.sources[0].sha256,
            "63aede5c6d33b6d9b13511cd0be2cac046f2e70fd0a07aa9573a04a82783af96"
        );
        assert!(tree.patches.patches.is_empty(),
            "stub recipe should produce an empty patch series");
    }

    #[test]
    fn write_stub_escapes_description_quotes() {
        let tmp = tempdir().unwrap();
        let dirs = DataDirs::at(tmp.path().join("designer"));
        crate::init_data_dir(&dirs).unwrap();
        let recipe = StubRecipe {
            name: "foo",
            version: "1.0",
            release: 1,
            url: "https://x/foo-1.0.tar.gz",
            sha256: &"a".repeat(64),
            size: 1,
            description: r#"has a "quoted" word"#,
            license_hint: "MIT",
        };
        let dir = write_stub(&dirs, &recipe).unwrap();
        let body = std::fs::read_to_string(dir.join("recipe.toml")).unwrap();
        let parsed: toml::Value = toml::from_str(&body).expect("recipe.toml must be valid TOML");
        assert_eq!(
            parsed["recipe"]["description"].as_str(),
            Some(r#"has a "quoted" word"#),
            "description with embedded quotes must round-trip: {body}"
        );
        // The dispatcher's real loader must accept it too.
        autobuilder_core::UpstreamTree::load(&dir)
            .expect("toml-escaped description must round-trip through the loader");
    }

    #[test]
    fn write_stub_serializes_hostile_fields_via_toml() {
        // A backslash, a newline, and embedded quotes in operator/MCP-
        // supplied fields used to produce malformed TOML under the old
        // hand-rolled `.replace('"', ...)` templating. toml's serializer
        // escapes them correctly; the loader must accept the result.
        let tmp = tempdir().unwrap();
        let dirs = DataDirs::at(tmp.path().join("designer"));
        crate::init_data_dir(&dirs).unwrap();
        let url = r#"https://x/foo-1.0.tar.gz?token="evil"&p=C:\y"#;
        let recipe = StubRecipe {
            name: "foo",
            version: "1.0",
            release: 1,
            url,
            sha256: &"a".repeat(64),
            size: 1,
            description: "back\\slash and\nnewline and \"quote\"",
            license_hint: "MIT",
        };
        let dir = write_stub(&dirs, &recipe).unwrap();
        let tree = autobuilder_core::UpstreamTree::load(&dir)
            .expect("toml-serialized stub must parse despite backslash/newline/quote");
        assert_eq!(tree.sources.sources[0].remote_url(), Some(url));
    }

    #[test]
    fn each_call_produces_a_fresh_dir() {
        let tmp = tempdir().unwrap();
        let dirs = DataDirs::at(tmp.path().join("designer"));
        crate::init_data_dir(&dirs).unwrap();
        let r = StubRecipe {
            name: "foo",
            version: "1.0",
            release: 1,
            url: "u",
            sha256: &"a".repeat(64),
            size: 1,
            description: "",
            license_hint: "MIT",
        };
        let d1 = write_stub(&dirs, &r).unwrap();
        let d2 = write_stub(&dirs, &r).unwrap();
        assert_ne!(d1, d2, "candidate dirs must use a fresh ULID per call");
    }

    #[test]
    fn write_stub_rejects_empty_license_hint() {
        // The scaffolder is the chokepoint: it must refuse to
        // emit a recipe without a real license_hint. No
        // placeholder, no Option<>, no silent default. Empty +
        // whitespace-only are both rejected.
        let tmp = tempdir().unwrap();
        let dirs = DataDirs::at(tmp.path().join("designer"));
        crate::init_data_dir(&dirs).unwrap();
        for bad in ["", "   ", "\t\n"] {
            let r = StubRecipe {
                name: "foo",
                version: "1.0",
                release: 1,
                url: "u",
                sha256: &"a".repeat(64),
                size: 1,
                description: "",
                license_hint: bad,
            };
            let err = write_stub(&dirs, &r).unwrap_err();
            let msg = format!("{err}");
            assert!(
                msg.contains("license_hint"),
                "error must mention license_hint for input {bad:?}; got: {msg}"
            );
        }
    }

    #[test]
    fn parse_name_version_simple_cases() {
        assert_eq!(
            parse_name_version_from_url("https://ftp.gnu.org/gnu/m4/m4-1.4.19.tar.xz"),
            Some(("m4".into(), "1.4.19".into()))
        );
        assert_eq!(
            parse_name_version_from_url(
                "https://example.com/d/flex-2.6.4.tar.gz"
            ),
            Some(("flex".into(), "2.6.4".into()))
        );
    }

    #[test]
    fn parse_name_version_handles_compound_name() {
        assert_eq!(
            parse_name_version_from_url("https://x/libxml2-2.13.5.tar.xz"),
            Some(("libxml2".into(), "2.13.5".into()))
        );
        assert_eq!(
            parse_name_version_from_url("https://x/foo-bar-1.0.tar.gz"),
            Some(("foo-bar".into(), "1.0".into()))
        );
    }

    #[test]
    fn parse_name_version_strips_query_string() {
        assert_eq!(
            parse_name_version_from_url("https://x/m4-1.4.19.tar.xz?token=abc"),
            Some(("m4".into(), "1.4.19".into()))
        );
    }

    #[test]
    fn parse_name_version_recognizes_multiple_extensions() {
        for ext in &["tar.gz", "tar.xz", "tar.bz2", "tar.zst", "tgz", "txz", "zip"] {
            let url = format!("https://x/foo-1.0.{ext}");
            let got = parse_name_version_from_url(&url);
            assert_eq!(got, Some(("foo".into(), "1.0".into())), "ext={ext}");
        }
    }

    fn make_recipe_dir(tmp: &tempfile::TempDir, body: &str) -> PathBuf {
        let dir = tmp.path().join("src-recipe");
        std::fs::create_dir_all(dir.join("patches")).unwrap();
        std::fs::write(dir.join("recipe.toml"), body).unwrap();
        std::fs::write(dir.join("sources.toml"), b"[[sources]]\nname=\"m4\"\n").unwrap();
        std::fs::write(dir.join("patches").join("series"), b"01-fix.patch\n").unwrap();
        dir
    }

    fn read(path: &Path) -> String {
        std::fs::read_to_string(path).unwrap()
    }

    const BASE_RECIPE: &str = r#"[recipe]
name = "m4"
version = "1.4.19"
release = 1
description = "GNU m4"

[build_deps]
needed = ["zlib"]
host_only = []
"#;

    #[test]
    fn add_build_dep_appends_and_dedups() {
        let tmp = tempdir().unwrap();
        let dirs = DataDirs::at(tmp.path().join("designer"));
        crate::init_data_dir(&dirs).unwrap();
        let src = make_recipe_dir(&tmp, BASE_RECIPE);

        let out = add_build_dep(&dirs, &src, "m4", "readline").unwrap();
        let body = read(&out.join("recipe.toml"));
        // Sorted + deduped.
        assert!(body.contains("needed = [\"readline\", \"zlib\"]") ||
                body.contains("needed = [\n    \"readline\",\n    \"zlib\",\n]"),
                "expected sorted needed, got:\n{body}");
        // sources.toml and patches/series copied.
        assert_eq!(read(&out.join("sources.toml")),
                   "[[sources]]\nname=\"m4\"\n");
        assert_eq!(read(&out.join("patches/series")), "01-fix.patch\n");
    }

    fn probe_args_map(pairs: &[(&str, &[&str])]) -> BTreeMap<String, Vec<String>> {
        pairs
            .iter()
            .map(|(p, args)| {
                (
                    p.to_string(),
                    args.iter().map(|a| a.to_string()).collect(),
                )
            })
            .collect()
    }

    fn overrides_doc(out: &Path) -> toml::Value {
        toml::from_str(&read(&out.join("overrides.toml"))).unwrap()
    }

    fn probe_arg_list(doc: &toml::Value, probe: &str) -> Vec<String> {
        doc["probe_args"][probe]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect()
    }

    #[test]
    fn stamp_probe_args_creates_section_when_overrides_absent() {
        let tmp = tempdir().unwrap();
        let dirs = DataDirs::at(tmp.path().join("designer"));
        crate::init_data_dir(&dirs).unwrap();
        let src = make_recipe_dir(&tmp, BASE_RECIPE);

        let out = stamp_probe_args(
            &dirs,
            &src,
            "m4",
            &probe_args_map(&[("cmake", &["-DBUILD_SHARED_LIBS=ON"])]),
            false,
        )
        .unwrap();
        let doc = overrides_doc(&out);
        assert_eq!(probe_arg_list(&doc, "cmake"), &["-DBUILD_SHARED_LIBS=ON"]);
    }

    #[test]
    fn stamp_probe_args_append_merges_and_dedups_preserving_order() {
        let tmp = tempdir().unwrap();
        let dirs = DataDirs::at(tmp.path().join("designer"));
        crate::init_data_dir(&dirs).unwrap();
        let src = make_recipe_dir(&tmp, BASE_RECIPE);
        std::fs::write(
            src.join("overrides.toml"),
            "[probe_args]\nautotools = [\"--with-foo\"]\n",
        )
        .unwrap();

        let out = stamp_probe_args(
            &dirs,
            &src,
            "m4",
            &probe_args_map(&[("autotools", &["--with-foo", "--disable-static"])]),
            false,
        )
        .unwrap();
        let doc = overrides_doc(&out);
        assert_eq!(
            probe_arg_list(&doc, "autotools"),
            &["--with-foo", "--disable-static"]
        );
    }

    #[test]
    fn stamp_probe_args_replace_overwrites_existing_list() {
        let tmp = tempdir().unwrap();
        let dirs = DataDirs::at(tmp.path().join("designer"));
        crate::init_data_dir(&dirs).unwrap();
        let src = make_recipe_dir(&tmp, BASE_RECIPE);
        std::fs::write(
            src.join("overrides.toml"),
            "[probe_args]\nmeson = [\"-Dold=true\"]\n",
        )
        .unwrap();

        let out = stamp_probe_args(
            &dirs,
            &src,
            "m4",
            &probe_args_map(&[("meson", &["-Dnew=false"])]),
            true,
        )
        .unwrap();
        let doc = overrides_doc(&out);
        assert_eq!(probe_arg_list(&doc, "meson"), &["-Dnew=false"]);
    }

    #[test]
    fn stamp_probe_args_idempotent_when_args_already_present() {
        let tmp = tempdir().unwrap();
        let dirs = DataDirs::at(tmp.path().join("designer"));
        crate::init_data_dir(&dirs).unwrap();
        let src = make_recipe_dir(&tmp, BASE_RECIPE);
        let map = probe_args_map(&[("cmake", &["-DX=1"])]);

        let first = stamp_probe_args(&dirs, &src, "m4", &map, false).unwrap();
        let second = stamp_probe_args(&dirs, &first, "m4", &map, false).unwrap();
        assert!(recipe_contents_equal(&first, &second).unwrap());
    }

    #[test]
    fn stamp_probe_args_rejects_missing_recipe_toml() {
        let tmp = tempdir().unwrap();
        let dirs = DataDirs::at(tmp.path().join("designer"));
        crate::init_data_dir(&dirs).unwrap();
        let empty = tmp.path().join("empty");
        std::fs::create_dir_all(&empty).unwrap();

        let err = stamp_probe_args(
            &dirs,
            &empty,
            "m4",
            &probe_args_map(&[("cmake", &["-DX=1"])]),
            false,
        )
        .unwrap_err();
        assert!(format!("{err}").contains("no recipe.toml"));
    }

    #[test]
    fn add_build_dep_is_idempotent_on_same_dep() {
        let tmp = tempdir().unwrap();
        let dirs = DataDirs::at(tmp.path().join("designer"));
        crate::init_data_dir(&dirs).unwrap();
        let src = make_recipe_dir(&tmp, BASE_RECIPE);
        let out = add_build_dep(&dirs, &src, "m4", "zlib").unwrap();
        let body = read(&out.join("recipe.toml"));
        // Only one "zlib" -- ensure dedup. Look for the literal
        // array contents.
        let count = body.matches("zlib").count();
        // Acceptable shapes: ["zlib"] (1) or 1 in a multiline form.
        assert_eq!(count, 1, "expected zlib exactly once, body:\n{body}");
    }

    #[test]
    fn add_build_dep_creates_missing_build_deps_section() {
        let tmp = tempdir().unwrap();
        let dirs = DataDirs::at(tmp.path().join("designer"));
        crate::init_data_dir(&dirs).unwrap();
        let bare = r#"[recipe]
name = "m4"
version = "1.0"
release = 1
description = ""
"#;
        let src = make_recipe_dir(&tmp, bare);
        let out = add_build_dep(&dirs, &src, "m4", "readline").unwrap();
        let body = read(&out.join("recipe.toml"));
        assert!(body.contains("[build_deps]"), "missing section, got:\n{body}");
        assert!(body.contains("readline"), "missing dep, got:\n{body}");
    }

    #[test]
    fn add_build_dep_rejects_non_array_needed() {
        let tmp = tempdir().unwrap();
        let dirs = DataDirs::at(tmp.path().join("designer"));
        crate::init_data_dir(&dirs).unwrap();
        let broken = r#"[recipe]
name = "m4"
version = "1.0"
release = 1
description = ""
[build_deps]
needed = "not an array"
"#;
        let src = make_recipe_dir(&tmp, broken);
        let err = add_build_dep(&dirs, &src, "m4", "readline").unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("must be an array"), "got: {msg}");
    }

    #[test]
    fn add_build_dep_clones_unknown_recipe_artifacts() {
        // Real recipes can ship overrides.toml, per-arch shards,
        // etc. The mutated candidate must carry them through;
        // dropping a file the autobuilder needs would silently
        // change build behavior.
        let tmp = tempdir().unwrap();
        let dirs = DataDirs::at(tmp.path().join("designer"));
        crate::init_data_dir(&dirs).unwrap();
        let src = make_recipe_dir(&tmp, BASE_RECIPE);
        std::fs::write(src.join("overrides.toml"), b"[probe]\nautotools = true\n").unwrap();
        std::fs::create_dir_all(src.join("arch/x86_64")).unwrap();
        std::fs::write(src.join("arch/x86_64/extra.toml"), b"shard = 1\n").unwrap();

        let out = add_build_dep(&dirs, &src, "m4", "readline").unwrap();
        // recipe.toml mutated.
        assert!(read(&out.join("recipe.toml")).contains("readline"));
        // Verbatim clones survive.
        assert_eq!(read(&out.join("overrides.toml")),
                   "[probe]\nautotools = true\n");
        assert_eq!(read(&out.join("arch/x86_64/extra.toml")), "shard = 1\n");
    }

    #[test]
    fn add_build_dep_produces_fresh_candidate_dir_per_call() {
        let tmp = tempdir().unwrap();
        let dirs = DataDirs::at(tmp.path().join("designer"));
        crate::init_data_dir(&dirs).unwrap();
        let src = make_recipe_dir(&tmp, BASE_RECIPE);
        let a = add_build_dep(&dirs, &src, "m4", "readline").unwrap();
        let b = add_build_dep(&dirs, &src, "m4", "ncurses").unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn redo_from_recipe_clones_recipe_into_fresh_candidate_dir() {
        let tmp = tempdir().unwrap();
        let dirs = DataDirs::at(tmp.path().join("designer"));
        crate::init_data_dir(&dirs).unwrap();
        let src = make_recipe_dir(&tmp, BASE_RECIPE);
        std::fs::write(src.join("overrides.toml"), b"[probe]\nautotools = true\n").unwrap();

        let out = redo_from_recipe(&dirs, "m4", &src).expect("redo");

        assert!(out.starts_with(dirs.candidates.join("m4")));
        // recipe.toml is byte-identical to source (redo does not
        // mutate -- mutation is the design loop's job).
        assert_eq!(read(&out.join("recipe.toml")), BASE_RECIPE);
        // Unknown artifacts (overrides.toml, etc.) clone verbatim.
        assert_eq!(
            read(&out.join("overrides.toml")),
            "[probe]\nautotools = true\n"
        );
        // patches/series exists even though source's was non-empty
        // (the helper does not stomp existing series files; the
        // source's content survives).
        assert_eq!(read(&out.join("patches/series")), "01-fix.patch\n");
    }

    #[test]
    fn redo_from_recipe_produces_fresh_candidate_dir_per_call() {
        let tmp = tempdir().unwrap();
        let dirs = DataDirs::at(tmp.path().join("designer"));
        crate::init_data_dir(&dirs).unwrap();
        let src = make_recipe_dir(&tmp, BASE_RECIPE);
        let a = redo_from_recipe(&dirs, "m4", &src).unwrap();
        let b = redo_from_recipe(&dirs, "m4", &src).unwrap();
        assert_ne!(a, b, "each redo must mint a distinct ULID-named dir");
        assert!(a.is_dir() && b.is_dir());
    }

    #[test]
    fn redo_from_recipe_creates_patches_series_when_source_lacks_one() {
        // Some canonical recipes carry no patches/ subdir at all.
        // The autobuilder expects a uniform shape; the candidate
        // must have an empty patches/series.
        let tmp = tempdir().unwrap();
        let dirs = DataDirs::at(tmp.path().join("designer"));
        crate::init_data_dir(&dirs).unwrap();
        let src = tmp.path().join("bare-recipe");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(src.join("recipe.toml"), BASE_RECIPE).unwrap();

        let out = redo_from_recipe(&dirs, "m4", &src).unwrap();
        assert!(out.join("patches/series").is_file());
        assert_eq!(read(&out.join("patches/series")), "");
    }

    #[test]
    fn redo_from_recipe_rejects_missing_recipe_toml() {
        let tmp = tempdir().unwrap();
        let dirs = DataDirs::at(tmp.path().join("designer"));
        crate::init_data_dir(&dirs).unwrap();
        let src = tmp.path().join("empty");
        std::fs::create_dir_all(&src).unwrap();

        let err = redo_from_recipe(&dirs, "m4", &src).unwrap_err();
        // The IO error path (missing file). We don't care which
        // variant exactly, just that it failed *before* creating a
        // candidate dir.
        let _ = err;
        assert!(!dirs.candidates.join("m4").exists());
    }

    #[test]
    fn redo_from_recipe_rejects_malformed_toml() {
        let tmp = tempdir().unwrap();
        let dirs = DataDirs::at(tmp.path().join("designer"));
        crate::init_data_dir(&dirs).unwrap();
        let src = tmp.path().join("bad-recipe");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(src.join("recipe.toml"), b"this is not toml = [[[").unwrap();

        let err = redo_from_recipe(&dirs, "m4", &src).unwrap_err();
        let msg = format!("{err}");
        assert!(
            msg.contains("parse") || msg.contains("recipe.toml"),
            "expected toml-parse error, got: {msg}"
        );
        // Validation failed before clone: no candidate dir on disk.
        assert!(!dirs.candidates.join("m4").exists());
    }

    /// Dispatcher rejects non-absolute `recipe_path` values at job
    /// dispatch time. `DataDirs::at` accepts a relative root (the
    /// `designer` / `designer-mcp` binaries take `<data-dir>` from
    /// the CLI verbatim, and operators routinely pass
    /// `data/designer/`). `make_candidate_dir` canonicalises so a
    /// rule-mutated target can dispatch. We exercise the helper
    /// directly because changing cwd inside a test is unsafe with
    /// cargo's parallel test runner.
    #[test]
    fn make_candidate_dir_returns_absolute_for_relative_data_dirs() {
        let dirs = DataDirs::at("designer-rel");
        assert!(
            dirs.candidates.is_relative(),
            "test premise: DataDirs root is relative"
        );
        let dir = make_candidate_dir(&dirs, "m4").expect("absolute path");
        assert!(dir.is_absolute(), "candidate dir must be absolute: {dir:?}");
        assert!(dir.parent().unwrap().ends_with("designer-rel/candidates/m4"));
    }

    #[test]
    fn make_candidate_dir_is_idempotent_on_absolute_data_dirs() {
        let tmp = tempdir().unwrap();
        let dirs = DataDirs::at(tmp.path().join("designer"));
        assert!(dirs.candidates.is_absolute());
        let dir = make_candidate_dir(&dirs, "m4").unwrap();
        assert!(dir.is_absolute());
        assert!(dir.starts_with(dirs.candidates.join("m4")));
    }

    #[test]
    fn parse_name_version_returns_none_for_unrecognized() {
        // No archive extension.
        assert_eq!(parse_name_version_from_url("https://x/foo-1.0"), None);
        // No version after dash.
        assert_eq!(parse_name_version_from_url("https://x/foo-bar.tar.gz"), None);
        // GitHub tag-style URLs (operator must --version explicitly).
        assert_eq!(
            parse_name_version_from_url("https://github.com/o/r/archive/refs/tags/v2.6.4.tar.gz"),
            None
        );
    }

    // ---- VerifyMode::Gpg happy path ----

    fn make_test_key() -> (pgp::composed::SignedSecretKey, String) {
        use pgp::composed::{ArmorOptions, KeyType, SecretKeyParamsBuilder};
        use pgp::crypto::hash::HashAlgorithm;
        use pgp::crypto::sym::SymmetricKeyAlgorithm;
        use pgp::types::{CompressionAlgorithm, SecretKeyTrait};
        use smallvec::smallvec;

        let mut rng = rand::thread_rng();
        let params = SecretKeyParamsBuilder::default()
            .key_type(KeyType::EdDSALegacy)
            .can_sign(true)
            .primary_user_id("designer recipe_gen test <t@example.invalid>".into())
            .preferred_symmetric_algorithms(smallvec![SymmetricKeyAlgorithm::AES256])
            .preferred_hash_algorithms(smallvec![HashAlgorithm::SHA2_256])
            .preferred_compression_algorithms(smallvec![CompressionAlgorithm::Uncompressed])
            .build()
            .unwrap();
        let secret = params.generate(&mut rng).unwrap();
        let signed_secret = secret.sign(&mut rng, String::new).unwrap();
        let public = signed_secret.public_key();
        let signed_public = public.sign(&mut rng, &signed_secret, String::new).unwrap();
        let armored = signed_public
            .to_armored_string(ArmorOptions::default())
            .unwrap();
        (signed_secret, armored)
    }

    fn sign_detached(signer: &pgp::composed::SignedSecretKey, data: &[u8]) -> String {
        use pgp::composed::{ArmorOptions, StandaloneSignature};
        use pgp::crypto::hash::HashAlgorithm;
        use pgp::packet::{SignatureConfig, SignatureType, Subpacket, SubpacketData};
        use pgp::types::PublicKeyTrait;

        let mut cfg = SignatureConfig::v4(
            SignatureType::Binary,
            signer.algorithm(),
            HashAlgorithm::SHA2_256,
        );
        cfg.hashed_subpackets = vec![Subpacket::regular(SubpacketData::SignatureCreationTime(
            std::time::SystemTime::now().into(),
        ))];
        cfg.unhashed_subpackets =
            vec![Subpacket::regular(SubpacketData::Issuer(signer.key_id()))];
        let sig = cfg
            .sign(signer, String::new, std::io::Cursor::new(data))
            .unwrap();
        StandaloneSignature::new(sig)
            .to_armored_string(ArmorOptions::default())
            .unwrap()
    }

    #[test]
    fn fetch_and_write_stub_gpg_happy_path_writes_pubkey_into_candidate() {
        // End-to-end: mint key, plant signed tarball, pass the
        // pubkey inline via VerifyMode::Gpg. Expect a candidate
        // dir with recipe.toml + sources.toml carrying the
        // verified sha256, AND upstream-key.asc carrying the
        // pubkey that vouched for the bytes.
        let tmp = tempdir().unwrap();
        let dirs = DataDirs::at(tmp.path().join("designer"));
        crate::init_data_dir(&dirs).unwrap();

        let body = b"signed-source-tarball-bytes\n";
        let src = tmp.path().join("foo-1.0.tar.gz");
        std::fs::write(&src, body).unwrap();
        let url = format!("file://{}", src.display());

        let (signer, armored_pubkey) = make_test_key();
        let sig_path = tmp.path().join("foo-1.0.tar.gz.sig");
        std::fs::write(&sig_path, sign_detached(&signer, body)).unwrap();
        let sig_url = format!("file://{}", sig_path.display());

        let outcome = fetch_and_write_stub(
            &dirs,
            &FetchSpec {
                name: "foo",
                url: &url,
                sha256: None,
                verify: VerifyMode::Gpg {
                    pubkey_armored: &armored_pubkey,
                    sig_url: Some(&sig_url),
                },
                version: Some("1.0"),
                description: "test stub",
                license_hint: "GPL-3.0-or-later",
            },
        )
        .unwrap();
        // Sha256 is the load-bearing future-rebuild gate.
        assert_eq!(outcome.sha256.len(), 64);
        let recipe_toml = std::fs::read_to_string(outcome.candidate_dir.join("recipe.toml"))
            .unwrap();
        assert!(recipe_toml.contains("name = \"foo\""), "{recipe_toml}");
        assert!(
            recipe_toml.contains("license_hint = \"GPL-3.0-or-later\""),
            "license_hint must land verbatim in the stub recipe: {recipe_toml}"
        );
        let sources_toml =
            std::fs::read_to_string(outcome.candidate_dir.join("sources.toml")).unwrap();
        assert!(sources_toml.contains(&outcome.sha256), "{sources_toml}");
        // Per-recipe trust artifact lands inside the candidate.
        let stored_key = std::fs::read_to_string(
            outcome.candidate_dir.join("upstream-key.asc"),
        )
        .expect("upstream-key.asc must be present in the candidate dir");
        assert!(
            stored_key.contains("-----BEGIN PGP PUBLIC KEY BLOCK-----"),
            "stored pubkey looks malformed: {stored_key:.80}..."
        );
    }

    #[test]
    fn fetch_and_write_stub_gpg_default_sig_url_appends_dot_sig() {
        let tmp = tempdir().unwrap();
        let dirs = DataDirs::at(tmp.path().join("designer"));
        crate::init_data_dir(&dirs).unwrap();

        let body = b"another tarball\n";
        let src = tmp.path().join("bar-2.0.tar.gz");
        std::fs::write(&src, body).unwrap();
        let url = format!("file://{}", src.display());

        let (signer, armored_pubkey) = make_test_key();
        let sig_path = tmp.path().join("bar-2.0.tar.gz.sig");
        std::fs::write(&sig_path, sign_detached(&signer, body)).unwrap();

        let outcome = fetch_and_write_stub(
            &dirs,
            &FetchSpec {
                name: "bar",
                url: &url,
                sha256: None,
                verify: VerifyMode::Gpg {
                    pubkey_armored: &armored_pubkey,
                    sig_url: None, // derive from url
                },
                version: Some("2.0"),
                description: "",
                license_hint: "BSD-2-Clause",
            },
        )
        .unwrap();
        assert_eq!(outcome.sha256.len(), 64);
        assert!(outcome.candidate_dir.join("upstream-key.asc").exists());
    }

    #[test]
    fn fetch_and_write_stub_gpg_wrong_key_surfaces_error() {
        // The pubkey supplied inline doesn't match the signing
        // key -- verification must fail and nothing must land in
        // the candidates tree.
        let tmp = tempdir().unwrap();
        let dirs = DataDirs::at(tmp.path().join("designer"));
        crate::init_data_dir(&dirs).unwrap();

        let body = b"signed-by-B\n";
        let src = tmp.path().join("foo-1.0.tar.gz");
        std::fs::write(&src, body).unwrap();
        let url = format!("file://{}", src.display());

        let (_unrelated_signer, armored_pubkey_a) = make_test_key();
        let (signer_b, _) = make_test_key();
        let sig_path = tmp.path().join("foo-1.0.tar.gz.sig");
        std::fs::write(&sig_path, sign_detached(&signer_b, body)).unwrap();

        let err = fetch_and_write_stub(
            &dirs,
            &FetchSpec {
                name: "foo",
                url: &url,
                sha256: None,
                verify: VerifyMode::Gpg {
                    pubkey_armored: &armored_pubkey_a,
                    sig_url: None,
                },
                version: Some("1.0"),
                description: "",
                license_hint: "Apache-2.0",
            },
        )
        .unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("gpg") || msg.contains("verify"), "{msg}");
    }

    #[test]
    fn recipe_contents_equal_detects_identical_and_divergent_trees() {
        let tmp = tempdir().unwrap();
        let a = tmp.path().join("a");
        let b = tmp.path().join("b");
        std::fs::create_dir_all(a.join("patches")).unwrap();
        std::fs::create_dir_all(b.join("patches")).unwrap();
        std::fs::write(a.join("recipe.toml"), b"name = \"m4\"\n").unwrap();
        std::fs::write(b.join("recipe.toml"), b"name = \"m4\"\n").unwrap();
        std::fs::write(a.join("patches").join("series"), b"").unwrap();
        std::fs::write(b.join("patches").join("series"), b"").unwrap();
        assert!(recipe_contents_equal(&a, &b).unwrap());

        // One byte differs -> not equal.
        std::fs::write(b.join("recipe.toml"), b"name = \"m5\"\n").unwrap();
        assert!(!recipe_contents_equal(&a, &b).unwrap());

        // Extra file in one tree -> not equal.
        std::fs::write(b.join("recipe.toml"), b"name = \"m4\"\n").unwrap();
        std::fs::write(b.join("overrides.toml"), b"[build]\n").unwrap();
        assert!(!recipe_contents_equal(&a, &b).unwrap());
    }
}
