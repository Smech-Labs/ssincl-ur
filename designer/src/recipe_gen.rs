//! Stub recipe writer + per-recipe TOML mutation helpers.
//!
//! Designer doesn't have a real recipe generator yet, but the
//! `add-seed --from-url` flow needs *some* recipe on disk so the
//! runner can dispatch the seed immediately. The "stub" is the
//! minimum the autobuilder will accept: a single `recipe.toml`
//! with `[recipe]` identity, one `[[source]]` pointing at the
//! operator's URL with the verified sha256, an empty `patches/`
//! subdir, and `[build_deps].needed = ["filesystem"]`.
//!
//! The autobuilder probes auto-detect the build system (autotools /
//! cmake / meson / cargo / ...) so a stub like this is usable for
//! any project with a standard layout. Projects that need
//! probe-specific args or patches fail their first attempt and the
//! operator iterates from a real candidate dir.
//!
//! Edits route through [`write_recipe_doc`], which round-trips a
//! `toml_edit::DocumentMut` -- comments and all -- into the single
//! canonicalizer ([`crate::recipe_fmt`]). Recipes built from scratch go
//! through [`write_recipe_value`] instead, where there is nothing to
//! preserve. The distinction is the whole point: `toml::Value` drops
//! comments at parse time, so an edit that went through it handed the
//! canonicalizer a document with none left to keep, and F6 was
//! unsatisfiable no matter how carefully `recipe_fmt` behaved.
//! Both writers guarantee the recipes.md F1-F6 form
//! (R1 section order, N-V-R / source / patch key order, single-space
//! `=`, one-per-line `[*_deps]`) on every stub and mutation, identical
//! to what `designer lint` enforces. Recipe mutation helpers
//! (`add_build_dep`, `stamp_probe_args`, `set_overrides_build_serial`)
//! need not preserve order themselves -- the canonicalizer re-derives
//! it.

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use toml_edit::{DocumentMut, Item, Table};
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
    /// Optional one-line description: end-user text answering "what
    /// does this package do" (`pkg info`/`pkg search` render it
    /// verbatim). Functionality only -- provenance, verification
    /// notes, and dep-rationale belong in [[source]] comments or the
    /// commit message, never here (docs/design/recipes.md, L10/L11).
    /// Empty if the operator didn't provide one.
    pub description: &'a str,
    /// Required SPDX license expression. Operators must supply a
    /// real value -- the scaffolder refuses an empty string. No
    /// placeholder ("UNKNOWN", "TBD") is written; that just
    /// pushes the problem downstream. autobuilder-license still
    /// re-scans on every build and may propose a refinement; this
    /// hint is the authoritative starting point.
    pub license_hint: &'a str,
}

/// Verification policy for [`fetch_and_write_stub`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyMode<'a> {
    Auto,
    None,
    Gpg {
        pubkey_armored: &'a str,
        sig_url: Option<&'a str>,
    },
}

#[derive(Debug, Clone)]
pub struct FetchSpec<'a> {
    pub name: &'a str,
    pub url: &'a str,
    pub sha256: Option<&'a str>,
    pub verify: VerifyMode<'a>,
    pub version: Option<&'a str>,
    /// Same contract as [`StubRecipe::description`]: end-user
    /// functionality, never provenance.
    pub description: &'a str,
    pub license_hint: &'a str,
}

#[derive(Debug, Clone)]
pub struct FetchAndWriteOutcome {
    pub candidate_dir: PathBuf,
    pub sha256: String,
    pub size: u64,
    /// The pin-time upstream signature attestation, present only when
    /// verification ran in GPG mode and produced a good signature. The
    /// build path never re-checks it; the caller records this fact in
    /// designer's journal (its source of truth) so it is durable and
    /// auditable, and a later slice propagates it into the signed
    /// manifest. See docs/design/upstream-signature-attestation.md.
    pub attestation: Option<SourceAttestation>,
}

/// A pin-time provenance fact: the source bytes at `sha256` carried a
/// good detached signature from `key_fpr`. `sig_created` is the
/// signature packet's creation time (RFC3339), absent when the packet
/// omitted it. Bound to the source by its `sha256`, so after a version
/// bump it re-associates only if the new bytes are re-verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceAttestation {
    pub source_name: String,
    pub sha256: String,
    pub verified_by: String,
    pub key_fpr: String,
    pub sig_created: Option<String>,
}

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

    let mut staged_pubkey_path: Option<std::path::PathBuf> = None;
    let mut staged_pubkey_armored: Option<&str> = None;
    let derived_sig_url: String;
    // GPG takes precedence over a supplied sha256: the signature is the
    // trust root and derives the pin. A separately-supplied sha256 is
    // cross-checked against the signed bytes after the fetch, never used
    // to silently bypass the signature (the old (Some(sha), _) arm did
    // exactly that -- an upstream-key.asc plus a sha256 skipped GPG).
    let verification = match (spec.sha256, spec.verify) {
        (_, VerifyMode::Gpg { pubkey_armored, sig_url }) => {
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
        (Some(sha), _) => pkg_fetch::Verification::KnownSha256 { sha256: sha },
        (None, VerifyMode::Auto) => pkg_fetch::Verification::Auto,
        (None, VerifyMode::None) => pkg_fetch::Verification::None,
    };

    let work_path = dirs.work.join(format!("{}.bin", Ulid::new()));
    let result = pkg_fetch::fetch(&pkg_fetch::FetchRequest {
        url: spec.url,
        verification,
        destination: &work_path,
        max_bytes: None,
        // TODO(designer): pass the allowed-hosts list from
        // data/designer/upstream/policy.toml. It matters most for
        // VerifyMode::None, where nothing else pins the bytes and a
        // redirect off the checked host is otherwise invisible.
        allowed_hosts: None,
    });
    let _ = std::fs::remove_file(&work_path);
    if let Some(p) = staged_pubkey_path.as_ref() {
        let _ = std::fs::remove_file(p);
    }
    let fetched = result.map_err(|e| Error::ConfigInvalid {
        field: "fetch",
        reason: format!("{e}"),
    })?;

    // Fail-closed: in GPG mode a separately-supplied sha256 must agree
    // with the signed bytes. A mismatch means the pin and the signature
    // disagree -- surface it rather than silently trusting either.
    if matches!(spec.verify, VerifyMode::Gpg { .. }) {
        if let Some(expected) = spec.sha256 {
            if !fetched.sha256.eq_ignore_ascii_case(expected.trim()) {
                return Err(Error::ConfigInvalid {
                    field: "sha256",
                    reason: format!(
                        "operator sha256 {expected} disagrees with the \
                         GPG-verified bytes ({})",
                        fetched.sha256
                    ),
                });
            }
        }
    }

    // Capture the pin-time verification result instead of discarding it.
    // Only gpg_sig carries a signature to attest; the sha256-based modes
    // have no signer, so no attestation. The fingerprint is the tail of
    // the outcome's `gpg:<fpr>` source string (a documented contract).
    let attestation = match &fetched.verification {
        pkg_fetch::VerificationOutcome::Verified {
            method,
            source,
            sig_created,
        } if *method == "gpg_sig" => Some(SourceAttestation {
            source_name: spec.name.to_string(),
            sha256: fetched.sha256.clone(),
            verified_by: "gpg".to_string(),
            key_fpr: source.strip_prefix("gpg:").unwrap_or(source).to_string(),
            sig_created: sig_created.clone(),
        }),
        _ => None,
    };

    let (parsed_name, parsed_version) = parse_name_version_from_url(spec.url)
        .unwrap_or_else(|| (spec.name.to_string(), "0.0.0".into()));
    let version_str = spec.version.unwrap_or(&parsed_version);
    let _ = parsed_name;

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

    if let Some(armored) = staged_pubkey_armored {
        std::fs::write(candidate_dir.join("upstream-key.asc"), armored)?;
    }

    Ok(FetchAndWriteOutcome {
        candidate_dir,
        sha256: fetched.sha256,
        size: fetched.size,
        attestation,
    })
}

/// Re-verify one already-pinned remote source against a recipe's
/// `upstream-key.asc` and return its attestation fact. Unlike
/// [`fetch_and_write_stub`] this writes nothing to the recipe -- it is
/// the backfill/re-verify-on-bump path (the attestation-gap sweep) that
/// records the returned fact in the journal.
///
/// Fails closed: the detached signature is fetched from the `<url>.sig`
/// convention (the same default the scaffolder uses), verified against
/// `keyring`, and the re-fetched bytes must hash to `expected_sha` (the
/// recipe's pinned sha256) -- a missing sig, wrong key, or hash drift is
/// an error, never a silently-empty attestation.
pub fn reverify_source(
    dirs: &DataDirs,
    source_name: &str,
    url: &str,
    keyring: &Path,
    expected_sha: &str,
) -> Result<SourceAttestation, Error> {
    std::fs::create_dir_all(&dirs.work)?;
    let sig_url = format!("{url}.sig");
    let work_path = dirs.work.join(format!("{}.bin", Ulid::new()));
    let result = pkg_fetch::fetch(&pkg_fetch::FetchRequest {
        url,
        verification: pkg_fetch::Verification::GpgSig {
            sig_url: &sig_url,
            keyring,
        },
        destination: &work_path,
        max_bytes: None,
        allowed_hosts: None,
    });
    let _ = std::fs::remove_file(&work_path);
    let fetched = result.map_err(|e| Error::ConfigInvalid {
        field: "reverify",
        reason: format!("{e}"),
    })?;
    if !fetched.sha256.eq_ignore_ascii_case(expected_sha.trim()) {
        return Err(Error::ConfigInvalid {
            field: "reverify",
            reason: format!(
                "re-fetched sha {} does not match the recipe's pinned sha {expected_sha}",
                fetched.sha256
            ),
        });
    }
    match &fetched.verification {
        pkg_fetch::VerificationOutcome::Verified {
            method,
            source,
            sig_created,
        } if *method == "gpg_sig" => Ok(SourceAttestation {
            source_name: source_name.to_string(),
            sha256: fetched.sha256,
            verified_by: "gpg".to_string(),
            key_fpr: source.strip_prefix("gpg:").unwrap_or(source).to_string(),
            sig_created: sig_created.clone(),
        }),
        _ => Err(Error::ConfigInvalid {
            field: "reverify",
            reason: "source did not gpg-verify against upstream-key.asc".to_string(),
        }),
    }
}

/// Write a stub recipe into a fresh candidate directory under
/// `<dirs.candidates>/<name>/<ulid>/`. Returns the absolute path
/// to the candidate directory.
///
/// Emits a single `recipe.toml` plus an empty `patches/` directory.
/// `recipe.toml` carries the entire recipe (identity + source +
/// build_deps) in the canonical R1 order.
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

    let mut doc = toml::value::Table::new();
    let mut recipe_tbl = toml::value::Table::new();
    recipe_tbl.insert("name".to_string(), toml::Value::String(recipe.name.to_string()));
    recipe_tbl.insert("version".to_string(), toml::Value::String(recipe.version.to_string()));
    recipe_tbl.insert("release".to_string(), toml::Value::Integer(recipe.release as i64));
    recipe_tbl.insert("description".to_string(), toml::Value::String(recipe.description.to_string()));
    recipe_tbl.insert("license_hint".to_string(), toml::Value::String(recipe.license_hint.to_string()));
    doc.insert("recipe".to_string(), toml::Value::Table(recipe_tbl));

    let mut source_tbl = toml::value::Table::new();
    source_tbl.insert("name".to_string(), toml::Value::String(recipe.name.to_string()));
    source_tbl.insert("url".to_string(), toml::Value::String(recipe.url.to_string()));
    source_tbl.insert("sha256".to_string(), toml::Value::String(recipe.sha256.to_string()));
    source_tbl.insert("unpack_to".to_string(), toml::Value::String(".".to_string()));
    doc.insert(
        "source".to_string(),
        toml::Value::Array(vec![toml::Value::Table(source_tbl)]),
    );

    // [build_deps] defaults to needed=["filesystem"] -- a fresh
    // stub must be promote-eligible without manual editing: the
    // promote gate refuses a recipe whose closure doesn't reach
    // `filesystem`, otherwise the manifest fabricates the FHS
    // skeleton dirs and conflicts at compose time. Stage0 recipes
    // override this; everything else needs filesystem.
    let mut build_deps = toml::value::Table::new();
    build_deps.insert(
        "needed".to_string(),
        toml::Value::Array(vec![toml::Value::String("filesystem".to_string())]),
    );
    build_deps.insert("host_only".to_string(), toml::Value::Array(Vec::new()));
    doc.insert("build_deps".to_string(), toml::Value::Table(build_deps));

    write_recipe_value(&candidate_dir, &toml::Value::Table(doc))?;
    let _ = recipe.size;
    Ok(candidate_dir)
}

/// Try to extract a `(name, version)` pair from a URL's filename
/// component.
pub fn parse_name_version_from_url(url: &str) -> Option<(String, String)> {
    let filename = url
        .split_once('?')
        .map(|(a, _)| a)
        .unwrap_or(url)
        .rsplit('/')
        .next()?;
    let stem = strip_archive_ext(filename)?;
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
/// with a single-file mutation applied to `recipe.toml`.
pub fn set_overrides_build_serial(
    dirs: &DataDirs,
    src_recipe_dir: &Path,
    name: &str,
    serial: bool,
) -> Result<PathBuf, Error> {
    let (candidate_dir, mut doc) = clone_and_load_recipe(dirs, src_recipe_dir, name)?;
    let root = recipe_root_table(&mut doc, &candidate_dir)?;
    let build = root.entry("build").or_insert_with(toml_edit::table);
    let build_tbl = build.as_table_mut().ok_or_else(|| Error::ConfigInvalid {
        field: "recipe.toml [build]",
        reason: format!(
            "[build] in {} is not a table",
            candidate_dir.join("recipe.toml").display()
        ),
    })?;
    set_value_keeping_decor(build_tbl.entry("serial").or_insert(Item::None), serial);
    write_recipe_doc(&candidate_dir, &doc)?;
    Ok(candidate_dir)
}

/// Clone an existing recipe directory into a fresh candidate dir with
/// `[build] hardening = <hardening>` stamped into `recipe.toml`. The
/// bootstrap toolchain escape hatch (glibc/gcc/binutils cannot
/// FORTIFY/CET themselves): `hardening = false` drops the security
/// floor for that recipe while keeping the ISA/opt baseline. See
/// docs/design/toolchain-flags.md and docs/design/probe-config.md.
pub fn set_overrides_build_hardening(
    dirs: &DataDirs,
    src_recipe_dir: &Path,
    name: &str,
    hardening: bool,
) -> Result<PathBuf, Error> {
    let (candidate_dir, mut doc) = clone_and_load_recipe(dirs, src_recipe_dir, name)?;
    let root = recipe_root_table(&mut doc, &candidate_dir)?;
    let build = root.entry("build").or_insert_with(toml_edit::table);
    let build_tbl = build.as_table_mut().ok_or_else(|| Error::ConfigInvalid {
        field: "recipe.toml [build]",
        reason: format!(
            "[build] in {} is not a table",
            candidate_dir.join("recipe.toml").display()
        ),
    })?;
    set_value_keeping_decor(build_tbl.entry("hardening").or_insert(Item::None), hardening);
    write_recipe_doc(&candidate_dir, &doc)?;
    Ok(candidate_dir)
}

pub fn stamp_probe_args(
    dirs: &DataDirs,
    src_recipe_dir: &Path,
    name: &str,
    probe_args: &BTreeMap<String, Vec<String>>,
    replace: bool,
) -> Result<PathBuf, Error> {
    let (candidate_dir, mut doc) = clone_and_load_recipe(dirs, src_recipe_dir, name)?;
    let root = recipe_root_table(&mut doc, &candidate_dir)?;
    let pa = root.entry("probe_args").or_insert_with(toml_edit::table);
    let pa_tbl = pa.as_table_mut().ok_or_else(|| Error::ConfigInvalid {
        field: "recipe.toml [probe_args]",
        reason: format!(
            "[probe_args] in {} is not a table",
            candidate_dir.join("recipe.toml").display()
        ),
    })?;
    for (probe, args) in probe_args {
        let mut merged: Vec<String> = if replace {
            Vec::new()
        } else {
            match pa_tbl.get(probe).map(|i| i.as_array()) {
                Some(Some(existing)) => existing
                    .iter()
                    .map(|v| {
                        v.as_str().map(str::to_string).ok_or(Error::ConfigInvalid {
                            field: "recipe.toml [probe_args]",
                            reason: "every existing entry must be a string".into(),
                        })
                    })
                    .collect::<Result<_, _>>()?,
                Some(None) => {
                    return Err(Error::ConfigInvalid {
                        field: "recipe.toml [probe_args]",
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
        let arr: toml_edit::Array = merged.into_iter().collect();
        set_value_keeping_decor(pa_tbl.entry(probe).or_insert(Item::None), arr);
    }
    write_recipe_doc(&candidate_dir, &doc)?;
    Ok(candidate_dir)
}

/// Clone `src_recipe_dir` into a fresh candidate dir, ensure
/// `patches/` exists, then read and parse the candidate's
/// `recipe.toml`. Shared by every per-recipe mutation helper.
fn clone_and_load_recipe(
    dirs: &DataDirs,
    src_recipe_dir: &Path,
    name: &str,
) -> Result<(PathBuf, DocumentMut), Error> {
    if !src_recipe_dir.join("recipe.toml").is_file() {
        return Err(Error::ConfigInvalid {
            field: "recipe.toml",
            reason: format!(
                "{} has no recipe.toml; refusing to mutate",
                src_recipe_dir.display()
            ),
        });
    }
    let candidate_dir = make_candidate_dir(dirs, name)?;
    clone_dir_contents(src_recipe_dir, &candidate_dir)?;
    std::fs::create_dir_all(candidate_dir.join("patches"))?;

    let recipe_path = candidate_dir.join("recipe.toml");
    let bytes = std::fs::read(&recipe_path)?;
    let text = std::str::from_utf8(&bytes).map_err(|_| Error::ConfigInvalid {
        field: "recipe.toml",
        reason: format!("{} is not UTF-8", recipe_path.display()),
    })?;
    let doc: DocumentMut = text.parse().map_err(|e| Error::ConfigInvalid {
        field: "recipe.toml",
        reason: format!("parse {}: {e}", recipe_path.display()),
    })?;
    Ok((candidate_dir, doc))
}

fn recipe_root_table<'a>(
    doc: &'a mut DocumentMut,
    _candidate_dir: &Path,
) -> Result<&'a mut Table, Error> {
    Ok(doc.as_table_mut())
}

/// Replace a value while keeping its decor -- the whitespace and any
/// same-line trailing comment belong to the line, not to the value
/// being swapped in, and `recipe_fmt` reads them back out of the
/// suffix when it re-emits.
fn set_value_keeping_decor(item: &mut Item, new: impl Into<toml_edit::Value>) {
    let new = new.into();
    match item.as_value_mut() {
        Some(old) => {
            let decor = old.decor().clone();
            *old = new;
            *old.decor_mut() = decor;
        }
        None => *item = Item::Value(new),
    }
}

/// Write `recipe.toml` in canonical F1-F6 form via the single
/// canonicalizer ([`crate::recipe_fmt`]), so designer-written stubs and
/// the `designer lint` gate agree byte-for-byte.
fn write_recipe_doc(candidate_dir: &Path, doc: &DocumentMut) -> Result<(), Error> {
    let text = crate::recipe_fmt::format_recipe(&doc.to_string())?;
    write_atomic(&candidate_dir.join("recipe.toml"), text.as_bytes())
}

/// Write a recipe built from scratch, where there are no comments to
/// carry. The edit paths use [`write_recipe_doc`], which round-trips
/// through `toml_edit` so an author's comments survive.
fn write_recipe_value(candidate_dir: &Path, doc: &toml::Value) -> Result<(), Error> {
    let text = render_recipe_doc(doc)?;
    write_atomic(&candidate_dir.join("recipe.toml"), text.as_bytes())
}

/// Serialize `doc` to TOML and run it through
/// [`crate::recipe_fmt::format_recipe`], yielding canonical recipe.toml
/// text: R1 section order, F1 key order (N-V-R for `[recipe]`,
/// name/url/sha256 for `[[source]]`, file/strip/stage for `[[patch]]`),
/// single-space `=`, and one-per-line `[*_deps]` arrays. Replaces the
/// crate's former hand-rolled section serializer; the format contract
/// now lives in one place.
fn render_recipe_doc(doc: &toml::Value) -> Result<String, Error> {
    let serialized = toml::to_string(doc).map_err(|e| Error::ConfigInvalid {
        field: "recipe.toml",
        reason: format!("serialize: {e}"),
    })?;
    crate::recipe_fmt::format_recipe(&serialized)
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
    let mut doc: DocumentMut = text.parse().map_err(|e| Error::ConfigInvalid {
        field: "recipe.toml",
        reason: format!("parse {}: {e}", src_recipe_path.display()),
    })?;
    mutate_build_deps(&mut doc, dep)?;

    let candidate_dir = make_candidate_dir(dirs, name)?;
    clone_dir_contents(src_recipe_dir, &candidate_dir)?;
    std::fs::create_dir_all(candidate_dir.join("patches"))?;
    write_recipe_doc(&candidate_dir, &doc)?;
    Ok(candidate_dir)
}

/// Clone an existing recipe directory into a fresh candidate dir.
///
/// When `bump_release` is set, `[recipe].release` is incremented by
/// one in the clone (and the recipe is re-emitted in canonical R1
/// order) so the redo lands a distinct N-V-R that supersedes the
/// already-built artifact. When clear, the recipe is cloned verbatim
/// byte-for-byte. Returns the candidate dir plus the new release when
/// a bump was applied.
pub fn redo_from_recipe(
    dirs: &DataDirs,
    name: &str,
    src_recipe_dir: &Path,
    bump_release: bool,
) -> Result<(PathBuf, Option<u32>), Error> {
    let src_recipe_path = src_recipe_dir.join("recipe.toml");
    let bytes = std::fs::read(&src_recipe_path)?;
    let text = std::str::from_utf8(&bytes).map_err(|_| Error::ConfigInvalid {
        field: "recipe.toml",
        reason: format!("{} is not UTF-8", src_recipe_path.display()),
    })?;
    let mut doc: DocumentMut = text.parse().map_err(|e| Error::ConfigInvalid {
        field: "recipe.toml",
        reason: format!("parse {}: {e}", src_recipe_path.display()),
    })?;

    let candidate_dir = make_candidate_dir(dirs, name)?;
    clone_dir_contents(src_recipe_dir, &candidate_dir)?;
    std::fs::create_dir_all(candidate_dir.join("patches"))?;
    let bumped = if bump_release {
        let next = bump_recipe_release(&mut doc, &candidate_dir)?;
        write_recipe_doc(&candidate_dir, &doc)?;
        Some(next)
    } else {
        None
    };
    Ok((candidate_dir, bumped))
}

/// Clone an existing recipe directory into a fresh candidate dir,
/// stamping `[recipe].release` to an absolute value (and re-emitting
/// the recipe in canonical order). Unlike [`redo_from_recipe`], which
/// increments the source's own release by one, this writes a release
/// computed elsewhere -- the registry-import flow derives it from the
/// canonical tree (one past the promoted release, or 1 when the
/// package is not yet in the registry).
pub fn clone_recipe_with_release(
    dirs: &DataDirs,
    name: &str,
    src_recipe_dir: &Path,
    release: u32,
) -> Result<PathBuf, Error> {
    let src_recipe_path = src_recipe_dir.join("recipe.toml");
    let bytes = std::fs::read(&src_recipe_path)?;
    let text = std::str::from_utf8(&bytes).map_err(|_| Error::ConfigInvalid {
        field: "recipe.toml",
        reason: format!("{} is not UTF-8", src_recipe_path.display()),
    })?;
    let mut doc: DocumentMut = text.parse().map_err(|e| Error::ConfigInvalid {
        field: "recipe.toml",
        reason: format!("parse {}: {e}", src_recipe_path.display()),
    })?;

    let candidate_dir = make_candidate_dir(dirs, name)?;
    clone_dir_contents(src_recipe_dir, &candidate_dir)?;
    std::fs::create_dir_all(candidate_dir.join("patches"))?;
    set_recipe_release(&mut doc, &candidate_dir, release)?;
    write_recipe_doc(&candidate_dir, &doc)?;
    Ok(candidate_dir)
}

/// Stamp `[recipe].release` to an absolute value in `doc`. Requires an
/// existing integer release (matching [`bump_recipe_release`]'s
/// strictness) so a malformed recipe is rejected loudly rather than
/// silently gaining a release key.
fn set_recipe_release(
    doc: &mut DocumentMut,
    candidate_dir: &Path,
    release: u32,
) -> Result<(), Error> {
    let root = recipe_root_table(doc, candidate_dir)?;
    let recipe = root
        .get_mut("recipe")
        .and_then(Item::as_table_mut)
        .ok_or_else(|| Error::ConfigInvalid {
            field: "recipe.toml [recipe]",
            reason: format!(
                "[recipe] in {} is missing or not a table",
                candidate_dir.join("recipe.toml").display()
            ),
        })?;
    let item = recipe
        .get_mut("release")
        .filter(|i| i.as_integer().is_some())
        .ok_or_else(|| Error::ConfigInvalid {
            field: "recipe.toml [recipe].release",
            reason: format!(
                "[recipe].release in {} is missing or not an integer",
                candidate_dir.join("recipe.toml").display()
            ),
        })?;
    set_value_keeping_decor(item, release as i64);
    Ok(())
}

/// Set description/homepage/summary on a cloned candidate's
/// `recipe.toml` via [`crate::recipe_fmt::set_recipe_meta`],
/// rewriting it atomically in canonical form. No-op when all are
/// `None`.
pub fn set_candidate_meta(
    candidate_dir: &Path,
    description: Option<&str>,
    homepage: Option<&str>,
    summary: Option<&str>,
) -> Result<(), Error> {
    if description.is_none() && homepage.is_none() && summary.is_none() {
        return Ok(());
    }
    let path = candidate_dir.join("recipe.toml");
    let bytes = std::fs::read(&path)?;
    let text = std::str::from_utf8(&bytes).map_err(|_| Error::ConfigInvalid {
        field: "recipe.toml",
        reason: format!("{} is not UTF-8", path.display()),
    })?;
    let out = crate::recipe_fmt::set_recipe_meta(text, description, homepage, summary)?;
    write_atomic(&path, out.as_bytes())
}

/// Increment `[recipe].release` by one in `doc`, returning the new
/// value.
fn bump_recipe_release(doc: &mut DocumentMut, candidate_dir: &Path) -> Result<u32, Error> {
    let root = recipe_root_table(doc, candidate_dir)?;
    let recipe = root
        .get_mut("recipe")
        .and_then(Item::as_table_mut)
        .ok_or_else(|| Error::ConfigInvalid {
            field: "recipe.toml [recipe]",
            reason: format!(
                "[recipe] in {} is missing or not a table",
                candidate_dir.join("recipe.toml").display()
            ),
        })?;
    let item = recipe
        .get_mut("release")
        .filter(|i| i.as_integer().is_some())
        .ok_or_else(|| Error::ConfigInvalid {
            field: "recipe.toml [recipe].release",
            reason: format!(
                "[recipe].release in {} is missing or not an integer",
                candidate_dir.join("recipe.toml").display()
            ),
        })?;
    let next = item.as_integer().unwrap_or(0) + 1;
    set_value_keeping_decor(item, next);
    Ok(next as u32)
}

pub(crate) fn clone_dir_contents(src: &Path, dst: &Path) -> Result<(), Error> {
    std::fs::create_dir_all(dst)?;
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        let from = entry.path();
        let to = dst.join(entry.file_name());
        if kind.is_dir() {
            clone_dir_contents(&from, &to)?;
        } else if kind.is_file() {
            let bytes = std::fs::read(&from)?;
            write_atomic(&to, &bytes)?;
            // Preserve the source mode -- a vendored executable (a
            // hand-rolled `configure`, helper scripts the build
            // invokes) must stay +x, and autobuilder-core's source
            // digest tracks the exec bit, so a clone that drops it
            // produces a different source identity.
            std::fs::set_permissions(&to, entry.metadata()?.permissions())?;
        }
    }
    Ok(())
}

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
    out: &mut BTreeMap<PathBuf, (bool, Vec<u8>)>,
) -> Result<(), Error> {
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        let from = entry.path();
        let rel_child = rel.join(entry.file_name());
        if kind.is_dir() {
            collect_recipe_files(&from, rel_child, out)?;
        } else if kind.is_file() {
            // Track the exec bit alongside content: a mutation that
            // only flips +x (or a clone that drops it) is a real
            // change, since autobuilder-core's source digest keys on
            // it. Compares by the same X/F unit the digest uses.
            let exec = entry.metadata()?.permissions().mode() & 0o111 != 0;
            out.insert(rel_child, (exec, std::fs::read(&from)?));
        }
    }
    Ok(())
}

fn mutate_build_deps(doc: &mut DocumentMut, dep: &str) -> Result<(), Error> {
    let root = doc.as_table_mut();
    let bd = root.entry("build_deps").or_insert_with(toml_edit::table);
    let bd_table = bd.as_table_mut().ok_or(Error::ConfigInvalid {
        field: "recipe.toml[build_deps]",
        reason: "must be a table".into(),
    })?;
    let needed = bd_table
        .entry("needed")
        .or_insert_with(|| Item::Value(toml_edit::Array::new().into()));
    let existing = needed.as_array().ok_or(Error::ConfigInvalid {
        field: "recipe.toml[build_deps].needed",
        reason: "must be an array of strings".into(),
    })?;
    let mut names: Vec<String> = Vec::with_capacity(existing.len() + 1);
    for v in existing.iter() {
        let s = v.as_str().ok_or(Error::ConfigInvalid {
            field: "recipe.toml[build_deps].needed",
            reason: "every entry must be a string".into(),
        })?;
        names.push(s.to_string());
    }
    names.push(dep.to_string());
    names.sort();
    names.dedup();
    let arr: toml_edit::Array = names.into_iter().collect();
    set_value_keeping_decor(needed, arr);
    Ok(())
}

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

    const SHA: &str =
        "63aede5c6d33b6d9b13511cd0be2cac046f2e70fd0a07aa9573a04a82783af96";

    #[test]
    fn write_stub_creates_recipe_toml_and_patches_dir() {
        let tmp = tempdir().unwrap();
        let dirs = DataDirs::at(tmp.path().join("designer"));
        crate::init_data_dir(&dirs).unwrap();
        let recipe = StubRecipe {
            name: "m4",
            version: "1.4.19",
            release: 1,
            url: "https://ftp.gnu.org/gnu/m4/m4-1.4.19.tar.xz",
            sha256: SHA,
            size: 1654908,
            description: "GNU m4 macro processor",
            license_hint: "GPL-3.0-or-later",
        };
        let dir = write_stub(&dirs, &recipe).unwrap();
        assert!(dir.starts_with(&dirs.candidates));
        assert!(dir.join("recipe.toml").is_file());
        assert!(!dir.join("sources.toml").exists());
        assert!(!dir.join("overrides.toml").exists());
        assert!(dir.join("patches").is_dir());

        let body = std::fs::read_to_string(dir.join("recipe.toml")).unwrap();
        assert!(body.contains("name = \"m4\""));
        assert!(body.contains("version = \"1.4.19\""));
        assert!(body.contains("release = 1"));
        assert!(body.contains("license_hint = \"GPL-3.0-or-later\""));
        assert!(body.contains("[[source]]"));
        assert!(body.contains("needed = [\n    \"filesystem\",\n]"));

        // The dispatcher's real loader must accept it -- this is
        // the contract that gates designer-generated stubs.
        let tree = autobuilder_core::UpstreamTree::load(&dir)
            .expect("autobuilder-core must accept designer's candidate dir");
        assert_eq!(tree.sources.sources.len(), 1);
        assert_eq!(tree.sources.sources[0].name, "m4");
        assert_eq!(
            tree.sources.sources[0].remote_url(),
            Some("https://ftp.gnu.org/gnu/m4/m4-1.4.19.tar.xz")
        );
        assert_eq!(tree.sources.sources[0].sha256, SHA);
        assert!(tree.patches.patches.is_empty());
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
        );
        autobuilder_core::UpstreamTree::load(&dir)
            .expect("toml-escaped description must round-trip through the loader");
    }

    #[test]
    fn set_overrides_build_hardening_stamps_the_flag_and_loads() {
        let tmp = tempdir().unwrap();
        let dirs = DataDirs::at(tmp.path().join("designer"));
        crate::init_data_dir(&dirs).unwrap();
        let recipe = StubRecipe {
            name: "glibc",
            version: "2.42",
            release: 1,
            url: "https://ftp.gnu.org/gnu/glibc/glibc-2.42.tar.xz",
            sha256: SHA,
            size: 1,
            description: "GNU C Library",
            license_hint: "LGPL-2.1-or-later",
        };
        let src = write_stub(&dirs, &recipe).unwrap();
        let out = set_overrides_build_hardening(&dirs, &src, "glibc", false).unwrap();
        assert_ne!(out, src);
        let body = std::fs::read_to_string(out.join("recipe.toml")).unwrap();
        let parsed: toml::Value = toml::from_str(&body).unwrap();
        assert_eq!(parsed["build"]["hardening"].as_bool(), Some(false));
        // The autobuilder loader must accept the [build] hardening
        // override -- the cross-crate contract for the new field.
        autobuilder_core::UpstreamTree::load(&out)
            .expect("autobuilder-core must accept [build] hardening = false");
    }

    #[test]
    fn write_stub_serializes_hostile_fields_via_toml() {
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
            assert!(msg.contains("license_hint"), "input {bad:?} got: {msg}");
        }
    }

    #[test]
    fn write_stub_emits_canonical_section_order() {
        // R1: [recipe] first, [[source]] second, [build_deps]
        // after the array-of-tables block. The writer must NOT
        // depend on BTreeMap iteration order of a toml::Value
        // because that puts [build_deps] before [recipe] (alpha).
        let tmp = tempdir().unwrap();
        let dirs = DataDirs::at(tmp.path().join("designer"));
        crate::init_data_dir(&dirs).unwrap();
        let r = StubRecipe {
            name: "foo",
            version: "1.0",
            release: 1,
            url: "https://x/foo-1.0.tar.gz",
            sha256: &"a".repeat(64),
            size: 1,
            description: "",
            license_hint: "MIT",
        };
        let dir = write_stub(&dirs, &r).unwrap();
        let body = std::fs::read_to_string(dir.join("recipe.toml")).unwrap();
        let r_pos = body.find("[recipe]").unwrap();
        let s_pos = body.find("[[source]]").unwrap();
        let bd_pos = body.find("[build_deps]").unwrap();
        assert!(r_pos < s_pos, "[recipe] must precede [[source]]: {body}");
        assert!(s_pos < bd_pos, "[[source]] must precede [build_deps]: {body}");

        // Keys within a section keep their authored order, not the
        // toml crate's alphabetical BTreeMap order (which would sort
        // release before version). Guards the `preserve_order`
        // feature against silent removal.
        let name_pos = body.find("name =").unwrap();
        let version_pos = body.find("version =").unwrap();
        let release_pos = body.find("release =").unwrap();
        assert!(
            name_pos < version_pos && version_pos < release_pos,
            "recipe keys must stay name -> version -> release: {body}"
        );
        // [*_deps] arrays render one-per-line (F4) via recipe_fmt.
        assert!(
            body.contains("needed = [\n    \"filesystem\",\n]"),
            "build_deps.needed must be a one-per-line array: {body}"
        );
    }

    #[test]
    fn render_repins_scrambled_recipe_keys_to_nvr() {
        // A recipe that arrives alphabetized (the old regression
        // shape: description, license_hint, name, release, version)
        // must be rewritten N-V-R regardless of input order.
        let scrambled = "\
[recipe]
description = \"d\"
license_hint = \"MIT\"
name = \"foo\"
release = 2
version = \"1.0\"
";
        let doc: toml::Value = toml::from_str(scrambled).unwrap();
        let out = render_recipe_doc(&doc).unwrap();
        let name_pos = out.find("name =").unwrap();
        let version_pos = out.find("version =").unwrap();
        let release_pos = out.find("release =").unwrap();
        assert!(
            name_pos < version_pos && version_pos < release_pos,
            "scrambled [recipe] must be re-pinned to name -> version -> release: {out}"
        );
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
license_hint = "GPL-3.0-or-later"

[[source]]
name = "main"
url = "https://example.invalid/m4.tar.gz"
sha256 = "63aede5c6d33b6d9b13511cd0be2cac046f2e70fd0a07aa9573a04a82783af96"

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
        assert!(
            body.contains("needed = [\"readline\", \"zlib\"]")
                || body.contains("needed = [\n    \"readline\",\n    \"zlib\",\n]"),
            "expected sorted needed, got:\n{body}"
        );
        // Loader still accepts the mutated recipe.
        autobuilder_core::UpstreamTree::load(&out)
            .expect("mutated recipe must round-trip through the loader");
    }

    fn probe_args_map(pairs: &[(&str, &[&str])]) -> BTreeMap<String, Vec<String>> {
        pairs
            .iter()
            .map(|(p, args)| (p.to_string(), args.iter().map(|a| a.to_string()).collect()))
            .collect()
    }

    fn recipe_doc(out: &Path) -> toml::Value {
        toml::from_str(&read(&out.join("recipe.toml"))).unwrap()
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
    fn stamp_probe_args_creates_section_when_absent() {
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
        let doc = recipe_doc(&out);
        assert_eq!(probe_arg_list(&doc, "cmake"), &["-DBUILD_SHARED_LIBS=ON"]);
    }

    #[test]
    fn stamp_probe_args_append_merges_and_dedups_preserving_order() {
        let tmp = tempdir().unwrap();
        let dirs = DataDirs::at(tmp.path().join("designer"));
        crate::init_data_dir(&dirs).unwrap();
        let with_pa = format!(
            "{BASE_RECIPE}\n[probe_args]\nautotools = [\"--with-foo\"]\n"
        );
        let src = make_recipe_dir(&tmp, &with_pa);

        let out = stamp_probe_args(
            &dirs,
            &src,
            "m4",
            &probe_args_map(&[("autotools", &["--with-foo", "--disable-static"])]),
            false,
        )
        .unwrap();
        let doc = recipe_doc(&out);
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
        let with_pa = format!(
            "{BASE_RECIPE}\n[probe_args]\nmeson = [\"-Dold=true\"]\n"
        );
        let src = make_recipe_dir(&tmp, &with_pa);

        let out = stamp_probe_args(
            &dirs,
            &src,
            "m4",
            &probe_args_map(&[("meson", &["-Dnew=false"])]),
            true,
        )
        .unwrap();
        let doc = recipe_doc(&out);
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
        let count = body.matches("zlib").count();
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
license_hint = "MIT"

[[source]]
name = "main"
url = "https://example.invalid/m4.tar.gz"
sha256 = "63aede5c6d33b6d9b13511cd0be2cac046f2e70fd0a07aa9573a04a82783af96"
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
license_hint = "MIT"

[[source]]
name = "main"
url = "https://example.invalid/m4.tar.gz"
sha256 = "63aede5c6d33b6d9b13511cd0be2cac046f2e70fd0a07aa9573a04a82783af96"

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
        // Real recipes can ship extra sidecars (upstream-key.asc,
        // per-arch shards, ...). The mutated candidate must carry
        // them through.
        let tmp = tempdir().unwrap();
        let dirs = DataDirs::at(tmp.path().join("designer"));
        crate::init_data_dir(&dirs).unwrap();
        let src = make_recipe_dir(&tmp, BASE_RECIPE);
        std::fs::write(src.join("upstream-key.asc"), b"-----BEGIN PGP-----\n").unwrap();
        std::fs::create_dir_all(src.join("arch/x86_64")).unwrap();
        std::fs::write(src.join("arch/x86_64/extra.toml"), b"shard = 1\n").unwrap();

        let out = add_build_dep(&dirs, &src, "m4", "readline").unwrap();
        assert!(read(&out.join("recipe.toml")).contains("readline"));
        assert_eq!(
            read(&out.join("upstream-key.asc")),
            "-----BEGIN PGP-----\n"
        );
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
    fn set_candidate_meta_writes_canonical_keys_into_clone() {
        let tmp = tempdir().unwrap();
        let dirs = DataDirs::at(tmp.path().join("designer"));
        crate::init_data_dir(&dirs).unwrap();
        let src = make_recipe_dir(&tmp, BASE_RECIPE);

        let (out, _) = redo_from_recipe(&dirs, "m4", &src, true).expect("redo");
        set_candidate_meta(
            &out,
            Some("GNU m4 macro processor"),
            Some("https://www.gnu.org/software/m4/"),
            Some("GNU M4 is an implementation of the traditional\nUnix macro processor.\n"),
        )
        .expect("meta");

        let text = read(&out.join("recipe.toml"));
        assert!(text.contains("description = \"GNU m4 macro processor\""), "{text}");
        assert!(text.contains("homepage = \"https://www.gnu.org/software/m4/\""), "{text}");
        assert!(text.contains("summary = \"\"\"\nGNU M4"), "{text}");
        let canonical = crate::recipe_fmt::format_recipe(&text).unwrap();
        assert_eq!(text, canonical, "candidate must already be canonical");
        let h = text.find("homepage = ").unwrap();
        let l = text.find("license_hint = ").unwrap();
        let s = text.find("summary = ").unwrap();
        assert!(h < l && l < s, "F1 prefix order violated: {text}");
    }

    #[test]
    fn set_candidate_meta_none_none_is_a_no_op() {
        let tmp = tempdir().unwrap();
        let dirs = DataDirs::at(tmp.path().join("designer"));
        crate::init_data_dir(&dirs).unwrap();
        let src = make_recipe_dir(&tmp, BASE_RECIPE);

        let (out, _) = redo_from_recipe(&dirs, "m4", &src, false).expect("redo");
        set_candidate_meta(&out, None, None, None).expect("meta");
        assert_eq!(read(&out.join("recipe.toml")), BASE_RECIPE, "untouched");
    }

    #[test]
    fn redo_from_recipe_no_bump_clones_verbatim_into_fresh_candidate_dir() {
        let tmp = tempdir().unwrap();
        let dirs = DataDirs::at(tmp.path().join("designer"));
        crate::init_data_dir(&dirs).unwrap();
        let src = make_recipe_dir(&tmp, BASE_RECIPE);
        std::fs::write(src.join("upstream-key.asc"), b"-----BEGIN PGP-----\n").unwrap();

        let (out, bumped) = redo_from_recipe(&dirs, "m4", &src, false).expect("redo");

        assert_eq!(bumped, None);
        assert!(out.starts_with(dirs.candidates.join("m4")));
        assert_eq!(read(&out.join("recipe.toml")), BASE_RECIPE);
        assert_eq!(
            read(&out.join("upstream-key.asc")),
            "-----BEGIN PGP-----\n"
        );
        assert!(out.join("patches").is_dir());
    }

    #[test]
    fn redo_from_recipe_bumps_release_by_one() {
        let tmp = tempdir().unwrap();
        let dirs = DataDirs::at(tmp.path().join("designer"));
        crate::init_data_dir(&dirs).unwrap();
        let src = make_recipe_dir(&tmp, BASE_RECIPE);

        let (out, bumped) = redo_from_recipe(&dirs, "m4", &src, true).expect("redo");

        assert_eq!(bumped, Some(2));
        let body = read(&out.join("recipe.toml"));
        assert!(body.contains("release = 2"), "expected bumped release, got:\n{body}");
        assert!(!body.contains("release = 1"), "stale release left behind:\n{body}");
    }

    #[test]
    fn redo_from_recipe_rejects_non_integer_release() {
        let tmp = tempdir().unwrap();
        let dirs = DataDirs::at(tmp.path().join("designer"));
        crate::init_data_dir(&dirs).unwrap();
        let broken = r#"[recipe]
name = "m4"
version = "1.4.19"
release = "oops"
description = ""
license_hint = "MIT"

[[source]]
name = "main"
url = "https://example.invalid/m4.tar.gz"
sha256 = "63aede5c6d33b6d9b13511cd0be2cac046f2e70fd0a07aa9573a04a82783af96"
"#;
        let src = make_recipe_dir(&tmp, broken);
        let err = redo_from_recipe(&dirs, "m4", &src, true).unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("release"), "expected release error, got: {msg}");
    }

    #[test]
    fn redo_from_recipe_produces_fresh_candidate_dir_per_call() {
        let tmp = tempdir().unwrap();
        let dirs = DataDirs::at(tmp.path().join("designer"));
        crate::init_data_dir(&dirs).unwrap();
        let src = make_recipe_dir(&tmp, BASE_RECIPE);
        let (a, _) = redo_from_recipe(&dirs, "m4", &src, true).unwrap();
        let (b, _) = redo_from_recipe(&dirs, "m4", &src, true).unwrap();
        assert_ne!(a, b);
        assert!(a.is_dir() && b.is_dir());
    }

    #[test]
    fn redo_from_recipe_creates_patches_dir_when_source_lacks_one() {
        let tmp = tempdir().unwrap();
        let dirs = DataDirs::at(tmp.path().join("designer"));
        crate::init_data_dir(&dirs).unwrap();
        let src = tmp.path().join("bare-recipe");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(src.join("recipe.toml"), BASE_RECIPE).unwrap();

        let (out, _) = redo_from_recipe(&dirs, "m4", &src, true).unwrap();
        assert!(out.join("patches").is_dir());
    }

    #[test]
    fn redo_from_recipe_preserves_executable_bit() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempdir().unwrap();
        let dirs = DataDirs::at(tmp.path().join("designer"));
        crate::init_data_dir(&dirs).unwrap();
        let src = make_recipe_dir(&tmp, BASE_RECIPE);
        std::fs::create_dir_all(src.join("source")).unwrap();
        let configure = src.join("source/configure");
        std::fs::write(&configure, b"#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&configure, std::fs::Permissions::from_mode(0o755)).unwrap();

        let (out, _) = redo_from_recipe(&dirs, "m4", &src, true).unwrap();

        let mode = std::fs::metadata(out.join("source/configure"))
            .unwrap()
            .permissions()
            .mode();
        assert!(mode & 0o111 != 0, "cloned configure lost +x (mode {mode:o})");
    }

    #[test]
    fn redo_from_recipe_rejects_missing_recipe_toml() {
        let tmp = tempdir().unwrap();
        let dirs = DataDirs::at(tmp.path().join("designer"));
        crate::init_data_dir(&dirs).unwrap();
        let src = tmp.path().join("empty");
        std::fs::create_dir_all(&src).unwrap();

        let err = redo_from_recipe(&dirs, "m4", &src, true).unwrap_err();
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

        let err = redo_from_recipe(&dirs, "m4", &src, true).unwrap_err();
        let msg = format!("{err}");
        assert!(
            msg.contains("parse") || msg.contains("recipe.toml"),
            "expected toml-parse error, got: {msg}"
        );
        assert!(!dirs.candidates.join("m4").exists());
    }

    #[test]
    fn make_candidate_dir_returns_absolute_for_relative_data_dirs() {
        let dirs = DataDirs::at("designer-rel");
        assert!(dirs.candidates.is_relative());
        let dir = make_candidate_dir(&dirs, "m4").expect("absolute path");
        assert!(dir.is_absolute(), "{dir:?}");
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
        assert_eq!(parse_name_version_from_url("https://x/foo-1.0"), None);
        assert_eq!(parse_name_version_from_url("https://x/foo-bar.tar.gz"), None);
        assert_eq!(
            parse_name_version_from_url("https://github.com/o/r/archive/refs/tags/v2.6.4.tar.gz"),
            None
        );
    }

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
        assert_eq!(outcome.sha256.len(), 64);
        let recipe_toml = std::fs::read_to_string(outcome.candidate_dir.join("recipe.toml"))
            .unwrap();
        assert!(recipe_toml.contains("name = \"foo\""), "{recipe_toml}");
        assert!(
            recipe_toml.contains("license_hint = \"GPL-3.0-or-later\""),
            "{recipe_toml}"
        );
        assert!(
            recipe_toml.contains(&outcome.sha256),
            "sha256 must land in [[source]] in recipe.toml: {recipe_toml}"
        );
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
                    sig_url: None,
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
    fn fetch_and_write_stub_gpg_captures_attestation() {
        let tmp = tempdir().unwrap();
        let dirs = DataDirs::at(tmp.path().join("designer"));
        crate::init_data_dir(&dirs).unwrap();

        let body = b"attested-source\n";
        let src = tmp.path().join("att-1.0.tar.gz");
        std::fs::write(&src, body).unwrap();
        let url = format!("file://{}", src.display());
        let (signer, armored_pubkey) = make_test_key();
        let sig_path = tmp.path().join("att-1.0.tar.gz.sig");
        std::fs::write(&sig_path, sign_detached(&signer, body)).unwrap();

        let outcome = fetch_and_write_stub(
            &dirs,
            &FetchSpec {
                name: "att",
                url: &url,
                sha256: None,
                verify: VerifyMode::Gpg {
                    pubkey_armored: &armored_pubkey,
                    sig_url: Some(&format!("file://{}", sig_path.display())),
                },
                version: Some("1.0"),
                description: "",
                license_hint: "MIT",
            },
        )
        .unwrap();

        let att = outcome.attestation.expect("gpg mode records an attestation");
        assert_eq!(att.verified_by, "gpg");
        assert_eq!(att.source_name, "att");
        assert_eq!(att.sha256, outcome.sha256);
        assert!(!att.key_fpr.is_empty());
        assert!(!att.key_fpr.starts_with("gpg:"), "fpr must be unprefixed");
        assert!(att.sig_created.is_some(), "sign_detached stamps a creation time");
    }

    #[test]
    fn fetch_and_write_stub_sha256_mode_has_no_attestation() {
        let tmp = tempdir().unwrap();
        let dirs = DataDirs::at(tmp.path().join("designer"));
        crate::init_data_dir(&dirs).unwrap();

        let body = b"plain-pinned-source\n";
        let src = tmp.path().join("plain-1.0.tar.gz");
        std::fs::write(&src, body).unwrap();
        let sha = {
            use sha2::{Digest, Sha256};
            let mut h = Sha256::new();
            h.update(body);
            hex::encode(h.finalize())
        };

        let outcome = fetch_and_write_stub(
            &dirs,
            &FetchSpec {
                name: "plain",
                url: &format!("file://{}", src.display()),
                sha256: Some(&sha),
                verify: VerifyMode::None,
                version: Some("1.0"),
                description: "",
                license_hint: "MIT",
            },
        )
        .unwrap();
        assert!(outcome.attestation.is_none(), "sha256 pin has no signer");
    }

    #[test]
    fn fetch_and_write_stub_gpg_plus_matching_sha256_is_ok_and_attested() {
        let tmp = tempdir().unwrap();
        let dirs = DataDirs::at(tmp.path().join("designer"));
        crate::init_data_dir(&dirs).unwrap();

        let body = b"gpg-and-sha\n";
        let src = tmp.path().join("both-1.0.tar.gz");
        std::fs::write(&src, body).unwrap();
        let (signer, armored_pubkey) = make_test_key();
        let sig_path = tmp.path().join("both-1.0.tar.gz.sig");
        std::fs::write(&sig_path, sign_detached(&signer, body)).unwrap();
        let sha = {
            use sha2::{Digest, Sha256};
            let mut h = Sha256::new();
            h.update(body);
            hex::encode(h.finalize())
        };

        // A matching sha256 alongside GPG is accepted; GPG still runs and
        // still produces the attestation (it is not bypassed).
        let outcome = fetch_and_write_stub(
            &dirs,
            &FetchSpec {
                name: "both",
                url: &format!("file://{}", src.display()),
                sha256: Some(&sha),
                verify: VerifyMode::Gpg {
                    pubkey_armored: &armored_pubkey,
                    sig_url: Some(&format!("file://{}", sig_path.display())),
                },
                version: Some("1.0"),
                description: "",
                license_hint: "MIT",
            },
        )
        .unwrap();
        assert_eq!(outcome.attestation.unwrap().verified_by, "gpg");
    }

    #[test]
    fn fetch_and_write_stub_gpg_plus_mismatched_sha256_fails_closed() {
        let tmp = tempdir().unwrap();
        let dirs = DataDirs::at(tmp.path().join("designer"));
        crate::init_data_dir(&dirs).unwrap();

        let body = b"real-signed-bytes\n";
        let src = tmp.path().join("mism-1.0.tar.gz");
        std::fs::write(&src, body).unwrap();
        let (signer, armored_pubkey) = make_test_key();
        let sig_path = tmp.path().join("mism-1.0.tar.gz.sig");
        std::fs::write(&sig_path, sign_detached(&signer, body)).unwrap();
        let wrong_sha =
            "0000000000000000000000000000000000000000000000000000000000000000";

        let err = fetch_and_write_stub(
            &dirs,
            &FetchSpec {
                name: "mism",
                url: &format!("file://{}", src.display()),
                sha256: Some(wrong_sha),
                verify: VerifyMode::Gpg {
                    pubkey_armored: &armored_pubkey,
                    sig_url: Some(&format!("file://{}", sig_path.display())),
                },
                version: Some("1.0"),
                description: "",
                license_hint: "MIT",
            },
        )
        .unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("disagrees"), "expected cross-check error, got: {msg}");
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
        assert!(recipe_contents_equal(&a, &b).unwrap());

        std::fs::write(b.join("recipe.toml"), b"name = \"m5\"\n").unwrap();
        assert!(!recipe_contents_equal(&a, &b).unwrap());

        std::fs::write(b.join("recipe.toml"), b"name = \"m4\"\n").unwrap();
        std::fs::write(b.join("upstream-key.asc"), b"key\n").unwrap();
        assert!(!recipe_contents_equal(&a, &b).unwrap());
    }

    #[test]
    fn recipe_contents_equal_detects_exec_bit_difference() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempdir().unwrap();
        let a = tmp.path().join("a");
        let b = tmp.path().join("b");
        std::fs::create_dir_all(&a).unwrap();
        std::fs::create_dir_all(&b).unwrap();
        std::fs::write(a.join("configure"), b"#!/bin/sh\n").unwrap();
        std::fs::write(b.join("configure"), b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(a.join("configure"), std::fs::Permissions::from_mode(0o644))
            .unwrap();
        std::fs::set_permissions(b.join("configure"), std::fs::Permissions::from_mode(0o644))
            .unwrap();
        assert!(recipe_contents_equal(&a, &b).unwrap(), "same bytes + mode");

        // Identical bytes, only the exec bit flips -> a real change.
        std::fs::set_permissions(b.join("configure"), std::fs::Permissions::from_mode(0o755))
            .unwrap();
        assert!(!recipe_contents_equal(&a, &b).unwrap(), "exec-bit-only diff");
    }

    /// F6 says comments are preserved, and recipe_fmt honours that. The
    /// mutation path does not reach it with comments intact: it parses
    /// into `toml::Value`, a pure data model that drops every comment at
    /// parse time, so by the time the canonicalizer runs there is
    /// nothing left to preserve.
    #[test]
    fn redo_from_recipe_keeps_the_authors_comments() {
        const COMMENTED: &str = r#"# why this package is pinned here
[recipe]
name = "m4"
version = "1.4.19"
release = 1
description = "GNU m4"
license_hint = "GPL-3.0-or-later"

[[source]]
name = "main"
# TOFU 2026-01-02, key rotated upstream
url = "https://example.invalid/m4.tar.gz"
sha256 = "63aede5c6d33b6d9b13511cd0be2cac046f2e70fd0a07aa9573a04a82783af96"
"#;
        let tmp = tempdir().unwrap();
        let dirs = DataDirs::at(tmp.path().join("designer"));
        crate::init_data_dir(&dirs).unwrap();
        let src = make_recipe_dir(&tmp, COMMENTED);

        let (out, _) = redo_from_recipe(&dirs, "m4", &src, true).unwrap();
        let got = std::fs::read_to_string(out.join("recipe.toml")).unwrap();

        assert!(
            got.contains("why this package is pinned here"),
            "header comment lost:\n{got}"
        );
        assert!(
            got.contains("TOFU 2026-01-02"),
            "provenance comment lost:\n{got}"
        );
    }

    const COMMENTED_RECIPE: &str = r#"# why this package is pinned here
[recipe]
name = "m4"
version = "1.4.19"
release = 1 # bumped by hand after the CVE
description = "GNU m4"
license_hint = "GPL-3.0-or-later"

[[source]]
name = "main"
# TOFU 2026-01-02, key rotated upstream
url = "https://example.invalid/m4.tar.gz"
sha256 = "63aede5c6d33b6d9b13511cd0be2cac046f2e70fd0a07aa9573a04a82783af96"

[build_deps]
needed = ["gcc"]
"#;

    fn assert_comments_survived(out: &Path, op: &str) {
        let got = std::fs::read_to_string(out.join("recipe.toml")).unwrap();
        for c in [
            "why this package is pinned here",
            "TOFU 2026-01-02",
            "bumped by hand after the CVE",
        ] {
            assert!(got.contains(c), "{op} lost {c:?}:\n{got}");
        }
    }

    /// Every writer routes through write_recipe_doc, so every one of
    /// them used to drop the author's comments. F6 says they are
    /// preserved; this is the whole set held to it.
    #[test]
    fn every_mutating_op_keeps_the_authors_comments() {
        let tmp = tempdir().unwrap();
        let dirs = DataDirs::at(tmp.path().join("designer"));
        crate::init_data_dir(&dirs).unwrap();
        let src = make_recipe_dir(&tmp, COMMENTED_RECIPE);

        let out = set_overrides_build_serial(&dirs, &src, "m4", true).unwrap();
        assert_comments_survived(&out, "set_overrides_build_serial");

        let out = set_overrides_build_hardening(&dirs, &src, "m4", false).unwrap();
        assert_comments_survived(&out, "set_overrides_build_hardening");

        let mut probes = BTreeMap::new();
        probes.insert("configure".to_string(), vec!["--disable-nls".to_string()]);
        let out = stamp_probe_args(&dirs, &src, "m4", &probes, false).unwrap();
        assert_comments_survived(&out, "stamp_probe_args");

        let out = add_build_dep(&dirs, &src, "m4", "make").unwrap();
        assert_comments_survived(&out, "add_build_dep");

        let out = clone_recipe_with_release(&dirs, "m4", &src, 7).unwrap();
        assert_comments_survived(&out, "clone_recipe_with_release");

        let (out, _) = redo_from_recipe(&dirs, "m4", &src, true).unwrap();
        assert_comments_survived(&out, "redo_from_recipe");
    }

    /// The mutations still have to land. Preserving comments is worth
    /// nothing if the edit itself stopped working.
    #[test]
    fn mutations_still_apply_through_the_toml_edit_path() {
        let tmp = tempdir().unwrap();
        let dirs = DataDirs::at(tmp.path().join("designer"));
        crate::init_data_dir(&dirs).unwrap();
        let src = make_recipe_dir(&tmp, COMMENTED_RECIPE);
        let read = |d: &Path| std::fs::read_to_string(d.join("recipe.toml")).unwrap();

        let out = set_overrides_build_serial(&dirs, &src, "m4", true).unwrap();
        assert!(read(&out).contains("serial = true"), "{}", read(&out));

        let out = set_overrides_build_hardening(&dirs, &src, "m4", false).unwrap();
        assert!(read(&out).contains("hardening = false"), "{}", read(&out));

        let mut probes = BTreeMap::new();
        probes.insert("configure".to_string(), vec!["--disable-nls".to_string()]);
        let out = stamp_probe_args(&dirs, &src, "m4", &probes, false).unwrap();
        assert!(read(&out).contains("--disable-nls"), "{}", read(&out));

        let out = add_build_dep(&dirs, &src, "m4", "make").unwrap();
        let got = read(&out);
        assert!(got.contains("\"gcc\""), "{got}");
        assert!(got.contains("\"make\""), "{got}");

        // An absolute stamp, and an increment off the source's own value.
        let out = clone_recipe_with_release(&dirs, "m4", &src, 7).unwrap();
        assert!(read(&out).contains("release = 7"), "{}", read(&out));
        let (out, bumped) = redo_from_recipe(&dirs, "m4", &src, true).unwrap();
        assert_eq!(bumped, Some(2));
        assert!(read(&out).contains("release = 2"), "{}", read(&out));
    }
}