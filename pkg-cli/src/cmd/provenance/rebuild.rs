//! `pkg provenance rebuild`: rebuild a recorded package in its recorded
//! sysroot and compare the outputs.

use super::*;

/// Load the recipe tree the record pins by content address: read the bundle
/// from the local `recipes/<sha>` store, verify its sha, unpack it into a
/// scratch dir, and `UpstreamTree::load` that. Returns the tree plus the
/// scratch tempdir, whose lifetime the caller must hold for the run.
pub(super) fn load_recipe_from_bundle(
    root: &Path,
    bundle_sha: &str,
) -> Result<(autobuilder_core::UpstreamTree, tempfile::TempDir), Error> {
    let path = repo_layout::recipes_path(root, bundle_sha)
        .map_err(|e| prov(format!("recipe bundle path for {bundle_sha}: {e}")))?;
    let bytes = read(&path)?;
    let actual = recipe_bundle::sha256_hex(&bytes);
    if actual != bundle_sha {
        return Err(prov(format!(
            "recipe bundle at {} hashes to {actual}, record pins {bundle_sha}",
            path.display()
        )));
    }
    let scratch = tempfile::tempdir().map_err(|source| Error::Io {
        path: PathBuf::from("<recipe-bundle-scratch>"),
        source,
    })?;
    recipe_bundle::unpack(&bytes, scratch.path()).map_err(|source| Error::Io {
        path: scratch.path().to_path_buf(),
        source,
    })?;
    let tree = autobuilder_core::UpstreamTree::load(scratch.path())
        .map_err(|e| prov(format!("load recipe from bundle {bundle_sha}: {e}")))?;
    Ok((tree, scratch))
}

/// Read the policy a record pins from the local `policies/<sha>` store,
/// re-verify its content address, and parse it. Split from
/// [`restore_probe_policy`] so every failure mode is testable without touching
/// the set-once process-global that activation writes.
pub(super) fn load_pinned_policy(
    root: &Path,
    sha: &str,
) -> Result<autobuilder_core::ProbePolicy, Error> {
    let path = repo_layout::policies_path(root, sha)
        .map_err(|e| prov(format!("probe policy path for {sha}: {e}")))?;
    // A bare I/O error here is unhelpful: the reader has no way to know the
    // missing file is a flag policy, why a rebuild needs it, or what to do. This
    // is the dangling-pin case `repo_server` reports as AuxStoreReport::missing,
    // and it is the most likely failure of the whole path -- the record travels
    // with the package, the policy blob only exists in the repo that built it.
    // A thin client fetches it first; testing existence alone never did.
    match ensure_fetched(&path) {
        Err(Error::Io { source, .. }) if source.kind() == std::io::ErrorKind::NotFound => {}
        r => r?,
    }
    if !path.exists() {
        return Err(prov(format!(
            "record pins probe policy {sha} but {} is absent. That policy is the \
             flag contract the build ran under; rebuilding without it would compile \
             with different flags than the record attests, so this refuses rather \
             than falling back to the built-in default. Fetch the blob from the \
             repo that published this record (policies/{}/{}/{sha}).",
            path.display(),
            &sha[..2],
            &sha[2..4]
        )));
    }
    let bytes = read(&path)?;
    let actual = recipe_bundle::sha256_hex(&bytes);
    if actual != sha {
        return Err(prov(format!(
            "probe policy at {} hashes to {actual}, record pins {sha}",
            path.display()
        )));
    }
    let text = std::str::from_utf8(&bytes)
        .map_err(|e| prov(format!("probe policy {sha} is not valid UTF-8: {e}")))?;
    autobuilder_core::ProbePolicy::parse(text)
        .map_err(|e| prov(format!("probe policy {sha} does not parse: {e}")))
}

/// Restore the flag policy the build ran under, so replay compiles with the
/// same contract instead of falling through to the compiled-in default.
///
/// Without this the replayer is guaranteed to diverge from the build whenever
/// the operator's `probes.toml` differs from the builtin -- silently, because
/// `ProbePolicy::active()` has a safe default and never reports that it was
/// used in place of something. That is the hazard
/// `docs/design/buildroot-attestation.md` documents ("Probe policy is an
/// unpinned input, and it is already diverged").
///
/// The cases are distinct and only one is an error:
///
/// - **A pinned sha equal to our own builtin's fingerprint** -- `active()`
///   already returns exactly those bytes, so there is nothing to load and no
///   blob to fetch. This is what keeps ordinary replay offline-capable now that
///   schema 7 pins the builtin like every other policy, and it fails safe: a
///   verifier whose builtin has drifted does not match and falls to the next
///   case, which is the whole point of pinning it.
/// - **Any other pinned sha** -- read `policies/<sha>`, re-verify the content
///   address, parse and activate. A missing or corrupt blob is fatal: the
///   record says which flags built this, and quietly compiling with different
///   ones is the exact bug this exists to close.
/// - **Empty** -- legacy. On schema 1-5 nothing was ever recorded; on schema 6
///   it meant "the compiled-in default at the recorded `builder_version`",
///   which replay cannot verify, because that default is not fixed across
///   versions. Both warn rather than fail: those records are still worth
///   rebuilding, and refusing them helps no one. Schema 7 cannot produce one.
pub(super) fn restore_probe_policy(root: &Path, header: &pkg_format::provenance::Header) -> Result<(), Error> {
    let sha = header.probe_policy_sha256.as_str();
    if sha.is_empty() {
        eprintln!(
            "rebuild: record (schema {}) pins no probe policy -- replaying with the \
             compiled-in default, which may differ from the flags this was built with",
            header.schema
        );
        return Ok(());
    }

    // The builtin is pinned from schema 7 on, so the overwhelmingly common
    // replay names a policy this binary already has. Short-circuiting keeps it
    // from needing a `policies/` blob it would only compare against itself.
    if sha == autobuilder_core::ProbePolicy::builtin().fingerprint() {
        eprintln!(
            "rebuild: record pins probe policy {} -- the compiled-in default, already active",
            abbrev(sha)
        );
        return Ok(());
    }

    let policy = load_pinned_policy(root, sha)?;

    // Set-once per process. pkg-cli never activates a policy elsewhere, so a
    // refusal means this ran twice; treat it as a bug rather than replaying
    // under whichever policy happened to win.
    if !autobuilder_core::ProbePolicy::set_active(policy) {
        let active = autobuilder_core::ProbePolicy::active().fingerprint();
        if active != sha {
            return Err(prov(format!(
                "probe policy already active ({active}) and differs from the pinned {sha}"
            )));
        }
    }
    eprintln!("rebuild: restored probe policy {} from policies/", abbrev(sha));
    Ok(())
}

/// The package-level target arch to replay a record under.
///
/// `arch_detect::subpackage_arch` stamps a subpackage with this value whenever
/// it finds arch magic among that subpackage's files, so getting it wrong
/// renames every arch-bearing output the replay emits. `[[output]]` is sorted
/// by subpackage name, which makes the first entry alphabetical rather than
/// representative: reading the arch off it replays a package whose first
/// subpackage is `data` -- 147 of the 1474 currently published -- under
/// `noarch`, and re-emits its `lib`, `debug` and `staticdev` as `noarch` too.
/// That reports as a wholesale MISSING/EXTRA divergence even when every
/// payload byte matches, which is worse than an error: it looks like a
/// reproducibility failure and is not one.
///
/// Every arch-bearing output of a build carries that build's one target arch,
/// so the first non-`noarch` output names it. A package with no arch-bearing
/// output has no arch to recover, and needs none: nothing in its tree carries
/// arch magic, so `subpackage_arch` never reaches for this value.
///
/// This remains the inference `docs/design/buildroot-attestation.md` flags
/// under "Stop inferring build configuration from build output" -- build
/// configuration recovered from build results. The real fix is a target arch
/// in the record header; until a schema carries one, this at least reads the
/// outputs correctly instead of trusting their sort order.
pub(super) fn record_target_arch(outputs: &[pkg_format::provenance::OutputRef]) -> String {
    outputs
        .iter()
        .map(|o| o.arch.as_str())
        .find(|a| *a != "noarch")
        .or_else(|| outputs.first().map(|o| o.arch.as_str()))
        .unwrap_or("x86_64")
        .to_string()
}

/// `pkg provenance rebuild` -- materialize the record's pinned `[[input]]` set
/// into a fresh sysroot, re-run the recipe build in the sandbox, and compare
/// each rebuilt payload against the record's signed `[[output]]`. The
/// sysroot gets its account tables from `pkg_build::build_users`, as the
/// worker's does.
/// Copy source `sha` from the sources/ store at `blob` to `dst`, streamed and
/// hashed on the way: a source tarball is often the largest file a rebuild
/// reads, and is never held in memory. `dst` appears only once it matched.
pub(super) fn seed_source(blob: &Path, sha: &str, dst: &Path) -> Result<(), Error> {
    let missing =
        |e: String| prov(format!("source {} MISSING from sources/ ({}): {e}", abbrev(sha), blob.display()));
    let mut src = match open_fetched(blob) {
        Ok(Some(f)) => f,
        Ok(None) => std::fs::File::open(blob).map_err(|e| missing(e.to_string()))?,
        Err(e) => return Err(missing(e.to_string())),
    };
    let io = |path: &Path| {
        let path = path.to_path_buf();
        move |source| Error::Io { path, source }
    };
    let (tmp, mut out) = crate::common::cache::temp_beside(dst).map_err(io(dst))?;
    let result = (|| {
        let mut h = Sha256::new();
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = match src.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(io(blob)(e)),
            };
            h.update(&buf[..n]);
            std::io::Write::write_all(&mut out, &buf[..n]).map_err(io(&tmp))?;
        }
        let got = hex::encode(h.finalize());
        if got != sha {
            return Err(prov(format!(
                "source {} in sources/ hashes to {} (corrupt)",
                abbrev(sha),
                abbrev(&got)
            )));
        }
        std::fs::rename(&tmp, dst).map_err(io(dst))
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

pub fn rebuild(ctx: &Ctx, args: ProvRebuildArgs) -> Result<(), Error> {
    let budget = args.cache_size;
    let result = rebuild_in(ctx, args);
    let (n, freed) = crate::common::cache::trim_tree_to_budget(&[&provenance_cache_dir()], budget);
    if n > 0 {
        verbose::log(
            1,
            format!(
                "provenance cache: dropped {n} file(s) ({})",
                crate::common::units::human_bytes(freed)
            ),
        );
    }
    result
}

fn rebuild_in(ctx: &Ctx, args: ProvRebuildArgs) -> Result<(), Error> {
    // Target is a pkg-meta PATH when it names an existing file, else an
    // installed package NAME whose build we locate -- locally under --repo, or
    // fetched on demand from a configured repo server. That is what makes
    // `pkg provenance rebuild bash` work: the client already knows bash's
    // installed N-V-R, and the input sysroot + recipe bundle stream from the
    // server as needed.
    let ctx = &with_extra_repos(ctx, &args.with_extra_repo)?;
    let target = resolve_target(ctx, &args.target, args.input_base.as_deref())?;
    let root = &target.root;
    let meta_path = &target.meta_path;

    let VerifiedRecord {
        manifest: _,
        record,
        record_sha,
        signed_by,
    } = load_verified_record(root, meta_path, &target.anchor(&trusted_signers(ctx, &args.trust_key)?))?;

    match builder_mismatch_warning(&record.buildroot, version_stamp::VERSION) {
        None => eprintln!(
            "rebuild: builder {} matches this pkg",
            builder_identity(&record.buildroot)
        ),
        Some(warning) => eprintln!("{warning}"),
    }

    // Restore the flag contract before anything reads a build plan: every probe
    // renders through ProbePolicy::active(), so activating late would leave the
    // earlier reads on the default.
    restore_probe_policy(root, &record.buildroot)?;

    // The recipe tree supplies the source-archive pins and build spec. Prefer
    // the bundle the record pins by content address (schema 5) so no recipe
    // tree need be handed in; an explicit --recipe overrides it, and a
    // schema-1-4 record with no bundle requires --recipe. `_bundle_scratch`
    // owns the unpacked-bundle tempdir for the run's lifetime.
    let _bundle_scratch;
    let tree = match (&args.recipe, &record.recipe.recipe_bundle_sha256) {
        (Some(dir), _) => autobuilder_core::UpstreamTree::load(dir)
            .map_err(|e| prov(format!("load recipe tree {}: {e}", dir.display())))?,
        (None, Some(bundle_sha)) => {
            let (tree, scratch) = load_recipe_from_bundle(root, bundle_sha)?;
            _bundle_scratch = scratch;
            tree
        }
        (None, None) => {
            return Err(prov(format!(
                "record for {}-{} rel {} pins no recipe_bundle_sha256, so the recipe \
                 cannot be reconstructed offline -- pass --recipe <dir>. (Only builds \
                 that recorded a recipe bundle support recipe-free rebuild; this one \
                 did not, regardless of its record schema.)",
                record.recipe.name, record.recipe.version, record.recipe.release
            )));
        }
    };
    let rh = &tree.recipe.recipe;
    if rh.name != record.recipe.name
        || rh.version != record.recipe.version
        || rh.release != record.recipe.release
    {
        return Err(prov(format!(
            "recipe tree {}-{} rel {} does not match record [recipe] {}-{} rel {}",
            rh.name,
            rh.version,
            rh.release,
            record.recipe.name,
            record.recipe.version,
            record.recipe.release
        )));
    }

    let arch = record_target_arch(&record.output);

    // Scratch layout: sysroot / cache / build all under one work dir, so
    // --keep or the temp cleanup is a single subtree.
    let work = match &args.work {
        Some(w) => {
            crate::cmd::build::claim_work_dir(w)?;
            w.clone()
        }
        None => default_work_dir(&record_sha),
    };
    let sysroot = work.join("sysroot");
    let cache_root = work.join("cache");
    let build_root = work.join("build");
    for d in [&sysroot, &cache_root, &build_root] {
        std::fs::create_dir_all(d).map_err(|source| Error::Io {
            path: d.clone(),
            source,
        })?;
    }

    eprintln!(
        "rebuild: materializing {} pinned input(s) into {}",
        record.input.len(),
        sysroot.display()
    );
    let closure_manifests = materialize_sysroot(root, &record, &sysroot)?;

    // License-reference corpus: a schema-2 record pins the operator SPDX
    // texts it used, so assemble the corpus from the record (self-contained,
    // offline). Falls back to --license-corpus only for schema-1 records that
    // predate the pinning. An all-bundled build pins nothing -> None.
    let license_reference_dir = match assemble_license_corpus(root, &record, &work)? {
        Some(dir) => Some(dir),
        None => args.license_corpus.clone(),
    };

    // Seed the source cache from the repo's sources/ store so the build
    // reproduces OFFLINE. autobuilder_core::fetch is cache-first: a source blob
    // already at cache_path(sha) is used without a network call, so this avoids
    // fetching each [[source]] from its upstream URL -- which a thin client
    // (offline, or just no DNS for ftp.gnu.org) cannot reach. The whole point
    // of offline repro is to never touch upstream.
    for (_name, sha) in remote_sources(&record, &tree.recipe.sources.sources) {
        let blob = repo_layout::sources_path(root, &sha)
            .map_err(|e| prov(format!("sources path for {sha}: {e}")))?;
        let dst = autobuilder_core::cache_path(&cache_root, &sha)
            .map_err(|e| prov(format!("source cache path for {sha}: {e}")))?;
        seed_source(&blob, &sha, &dst)?;
    }

    let eu_strip_present = sysroot.join("usr/bin/eu-strip").exists();
    let strip = if eu_strip_present {
        autobuilder_core::StripPolicy::SeparateRequired
    } else {
        autobuilder_core::StripPolicy::Separate
    };

    // Ephemeral signing key: manifest signatures do not enter the payload
    // sha256 (the reproduction key), so a throwaway key keeps the rebuild
    // self-contained without touching any real trust root.
    let (_pk, sk) = pkg_sign::generate();
    let config = autobuilder_core::RunConfig {
        work_root: build_root.clone(),
        cache_root,
        scratch_base: None,
        sysroot: Some(sysroot.clone()),
        identity_hint: Some(autobuilder_core::PackageIdentity {
            name: record.recipe.name.clone(),
            version: record.recipe.version.clone(),
            release: record.recipe.release,
            arch,
        }),
        closure_manifests,
        strip,
        // Deny action never perturbs successful-build output bytes; match
        // the fleet default to keep any denied syscall behaving as it did.
        seccomp: autobuilder_core::SeccompDenyAction::SoftGap,
        license_reference_dir,
        cve_journal_path: None,
    };

    eprintln!("rebuild: re-running {} build in sandbox", record.recipe.name);
    let built = autobuilder_core::run(&tree, &autobuilder_probes::default_probes(), &config, Some(&sk))
        .map_err(|e| prov(format!("rebuild failed: {e}")))?;

    let report = assess(root, &record, &built.manifests);

    if !args.keep {
        // Through remove_tree: the sysroot holds 0555 dirs a plain
        // remove_dir_all cannot empty as a non-root user.
        if let Err(e) = crate::cmd::build::remove_tree(&work) {
            eprintln!("rebuild: could not remove scratch tree {}: {e}", work.display());
        }
    } else {
        eprintln!("rebuild: kept scratch tree at {}", work.display());
    }

    emit_rebuild_report(ctx, meta_path, &record, &record_sha, &signed_by, report)
}

/// The record's sources that come from `sources/`. An in-tree source ships
/// inside the recipe bundle, which the record already pins, and no repo
/// ever stores it as an archive: os-release's `path = "source"` was refused
/// as MISSING.
pub(super) fn remote_sources(
    record: &pkg_format::provenance::Record,
    recipe_sources: &[autobuilder_core::Source],
) -> Vec<(String, String)> {
    let in_tree: BTreeSet<&str> = recipe_sources
        .iter()
        .filter(|s| s.remote_url().is_none())
        .map(|s| s.sha256.as_str())
        .collect();
    record_sources(record)
        .into_iter()
        .filter(|(_, sha)| !in_tree.contains(sha.as_str()))
        .collect()
}

/// Per-output outcome of a rebuild. The verdict is FULL-MANIFEST: an output
/// counts as reproduced only when its whole pkg-meta reproduces (files, deps,
/// meta, license, payload, ...), not merely its payload sha. The payload sha
/// is still the signed anchor -- it is checked against the record's
/// `[[output]]` (the thing the stage key signed), while the rest of the
/// manifest is compared against the published pkg-meta, which the record's
/// signer also signed.
#[derive(Default)]
pub(super) struct Outcome {
    /// coord -- whole manifest reproduced (payload anchor + published pkg-meta).
    pub(super) matched: Vec<String>,
    /// coord + the content delta (payload and/or metadata diverged).
    pub(super) diverged: Vec<(String, String)>,
    /// coord -- the record's output was not re-emitted by the rebuild.
    pub(super) missing: Vec<String>,
    /// coord -- the rebuild emitted a subpackage the record never attested.
    pub(super) extra: Vec<String>,
    /// coord -- payload anchor matched but the published pkg-meta was absent,
    /// so the full manifest could not be compared (repo anomaly, not a pass).
    pub(super) unverified: Vec<String>,
}

pub(super) fn coord_of(name: &str, subpkg: &str, version: &str, release: u32, arch: &str) -> String {
    format!("{name}/{subpkg} {version}-{release}.{arch}")
}

pub(super) fn assess(
    root: &Path,
    record: &pkg_format::provenance::Record,
    rebuilt: &[pkg_format::Manifest],
) -> Outcome {
    let mut o = Outcome::default();

    for out in &record.output {
        let coord = coord_of(&out.name, &out.subpkg, &out.version, out.release, &out.arch);
        let rb = rebuilt.iter().find(|m| {
            m.package.name == out.name
                && m.package.subpkg == out.subpkg
                && m.package.version == out.version
                && m.package.release == out.release
                && m.package.arch == out.arch
        });
        let Some(rb) = rb else {
            o.missing.push(coord);
            continue;
        };
        let payload_ok = rb.payload.sha256 == out.payload_sha256;
        match load_published_manifest(root, out) {
            Some(published) => match manifest_content_delta(&published, rb) {
                None if payload_ok => o.matched.push(coord),
                None => o.diverged.push((
                    coord,
                    format!(
                        "payload sha differs from the signed record: want {} got {}",
                        abbrev(&out.payload_sha256),
                        abbrev(&rb.payload.sha256)
                    ),
                )),
                Some(delta) => o.diverged.push((coord, delta)),
            },
            None if payload_ok => o.unverified.push(coord),
            None => o.diverged.push((
                coord,
                format!(
                    "payload sha differs and published pkg-meta absent: want {} got {}",
                    abbrev(&out.payload_sha256),
                    abbrev(&rb.payload.sha256)
                ),
            )),
        }
    }

    for m in rebuilt {
        let p = &m.package;
        let attested = record.output.iter().any(|out| {
            out.name == p.name
                && out.subpkg == p.subpkg
                && out.version == p.version
                && out.release == p.release
                && out.arch == p.arch
        });
        if !attested {
            o.extra
                .push(coord_of(&p.name, &p.subpkg, &p.version, p.release, &p.arch));
        }
    }

    o
}

/// Full-manifest content delta between the published pkg-meta and the rebuilt
/// one, ignoring the signature. The rebuild signs with an ephemeral key, so
/// the signatures always differ; we verify reproducible CONTENT, not the key.
/// Neutralizing both signatures to the same value makes `repro_delta` return
/// `None` iff every signed section (files, deps, meta, license, payload, ...)
/// is byte-identical. `None` == reproduced.
pub(super) fn manifest_content_delta(
    published: &pkg_format::Manifest,
    rebuilt: &pkg_format::Manifest,
) -> Option<String> {
    let mut a = published.clone();
    let mut b = rebuilt.clone();
    let neutral = pkg_format::Signature {
        algorithm: String::new(),
        public_key: String::new(),
        value: String::new(),
    };
    a.signature = neutral.clone();
    b.signature = neutral;
    autobuilder_core::repro_delta(std::slice::from_ref(&a), std::slice::from_ref(&b))
}

pub(super) fn human_report(
    record: &pkg_format::provenance::Record,
    record_sha: &str,
    signed_by: &str,
    report: &Outcome,
    reproduced: bool,
) -> String {
    use std::fmt::Write as _;
    let mut s = String::new();
    let _ = writeln!(
        s,
        "rebuild {} {}-{} rel {}  (full-manifest)",
        if reproduced { "REPRODUCED" } else { "DIVERGED" },
        record.recipe.name,
        record.recipe.version,
        record.recipe.release
    );
    let _ = writeln!(s, "  record         {record_sha}");
    let _ = writeln!(s, "  signed_by      {signed_by}");
    let _ = writeln!(s, "  buildroot      {}", record.buildroot.buildroot_repo);
    let _ = writeln!(
        s,
        "  outputs        {} matched, {} diverged, {} missing, {} extra, {} unverified (of {})",
        report.matched.len(),
        report.diverged.len(),
        report.missing.len(),
        report.extra.len(),
        report.unverified.len(),
        record.output.len()
    );
    for c in &report.matched {
        let _ = writeln!(s, "    ok         {c}");
    }
    for c in &report.missing {
        let _ = writeln!(s, "    MISSING    {c}: recipe did not re-emit this subpackage");
    }
    for c in &report.extra {
        let _ = writeln!(s, "    EXTRA      {c}: rebuilt but not in the attested [[output]]");
    }
    for c in &report.unverified {
        let _ = writeln!(s, "    UNVERIFIED {c}: payload matched but published pkg-meta absent");
    }
    for (c, delta) in &report.diverged {
        // repro_delta labels its two sides "first"/"second" (and -/+),
        // written for the worker's two-pass gate; here first/- is the
        // attested artifact and second/+ is this rebuild.
        let _ = writeln!(s, "    DIVERGED   {c}  [ - = attested,  + = rebuilt ]");
        for line in delta.lines() {
            let _ = writeln!(s, "      {line}");
        }
    }
    s
}

#[allow(clippy::too_many_arguments)]
pub(super) fn emit_rebuild_report(
    ctx: &Ctx,
    meta_path: &Path,
    record: &pkg_format::provenance::Record,
    record_sha: &str,
    signed_by: &str,
    report: Outcome,
) -> Result<(), Error> {
    let reproduced = report.diverged.is_empty()
        && report.missing.is_empty()
        && report.extra.is_empty()
        && report.unverified.is_empty();

    if ctx.json {
        let v = serde_json::json!({
            "reproduced": reproduced,
            "verdict": "full-manifest",
            "meta": meta_path.display().to_string(),
            "record": record_sha,
            "signed_by": signed_by,
            "outputs_total": record.output.len(),
            "matched": report.matched,
            "diverged": report.diverged.iter()
                .map(|(c, d)| serde_json::json!({"output": c, "delta": d}))
                .collect::<Vec<_>>(),
            "missing": report.missing,
            "extra": report.extra,
            "unverified": report.unverified,
        });
        println!("{}", serde_json::to_string_pretty(&v).unwrap());
        // stderr is the build log; ending it with the report keeps a captured log whole.
        eprint!("{}", human_report(record, record_sha, signed_by, &report, reproduced));
    } else {
        print!("{}", human_report(record, record_sha, signed_by, &report, reproduced));
    }

    if reproduced {
        Ok(())
    } else {
        Err(prov(format!(
            "rebuild DIVERGED: {} diverged, {} missing, {} extra, {} unverified of {} output(s)",
            report.diverged.len(),
            report.missing.len(),
            report.extra.len(),
            report.unverified.len(),
            record.output.len()
        )))
    }
}

/// Load one published output pkg-meta from the repo. `None` if absent -- the
/// caller downgrades that output to payload-only (`unverified`).
pub(super) fn load_published_manifest(
    root: &Path,
    out: &pkg_format::provenance::OutputRef,
) -> Option<pkg_format::Manifest> {
    let mp = repo_layout::pkgs_path(root, &out.name, &out.subpkg, &out.version, out.release as u64, &out.arch).ok()?;
    let bytes = read(&mp).ok()?;
    pkg_format::parse(&bytes).ok()
}

/// Materialize a build sysroot from a record's pinned inputs, content-
/// addressed. Unlike `pkg_sysroot::assemble` (name-resolution: "the newest
/// matching manifest"), every package is pinned to an exact payload sha and
/// pkg-meta sha, so a repo holding several releases of the same name yields
/// the exact bytes the attested build saw. Payload integrity comes from
/// pkg-payload's verifying reader (per-file sha vs the manifest) plus the
/// pinned pkg-meta sha check.
///
/// The pass structure mirrors the dispatcher worker's sysroot assembly so
/// the build sees the identical tree: `floor` inputs first (the lib-only
/// floor's `filesystem` lays down `/usr/lib64` as a symlink into `lib`),
/// then [`desymlink_lib64`] reopens that symlink as a real directory so the
/// overlay inputs can extract `/usr/lib64/*` (pkg-payload refuses to
/// traverse a symlink component), then [`usrmerge_lib64`] re-collapses it to
/// the canonical single-libdir layout. This whole dance is transitional --
/// it disappears when the lib-only libdir flag-day drops the `/usr/lib64`
/// split -- and is a deliberate mirror of `dispatcher::floor_cache`.
pub(super) fn materialize_sysroot(
    root: &Path,
    record: &pkg_format::provenance::Record,
    sysroot: &Path,
) -> Result<Vec<pkg_format::Manifest>, Error> {
    let (floor, overlay): (Vec<_>, Vec<_>) =
        record.input.iter().partition(|i| i.origin == "floor");
    verbose::log(2, format!("sysroot: {} floor + {} overlay input(s)", floor.len(), overlay.len()));

    // The parsed input manifests double as the build closure the pipeline's
    // skeleton / license-anchor selection reads (RunConfig.closure_manifests);
    // the worker populates it from the assembled sysroot, so we must too.
    let mut closure: Vec<pkg_format::Manifest> = Vec::with_capacity(record.input.len());
    let mut pending: Vec<(PathBuf, u32)> = Vec::new();
    verbose::log(3, format!("-- floor pass ({} input(s)) --", floor.len()));
    for input in &floor {
        closure.push(extract_input(root, input, sysroot, &mut pending)?);
    }
    desymlink_lib64(sysroot)?;
    verbose::log(3, format!("-- overlay pass ({} input(s)) --", overlay.len()));
    for input in &overlay {
        closure.push(extract_input(root, input, sysroot, &mut pending)?);
    }
    usrmerge_lib64(sysroot)?;

    // usrmerge moved any `/usr/lib64/*` dir the overlay pass created into
    // `/usr/lib`; rebase the deferred chmod targets the same way before
    // applying them, matching the worker's post-usrmerge remap.
    let lib64 = sysroot.join("usr/lib64");
    let lib = sysroot.join("usr/lib");
    let remapped: Vec<(PathBuf, u32)> = pending
        .into_iter()
        .map(|(p, m)| match p.strip_prefix(&lib64) {
            Ok(rest) => (lib.join(rest), m),
            Err(_) => (p, m),
        })
        .collect();
    pkg_payload::apply_pending_dir_chmods(&remapped)
        .map_err(|e| prov(format!("sysroot dir-chmod pass: {e}")))?;
    pkg_build::build_users(sysroot).map_err(|e| prov(format!("sysroot account tables: {e}")))?;
    Ok(closure)
}

/// Assemble the license-reference corpus from a schema-2 record's
/// `[[license_ref]]`: fetch each pinned text from the repo's `license-refs/`
/// store (sha-verified) and write it to `<spdx>.txt` in a scratch corpus
/// dir, which the rebuild passes as `license_reference_dir`. This is what
/// makes the `[license]` section reproduce offline without an out-of-band
/// corpus. Returns `None` when the record pins no texts (schema-1, or an
/// all-bundled build), so the caller can fall back to `--license-corpus`.
pub(super) fn assemble_license_corpus(
    root: &Path,
    record: &pkg_format::provenance::Record,
    work: &Path,
) -> Result<Option<PathBuf>, Error> {
    if record.license_ref.is_empty() {
        return Ok(None);
    }
    let dir = work.join("license-corpus");
    std::fs::create_dir_all(&dir).map_err(|source| Error::Io {
        path: dir.clone(),
        source,
    })?;
    for lr in &record.license_ref {
        let blob_path = repo_layout::license_ref_path(root, &lr.sha256)
            .map_err(|e| prov(format!("license_ref path for {}: {e}", lr.spdx)))?;
        let bytes = read(&blob_path)?;
        let got = sha256_hex(&bytes);
        if got != lr.sha256 {
            return Err(prov(format!(
                "license-ref {} corrupt: want {} got {}",
                lr.spdx,
                abbrev(&lr.sha256),
                abbrev(&got)
            )));
        }
        let dest = dir.join(format!("{}.txt", lr.spdx));
        if dest.parent() != Some(dir.as_path()) {
            return Err(prov(format!("license_ref.spdx {:?} is not a file name", lr.spdx)));
        }
        std::fs::write(&dest, &bytes).map_err(|source| Error::Io {
            path: dest,
            source,
        })?;
    }
    eprintln!(
        "rebuild: assembled {} license-ref(s) from the record: {}",
        record.license_ref.len(),
        record.license_ref.iter().map(|r| r.spdx.as_str()).collect::<Vec<_>>().join(", ")
    );
    Ok(Some(dir))
}

/// Extract one pinned input into `sysroot`, sha-checking its pkg-meta and
/// payload against the record before pkg-payload's verifying reader runs.
/// Returns the parsed pkg-meta so the caller can assemble the build closure.
pub(super) fn extract_input(
    root: &Path,
    input: &pkg_format::provenance::InputRef,
    sysroot: &Path,
    pending: &mut Vec<(PathBuf, u32)>,
) -> Result<pkg_format::Manifest, Error> {
    verbose::log(
        3,
        format!(
            "sysroot += {}:{}/{} {}-{}.{} ({}, payload {})",
            input.repo,
            input.name,
            input.subpkg,
            input.version,
            input.release,
            input.arch,
            input.origin,
            abbrev(&input.payload_sha256),
        ),
    );
    let input_root = repo_root_for(root, &input.repo);

    // Pinned source pkg-meta (sha-checked), which drives extraction.
    let mp = repo_layout::pkgs_path(
        &input_root,
        &input.name,
        &input.subpkg,
        &input.version,
        input.release as u64,
        &input.arch,
    )
    .map_err(|e| prov(format!("{}:{}/{} pkg-meta path: {e}", input.repo, input.name, input.subpkg)))?;
    let mbytes = read(&mp)?;
    if sha256_hex(&mbytes) != input.manifest_sha256 {
        return Err(prov(format!(
            "{}:{}/{} pkg-meta sha mismatch: want {} got {}",
            input.repo,
            input.name,
            input.subpkg,
            abbrev(&input.manifest_sha256),
            abbrev(&sha256_hex(&mbytes))
        )));
    }
    let imani = pkg_format::parse(&mbytes)
        .map_err(|e| prov(format!("{}:{}/{} parse pkg-meta: {e}", input.repo, input.name, input.subpkg)))?;
    if imani.payload.sha256 != input.payload_sha256 {
        return Err(prov(format!(
            "{}:{}/{} pkg-meta names payload {} but record pins {}",
            input.repo,
            input.name,
            input.subpkg,
            abbrev(&imani.payload.sha256),
            abbrev(&input.payload_sha256)
        )));
    }

    // Content-addressed payload blob, streamed from a File rather than loaded
    // whole. From the cache tree it is the descriptor that was verified, not
    // a second open of the path.
    let dp = repo_layout::data_path(&input_root, &input.payload_sha256)
        .map_err(|e| prov(format!("{}:{}/{} payload path: {e}", input.repo, input.name, input.subpkg)))?;
    let f = match open_fetched(&dp)? {
        Some(f) => f,
        None => std::fs::File::open(&dp).map_err(|source| Error::Io {
            path: dp.clone(),
            source,
        })?,
    };
    let pend = pkg_payload::open(f, &imani)
        .extract_to_deferred_dir_chmod(
            sysroot,
            pkg_payload::Fsync::Skip,
            pkg_payload::SymlinkDirConflict::KeepDir,
        )
        .map_err(|e| prov(format!("{}:{}/{} extract into sysroot: {e}", input.repo, input.name, input.subpkg)))?;
    pending.extend(pend);
    Ok(imani)
}

/// Reopen a lib-only floor's `/usr/lib64` symlink as an empty real directory
/// so overlay inputs can extract `/usr/lib64/*` without pkg-payload refusing
/// to traverse the symlink. No-op when absent or already a real dir. A mirror
/// of `dispatcher::floor_cache::desymlink_lib64`; transitional (removed at the
/// lib-only libdir flag-day).
pub(super) fn desymlink_lib64(sysroot: &Path) -> Result<(), Error> {
    let lib64 = sysroot.join("usr/lib64");
    match std::fs::symlink_metadata(&lib64) {
        Ok(m) if m.file_type().is_symlink() => {
            std::fs::remove_file(&lib64)
                .map_err(|e| prov(format!("desymlink rm {}: {e}", lib64.display())))?;
            std::fs::create_dir(&lib64)
                .map_err(|e| prov(format!("desymlink mkdir {}: {e}", lib64.display())))?;
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Collapse a real `/usr/lib64` directory back into `/usr/lib` + a `lib`
/// symlink, so the build sees the canonical single-libdir layout. No-op when
/// `/usr/lib64` is already a symlink or absent. A mirror of
/// `dispatcher::floor_cache::usrmerge_lib64`; transitional.
pub(super) fn usrmerge_lib64(sysroot: &Path) -> Result<(), Error> {
    let usr = sysroot.join("usr");
    let lib = usr.join("lib");
    let lib64 = usr.join("lib64");
    let md = match std::fs::symlink_metadata(&lib64) {
        Ok(m) => m,
        Err(_) => return Ok(()),
    };
    if md.file_type().is_symlink() || !md.is_dir() {
        return Ok(());
    }
    std::fs::create_dir_all(&lib).map_err(|e| prov(format!("usrmerge mkdir {}: {e}", lib.display())))?;
    merge_dir(&lib64, &lib)?;
    std::fs::remove_dir_all(&lib64).map_err(|e| prov(format!("usrmerge rm {}: {e}", lib64.display())))?;
    std::os::unix::fs::symlink("lib", &lib64)
        .map_err(|e| prov(format!("usrmerge symlink {}: {e}", lib64.display())))
}

/// Recursively move every entry of `src` (lib64) into `dst` (lib), merging
/// shared directories. On a file/file collision the `dst` (overlay) copy
/// wins and the `src` duplicate is dropped; a dir/non-dir disagreement is a
/// hard error. Mirror of `dispatcher::floor_cache::merge_dir`.
pub(super) fn merge_dir(src: &Path, dst: &Path) -> Result<(), Error> {
    let entries =
        std::fs::read_dir(src).map_err(|e| prov(format!("usrmerge read {}: {e}", src.display())))?;
    for entry in entries {
        let entry = entry.map_err(|e| prov(format!("usrmerge entry: {e}")))?;
        let from = entry.path();
        let to = dst.join(entry.file_name());
        let from_is_dir = entry
            .file_type()
            .map_err(|e| prov(format!("usrmerge stat {}: {e}", from.display())))?
            .is_dir();
        match std::fs::symlink_metadata(&to) {
            Err(_) => std::fs::rename(&from, &to)
                .map_err(|e| prov(format!("usrmerge mv {} -> {}: {e}", from.display(), to.display())))?,
            Ok(dm) if from_is_dir && dm.is_dir() => merge_dir(&from, &to)?,
            Ok(dm) if !from_is_dir && !dm.is_dir() => {
                std::fs::remove_file(&from)
                    .map_err(|e| prov(format!("usrmerge drop lib64 dup {}: {e}", from.display())))?;
            }
            Ok(_) => {
                return Err(prov(format!(
                    "usrmerge dir/non-dir mismatch at {}: lib and lib64 disagree on type",
                    to.display()
                )));
            }
        }
    }
    Ok(())
}
