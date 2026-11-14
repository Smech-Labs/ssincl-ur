//! The compose worker: execs `pkg compose` for a composition job, so the
//! descriptor parser lives in one place. Spec: docs/components/dispatcher.md.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use autobuilder_api::{Job, Run};
use serde::Deserialize;

use crate::Error;
use crate::compositions::CompositionRef;
use crate::config::{ComposeConfig, Config};
use crate::publisher_images::{ClosureEntry, ImagePublisher, PublishRequest, PublishedImage};
use crate::signing::SigningService;

/// `pkg compose --dry-run --json` output. Only the fields the daemon reads;
/// the rest of the document is `pkg`'s business.
#[derive(Debug, Deserialize)]
struct ComposePlan {
    #[serde(default)]
    install: Vec<PlanEntry>,
}

/// One document `pkg compose --json` prints: the `compose-plan` before it
/// composes, the `compose-result` after.
#[derive(Debug, Deserialize)]
struct ComposeDoc {
    #[serde(default)]
    kind: String,
    #[serde(default)]
    install: Vec<PlanEntry>,
}

#[derive(Debug, Deserialize)]
struct PlanEntry {
    name: String,
    #[serde(default)]
    subpkg: String,
    #[serde(default)]
    version: String,
    #[serde(default)]
    release: u32,
    #[serde(default)]
    digest: String,
}

/// A child that exited inside its deadline, with what it wrote to piped streams.
struct Finished {
    status: ExitStatus,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

fn limit(secs: u64) -> Option<Duration> {
    (secs > 0).then(|| Duration::from_secs(secs))
}

/// Run `cmd` in its own process group with stdout (and stderr, when
/// `capture_stderr`) piped. `Ok(None)` means the deadline passed and the
/// group was killed.
fn run_bounded(
    cmd: &mut Command,
    timeout: Option<Duration>,
    capture_stderr: bool,
) -> std::io::Result<Option<Finished>> {
    use std::os::unix::process::CommandExt;
    cmd.process_group(0)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(if capture_stderr { Stdio::piped() } else { Stdio::inherit() });
    let mut child = cmd.spawn()?;
    let stdout = drain(child.stdout.take());
    let stderr = drain(child.stderr.take());
    let deadline = timeout.map(|t| Instant::now() + t);
    let mut nap = Duration::from_millis(10);
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if deadline.is_some_and(|d| Instant::now() >= d) {
            // The readers are left detached: a grandchild outside the group
            // could hold the pipes open forever.
            kill_group(&mut child);
            return Ok(None);
        }
        std::thread::sleep(nap);
        nap = (nap * 2).min(Duration::from_millis(250));
    };
    Ok(Some(Finished { status, stdout: join(stdout), stderr: join(stderr) }))
}

fn drain<R: Read + Send + 'static>(r: Option<R>) -> Option<std::thread::JoinHandle<Vec<u8>>> {
    r.map(|mut r| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = r.read_to_end(&mut buf);
            buf
        })
    })
}

fn join(h: Option<std::thread::JoinHandle<Vec<u8>>>) -> Vec<u8> {
    h.and_then(|h| h.join().ok()).unwrap_or_default()
}

/// SIGKILL the child's whole process group, so a composer's own children
/// (trigger sandboxes, mkfs, qemu-img) die with it. kill(1) because std
/// cannot signal a group; the direct kill covers a host without one.
fn kill_group(child: &mut Child) {
    let _ = Command::new("kill")
        .args(["-KILL", "--", &format!("-{}", child.id())])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let _ = child.kill();
    let _ = child.wait();
}

/// The topology as `/etc/pkg/repos.d` drop-ins: a native repo as a `path`
/// repo, a federated one as `url` plus its pinned root, each consuming its
/// `buildroot_repo` when that is in the topology too. See
/// docs/design/images.md.
pub fn render_drop_ins(repos: &[crate::config::StageRepoConfig]) -> Vec<(String, String)> {
    #[derive(serde::Serialize)]
    struct DropIn<'a> {
        name: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        url: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        tuf_root: Option<&'a Path>,
        #[serde(skip_serializing_if = "Option::is_none")]
        path: Option<&'a Path>,
        consumes: Vec<&'a str>,
    }
    repos
        .iter()
        .map(|r| {
            let consumes = r
                .buildroot_repo
                .as_deref()
                .filter(|b| *b != r.name && repos.iter().any(|o| o.name == *b))
                .into_iter()
                .collect();
            let d = match r.url.as_deref() {
                Some(url) => DropIn {
                    name: &r.name,
                    url: Some(url),
                    tuf_root: Some(&r.trust_root_path),
                    path: None,
                    consumes,
                },
                None => DropIn {
                    name: &r.name,
                    url: None,
                    tuf_root: None,
                    path: Some(&r.root),
                    consumes,
                },
            };
            let body = toml::to_string(&d).expect("a drop-in of strings and paths serializes");
            (format!("{}.toml", r.name), body)
        })
        .collect()
}

/// `--repos-dir` for a descriptor that names its repos, else `None` and the
/// composer reads `/etc/pkg/repos.d` as before. The directory is named for
/// its content, so concurrent composes share one and a topology change
/// writes a new one instead of rewriting files a running `pkg` reads.
fn repos_dir_for(cfg: &ComposeConfig, descriptor: &Path) -> Result<Option<PathBuf>, Error> {
    use sha2::Digest as _;
    if !crate::compositions::names_a_repo(descriptor) {
        return Ok(None);
    }
    let mut h = sha2::Sha256::new();
    for (name, body) in &cfg.topology_drop_ins {
        h.update(name.as_bytes());
        h.update([0]);
        h.update(body.as_bytes());
        h.update([0]);
    }
    let dir = cfg.repos_dir_root.join(hex::encode(h.finalize()));
    if dir.is_dir() {
        return Ok(Some(dir));
    }
    let io = |p: &Path, e: std::io::Error| Error::Publish {
        message: format!("write topology repos.d {}: {e}", p.display()),
    };
    let tmp = cfg.repos_dir_root.join(format!(".tmp-{}-{}", std::process::id(), ulid::Ulid::new()));
    std::fs::create_dir_all(&tmp).map_err(|e| io(&tmp, e))?;
    for (name, body) in &cfg.topology_drop_ins {
        let p = tmp.join(name);
        std::fs::write(&p, body).map_err(|e| io(&p, e))?;
    }
    if let Err(e) = std::fs::rename(&tmp, &dir) {
        let _ = std::fs::remove_dir_all(&tmp);
        if !dir.is_dir() {
            return Err(io(&dir, e));
        }
    }
    Ok(Some(dir))
}

/// Resolve a descriptor's closure without composing it: the composer's own
/// answer, so the drift check cannot disagree with what `pkg compose` installs.
pub fn resolve_closure(
    cfg: &ComposeConfig,
    descriptor: &Path,
) -> Result<Vec<ClosureEntry>, Error> {
    let mut cmd = Command::new(&cfg.pkg_binary);
    if let Some(dir) = repos_dir_for(cfg, descriptor)? {
        cmd.arg("--repos-dir").arg(dir);
    }
    let out = run_bounded(
        cmd.arg("compose")
            .arg(format!("--composition={}", descriptor.display()))
            .arg("--json")
            .arg("--dry-run"),
        limit(cfg.resolve_timeout_secs),
        true,
    )
    .map_err(|e| Error::Publish {
        message: format!("run {} compose --dry-run: {e}", cfg.pkg_binary.display()),
    })?
    .ok_or_else(|| Error::Publish {
        message: format!(
            "{} compose --dry-run for {} did not finish within {}s \
             ([compose].resolve_timeout_secs); killed",
            cfg.pkg_binary.display(),
            descriptor.display(),
            cfg.resolve_timeout_secs
        ),
    })?;

    if !out.status.success() {
        // stderr, not stdout: a refusal is prose and the operator needs it
        // verbatim. Trimmed to the tail so a wall of resolver output does
        // not bury the line that says why.
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(Error::Publish {
            message: format!(
                "{} compose --dry-run failed for {}: {}",
                cfg.pkg_binary.display(),
                descriptor.display(),
                tail(&err, 8)
            ),
        });
    }

    let plan: ComposePlan =
        serde_json::from_slice(&out.stdout).map_err(|e| Error::Publish {
            message: format!(
                "parse compose plan for {}: {e} (is {} recent enough to emit \
                 --json --dry-run?)",
                descriptor.display(),
                cfg.pkg_binary.display()
            ),
        })?;

    closure_from_plan(cfg, descriptor, plan.install)
}

/// Refuse a plan that cannot fingerprint what it names: an empty install
/// list, or an entry without the payload digest that makes a same-version
/// rebuild visible as drift.
fn closure_from_plan(
    cfg: &ComposeConfig,
    descriptor: &Path,
    install: Vec<PlanEntry>,
) -> Result<Vec<ClosureEntry>, Error> {
    if install.is_empty() {
        return Err(Error::Publish {
            message: format!(
                "{} compose plan for {} installs nothing; refusing an empty closure",
                cfg.pkg_binary.display(),
                descriptor.display()
            ),
        });
    }
    if let Some(p) = install.iter().find(|p| p.digest.is_empty()) {
        return Err(Error::Publish {
            message: format!(
                "{} compose plan for {} gives {}/{} no digest; advance pkg to one that \
                 emits release and digest",
                cfg.pkg_binary.display(),
                descriptor.display(),
                p.name,
                p.subpkg
            ),
        });
    }
    Ok(install
        .into_iter()
        .map(|p| ClosureEntry {
            name: p.name,
            subpkg: p.subpkg,
            version: p.version,
            release: p.release,
            digest: p.digest,
        })
        .collect())
}

/// stdout of `pkg <args>` if it exits 0 inside the resolve deadline.
fn probe(cfg: &ComposeConfig, args: &[&str]) -> Option<String> {
    run_bounded(
        Command::new(&cfg.pkg_binary).args(args),
        limit(cfg.resolve_timeout_secs),
        true,
    )
    .ok()
    .flatten()
    .filter(|o| o.status.success())
    .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
}

/// The composing binary's version string; best-effort, empty if it will not answer.
pub fn composer_version(cfg: &ComposeConfig) -> String {
    probe(cfg, &["--version"]).map(|v| v.trim().to_string()).unwrap_or_default()
}

/// Report suffixes from pkg-sbom.1; a fixed list, not a glob, so a
/// gigabyte intermediate beside the output is never published by accident.
const REPORT_SUFFIXES: &[&str] =
    &[".spdx.json", ".spdx.json.sig", ".cdx.json", ".cdx.json.sig", ".licenses.json"];

/// `pkg compose --help`, to ask which report flags the `pkg` on disk knows. A
/// lagging distro `pkg` would fail the whole compose on an unknown flag,
/// losing the image over a report.
fn compose_help(cfg: &ComposeConfig) -> String {
    probe(cfg, &["compose", "--help"]).unwrap_or_default()
}

/// What the dispatcher stamps on each SBOM a compose writes: the image key
/// signs it, and the release's cut time dates it. No version: the SBOMs of
/// two builds of one closure at one release must be byte-identical, and
/// anything per-build would break that.
#[derive(Debug, Default, Clone, Copy)]
pub struct SbomStamp<'a> {
    /// A 32-byte raw seed file, the format `pkg --sbom-sign-key` reads.
    pub key: Option<&'a Path>,
    /// `released_at` as seconds since the epoch, for `--sbom-date`.
    pub date: Option<i64>,
}

/// One composed artifact, plus whatever reports were written beside it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Composed {
    pub artifact: PathBuf,
    /// Report sidecars in `staging`, to be published with the artifact.
    pub reports: Vec<PathBuf>,
    /// The closure pkg reports composing (`compose-result`); `None` from a
    /// pkg too old to emit one.
    pub installed: Option<Vec<ClosureEntry>>,
    /// The plan pkg printed before composing (`compose-plan`).
    pub planned: Option<Vec<ClosureEntry>>,
}

/// Compose one descriptor into `staging` and return the artifact's path.
///
/// stdout and stderr are inherited so the harness's log capture picks them
/// up exactly as it does for a build.
pub fn compose_descriptor(
    cfg: &ComposeConfig,
    c: &CompositionRef,
    staging: &Path,
    stamp: SbomStamp<'_>,
) -> Result<Composed, Error> {
    // A resumed job reuses its job id, so an interrupted run's output could otherwise pass the exists() check below.
    remove_tree(staging).map_err(|e| Error::Publish {
        message: format!("clear staging {}: {e}", staging.display()),
    })?;
    std::fs::create_dir_all(staging).map_err(|e| Error::Publish {
        message: format!("create staging {}: {e}", staging.display()),
    })?;

    let output = staging.join(match c.artifact_extension() {
        Some(ext) => format!("{}.{ext}", c.dir_name),
        None => c.dir_name.clone(),
    });

    // A failed compose writes no manifest, so this line is the only record of which pkg ran.
    eprintln!(
        "worker: composing {} ({}) with {} [{}] -> {}",
        c.dir_name,
        c.kind.as_str(),
        cfg.pkg_binary.display(),
        {
            let v = composer_version(cfg);
            if v.is_empty() { "version unknown".to_string() } else { v }
        },
        output.display()
    );

    // Reports are wanted by default, but never at the cost of the image.
    let wants_reports = !cfg.sbom.is_empty() || cfg.licenses;
    let help = if wants_reports { compose_help(cfg) } else { String::new() };
    let reports = wants_reports && help.contains("--sbom");
    if wants_reports && !reports {
        eprintln!(
            "worker: {} does not understand `compose --sbom`; publishing {} with no SBOM \
             and no licence report. Advance the packaged pkg to restore them.",
            cfg.pkg_binary.display(),
            c.dir_name
        );
    }

    let mut cmd = Command::new(&cfg.pkg_binary);
    if let Some(dir) = repos_dir_for(cfg, &c.path)? {
        cmd.arg("--repos-dir").arg(dir);
    }
    cmd.arg("compose")
        .arg(format!("--composition={}", c.path.display()))
        .arg(format!("--output={}", output.display()))
        .arg("--json");
    if reports {
        if !cfg.sbom.is_empty() {
            cmd.arg(format!("--sbom={}", cfg.sbom.join(",")));
            sbom_stamp_args(cfg, &help, stamp, &mut cmd, &c.dir_name);
        }
        if cfg.licenses {
            cmd.arg("--licenses");
        }
    }
    let status = run_bounded(&mut cmd, limit(cfg.timeout_secs), false)
        .map_err(|e| Error::Publish {
            message: format!("run {} compose: {e}", cfg.pkg_binary.display()),
        })?
        .ok_or_else(|| Error::Publish {
            message: format!(
                "{} compose for {} did not finish within {}s ([compose].timeout_secs); killed",
                cfg.pkg_binary.display(),
                c.dir_name,
                cfg.timeout_secs
            ),
        })?;
    print_stdout(&status.stdout);
    let stdout = status.stdout;
    let status = status.status;

    if !status.success() {
        return Err(Error::Publish {
            message: format!(
                "{} compose failed for {} ({}); see the job log",
                cfg.pkg_binary.display(),
                c.dir_name,
                status
            ),
        });
    }

    if !output.exists() {
        // Caught here rather than as the publisher's bare rename ENOENT.
        return Err(Error::Publish {
            message: format!(
                "{} compose reported success but wrote no artifact at {}",
                cfg.pkg_binary.display(),
                output.display()
            ),
        });
    }

    let ClosureDocuments { installed, planned } = closure_documents(cfg, c, &stdout)?;
    Ok(Composed { reports: report_files(&output), artifact: output, installed, planned })
}

/// The signature and provenance flags, each only if this `pkg`
/// knows it: an unsigned SBOM is still worth publishing.
fn sbom_stamp_args(
    cfg: &ComposeConfig,
    help: &str,
    stamp: SbomStamp<'_>,
    cmd: &mut Command,
    name: &str,
) {
    let mut missing = Vec::new();
    let mut flag = |flag: &'static str, arg: Option<String>| {
        let Some(arg) = arg else { return };
        if help.contains(flag) {
            cmd.arg(arg);
        } else {
            missing.push(flag);
        }
    };
    flag("--sbom-sign-key", stamp.key.map(|k| format!("--sbom-sign-key={}", k.display())));
    flag("--sbom-provenance", cfg.sbom_provenance.then(|| "--sbom-provenance".to_string()));
    flag("--sbom-date", stamp.date.map(|d| format!("--sbom-date={d}")));
    if !missing.is_empty() {
        eprintln!(
            "worker: {} does not understand {}; the SBOMs of {name} go without them",
            cfg.pkg_binary.display(),
            missing.join(", ")
        );
    }
}

/// The `compose-result` and `compose-plan` closures in a compose's stdout.
fn closure_documents(
    cfg: &ComposeConfig,
    c: &CompositionRef,
    stdout: &[u8],
) -> Result<ClosureDocuments, Error> {
    let mut docs = ClosureDocuments::default();
    for doc in serde_json::Deserializer::from_slice(stdout).into_iter::<ComposeDoc>() {
        let Ok(doc) = doc else {
            eprintln!(
                "worker: {} compose stdout for {} is not a JSON document stream; \
                 reading no closure from the rest of it",
                cfg.pkg_binary.display(),
                c.dir_name
            );
            break;
        };
        match doc.kind.as_str() {
            "compose-result" => docs.installed = Some(closure_from_plan(cfg, &c.path, doc.install)?),
            "compose-plan" => docs.planned = Some(closure_from_plan(cfg, &c.path, doc.install)?),
            _ => {}
        }
    }
    Ok(docs)
}

#[derive(Default)]
struct ClosureDocuments {
    installed: Option<Vec<ClosureEntry>>,
    planned: Option<Vec<ClosureEntry>>,
}

/// For a pkg too old to report `compose-result`: its own plan is the
/// closure it composed, unless the repos moved under it mid-compose, so
/// re-resolve and refuse to publish if the fingerprint changed.
fn closure_unmoved(
    cfg: &ComposeConfig,
    c: &CompositionRef,
    planned: Option<Vec<ClosureEntry>>,
) -> Result<Vec<ClosureEntry>, Error> {
    let Some(planned) = planned else {
        return Err(Error::Publish {
            message: format!(
                "{} compose printed neither a compose-result nor a compose-plan under \
                 --json; cannot tell which closure {} was composed from, refusing to publish",
                cfg.pkg_binary.display(),
                c.dir_name
            ),
        });
    };
    eprintln!(
        "worker: {} reported no compose-result; re-resolving {} to confirm the closure \
         did not move during the compose. Advance pkg to resolve once.",
        cfg.pkg_binary.display(),
        c.dir_name
    );
    let before = crate::publisher_images::closure_fingerprint(&planned);
    let after = crate::publisher_images::closure_fingerprint(&resolve_closure(cfg, &c.path)?);
    if before != after {
        let message = format!(
            "closure of {} moved during the compose ({} -> {}); refusing to publish an image \
             whose recorded closure may not be what it holds -- the next sweep recomposes",
            c.dir_name,
            short(&before),
            short(&after)
        );
        eprintln!("worker: {message}");
        return Err(Error::Publish { message });
    }
    Ok(planned)
}

/// Pass a captured stdout on to the job log, which captures ours.
fn print_stdout(bytes: &[u8]) {
    use std::io::Write;
    let mut out = std::io::stdout().lock();
    let _ = out.write_all(bytes);
    let _ = out.flush();
}

/// The report sidecars that actually landed beside `artifact`; none is not an error.
fn report_files(artifact: &Path) -> Vec<PathBuf> {
    let Some(name) = artifact.file_name().and_then(|n| n.to_str()) else {
        return Vec::new();
    };
    REPORT_SUFFIXES
        .iter()
        .map(|suffix| artifact.with_file_name(format!("{name}{suffix}")))
        .filter(|p| p.is_file())
        .collect()
}

/// The closure half of a closure compose, resolved for the worker: where
/// the store is, where the build publishes, and the key its packages verify
/// under. See docs/design/image-store.md, "Closure images".
#[derive(Debug, Clone)]
pub struct Overlay {
    pub store: PathBuf,
    pub images_root: PathBuf,
    pub trust_key: String,
    /// The package patch's TOML text, applied to the copy and recorded in
    /// `image.json`.
    pub patch: Option<String>,
}

impl Overlay {
    /// The overlay a closure-compose run describes: `run.stage_repo` names
    /// the repo whose seed signed the store's builds.
    pub fn for_run(config: &Config, run: &Run, store: PathBuf) -> Result<Overlay, Error> {
        let name = run.stage_repo.as_str();
        let repo = config.stage_repos.iter().find(|r| r.name == name).ok_or_else(|| {
            Error::ConfigInvalid {
                message: format!("closure compose: no stage repo {name}"),
            }
        })?;
        let seed = repo.signing_key_seed_hex.as_deref().ok_or_else(|| Error::ConfigInvalid {
            message: format!(
                "closure compose: stage repo {name} has no signing seed, so the key its \
                 closure builds were signed with is unknown"
            ),
        })?;
        let key = pkg_sign::PrivateKey::from_seed_hex(seed).map_err(|e| Error::ConfigInvalid {
            message: format!("closure compose: stage repo {name} seed: {e}"),
        })?;
        Ok(Overlay {
            images_root: crate::scheduler::ClosureOverlay::images_root(&store),
            store,
            trust_key: hex::encode(key.public_key().as_bytes()),
            patch: None,
        })
    }

    /// The `repos` entry the overlay appends, as the manifest records it.
    fn repo_ref(&self) -> crate::compositions::RepoRef {
        crate::compositions::RepoRef {
            name: "closure".to_string(),
            path: Some(self.store.display().to_string()),
            url: None,
            trust_key: Some(self.trust_key.clone()),
            trust_key_file: None,
        }
    }
}

/// Copy the descriptor directory of `c` to `dest` with the overlay entry
/// appended to its `repos` array, last so it outranks every other entry,
/// and the overlay's package patch applied to `[packages]`.
/// The array is edited as a TOML value; its other entries are never read.
pub fn overlay_descriptor(
    c: &CompositionRef,
    overlay: &Overlay,
    repo: &Path,
    dest: &Path,
) -> Result<CompositionRef, Error> {
    let bad = |why: String| Error::CompositionInvalid {
        name: c.dir_name.clone(),
        message: why,
    };
    let src = c.path.parent().ok_or_else(|| bad("descriptor has no directory".into()))?;
    remove_tree(dest).map_err(|e| bad(format!("clear {}: {e}", dest.display())))?;
    copy_tree(src, dest).map_err(|e| bad(format!("copy descriptor to {}: {e}", dest.display())))?;

    let text = std::fs::read_to_string(&c.path).map_err(|e| bad(format!("read: {e}")))?;
    let mut doc: toml::Table = toml::from_str(&text).map_err(|e| bad(format!("parse: {e}")))?;
    let repos = match doc.get_mut("repos") {
        Some(toml::Value::Array(a)) if !a.is_empty() => a,
        _ => {
            return Err(bad(
                "names no repos; overlaying a closure would replace the composer's whole \
                 repo chain instead of adding to it"
                    .into(),
            ));
        }
    };
    // The copy sits elsewhere, so every path the composer resolves against
    // the descriptor's directory is pinned to the original one: a
    // `trust_key_file = "../Base.keys"` must still find the keys.
    for r in repos.iter_mut().filter_map(toml::Value::as_table_mut) {
        for key in ["tuf_root", "path", "trust_key_file"] {
            absolutize(r, key, src);
        }
    }
    let mut entry = toml::Table::new();
    entry.insert("name".into(), "closure".into());
    entry.insert("path".into(), repo.display().to_string().into());
    entry.insert("trust_key".into(), overlay.trust_key.clone().into());
    repos.push(toml::Value::Table(entry));

    if let Some(seed) = doc.get_mut("seed").and_then(toml::Value::as_table_mut) {
        absolutize(seed, "path", src);
    }

    // Applied again rather than trusted from dispatch: the descriptor may
    // have changed since the route dry-applied it.
    if let Some(text) = &overlay.patch {
        if let Some(patch) = crate::compose_patch::PackagePatch::parse(text).map_err(bad)? {
            patch.apply(&mut doc).map_err(|e| bad(format!("package patch: {e}")))?;
        }
    }

    let path = dest.join("composition.toml");
    let body = toml::to_string(&doc).map_err(|e| bad(format!("serialize: {e}")))?;
    std::fs::write(&path, body).map_err(|e| bad(format!("write {}: {e}", path.display())))?;

    let mut out = c.clone();
    out.path = path;
    out.repos.push(overlay.repo_ref());
    Ok(out)
}

fn absolutize(table: &mut toml::Table, key: &str, base: &Path) {
    if let Some(toml::Value::String(p)) = table.get_mut(key) {
        if Path::new(p.as_str()).is_relative() {
            *p = base.join(p.as_str()).display().to_string();
        }
    }
}

/// The closure store as `pkg` reads a path repo: everything but the
/// store's root-level `.toml` / `.pkg-meta` files, which `pkg` would parse
/// as flat-layout package manifests -- and the store keeps designer's
/// `pins.toml` there. Symlinks into the store, so nothing is copied.
pub fn store_view(store: &Path, dest: &Path) -> std::io::Result<()> {
    remove_tree(dest)?;
    std::fs::create_dir_all(dest)?;
    for entry in std::fs::read_dir(store)? {
        let entry = entry?;
        let path = entry.path();
        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
        if entry.file_type()?.is_file() && (ext == "toml" || ext == "pkg-meta") {
            continue;
        }
        std::os::unix::fs::symlink(&path, dest.join(entry.file_name()))?;
    }
    Ok(())
}

/// Regular files and directories only, dot-entries skipped -- the same set
/// the descriptor digest covers.
fn copy_tree(src: &Path, dest: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dest)?;
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        if entry.file_name().to_string_lossy().starts_with('.') {
            continue;
        }
        let ty = entry.file_type()?;
        let to = dest.join(entry.file_name());
        if ty.is_dir() {
            copy_tree(&entry.path(), &to)?;
        } else if ty.is_file() {
            std::fs::copy(entry.path(), &to)?;
        }
    }
    Ok(())
}

/// Run one compose job end to end: resolve, compose, publish, record.
///
/// With `overlay` the descriptor is composed from an overlaid copy and the
/// build publishes under the overlay's images root.
pub fn run_compose_job(
    config: &Config,
    job: &Job,
    run: &Run,
    signer: &dyn SigningService,
    overlay: Option<&Overlay>,
) -> Result<PublishedImage, Error> {
    let root = config.compositions_root();
    let scan = crate::compositions::scan(&root);
    let name = job.recipe.as_str();

    if let Some(p) = scan.problems.iter().find(|p| p.dir_name == name) {
        return Err(Error::CompositionInvalid {
            name: name.to_string(),
            message: p.error.clone(),
        });
    }
    let c = scan.get(name).ok_or_else(|| Error::CompositionUnknown(name.to_string()))?;

    // Compose what is on disk now; the manifest records the hash of those bytes.
    if c.descriptor_sha256 != run.registry_sha {
        eprintln!(
            "worker: {} descriptor changed since dispatch ({} -> {}); \
             composing the current one",
            name,
            short(&run.registry_sha),
            short(&c.descriptor_sha256)
        );
    }

    let started_at = crate::clock::now_rfc3339();
    let images_root = overlay.map_or_else(|| config.images_root(), |o| o.images_root.clone());
    std::fs::create_dir_all(&images_root).map_err(|e| Error::Publish {
        message: format!("create {}: {e}", images_root.display()),
    })?;
    let staging = staging_dir(&images_root, job.id.as_str());
    let descriptor_copy = images_root.join(format!(".descriptor-{}", job.id.as_str()));
    let repo_view = images_root.join(format!(".repo-{}", job.id.as_str()));
    let key_dir = images_root.join(format!(".sbom-key-{}", job.id.as_str()));

    // Staging is cleared on every exit path: a failed tree is gigabytes in a dot-dir nobody lists.
    let result = (|| -> Result<PublishedImage, Error> {
        let overlaid;
        let c = match overlay {
            Some(o) => {
                eprintln!(
                    "worker: overlaying closure store {} (trust key {})",
                    o.store.display(),
                    short(&o.trust_key)
                );
                store_view(&o.store, &repo_view).map_err(|e| Error::Publish {
                    message: format!("closure store view {}: {e}", repo_view.display()),
                })?;
                overlaid = overlay_descriptor(c, o, &repo_view, &descriptor_copy)?;
                &overlaid
            }
            None => c,
        };
        let key = sbom_key_file(config, &key_dir)?;
        let publisher = ImagePublisher::new(images_root.clone());
        let released_at = c.version.as_deref().map(|v| {
            publisher.release_cut(&c.dir_name, v).unwrap_or_else(|| started_at.clone())
        });
        let date = released_at.as_deref().and_then(crate::compose_converge::parse_rfc3339_epoch);
        let stamp = SbomStamp { key: key.as_deref(), date };
        let composed = compose_descriptor(&config.compose, c, &staging, stamp)?;
        let closure = match composed.installed {
            Some(installed) => installed,
            None => closure_unmoved(&config.compose, c, composed.planned)?,
        };
        publisher.publish(
            PublishRequest {
                composition: c,
                build_id: job.id.as_str().to_string(),
                run_id: run.id.as_str().to_string(),
                started_at,
                finished_at: crate::clock::now_rfc3339(),
                composed_by: composer_version(&config.compose),
                released_at,
                closure,
                staged_artifact: composed.artifact,
                staged_reports: composed.reports,
                patch: overlay.and_then(|o| o.patch.clone()),
            },
            signer,
        )
    })();

    for dir in [&staging, &descriptor_copy, &repo_view, &key_dir] {
        if let Err(e) = remove_tree(dir) {
            eprintln!("worker: could not clear {}: {e}", dir.display());
        }
    }

    result
}

/// The image seed as the raw key file `pkg` reads, in a 0700 directory the
/// job removes on every exit path. `None` with no image key configured.
fn sbom_key_file(config: &Config, dir: &Path) -> Result<Option<PathBuf>, Error> {
    use std::io::Write;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    let Some(seed) = crate::config::image_signing_seed(config.trust_key_dir.as_deref())? else {
        return Ok(None);
    };
    let bad = |e: std::io::Error| Error::Publish {
        message: format!("SBOM signing key in {}: {e}", dir.display()),
    };
    let raw = hex::decode(&seed).map_err(|e| Error::ConfigInvalid {
        message: format!("image signing seed: {e}"),
    })?;
    remove_tree(dir).map_err(bad)?;
    std::fs::DirBuilder::new().mode(0o700).create(dir).map_err(bad)?;
    let path = dir.join("images.key");
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .and_then(|mut f| f.write_all(&raw))
        .map_err(bad)?;
    Ok(Some(path))
}

/// A dot-dir under the image store, so the publisher's rename stays on one
/// filesystem and the composition listing skips it.
pub fn staging_dir(images_root: &Path, job_id: &str) -> PathBuf {
    images_root.join(format!(".staging-{job_id}"))
}

/// `remove_dir_all` that first restores `u+w` on each directory, because a
/// prebake trigger (ca-trust) leaves 0555 dirs in a composed staging tree.
pub fn remove_tree(path: &Path) -> std::io::Result<()> {
    if !path.exists() {
        return Ok(());
    }
    restore_write(path)?;
    std::fs::remove_dir_all(path)
}

fn restore_write(dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let meta = std::fs::symlink_metadata(dir)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Ok(());
    }
    let mode = meta.permissions().mode();
    if mode & 0o200 == 0 {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode | 0o200))?;
    }
    for entry in std::fs::read_dir(dir)? {
        restore_write(&entry?.path())?;
    }
    Ok(())
}

fn tail(s: &str, lines: usize) -> String {
    let all: Vec<&str> = s.lines().filter(|l| !l.trim().is_empty()).collect();
    all[all.len().saturating_sub(lines)..].join("; ")
}

fn short(sha: &str) -> &str {
    &sha[..sha.len().min(12)]
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A stub `pkg` on PATH-free absolute paths, so the worker's contract
    /// with the binary is testable without a real composer.
    fn stub_pkg(dir: &Path, script: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        // Write-then-rename, not write-in-place. Tests run as threads of one
        // process, and a fork+exec inherits every fd open for writing at the
        // moment it forks -- so a sibling test still writing its own stub
        // makes this one's exec fail with ETXTBSY. A rename hands over a
        // file no fd refers to.
        let tmp = dir.join("pkg-stub.tmp");
        let p = dir.join("pkg-stub");
        let body = format!("#!/bin/sh\n[ -n \"$STUB_PROBE\" ] && exit 0\n{script}\n");
        std::fs::write(&tmp, body).unwrap();
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::rename(&tmp, &p).unwrap();
        // The rename does not cover a child a sibling forked while the write
        // fd was open: it holds that fd until its own exec. One clean exec
        // proves no writer is left, and none can appear after it.
        for _ in 0..500 {
            match Command::new(&p).env("STUB_PROBE", "1").status() {
                Err(e) if e.raw_os_error() == Some(26) => {
                    std::thread::sleep(Duration::from_millis(2))
                }
                Err(e) => panic!("probe {}: {e}", p.display()),
                Ok(_) => return p,
            }
        }
        panic!("{} stayed busy", p.display())
    }

    fn cfg_with(pkg: PathBuf) -> ComposeConfig {
        ComposeConfig {
            // Beside the stub, in its temp dir: the default is the empty
            // path, which would put the repos.d tree in the crate directory.
            repos_dir_root: pkg.with_file_name("compose-repos.d"),
            pkg_binary: pkg,
            ..ComposeConfig::default()
        }
    }

    fn topology() -> Vec<crate::config::StageRepoConfig> {
        let repo = |name: &str, url: Option<&str>, floor: Option<&str>| crate::config::StageRepoConfig {
            name: name.into(),
            root: PathBuf::from(format!("/var/lib/dispatcher/repos/{name}")),
            url: url.map(str::to_string),
            trust_root_path: PathBuf::from(format!("/var/lib/dispatcher/trust/{name}.root.json")),
            buildroot_repo: floor.map(str::to_string),
            ..Default::default()
        };
        vec![
            repo("Sandcastle-Base", Some("https://d.example/Base/"), None),
            repo("Sandcastle-Common", Some("https://d.example/Common/"), Some("Sandcastle-Base")),
            repo("Dev", None, Some("Sandcastle-Common")),
            repo("Orphan", None, Some("Gone")),
        ]
    }

    #[test]
    fn the_topology_renders_as_drop_ins_pkg_reads() {
        let d: std::collections::BTreeMap<String, toml::Value> = render_drop_ins(&topology())
            .into_iter()
            .map(|(f, body)| (f, toml::from_str(&body).unwrap()))
            .collect();
        let common = &d["Sandcastle-Common.toml"];
        assert_eq!(common["url"].as_str(), Some("https://d.example/Common/"));
        assert_eq!(
            common["tuf_root"].as_str(),
            Some("/var/lib/dispatcher/trust/Sandcastle-Common.root.json")
        );
        assert_eq!(common["consumes"].as_array().unwrap()[0].as_str(), Some("Sandcastle-Base"));
        assert!(common.get("path").is_none());
        let dev = &d["Dev.toml"];
        assert_eq!(dev["path"].as_str(), Some("/var/lib/dispatcher/repos/Dev"));
        assert!(dev.get("url").is_none() && dev.get("tuf_root").is_none());
        assert!(d["Sandcastle-Base.toml"]["consumes"].as_array().unwrap().is_empty());
        // pkg refuses a dangling consume, so a floor outside the topology is dropped.
        assert!(d["Orphan.toml"]["consumes"].as_array().unwrap().is_empty());
    }

    #[test]
    fn only_a_descriptor_that_names_a_repo_gets_the_topology_as_repos_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let args = tmp.path().join("args");
        let pkg = stub_pkg(
            tmp.path(),
            &format!(
                "echo \"$@\" >> {}\necho '{{\"install\":[{{\"name\":\"h\",\"subpkg\":\"bin\",\"digest\":\"a\"}}]}}'",
                args.display()
            ),
        );
        let cfg = ComposeConfig {
            pkg_binary: pkg,
            topology_drop_ins: render_drop_ins(&topology()),
            repos_dir_root: tmp.path().join("compose-repos.d"),
            ..ComposeConfig::default()
        };
        let named = tmp.path().join("named.toml");
        std::fs::write(&named, "repos = [\"Dev\"]\n[composition]\nname = \"n\"\ntype = \"oci\"\n").unwrap();
        let tables = tmp.path().join("tables.toml");
        std::fs::write(
            &tables,
            "[composition]\nname = \"t\"\ntype = \"oci\"\n[[repos]]\nname = \"R\"\npath = \"/r\"\n",
        )
        .unwrap();

        resolve_closure(&cfg, &named).unwrap();
        resolve_closure(&cfg, &named).unwrap();
        resolve_closure(&cfg, &tables).unwrap();
        let lines: Vec<String> =
            std::fs::read_to_string(&args).unwrap().lines().map(str::to_string).collect();
        assert_eq!(lines.len(), 3);
        let dir = lines[0].strip_prefix("--repos-dir ").unwrap().split(' ').next().unwrap();
        assert_eq!(lines[0], lines[1], "one directory per distinct topology");
        assert!(Path::new(dir).join("Dev.toml").is_file(), "{dir}");
        assert!(lines[2].starts_with("compose "), "{}", lines[2]);
        let entries: Vec<_> = std::fs::read_dir(&cfg.repos_dir_root).unwrap().collect();
        assert_eq!(entries.len(), 1, "no temp dir left behind");
    }

    #[test]
    fn a_plan_becomes_a_closure_with_release_and_digest() {
        let tmp = tempfile::tempdir().unwrap();
        let pkg = stub_pkg(
            tmp.path(),
            r#"cat <<'EOF'
{"ok":true,"kind":"compose-plan","output":"/x",
 "install":[{"name":"glibc","subpkg":"lib","version":"2.41","release":3,"digest":"aa"},
            {"name":"bash","subpkg":"bin","version":"5.3","release":1,"digest":"bb"}]}
EOF"#,
        );

        let c = resolve_closure(&cfg_with(pkg), Path::new("/x/composition.toml")).unwrap();
        assert_eq!(c.len(), 2);
        assert_eq!(c[0].name, "glibc");
        // release and digest are the fields that make a same-version
        // rebuild visible as drift; without them the sweep would sleep
        // through exactly the bumps it exists to notice.
        assert_eq!(c[0].release, 3);
        assert_eq!(c[0].digest, "aa");
    }

    #[test]
    fn a_plan_installing_nothing_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let pkg = stub_pkg(tmp.path(), r#"echo '{"ok":true}'"#);
        let err = resolve_closure(&cfg_with(pkg), Path::new("/x/composition.toml")).unwrap_err();
        assert!(format!("{err}").contains("installs nothing"), "{err}");
    }

    #[test]
    fn a_plan_entry_without_a_digest_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let pkg = stub_pkg(
            tmp.path(),
            r#"echo '{"ok":true,"install":[{"name":"glibc","subpkg":"lib","version":"2.41"}]}'"#,
        );
        let err = resolve_closure(&cfg_with(pkg), Path::new("/x/composition.toml")).unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("glibc/lib no digest"), "{msg}");
    }

    /// A hung resolve is killed at the deadline, its whole process group
    /// with it, and reads as an error the sweep turns into Unresolvable.
    #[test]
    fn a_resolve_past_its_deadline_is_killed_with_its_group() {
        let tmp = tempfile::tempdir().unwrap();
        let pidfile = tmp.path().join("grandchild.pid");
        let pkg = stub_pkg(
            tmp.path(),
            &format!("sleep 300 & echo $! > {}; wait", pidfile.display()),
        );
        let cfg = ComposeConfig { resolve_timeout_secs: 1, ..cfg_with(pkg) };
        let started = Instant::now();
        let err = resolve_closure(&cfg, Path::new("/x/composition.toml")).unwrap_err();
        assert!(started.elapsed() < Duration::from_secs(30));
        let msg = format!("{err}");
        assert!(msg.contains("did not finish within 1s"), "{msg}");
        assert!(msg.contains("resolve_timeout_secs"), "{msg}");

        let pid = std::fs::read_to_string(&pidfile).unwrap().trim().to_string();
        let gone = (0..100).any(|_| {
            let alive = Command::new("kill")
                .args(["-0", &pid])
                .stderr(Stdio::null())
                .status()
                .unwrap()
                .success();
            if alive {
                std::thread::sleep(Duration::from_millis(50));
            }
            !alive
        });
        assert!(gone, "the resolve's child {pid} survived the deadline");
    }

    #[test]
    fn a_compose_past_its_deadline_fails_the_job() {
        let tmp = tempfile::tempdir().unwrap();
        let pkg = stub_pkg(
            tmp.path(),
            r#"case "$*" in *--help*|*--version*) exit 1;; esac; sleep 300"#,
        );
        let cfg = ComposeConfig { timeout_secs: 1, ..cfg_with(pkg) };
        let started = Instant::now();
        let err = compose_descriptor(&cfg, &oci_ref(tmp.path()), &tmp.path().join("staging"), SbomStamp::default())
            .unwrap_err();
        assert!(started.elapsed() < Duration::from_secs(30));
        let msg = format!("{err}");
        assert!(msg.contains("did not finish within 1s ([compose].timeout_secs)"), "{msg}");
    }

    #[test]
    fn a_failed_dry_run_surfaces_the_refusal_not_just_an_exit_code() {
        let tmp = tempfile::tempdir().unwrap();
        let pkg = stub_pkg(
            tmp.path(),
            "echo 'noise' >&2; echo 'no trust keys; give each [[repos]] entry a trust_key' >&2; exit 2",
        );
        let err = resolve_closure(&cfg_with(pkg), Path::new("/x/composition.toml")).unwrap_err();
        assert!(format!("{err}").contains("no trust keys"), "{err}");
    }

    #[test]
    fn unparseable_plan_output_names_the_binary_that_produced_it() {
        let tmp = tempfile::tempdir().unwrap();
        let pkg = stub_pkg(tmp.path(), "echo 'not json'");
        let err = resolve_closure(&cfg_with(pkg), Path::new("/x/composition.toml")).unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("pkg-stub"), "{msg}");
        assert!(msg.contains("--json --dry-run"), "{msg}");
    }

    #[test]
    fn a_missing_pkg_binary_says_which_path_it_tried() {
        let cfg = cfg_with(PathBuf::from("/nonexistent/pkg"));
        let err = resolve_closure(&cfg, Path::new("/x/composition.toml")).unwrap_err();
        assert!(format!("{err}").contains("/nonexistent/pkg"), "{err}");
    }

    #[test]
    fn compose_exiting_zero_without_writing_an_artifact_is_an_error() {
        // Caught here rather than left to the publisher's rename, which
        // would report a bare ENOENT on a path nobody asked about.
        let tmp = tempfile::tempdir().unwrap();
        let pkg = stub_pkg(tmp.path(), "exit 0");
        let c = crate::compositions::CompositionRef {
            dir_name: "container-base".into(),
            declared_name: "container-base".into(),
            description: String::new(),
            kind: crate::compositions::Kind::Oci,
            arch: None,
            version: None,
            path: tmp.path().join("composition.toml"),
            descriptor_sha256: "a".repeat(64),
            repos: Vec::new(),
            disk_format: None,
        };
        let err = compose_descriptor(&cfg_with(pkg), &c, &tmp.path().join("staging"), SbomStamp::default()).unwrap_err();
        assert!(format!("{err}").contains("wrote no artifact"), "{err}");
    }

    /// A composition ref pointing at `dir`, for the compose-path tests.
    fn oci_ref(dir: &Path) -> crate::compositions::CompositionRef {
        crate::compositions::CompositionRef {
            dir_name: "container-base".into(),
            declared_name: "container-base".into(),
            description: String::new(),
            kind: crate::compositions::Kind::Oci,
            arch: None,
            version: None,
            path: dir.join("composition.toml"),
            descriptor_sha256: "a".repeat(64),
            repos: Vec::new(),
            disk_format: None,
        }
    }

    /// A composer that knows the flags gets them, and what it writes beside
    /// the artifact comes back to be published.
    #[test]
    fn a_current_composer_is_asked_for_reports_and_they_come_back() {
        let tmp = tempfile::tempdir().unwrap();
        let pkg = stub_pkg(
            tmp.path(),
            // --help advertises the flag; the compose records its argv and
            // writes the artifact plus the sidecars.
            r#"case "$*" in
  *--help*) echo '      --sbom <FORMAT>'; exit 0 ;;
esac
for a in "$@"; do case "$a" in --output=*) out="${a#--output=}" ;; esac; done
# The --version probe has no --output; recording it would land in the cwd.
[ -n "$out" ] || exit 0
printf '%s\n' "$*" > "$(dirname "$out")/argv"
touch "$out" "$out.spdx.json" "$out.cdx.json" "$out.licenses.json"
exit 0"#,
        );
        let staging = tmp.path().join("staging");
        let composed = compose_descriptor(&cfg_with(pkg), &oci_ref(tmp.path()), &staging, SbomStamp::default()).unwrap();

        let argv = std::fs::read_to_string(staging.join("argv")).unwrap();
        assert!(argv.contains("--sbom=spdx,cyclonedx"), "{argv}");
        assert!(argv.contains("--licenses"), "{argv}");

        let names: Vec<String> = composed
            .reports
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        // An OCI artifact is a directory with no extension, so the reports
        // sit beside it under the composition's own name.
        assert_eq!(
            names,
            [
                "container-base.spdx.json",
                "container-base.cdx.json",
                "container-base.licenses.json"
            ]
        );
    }

    /// The version-skew path, and the one that must not cost an image: a
    /// `pkg` too old for the flags is composed with anyway.
    #[test]
    fn an_old_composer_loses_the_reports_and_not_the_image() {
        let tmp = tempfile::tempdir().unwrap();
        let pkg = stub_pkg(
            tmp.path(),
            // No --sbom in its help, and it would fail on an unknown flag,
            // exactly as clap does.
            r#"case "$*" in
  *--help*) echo '      --output <PATH>'; exit 0 ;;
  *--sbom*|*--licenses*) echo 'error: unexpected argument' >&2; exit 2 ;;
esac
for a in "$@"; do case "$a" in --output=*) out="${a#--output=}" ;; esac; done
touch "$out"
exit 0"#,
        );
        let staging = tmp.path().join("staging");
        let composed = compose_descriptor(&cfg_with(pkg), &oci_ref(tmp.path()), &staging, SbomStamp::default()).unwrap();
        assert!(composed.artifact.is_file());
        assert!(composed.reports.is_empty());
    }

    /// Only the documented suffixes. A disk compose leaves a raw
    /// intermediate beside its output, and publishing gigabytes of scratch
    /// because a pattern matched it would be a bad day.
    #[test]
    fn only_the_named_report_suffixes_are_collected() {
        let tmp = tempfile::tempdir().unwrap();
        let artifact = tmp.path().join("disk.img");
        for name in [
            "disk.img",
            "disk.img.spdx.json",
            "disk.img.cdx.json",
            "disk.img.licenses.json",
            "disk.img.raw",
            "disk.img.staging",
        ] {
            std::fs::write(tmp.path().join(name), b"x").unwrap();
        }
        let got: Vec<String> = report_files(&artifact)
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            got,
            ["disk.img.spdx.json", "disk.img.cdx.json", "disk.img.licenses.json"]
        );
    }

    /// A squashfs is a file artifact named after the composition, and pkg
    /// stages its tree beside it: the worker passes `<name>.squashfs`, gets
    /// the image and its sidecars back, and leaves the staging tree out of
    /// what is published.
    #[test]
    fn a_squashfs_composes_to_its_named_file_and_publishes_no_staging_tree() {
        let tmp = tempfile::tempdir().unwrap();
        let pkg = stub_pkg(
            tmp.path(),
            r#"case "$*" in
  *--help*) echo '      --sbom <FORMAT>'; exit 0 ;;
esac
for a in "$@"; do case "$a" in --output=*) out="${a#--output=}" ;; esac; done
[ -n "$out" ] || exit 0
printf '%s\n' "$*" > "$(dirname "$out")/argv"
mkdir -p "${out%.squashfs}.staging/usr/bin"
touch "${out%.squashfs}.staging/usr/bin/sh"
printf 'hsqs' > "$out"
touch "$out.spdx.json" "$out.cdx.json" "$out.licenses.json"
exit 0"#,
        );
        let c = crate::compositions::CompositionRef {
            kind: crate::compositions::Kind::Squashfs,
            dir_name: "appliance-root".into(),
            declared_name: "appliance-root".into(),
            ..oci_ref(tmp.path())
        };
        let staging = tmp.path().join("staging");
        let composed = compose_descriptor(&cfg_with(pkg), &c, &staging, SbomStamp::default()).unwrap();

        assert_eq!(composed.artifact, staging.join("appliance-root.squashfs"));
        assert_eq!(std::fs::read(&composed.artifact).unwrap(), b"hsqs");
        let argv = std::fs::read_to_string(staging.join("argv")).unwrap();
        assert!(
            argv.contains(&format!("--output={}", composed.artifact.display())),
            "{argv}"
        );
        let names: Vec<String> = composed
            .reports
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            names,
            [
                "appliance-root.squashfs.spdx.json",
                "appliance-root.squashfs.cdx.json",
                "appliance-root.squashfs.licenses.json"
            ]
        );
    }

    /// Asking for nothing asks for nothing: an operator who set `sbom = []`
    /// and `licenses = false` gets no flags and no warning.
    #[test]
    fn reports_can_be_turned_off_entirely() {
        let tmp = tempfile::tempdir().unwrap();
        let pkg = stub_pkg(
            tmp.path(),
            r#"case "$*" in
  *--help*) echo '      --sbom <FORMAT>'; exit 0 ;;
esac
for a in "$@"; do case "$a" in --output=*) out="${a#--output=}" ;; esac; done
# The --version probe has no --output; recording it would land in the cwd.
[ -n "$out" ] || exit 0
printf '%s\n' "$*" > "$(dirname "$out")/argv"
touch "$out"
exit 0"#,
        );
        let cfg = ComposeConfig {
            pkg_binary: pkg,
            sbom: Vec::new(),
            licenses: false,
            ..ComposeConfig::default()
        };
        let staging = tmp.path().join("staging");
        compose_descriptor(&cfg, &oci_ref(tmp.path()), &staging, SbomStamp::default()).unwrap();
        let argv = std::fs::read_to_string(staging.join("argv")).unwrap();
        assert!(!argv.contains("--sbom"), "{argv}");
        assert!(!argv.contains("--licenses"), "{argv}");
    }

    #[test]
    fn composer_version_is_best_effort_not_fatal() {
        assert_eq!(composer_version(&cfg_with(PathBuf::from("/nonexistent/pkg"))), "");
    }

    /// Staging must share a filesystem with the store, because the publisher
    /// renames the artifact into place. /var/cache and /var/lib are
    /// routinely different mounts, so the work root is the wrong home.
    /// Regression, found on the live host: a FAILED compose left its
    /// staging tree behind. Cleanup ran only on the success path, and the
    /// tree is dot-prefixed so the images listing hides it -- 135 failures
    /// left 135 of them, and a disk composition would leave gigabytes.
    #[test]
    fn a_failed_compose_still_clears_its_staging_tree() {
        let tmp = tempfile::tempdir().unwrap();
        let images = tmp.path().join("images");
        std::fs::create_dir_all(&images).unwrap();
        let staging = staging_dir(&images, "j-1");

        // A composer that writes a partial tree and then fails, which is
        // what a real backend error looks like from out here.
        let pkg = stub_pkg(
            tmp.path(),
            "out=$(echo \"$@\" | tr ' ' '\\n' | sed -n 's/^--output=//p'); \
             mkdir -p \"$out.staging/usr/lib\"; head -c 4096 /dev/zero > \"$out.staging/usr/lib/blob\"; \
             echo 'error: compose: backend error' >&2; exit 1",
        );
        let c = crate::compositions::CompositionRef {
            dir_name: "container-base".into(),
            declared_name: "container-base".into(),
            description: String::new(),
            kind: crate::compositions::Kind::Oci,
            arch: None,
            version: None,
            path: tmp.path().join("composition.toml"),
            descriptor_sha256: "a".repeat(64),
            repos: Vec::new(),
            disk_format: None,
        };

        let err = compose_descriptor(&cfg_with(pkg), &c, &staging, SbomStamp::default()).unwrap_err();
        assert!(format!("{err}").contains("compose failed"), "{err}");
        // The partial tree is there; this is the state that used to leak.
        assert!(staging.join("container-base.staging/usr/lib/blob").is_file());

        // What run_compose_job now does on every exit path.
        remove_tree(&staging).expect("staging cleared after a failure");
        assert!(!staging.exists(), "a failed compose must not leave its staging tree");
    }

    /// Regression, found by a real compose. The ca-trust prebake trigger
    /// leaves its store directories 0555, and a directory without write
    /// permission cannot have its entries unlinked -- so `remove_dir_all`
    /// over a composed rootfs fails partway with EACCES.
    ///
    /// It failed silently: the cleanup ignored its error, and the leaked
    /// staging tree is dot-prefixed, which the images listing filters out.
    /// A gigabyte per compose, accumulating where nobody would look.
    #[test]
    fn a_staging_tree_with_read_only_directories_is_still_removed() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let staging = tmp.path().join(".staging-j-1");
        let store = staging.join("rootfs/var/lib/ca-trust/store/openssl");
        std::fs::create_dir_all(&store).unwrap();
        std::fs::write(store.join("f8fc53da.0"), b"a cert").unwrap();
        // 0555, exactly as the trigger leaves it.
        std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o555)).unwrap();

        assert!(
            std::fs::remove_dir_all(&staging).is_err(),
            "the plain removal must fail, or this test is asserting nothing"
        );

        remove_tree(&staging).expect("remove_tree clears it");
        assert!(!staging.exists());
    }

    #[test]
    fn removing_a_tree_that_is_already_gone_is_not_an_error() {
        let tmp = tempfile::tempdir().unwrap();
        remove_tree(&tmp.path().join("never-there")).expect("absent is fine");
    }

    /// The walk must not follow a symlink out of the tree and start
    /// chmod-ing whatever it points at.
    #[test]
    fn the_permission_walk_does_not_follow_symlinks_out_of_the_tree() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::set_permissions(&outside, std::fs::Permissions::from_mode(0o555)).unwrap();

        let staging = tmp.path().join(".staging-j-1");
        std::fs::create_dir_all(&staging).unwrap();
        std::os::unix::fs::symlink(&outside, staging.join("escape")).unwrap();

        remove_tree(&staging).expect("removed");
        assert!(!staging.exists());
        // Untouched: still 0555, still there.
        let mode = std::fs::metadata(&outside).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o555, "the target outside the tree must not be chmod'd");
    }

    #[test]
    fn staging_lives_under_the_image_store_not_the_cache() {
        let images = PathBuf::from("/var/lib/dispatcher/images");
        let s = staging_dir(&images, "j-1");
        assert!(s.starts_with(&images), "{s:?}");
        assert!(!s.starts_with("/var/cache"), "{s:?}");
        // Dot-prefixed so the store's listing, which enumerates immediate
        // children, does not read it as a composition.
        assert!(s.file_name().unwrap().to_str().unwrap().starts_with('.'));
    }

    #[test]
    fn a_stale_artifact_in_a_reused_staging_dir_is_not_published() {
        let tmp = tempfile::tempdir().unwrap();
        let staging = tmp.path().join("staging");
        std::fs::create_dir_all(staging.join("container-base")).unwrap();
        std::fs::write(staging.join("container-base/blob"), b"stale").unwrap();
        let pkg = stub_pkg(tmp.path(), "exit 0");
        let err = compose_descriptor(&cfg_with(pkg), &oci_ref(tmp.path()), &staging, SbomStamp::default()).unwrap_err();
        assert!(format!("{err}").contains("wrote no artifact"), "{err}");
        assert!(!staging.join("container-base").exists());
    }

    fn job_config(tmp: &Path, pkg: PathBuf) -> Config {
        Config {
            socket_path: tmp.join("api.sock"),
            state_dir: tmp.join("state"),
            cache_dir: tmp.join("cache"),
            max_parallel_builds: 1,
            worker_mode: crate::WorkerMode::Noop,
            worker_run_pipeline: false,
            auth_verify_key_hex: "00".repeat(32),
            registries: Vec::new(),
            stage_repos: Vec::new(),
            scratch_buildroot_repo: "stage0".into(),
            attestation_key_seed_hex: None,
            scratch_repo_root: None,
            license_reference_dir: None,
            seccomp_deny_action: pkg_build::SeccompDenyAction::Fatal,
            gc: Default::default(),
            interrupt_retry_cap: 3,
            trust: Default::default(),
            alerts: Default::default(),
            repro_tests: Default::default(),
            package_tests: Default::default(),
            retention: Default::default(),
            converge: Default::default(),
            federation: Default::default(),
            compose: cfg_with(pkg),
            trust_key_dir: None,
        }
    }

    fn compose_job(name: &str) -> (Job, Run) {
        let job = Job {
            id: autobuilder_api::JobId::from("j-compose"),
            run_id: autobuilder_api::RunId::from("r-compose"),
            recipe: autobuilder_api::RecipeName::from(name),
            kind: autobuilder_api::JobKind::Compose,
            state: autobuilder_api::JobState::Running,
            started_at: None,
            finished_at: None,
            duration_s: None,
            artifacts: Vec::new(),
            log_path: None,
            failure_kind: None,
            version: String::new(),
            release: 0,
            check: None,
        };
        let run = Run {
            id: autobuilder_api::RunId::from("r-compose"),
            trigger: autobuilder_api::Trigger::Manual {
                operator: "tester".into(),
            },
            mode: autobuilder_api::BuildMode::Release,
            kind: autobuilder_api::JobKind::Compose,
            registry: autobuilder_api::RegistryName::from("_compositions"),
            registry_sha: "0".repeat(64),
            stage_repo: autobuilder_api::StageRepoName::from("_images"),
            started_at: "2026-09-30T00:00:00Z".into(),
            finished_at: None,
            summary: autobuilder_api::RunSummary {
                recipes_total: 1,
                recipes_ok: 0,
                recipes_fail: 0,
                recipes_skip: 0,
            },
            recipe_path: None,
        };
        (job, run)
    }

    fn write_composition(tmp: &Path, dir: &str, body: &str) {
        let d = tmp.join("compositions").join(dir);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("composition.toml"), body).unwrap();
    }

    const OCI: &str = "[composition]\nname = \"container-base\"\ntype = \"oci\"\n";

    /// A composer whose plan, result and dry-run each name glibc at a
    /// digest set by `PLAN`, `RESULT` and `RESOLVE`; an empty one prints no
    /// such document. The default is a pkg that predates compose-result.
    const JOB_PKG: &str = r#": "${PLAN=aa}" "${RESULT=}" "${RESOLVE=aa}"
doc() { echo "{\"ok\":true,\"kind\":\"$1\",\"install\":[{\"name\":\"glibc\",\"subpkg\":\"lib\",\"version\":\"2.41\",\"release\":3,\"digest\":\"$2\"}]}"; }
case "$*" in
  --version) echo 'pkg 9.9.9'; exit 0 ;;
  *--help*) echo '      --output <PATH>'; exit 0 ;;
  *--dry-run*) touch "$(dirname "$0")/resolved"; doc compose-plan "$RESOLVE"; exit 0 ;;
esac
for a in "$@"; do case "$a" in --output=*) out="${a#--output=}" ;; esac; done
[ -n "$PLAN" ] && doc compose-plan "$PLAN"
mkdir -p "$out.work" "$out"
echo layer > "$out/blob"
[ -n "$FAIL" ] && exit 1
[ -n "$RESULT" ] && doc compose-result "$RESULT"
exit 0"#;

    fn job_with(tmp: &Path, vars: &str) -> Result<crate::publisher_images::PublishedImage, Error> {
        write_composition(tmp, "container-base", OCI);
        let cfg = job_config(tmp, stub_pkg(tmp, &format!("{vars}\n{JOB_PKG}")));
        let (job, run) = compose_job("container-base");
        run_compose_job(&cfg, &job, &run, &hot_signer(), None)
    }

    /// A composer that knows every SBOM flag, recording its argv and the
    /// key file's bytes beside the stub, where the job's cleanup cannot reach.
    const STAMP_PKG: &str = r#"case "$*" in
  --version) echo 'pkg 9.9.9'; exit 0 ;;
  *--help*) echo '--sbom --sbom-sign-key --sbom-version --sbom-provenance --sbom-date'; exit 0 ;;
esac
here="$(dirname "$0")"
for a in "$@"; do case "$a" in
  --output=*) out="${a#--output=}" ;;
  --sbom-sign-key=*) cp "${a#--sbom-sign-key=}" "$here/key-seen"; dirname "${a#--sbom-sign-key=}" > "$here/key-dir" ;;
esac; done
printf '%s\n' "$*" > "$here/argv"
mkdir -p "$out"
touch "$out.spdx.json" "$out.spdx.json.sig" "$out.cdx.json" "$out.cdx.json.sig"
echo '{"ok":true,"kind":"compose-result","install":[{"name":"glibc","subpkg":"lib","version":"2.41","release":3,"digest":"aa"}]}'
exit 0"#;

    /// The image key signs the SBOMs through a raw copy that is gone once
    /// the job ends, every build carries the provenance, and none a version.
    /// A versioned build dates its SBOMs by when its release was cut: its
    /// own start for the first build at the label, an earlier build's after.
    #[test]
    fn a_release_dates_its_sboms_by_its_first_build() {
        let tmp = tempfile::tempdir().unwrap();
        let versioned = OCI.replace("type = \"oci\"\n", "type = \"oci\"\nversion = \"2026.11.3\"\n");
        write_composition(tmp.path(), "container-base", &versioned);
        let cfg = job_config(tmp.path(), stub_pkg(tmp.path(), STAMP_PKG));
        let (job, run) = compose_job("container-base");
        let first = run_compose_job(&cfg, &job, &run, &hot_signer(), None).unwrap();
        let cut = first.manifest.released_at.clone().expect("a versioned build records its release");
        assert_eq!(cut, first.manifest.started_at);
        let epoch = crate::compose_converge::parse_rfc3339_epoch(&cut).unwrap();
        let argv = std::fs::read_to_string(tmp.path().join("argv")).unwrap();
        assert!(argv.contains(&format!("--sbom-date={epoch}")), "{argv}");

        // Backdate the first build's record: the next build at the label keeps that cut.
        let image_json = first.build_dir.join("image.json");
        let body = std::fs::read_to_string(&image_json).unwrap();
        std::fs::write(&image_json, body.replace(&cut, "2026-11-01T00:00:00Z")).unwrap();
        let mut job2 = job.clone();
        job2.id = autobuilder_api::JobId::from("j-compose-2");
        let second = run_compose_job(&cfg, &job2, &run, &hot_signer(), None).unwrap();
        assert_eq!(second.manifest.released_at.as_deref(), Some("2026-11-01T00:00:00Z"));
        let argv = std::fs::read_to_string(tmp.path().join("argv")).unwrap();
        assert!(argv.contains("--sbom-date=1793491200"), "{argv}");
    }

    #[test]
    fn a_job_signs_and_attests_its_sboms_with_the_image_key() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        write_composition(tmp.path(), "container-base", OCI);
        let keys = tmp.path().join("keys");
        std::fs::create_dir(&keys).unwrap();
        let seed = keys.join("images.seed");
        std::fs::write(&seed, format!("{}\n", "07".repeat(32))).unwrap();
        std::fs::set_permissions(&seed, std::fs::Permissions::from_mode(0o600)).unwrap();
        let mut cfg = job_config(tmp.path(), stub_pkg(tmp.path(), STAMP_PKG));
        cfg.trust_key_dir = Some(keys);
        let (job, run) = compose_job("container-base");
        let published = run_compose_job(&cfg, &job, &run, &hot_signer(), None).unwrap();
        let files: Vec<&str> = published.manifest.files.iter().map(|f| f.path.as_str()).collect();
        for sig in ["container-base.spdx.json.sig", "container-base.cdx.json.sig"] {
            assert!(files.contains(&sig), "{files:?}");
        }

        let argv = std::fs::read_to_string(tmp.path().join("argv")).unwrap();
        assert!(argv.contains("--sbom-sign-key="), "{argv}");
        assert!(argv.contains("--sbom-provenance"), "{argv}");
        assert!(!argv.contains("--sbom-version"), "a per-build version breaks reproducibility: {argv}");
        assert!(!argv.contains("--sbom-date"), "no version, no release to date: {argv}");
        assert_eq!(published.manifest.released_at, None);
        assert_eq!(std::fs::read(tmp.path().join("key-seen")).unwrap(), [7u8; 32]);
        let key_dir = std::fs::read_to_string(tmp.path().join("key-dir")).unwrap();
        assert!(!Path::new(key_dir.trim()).exists(), "the raw key outlived the job");
    }

    /// A composer whose every output is what the dispatcher handed it: its
    /// arguments with this test's root taken out, the signing key's bytes
    /// and its environment. Anything per-build the dispatcher passes ends up
    /// in the published bytes.
    const ECHO_PKG: &str = r#"case "$*" in
  --version) echo 'pkg 9.9.9'; exit 0 ;;
  *--help*) echo '--sbom --sbom-sign-key --sbom-version --sbom-provenance --sbom-date'; exit 0 ;;
esac
here="$(dirname "$0")"
for a in "$@"; do case "$a" in --output=*) out="${a#--output=}" ;; esac; done
seen() {
  printf '%s\n' "$*" | sed "s|$here|ROOT|g"
  for a in "$@"; do case "$a" in --sbom-sign-key=*) sha256sum < "${a#--sbom-sign-key=}" ;; esac; done
  env | grep -v '^_=' | sed "s|$here|ROOT|g" | sort
}
mkdir -p "$out"
seen "$@" > "$out/blob"
for f in spdx.json spdx.json.sig cdx.json cdx.json.sig; do seen "$@" > "$out.$f"; done
echo '{"ok":true,"kind":"compose-result","install":[{"name":"glibc","subpkg":"lib","version":"2.41","release":3,"digest":"aa"}]}'
exit 0"#;

    /// Two builds of one closure, seconds apart, publish identical artifacts
    /// and SBOMs: whatever the dispatcher feeds the composer depends on the
    /// inputs alone, never on when the build ran.
    #[test]
    fn two_builds_of_one_closure_seconds_apart_publish_the_same_bytes() {
        use std::os::unix::fs::PermissionsExt;
        let build = || {
            let tmp = tempfile::tempdir().unwrap();
            write_composition(tmp.path(), "container-base", OCI);
            let keys = tmp.path().join("keys");
            std::fs::create_dir(&keys).unwrap();
            let seed = keys.join("images.seed");
            std::fs::write(&seed, format!("{}\n", "07".repeat(32))).unwrap();
            std::fs::set_permissions(&seed, std::fs::Permissions::from_mode(0o600)).unwrap();
            let mut cfg = job_config(tmp.path(), stub_pkg(tmp.path(), ECHO_PKG));
            cfg.trust_key_dir = Some(keys);
            let (job, run) = compose_job("container-base");
            let published = run_compose_job(&cfg, &job, &run, &hot_signer(), None).unwrap();
            let files: Vec<(String, String)> =
                published.manifest.files.iter().map(|f| (f.path.clone(), f.sha256.clone())).collect();
            let blob = std::fs::read_to_string(published.build_dir.join("container-base/blob")).unwrap();
            (files, blob)
        };
        let (first, blob) = build();
        assert!(blob.contains("--sbom-sign-key="), "{blob}");
        assert!(first.iter().any(|(p, _)| p == "container-base.cdx.json.sig"), "{first:?}");
        std::thread::sleep(std::time::Duration::from_secs(5));
        let (second, _) = build();
        assert_eq!(first, second, "what the composer was handed:\n{blob}");
    }

    /// A `pkg` that predates the stamp flags still composes, with plain SBOMs.
    #[test]
    fn an_older_pkg_gets_no_stamp_flags() {
        let tmp = tempfile::tempdir().unwrap();
        let pkg = stub_pkg(
            tmp.path(),
            r#"case "$*" in *--help*) echo '      --sbom <FORMAT>'; exit 0 ;; esac
for a in "$@"; do case "$a" in --output=*) out="${a#--output=}" ;; esac; done
[ -n "$out" ] || exit 0
printf '%s\n' "$*" > "$(dirname "$out")/argv"
touch "$out"
exit 0"#,
        );
        let staging = tmp.path().join("staging");
        let key = tmp.path().join("k");
        let stamp = SbomStamp { key: Some(&key), date: None };
        compose_descriptor(&cfg_with(pkg), &oci_ref(tmp.path()), &staging, stamp).unwrap();
        let argv = std::fs::read_to_string(staging.join("argv")).unwrap();
        assert!(argv.contains("--sbom=spdx,cyclonedx"), "{argv}");
        assert!(!argv.contains("--sbom-"), "{argv}");
    }

    /// Resolve once: the closure recorded is the one pkg reports composing,
    /// even when a dry-run would now answer differently, and no dry-run runs.
    #[test]
    fn a_compose_result_is_the_recorded_closure_and_nothing_re_resolves() {
        let tmp = tempfile::tempdir().unwrap();
        let published = job_with(tmp.path(), "PLAN=bb RESULT=bb RESOLVE=cc").unwrap();
        assert_eq!(published.manifest.closure.len(), 1);
        assert_eq!(published.manifest.closure[0].digest, "bb");
        assert!(!tmp.path().join("resolved").exists(), "a dry-run ran beside the compose");
    }

    #[test]
    fn an_older_pkg_whose_closure_moved_mid_compose_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let err = job_with(tmp.path(), "PLAN=aa RESOLVE=bb").unwrap_err();
        assert!(format!("{err}").contains("moved during the compose"), "{err}");
    }

    #[test]
    fn an_older_pkg_with_an_unmoved_closure_publishes_its_plan() {
        let tmp = tempfile::tempdir().unwrap();
        let published = job_with(tmp.path(), "PLAN=aa RESOLVE=aa").unwrap();
        assert_eq!(published.manifest.closure[0].digest, "aa");
        assert!(tmp.path().join("resolved").exists());
    }

    #[test]
    fn a_compose_reporting_no_closure_at_all_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let err = job_with(tmp.path(), "PLAN=").unwrap_err();
        assert!(format!("{err}").contains("neither a compose-result nor a compose-plan"), "{err}");
    }

    #[test]
    fn a_compose_result_without_digests_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let script = r#"for a in "$@"; do case "$a" in --output=*) out="${a#--output=}" ;; esac; done
case "$*" in *--help*|--version) exit 1 ;; esac
mkdir -p "$out"
echo '{"ok":true,"kind":"compose-result","install":[{"name":"glibc","subpkg":"lib","version":"2.41"}]}'"#;
        let err = compose_descriptor(
            &cfg_with(stub_pkg(tmp.path(), script)),
            &oci_ref(tmp.path()),
            &tmp.path().join("staging"),
            SbomStamp::default(),
        )
        .unwrap_err();
        assert!(format!("{err}").contains("no digest"), "{err}");
    }

    fn hot_signer() -> crate::signing_hot::HotSigningService {
        crate::signing_hot::HotSigningService::new().with_image_seed([7u8; 32])
    }

    #[test]
    fn run_compose_job_publishes_the_current_descriptor_and_clears_staging() {
        let tmp = tempfile::tempdir().unwrap();
        write_composition(tmp.path(), "container-base", OCI);
        let cfg = job_config(tmp.path(), stub_pkg(tmp.path(), JOB_PKG));
        let (job, run) = compose_job("container-base");

        let published = run_compose_job(&cfg, &job, &run, &hot_signer(), None).unwrap();
        assert_eq!(published.manifest.composed_by, "pkg 9.9.9");
        assert_eq!(published.manifest.closure.len(), 1);
        assert_eq!(published.manifest.closure[0].digest, "aa");
        assert_ne!(published.manifest.composition_sha256, run.registry_sha);
        assert!(published.build_dir.join("container-base/blob").is_file());
        assert!(!staging_dir(&cfg.images_root(), "j-compose").exists());
    }

    #[test]
    fn run_compose_job_clears_staging_after_a_failed_compose() {
        let tmp = tempfile::tempdir().unwrap();
        write_composition(tmp.path(), "container-base", OCI);
        let script = format!("FAIL=1\n{JOB_PKG}");
        let cfg = job_config(tmp.path(), stub_pkg(tmp.path(), &script));
        let (job, run) = compose_job("container-base");

        let err = run_compose_job(&cfg, &job, &run, &hot_signer(), None).unwrap_err();
        assert!(format!("{err}").contains("compose failed"), "{err}");
        assert!(!staging_dir(&cfg.images_root(), "j-compose").exists());
    }

    #[test]
    fn run_compose_job_refuses_unknown_and_invalid_compositions() {
        let tmp = tempfile::tempdir().unwrap();
        write_composition(tmp.path(), "broken", "[composition\n");
        let cfg = job_config(tmp.path(), stub_pkg(tmp.path(), JOB_PKG));

        let (job, run) = compose_job("nope");
        let err = run_compose_job(&cfg, &job, &run, &hot_signer(), None).unwrap_err();
        assert!(matches!(err, Error::CompositionUnknown(ref n) if n == "nope"), "{err:?}");

        let (job, run) = compose_job("broken");
        let err = run_compose_job(&cfg, &job, &run, &hot_signer(), None).unwrap_err();
        assert!(matches!(err, Error::CompositionInvalid { ref name, .. } if name == "broken"), "{err:?}");
    }

    fn overlay(tmp: &Path) -> Overlay {
        let store = tmp.join("closures/gnome/store");
        std::fs::create_dir_all(&store).unwrap();
        Overlay {
            images_root: crate::scheduler::ClosureOverlay::images_root(&store),
            store,
            trust_key: "ab".repeat(32),
            patch: None,
        }
    }

    fn overlaid(tmp: &Path, body: &str) -> Result<(CompositionRef, toml::Table), Error> {
        overlaid_with(tmp, body, None)
    }

    fn overlaid_with(tmp: &Path, body: &str, patch: Option<&str>) -> Result<(CompositionRef, toml::Table), Error> {
        write_composition(tmp, "live-usb", body);
        let scan = crate::compositions::scan(&tmp.join("compositions"));
        let c = scan.get("live-usb").expect("descriptor parses").clone();
        let o = Overlay {
            patch: patch.map(str::to_string),
            ..overlay(tmp)
        };
        let out = overlay_descriptor(&c, &o, &o.store, &tmp.join("copy"))?;
        let doc = toml::from_str(&std::fs::read_to_string(&out.path).unwrap()).unwrap();
        Ok((out, doc))
    }

    fn last_repo(doc: &toml::Table) -> &toml::Table {
        doc["repos"].as_array().unwrap().last().unwrap().as_table().unwrap()
    }

    const DISK: &str = "[composition]\nname = \"live-usb\"\ntype = \"disk\"\n";

    #[test]
    fn overlay_appends_the_store_after_repo_tables() {
        let tmp = tempfile::tempdir().unwrap();
        let body = format!("{DISK}\n[[repos]]\nname = \"Common\"\npath = \"/srv/Common\"\n");
        let seed = tmp.path().join("compositions/live-usb/seed");
        std::fs::create_dir_all(&seed).unwrap();
        std::fs::write(seed.join("user-data"), "#cloud-config\n").unwrap();
        std::fs::write(tmp.path().join("compositions/live-usb/.swp"), "x").unwrap();

        let (c, doc) = overlaid(tmp.path(), &body).unwrap();
        let repos = doc["repos"].as_array().unwrap();
        assert_eq!(repos.len(), 2);
        assert_eq!(repos[0].as_table().unwrap()["name"].as_str(), Some("Common"));
        let last = last_repo(&doc);
        assert_eq!(last["name"].as_str(), Some("closure"));
        assert!(last["path"].as_str().unwrap().ends_with("closures/gnome/store"));
        assert_eq!(last["trust_key"].as_str(), Some("ab".repeat(32).as_str()));
        assert_eq!(c.repos.last().unwrap().name, "closure");
        assert!(tmp.path().join("copy/seed/user-data").is_file());
        assert!(!tmp.path().join("copy/.swp").exists());
    }

    /// Real descriptors keep their keys beside the compositions
    /// (`trust_key_file = "../Base.keys"`); the copy lives elsewhere.
    #[test]
    fn overlay_pins_descriptor_relative_paths_to_the_original_directory() {
        let tmp = tempfile::tempdir().unwrap();
        let body = format!(
            "{DISK}\n[seed]\npath = \"seed\"\n\n[[repos]]\nname = \"Base\"\nurl = \"http://h/Base\"\n\
             tuf_root = \"/etc/pkg/base.root.json\"\ntrust_key_file = \"../Base.keys\"\n\n\
             [[repos]]\nname = \"Local\"\npath = \"repo\"\n"
        );
        let (_, doc) = overlaid(tmp.path(), &body).unwrap();
        let orig = tmp.path().join("compositions/live-usb");
        let repos = doc["repos"].as_array().unwrap();
        let base = repos[0].as_table().unwrap();
        assert_eq!(base["trust_key_file"].as_str(), Some(orig.join("../Base.keys").to_str().unwrap()));
        assert_eq!(base["tuf_root"].as_str(), Some("/etc/pkg/base.root.json"));
        assert_eq!(repos[1].as_table().unwrap()["path"].as_str(), Some(orig.join("repo").to_str().unwrap()));
        assert_eq!(doc["seed"]["path"].as_str(), Some(orig.join("seed").to_str().unwrap()));
    }

    #[test]
    fn overlay_appends_to_a_list_of_named_repos() {
        let tmp = tempfile::tempdir().unwrap();
        let body = format!("repos = [\"Base\", \"Common\"]\n{DISK}");
        let (c, doc) = overlaid(tmp.path(), &body).unwrap();
        let repos = doc["repos"].as_array().unwrap();
        assert_eq!(repos[0].as_str(), Some("Base"));
        assert_eq!(repos[1].as_str(), Some("Common"));
        assert_eq!(last_repo(&doc)["name"].as_str(), Some("closure"));
        assert!(crate::compositions::names_a_repo(&c.path), "named repos must still need the topology");
    }

    #[test]
    fn overlay_applies_the_package_patch_to_the_copy_only() {
        let tmp = tempfile::tempdir().unwrap();
        let body = format!("repos = [\"Common\"]\n{DISK}\n[packages]\nneeded = [\"kernel\", \"gnome-software\"]\n");
        let patch = "[packages.remove]\nneeded = [\"gnome-software\"]\n[packages.append]\nneeded = [\"gnome-weather\"]\n";
        let (_, doc) = overlaid_with(tmp.path(), &body, Some(patch)).unwrap();
        let needed: Vec<_> = doc["packages"]["needed"].as_array().unwrap().iter().map(|v| v.as_str().unwrap()).collect();
        assert_eq!(needed, ["kernel", "gnome-weather"]);
        assert_eq!(last_repo(&doc)["name"].as_str(), Some("closure"));
        let orig = std::fs::read_to_string(tmp.path().join("compositions/live-usb/composition.toml")).unwrap();
        assert!(orig.contains("gnome-software"));

        let stale = "[packages.remove]\nneeded = [\"gnome-tour\"]\n";
        let err = overlaid_with(tmp.path(), &body, Some(stale)).unwrap_err();
        assert!(format!("{err}").contains("gnome-tour is not in [packages].needed"), "{err}");
    }

    #[test]
    fn for_run_trusts_the_public_half_of_the_signing_repos_seed() {
        let tmp = tempfile::tempdir().unwrap();
        let mut cfg = job_config(tmp.path(), tmp.path().join("pkg"));
        cfg.stage_repos = vec![
            crate::config::StageRepoConfig {
                name: "Common".into(),
                signing_key_seed_hex: Some("11".repeat(32)),
                ..Default::default()
            },
            crate::config::StageRepoConfig {
                name: "Unsigned".into(),
                ..Default::default()
            },
        ];
        let (_, mut run) = compose_job("live-usb");
        let store = tmp.path().join("closures/gnome/store");

        run.stage_repo = autobuilder_api::StageRepoName::from("Common");
        let o = Overlay::for_run(&cfg, &run, store.clone()).unwrap();
        let want = pkg_sign::PrivateKey::from_seed_hex(&"11".repeat(32)).unwrap().public_key();
        assert_eq!(o.trust_key, hex::encode(want.as_bytes()));
        assert_eq!(o.images_root, tmp.path().join("closures/gnome/images"));

        run.stage_repo = autobuilder_api::StageRepoName::from("Unsigned");
        let err = Overlay::for_run(&cfg, &run, store.clone()).unwrap_err();
        assert!(format!("{err}").contains("no signing seed"), "{err}");
        run.stage_repo = autobuilder_api::StageRepoName::from("Nope");
        assert!(Overlay::for_run(&cfg, &run, store).is_err());
    }

    /// `pkg` parses a path repo's root-level `.toml` as flat-layout
    /// manifests, and the closure store keeps designer's `pins.toml` there.
    #[test]
    fn the_store_view_hides_root_level_manifests_and_links_the_rest() {
        let tmp = tempfile::tempdir().unwrap();
        let store = tmp.path().join("store");
        std::fs::create_dir_all(store.join("pkgs/m4")).unwrap();
        std::fs::create_dir_all(store.join("data/aa")).unwrap();
        std::fs::write(store.join("pins.toml"), "[pins]\n").unwrap();
        let view = tmp.path().join(".repo-j");
        store_view(&store, &view).unwrap();
        assert!(view.join("pkgs/m4").is_dir());
        assert!(view.join("data/aa").is_dir());
        assert!(!view.join("pins.toml").exists());
        // A rerun of the same job rebuilds the view rather than failing on it.
        store_view(&store, &view).unwrap();
    }

    #[test]
    fn overlay_refuses_a_descriptor_with_no_repos() {
        let tmp = tempfile::tempdir().unwrap();
        let err = overlaid(tmp.path(), DISK).unwrap_err();
        assert!(format!("{err}").contains("names no repos"), "{err}");
    }

    #[test]
    fn a_closure_compose_publishes_under_the_closure_and_composes_the_copy() {
        let tmp = tempfile::tempdir().unwrap();
        write_composition(
            tmp.path(),
            "container-base",
            &format!("repos = [\"Common\"]\n{OCI}"),
        );
        let capture = r#"for a in "$@"; do case "$a" in --composition=*) cp "${a#--composition=}" "$(dirname "$0")/seen.toml" ;; esac; done"#;
        let cfg = job_config(tmp.path(), stub_pkg(tmp.path(), &format!("{capture}\n{JOB_PKG}")));
        let (job, run) = compose_job("container-base");
        let o = overlay(tmp.path());

        let published = run_compose_job(&cfg, &job, &run, &hot_signer(), Some(&o)).unwrap();
        assert!(published.build_dir.starts_with(&o.images_root), "{}", published.build_dir.display());
        assert!(o.images_root.join("container-base/index.json").is_file());
        assert!(!cfg.images_root().join("container-base").exists());
        assert_eq!(published.manifest.repos.last().unwrap().name, "closure");
        let seen = std::fs::read_to_string(tmp.path().join("seen.toml")).unwrap();
        assert!(seen.contains("closures/gnome/images/.repo-j-compose"), "{seen}");
        assert!(published.manifest.repos.last().unwrap().path.as_deref().unwrap().ends_with("closures/gnome/store"));
        assert!(!o.images_root.join(".descriptor-j-compose").exists());
        assert!(!o.images_root.join(".repo-j-compose").exists());
        assert!(!staging_dir(&o.images_root, "j-compose").exists());
    }
}
