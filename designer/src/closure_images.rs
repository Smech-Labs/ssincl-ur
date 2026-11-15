//! Closure images (docs/design/image-store.md, "Closure images"): the
//! compose, list, inspect and GC that designer-api routes and designer-mcp
//! tools share. Designer owns the closure, so it decides what may be asked;
//! the dispatcher wrote the image store, so it does every write to it.

use std::path::Path;

use autobuilder_api::{ClosureImagesGcRequest, ComposeRequest, Job, JobKind, RunId, StageRepoName};
use serde_json::{Value, json};

use crate::config::{RegistrySet, TokenSource};
use crate::dispatcher::DispatcherClient;
use crate::journal::Journal;
use crate::layout::DataDirs;
use crate::rows::Closure;

/// The dispatcher half: the compositions it offers, a compose, a GC, a run's jobs.
pub trait ComposeService: Send + Sync {
    fn compositions(&self) -> Result<Value, String>;
    fn composition(&self, name: &str) -> Result<Value, Refusal>;
    fn compose(&self, composition: &str, req: &ComposeRequest) -> Result<String, String>;
    fn gc(&self, req: &ClosureImagesGcRequest) -> Result<Value, String>;
    fn run_jobs(&self, run_id: &str) -> Result<Vec<Job>, String>;
}

impl ComposeService for DispatcherClient {
    fn compositions(&self) -> Result<Value, String> {
        DispatcherClient::compositions(self).map_err(|e| e.to_string())
    }
    fn composition(&self, name: &str) -> Result<Value, Refusal> {
        DispatcherClient::composition(self, name).map_err(|e| match e {
            // Absent is 404 and unreadable 422; keep them, so a caller can
            // tell a wrong name from a broken descriptor.
            crate::Error::DispatcherHttp { status: s @ (404 | 422), message } => refuse(s, message),
            e => refuse(502, format!("dispatcher composition {name:?}: {e}")),
        })
    }
    fn compose(&self, composition: &str, req: &ComposeRequest) -> Result<String, String> {
        DispatcherClient::compose(self, composition, req)
            .map(|run| run.as_str().to_string())
            .map_err(|e| e.to_string())
    }
    fn gc(&self, req: &ClosureImagesGcRequest) -> Result<Value, String> {
        DispatcherClient::closure_images_gc(self, req).map_err(|e| e.to_string())
    }
    fn run_jobs(&self, run_id: &str) -> Result<Vec<Job>, String> {
        self.list_jobs_for_run(&RunId::from(run_id)).map_err(|e| e.to_string())
    }
}

/// A dispatcher whose token is re-read on every call: it is re-minted out
/// of band, and one captured at startup would 401 after a rotation.
pub struct LiveDispatcher {
    pub socket: String,
    pub token: TokenSource,
}

impl LiveDispatcher {
    fn client(&self) -> Result<DispatcherClient, String> {
        let token = crate::dispatcher::resolve_token(&self.token).map_err(|e| e.to_string())?;
        Ok(DispatcherClient::new(&self.socket, &token))
    }
}

impl ComposeService for LiveDispatcher {
    fn compositions(&self) -> Result<Value, String> {
        ComposeService::compositions(&self.client()?)
    }
    fn composition(&self, name: &str) -> Result<Value, Refusal> {
        ComposeService::composition(&self.client().map_err(|e| refuse(502, e))?, name)
    }
    fn compose(&self, composition: &str, req: &ComposeRequest) -> Result<String, String> {
        ComposeService::compose(&self.client()?, composition, req)
    }
    fn gc(&self, req: &ClosureImagesGcRequest) -> Result<Value, String> {
        ComposeService::gc(&self.client()?, req)
    }
    fn run_jobs(&self, run_id: &str) -> Result<Vec<Job>, String> {
        ComposeService::run_jobs(&self.client()?, run_id)
    }
}

/// Why a request was refused, with the status designer-api answers.
#[derive(Debug, PartialEq, Eq)]
pub struct Refusal {
    pub status: u16,
    pub message: String,
}

fn refuse(status: u16, message: impl Into<String>) -> Refusal {
    Refusal {
        status,
        message: message.into(),
    }
}

fn segment(what: &str, name: &str) -> Result<(), Refusal> {
    if crate::recipe_gen::is_path_segment(name) {
        Ok(())
    } else {
        Err(refuse(400, format!("{what} name {name:?} is not a single path segment")))
    }
}

fn closure(journal: &Journal, name: &str) -> Result<Closure, Refusal> {
    segment("closure", name)?;
    match journal.closure_by_name(name) {
        Ok(Some(c)) => Ok(c),
        Ok(None) => Err(refuse(404, format!("closure {name:?} not found"))),
        Err(e) => Err(refuse(500, e.to_string())),
    }
}

fn unreaped(journal: &Journal, name: &str) -> Result<Closure, Refusal> {
    let c = closure(journal, name)?;
    if c.reaped_at.is_some() {
        return Err(refuse(409, format!("closure {name:?} is reaped; its store and images are gone")));
    }
    Ok(c)
}

/// Compose `composition` over the closure's store. Refuses a closure that
/// is unknown, reaped or has built nothing, and one whose registry has no
/// stage repo, before anything reaches the dispatcher. A `patch` (the
/// package patch's TOML text) is passed through; the dispatcher checks it.
pub fn compose(
    dirs: &DataDirs,
    journal: &Journal,
    registries: &RegistrySet,
    svc: &dyn ComposeService,
    name: &str,
    composition: &str,
    patch: Option<&str>,
) -> Result<Value, Refusal> {
    segment("composition", composition)?;
    let c = unreaped(journal, name)?;
    let store = dirs.closure_store(name);
    if !store.is_dir() {
        return Err(refuse(409, format!("closure {name:?} has no store yet: nothing in it has built")));
    }
    let Some(stage_repo) = registries.stage_repo_for(c.registry.as_deref()) else {
        return Err(refuse(
            409,
            format!("closure {name:?}: its registry has no stage repo in the dispatcher topology"),
        ));
    };
    let req = ComposeRequest {
        closure: Some(name.to_string()),
        closure_store: Some(store.display().to_string()),
        stage_repo: Some(StageRepoName::from(stage_repo)),
        patch: patch.filter(|p| !p.trim().is_empty()).map(str::to_string),
    };
    let run_id = svc
        .compose(composition, &req)
        .map_err(|e| refuse(502, format!("dispatcher refused the compose: {e}")))?;
    Ok(json!({
        "run_id": run_id,
        "closure": name,
        "composition": composition,
        "images": dirs.closure_images(name).display().to_string(),
    }))
}

/// The compositions the dispatcher can compose, closure or not.
pub fn compositions(svc: &dyn ComposeService) -> Result<Value, Refusal> {
    let all = svc
        .compositions()
        .map_err(|e| refuse(502, format!("dispatcher compositions: {e}")))?;
    Ok(json!({ "compositions": all }))
}

/// One composition as the dispatcher holds it, for use as a template: the
/// list row plus `composition_toml`, verbatim with its comments. The build
/// history is cut to its length; `last_build` already names the newest.
pub fn composition(svc: &dyn ComposeService, name: &str) -> Result<Value, Refusal> {
    segment("composition", name)?;
    let mut v = svc.composition(name)?;
    if let Some(o) = v.as_object_mut() {
        let n = o.remove("builds").and_then(|b| b.as_array().map(Vec::len)).unwrap_or(0);
        o.insert("builds".into(), json!(n));
    }
    Ok(v)
}

pub const LOG_TAIL_DEFAULT: u64 = 4096;
pub const LOG_TAIL_MAX: u64 = 262_144;

/// A compose run's job log: pkg's `{"error":..,"ok":false}` line, found
/// wherever it sits, and the last `bytes` of the file. The error is pulled
/// out because the install plan pkg dumps after it buries it from any tail.
pub fn compose_log(svc: &dyn ComposeService, run_id: &str, bytes: Option<u64>) -> Result<Value, Refusal> {
    if run_id.is_empty() {
        return Err(refuse(400, "run_id is empty"));
    }
    let jobs = svc
        .run_jobs(run_id)
        .map_err(|e| refuse(502, format!("dispatcher jobs for run {run_id:?}: {e}")))?;
    let Some(job) = jobs.into_iter().find(|j| j.kind == JobKind::Compose) else {
        return Err(refuse(
            404,
            format!("run {run_id:?} has no compose job; a build's log is attempt_log_tail's"),
        ));
    };
    let mut out = json!({
        "run_id": run_id,
        "job_id": job.id,
        "composition": job.recipe,
        "state": job.state,
        "failure_kind": job.failure_kind,
        "log_path": job.log_path,
        "error": null,
        "bytes_returned": 0,
        "truncated": false,
        "text": "",
    });
    let Some(log_path) = job.log_path.as_deref() else {
        out["note"] = json!("job has no log_path recorded");
        return Ok(out);
    };
    match read_compose_log(Path::new(log_path), bytes.unwrap_or(LOG_TAIL_DEFAULT).min(LOG_TAIL_MAX)) {
        Ok((error, text, truncated)) => {
            out["error"] = json!(error);
            out["bytes_returned"] = json!(text.len());
            out["truncated"] = json!(truncated);
            out["text"] = json!(text);
        }
        Err(e) => out["note"] = json!(format!("{log_path}: {e}")),
    }
    Ok(out)
}

/// Longest log line read whole while looking for pkg's error line.
const ERROR_LINE_MAX: u64 = 1 << 20;

fn read_compose_log(path: &Path, bytes: u64) -> std::io::Result<(Option<String>, String, bool)> {
    use std::io::{Read, Seek, SeekFrom};
    let mut file = std::fs::File::open(path)?;
    let error = pkg_error_line(std::io::BufReader::new(&file), ERROR_LINE_MAX);
    let size = file.metadata()?.len();
    let start = size.saturating_sub(bytes);
    file.seek(SeekFrom::Start(start))?;
    let mut buf = Vec::new();
    file.read_to_end(&mut buf)?;
    Ok((error, String::from_utf8_lossy(&buf).into_owned(), start > 0))
}

/// The first `{"ok":false,"error":..}` line. A line over `cap` is skipped
/// unread, so a newline-free dump cannot make one read hold the whole log.
fn pkg_error_line(mut r: impl std::io::BufRead, cap: u64) -> Option<String> {
    use std::io::{BufRead, Read};
    let mut line = Vec::new();
    loop {
        line.clear();
        if r.by_ref().take(cap).read_until(b'\n', &mut line).ok()? == 0 {
            return None;
        }
        if line.len() as u64 == cap && line.last() != Some(&b'\n') {
            r.skip_until(b'\n').ok()?;
            continue;
        }
        let Ok(v) = serde_json::from_slice::<Value>(&line) else { continue };
        if v.get("ok") == Some(&Value::Bool(false))
            && let Some(e) = v.get("error").and_then(Value::as_str)
        {
            return Some(e.to_string());
        }
    }
}

/// `<url>/<closure>/<composition>`: where a composition of a closure's
/// image store is served, `None` when no `closure_images_url` is set.
fn served(url: Option<&str>, closure: &str, composition: &str) -> Option<String> {
    url.map(|u| format!("{}/{closure}/{composition}", u.trim_end_matches('/')))
}

/// Every image the closure holds, newest first per composition. With a
/// `url`, each composition carries its `index_url` and each build its `url`.
pub fn list(
    dirs: &DataDirs,
    journal: &Journal,
    registries: &RegistrySet,
    name: &str,
    url: Option<&str>,
) -> Result<Value, Refusal> {
    let c = closure(journal, name)?;
    let root = dirs.closure_images(name);
    let store = StoreIndex::read(&dirs.closure_store(name), base_roots(registries, c.registry.as_deref()));
    let mut comps = Vec::new();
    let (mut builds_total, mut bytes_total) = (0u64, 0u64);
    for comp in subdirs(&root) {
        let comp_dir = root.join(&comp);
        let mut builds = builds_of(&comp_dir);
        let base = served(url, name, &comp);
        for b in &mut builds {
            let Some(id) = b["build_id"].as_str().map(str::to_owned) else { continue };
            if let Some(base) = &base {
                b["url"] = json!(format!("{base}/builds/{id}/"));
            }
            b["stale"] = json!(store.outdates(&comp_dir.join("builds").join(&id).join("image.json")));
        }
        let bytes: u64 = builds.iter().filter_map(|b| b["total_bytes"].as_u64()).sum();
        builds_total += builds.len() as u64;
        bytes_total += bytes;
        let latest = builds.iter().find(|b| b["latest"] == json!(true)).map(|b| b["build_id"].clone());
        comps.push(json!({
            "name": comp,
            "latest": latest,
            "bytes": bytes,
            "index_url": base.map(|b| format!("{b}/index.json")),
            "builds": builds,
        }));
    }
    Ok(json!({
        "closure": name,
        "images": root.display().to_string(),
        "compositions": comps,
        "totals": { "compositions": comps.len(), "builds": builds_total, "bytes": bytes_total },
    }))
}

/// One build: its manifest, whether `latest` names it, its signature line,
/// where the artifact is on disk, and -- with a `url` -- what to fetch:
/// every file the manifest lists with its sha256, then `image.json` and its
/// signature to verify them against.
///
/// The manifest's package closure is hundreds of rows, too many for a tool
/// answer, so unless `full` it is replaced by its count and `packages`
/// narrows it to the named ones.
pub fn inspect(
    dirs: &DataDirs,
    journal: &Journal,
    name: &str,
    composition: &str,
    build_id: &str,
    url: Option<&str>,
    view: &ClosureView,
) -> Result<Value, Refusal> {
    closure(journal, name)?;
    segment("composition", composition)?;
    segment("build", build_id)?;
    let comp_dir = dirs.closure_images(name).join(composition);
    let dir = comp_dir.join("builds").join(build_id);
    let manifest: Value = std::fs::read(dir.join("image.json"))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .ok_or_else(|| refuse(404, format!("no build {composition}/{build_id} in closure {name:?}")))?;
    let mut manifest = manifest;
    let closure = manifest["closure"].as_array().cloned().unwrap_or_default();
    if !view.full {
        let picked: Vec<Value> = closure
            .iter()
            .filter(|c| c["name"].as_str().is_some_and(|n| view.packages.iter().any(|p| p == n)))
            .cloned()
            .collect();
        manifest["closure"] = json!(picked);
    }
    let signature = std::fs::read_to_string(dir.join("image.json.sig"))
        .ok()
        .map(|s| s.trim().to_string());
    let build_url = served(url, name, composition).map(|b| format!("{b}/builds/{build_id}/"));
    let downloads = build_url.as_ref().map(|base| {
        let mut out: Vec<Value> = manifest["files"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|f| {
                let path = f["path"].as_str()?;
                Some(json!({
                    "path": path,
                    "url": format!("{base}{path}"),
                    "sha256": f["sha256"],
                    "size": f["size"],
                }))
            })
            .collect();
        for meta in ["image.json", "image.json.sig"] {
            out.push(json!({ "path": meta, "url": format!("{base}{meta}") }));
        }
        out
    });
    Ok(json!({
        "closure": name,
        "composition": composition,
        "build_id": build_id,
        "url": build_url,
        "downloads": downloads,
        "latest": latest_of(&comp_dir).as_deref() == Some(build_id),
        "signed": signature.is_some(),
        "signature": signature,
        "dir": dir.display().to_string(),
        "artifact_path": manifest["artifact"].as_str().map(|a| dir.join(a).display().to_string()),
        "closure_packages": closure.len(),
        "closure_full": view.full,
        "manifest": manifest,
    }))
}

/// How much of an image's package closure [`inspect`] returns.
#[derive(Debug, Default, Clone)]
pub struct ClosureView {
    /// Every entry, as `image.json` holds it.
    pub full: bool,
    /// Otherwise only these package names.
    pub packages: Vec<String>,
}

impl ClosureView {
    /// `packages` as a comma-separated list, the shape a query string and
    /// a tool argument share.
    pub fn new(full: bool, packages: Option<&str>) -> Self {
        let packages = packages
            .unwrap_or("")
            .split(',')
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .map(str::to_string)
            .collect();
        ClosureView { full, packages }
    }
}

/// Remove closure images through the dispatcher: one build (`latest`
/// included) with `build_id`, else all but `keep` per composition, `keep =
/// 0` removing them whole and none applying the dispatcher's own retention.
pub fn gc(
    dirs: &DataDirs,
    journal: &Journal,
    svc: &dyn ComposeService,
    name: &str,
    composition: Option<&str>,
    build_id: Option<&str>,
    keep: Option<u32>,
) -> Result<Value, Refusal> {
    unreaped(journal, name)?;
    if let Some(c) = composition {
        segment("composition", c)?;
    }
    if let Some(b) = build_id {
        segment("build", b)?;
        if composition.is_none() {
            return Err(refuse(400, "build_id needs its composition"));
        }
    }
    let req = ClosureImagesGcRequest {
        closure_store: dirs.closure_store(name).display().to_string(),
        composition: composition.map(str::to_string),
        build_id: build_id.map(str::to_string),
        keep,
    };
    let out = svc
        .gc(&req)
        .map_err(|e| refuse(502, format!("dispatcher refused the GC: {e}")))?;
    Ok(json!({ "closure": name, "removed": out["removed"] }))
}

fn subdirs(dir: &Path) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out: Vec<String> = entries
        .flatten()
        .filter(|e| e.path().is_dir())
        .filter_map(|e| e.file_name().to_str().map(str::to_owned))
        .filter(|n| !n.starts_with('.'))
        .collect();
    out.sort();
    out
}

/// The stage repos a closure resolves its base from: its own registry's
/// first, since a toolchain recipe lives in more than one registry.
fn base_roots(registries: &RegistrySet, registry: Option<&str>) -> Vec<std::path::PathBuf> {
    let mut roots: Vec<std::path::PathBuf> = registries
        .name_for(registry)
        .and_then(|n| registries.stage_repo_root_for(n))
        .map(std::path::PathBuf::from)
        .into_iter()
        .collect();
    for r in registries.stage_repo_root_paths() {
        if !roots.contains(&r) {
            roots.push(r);
        }
    }
    roots
}

/// The closure store's packages by `(name, subpkg, arch)` and the pins
/// closure resolution reads, for telling whether an image predates the
/// set a compose would resolve now.
struct StoreIndex {
    pkgs: std::collections::HashMap<(String, String, String), Vec<(String, u64, std::path::PathBuf)>>,
    /// The closure store first, then the stage repos.
    pin_roots: Vec<std::path::PathBuf>,
    /// One lookup per recipe per listing: each image names hundreds.
    pins: std::cell::RefCell<std::collections::HashMap<String, Option<(String, i64)>>>,
}

impl StoreIndex {
    fn read(store: &Path, base: Vec<std::path::PathBuf>) -> Self {
        let mut pkgs: std::collections::HashMap<_, Vec<_>> = std::collections::HashMap::new();
        let root = store.join("pkgs");
        for n in subdirs(&root) {
            for s in subdirs(&root.join(&n)) {
                for v in subdirs(&root.join(&n).join(&s)) {
                    for r in subdirs(&root.join(&n).join(&s).join(&v)) {
                        let Ok(rel) = r.parse::<u64>() else { continue };
                        let rdir = root.join(&n).join(&s).join(&v).join(&r);
                        for a in subdirs(&rdir) {
                            let meta = rdir.join(&a).join("pkg-meta");
                            if meta.is_file() {
                                pkgs.entry((n.clone(), s.clone(), a)).or_default().push((v.clone(), rel, meta));
                            }
                        }
                    }
                }
            }
        }
        let mut pin_roots = vec![store.to_path_buf()];
        pin_roots.extend(base);
        StoreIndex { pkgs, pin_roots, pins: Default::default() }
    }

    fn current(&self, recipe: &str) -> Option<(String, i64)> {
        self.pins
            .borrow_mut()
            .entry(recipe.to_owned())
            .or_insert_with(|| self.pin_roots.iter().find_map(|r| crate::abi_index::current_pin(r, recipe)))
            .clone()
    }

    /// True when an entry of the image's package closure is no longer its
    /// recipe's current build (newer or older), or the store holds a
    /// same-N-V-R rebuild with another payload. A recipe no pin names falls
    /// back to the newest build in the store. A package the image never
    /// took does not count: it did not change what this image holds.
    fn outdates(&self, image_json: &Path) -> bool {
        let Some(m) = std::fs::read(image_json).ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok()) else {
            return false;
        };
        let arch = m["arch"].as_str().unwrap_or("");
        m["closure"].as_array().into_iter().flatten().any(|e| {
            let (Some(name), Some(sub), Some(ver)) = (e["name"].as_str(), e["subpkg"].as_str(), e["version"].as_str())
            else {
                return false;
            };
            let rel = e["release"].as_u64().unwrap_or(0);
            let digest = e["digest"].as_str().unwrap_or("");
            let pinned = self.current(name);
            if let Some((v, r)) = &pinned {
                if pkg_resolve::cmp_nvr(v, u64::try_from(*r).unwrap_or(0), ver, rel) != std::cmp::Ordering::Equal {
                    return true;
                }
            }
            [arch, "noarch"].iter().any(|a| {
                let Some(builds) = self.pkgs.get(&(name.to_owned(), sub.to_owned(), (*a).to_owned())) else {
                    return false;
                };
                builds.iter().any(|(v, r, meta)| match pkg_resolve::cmp_nvr(v, *r, ver, rel) {
                    // A pinned recipe's lingering higher build is not current.
                    std::cmp::Ordering::Greater => pinned.is_none(),
                    std::cmp::Ordering::Equal => !digest.is_empty() && payload_sha256(meta).is_some_and(|d| d != digest),
                    std::cmp::Ordering::Less => false,
                })
            })
        })
    }
}

fn payload_sha256(meta: &Path) -> Option<String> {
    Some(pkg_format::parse(&std::fs::read(meta).ok()?).ok()?.payload.sha256)
}

fn latest_of(comp_dir: &Path) -> Option<String> {
    let target = std::fs::read_link(comp_dir.join("latest")).ok()?;
    Some(target.file_name()?.to_str()?.to_owned())
}

/// A composition's builds from its `index.json`, or -- when a crashed
/// publish left none -- from the manifests themselves.
fn builds_of(comp_dir: &Path) -> Vec<Value> {
    let indexed = std::fs::read(comp_dir.join("index.json"))
        .ok()
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        .and_then(|v| v["builds"].as_array().cloned());
    if let Some(builds) = indexed {
        return builds;
    }
    let latest = latest_of(comp_dir);
    let mut out: Vec<Value> = subdirs(&comp_dir.join("builds"))
        .into_iter()
        .filter_map(|id| {
            let m: Value =
                serde_json::from_slice(&std::fs::read(comp_dir.join("builds").join(&id).join("image.json")).ok()?)
                    .ok()?;
            Some(json!({
                "build_id": id,
                "finished_at": m["finished_at"],
                "artifact": m["artifact"],
                "total_bytes": m["total_bytes"],
                "composition_sha256": m["composition_sha256"],
                "latest": latest.as_deref() == Some(id.as_str()),
                "patched": m.get("patch").is_some_and(|p| !p.is_null()),
            }))
        })
        .collect();
    out.sort_by(|a, b| b["build_id"].as_str().cmp(&a["build_id"].as_str()));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[derive(Default)]
    struct Stub {
        composes: Mutex<Vec<(String, ComposeRequest)>>,
        gcs: Mutex<Vec<ClosureImagesGcRequest>>,
        refuse: bool,
        jobs: Vec<Job>,
    }

    impl ComposeService for Stub {
        fn compositions(&self) -> Result<Value, String> {
            Ok(json!([{ "name": "live-usb", "kind": "disk" }]))
        }
        fn composition(&self, name: &str) -> Result<Value, Refusal> {
            if name != "live-usb" {
                return Err(refuse(404, format!("no composition '{name}'")));
            }
            Ok(json!({ "name": "live-usb", "composition_toml": "# why\n[composition]\n",
                       "builds": [{ "build_id": "j-2" }, { "build_id": "j-1" }],
                       "last_build": { "build_id": "j-2" } }))
        }
        fn compose(&self, c: &str, r: &ComposeRequest) -> Result<String, String> {
            if self.refuse {
                return Err("no composition named live-usb".into());
            }
            self.composes.lock().unwrap().push((c.into(), r.clone()));
            Ok("01RUN".into())
        }
        fn gc(&self, r: &ClosureImagesGcRequest) -> Result<Value, String> {
            self.gcs.lock().unwrap().push(r.clone());
            Ok(json!({ "removed": [{ "composition": "live-usb", "build_id": "j-1" }] }))
        }
        fn run_jobs(&self, run_id: &str) -> Result<Vec<Job>, String> {
            if self.refuse {
                return Err(format!("unknown run {run_id}"));
            }
            Ok(self.jobs.clone())
        }
    }

    fn fixture() -> (tempfile::TempDir, DataDirs, Journal) {
        let tmp = tempfile::tempdir().unwrap();
        let dirs = DataDirs::at(tmp.path().join("designer"));
        crate::layout::init_data_dir(&dirs).unwrap();
        let journal = Journal::open_or_init(&dirs.journal_path).unwrap();
        journal
            .insert_closure(&crate::rows::NewClosure { name: "gnome".into(), spec_path: "/x".into() })
            .unwrap();
        (tmp, dirs, journal)
    }

    fn registries() -> RegistrySet {
        RegistrySet::single("dev", "/r/dev").with_stage_repo("dev", "Common", "/r/Common")
    }

    fn write_build(dirs: &DataDirs, comp: &str, id: &str, bytes: u64) {
        let b = dirs.closure_images("gnome").join(comp).join("builds").join(id);
        std::fs::create_dir_all(&b).unwrap();
        let m = json!({ "composition": comp, "build_id": id, "artifact": format!("{comp}.img"),
                        "finished_at": "2026-10-16T01:00:00Z", "total_bytes": bytes });
        std::fs::write(b.join("image.json"), m.to_string()).unwrap();
    }

    #[test]
    fn compose_names_the_store_and_the_signing_repo() {
        let (_t, dirs, j) = fixture();
        let svc = Stub::default();
        std::fs::create_dir_all(dirs.closure_store("gnome")).unwrap();
        let v = compose(&dirs, &j, &registries(), &svc, "gnome", "live-usb", None).unwrap();
        assert_eq!(v["run_id"], "01RUN");
        let (c, r) = &svc.composes.lock().unwrap()[0];
        assert_eq!(c, "live-usb");
        assert_eq!(r.closure_store.as_deref(), Some(dirs.closure_store("gnome").display().to_string().as_str()));
        assert_eq!(r.stage_repo.as_ref().map(|s| s.as_str()), Some("Common"));
        assert_eq!(r.patch, None);
    }

    #[test]
    fn compose_passes_a_patch_through_and_drops_a_blank_one() {
        let (_t, dirs, j) = fixture();
        let svc = Stub::default();
        std::fs::create_dir_all(dirs.closure_store("gnome")).unwrap();
        let patch = "[packages.append]\nneeded = [\"htop\"]\n";
        compose(&dirs, &j, &registries(), &svc, "gnome", "live-usb", Some(patch)).unwrap();
        compose(&dirs, &j, &registries(), &svc, "gnome", "live-usb", Some(" \n")).unwrap();
        let sent = svc.composes.lock().unwrap();
        assert_eq!(sent[0].1.patch.as_deref(), Some(patch));
        assert_eq!(sent[1].1.patch, None);
    }

    #[test]
    fn compose_refuses_before_reaching_the_dispatcher() {
        let (_t, dirs, j) = fixture();
        let svc = Stub::default();
        let status = |n: &str, c: &str, r: &RegistrySet| compose(&dirs, &j, r, &svc, n, c, None).unwrap_err().status;
        assert_eq!(status("ghost", "live-usb", &registries()), 404);
        assert_eq!(status("gnome", "../x", &registries()), 400);
        assert_eq!(status("gnome", "live-usb", &registries()), 409, "no store yet");
        std::fs::create_dir_all(dirs.closure_store("gnome")).unwrap();
        assert_eq!(status("gnome", "live-usb", &RegistrySet::single("dev", "/r/dev")), 409, "no stage repo");
        j.mark_closure_reaped("gnome").unwrap();
        assert_eq!(status("gnome", "live-usb", &registries()), 409, "reaped");
        assert!(svc.composes.lock().unwrap().is_empty());

        let refusing = Stub { refuse: true, ..Default::default() };
        let (_t2, dirs2, j2) = fixture();
        std::fs::create_dir_all(dirs2.closure_store("gnome")).unwrap();
        let e = compose(&dirs2, &j2, &registries(), &refusing, "gnome", "live-usb", None).unwrap_err();
        assert_eq!(e.status, 502);
        assert!(e.message.contains("no composition named live-usb"), "{}", e.message);
    }

    #[test]
    fn list_reads_index_or_falls_back_to_the_manifests() {
        let (_t, dirs, j) = fixture();
        assert_eq!(list(&dirs, &j, &registries(), "gnome", None).unwrap()["totals"]["builds"], 0);
        write_build(&dirs, "live-usb", "j-1", 10);
        write_build(&dirs, "live-usb", "j-2", 20);
        let comp = dirs.closure_images("gnome").join("live-usb");
        std::os::unix::fs::symlink("builds/j-2", comp.join("latest")).unwrap();
        write_build(&dirs, "generic-iso", "j-3", 5);
        std::fs::write(
            dirs.closure_images("gnome").join("generic-iso/index.json"),
            json!({ "builds": [{ "build_id": "j-3", "total_bytes": 5, "latest": true }] }).to_string(),
        )
        .unwrap();

        let v = list(&dirs, &j, &registries(), "gnome", Some("http://h/closure-images/")).unwrap();
        assert_eq!(v["totals"], json!({ "compositions": 2, "builds": 3, "bytes": 35 }));
        assert_eq!(v["compositions"][0]["index_url"], "http://h/closure-images/gnome/generic-iso/index.json");
        let live = &v["compositions"][1];
        assert_eq!(live["name"], "live-usb");
        assert_eq!(live["latest"], "j-2");
        assert_eq!(live["builds"][0]["build_id"], "j-2");
        assert_eq!(live["builds"][0]["url"], "http://h/closure-images/gnome/live-usb/builds/j-2/");
        assert_eq!(list(&dirs, &j, &registries(), "ghost", None).unwrap_err().status, 404);
    }

    fn store_pkg(dirs: &DataDirs, name: &str, ver: &str, rel: u32, arch: &str, sha: &str) {
        let dir = dirs.closure_store("gnome").join("pkgs").join(name).join("bin").join(ver).join(rel.to_string()).join(arch);
        std::fs::create_dir_all(&dir).unwrap();
        let mut m = pkg_format::parse(
            format!(
                "[package]\nname = \"{name}\"\nsubpkg = \"bin\"\nversion = \"{ver}\"\nrelease = {rel}\narch = \"{arch}\"\n\n\
                 [payload]\nalgorithm = \"tar.zst\"\nsha256 = \"{}\"\nsize = 0\n\n[license]\nspdx = \"MIT\"\n\n\
                 [signature]\nalgorithm = \"ed25519\"\npublic_key = \"{}\"\nvalue = \"{}\"\n",
                "0".repeat(64),
                "0".repeat(64),
                "0".repeat(128),
            )
            .as_bytes(),
        )
        .unwrap();
        m.payload.sha256 = sha.into();
        std::fs::write(dir.join("pkg-meta"), pkg_format::write(&m)).unwrap();
    }

    fn image_with(dirs: &DataDirs, id: &str, ver: &str, rel: u32, digest: &str) {
        write_build(dirs, "live-usb", id, 1);
        let p = dirs.closure_images("gnome").join("live-usb/builds").join(id).join("image.json");
        let mut m: Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
        m["arch"] = json!("x86_64");
        m["closure"] = json!([
            { "name": "mutter", "subpkg": "bin", "version": ver, "release": rel, "digest": digest },
            { "name": "glibc", "subpkg": "lib", "version": "2.41", "release": 1, "digest": "g" },
        ]);
        std::fs::write(&p, m.to_string()).unwrap();
    }

    #[test]
    fn list_marks_an_image_the_store_has_moved_past() {
        let (_t, dirs, j) = fixture();
        image_with(&dirs, "j-1", "49.0", 1, &"a".repeat(64));
        image_with(&dirs, "j-2", "49.0", 2, &"b".repeat(64));
        image_with(&dirs, "j-3", "49.0", 2, &"c".repeat(64));
        image_with(&dirs, "j-4", "50.0", 1, &"d".repeat(64));
        let stale = |dirs: &DataDirs| -> Vec<(String, bool)> {
            list(dirs, &j, &registries(), "gnome", None).unwrap()["compositions"][0]["builds"]
                .as_array()
                .unwrap()
                .iter()
                .map(|b| (b["build_id"].as_str().unwrap().to_owned(), b["stale"].as_bool().unwrap()))
                .collect()
        };
        assert!(stale(&dirs).iter().all(|(_, s)| !s), "an empty store outdates nothing");

        store_pkg(&dirs, "mutter", "49.0", 1, "x86_64", &"a".repeat(64));
        store_pkg(&dirs, "mutter", "49.0", 2, "x86_64", &"b".repeat(64));
        store_pkg(&dirs, "gnome-weather", "50.0", 1, "x86_64", &"e".repeat(64));
        let got: std::collections::HashMap<_, _> = stale(&dirs).into_iter().collect();
        assert!(got["j-1"], "a newer release in the store");
        assert!(!got["j-2"], "the store's newest, same payload");
        assert!(got["j-3"], "same N-V-R, rebuilt payload");
        assert!(!got["j-4"], "the image is ahead of the store");
    }

    #[test]
    fn list_judges_staleness_by_what_closure_resolution_pins() {
        let (tmp, dirs, j) = fixture();
        image_with(&dirs, "j-1", "49.0", 1, &"a".repeat(64));
        image_with(&dirs, "j-2", "49.0", 2, &"b".repeat(64));
        store_pkg(&dirs, "mutter", "49.0", 1, "x86_64", &"a".repeat(64));
        store_pkg(&dirs, "mutter", "49.0", 2, "x86_64", &"b".repeat(64));
        let stage = tmp.path().join("Common");
        let regs = RegistrySet::single("dev", "/r/dev").with_stage_repo("dev", "Common", stage.to_str().unwrap());
        let stale = |dirs: &DataDirs| -> std::collections::HashMap<String, bool> {
            list(dirs, &j, &regs, "gnome", None).unwrap()["compositions"][0]["builds"]
                .as_array()
                .unwrap()
                .iter()
                .map(|b| (b["build_id"].as_str().unwrap().to_owned(), b["stale"].as_bool().unwrap()))
                .collect()
        };

        // The closure reverted mutter to -1: the lingering -2 is not current.
        std::fs::write(dirs.closure_store("gnome").join("pins.toml"), "[pins]\nmutter = \"49.0-1\"\n").unwrap();
        let got = stale(&dirs);
        assert!(!got["j-1"], "the pinned build, though the store holds a higher one");
        assert!(got["j-2"], "a build the closure no longer pins");

        // Base moved on under the closure: every image holds the old glibc.
        std::fs::create_dir_all(stage.join("metadata")).unwrap();
        std::fs::write(
            stage.join("metadata/targets.json"),
            json!({ "signed": { "targets": { "pkgs/glibc/lib/2.42/1/x86_64/pkg-meta": {} } } }).to_string(),
        )
        .unwrap();
        assert!(stale(&dirs).values().all(|s| *s), "a stage pin past the image's glibc");
    }

    #[test]
    fn inspect_returns_the_manifest_and_where_the_artifact_is() {
        let (_t, dirs, j) = fixture();
        write_build(&dirs, "live-usb", "j-1", 10);
        let v = inspect(&dirs, &j, "gnome", "live-usb", "j-1", None, &ClosureView::default()).unwrap();
        assert_eq!(v["manifest"]["build_id"], "j-1");
        assert_eq!(v["signed"], false);
        assert_eq!(v["downloads"], Value::Null);
        assert!(v["artifact_path"].as_str().unwrap().ends_with("live-usb/builds/j-1/live-usb.img"));
        assert_eq!(inspect(&dirs, &j, "gnome", "live-usb", "j-9", None, &ClosureView::default()).unwrap_err().status, 404);
        assert_eq!(inspect(&dirs, &j, "gnome", "..", "j-1", None, &ClosureView::default()).unwrap_err().status, 400);

        let b = dirs.closure_images("gnome").join("live-usb/builds/j-1/image.json");
        std::fs::write(&b, json!({ "files": [{ "path": "live-usb.img", "sha256": "aa", "size": 10 }] }).to_string())
            .unwrap();
        let v = inspect(&dirs, &j, "gnome", "live-usb", "j-1", Some("http://h/ci"), &ClosureView::default()).unwrap();
        let base = "http://h/ci/gnome/live-usb/builds/j-1/";
        assert_eq!(v["url"], base);
        assert_eq!(v["downloads"][0], json!({ "path": "live-usb.img", "url": format!("{base}live-usb.img"), "sha256": "aa", "size": 10 }));
        assert_eq!(v["downloads"][2]["url"], format!("{base}image.json.sig"));
    }

    #[test]
    fn inspect_trims_the_package_closure_unless_asked() {
        let (_t, dirs, j) = fixture();
        write_build(&dirs, "live-usb", "j-1", 10);
        let b = dirs.closure_images("gnome").join("live-usb/builds/j-1/image.json");
        let closure: Vec<Value> = ["glibc", "gnome-shell", "mutter"]
            .iter()
            .map(|n| json!({ "name": n, "subpkg": "bin", "version": "1", "release": 1 }))
            .collect();
        std::fs::write(&b, json!({ "closure": closure }).to_string()).unwrap();
        let at = |view: ClosureView| inspect(&dirs, &j, "gnome", "live-usb", "j-1", None, &view).unwrap();

        let bare = at(ClosureView::default());
        assert_eq!(bare["closure_packages"], 3);
        assert_eq!(bare["manifest"]["closure"], json!([]));
        let some = at(ClosureView::new(false, Some("mutter, gnome-shell")));
        let names: Vec<&str> = some["manifest"]["closure"].as_array().unwrap().iter().map(|c| c["name"].as_str().unwrap()).collect();
        assert_eq!(names, ["gnome-shell", "mutter"]);
        assert_eq!(at(ClosureView::new(true, None))["manifest"]["closure"].as_array().unwrap().len(), 3);
    }

    #[test]
    fn gc_hands_the_dispatcher_the_store_and_the_ask() {
        let (_t, dirs, j) = fixture();
        let svc = Stub::default();
        let v = gc(&dirs, &j, &svc, "gnome", Some("live-usb"), Some("j-1"), None).unwrap();
        assert_eq!(v["removed"][0]["build_id"], "j-1");
        let r = &svc.gcs.lock().unwrap()[0];
        assert_eq!(r.closure_store, dirs.closure_store("gnome").display().to_string());
        assert_eq!(r.build_id.as_deref(), Some("j-1"));
        assert_eq!(gc(&dirs, &j, &svc, "gnome", None, Some("j-1"), None).unwrap_err().status, 400);
        assert_eq!(gc(&dirs, &j, &svc, "ghost", None, None, Some(0)).unwrap_err().status, 404);
    }

    #[test]
    fn compositions_wraps_the_dispatcher_list() {
        let v = compositions(&Stub::default()).unwrap();
        assert_eq!(v["compositions"][0]["name"], "live-usb");
    }

    #[test]
    fn a_composition_comes_back_verbatim_with_its_history_counted() {
        let v = composition(&Stub::default(), "live-usb").unwrap();
        assert_eq!(v["composition_toml"], "# why\n[composition]\n");
        assert_eq!(v["builds"], 2);
        assert_eq!(v["last_build"]["build_id"], "j-2");
        assert_eq!(composition(&Stub::default(), "nope").unwrap_err().status, 404);
        assert_eq!(composition(&Stub::default(), "../x").unwrap_err().status, 400);
    }

    fn job(kind: &str, log_path: Option<&Path>) -> Job {
        serde_json::from_value(json!({
            "id": "01JOB", "run_id": "01RUN", "recipe": "live-usb", "kind": kind,
            "state": "failed", "log_path": log_path.map(|p| p.display().to_string()),
        }))
        .unwrap()
    }

    #[test]
    fn compose_log_lifts_pkgs_error_out_from_under_the_plan_dump() {
        let tmp = tempfile::tempdir().unwrap();
        let log = tmp.path().join("01JOB.log");
        let plan = "  {\"name\": \"zstd\"},\n".repeat(400);
        std::fs::write(
            &log,
            format!(
                "worker: composing live-usb (disk)\n\
                 {{\"error\":\"compose: backend error: needs --sysroot\\n\",\"ok\":false,\"version\":\"0.0.90\"}}\n\
                 {{\n{plan}  \"ok\": true\n}}\n\
                 /usr/bin/dispatch: publish: pkg compose failed for live-usb\n"
            ),
        )
        .unwrap();
        let svc = Stub { jobs: vec![job("build", None), job("compose", Some(&log))], ..Stub::default() };

        let v = compose_log(&svc, "01RUN", Some(64)).unwrap();
        assert_eq!(v["job_id"], "01JOB");
        assert_eq!(v["composition"], "live-usb");
        assert_eq!(v["state"], "failed");
        assert_eq!(v["error"], "compose: backend error: needs --sysroot\n");
        assert_eq!(v["truncated"], true);
        assert_eq!(v["bytes_returned"], 64);
        assert!(v["text"].as_str().unwrap().ends_with("pkg compose failed for live-usb\n"), "{v}");

        let whole = compose_log(&svc, "01RUN", Some(LOG_TAIL_MAX + 1)).unwrap();
        assert_eq!(whole["truncated"], false);
        assert!(whole["text"].as_str().unwrap().starts_with("worker: composing"));
    }

    /// F2 (review 2026-10-27): a line over the cap is skipped, not held
    /// whole, and the scan still finds the error line after it.
    #[test]
    fn pkg_error_line_skips_a_line_over_the_cap() {
        let big = format!("{{\"ok\":false,\"error\":\"{}\"}}", "x".repeat(100));
        let log = format!("{big}\nnoise\n{{\"ok\":false,\"error\":\"short\"}}\n");
        assert_eq!(pkg_error_line(log.as_bytes(), 64).as_deref(), Some("short"));
        assert_eq!(pkg_error_line(log.as_bytes(), 1 << 20).as_deref(), Some("x".repeat(100).as_str()));
        assert_eq!(pkg_error_line("x".repeat(200).as_bytes(), 64), None);
        let split = format!("{}{{\"ok\":false,\"error\":\"tail\"}}\n", "x".repeat(64));
        assert_eq!(pkg_error_line(split.as_bytes(), 64), None, "the rest of a skipped line is not a line");
    }

    #[test]
    fn compose_log_notes_a_missing_or_unreadable_log_and_refuses_a_build_run() {
        let tmp = tempfile::tempdir().unwrap();
        let clean = tmp.path().join("clean.log");
        std::fs::write(&clean, "{\"ok\":true}\n{\"ok\":false}\n").unwrap();
        let ok = compose_log(&Stub { jobs: vec![job("compose", Some(&clean))], ..Stub::default() }, "01RUN", None)
            .unwrap();
        assert_eq!(ok["error"], Value::Null);
        assert_eq!(ok["text"], "{\"ok\":true}\n{\"ok\":false}\n");

        let none = compose_log(&Stub { jobs: vec![job("compose", None)], ..Stub::default() }, "01RUN", None).unwrap();
        assert_eq!(none["note"], "job has no log_path recorded");
        let gone = tmp.path().join("gone.log");
        let missing =
            compose_log(&Stub { jobs: vec![job("compose", Some(&gone))], ..Stub::default() }, "01RUN", None).unwrap();
        assert!(missing["note"].as_str().unwrap().contains("gone.log"), "{missing}");
        assert_eq!(missing["bytes_returned"], 0);

        let build = Stub { jobs: vec![job("build", None)], ..Stub::default() };
        let r = compose_log(&build, "01RUN", None).unwrap_err();
        assert_eq!(r.status, 404);
        assert!(r.message.contains("attempt_log_tail"), "{}", r.message);
        assert_eq!(compose_log(&build, "", None).unwrap_err().status, 400);
        let down = Stub { refuse: true, ..Stub::default() };
        assert_eq!(compose_log(&down, "01RUN", None).unwrap_err().status, 502);
    }
}
