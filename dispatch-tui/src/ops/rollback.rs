//! Rolling a package back to an earlier build: the registry commit, the pin re-roll, then the retraction.

use crate::client::Snapshot;
use crate::error::Error;
use crate::ops::retract::{self, Build, Nvra, Scope};
use crate::ops::topology::{Registry, Repo, Topology};
use registry_git::{Identity, Message, Sha, Timestamp, TreeFile};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

const PINS: &str = "metadata/provisional_pins.json";
const ARCHIVE: &str = "metadata/archive.json";

/// A `<version>-<release>`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Vr {
    pub version: String,
    pub release: u64,
}

impl std::fmt::Display for Vr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}-{}", self.version, self.release)
    }
}

/// One version-release on every arch the repo still names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Release {
    pub vr: Vr,
    pub builds: Vec<Build>,
}

impl Release {
    pub fn arches(&self) -> BTreeSet<String> {
        self.builds.iter().map(|b| b.nvra.arch.clone()).collect()
    }

    pub fn subpkgs(&self) -> BTreeSet<String> {
        self.builds
            .iter()
            .flat_map(|b| b.subpkgs.iter().map(retract::Subpkg::name))
            .collect()
    }

    /// Every subpackage archived, on disk and not evicted: something a pin
    /// can stand on.
    pub fn complete(&self) -> bool {
        !self.builds.is_empty()
            && self
                .builds
                .iter()
                .flat_map(|b| &b.subpkgs)
                .all(|s| s.archived && s.on_disk && !s.evicted)
    }

    pub fn archived(&self) -> bool {
        self.builds
            .iter()
            .flat_map(|b| &b.subpkgs)
            .any(|s| s.archived)
    }

    /// Any subpackage evicted: the metadata stays, the payload does not.
    pub fn evicted(&self) -> bool {
        self.builds
            .iter()
            .flat_map(|b| &b.subpkgs)
            .any(|s| s.evicted)
    }
}

/// What the repo and its registry say about one package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Survey {
    pub repo: String,
    pub registry: String,
    pub name: String,
    /// `provisional_pins.json`; `None` when the name has fallen out of it.
    pub pinned: Option<Vr>,
    /// The registry's `recipes/<name>/recipe.toml`.
    pub registry_at: Option<Vr>,
    /// Newest first.
    pub releases: Vec<Release>,
}

impl Survey {
    pub fn release(&self, vr: &Vr) -> Option<&Release> {
        self.releases.iter().find(|r| &r.vr == vr)
    }
}

/// The repos a rollback can target: each registry's primary, whose pins the
/// registry drives.
pub fn repos(topo: &Topology) -> Vec<(String, String)> {
    topo.stage_repos
        .iter()
        .filter(|r| r.url.is_none())
        .filter_map(|r| {
            topo.primary_registry(r)
                .map(|g| (r.name.clone(), g.name.clone()))
        })
        .collect()
}

fn primary<'a>(topo: &'a Topology, repo: &str) -> Result<(&'a Repo, &'a Registry), Error> {
    let t = topo
        .get(repo)
        .ok_or_else(|| Error::refused(format!("{repo} is not in the topology")))?;
    if t.url.is_some() {
        return Err(Error::refused(format!(
            "{repo} is a federated mirror; roll back at the source"
        )));
    }
    let g = topo.primary_registry(t).ok_or_else(|| {
        Error::refused(format!(
            "{repo} is not the primary repo of any registry, so no registry \
             decides what it pins. Roll back in the registry's primary repo."
        ))
    })?;
    Ok((t, g))
}

/// Every package name the repo pins or still archives: a name a bad
/// retraction dropped from the pin is exactly the one to find here.
pub fn names(root: &Path) -> Result<Vec<String>, Error> {
    let mut out: BTreeSet<String> = read_pins(root)?.into_keys().collect();
    for key in retract::pkg_meta_keys(&root.join(ARCHIVE), &["targets"])? {
        if let Some(n) = Nvra::from_key(&key) {
            out.insert(n.name);
        }
    }
    Ok(out.into_iter().collect())
}

pub fn read_pins(root: &Path) -> Result<BTreeMap<String, Vr>, Error> {
    #[derive(serde::Deserialize)]
    struct Pin {
        version: String,
        release: u64,
    }
    #[derive(serde::Deserialize)]
    struct Pins {
        #[serde(default)]
        pins: BTreeMap<String, Pin>,
    }
    let path = root.join(PINS);
    let bytes = match std::fs::read(&path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(e) => return Err(Error::io(&path, e)),
    };
    let doc: Pins = serde_json::from_slice(&bytes)
        .map_err(|e| Error::Wire(format!("{}: {e}", path.display())))?;
    Ok(doc
        .pins
        .into_iter()
        .map(|(n, p)| {
            (
                n,
                Vr {
                    version: p.version,
                    release: p.release,
                },
            )
        })
        .collect())
}

/// `[recipe] version` and `release` out of a recipe.toml.
pub fn recipe_vr(text: &[u8]) -> Option<Vr> {
    #[derive(serde::Deserialize)]
    struct Recipe {
        version: String,
        release: u64,
    }
    #[derive(serde::Deserialize)]
    struct Doc {
        recipe: Recipe,
    }
    let doc: Doc = toml::from_str(std::str::from_utf8(text).ok()?).ok()?;
    Some(Vr {
        version: doc.recipe.version,
        release: doc.recipe.release,
    })
}

fn recipe_rel(name: &str) -> PathBuf {
    Path::new("recipes").join(name)
}

pub fn survey(topo: &Topology, repo: &str, name: &str) -> Result<Survey, Error> {
    let (t, g) = primary(topo, repo)?;
    let mut by_vr: BTreeMap<Vr, Vec<Build>> = BTreeMap::new();
    for b in retract::lookup(&t.root, name)? {
        let vr = Vr {
            version: b.nvra.version.clone(),
            release: b.nvra.release,
        };
        by_vr.entry(vr).or_default().push(b);
    }
    let recipe = g.local_path.join(recipe_rel(name)).join("recipe.toml");
    let registry_at = match std::fs::read(&recipe) {
        Ok(b) => recipe_vr(&b),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(Error::io(&recipe, e)),
    };
    Ok(Survey {
        repo: repo.to_string(),
        registry: g.name.clone(),
        name: name.to_string(),
        pinned: read_pins(&t.root)?.remove(name),
        registry_at,
        releases: by_vr
            .into_iter()
            .rev()
            .map(|(vr, builds)| Release { vr, builds })
            .collect(),
    })
}

#[derive(Debug, Clone)]
pub enum Step {
    /// The rollback commit: `recipes/<name>` as `from` recorded it.
    Commit {
        registry: String,
        root: PathBuf,
        from: Sha,
        files: Vec<TreeFile>,
        was: Vr,
    },
    /// `dispatch reconcile-pins`, then the pin read back.
    Pins,
    /// One retraction per arch of the dropped build.
    Retract(Vec<retract::Plan>),
}

impl Step {
    pub fn describe(&self, plan: &Plan) -> String {
        match self {
            Step::Commit {
                registry,
                from,
                was,
                ..
            } => format!(
                "commit {registry} recipes/{} {was} -> {} (restored from {})",
                plan.name,
                plan.target.as_ref().map(Vr::to_string).unwrap_or_default(),
                short(from.as_str())
            ),
            Step::Pins => format!(
                "re-roll {}'s pins; {} must then pin {}",
                plan.repo,
                plan.name,
                plan.target.as_ref().map(Vr::to_string).unwrap_or_default()
            ),
            Step::Retract(plans) => {
                let keys: usize = plans.iter().map(|p| p.build.subpkgs.len()).sum();
                let arches: Vec<&str> = plans.iter().map(|p| p.build.nvra.arch.as_str()).collect();
                format!(
                    "retract {} {} on {} ({keys} pkg-meta)",
                    plan.name,
                    plan.drop.as_ref().map(Vr::to_string).unwrap_or_default(),
                    arches.join(" + ")
                )
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct Plan {
    pub repo: String,
    pub root: PathBuf,
    pub name: String,
    /// `None` for a plan that only retracts a build nothing pins.
    pub target: Option<Vr>,
    pub drop: Option<Vr>,
    pub steps: Vec<Step>,
    /// Subpackages an upgrade removes (the dropped build has them, the target does not).
    pub removes: Vec<String>,
    pub adds: Vec<String>,
    pub author: Identity,
}

/// Roll `name` in `repo` back to `target`. The build dropped is the one the
/// repo pins, or the registry's when the pin is already gone.
pub fn plan(
    topo: &Topology,
    snap: &Snapshot,
    repo: &str,
    name: &str,
    target: &Vr,
    retract_drop: bool,
) -> Result<Plan, Error> {
    let (t, g) = primary(topo, repo)?;
    let s = survey(topo, repo, name)?;
    let tgt = s
        .release(target)
        .ok_or_else(|| Error::refused(format!("{repo} archives no {name} {target}")))?;
    if !tgt.complete() {
        let gone: Vec<String> = tgt
            .builds
            .iter()
            .flat_map(|b| {
                b.subpkgs
                    .iter()
                    .filter(|s| !(s.archived && s.on_disk && !s.evicted))
                    .map(move |s| {
                        let why = if s.evicted { ", evicted" } else { "" };
                        format!("{} ({}{why})", s.name(), b.nvra.arch)
                    })
            })
            .collect();
        return Err(Error::refused(format!(
            "{name} {target} is not whole in {repo}: {} missing. A pin on it \
             would hand clients a build they cannot install.",
            gone.join(", ")
        )));
    }
    let drop = [&s.pinned, &s.registry_at]
        .into_iter()
        .flatten()
        .find(|v| *v != target)
        .cloned();
    let dropped = drop.as_ref().and_then(|d| s.release(d));
    if let Some(d) = dropped {
        let short_of: Vec<String> = d.arches().difference(&tgt.arches()).cloned().collect();
        if !short_of.is_empty() {
            return Err(Error::refused(format!(
                "{name} {target} has no {} build, which {} has. Pinning it \
                 would leave those clients with no {name}.",
                short_of.join(", "),
                drop.as_ref().map(Vr::to_string).unwrap_or_default()
            )));
        }
    }

    let mut steps = Vec::new();
    match &s.registry_at {
        Some(at) if at == target => {}
        None => {
            return Err(Error::refused(format!(
                "registry {} carries no recipes/{name}/recipe.toml, so no pin \
                 can come from it",
                g.name
            )));
        }
        Some(at) => {
            let (from, files) = find_restore(&g.local_path, name, target)?;
            steps.push(Step::Commit {
                registry: g.name.clone(),
                root: g.local_path.clone(),
                from,
                files,
                was: at.clone(),
            });
        }
    }
    if !steps.is_empty() || s.pinned.as_ref() != Some(target) {
        steps.push(Step::Pins);
    }
    if retract_drop && let Some(d) = dropped.filter(|d| d.archived()) {
        steps.push(Step::Retract(retractions(topo, snap, repo, d)?));
    }
    if steps.is_empty() {
        return Err(Error::refused(format!(
            "{name} already pins {target} in {repo} and the registry agrees; \
             nothing to roll back"
        )));
    }
    let (removes, adds) = match dropped {
        Some(d) => (
            d.subpkgs().difference(&tgt.subpkgs()).cloned().collect(),
            tgt.subpkgs().difference(&d.subpkgs()).cloned().collect(),
        ),
        None => (Vec::new(), Vec::new()),
    };
    Ok(Plan {
        repo: repo.to_string(),
        root: t.root.clone(),
        name: name.to_string(),
        target: Some(target.clone()),
        drop,
        steps,
        removes,
        adds,
        author: operator(),
    })
}

/// Retract a build nothing pins, every arch at once: the resume path for a
/// rollback whose retraction did not finish, and the only whole-build
/// retract the console offers.
pub fn plan_drop(
    topo: &Topology,
    snap: &Snapshot,
    repo: &str,
    name: &str,
    vr: &Vr,
) -> Result<Plan, Error> {
    let (t, _) = primary(topo, repo)?;
    let s = survey(topo, repo, name)?;
    if s.pinned.as_ref() == Some(vr) || s.registry_at.as_ref() == Some(vr) {
        return Err(Error::refused(format!(
            "{name} {vr} is what {} -- roll back to another build first, \
             which moves the pin and retracts it in one go",
            if s.pinned.as_ref() == Some(vr) {
                format!("{repo} pins")
            } else {
                "the registry names".to_string()
            }
        )));
    }
    let r = s
        .release(vr)
        .filter(|r| r.archived())
        .ok_or_else(|| Error::refused(format!("{repo} archives no {name} {vr}")))?;
    Ok(Plan {
        repo: repo.to_string(),
        root: t.root.clone(),
        name: name.to_string(),
        target: None,
        drop: Some(vr.clone()),
        steps: vec![Step::Retract(retractions(topo, snap, repo, r)?)],
        removes: Vec::new(),
        adds: Vec::new(),
        author: operator(),
    })
}

fn retractions(
    topo: &Topology,
    snap: &Snapshot,
    repo: &str,
    r: &Release,
) -> Result<Vec<retract::Plan>, Error> {
    r.builds
        .iter()
        .filter(|b| b.subpkgs.iter().any(|s| s.archived))
        .map(|b| retract::plan(topo, snap, repo, &b.nvra, Scope::Whole))
        .collect()
}

/// The newest commit whose recipe reads `target`, and the tree it recorded.
fn find_restore(registry: &Path, name: &str, target: &Vr) -> Result<(Sha, Vec<TreeFile>), Error> {
    let rel = recipe_rel(name);
    as_owner(registry, || {
        let repo = registry_git::Repo::discover(registry)?.ok_or_else(|| {
            Error::refused(format!(
                "{} is not a git repository, so there is no history to restore \
                 {name} {target} from",
                registry.display()
            ))
        })?;
        repo.preflight(&[&rel], &[])?;
        let toml = rel.join("recipe.toml");
        for sha in repo.history(&rel)? {
            let files = repo.files_at(&sha, &rel)?;
            let hit = files
                .iter()
                .find(|f| f.path == toml)
                .and_then(|f| recipe_vr(&f.bytes))
                .is_some_and(|v| &v == target);
            if hit {
                return Ok((sha, files));
            }
        }
        Err(Error::refused(format!(
            "no commit in {}'s history has recipes/{name} at {target}",
            registry.display()
        )))
    })
}

/// What re-rolls a repo's `provisional_pins.json` from its registry.
pub trait RollPins {
    fn roll(&self, root: &Path) -> Result<Vec<String>, Error>;
}

/// The daemon's own `dispatch reconcile-pins`, over the same deployment
/// root this console was pointed at.
pub struct Dispatch {
    pub prefix: Option<PathBuf>,
}

impl RollPins for Dispatch {
    fn roll(&self, root: &Path) -> Result<Vec<String>, Error> {
        reconcile(root, self.prefix.as_deref())
    }
}

/// Run the plan, step by step. `say` gets one line per thing done.
pub fn apply(plan: &Plan, pins: &dyn RollPins, say: &mut dyn FnMut(String)) -> Result<(), Error> {
    for step in &plan.steps {
        match step {
            Step::Commit {
                root,
                from,
                files,
                was,
                registry,
            } => {
                let sha = commit(plan, root, from, files, was)?;
                say(format!(
                    "{registry}: committed {} ({})",
                    short(sha.as_str()),
                    step.describe(plan)
                ));
            }
            Step::Pins => {
                for l in pins.roll(&plan.root)? {
                    say(l);
                }
                let target = plan.target.as_ref().expect("a pins step has a target");
                match read_pins(&plan.root)?.remove(&plan.name) {
                    Some(p) if &p == target => {
                        say(format!("{}: {} pins {target}", plan.repo, plan.name));
                    }
                    other => {
                        return Err(Error::refused(format!(
                            "after the re-roll {} pins {} {}, not {target}. Nothing \
                             was retracted.",
                            plan.repo,
                            plan.name,
                            other
                                .map(|v| v.to_string())
                                .unwrap_or_else(|| "nothing".into())
                        )));
                    }
                }
            }
            Step::Retract(plans) => {
                for p in plans {
                    let out = retract::apply(p)?;
                    say(format!(
                        "{}: retracted {} ({} key(s), {} file(s))",
                        out.repo,
                        out.nvra,
                        out.removed_keys.len(),
                        out.removed_files.len()
                    ));
                }
            }
        }
    }
    Ok(())
}

fn commit(
    plan: &Plan,
    root: &Path,
    from: &Sha,
    files: &[TreeFile],
    was: &Vr,
) -> Result<Sha, Error> {
    let rel = recipe_rel(&plan.name);
    let target = plan.target.as_ref().expect("a commit step has a target");
    as_owner(root, || {
        let repo = registry_git::Repo::discover(root)?.ok_or_else(|| {
            Error::refused(format!("{} is no longer a git repository", root.display()))
        })?;
        let head = repo.preflight(&[&rel], &[])?;
        let now = repo
            .files_at(&head.sha, &rel)?
            .into_iter()
            .find(|f| f.path == rel.join("recipe.toml"))
            .and_then(|f| recipe_vr(&f.bytes));
        if now.as_ref() != Some(was) {
            return Err(Error::refused(format!(
                "the registry moved since the plan: recipes/{} is now {}, not {was}. \
                 Plan again.",
                plan.name,
                now.map(|v| v.to_string())
                    .unwrap_or_else(|| "absent".into())
            )));
        }
        let before = repo.files_at(&head.sha, &rel)?;
        write_tree(root, &rel, files)?;
        let msg = Message::new(format!("{}: roll back to {target}", plan.name))
            .body_line(format!(
                "{} was taken back out of {}; this restores recipes/{} as {} recorded it.",
                was,
                plan.repo,
                plan.name,
                short(from.as_str())
            ))
            .trailer("Recipe", &plan.name)
            .trailer("Version", target.to_string())
            .trailer("Rolled-Back-From", was.to_string())
            .trailer("Restored-From", from.as_str())
            .trailer("Repo", &plan.repo);
        let when = Timestamp::new(format!("{} +0000", unix_now()))?;
        let landed = match repo.commit(&[&rel], &msg, &plan.author, &committer(), &when, &head) {
            Ok(sha) => match repo.verify_tree(&sha, &[&rel]) {
                Ok(()) => Ok(sha),
                Err(e) => match repo.undo_ref(&sha, &head, &[&rel]) {
                    Ok(()) => Err(e),
                    Err(undo) => Err(registry_git::Error::Landed {
                        sha,
                        reason: format!("{e}; taking it back failed: {undo}"),
                    }),
                },
            },
            Err(e) => Err(e),
        };
        // Off the branch, the working tree goes back to what HEAD holds.
        if let Err(e) = &landed
            && !matches!(e, registry_git::Error::Landed { .. })
        {
            write_tree(root, &rel, &before)?;
        }
        Ok(landed?)
    })
}

/// Replace `rel` with exactly `files`. Preflight already refused a dirty
/// `rel`, so nothing here is content no commit holds.
fn write_tree(root: &Path, rel: &Path, files: &[TreeFile]) -> Result<(), Error> {
    use std::os::unix::fs::PermissionsExt;
    let dir = root.join(rel);
    match std::fs::remove_dir_all(&dir) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(Error::io(&dir, e)),
    }
    for f in files {
        if !f.path.starts_with(rel) {
            return Err(Error::refused(format!(
                "{} is outside {}",
                f.path.display(),
                rel.display()
            )));
        }
        let path = root.join(&f.path);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| Error::io(parent, e))?;
        }
        if f.mode == "120000" {
            use std::os::unix::ffi::OsStrExt;
            let target = std::ffi::OsStr::from_bytes(&f.bytes);
            std::os::unix::fs::symlink(target, &path).map_err(|e| Error::io(&path, e))?;
            continue;
        }
        std::fs::write(&path, &f.bytes).map_err(|e| Error::io(&path, e))?;
        let mode = if f.mode == "100755" { 0o755 } else { 0o644 };
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))
            .map_err(|e| Error::io(&path, e))?;
    }
    Ok(())
}

/// The daemon's own pass, on demand, as the user that owns the repo's
/// metadata: pins it writes stay the daemon's to replace.
fn reconcile(root: &Path, prefix: Option<&Path>) -> Result<Vec<String>, Error> {
    let exe = dispatch_exe();
    let meta = root.join("metadata");
    as_owner(&meta, || {
        let mut cmd = std::process::Command::new(&exe);
        cmd.arg("reconcile-pins");
        if let Some(p) = prefix {
            cmd.arg("--root").arg(p);
        }
        let out = cmd
            .stdin(std::process::Stdio::null())
            .output()
            .map_err(|e| Error::io(&exe, e))?;
        let lines = String::from_utf8_lossy(&out.stdout)
            .lines()
            .chain(String::from_utf8_lossy(&out.stderr).lines())
            .map(crate::style::plain)
            .collect::<Vec<_>>();
        if !out.status.success() {
            return Err(Error::refused(format!(
                "{} reconcile-pins failed ({}): {}",
                exe.display(),
                out.status,
                lines.join("; ")
            )));
        }
        Ok(lines)
    })
}

/// The `dispatch` installed beside this binary, else whichever PATH finds.
fn dispatch_exe() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("dispatch")))
        .filter(|p| p.is_file())
        .unwrap_or_else(|| PathBuf::from("dispatch"))
}

/// Run `f` with the credentials of `dir`'s owner. As root against a tree the
/// daemon owns, git refuses the repository outright and every object or file
/// written would be root's; Linux credentials are per-thread, so a scoped
/// thread switches and nothing else in the process does.
fn as_owner<T: Send>(dir: &Path, f: impl FnOnce() -> Result<T, Error> + Send) -> Result<T, Error> {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::metadata(dir).map_err(|e| Error::io(dir, e))?;
    if !rustix::process::geteuid().is_root() || m.uid() == 0 {
        return f();
    }
    std::thread::scope(|s| {
        s.spawn(|| {
            let uid = rustix::process::Uid::from_raw(m.uid());
            let gid = rustix::process::Gid::from_raw(m.gid());
            let switched = rustix::thread::set_thread_groups(&[gid])
                .and_then(|()| rustix::thread::set_thread_res_gid(gid, gid, gid))
                .and_then(|()| rustix::thread::set_thread_res_uid(uid, uid, uid));
            if let Err(e) = switched {
                return Err(Error::refused(format!(
                    "cannot act as uid {} (owner of {}): {e}",
                    m.uid(),
                    dir.display()
                )));
            }
            f()
        })
        .join()
        .unwrap_or_else(|_| Err(Error::Wire("rollback worker panicked".into())))
    })
}

/// The person at the console: the sudo user when there is one.
pub fn operator() -> Identity {
    let login = ["SUDO_USER", "USER"]
        .into_iter()
        .filter_map(|k| std::env::var(k).ok())
        .find(|v| !v.is_empty())
        .unwrap_or_else(|| "root".to_string());
    Identity::new(login.clone(), format!("{login}@{}", host()))
}

fn committer() -> Identity {
    Identity::new("dispatch-tui", format!("dispatch-tui@{}", host()))
}

fn host() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|h| h.trim().to_string())
        .ok()
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| "localhost".to_string())
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn short(sha: &str) -> &str {
    sha.get(..10).unwrap_or(sha)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recipe_vr_reads_the_recipe_table_and_nothing_else() {
        let t = b"[recipe]\nname = \"glibc\"\nversion = \"2.44\"\nrelease = 8\n";
        assert_eq!(
            recipe_vr(t),
            Some(Vr {
                version: "2.44".into(),
                release: 8
            })
        );
        assert_eq!(recipe_vr(b"version = \"2.44\"\nrelease = 8\n"), None);
        assert_eq!(recipe_vr(b"\xff"), None);
    }

    #[test]
    fn vr_orders_by_release_within_a_version() {
        let a = Vr {
            version: "2.44".into(),
            release: 8,
        };
        let b = Vr {
            version: "2.44".into(),
            release: 9,
        };
        assert!(a < b);
        assert_eq!(b.to_string(), "2.44-9");
    }
}
