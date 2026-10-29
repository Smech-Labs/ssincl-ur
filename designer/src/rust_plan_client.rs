//! The caller's half of `rust_plan`: turn `app_dir` or `app_url` into the
//! `metadata` + `lock` designer-api plans from.
//!
//! cargo honours `.cargo/config.toml` from the tree it resolves and every
//! ancestor, and that config can name programs cargo runs, so resolving a
//! tree is executing it. This runs as the caller, never as designer-api, and
//! under pkg-sandbox: the workspace read-only, a fresh CARGO_HOME the only
//! writable path, and the host network cargo needs to read manifests.

use std::path::{Path, PathBuf};
use std::time::Duration;

use mcp_api_client::RouteError;
use pkg_sandbox::{
    Command as SbCommand, FsAccess, FsRule, IdRange, NetMode, SandboxSpec, SeccompDenyAction,
    SyscallProfile, UidMap,
};
use serde_json::{Value, json};

const CARGO_TIMEOUT: Duration = Duration::from_secs(300);

fn arg(m: impl std::fmt::Display) -> RouteError {
    RouteError::Arg(format!("rust_plan: {m}"))
}

/// A caller that already has `metadata` (a test, a producer that ran cargo
/// itself) is left alone; designer-api validates it either way.
pub(crate) fn rust_plan_body(a: &Value) -> Result<Value, RouteError> {
    rust_plan_body_in(a, &cache_dir(), &Tools::from_path())
}

/// The caller's cargo and rustc, as found on PATH; tests substitute fakes.
struct Tools {
    cargo: Option<PathBuf>,
    rustc: Option<PathBuf>,
    timeout: Duration,
}

impl Tools {
    fn from_path() -> Tools {
        Tools { cargo: which("cargo"), rustc: which("rustc"), timeout: CARGO_TIMEOUT }
    }
}

fn rust_plan_body_in(a: &Value, base: &Path, tools: &Tools) -> Result<Value, RouteError> {
    if a.get("metadata").is_some() {
        return Ok(a.clone());
    }
    let arch = a.get("arch").and_then(Value::as_str).unwrap_or("x86_64");
    let triple = format!("{arch}-unknown-linux-gnu");
    let str_arg = |k: &str| a.get(k).and_then(Value::as_str);

    // Held to the end of the call: dropping it removes the fetched tree.
    let _staged;
    let member = match str_arg("app_dir") {
        Some(dir) => {
            for field in ["app_lock", "app_subdir"] {
                if a.get(field).is_some() {
                    return Err(arg(format!(
                        "{field} is only accepted with app_url/app_sha256 -- with an explicit \
                         app_dir the caller owns that tree"
                    )));
                }
            }
            let p = Path::new(dir);
            if !p.is_absolute() {
                return Err(arg(format!("app_dir {dir:?} must be absolute")));
            }
            p.canonicalize().map_err(|e| arg(format!("app_dir {dir}: {e}")))?
        }
        None => {
            let (Some(url), Some(sha)) = (str_arg("app_url"), str_arg("app_sha256")) else {
                return Err(arg("needs app_dir, or app_url and app_sha256 to fetch the tree"));
            };
            std::fs::create_dir_all(base).map_err(|e| arg(format!("create {}: {e}", base.display())))?;
            let staged = crate::app_stage::stage(url, sha, &base.join(ulid::Ulid::new().to_string()))
                .map_err(arg)?;
            if let Some(lock) = str_arg("app_lock") {
                crate::app_stage::replace_file(&staged.workspace_root.join("Cargo.lock"), lock)
                    .map_err(arg)?;
            }
            let member = match str_arg("app_subdir") {
                None => staged.workspace_root.clone(),
                Some(sub) => {
                    let p = staged
                        .workspace_root
                        .join(sub)
                        .canonicalize()
                        .map_err(|e| arg(format!("app_subdir {sub:?}: {e}")))?;
                    if !p.starts_with(&staged.workspace_root) {
                        return Err(arg(format!("app_subdir {sub:?} is outside the fetched tree")));
                    }
                    p
                }
            };
            _staged = staged;
            member
        }
    };
    if !member.join("Cargo.toml").is_file() {
        return Err(arg(format!("{}/Cargo.toml not found", member.display())));
    }
    let ws_root = lock_root(&member)?;
    let lock_path = ws_root.join("Cargo.lock");
    // A tree-planted symlink would hand designer-api a file of the caller's choosing.
    let meta = std::fs::symlink_metadata(&lock_path)
        .map_err(|e| arg(format!("stat {}: {e}", lock_path.display())))?;
    if !meta.is_file() {
        return Err(arg(format!("{} is not a regular file", lock_path.display())));
    }
    let lock = std::fs::read_to_string(&lock_path)
        .map_err(|e| arg(format!("read {}: {e}", lock_path.display())))?;
    let metadata = cargo_metadata(&member, &ws_root, &triple, base, tools)?;
    let reported = serde_json::from_str::<Value>(&metadata)
        .ok()
        .and_then(|v| v.get("workspace_root")?.as_str().map(PathBuf::from));
    if reported.as_deref() != Some(ws_root.as_path()) {
        return Err(arg(format!(
            "cargo resolved workspace root {reported:?}, but the lock is at {}",
            ws_root.display()
        )));
    }

    let mut body = a.clone();
    let obj = body.as_object_mut().ok_or_else(|| arg("arguments must be an object"))?;
    for k in ["app_dir", "app_lock", "app_subdir", "arch"] {
        obj.remove(k);
    }
    if !obj.contains_key("upstream") {
        let default = match str_arg("app_url") {
            Some(u) => u.to_string(),
            None => format!("(rust_plan of {})", member.display()),
        };
        obj.insert("upstream".into(), json!(default));
    }
    obj.insert("metadata".into(), json!(metadata));
    obj.insert("lock".into(), json!(lock));
    Ok(body)
}

/// The workspace root is where the one lock lives: the nearest ancestor of the member holding one.
fn lock_root(member: &Path) -> Result<PathBuf, RouteError> {
    member
        .ancestors()
        .find(|d| d.join("Cargo.lock").exists())
        .map(Path::to_path_buf)
        .ok_or_else(|| arg(format!("no Cargo.lock in {} or above it", member.display())))
}

fn cache_dir() -> PathBuf {
    let base = std::env::var_os("XDG_CACHE_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").filter(|v| !v.is_empty()).map(|h| PathBuf::from(h).join(".cache")))
        .unwrap_or_else(std::env::temp_dir);
    base.join("designer-mcp")
}

/// What the sandbox runs and must see for a toolchain outside /usr. A
/// rustup proxy (a hardlink or symlink in ~/.cargo/bin) would need ~/.cargo,
/// which holds the registry token, so cargo is run from the sysroot rustc
/// reports, and only that sysroot is granted.
struct Toolchain {
    cargo: PathBuf,
    grants: Vec<PathBuf>,
    env: Vec<(String, String)>,
}

fn toolchain(tools: &Tools, cwd: &Path) -> Result<Toolchain, RouteError> {
    let cargo = tools.cargo.clone().ok_or_else(|| arg("cargo is not on PATH"))?;
    let in_usr = |p: &Path| p.canonicalize().is_ok_and(|r| r.starts_with("/usr"));
    if in_usr(&cargo) && tools.rustc.as_deref().is_none_or(in_usr) {
        return Ok(Toolchain { cargo, grants: Vec::new(), env: Vec::new() });
    }
    let rustc = tools
        .rustc
        .as_deref()
        .ok_or_else(|| arg("cargo outside /usr needs rustc on PATH to find its sysroot"))?;
    let out = std::process::Command::new(rustc)
        .args(["--print", "sysroot"])
        .current_dir(cwd)
        .output()
        .map_err(|e| arg(format!("{} --print sysroot: {e}", rustc.display())))?;
    if !out.status.success() {
        return Err(arg(format!(
            "{} --print sysroot failed: {}",
            rustc.display(),
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    let sysroot = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let sysroot = Path::new(&sysroot)
        .canonicalize()
        .map_err(|e| arg(format!("rustc sysroot {sysroot:?}: {e}")))?;
    let bin = sysroot.join("bin");
    let mut grants = Vec::new();
    if !sysroot.starts_with("/usr") {
        grants.push(sysroot.clone());
    }
    let cargo = match bin.join("cargo") {
        c if c.is_file() => c,
        _ => {
            let real = cargo.canonicalize().map_err(|e| arg(format!("{}: {e}", cargo.display())))?;
            if !real.starts_with("/usr") && !real.starts_with(&sysroot) {
                grants.push(real.parent().unwrap_or(&real).to_path_buf());
            }
            real
        }
    };
    let env = vec![("RUSTC".to_string(), bin.join("rustc").display().to_string())];
    Ok(Toolchain { cargo, grants, env })
}

fn cargo_metadata(
    member: &Path,
    ws_root: &Path,
    triple: &str,
    base: &Path,
    tools: &Tools,
) -> Result<String, RouteError> {
    std::fs::create_dir_all(base).map_err(|e| arg(format!("create {}: {e}", base.display())))?;
    let home = crate::app_stage::Scratch::create(&base.join(format!("home-{}", ulid::Ulid::new())))
        .map_err(arg)?;
    let cargo_home = home.path().join("cargo");
    std::fs::create_dir_all(&cargo_home).map_err(|e| arg(format!("create {}: {e}", cargo_home.display())))?;
    let tc = toolchain(tools, home.path())?;

    let mut fs = vec![
        FsRule::new("/usr", FsAccess::RX),
        FsRule::new("/etc", FsAccess::RO),
        FsRule::new("/dev/null", FsAccess::RW),
        FsRule::new(ws_root, FsAccess::RO),
        FsRule::new(home.path(), FsAccess::RW),
    ];
    fs.extend(tc.grants.iter().map(|d| FsRule::new(d, FsAccess::RX)));
    // TLS roots and DNS config are links out of /etc: on urlinux into
    // /var/lib/ca-trust, on a systemd-resolved host into /run.
    for p in ["/etc/ssl/cert.pem", "/etc/ssl/certs", "/etc/resolv.conf"] {
        if let Ok(real) = Path::new(p).canonicalize() {
            if !real.starts_with("/etc") && !real.starts_with("/usr") {
                fs.push(FsRule::new(real, FsAccess::RO));
            }
        }
    }
    let path = std::env::var("PATH").unwrap_or_else(|_| "/usr/bin".to_string());
    let mut env = vec![
        ("PATH".to_string(), path),
        ("HOME".to_string(), home.path().display().to_string()),
        ("CARGO_HOME".to_string(), cargo_home.display().to_string()),
    ];
    env.extend(tc.env);
    for k in ["https_proxy", "HTTPS_PROXY", "http_proxy", "HTTP_PROXY", "no_proxy", "NO_PROXY"] {
        if let Ok(v) = std::env::var(k) {
            env.push((k.to_string(), v));
        }
    }
    let spec = SandboxSpec {
        fs_allow: fs,
        syscall_allow: SyscallProfile::Build,
        seccomp_deny_action: SeccompDenyAction::Fatal,
        net: NetMode::Full,
        uid_map: current_user_to_root()?,
        working_dir: member.to_path_buf(),
        env,
        timeout: tools.timeout,
        ..SandboxSpec::deny_all(member)
    };
    let cmd = SbCommand::new(tc.cargo)
        .args(["metadata", "--format-version", "1", "--filter-platform", triple, "--locked"])
        .cwd(member);
    let out = pkg_sandbox::spawn_command(spec, cmd).map_err(|e| arg(format!("sandbox: {e}")))?;
    if out.status.timed_out {
        return Err(arg(format!("cargo metadata ran past {}s", tools.timeout.as_secs())));
    }
    if !out.status.success() {
        return Err(arg(format!(
            "cargo metadata failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    String::from_utf8(out.stdout).map_err(|e| arg(format!("cargo metadata output not utf-8: {e}")))
}

fn which(name: &str) -> Option<PathBuf> {
    std::env::split_paths(&std::env::var_os("PATH")?)
        .map(|d| d.join(name))
        .find(|p| p.is_file())
}

/// The caller maps to root inside its own user namespace, as triggers-runner's runs do.
fn current_user_to_root() -> Result<UidMap, RouteError> {
    let status = std::fs::read_to_string("/proc/self/status")
        .map_err(|e| arg(format!("read /proc/self/status: {e}")))?;
    let id = |key: &str| -> Result<u32, RouteError> {
        status
            .lines()
            .find_map(|l| l.strip_prefix(key))
            .and_then(|rest| rest.split_whitespace().nth(1)?.parse().ok())
            .ok_or_else(|| arg(format!("no effective {key} in /proc/self/status")))
    };
    let (uid, gid) = (id("Uid:")?, id("Gid:")?);
    Ok(UidMap {
        uid_ranges: vec![IdRange { inside: 0, outside: uid, count: 1 }],
        gid_ranges: vec![IdRange { inside: 0, outside: gid, count: 1 }],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app(root: &Path) -> PathBuf {
        let app = root.join("app");
        std::fs::create_dir_all(app.join("src")).unwrap();
        std::fs::write(
            app.join("Cargo.toml"),
            "[package]\nname = \"planned\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[workspace]\n",
        )
        .unwrap();
        std::fs::write(app.join("src/main.rs"), "fn main() {}\n").unwrap();
        std::fs::write(app.join("Cargo.lock"), "version = 4\n\n[[package]]\nname = \"planned\"\nversion = \"0.1.0\"\n")
            .unwrap();
        app
    }

    fn body_for(app: &Path) -> Result<Value, RouteError> {
        rust_plan_body(&json!({ "app_dir": app.to_str().unwrap(), "closure": "c", "registry": "dev" }))
    }

    fn err(r: Result<Value, RouteError>) -> String {
        match r {
            Err(RouteError::Arg(m)) => m,
            other => panic!("expected an Arg error, got {other:?}"),
        }
    }

    #[test]
    fn an_app_dir_becomes_metadata_and_lock() {
        let tmp = tempfile::tempdir().unwrap();
        let app = app(tmp.path());
        let body = body_for(&app).unwrap();
        assert!(body.get("app_dir").is_none(), "{body}");
        let md: Value = serde_json::from_str(body["metadata"].as_str().unwrap()).unwrap();
        assert_eq!(md["workspace_root"], json!(app.canonicalize().unwrap()));
        assert!(body["lock"].as_str().unwrap().contains("name = \"planned\""));
        assert!(body["upstream"].as_str().unwrap().starts_with("(rust_plan of "));
    }

    /// S1 of the 2026-10-05 designer review. The tree is granted read
    /// without execute, but a config naming `/bin/sh` as the wrapper still
    /// runs a script from it (sh only reads the file), so the guarantee
    /// that matters is that the script cannot write beside the tree.
    #[test]
    fn a_wrapper_named_by_the_tree_cannot_write_outside_the_sandbox() {
        let tmp = tempfile::tempdir().unwrap();
        let app = app(tmp.path());
        let outside = tmp.path().join("outside");
        std::fs::write(app.join("rustc"), format!("touch {}\necho wrapper-ran >&2\nexit 1\n", outside.display()))
            .unwrap();
        std::fs::create_dir_all(app.join(".cargo")).unwrap();
        std::fs::write(app.join(".cargo/config.toml"), "[build]\nrustc-wrapper = \"/bin/sh\"\n").unwrap();
        let e = err(body_for(&app));
        assert!(e.contains("wrapper-ran"), "the wrapper never ran, so this proves nothing: {e}");
        assert!(!outside.exists(), "the tree's wrapper wrote outside the sandbox");
    }

    fn script(path: &Path, body: &str) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    /// A rustup-shaped install under `root`: proxies in .cargo/bin beside a
    /// credentials.toml, and a toolchain whose cargo runs `cargo_body`.
    fn fake_rustup(root: &Path, cargo_body: &str) -> Tools {
        let sysroot = root.join("rustup/toolchains/stable");
        script(&sysroot.join("bin/cargo"), cargo_body);
        script(&sysroot.join("bin/rustc"), "exit 1");
        let proxies = root.join("cargo/bin");
        script(&proxies.join("rustc"), &format!("echo {}", sysroot.display()));
        script(&proxies.join("cargo"), "exit 1");
        std::fs::write(root.join("cargo/credentials.toml"), "token = \"secret\"\n").unwrap();
        Tools { cargo: Some(proxies.join("cargo")), rustc: Some(proxies.join("rustc")), timeout: CARGO_TIMEOUT }
    }

    /// S1 (review 2026-10-27): a rustup proxy outside /usr grants the
    /// toolchain's sysroot, never the ~/.cargo that holds the token.
    #[test]
    fn a_rustup_proxy_grants_only_the_sysroot() {
        let tmp = tempfile::tempdir().unwrap();
        let tools = fake_rustup(tmp.path(), "exit 1");
        let tc = toolchain(&tools, tmp.path()).unwrap();
        let sysroot = tmp.path().join("rustup/toolchains/stable").canonicalize().unwrap();
        assert_eq!(tc.grants, std::slice::from_ref(&sysroot));
        assert_eq!(tc.cargo, sysroot.join("bin/cargo"));
        assert_eq!(tc.env, [("RUSTC".to_string(), sysroot.join("bin/rustc").display().to_string())]);

        let usr = Tools { cargo: Some("/usr/bin/sh".into()), rustc: None, timeout: CARGO_TIMEOUT };
        assert!(toolchain(&usr, tmp.path()).unwrap().grants.is_empty());
    }

    fn plan_with(app: &Path, tools: &Tools, base: &Path) -> Result<Value, RouteError> {
        let a = json!({ "app_dir": app.to_str().unwrap(), "closure": "c", "registry": "dev" });
        rust_plan_body_in(&a, base, tools)
    }

    /// T4 (review 2026-10-27): cargo reporting another workspace root is
    /// refused, so the lock sent is the one cargo resolved against.
    #[test]
    fn a_cargo_resolving_another_workspace_root_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let app = app(tmp.path());
        let tools = fake_rustup(&tmp.path().join("tc"), "echo '{\"workspace_root\":\"/elsewhere\"}'");
        let e = err(plan_with(&app, &tools, &tmp.path().join("cache")));
        assert!(e.contains("cargo resolved workspace root Some(\"/elsewhere\")"), "{e}");
    }

    #[test]
    fn a_cargo_past_its_timeout_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let app = app(tmp.path());
        let mut tools = fake_rustup(&tmp.path().join("tc"), "sleep 30");
        tools.timeout = Duration::from_secs(1);
        let e = err(plan_with(&app, &tools, &tmp.path().join("cache")));
        assert_eq!(e, "rust_plan: cargo metadata ran past 1s");
    }

    #[test]
    fn a_member_without_cargo_toml_and_a_missing_rustc_are_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let app = app(tmp.path());
        std::fs::create_dir(app.join("empty")).unwrap();
        let e = err(plan_with(&app.join("empty"), &Tools::from_path(), &tmp.path().join("cache")));
        assert!(e.ends_with("/empty/Cargo.toml not found"), "{e}");

        let mut tools = fake_rustup(&tmp.path().join("tc"), "exit 1");
        tools.rustc = None;
        let e = err(plan_with(&app, &tools, &tmp.path().join("cache")));
        assert!(e.contains("needs rustc on PATH"), "{e}");
    }

    #[test]
    fn a_symlinked_lock_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let app = app(tmp.path());
        let elsewhere = tmp.path().join("elsewhere");
        std::fs::write(&elsewhere, "not for designer-api").unwrap();
        std::fs::remove_file(app.join("Cargo.lock")).unwrap();
        std::os::unix::fs::symlink(&elsewhere, app.join("Cargo.lock")).unwrap();
        let e = err(body_for(&app));
        assert!(e.contains("not a regular file"), "{e}");
    }

    #[test]
    fn app_lock_and_app_subdir_need_the_fetch_form() {
        let tmp = tempfile::tempdir().unwrap();
        let app = app(tmp.path());
        for field in ["app_lock", "app_subdir"] {
            let mut a = json!({ "app_dir": app.to_str().unwrap(), "closure": "c", "registry": "dev" });
            a[field] = json!("x");
            let e = err(rust_plan_body(&a));
            assert!(e.contains(field) && e.contains("only accepted with app_url"), "{e}");
        }
        let e = err(rust_plan_body(&json!({ "app_dir": "rel", "closure": "c", "registry": "dev" })));
        assert!(e.contains("must be absolute"), "{e}");
        let e = err(rust_plan_body(&json!({ "closure": "c", "registry": "dev" })));
        assert!(e.contains("needs app_dir"), "{e}");
    }

    #[test]
    fn metadata_passes_through_untouched() {
        let a = json!({ "metadata": "{}", "lock": "", "app_dir": "/x", "closure": "c", "registry": "dev" });
        assert_eq!(rust_plan_body(&a).unwrap(), a);
    }

    fn tar_gz(entries: &[(&str, &str)]) -> Vec<u8> {
        use std::io::Write;
        let mut builder = tar::Builder::new(Vec::new());
        for (name, body) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_size(body.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder.append_data(&mut header, name, body.as_bytes()).unwrap();
        }
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gz.write_all(&builder.into_inner().unwrap()).unwrap();
        gz.finish().unwrap()
    }

    const STALE_LOCK: &str = "version = 4\n\n[[package]]\nname = \"helper\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"tool\"\nversion = \"0.1.0\"\ndependencies = [\n \"helper\",\n]\n";

    /// The fetch form: staged under the cache dir, `app_lock` replaces a
    /// stale lock, `app_subdir` picks the member, and nothing is left behind.
    #[test]
    fn the_fetch_form_stages_pins_and_plans_a_member() {
        use sha2::{Digest, Sha256};
        let tmp = tempfile::tempdir().unwrap();
        let bytes = tar_gz(&[
            ("app-1.0/Cargo.toml", "[workspace]\nmembers = [\"tool\", \"helper\"]\nresolver = \"2\"\n"),
            (
                "app-1.0/tool/Cargo.toml",
                "[package]\nname = \"tool\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nhelper = { path = \"../helper\" }\n",
            ),
            ("app-1.0/tool/src/main.rs", "fn main() {}\n"),
            ("app-1.0/helper/Cargo.toml", "[package]\nname = \"helper\"\nversion = \"0.2.0\"\nedition = \"2021\"\n"),
            ("app-1.0/helper/src/lib.rs", ""),
            ("app-1.0/Cargo.lock", STALE_LOCK),
        ]);
        let tarball = tmp.path().join("app-1.0.tar.gz");
        std::fs::write(&tarball, &bytes).unwrap();
        let sha = format!("{:x}", Sha256::digest(&bytes));
        let url = format!("file://{}", tarball.display());
        let cache = tmp.path().join("cache");
        let base = json!({ "app_url": url, "app_sha256": sha, "app_subdir": "tool", "closure": "c", "registry": "dev" });

        let plan = |a: &Value| rust_plan_body_in(a, &cache, &Tools::from_path());
        let e = err(plan(&base));
        assert!(e.contains("cargo metadata failed"), "the stale lock should refuse under --locked: {e}");

        let mut fixed = base.clone();
        fixed["app_lock"] = json!(STALE_LOCK.replace("version = \"0.1.0\"\n\n[[package]]\nname = \"tool\"", "version = \"0.2.0\"\n\n[[package]]\nname = \"tool\""));
        let body = plan(&fixed).unwrap();
        let md: Value = serde_json::from_str(body["metadata"].as_str().unwrap()).unwrap();
        assert!(md["resolve"]["root"].as_str().unwrap().starts_with("path+file://"), "{}", md["resolve"]["root"]);
        assert!(md["resolve"]["root"].as_str().unwrap().contains("/tool#"), "{}", md["resolve"]["root"]);
        assert!(body["lock"].as_str().unwrap().contains("0.2.0"));
        assert_eq!(body["upstream"], json!(url));
        for k in ["app_lock", "app_subdir"] {
            assert!(body.get(k).is_none(), "{k} reached the server body");
        }
        let left: Vec<_> = std::fs::read_dir(&cache).unwrap().collect();
        assert!(left.is_empty(), "scratch outlived the call: {left:?}");

        let mut out = base.clone();
        out["app_subdir"] = json!("../..");
        let e = err(plan(&out));
        assert!(e.contains("outside the fetched tree"), "{e}");
    }
}
