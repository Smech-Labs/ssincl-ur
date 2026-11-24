// SPDX-License-Identifier: GPL-3.0-or-later
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    env, fs::{self, File, OpenOptions, TryLockError}, io::{self, Write},
    path::{Path, PathBuf}, process::{Command, ExitCode}, time::{SystemTime, UNIX_EPOCH},
};

const DAY: u64 = 86_400;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    interval_days: u64,
    state_dir: PathBuf,
    candidate_base: PathBuf,
    package_import: Vec<String>,
    stage0_command: Vec<String>,
}

#[derive(Serialize, Deserialize, PartialEq)]
struct Candidate {
    base: PathBuf,
    dag_sha256: String,
    lock_sha256: String,
}

impl Candidate {
    fn read(base: &Path) -> Result<Self> {
        let base = base.canonicalize().context("resolve toolchain candidate directory")?;
        let hash = |name| -> Result<String> {
            let path = base.join(name);
            let bytes = fs::read(&path).with_context(|| format!("read {}", path.display()))?;
            Ok(format!("{:x}", Sha256::digest(bytes)))
        };
        Ok(Self { dag_sha256: hash("dag.toml")?, lock_sha256: hash("stage0.lock")?, base })
    }
}

impl Candidate {
    fn same_inputs(&self, other: &Self) -> bool {
        self.dag_sha256 == other.dag_sha256 && self.lock_sha256 == other.lock_sha256
    }
}

#[derive(Default, Serialize, Deserialize)]
struct State {
    window: Option<Window>,
    last_validated: Option<Candidate>,
}

#[derive(Serialize, Deserialize)]
struct Window {
    started_at: u64,
    package_done: bool,
    toolchain_done: bool,
    candidate: Option<Candidate>,
}

impl Window {
    fn complete(&self) -> bool {
        self.package_done && self.toolchain_done
    }
}

fn read_state(path: &Path) -> Result<Option<State>> {
    match File::open(path) {
        Ok(file) => Ok(Some(serde_json::from_reader(file).with_context(|| format!("parse {}", path.display()))?)),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err).with_context(|| format!("open {}", path.display())),
    }
}

fn save_state(dir: &Path, path: &Path, state: &State) -> Result<()> {
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    serde_json::to_writer(&mut tmp, state)?;
    writeln!(tmp)?;
    tmp.as_file().sync_all()?;
    tmp.persist(path).with_context(|| format!("replace {}", path.display()))?;
    File::open(dir)?.sync_all()?;
    Ok(())
}

fn run(argv: &[String], rest: &[&std::ffi::OsStr], cwd: &Path, label: &str) -> Result<()> {
    let status = Command::new(&argv[0]).args(&argv[1..]).args(rest).current_dir(cwd)
        .status().with_context(|| format!("start {label}"))?;
    ensure!(status.success(), "{label} exited with {status}");
    Ok(())
}

fn run_candidate(cfg: &Config, cwd: &Path, candidate: &Candidate) -> Result<()> {
    // This is a local candidate repo, never a live channel or a release signer.
    for name in ["repo", "work", "sources", "keys", "gate"] {
        let path = candidate.base.join(name);
        match fs::symlink_metadata(&path) {
            Ok(meta) => ensure!(!meta.file_type().is_symlink(), "candidate path is a symlink: {}", path.display()),
            Err(err) if err.kind() == io::ErrorKind::NotFound => (),
            Err(err) => return Err(err.into()),
        }
    }
    use std::ffi::OsStr;
    let stage = |op: &str, flags: &[&str]| {
        let mut args = vec![OsStr::new("--base"), candidate.base.as_os_str(), OsStr::new(op)];
        args.extend(flags.iter().map(OsStr::new));
        run(&cfg.stage0_command, &args, cwd, op)
    };
    if !candidate.base.join("keys/boot0.secret").is_file() {
        stage("keygen", &[])?;
    }
    stage("fetch", &[])?; // Never --pin: the candidate must already be pinned.
    stage("build", &[])?;
    stage("gate", &["--selftest"])?;
    ensure!(Candidate::read(&candidate.base)? == *candidate, "candidate inputs changed during the build");
    Ok(())
}

fn evaluate_toolchain(cfg: &Config, cwd: &Path, state: &mut State, path: &Path) -> Result<()> {
    let window = state.window.as_mut().context("missing intake window")?;
    if window.toolchain_done {
        return Ok(());
    }
    if window.candidate.is_none() {
        let candidate = Candidate::read(&cfg.candidate_base)?;
        if let Some(validated) = &state.last_validated {
            if validated.same_inputs(&candidate) {
                println!("toolchain unchanged; reusing the last validated build");
                window.toolchain_done = true;
                return save_state(&cfg.state_dir, path, state);
            }
            ensure!(validated.base != candidate.base, "toolchain inputs changed in place; select a new candidate directory");
        }
        window.candidate = Some(candidate);
        save_state(&cfg.state_dir, path, state)?;
    }

    // Persist the selected generation before starting it. If the approved
    // pointer moves while this window is open, retries use the original one.
    let window = state.window.as_mut().context("missing intake window")?;
    let candidate = window.candidate.as_ref().context("missing selected candidate")?;
    ensure!(Candidate::read(&candidate.base)? == *candidate, "selected toolchain inputs changed in place");
    println!("toolchain change needed; validating {}", candidate.base.display());
    run_candidate(cfg, cwd, candidate)?;
    println!("local toolchain gate passed; nothing published");
    state.last_validated = window.candidate.take();
    window.toolchain_done = true;
    save_state(&cfg.state_dir, path, state)
}

fn tick(cfg: &Config, cwd: &Path, at: Option<u64>) -> Result<bool> {
    let now = match at {
        Some(now) => now,
        None => SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
    };
    let period = cfg.interval_days * DAY;
    fs::create_dir_all(&cfg.state_dir)?;
    let lock = OpenOptions::new().create(true).truncate(false).read(true).write(true)
        .open(cfg.state_dir.join("cycle.lock"))?;
    match lock.try_lock() {
        Ok(()) => (),
        Err(TryLockError::WouldBlock) => { println!("cycle already running"); return Ok(true); }
        Err(TryLockError::Error(err)) => return Err(err.into()),
    }

    let path = cfg.state_dir.join("cycle.json");
    let mut state = read_state(&path)?.unwrap_or_default();
    let boundary = match &state.window {
        Some(w) => {
            let elapsed = now.saturating_sub(w.started_at);
            if elapsed >= period {
                // Coalesce missed windows; do not drift to the time the worker woke.
                Some(w.started_at + (elapsed / period) * period)
            } else if w.complete() {
                return Ok(true);
            } else {
                None
            }
        }
        None => Some(now),
    };
    if let Some(started_at) = boundary {
        state.window = Some(Window {
            started_at,
            package_done: false,
            toolchain_done: false,
            candidate: None,
        });
        save_state(&cfg.state_dir, &path, &state)?;
        println!("intake window {started_at} opened");
    }

    let packages = (|| -> Result<()> {
        let window = state.window.as_mut().context("missing intake window")?;
        if !window.package_done {
            run(&cfg.package_import, &[], cwd, "package import")?;
            window.package_done = true;
            save_state(&cfg.state_dir, &path, &state)?;
        }
        Ok(())
    })();
    let toolchain = evaluate_toolchain(cfg, cwd, &mut state, &path);
    let mut ok = true;
    for (label, result) in [("packages", packages), ("toolchain", toolchain)] {
        if let Err(err) = result {
            eprintln!("{label}: {err:#}");
            ok = false;
        }
    }
    Ok(ok)
}

fn parse() -> Result<(Config, PathBuf, Option<u64>)> {
    let mut args = env::args_os().skip(1);
    let path = PathBuf::from(args.next().context("usage: ssincl-cycle CONFIG.toml")?).canonicalize()?;
    let at = match args.next() {
        None => None,
        Some(flag) if flag == "--now" => Some(args.next().context("--now needs epoch seconds")?.to_str().context("invalid time")?.parse()?),
        Some(_) => bail!("usage: ssincl-cycle CONFIG.toml"),
    };
    ensure!(args.next().is_none(), "unexpected argument");
    let cwd = path.parent().context("config has no parent")?.to_owned();
    let mut config: Config = toml::from_str(&fs::read_to_string(&path)?).context("parse config")?;
    ensure!((1..=30).contains(&config.interval_days), "interval_days must be 1 through 30");
    for argv in [&config.package_import, &config.stage0_command] {
        ensure!(!argv.is_empty() && Path::new(&argv[0]).is_absolute() && argv.iter().all(|arg| !arg.contains('\0')), "command arrays need an absolute executable and valid arguments");
    }
    for path in [&mut config.state_dir, &mut config.candidate_base] {
        ensure!(!path.as_os_str().is_empty(), "state and candidate paths must not be empty");
        *path = cwd.join(&path);
    }
    Ok((config, cwd, at))
}

fn main() -> ExitCode {
    let (cfg, cwd, at) = match parse() {
        Ok(parsed) => parsed,
        Err(err) => { eprintln!("{err:#}"); return ExitCode::from(2); }
    };
    match tick(&cfg, &cwd, at) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(err) => { eprintln!("cycle: {err:#}"); ExitCode::FAILURE }
    }
}
