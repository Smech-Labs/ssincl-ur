//! The model call behind `license-opinion` and `cve-identity-opinion`:
//! a system prompt, a JSON schema and a prompt in, the answering model
//! and its JSON object out. Tool-less by construction where the backend
//! allows it, and by the operator's choice of command where it does
//! not. See `docs/components/opinion-llm.md`.

#![forbid(unsafe_code)]

use std::io::{Read as _, Write as _};
use std::os::unix::fs::DirBuilderExt as _;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    /// Any command reading the prompt on stdin and printing the answer.
    Exec,
    /// The Claude Code CLI, with its schema enforcement and envelope.
    Claude,
}

impl Backend {
    fn parse(s: &str) -> Result<Self, String> {
        match s {
            "exec" => Ok(Self::Exec),
            "claude" => Ok(Self::Claude),
            other => Err(format!("unknown llm backend {other:?}: exec or claude")),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Llm {
    pub backend: Backend,
    /// Split on whitespace; `{model}` is replaced by the model, and is an
    /// error with no model. None is `claude` for the claude backend and an
    /// error for exec.
    pub cmd: Option<String>,
    pub model: Option<String>,
    pub timeout: Duration,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Reply {
    /// Who answered, for the opinion's provenance.
    pub model: String,
    /// The JSON object the schema describes.
    pub output: Value,
    pub cost_usd: Option<f64>,
}

impl Llm {
    /// The defaults with `UR_LLM`, `UR_LLM_CMD` and `UR_LLM_MODEL` applied.
    pub fn from_env(timeout: Duration) -> Result<Self, String> {
        Self::from_lookup(timeout, |k| std::env::var(k).ok())
    }

    fn from_lookup(timeout: Duration, var: impl Fn(&str) -> Option<String>) -> Result<Self, String> {
        let var = |k: &str| var(k).filter(|v| !v.is_empty());
        Ok(Self {
            backend: var("UR_LLM").map(|b| Backend::parse(&b)).transpose()?.unwrap_or(Backend::Claude),
            cmd: var("UR_LLM_CMD"),
            model: var("UR_LLM_MODEL"),
            timeout,
        })
    }

    /// Consume `--llm`, `--llm-cmd` or `--model`; false when `flag` is
    /// none of them and `value` was not called.
    pub fn take_flag(
        &mut self,
        flag: &str,
        value: impl FnOnce() -> Result<String, String>,
    ) -> Result<bool, String> {
        match flag {
            "--llm" => self.backend = Backend::parse(&value()?)?,
            "--llm-cmd" => self.cmd = Some(value()?),
            "--model" => self.model = Some(value()?),
            _ => return Ok(false),
        }
        Ok(true)
    }

    /// Whether a run could start: a command to run and, where it names
    /// `{model}`, a model. For a caller to refuse bad flags up front.
    pub fn check(&self) -> Result<(), String> {
        self.argv().map(|_| ())
    }

    fn argv(&self) -> Result<Vec<String>, String> {
        let cmd = match (&self.cmd, self.backend) {
            (Some(c), _) => c.as_str(),
            (None, Backend::Claude) => "claude",
            (None, Backend::Exec) => return Err("--llm exec needs --llm-cmd (or UR_LLM_CMD)".into()),
        };
        let model = match self.model.as_deref() {
            Some(m) => m,
            None if cmd.contains("{model}") => return Err("--llm-cmd names {model}: set --model (or UR_LLM_MODEL)".into()),
            None => "",
        };
        let argv: Vec<String> = cmd.split_whitespace().map(|a| a.replace("{model}", model)).collect();
        if argv.is_empty() {
            return Err("--llm-cmd is empty".into());
        }
        Ok(argv)
    }

    /// Ask once. The prompt goes in on stdin (claude takes the system
    /// prompt and schema on its argv), the run starts in an empty
    /// directory, and one still going after the timeout is killed, so a
    /// hung login or network stall cannot wedge the timer driving this.
    pub fn ask(&self, system: &str, schema: &str, prompt: &str) -> Result<Reply, String> {
        let mut argv = self.argv()?;
        let stdin = match self.backend {
            Backend::Claude => {
                argv.extend(
                    ["-p", "--output-format", "json", "--tools", "", "--no-session-persistence"]
                        .map(String::from),
                );
                argv.extend(["--strict-mcp-config", "--system-prompt", system, "--json-schema", schema].map(String::from));
                if let Some(m) = &self.model {
                    argv.extend(["--model".to_string(), m.clone()]);
                }
                prompt.to_string()
            }
            Backend::Exec => exec_prompt(system, schema, prompt),
        };
        let stdout = run(&argv, &stdin, self.timeout)?;
        match self.backend {
            Backend::Claude => {
                let envelope: Value =
                    serde_json::from_slice(&stdout).map_err(|e| format!("reply is not JSON: {e}"))?;
                claude_reply(&envelope, self.model.as_deref())
            }
            Backend::Exec => {
                let text = String::from_utf8_lossy(&stdout);
                let output = extract_json(&text).ok_or("reply carries no JSON object")?;
                // Only the program's name: the arguments may carry a key or URL.
                let model = self.model.clone().unwrap_or_else(|| {
                    std::path::Path::new(&argv[0]).file_name().map_or_else(|| argv[0].clone(), |n| n.to_string_lossy().into_owned())
                });
                Ok(Reply { model, output, cost_usd: None })
            }
        }
    }
}

/// Everything an exec command gets, since it has no flag for a system
/// prompt or a schema.
fn exec_prompt(system: &str, schema: &str, prompt: &str) -> String {
    format!(
        "{system}\n\nReply with exactly one JSON object and nothing else: no prose, \
         no explanation. It must validate against this JSON schema:\n{schema}\n\n{prompt}"
    )
}

/// The answer in a plain-text reply: all of it, else the last fenced
/// json block, else the first `{` to the last `}`.
fn extract_json(text: &str) -> Option<Value> {
    let object = |s: &str| serde_json::from_str::<Value>(s.trim()).ok().filter(Value::is_object);
    if let Some(v) = object(text) {
        return Some(v);
    }
    let fenced = text.rsplit("```json").next().filter(|_| text.contains("```json"));
    if let Some(v) = fenced.and_then(|rest| rest.split("```").next()).and_then(object) {
        return Some(v);
    }
    object(text.get(text.find('{')?..=text.rfind('}')?)?)
}

/// Read `claude -p --output-format json`: the model that wrote most of
/// the output (a helper model can sit beside the one that answered),
/// and the schema-checked `structured_output`.
fn claude_reply(envelope: &Value, asked: Option<&str>) -> Result<Reply, String> {
    if envelope["is_error"].as_bool() == Some(true) {
        return Err(format!("claude reported an error: {}", envelope["result"]));
    }
    let model = envelope["modelUsage"]
        .as_object()
        .and_then(|m| {
            m.iter()
                .fold(None, |best: Option<(&String, f64)>, (name, usage)| {
                    let out = usage["outputTokens"].as_f64().unwrap_or(0.0);
                    match best {
                        Some((_, b)) if b >= out => best,
                        _ => Some((name, out)),
                    }
                })
                .map(|(name, _)| name.clone())
        })
        .or_else(|| asked.map(String::from))
        .unwrap_or_else(|| "claude".to_string());
    let output = envelope["structured_output"].clone();
    if !output.is_object() {
        return Err("reply carries no structured_output".into());
    }
    Ok(Reply { model, output, cost_usd: envelope["total_cost_usd"].as_f64() })
}

/// A fresh private directory, removed on drop. A CLAUDE.md or .claude/
/// planted in a shared /tmp would load into the run, from the run's own
/// directory or any parent, so the per-user runtime dir is preferred.
struct RunDir(PathBuf);

impl RunDir {
    fn new() -> Result<Self, String> {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.subsec_nanos()).unwrap_or(0);
        let base = std::env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .unwrap_or_else(std::env::temp_dir);
        for _ in 0..16 {
            let seq = SEQ.fetch_add(1, Ordering::Relaxed);
            let p = base.join(format!("opinion-llm.{}.{nanos}.{seq}", std::process::id()));
            match std::fs::DirBuilder::new().mode(0o700).create(&p) {
                Ok(()) => return Ok(Self(p)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(format!("create {}: {e}", p.display())),
            }
        }
        Err("no free run directory name".into())
    }
}

impl Drop for RunDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn run(argv: &[String], stdin: &str, timeout: Duration) -> Result<Vec<u8>, String> {
    let name = &argv[0];
    let dir = RunDir::new()?;
    let mut child = Command::new(name)
        .args(&argv[1..])
        .current_dir(&dir.0)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn {name}: {e}"))?;
    let stdout = drain(child.stdout.take().ok_or("no stdout")?);
    let stderr = drain(child.stderr.take().ok_or("no stderr")?);
    let deadline = Instant::now() + timeout;
    // Written from a thread so a child that never reads cannot hold the
    // deadline off; killing it closes the pipe and fails the write.
    let mut pipe = child.stdin.take().ok_or("no stdin")?;
    let bytes = stdin.as_bytes().to_vec();
    let writer = background(move || pipe.write_all(&bytes));

    let timed_out = || format!("{name} timed out after {}s", timeout.as_secs());
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(timed_out());
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(50)),
            Err(e) => return Err(format!("wait: {e}")),
        }
    };
    // A grandchild can keep the pipes open after the child exits.
    let (stdout, over) = by(deadline, stdout).ok_or_else(timed_out)?;
    let (stderr, _) = by(deadline, stderr).ok_or_else(timed_out)?;
    let written = by(deadline, writer).ok_or_else(timed_out)?;
    if !status.success() {
        let stderr: String = String::from_utf8_lossy(&stderr).trim().chars().take(STDERR_SHOWN).collect();
        return Err(format!("{name} exited {status}: {stderr}"));
    }
    written.map_err(|e| format!("write prompt: {e}"))?;
    if over {
        return Err(format!("{name} printed more than {} MiB", OUTPUT_CAP >> 20));
    }
    Ok(stdout)
}

const OUTPUT_CAP: u64 = 16 << 20;
const STDERR_SHOWN: usize = 4096;

/// Up to OUTPUT_CAP bytes, and whether there was more. The rest is read
/// and dropped so the child never blocks on a full pipe.
fn drain<R: std::io::Read + Send + 'static>(mut pipe: R) -> Receiver<(Vec<u8>, bool)> {
    background(move || {
        let mut buf = Vec::new();
        let _ = (&mut pipe).take(OUTPUT_CAP).read_to_end(&mut buf);
        let over = std::io::copy(&mut pipe, &mut std::io::sink()).is_ok_and(|n| n > 0);
        (buf, over)
    })
}

fn background<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Receiver<T> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(f());
    });
    rx
}

fn by<T>(deadline: Instant, rx: Receiver<T>) -> Option<T> {
    rx.recv_timeout(deadline.saturating_duration_since(Instant::now())).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn llm(backend: Backend, cmd: Option<&str>, model: Option<&str>) -> Llm {
        Llm { backend, cmd: cmd.map(String::from), model: model.map(String::from), timeout: Duration::from_secs(30) }
    }

    #[test]
    fn the_environment_sets_the_defaults_and_flags_override_it() {
        let env = |k: &str| match k {
            "UR_LLM" => Some("exec".to_string()),
            "UR_LLM_CMD" => Some("ollama run {model}".to_string()),
            _ => None,
        };
        let mut l = Llm::from_lookup(Duration::from_secs(5), env).unwrap();
        assert_eq!((l.backend, l.cmd.as_deref(), l.model.as_deref()), (Backend::Exec, Some("ollama run {model}"), None));
        assert!(l.take_flag("--model", || Ok("qwen3".into())).unwrap());
        assert_eq!(l.argv().unwrap(), ["ollama", "run", "qwen3"]);
        assert!(!l.take_flag("--batch", || panic!("not ours")).unwrap());
        assert!(l.take_flag("--llm", || Ok("gpt".into())).is_err());

        let none = Llm::from_lookup(Duration::from_secs(5), |_| None).unwrap();
        assert_eq!((none.backend, none.argv().unwrap()), (Backend::Claude, vec!["claude".to_string()]));
        let empty = Llm::from_lookup(Duration::from_secs(5), |_| Some(String::new())).unwrap();
        assert_eq!(empty, none, "an empty variable is an unset one");
        assert!(llm(Backend::Exec, None, None).argv().unwrap_err().contains("--llm-cmd"));
        assert!(llm(Backend::Exec, Some("  "), None).argv().is_err());
    }

    #[test]
    fn a_model_placeholder_with_no_model_is_an_error() {
        for cmd in ["ollama run {model}", "tool --model={model}"] {
            assert!(llm(Backend::Exec, Some(cmd), None).argv().unwrap_err().contains("--model"), "{cmd}");
        }
    }

    #[test]
    fn a_plain_text_reply_yields_its_json_object() {
        let obj = json!({ "opinions": [] });
        assert_eq!(extract_json(" {\"opinions\": []}\n"), Some(obj.clone()));
        let fenced = "Sure.\n```json\n{\"a\": 1}\n```\nthen\n```json\n{\"opinions\": []}\n```\nDone.";
        assert_eq!(extract_json(fenced), Some(obj.clone()));
        assert_eq!(extract_json("Here you go: {\"opinions\": []} -- hope it helps"), Some(obj));
        assert_eq!(extract_json("[1, 2]"), None);
        assert_eq!(extract_json("no json here"), None);
        assert_eq!(extract_json("} backwards {"), None);
    }

    #[test]
    fn adversarial_replies_yield_none_or_an_object_and_never_panic() {
        assert_eq!(extract_json("{a} and {b}"), None);
        assert_eq!(extract_json("```json\n{\"a\": 1}"), Some(json!({ "a": 1 })));
        assert_eq!(extract_json("```json\n```"), None);
        assert_eq!(extract_json("say {not json} then {\"a\": {\"b\": 1}}"), None);
        assert_eq!(extract_json("\u{e9}{\"a\": \"\u{fffd}\"}\u{e9}"), Some(json!({ "a": "\u{fffd}" })));
        assert_eq!(extract_json(&String::from_utf8_lossy(b"\xff{\"a\": 1}\xfe")), Some(json!({ "a": 1 })));
        assert_eq!(extract_json("{"), None);
        assert_eq!(extract_json(""), None);
        for envelope in [json!([1]), json!("x"), json!(null), json!({ "modelUsage": [1], "structured_output": 3 })] {
            assert!(claude_reply(&envelope, None).is_err(), "{envelope}");
        }
        let odd = json!({ "modelUsage": { "m": "x", "n": { "outputTokens": "9" } }, "structured_output": {} });
        assert!(claude_reply(&odd, None).is_ok());
    }

    #[test]
    fn a_claude_envelope_credits_the_model_that_wrote_most_of_the_output() {
        let env = |usage: Value| json!({ "is_error": false, "modelUsage": usage, "structured_output": { "x": 1 } });
        let two = env(json!({ "claude-haiku-4": { "outputTokens": 40 }, "claude-opus-5-5": { "outputTokens": 900 } }));
        assert_eq!(claude_reply(&two, None).unwrap().model, "claude-opus-5-5");
        let helper_last = env(json!({ "claude-a": { "outputTokens": 900 }, "claude-b": { "outputTokens": 40 } }));
        assert_eq!(claude_reply(&helper_last, None).unwrap().model, "claude-a");
        assert_eq!(claude_reply(&env(json!({})), Some("sonnet")).unwrap().model, "sonnet");
        assert_eq!(claude_reply(&env(json!({})), None).unwrap().model, "claude");
        let r = claude_reply(&json!({ "structured_output": { "x": 1 }, "total_cost_usd": 0.25 }), None).unwrap();
        assert_eq!((r.output, r.cost_usd), (json!({ "x": 1 }), Some(0.25)));
        assert!(claude_reply(&json!({ "is_error": true, "result": "x" }), None).is_err());
        assert!(claude_reply(&json!({ "is_error": false }), None).is_err());
    }
}
