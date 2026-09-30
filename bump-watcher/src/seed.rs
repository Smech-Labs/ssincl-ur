//! Designer handoff: seed release-bumped rebuilds via designer-mcp.
//!
//! Each call spawns the configured designer-mcp server, speaks MCP over its
//! stdio (`mcp_stdio::Client`) under a deadline, and exits -- stateless across calls,
//! mirroring upstream-watcher's handoff. The server clones the canonical
//! recipe synchronously during the `redo` call.
//!
//! Note: a seeded rebuild does not carry an `abi-rebuild-of` tag; the release
//! bump is what forces the rebuild, and the provenance linkage the promote
//! gate keys on is only set by designer's in-process cascade. It does carry
//! its attribution (origin=abi plus the capability vector), so the promotion
//! proposal names the ABI move that caused it instead of claiming to be a
//! hand-written operator recipe.

use std::io::BufReader;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{RecvTimeoutError, channel};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};

/// A hung designer-mcp must not stall the watch loop; well above any real
/// call, since a redo killed after it filed is re-filed next pass.
const CALL_DEADLINE: Duration = Duration::from_secs(600);

/// A designer-mcp connection recipe: the argv to spawn (e.g.
/// `["designer-mcp", "serve", "/data/designer"]`).
#[derive(Debug, Clone)]
pub struct Designer {
    command: Vec<String>,
    deadline: Duration,
}

/// What `redo` filed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedoReceipt {
    pub target_id: String,
    pub release_bumped_to: Option<u32>,
    pub reopened: bool,
}

impl Designer {
    pub fn new(command: Vec<String>) -> Result<Self, String> {
        if command.is_empty() {
            return Err("designer-mcp command is empty".to_string());
        }
        Ok(Self { command, deadline: CALL_DEADLINE })
    }

    /// Kill a call's server, and fail the call, once it has run this long.
    pub fn with_deadline(mut self, deadline: Duration) -> Self {
        self.deadline = deadline;
        self
    }

    fn call(&self, tool: &str, args: Value) -> Result<Value, String> {
        let mut child = Command::new(&self.command[0])
            .args(&self.command[1..])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .map_err(|e| format!("spawn {:?}: {e}", self.command[0]))?;
        let (Some(stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("spawn {:?}: no stdio pipes", self.command[0]));
        };
        let child = Arc::new(Mutex::new(child));
        let (done, finished) = channel::<()>();
        let watchdog = {
            let child = Arc::clone(&child);
            let deadline = self.deadline;
            std::thread::spawn(move || {
                let expired = finished.recv_timeout(deadline) == Err(RecvTimeoutError::Timeout);
                if expired {
                    let _ = lock(&child).kill();
                }
                expired
            })
        };
        let result = {
            let mut client = mcp_stdio::Client::new(BufReader::new(stdout), stdin);
            client
                .initialize("bump-watcher", version_stamp::VERSION)
                .map_err(|e| format!("initialize: {e}"))
                .and_then(|_| client.tool_call(tool, args).map_err(|e| format!("{tool}: {e}")))
        };
        // The client is dropped: the server sees stdin EOF and exits.
        while matches!(lock(&child).try_wait(), Ok(None)) {
            std::thread::sleep(Duration::from_millis(10));
        }
        let _ = done.send(());
        let expired = watchdog.join().unwrap_or(false);
        match result {
            Err(e) if expired => Err(format!(
                "{tool}: designer-mcp timed out after {}s ({e})",
                self.deadline.as_secs_f32()
            )),
            other => other,
        }
    }

    /// Idempotently ensure the target closure exists. An existing closure is
    /// success, but one that is not active (an operator paused it) yields a
    /// note, since seeds filed into it will not build.
    pub fn ensure_closure(
        &self,
        closure: &str,
        registry: Option<&str>,
        note: &str,
    ) -> Result<Option<String>, String> {
        let mut args = json!({ "name": closure, "paused": false, "note": note });
        if let Some(r) = registry {
            args["registry"] = json!(r);
        }
        match self.call("closure_create", args) {
            Ok(_) => Ok(None),
            Err(e) if e.contains("already exists") => Ok(self.inactive_note(closure)),
            Err(e) => Err(e),
        }
    }

    fn inactive_note(&self, closure: &str) -> Option<String> {
        let v = self.call("closure_status", json!({ "name": closure })).ok()?;
        let state = v.get("state").and_then(Value::as_str)?;
        (state != "active").then(|| {
            format!("closure {closure} is {state}: rebuilds seeded into it will not build until it is resumed")
        })
    }

    /// The designer state of a seeded target (`blocked`, `promoted`, ...).
    pub fn target_state(&self, target_id: &str) -> Result<String, String> {
        let v = self.call("target_inspect", json!({ "id": target_id }))?;
        v.get("state")
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| format!("target_inspect {target_id}: no state in reply"))
    }

    /// Release-bump rebuild of `recipe` (cloned from `registry`) into
    /// `closure`. The closure must already exist (see [`Self::ensure_closure`]).
    /// `cause` is the ABI vector that stranded this consumer -- it reaches the
    /// designer's promotion rationale verbatim, so a reviewer sees which
    /// capability moved under the package they are approving.
    pub fn redo(
        &self,
        recipe: &str,
        registry: &str,
        closure: &str,
        cause: &str,
    ) -> Result<RedoReceipt, String> {
        let v = self.call(
            "redo",
            json!({
                "name": recipe,
                "registry": registry,
                "closure": closure,
                "origin": "abi",
                "cause": cause,
            }),
        )?;
        Ok(RedoReceipt {
            target_id: v
                .get("target_id")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
            release_bumped_to: v
                .get("release_bumped_to")
                .and_then(Value::as_u64)
                .and_then(|r| u32::try_from(r).ok()),
            reopened: v.get("reopened").and_then(Value::as_bool).unwrap_or(false),
        })
    }
}

fn lock(child: &Mutex<Child>) -> std::sync::MutexGuard<'_, Child> {
    child.lock().unwrap_or_else(|e| e.into_inner())
}
