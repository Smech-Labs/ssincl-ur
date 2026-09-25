//! Designer handoff: seed release-bumped rebuilds via designer-mcp.
//!
//! Each call spawns the configured designer-mcp server, speaks MCP over its
//! stdio (`mcp_stdio::SpawnedClient`), and exits -- stateless across calls,
//! mirroring upstream-watcher's handoff. The server clones the canonical
//! recipe synchronously during the `redo` call.
//!
//! Note: a seeded rebuild does not carry an `abi-rebuild-of` tag; the release
//! bump is what forces the rebuild, and the provenance linkage the promote
//! gate keys on is only set by designer's in-process cascade. It does carry
//! its attribution (origin=abi plus the capability vector), so the promotion
//! proposal names the ABI move that caused it instead of claiming to be a
//! hand-written operator recipe.

use std::process::Command;

use serde_json::{Value, json};

/// A designer-mcp connection recipe: the argv to spawn (e.g.
/// `["designer-mcp", "serve", "/data/designer"]`).
#[derive(Debug, Clone)]
pub struct Designer {
    command: Vec<String>,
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
        Ok(Self { command })
    }

    fn call(&self, tool: &str, args: Value) -> Result<Value, String> {
        let mut cmd = Command::new(&self.command[0]);
        cmd.args(&self.command[1..]);
        let mut server = mcp_stdio::SpawnedClient::spawn(&mut cmd)
            .map_err(|e| format!("spawn {:?}: {e}", self.command[0]))?;
        let client = server.client();
        client
            .initialize("bump-watcher", version_stamp::VERSION)
            .map_err(|e| format!("initialize: {e}"))?;
        client
            .tool_call(tool, args)
            .map_err(|e| format!("{tool}: {e}"))
    }

    /// Idempotently ensure the target closure exists and is active. Treats
    /// an "already exists" refusal as success, so it is safe to call every
    /// reconcile.
    pub fn ensure_closure(
        &self,
        closure: &str,
        registry: Option<&str>,
        note: &str,
    ) -> Result<(), String> {
        let mut args = json!({ "name": closure, "paused": false, "note": note });
        if let Some(r) = registry {
            args["registry"] = json!(r);
        }
        match self.call("closure_create", args) {
            Ok(_) => Ok(()),
            Err(e) if e.contains("already exists") => Ok(()),
            Err(e) => Err(e),
        }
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
