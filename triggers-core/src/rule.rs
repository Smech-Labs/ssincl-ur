//! Trigger rule data types.
//!
//! The shape mirrors the spec in `docs/components/triggers-core.md`. Rules
//! are pure data; nothing here knows how to execute them. The runner crate
//! takes a `TriggerRule` and dispatches it inside a sandbox.

use std::path::Path;
use std::time::Duration;

use crate::glob;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TriggerRule {
    pub name: String,
    pub watch: Vec<PathPattern>,
    pub command: Command,
    pub timeout: Duration,
    pub sandbox: SandboxSpec,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathPattern {
    pattern: String,
}

impl PathPattern {
    pub fn new(pattern: impl Into<String>) -> PathPattern {
        PathPattern {
            pattern: pattern.into(),
        }
    }

    pub fn as_str(&self) -> &str {
        &self.pattern
    }

    pub fn matches(&self, path: &Path) -> bool {
        match path.to_str() {
            Some(s) => glob::matches(&self.pattern, s),
            None => false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Command {
    pub program: String,
    pub args: Vec<String>,
}

impl Command {
    pub fn new(program: impl Into<String>, args: Vec<String>) -> Command {
        Command {
            program: program.into(),
            args,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SandboxSpec {
    pub read_paths: Vec<String>,
    pub write_paths: Vec<String>,
}

impl TriggerRule {
    pub fn matches_path(&self, path: &Path) -> bool {
        self.watch.iter().any(|p| p.matches(path))
    }
}
