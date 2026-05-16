use serde::{Deserialize, Serialize};

use crate::types::{ArtifactRef, JobState};

/// Which standard stream a captured log line came from.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogStream {
    Stdout,
    Stderr,
}

/// One captured log line streamed to a client via SSE.
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct LogEvent {
    /// RFC3339 timestamp.
    pub ts: String,
    pub stream: LogStream,
    pub line: String,
}

/// Lifecycle-event records streamed to a client via SSE, parallel to
/// raw log output. The runtime emits these at well-defined moments;
/// the wire format is a tagged union keyed on `kind`.
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum JobEvent {
    StateChange {
        ts: String,
        from: JobState,
        to: JobState,
    },
    PhaseStart {
        ts: String,
        phase: String,
    },
    PhaseEnd {
        ts: String,
        phase: String,
        duration_s: u64,
    },
    ArtifactPublished {
        ts: String,
        artifact: ArtifactRef,
    },
    /// The reproducibility gate observed byte-divergence between the
    /// two builds. The named file is the first observed divergence;
    /// the gate may halt at that point.
    ReproduceFail {
        ts: String,
        file: String,
        sha_a: String,
        sha_b: String,
    },
    /// Operator-readable diagnostic. Free-form; consumers display as-is.
    Diagnostic {
        ts: String,
        message: String,
    },
}
