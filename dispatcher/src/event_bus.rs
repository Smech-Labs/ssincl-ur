//! In-process pub/sub for job events.
//!
//! Wraps a [`tokio::sync::broadcast::Sender`] so the [`LayerExecutor`]
//! can publish state-change events that any subscriber (the SSE
//! handler, future live-tail tooling) receives as they happen.
//! Persisted events are still authoritative -- the bus is a fanout
//! layer over a write-ahead log, not a replacement for it.
//!
//! Two producers feed the bus and partition the event kinds. The
//! executor publishes `StateChange` in-process at transition time. The
//! build worker runs as a separate subprocess and cannot reach this
//! in-memory channel, so the events it writes (the `PhaseStart` /
//! `PhaseEnd` boundaries) are lifted onto the bus by the daemon's
//! `event_republish_loop`, which tails the persisted log. Without that
//! loop, phase events would surface only in a connect-time replay and a
//! live job's phase diagram would never advance.
//!
//! Cursor invariant: every published [`EventMessage`] carries the
//! same monotonic [`i64`] cursor that the persisted row has. SSE
//! consumers subscribe BEFORE reading the replay snapshot, then
//! suppress any live message whose cursor is `<=` the replay max
//! -- so a message that appears in both streams is de-duplicated
//! by cursor.
//!
//! Capacity: the broadcast channel is bounded; slow subscribers get
//! lagged out. The SSE handler treats lag as "skip and move on";
//! reconnecting with `?after=<last-cursor>` recovers from any gap
//! via the replay path.
//!
//! [`LayerExecutor`]: crate::executor::LayerExecutor

use std::sync::Arc;

use autobuilder_api::{JobEvent, JobId};

/// One published event. Carries enough context for a subscriber to
/// filter by job, render the wire form, and resume on disconnect.
#[derive(Debug, Clone)]
pub struct EventMessage {
    pub job_id: JobId,
    pub cursor: i64,
    pub event: JobEvent,
}

/// Multi-producer multi-subscriber bus for [`EventMessage`]s.
pub struct EventBus {
    tx: tokio::sync::broadcast::Sender<EventMessage>,
}

impl std::fmt::Debug for EventBus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EventBus")
            .field("receiver_count", &self.tx.receiver_count())
            .finish()
    }
}

impl EventBus {
    /// Build a bus with the given per-subscriber capacity.
    /// Subscribers that fall this many messages behind get a `Lagged`
    /// error on their next `recv()` and lose the missed messages.
    pub fn new(capacity: usize) -> Self {
        let (tx, _rx) = tokio::sync::broadcast::channel(capacity);
        EventBus { tx }
    }

    /// Publish a message. Failures (no receivers, etc.) are silent --
    /// the persisted log is the system of record; the bus is a
    /// best-effort fanout.
    pub fn publish(&self, msg: EventMessage) {
        let _ = self.tx.send(msg);
    }

    /// Subscribe. Returns a receiver that buffers messages from this
    /// moment forward.
    pub fn subscribe(&self) -> tokio::sync::broadcast::Receiver<EventMessage> {
        self.tx.subscribe()
    }

    /// Current subscriber count, useful for diagnostics and for the
    /// daemon to log when SSE consumers connect/disconnect.
    pub fn receiver_count(&self) -> usize {
        self.tx.receiver_count()
    }
}

impl Default for EventBus {
    fn default() -> Self {
        // 1024 messages worth of headroom per subscriber. Small jobs
        // emit a handful of events; large bootstrap runs may emit
        // thousands. 1024 is a reasonable middle ground; tune in
        // config later.
        EventBus::new(1024)
    }
}

/// Shared handle type for the bus. Aliased so the various places
/// that hold it (AppState, Daemon, LayerExecutor) all agree on the
/// type.
pub type EventBusHandle = Arc<EventBus>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_names_the_bus() {
        assert!(format!("{:?}", EventBus::new(16)).contains("EventBus"));
    }
}
