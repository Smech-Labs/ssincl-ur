//! In-process fanout of job events over the persisted log, which stays
//! authoritative; see docs/components/dispatcher.md "Event fanout".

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_names_the_bus() {
        let bus = EventBus::new(16);
        let _rx = bus.subscribe();
        assert_eq!(format!("{bus:?}"), "EventBus { receiver_count: 1 }");
    }
}
