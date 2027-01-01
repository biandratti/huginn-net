//! Metric catalog and the flat list of values for exporters.

use super::snapshot::AnalyzerStats;

/// One metric of the [`CATALOG`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Descriptor {
    /// Stable OpenTelemetry-style name, such as `huginn_net.packets.processed`.
    pub name: &'static str,
    /// One-line description.
    pub description: &'static str,
    /// UCUM-style unit (`{packet}`, `{connection}`, `{message}`, `{result}`).
    pub unit: &'static str,
    /// `true` for a counter, `false` for a gauge.
    pub monotonic: bool,
}

const fn counter(name: &'static str, description: &'static str, unit: &'static str) -> Descriptor {
    Descriptor { name, description, unit, monotonic: true }
}

/// `huginn_net.packets.ignored`
pub const PACKETS_IGNORED: Descriptor = counter(
    "huginn_net.packets.ignored",
    "Packets of a protocol that is not read",
    "{packet}",
);
/// `huginn_net.packets.processed`
pub const PACKETS_PROCESSED: Descriptor = counter(
    "huginn_net.packets.processed",
    "Packets that went through processing",
    "{packet}",
);
/// `huginn_net.packets.filtered`
pub const PACKETS_FILTERED: Descriptor =
    counter("huginn_net.packets.filtered", "Packets rejected by the raw filter", "{packet}");
/// `huginn_net.packets.errors`
pub const PACKETS_ERRORS: Descriptor =
    counter("huginn_net.packets.errors", "Packets whose processing failed", "{packet}");
/// `huginn_net.packets.repeated`
pub const PACKETS_REPEATED: Descriptor = counter(
    "huginn_net.packets.repeated",
    "Copies of a SYN or SYN+ACK, not reported again (TCP only)",
    "{packet}",
);
/// `huginn_net.connections.evicted`
pub const CONNECTIONS_EVICTED: Descriptor = counter(
    "huginn_net.connections.evicted",
    "Connections evicted with results pending",
    "{connection}",
);
/// `huginn_net.messages.incomplete`
pub const MESSAGES_INCOMPLETE: Descriptor = counter(
    "huginn_net.messages.incomplete",
    "Requests, responses and ClientHellos half read when their connection ended",
    "{message}",
);
/// `huginn_net.connections.undecrypted`
pub const CONNECTIONS_UNDECRYPTED: Descriptor = counter(
    "huginn_net.connections.undecrypted",
    "TLS connections whose secrets are not in the key log (HTTP with a key log only)",
    "{connection}",
);
/// `huginn_net.packets.dispatched`
pub const PACKETS_DISPATCHED: Descriptor =
    counter("huginn_net.packets.dispatched", "Packets queued to a worker", "{packet}");
/// `huginn_net.packets.dropped`
pub const PACKETS_DROPPED: Descriptor = counter(
    "huginn_net.packets.dropped",
    "Packets not queued because a queue was full",
    "{packet}",
);
/// `huginn_net.packets.discarded`
pub const PACKETS_DISCARDED: Descriptor = counter(
    "huginn_net.packets.discarded",
    "Packets still queued when the shutdown timeout expired",
    "{packet}",
);
/// `huginn_net.queue.depth`
pub const QUEUE_DEPTH: Descriptor = Descriptor {
    name: "huginn_net.queue.depth",
    description: "Packets waiting in a worker queue",
    unit: "{packet}",
    monotonic: false,
};
/// `huginn_net.results`
pub const RESULTS: Descriptor =
    counter("huginn_net.results", "Results sent to the result channel", "{result}");

/// Every metric that [`AnalyzerStats::metrics`] can report in some protocol.
pub const CATALOG: &[Descriptor] = &[
    PACKETS_IGNORED,
    PACKETS_PROCESSED,
    PACKETS_FILTERED,
    PACKETS_ERRORS,
    PACKETS_REPEATED,
    CONNECTIONS_EVICTED,
    MESSAGES_INCOMPLETE,
    CONNECTIONS_UNDECRYPTED,
    PACKETS_DISPATCHED,
    PACKETS_DROPPED,
    PACKETS_DISCARDED,
    QUEUE_DEPTH,
    RESULTS,
];

/// One value from [`AnalyzerStats::metrics`]. Only std types, so one exporter fits every crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Metric {
    /// [`Descriptor::name`].
    pub name: &'static str,
    /// [`Descriptor::description`].
    pub description: &'static str,
    /// [`Descriptor::unit`].
    pub unit: &'static str,
    /// [`Descriptor::monotonic`].
    pub monotonic: bool,
    /// Attribute: `tcp`, `http` or `tls`.
    pub protocol: &'static str,
    /// Attribute: worker index, `None` in sequential mode and for `huginn_net.packets.ignored`.
    pub worker: Option<usize>,
    /// Attribute: result kind, only for `huginn_net.results`.
    pub result: Option<&'static str>,
    /// Counter or gauge value.
    pub value: u64,
}

/// The metrics that the protocol counts.
fn counted(
    repeated: Option<u64>,
    incomplete: Option<u64>,
    undecrypted: Option<u64>,
) -> impl Iterator<Item = (&'static Descriptor, u64)> {
    [
        (&PACKETS_REPEATED, repeated),
        (&MESSAGES_INCOMPLETE, incomplete),
        (&CONNECTIONS_UNDECRYPTED, undecrypted),
    ]
    .into_iter()
    .filter_map(|(descriptor, value)| Some((descriptor, value?)))
}

impl AnalyzerStats {
    /// The value of each metric of the catalog that the protocol counts: per worker in parallel mode, analyzer totals in sequential mode.
    /// Ignored packets reach no worker, so they are always a total.
    /// Pool totals are left to the backend.
    pub fn metrics(&self) -> impl Iterator<Item = Metric> {
        let protocol = self.protocol;
        let mut metrics = Vec::new();
        let mut push = |descriptor: &Descriptor, worker, result, value| {
            metrics.push(Metric {
                name: descriptor.name,
                description: descriptor.description,
                unit: descriptor.unit,
                monotonic: descriptor.monotonic,
                protocol,
                worker,
                result,
                value,
            });
        };
        push(&PACKETS_IGNORED, None, None, self.ignored);
        match &self.pool {
            Some(pool) => {
                for w in &pool.workers {
                    let worker = Some(w.id);
                    push(&PACKETS_PROCESSED, worker, None, w.processed);
                    push(&PACKETS_FILTERED, worker, None, w.filtered);
                    push(&PACKETS_ERRORS, worker, None, w.errors);
                    push(&CONNECTIONS_EVICTED, worker, None, w.evicted);
                    for (descriptor, value) in counted(w.repeated, w.incomplete, w.undecrypted) {
                        push(descriptor, worker, None, value);
                    }
                    push(&PACKETS_DISPATCHED, worker, None, w.dispatched);
                    push(&PACKETS_DROPPED, worker, None, w.dropped);
                    push(&PACKETS_DISCARDED, worker, None, w.discarded);
                    push(&QUEUE_DEPTH, worker, None, w.queued);
                    for r in &w.results {
                        push(&RESULTS, worker, Some(r.kind), r.count);
                    }
                }
            }
            None => {
                push(&PACKETS_PROCESSED, None, None, self.processed);
                push(&PACKETS_FILTERED, None, None, self.filtered);
                push(&PACKETS_ERRORS, None, None, self.errors);
                push(&CONNECTIONS_EVICTED, None, None, self.evicted);
                for (descriptor, value) in counted(self.repeated, self.incomplete, self.undecrypted)
                {
                    push(descriptor, None, None, value);
                }
                for r in &self.results {
                    push(&RESULTS, None, Some(r.kind), r.count);
                }
            }
        }
        metrics.into_iter()
    }
}
