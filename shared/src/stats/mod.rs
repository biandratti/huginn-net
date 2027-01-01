//! Analyzer metrics.
//!
//! Plain atomic counters, read on demand with [`StatsHandle::snapshot`]. Exporters read
//! [`AnalyzerStats::metrics`]; [`CATALOG`] lists every metric up front.
//!
//! Stored values are monotonic over the analyzer's lifetime. Totals and queue depth are derived
//! at snapshot time. Counters are read one at a time, so a snapshot taken during a run can be
//! slightly inconsistent; derived values saturate at zero.

mod counters;
mod metrics;
mod snapshot;

pub use counters::{
    Counter, Counters, DispatchSide, FlowCounts, FlowMetric, KindCounts, MAX_RESULT_KINDS,
    ResultKind, ResultKinds, StatsHandle, WorkSide, WorkerCounters,
};
pub use metrics::{
    CATALOG, CONNECTIONS_EVICTED, CONNECTIONS_UNDECRYPTED, Descriptor, MESSAGES_INCOMPLETE, Metric,
    PACKETS_DISCARDED, PACKETS_DISPATCHED, PACKETS_DROPPED, PACKETS_ERRORS, PACKETS_FILTERED,
    PACKETS_IGNORED, PACKETS_PROCESSED, PACKETS_REPEATED, QUEUE_DEPTH, RESULTS,
};
pub use snapshot::{AnalyzerStats, PoolStats, ResultCount, WorkerStats};
