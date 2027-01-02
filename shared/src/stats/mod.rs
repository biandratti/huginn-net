//! Analyzer metrics.
//!
//! Plain atomic counters, read on demand with [`StatsHandle::snapshot`]. Exporters read
//! [`AnalyzerStats::metrics`]; [`CATALOG`] lists every metric up front.
//!
//! Stored values are monotonic over the analyzer's lifetime. Totals are derived
//! at snapshot time. Counters are read one at a time, so a snapshot taken during a run can be
//! slightly inconsistent.

mod counters;
mod metrics;
mod snapshot;

pub use counters::{
    Counter, Counters, DropCounter, FlowCounts, FlowMetric, KindCounts, MAX_RESULT_KINDS, Protocol,
    ReadSide, ResultKind, ResultKinds, StatsHandle, WorkSide, WorkerCounters,
};
pub use metrics::{
    CATALOG, CONNECTIONS_EVICTED, CONNECTIONS_UNDECRYPTED, Descriptor, MESSAGES_INCOMPLETE, Metric,
    PACKETS_DROPPED, PACKETS_ERRORS, PACKETS_FILTERED, PACKETS_IGNORED, PACKETS_PROCESSED,
    PACKETS_REPEATED, RESULTS,
};
pub use snapshot::{AnalyzerStats, ResultCount, WorkerStats};
