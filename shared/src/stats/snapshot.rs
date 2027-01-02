//! The values read from the counters at one moment, and their text output.

use std::fmt;

/// Metrics of an analyzer, cumulative over its lifetime.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct AnalyzerStats {
    /// `tcp`, `http` or `tls`.
    pub protocol: &'static str,
    /// Packets read: `ignored + processed`. One joined from its IP fragments counts once.
    pub packets: u64,
    /// Packets that the system dropped before they were read: use more workers, or fewer features.
    /// Counted each second and at the end. 0 for files. `None` if it is not known: only Linux says it.
    pub dropped: Option<u64>,
    /// Packets of a protocol that the analyzer does not read: today, all but TCP. Not processed.
    pub ignored: u64,
    /// Packets that went through processing.
    pub processed: u64,
    /// Processed packets rejected by the raw filter.
    pub filtered: u64,
    /// Processed packets whose processing failed, or whose IP fragments could not be joined.
    pub errors: u64,
    /// Copies of a SYN or SYN+ACK, which are not reported again. `None` where they are not counted: only
    /// TCP does.
    pub repeated: Option<u64>,
    /// Connections evicted with results pending: `max_connections` is too low.
    pub evicted: u64,
    /// Requests, responses and ClientHellos half read when their connection ended, or the analysis.
    /// `None` where they are not counted: only HTTP and TLS do.
    pub incomplete: Option<u64>,
    /// TLS connections whose secrets are not in the key log. `None` where they are not counted: only HTTP
    /// with the feature of the key log does. 0 if the analyzer has no key log.
    pub undecrypted: Option<u64>,
    /// Results sent to the result channel, per result kind.
    pub results: Vec<ResultCount>,
    /// Metrics of each worker. Empty in sequential mode.
    pub workers: Vec<WorkerStats>,
}

/// Results sent for one result kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ResultCount {
    /// Result kind, such as `syn` or `client_hello`.
    pub kind: &'static str,
    /// Results of that kind.
    pub count: u64,
}

/// Metrics of one worker.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct WorkerStats {
    /// Worker index.
    pub id: usize,
    /// As [`AnalyzerStats::dropped`]. In live capture on Linux, by the socket of this worker. Otherwise
    /// one thread reads for all of them, and it is in the first one.
    pub dropped: Option<u64>,
    /// Packets this worker processed.
    pub processed: u64,
    /// Processed packets rejected by the raw filter.
    pub filtered: u64,
    /// As [`AnalyzerStats::errors`]. Where one thread reads for every worker, the packets that it could
    /// not join are in the first one.
    pub errors: u64,
    /// As [`AnalyzerStats::repeated`].
    pub repeated: Option<u64>,
    /// Connections evicted with results pending.
    pub evicted: u64,
    /// As [`AnalyzerStats::incomplete`].
    pub incomplete: Option<u64>,
    /// As [`AnalyzerStats::undecrypted`].
    pub undecrypted: Option<u64>,
    /// Results sent, per result kind.
    pub results: Vec<ResultCount>,
}

/// Writes a count, if there is one.
fn write_count(f: &mut fmt::Formatter<'_>, name: &str, count: Option<u64>) -> fmt::Result {
    match count {
        Some(count) => write!(f, " {name}={count}"),
        None => Ok(()),
    }
}

fn write_results(f: &mut fmt::Formatter<'_>, results: &[ResultCount]) -> fmt::Result {
    write!(f, " results[")?;
    for (index, r) in results.iter().enumerate() {
        let separator = if index == 0 { "" } else { " " };
        write!(f, "{separator}{}={}", r.kind, r.count)?;
    }
    write!(f, "]")
}

impl fmt::Display for AnalyzerStats {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}: packets={} ignored={} processed={} filtered={} errors={}",
            self.protocol, self.packets, self.ignored, self.processed, self.filtered, self.errors
        )?;
        write_count(f, "dropped", self.dropped)?;
        write_count(f, "repeated", self.repeated)?;
        write_count(f, "evicted", Some(self.evicted))?;
        write_count(f, "incomplete", self.incomplete)?;
        write_count(f, "undecrypted", self.undecrypted)?;
        write_results(f, &self.results)?;
        for worker in &self.workers {
            write!(f, "\n  {worker}")?;
        }
        Ok(())
    }
}

impl fmt::Display for WorkerStats {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "worker {}:", self.id)?;
        write_count(f, "dropped", self.dropped)?;
        write_count(f, "processed", Some(self.processed))?;
        write_count(f, "filtered", Some(self.filtered))?;
        write_count(f, "errors", Some(self.errors))?;
        write_count(f, "repeated", self.repeated)?;
        write_count(f, "evicted", Some(self.evicted))?;
        write_count(f, "incomplete", self.incomplete)?;
        write_count(f, "undecrypted", self.undecrypted)?;
        write_results(f, &self.results)
    }
}
