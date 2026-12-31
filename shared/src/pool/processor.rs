//! The trait each protocol crate implements, and the counting around it.

use super::config::ParallelConfig;
use crate::shared::link::Frame;
use crate::shared::stats::{Counters, FlowCounts, MAX_RESULT_KINDS, WorkSide};
use std::fmt;
use std::sync::{Arc, mpsc};
use tracing::debug;

/// What processing one packet produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome<T, E> {
    /// The raw filter rejected the packet.
    Filtered,
    /// Processed, nothing to report.
    Nothing,
    /// A result to send.
    Result(T),
    /// A result to send, and why the rest of the packet could not be read.
    ResultAndError(T, E),
}

/// Protocol-specific packet processing, used in sequential mode and by every worker.
pub trait Processor: Send + 'static {
    /// Result sent to the result channel.
    type Output: Send + 'static;
    /// Processing error. Counted and logged; processing continues.
    type Error: fmt::Display;
    /// Protocol label (`tcp`, `http`, `tls`).
    const PROTOCOL: &'static str;
    /// Result kind names, indexed like the `results` counters.
    const RESULT_KINDS: &'static [&'static str];

    /// Processes one packet.
    ///
    /// # Errors
    /// If it could not be read and gives no result.
    fn process(
        &mut self,
        packet: &Frame,
    ) -> Result<Outcome<Self::Output, Self::Error>, Self::Error>;

    /// Ends the connections still open: there are no more packets.
    fn finish(&mut self);

    /// What following the connections adds to the metrics, since the last call.
    fn take_counts(&mut self) -> FlowCounts;

    /// Calls `kind` with the [`Self::RESULT_KINDS`] index of each kind in `output`.
    fn kinds(output: &Self::Output, kind: impl FnMut(usize));

    /// Whether `packet` can give a result. The others, such as UDP, are ignored: counted, but not
    /// processed.
    fn accepts(packet: &Frame) -> bool;

    /// Number that picks the worker, taken modulo the workers. The same for every packet of a
    /// flow. `None` exactly for the packets that [`Self::accepts`] rejects.
    fn route(packet: &Frame) -> Option<usize>;
}

impl Counters {
    /// Counters for `P`; `parallel` is `None` in sequential mode.
    pub fn for_processor<P: Processor>(parallel: Option<&ParallelConfig>) -> Arc<Self> {
        Self::new(P::PROTOCOL, P::RESULT_KINDS, parallel.map(|config| config.workers))
    }
}

/// Processes one packet, updates `counters` and sends the result. Returns `false` once the
/// result receiver is gone.
pub fn process_one<P: Processor>(
    processor: &mut P,
    packet: &Frame,
    results: &mpsc::Sender<P::Output>,
    counters: &WorkSide,
) -> bool {
    counters.processed.incr();
    let outcome = processor.process(packet);
    counters.add_flows(processor.take_counts());
    let count_error = |error: P::Error| {
        counters.errors.incr();
        debug!("{} packet not processed: {error}", P::PROTOCOL);
    };
    match outcome {
        Ok(Outcome::Result(output)) => send::<P>(output, results, counters),
        Ok(Outcome::ResultAndError(output, error)) => {
            count_error(error);
            send::<P>(output, results, counters)
        }
        Ok(Outcome::Nothing) => true,
        Ok(Outcome::Filtered) => {
            counters.filtered.incr();
            true
        }
        Err(error) => {
            count_error(error);
            true
        }
    }
}

/// Ends the connections of a processor without more packets, and updates `counters`.
pub(super) fn finish<P: Processor>(processor: &mut P, counters: &WorkSide) {
    processor.finish();
    counters.add_flows(processor.take_counts());
}

/// Sends a result and counts it. Returns `false` once the result receiver is gone.
fn send<P: Processor>(
    output: P::Output,
    results: &mpsc::Sender<P::Output>,
    counters: &WorkSide,
) -> bool {
    // Counted once sent: `send` takes the output.
    let mut kinds = [0u64; MAX_RESULT_KINDS];
    P::kinds(&output, |kind| {
        if let Some(n) = kinds.get_mut(kind) {
            *n = n.saturating_add(1);
        }
    });
    if results.send(output).is_err() {
        return false;
    }
    for (count, n) in counters.results.iter().zip(kinds) {
        if n > 0 {
            count.add(n);
        }
    }
    true
}
