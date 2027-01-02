//! The trait each protocol crate implements, and the counting around it.

use crate::shared::link::Frame;
use crate::shared::stats::{Counters, FlowCounts, KindCounts, Protocol, WorkerCounters};
use std::num::NonZeroUsize;
use std::sync::{Arc, mpsc};
use std::{fmt, io};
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

/// The most protocols that a processor can read.
const MAX_PROTOCOLS: usize = 3;

/// Packet processing of one protocol, or of several at once. Used in sequential mode and by every
/// worker.
pub trait Processor: Send + 'static {
    /// Result sent to the result channel.
    type Output: Send + 'static;
    /// Processing error. Counted and logged; processing continues.
    type Error: fmt::Display;
    /// One for each of [`Self::PROTOCOLS`], in the same order.
    type FlowCounts: IntoIterator<Item = FlowCounts>;
    /// Its name in the logs and in its threads.
    const NAME: &'static str;
    /// The protocols that it reads. Each one is counted on its own.
    const PROTOCOLS: &'static [Protocol<Self::Output>];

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
    fn take_counts(&mut self) -> Self::FlowCounts;

    /// Whether `error` is of each of [`Self::PROTOCOLS`], in the same order: of all of them, unless the
    /// processor says it.
    fn failed(_error: &Self::Error) -> impl IntoIterator<Item = bool> {
        std::iter::repeat(true)
    }

    /// Whether `packet` can give a result. The others, such as UDP, are ignored: counted, but not
    /// processed.
    fn accepts(packet: &Frame) -> bool;

    /// Number that picks the worker, taken modulo the workers. The same for every packet of a
    /// flow. `None` exactly for the packets that [`Self::accepts`] rejects.
    fn route(packet: &Frame) -> Option<usize>;
}

/// The counters of each worker of a run, or of its only thread: one for each protocol.
///
/// # Errors
///
/// `InvalidInput` if `counters` are not for the protocols of `P`, or not for `workers`, which is `None`
/// in sequential mode.
pub(super) fn by_worker<P: Processor>(
    counters: &[Arc<Counters>],
    workers: Option<NonZeroUsize>,
) -> io::Result<Vec<Vec<Arc<WorkerCounters>>>> {
    if counters.len() != P::PROTOCOLS.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "there must be counters for each protocol",
        ));
    }
    let mut by_worker = Vec::new();
    for counters in counters {
        counters.check(workers)?;
        by_worker.resize_with(counters.workers().count(), Vec::new);
        for (worker, counters) in by_worker.iter_mut().zip(counters.workers()) {
            worker.push(Arc::clone(counters));
        }
    }
    Ok(by_worker)
}

/// Counts a packet that no processor accepts.
pub(super) fn ignore<'a>(counters: impl IntoIterator<Item = &'a Arc<WorkerCounters>>) {
    for counters in counters {
        counters.read.ignored.incr();
    }
}

/// Processes one packet, updates `counters`, one for each protocol, and sends the result. Returns
/// `false` once the result receiver is gone.
pub(super) fn process_one<P: Processor>(
    processor: &mut P,
    packet: &Frame,
    results: &mpsc::Sender<P::Output>,
    counters: &[Arc<WorkerCounters>],
) -> bool {
    for counters in counters {
        counters.work.processed.incr();
    }
    let outcome = processor.process(packet);
    add_flows(processor, counters);
    let count_error = |error: P::Error| {
        for (counters, failed) in counters.iter().zip(P::failed(&error)) {
            if failed {
                counters.work.errors.incr();
            }
        }
        debug!("{} packet not processed: {error}", P::NAME);
    };
    match outcome {
        Ok(Outcome::Result(output)) => send::<P>(output, results, counters),
        Ok(Outcome::ResultAndError(output, error)) => {
            count_error(error);
            send::<P>(output, results, counters)
        }
        Ok(Outcome::Nothing) => true,
        Ok(Outcome::Filtered) => {
            for counters in counters {
                counters.work.filtered.incr();
            }
            true
        }
        Err(error) => {
            count_error(error);
            true
        }
    }
}

/// Ends the connections of a processor without more packets, and updates `counters`.
pub(super) fn finish<P: Processor>(processor: &mut P, counters: &[Arc<WorkerCounters>]) {
    processor.finish();
    add_flows(processor, counters);
}

fn add_flows<P: Processor>(processor: &mut P, counters: &[Arc<WorkerCounters>]) {
    for (counters, flows) in counters.iter().zip(processor.take_counts()) {
        counters.work.add_flows(flows);
    }
}

/// Sends a result and counts it. Returns `false` once the result receiver is gone.
fn send<P: Processor>(
    output: P::Output,
    results: &mpsc::Sender<P::Output>,
    counters: &[Arc<WorkerCounters>],
) -> bool {
    const { assert!(P::PROTOCOLS.len() <= MAX_PROTOCOLS, "too many protocols") };
    // Counted once sent: `send` takes the output.
    let mut kinds = [KindCounts::default(); MAX_PROTOCOLS];
    for (kinds, protocol) in kinds.iter_mut().zip(P::PROTOCOLS) {
        *kinds = protocol.result_kinds.count(&output);
    }
    if results.send(output).is_err() {
        return false;
    }
    for (counters, kinds) in counters.iter().zip(&kinds) {
        counters.work.add_results(kinds);
    }
    true
}
