//! Parallel mode from memory, without an interface or a file.
//!
//! Every run must process all the packets, and send as many results as sequential mode: it fails if one
//! is lost.

use crate::protocol::shared::link::{Frame, Next};
use crate::protocol::shared::pool::{Processor, Run, hash_connection, worker_count};
use crate::protocol::shared::stats::Counters;
use std::error::Error;
use std::num::NonZeroUsize;
use std::sync::mpsc;
use std::time::Duration;
use std::{io, slice};

/// What comes out of a run.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Totals {
    processed: u64,
    dropped: Option<u64>,
    results: usize,
}

/// Processes `packets` in this thread. The other runs must give the same.
pub(crate) fn run_sequential<P: Processor>(
    packets: &[Frame],
    make: impl FnMut() -> P,
) -> Result<Totals, Box<dyn Error>> {
    let (totals, _) = run(None, |run| run.read(&mut source(packets), None, make))?;
    if totals.processed != u64::try_from(packets.len())? || totals.results == 0 {
        return Err(format!("{} packets, but {totals:?}", packets.len()).into());
    }
    Ok(totals)
}

/// Hands `packets` from this thread to the queues of `workers`, as with a file. Gives how many packets
/// each worker processed.
pub(crate) fn run_queues<P: Processor>(
    packets: &[Frame],
    workers: usize,
    make: impl FnMut() -> P,
    expected: &Totals,
) -> Result<Vec<u64>, Box<dyn Error>> {
    let workers = Some(worker_count(workers)?);
    let (totals, processed) = run(workers, |run| run.read(&mut source(packets), workers, make))?;
    check(&totals, expected)?;
    Ok(processed)
}

/// Processes `shares`, each one read by its worker, as in live capture on Linux.
pub(crate) fn run_shares<P: Processor>(
    shares: &[Vec<Frame>],
    make: impl FnMut() -> P,
    expected: &Totals,
) -> Result<(), Box<dyn Error>> {
    let sources = shares.iter().map(|share| source(share)).collect();
    let workers = worker_count(shares.len())?;
    let (totals, _) = run(Some(workers), |run| run.read_each(sources, make))?;
    check(&totals, expected)
}

/// The packets that each of `workers` reads. A connection is all in one of them. The kernel chooses the
/// worker of each packet before the analyzer reads it, so this is not part of the measurement.
pub(crate) fn share(packets: &[Frame], workers: usize) -> Result<Vec<Vec<Frame>>, Box<dyn Error>> {
    let mut shares = vec![Vec::new(); workers];
    for packet in packets {
        let hash = hash_connection(&packet.data, packet.link).ok_or("a packet is not TCP")?;
        let worker = hash.checked_rem(workers).ok_or("no workers")?;
        shares
            .get_mut(worker)
            .ok_or("no such worker")?
            .push(packet.clone());
    }
    Ok(shares)
}

/// Gives a copy of each packet, as a read from the interface or from a file.
fn source(packets: &[Frame]) -> impl FnMut() -> io::Result<Next> + Send + use<'_> {
    let mut packets: slice::Iter<'_, Frame> = packets.iter();
    move || match packets.next() {
        Some(packet) => Ok(Next::Packet(packet.clone())),
        None => Ok(Next::End),
    }
}

/// What came out of `read`, and the packets that each worker processed.
fn run<P: Processor>(
    workers: Option<NonZeroUsize>,
    read: impl FnOnce(Run<'_, P>) -> io::Result<()>,
) -> Result<(Totals, Vec<u64>), Box<dyn Error>> {
    let counters = Counters::for_processor::<P>(workers);
    let (results, received) = mpsc::channel();
    read(Run {
        cancel: None,
        drain_delay: Duration::ZERO,
        results: &results,
        counters: &counters,
    })?;
    drop(results);
    let stats = counters.snapshot();
    let totals = Totals {
        processed: stats.processed,
        dropped: stats.dropped,
        results: received.iter().count(),
    };
    Ok((
        totals,
        stats
            .workers
            .iter()
            .map(|worker| worker.processed)
            .collect(),
    ))
}

fn check(totals: &Totals, expected: &Totals) -> Result<(), Box<dyn Error>> {
    if totals == expected {
        return Ok(());
    }
    Err(format!("packets or results lost: {totals:?}, and {expected:?} in sequential mode").into())
}
