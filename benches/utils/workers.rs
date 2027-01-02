//! Parallel mode from memory, without an interface or a file.
//!
//! Every run must process all the packets, and send as many results as sequential mode: it fails if one
//! is lost.

use crate::protocol::shared::link::{Frame, Next};
use crate::protocol::shared::pool::{Processor, Run, RunError, hash_connection, worker_count};
use crate::protocol::shared::stats::Counters;
use crate::utils::connections::{Connections, thousands};
use crate::utils::measured::Measured;
use crate::utils::paint::{GREEN, paint};
use crate::utils::report::{Cell, Unit};
use criterion::Criterion;
use std::error::Error;
use std::fmt::Debug;
use std::num::NonZeroUsize;
use std::sync::mpsc;
use std::time::Duration;
use std::{io, slice};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

/// Workers of each parallel mode.
pub(crate) const WORKERS: [usize; 3] = [2, 4, 8];

/// Measures sequential mode, and parallel mode in its two ways:
///
/// - `parallel_*`: one thread reads for all the workers, as with a file.
/// - `readers_*`: each worker reads its own packets, as in live capture on Linux. Compare them with one
///   reader and not with `sequential`: these threads are new in each iteration, and can start on a slow
///   core.
///
/// Before that, checks that all of them give the same fingerprints.
pub(crate) fn bench_modes<P>(
    criterion: &mut Criterion,
    group: &str,
    connections: &Connections,
    make: impl Fn() -> P,
) -> Result<()>
where
    P: Processor,
    P::Output: Debug,
{
    let packets = &connections.packets;
    let shares = |workers| share(packets, workers);
    let expected = texts(|run| run.read(&mut source(packets), None, &make), None)?;
    for workers in WORKERS {
        let count = Some(worker_count(workers)?);
        let queues = texts(|run| run.read(&mut source(packets), count, &make), count)?;
        let shares = shares(workers)?;
        let readers = texts(|run| run.read_each(sources(&shares), &make), count)?;
        if queues != expected || readers != expected {
            return Err(format!("{workers} workers: not the results of sequential mode").into());
        }
    }
    println!(
        "\n  {} {} packets of {} connections: every mode gave the same {} fingerprints\n",
        paint(GREEN, "ok"),
        thousands(packets.len() as u64),
        thousands(packets.len().div_ceil(connections.packets_each) as u64),
        thousands(expected.len() as u64),
    );

    let all = Totals { processed: packets.len() as u64, results: expected.len() };
    let check = |totals: Result<Totals>| match totals {
        Ok(totals) if totals == all => {}
        other => panic!("packets or results lost: {other:?}, and not {all:?}"),
    };
    let mut group = criterion.benchmark_group(group);
    group.bench_function("sequential", |b| {
        b.iter(|| check(totals(|run| run.read(&mut source(packets), None, &make), None)));
    });
    for workers in WORKERS {
        let count = Some(worker_count(workers)?);
        group.bench_function(format!("parallel_{workers}_workers"), |b| {
            b.iter(|| check(totals(|run| run.read(&mut source(packets), count, &make), count)));
        });
    }
    for workers in [1].into_iter().chain(WORKERS) {
        let count = Some(worker_count(workers)?);
        let shares = shares(workers)?;
        group.bench_function(format!("readers_{workers}_workers"), |b| {
            b.iter(|| check(totals(|run| run.read_each(sources(&shares), &make), count)));
        });
    }
    group.finish();
    Ok(())
}

/// A table with the packets in a second of each mode, from what `bench_modes` measured.
pub(crate) fn rates(
    measured: &Measured,
    protocol: &str,
    group: &str,
    connections: &Connections,
) -> Result<Vec<Cell>> {
    let rows = [
        ("Live capture on Linux", "readers", "readers_1_workers"),
        ("Files, macOS and Windows", "parallel", "sequential"),
    ];
    let mut cells = Vec::new();
    for (row, parallel, one_thread) in rows {
        let modes = WORKERS
            .map(|workers| (format!("{workers} workers"), format!("{parallel}_{workers}_workers")));
        let one_thread = ("1 thread".to_string(), one_thread.to_string());
        for (column, bench) in [one_thread].into_iter().chain(modes) {
            if let Some(time) = measured.median(&format!("{group}/{bench}"))? {
                cells.push(Cell {
                    protocol: protocol.to_string(),
                    table: "Packets/s, from memory".to_string(),
                    row: row.to_string(),
                    column,
                    unit: Unit::Rate,
                    value: connections.packets.len() as f64 / time * 1e9,
                });
            }
        }
    }
    Ok(cells)
}

/// What comes out of a run.
#[derive(Debug, PartialEq, Eq)]
struct Totals {
    processed: u64,
    results: usize,
}

fn totals<P: Processor>(
    read: impl FnOnce(Run<'_, P>) -> std::result::Result<(), RunError>,
    workers: Option<NonZeroUsize>,
) -> Result<Totals> {
    let (processed, results) = run(read, workers)?;
    Ok(Totals { processed, results: results.iter().count() })
}

/// The results in text, in order.
fn texts<P>(
    read: impl FnOnce(Run<'_, P>) -> std::result::Result<(), RunError>,
    workers: Option<NonZeroUsize>,
) -> Result<Vec<String>>
where
    P: Processor,
    P::Output: Debug,
{
    let (_, results) = run(read, workers)?;
    let mut texts: Vec<String> = results.iter().map(|result| format!("{result:?}")).collect();
    texts.sort_unstable();
    Ok(texts)
}

/// How many packets `read` processed, and its results.
fn run<P: Processor>(
    read: impl FnOnce(Run<'_, P>) -> std::result::Result<(), RunError>,
    workers: Option<NonZeroUsize>,
) -> Result<(u64, mpsc::Receiver<P::Output>)> {
    let counters: Vec<_> = P::PROTOCOLS
        .iter()
        .map(|protocol| Counters::new(protocol, workers))
        .collect();
    let (sender, results) = mpsc::channel();
    read(Run { cancel: None, drain_delay: Duration::ZERO, results: &sender, counters: &counters })?;
    // Every protocol processes the same packets.
    let counters = counters.first().ok_or("no protocol")?;
    Ok((counters.snapshot().processed, results))
}

/// The packets that each of `workers` reads. A connection is all in one of them. The kernel chooses the
/// worker of each packet before the analyzer reads it, so this is not part of the measurement.
fn share(packets: &[Frame], workers: usize) -> Result<Vec<Vec<Frame>>> {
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

fn sources(shares: &[Vec<Frame>]) -> Vec<impl FnMut() -> io::Result<Next> + Send + use<'_>> {
    shares.iter().map(|share| source(share)).collect()
}

/// Gives a copy of each packet, as a read from the interface or from a file.
fn source(packets: &[Frame]) -> impl FnMut() -> io::Result<Next> + Send + use<'_> {
    let mut packets: slice::Iter<'_, Frame> = packets.iter();
    move || match packets.next() {
        Some(packet) => Ok(Next::Packet(packet.clone())),
        None => Ok(Next::End),
    }
}
