//! A processor that reads two protocols: each one has its own counters.

use super::{assert_io_error, counts, workers};
use crate::cases::support::{FLOW_METRICS, source};
use crate::lib::shared::link::{Frame, LinkType};
use crate::lib::shared::pool::{Outcome, Processor, Run, RunError};
use crate::lib::shared::stats::{AnalyzerStats, Counters, FlowCounts, Protocol, ResultKinds};
use std::io;
use std::num::NonZeroUsize;
use std::sync::{Arc, mpsc};
use std::time::Duration;

const ODD: Protocol<u8> = Protocol {
    name: "odd",
    result_kinds: ResultKinds::new(&[("odd", |n| u64::from(n % 2 == 1))]),
    flow_metrics: FLOW_METRICS,
};
const EVEN: Protocol<u8> = Protocol {
    name: "even",
    result_kinds: ResultKinds::new(&[("even", |n| u64::from(n % 2 == 0))]),
    flow_metrics: FLOW_METRICS,
};

/// Reads packets of one number. From 200 they are an error, of one protocol or of both.
struct Numbers;

const BAD_ODD: u8 = 201;
const BAD_EVEN: u8 = 202;
const BAD: u8 = 203;
const FILTERED: u8 = 204;
const IGNORED: u8 = 205;

impl Processor for Numbers {
    type Output = u8;
    type Error = u8;
    type FlowCounts = [FlowCounts; 2];
    const NAME: &'static str = "numbers";
    const PROTOCOLS: &'static [Protocol<u8>] = &[ODD, EVEN];

    fn process(&mut self, packet: &Frame) -> Result<Outcome<u8, u8>, u8> {
        match packet.data.first() {
            None => Ok(Outcome::Nothing),
            Some(&FILTERED) => Ok(Outcome::Filtered),
            Some(&number) if number >= BAD_ODD => Err(number),
            Some(&number) => Ok(Outcome::Result(number)),
        }
    }

    fn finish(&mut self) {}

    /// For each packet.
    fn take_counts(&mut self) -> [FlowCounts; 2] {
        [
            FlowCounts { evicted: 1, ..FlowCounts::default() },
            FlowCounts { evicted: 2, ..FlowCounts::default() },
        ]
    }

    fn failed(error: &u8) -> impl IntoIterator<Item = bool> {
        [*error != BAD_EVEN, *error != BAD_ODD]
    }

    fn accepts(packet: &Frame) -> bool {
        Self::route(packet).is_some()
    }

    fn route(packet: &Frame) -> Option<usize> {
        match packet.data.first() {
            None | Some(&IGNORED) => None,
            Some(&number) => Some(usize::from(number)),
        }
    }
}

fn packets() -> Vec<Frame> {
    [1, 2, 3, 4, 5, BAD_ODD, BAD_EVEN, BAD, BAD, FILTERED, IGNORED]
        .map(|number| Frame::new(LinkType::RawIp, vec![number]))
        .to_vec()
}

fn counters(workers: Option<NonZeroUsize>) -> [Arc<Counters>; 2] {
    [&ODD, &EVEN].map(|protocol| Counters::new(protocol, workers))
}

fn run(
    counters: &[Arc<Counters>],
    read: impl FnOnce(Run<'_, Numbers>) -> Result<(), RunError>,
) -> (Result<(), RunError>, usize) {
    let (results, sent) = mpsc::channel();
    let ended =
        read(Run { cancel: None, drain_delay: Duration::ZERO, results: &results, counters });
    (ended, sent.try_iter().count())
}

/// `evicted` counts the packets processed, and the end of each worker.
fn assert_counted([odd, even]: [AnalyzerStats; 2], evicted: (u64, u64)) {
    for stats in [&odd, &even] {
        assert_eq!((stats.packets, stats.ignored, stats.processed), (11, 1, 10), "{stats}");
        assert_eq!((stats.filtered, stats.dropped), (1, Some(0)), "{stats}");
        assert_eq!(stats.errors, 3, "{stats}");
    }
    assert_eq!((odd.evicted, even.evicted), evicted);
    assert_eq!(counts(&odd.results), [("odd", 3)]);
    assert_eq!(counts(&even.results), [("even", 2)]);
}

#[test]
fn test_each_protocol_has_its_own_counters() {
    for (mode, evicted) in [(None, (11, 22)), (Some(workers(2)), (12, 24))] {
        let counters = counters(mode);
        let mut source = source(packets());
        let (ended, sent) = run(&counters, |run| run.read(&mut source, mode, || Numbers));
        ended.unwrap_or_else(|e| panic!("run failed: {e}"));
        assert_eq!(sent, 5);
        assert_counted(counters.map(|counters| counters.snapshot()), evicted);
    }
}

#[test]
fn test_each_protocol_has_its_own_counters_when_the_workers_read() {
    let counters = counters(Some(workers(2)));
    let (first, second) = (packets(), Vec::new());
    let sources = vec![source(first), source(second)];
    let (ended, sent) = run(&counters, |run| run.read_each(sources, || Numbers));
    ended.unwrap_or_else(|e| panic!("run failed: {e}"));
    assert_eq!(sent, 5);
    assert_counted(counters.map(|counters| counters.snapshot()), (12, 24));
}

/// A protocol without counters would not be counted at all.
#[test]
fn test_every_protocol_needs_counters() {
    let [odd, _] = counters(None);
    let (ended, _) = run(&[odd], |run| run.read(&mut source(packets()), None, || Numbers));
    assert_io_error(&ended, io::ErrorKind::InvalidInput);
    let [odd, _] = counters(Some(workers(1)));
    let (ended, _) = run(&[odd], |run| run.read_each(vec![source(packets())], || Numbers));
    assert_io_error(&ended, io::ErrorKind::InvalidInput);
}
