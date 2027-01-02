//! A protocol-free processor for the shared tests.
//!
//! A test packet is `[route, code]`: the worker index, or [`IGNORED`], and what processing
//! produces.

use crate::lib::shared::link::{Capture, Frame, LinkType, Next, Source};
use crate::lib::shared::pool::{Outcome, Processor};
use crate::lib::shared::stats::{FlowCounts, FlowMetric, Protocol, ResultKinds};
use std::io;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

/// As the route: the processor does not accept the packet.
pub(crate) const IGNORED: u8 = 255;
/// Processed, nothing to report.
pub(crate) const NOTHING: u8 = 0;
/// Rejected by the filter.
pub(crate) const FILTERED: u8 = 1;
/// Processing fails.
pub(crate) const ERROR: u8 = 2;
/// One result of kind `a`.
pub(crate) const RESULT_A: u8 = 3;
/// One result carrying kinds `a` and `b`.
pub(crate) const RESULT_AB: u8 = 4;
/// Blocks the worker until the test opens the gate, then reports nothing.
pub(crate) const GATE: u8 = 5;
/// The processor panics, as a bug in a parser would.
pub(crate) const PANIC: u8 = 6;

/// Two copies, three connections evicted, four messages incomplete and five connections undecrypted.
pub(crate) const FLOWS: u8 = 7;

/// A result of kind `a`, and an error.
pub(crate) const RESULT_AND_ERROR: u8 = 8;

/// A result is a list of kinds: 0 is `a` and 1 is `b`.
/// Each metric that not every protocol counts.
pub(crate) const FLOW_METRICS: &[FlowMetric] =
    &[FlowMetric::Repeated, FlowMetric::Incomplete, FlowMetric::Undecrypted];

pub(crate) const PROTOCOL: Protocol<Vec<usize>> =
    Protocol { name: "test", flow_metrics: FLOW_METRICS, result_kinds: RESULT_KINDS };

pub(crate) const RESULT_KINDS: ResultKinds<Vec<usize>> =
    ResultKinds::new(&[("a", |result| count(result, 0)), ("b", |result| count(result, 1))]);

fn count(result: &[usize], kind: usize) -> u64 {
    result.iter().filter(|&&index| index == kind).count() as u64
}

pub(crate) struct TestProcessor {
    gate: Option<mpsc::Receiver<()>>,
    counts: FlowCounts,
    /// Whether it had packets.
    is_used: bool,
}

impl TestProcessor {
    pub(crate) fn new() -> Self {
        Self { gate: None, counts: FlowCounts::default(), is_used: false }
    }

    /// A `make` closure whose first processor (worker 0) blocks on `gate` for each `GATE` packet.
    pub(crate) fn gated(gate: mpsc::Receiver<()>) -> impl FnMut() -> Self {
        let mut gate = Some(gate);
        move || Self { gate: gate.take(), ..Self::new() }
    }
}

impl Processor for TestProcessor {
    type Output = Vec<usize>;
    type Error = String;
    type FlowCounts = [FlowCounts; 1];
    const NAME: &'static str = PROTOCOL.name;
    const PROTOCOLS: &'static [Protocol<Vec<usize>>] = &[PROTOCOL];

    fn process(&mut self, packet: &Frame) -> Result<Outcome<Vec<usize>, String>, String> {
        self.is_used = true;
        match packet.data.get(1).copied() {
            Some(NOTHING) => Ok(Outcome::Nothing),
            Some(FILTERED) => Ok(Outcome::Filtered),
            Some(RESULT_A) => Ok(Outcome::Result(vec![0])),
            Some(RESULT_AB) => Ok(Outcome::Result(vec![0, 1])),
            Some(RESULT_AND_ERROR) => {
                Ok(Outcome::ResultAndError(vec![0], "bad end of the packet".to_string()))
            }
            Some(GATE) => {
                if let Some(gate) = &self.gate {
                    let _ = gate.recv();
                }
                Ok(Outcome::Nothing)
            }
            Some(FLOWS) => {
                self.counts = FlowCounts { repeated: 2, evicted: 3, incomplete: 4, undecrypted: 5 };
                Ok(Outcome::Nothing)
            }
            Some(PANIC) => panic!("test processor panic"),
            _ => Err("bad test packet".to_string()),
        }
    }

    /// One more message incomplete.
    fn finish(&mut self) {
        if self.is_used {
            self.counts.incomplete = self.counts.incomplete.saturating_add(1);
        }
    }

    fn take_counts(&mut self) -> [FlowCounts; 1] {
        [std::mem::take(&mut self.counts)]
    }

    fn accepts(packet: &Frame) -> bool {
        Self::route(packet).is_some()
    }

    fn route(packet: &Frame) -> Option<usize> {
        match packet.data.first() {
            None | Some(&IGNORED) => None,
            Some(&route) => Some(usize::from(route)),
        }
    }
}

pub(crate) fn packet(route: u8, code: u8) -> Frame {
    Frame::new(LinkType::RawIp, vec![route, code])
}

/// A source that returns `packets`, then end of input.
pub(crate) fn source(packets: Vec<Frame>) -> impl FnMut() -> io::Result<Next> {
    let mut packets = packets.into_iter();
    move || Ok(packets.next().map_or(Next::End, Next::Packet))
}

/// Waits until `done` holds; panics after five seconds.
pub(crate) fn wait_until(mut done: impl FnMut() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() < Duration::from_secs(5), "condition not reached in time");
        thread::sleep(Duration::from_millis(1));
    }
}

/// The frames of a capture file with `bytes`.
pub(crate) fn read(bytes: &[u8]) -> (Vec<Frame>, Option<io::Error>) {
    read_opened(Capture::read(io::Cursor::new(bytes.to_vec())))
}

/// The frames of an open file, up to its end or its first error.
pub(crate) fn read_opened(opened: io::Result<Capture>) -> (Vec<Frame>, Option<io::Error>) {
    let mut frames = Vec::new();
    let mut file = match opened {
        Ok(file) => file,
        Err(e) => return (frames, Some(e)),
    };
    loop {
        match file.next_frame() {
            Ok(Next::Packet(frame)) => frames.push(frame),
            Ok(Next::Idle) => panic!("a file waits for nothing"),
            Ok(Next::End) => return (frames, None),
            Err(e) => return (frames, Some(e)),
        }
    }
}
