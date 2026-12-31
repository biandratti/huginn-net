//! A protocol-free processor for the shared tests.
//!
//! A test packet is `[route, code]`: the worker index, or [`IGNORED`], and what processing
//! produces.

use crate::lib::shared::link::{Capture, Frame, LinkType, Next};
use crate::lib::shared::pool::{Outcome, Processor};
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

/// Three connections evicted.
pub(crate) const EVICTED: u8 = 7;

/// A result of kind `a`, and an error.
pub(crate) const RESULT_AND_ERROR: u8 = 8;

pub(crate) struct TestProcessor {
    gate: Option<mpsc::Receiver<()>>,
    evicted: u64,
}

impl TestProcessor {
    pub(crate) fn new() -> Self {
        Self { gate: None, evicted: 0 }
    }

    /// A `make` closure whose first processor (worker 0) blocks on `gate` for each `GATE` packet.
    pub(crate) fn gated(gate: mpsc::Receiver<()>) -> impl FnMut() -> Self {
        let mut gate = Some(gate);
        move || Self { gate: gate.take(), evicted: 0 }
    }
}

impl Processor for TestProcessor {
    type Output = Vec<usize>;
    type Error = String;
    const PROTOCOL: &'static str = "test";
    const RESULT_KINDS: &'static [&'static str] = &["a", "b"];

    fn process(&mut self, packet: &Frame) -> Result<Outcome<Vec<usize>, String>, String> {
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
            Some(EVICTED) => {
                self.evicted = 3;
                Ok(Outcome::Nothing)
            }
            Some(PANIC) => panic!("test processor panic"),
            _ => Err("bad test packet".to_string()),
        }
    }

    fn take_evicted(&mut self) -> u64 {
        std::mem::take(&mut self.evicted)
    }

    fn kinds(output: &Vec<usize>, mut kind: impl FnMut(usize)) {
        output.iter().for_each(|&index| kind(index));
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
