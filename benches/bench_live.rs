//! Live capture of the three analyzers, sequential and parallel, on a real network interface.
//!
//! Sends many connections through one end of a virtual cable, faster than they can be read, and
//! captures on the other end with `analyze_network`. Run it with `benches/run_live.sh`, which makes
//! the cable in a network of its own: no root, and nothing is sent to the network of the machine.
//!
//! It also looks for the highest rate at which no packet is dropped.
//!
//! It fails if a packet is not accounted for: every one that is sent must be processed, or counted as
//! dropped. Also if parallel mode does not give the results of sequential mode.

mod connections;

use connections::repeat_connections;
use huginn_net_db::{Database, SharedHttpSignatureMatcher, SharedTcpSignatureMatcher};
use huginn_net_http::HuginnNetHttp;
use huginn_net_tcp as protocol;
use huginn_net_tcp::HuginnNetTcp;
use huginn_net_tcp::shared::link::{Capture, Frame, Next, Source};
use huginn_net_tls::HuginnNetTls;
use pnet::datalink::{self, Channel, Config, DataLinkSender};
use std::error::Error;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

/// Connections sent, each one of its own client.
const CONNECTIONS: usize = 10_000;
/// Few, so that an analyzer has forgotten a connection when it is sent again, also if it reads only
/// some of the packets. It would skip one that it remembers.
const MAX_CONNECTIONS: usize = 100;
/// Packets sent to check the results.
const CHECKED: usize = 10_000;
/// Workers of each mode, `None` in sequential mode.
const MODES: [Option<usize>; 4] = [None, Some(2), Some(4), Some(8)];
const SENDERS: usize = 4;
const ROUNDS: usize = 3;
/// What an analyzer needs to open the interface.
const START: Duration = Duration::from_millis(200);
const MEASURED: Duration = Duration::from_secs(1);
/// Rates tried to find the highest one without loss. Each one halves the error: with 6, it is 3% of what
/// is read when the packets come without a pause.
const RATES: usize = 6;
/// Packets that a sender sends together when it has a rate.
const TOGETHER: usize = 8;

/// The metrics that matter here. Each crate has its own type of them.
#[derive(Debug)]
struct Counts {
    processed: u64,
    /// What the system dropped.
    dropped: u64,
    results: u64,
    /// Processed by each worker. Empty in sequential mode.
    workers: Vec<u64>,
}

/// An analyzer that reads from the interface in its own thread.
struct Running {
    counts: Box<dyn Fn() -> Result<Counts>>,
    cancel: Arc<AtomicBool>,
    thread: JoinHandle<std::result::Result<(), String>>,
    results: JoinHandle<Vec<String>>,
}

impl Running {
    /// Its metrics, and its results in text, in any order.
    fn stop(self) -> Result<(Counts, Vec<String>)> {
        self.cancel.store(true, Ordering::Relaxed);
        self.thread.join().map_err(|_| "the analyzer panicked")??;
        let results = self.results.join().map_err(|_| "the results panicked")?;
        Ok(((self.counts)()?, results))
    }
}

/// How an analyzer is started.
#[derive(Clone, Copy)]
struct Mode {
    /// `None` in sequential mode.
    workers: Option<usize>,
    /// Whether the results are wanted. To write them takes longer than to get them.
    keeps_results: bool,
}

/// Starts `$analyzer` on `$interface`, as `$mode` says.
macro_rules! start {
    ($analyzer:expr, $interface:expr, $mode:expr) => {{
        let mut analyzer = $analyzer;
        if let Some(workers) = $mode.workers {
            analyzer = analyzer.with_parallel(workers)?;
        }
        let stats = analyzer.stats();
        let cancel = Arc::new(AtomicBool::new(false));
        let (stop, interface) = (Arc::clone(&cancel), $interface.to_string());
        let (sender, results) = mpsc::channel();
        let keeps_results = $mode.keeps_results;
        let results = thread::spawn(move || {
            results
                .iter()
                .filter(|_| keeps_results)
                .map(|result| format!("{result:?}"))
                .collect()
        });
        let thread = thread::spawn(move || {
            analyzer
                .analyze_network(&interface, sender, Some(stop))
                .map_err(|e| e.to_string())
        });
        let counts = move || {
            let stats = stats.snapshot();
            Ok(Counts {
                processed: stats.processed,
                dropped: stats
                    .dropped
                    .ok_or("the system does not count what it drops")?,
                results: stats.results.iter().map(|result| result.count).sum(),
                workers: stats
                    .workers
                    .iter()
                    .map(|worker| worker.processed)
                    .collect(),
            })
        };
        thread::sleep(START);
        Ok(Running { counts: Box::new(counts), cancel, thread, results })
    }};
}

type Start = Box<dyn Fn(Mode) -> Result<Running>>;

fn main() -> Result<()> {
    let (Ok(send), Ok(read)) = (std::env::var("LIVE_SEND"), std::env::var("LIVE_READ")) else {
        println!("No interfaces: run ./benches/run_live.sh");
        return Ok(());
    };
    let db = Arc::new(Database::load_default()?);
    let tcp_matcher = Arc::new(SharedTcpSignatureMatcher::from_database(&db));
    let http_matcher = Arc::new(SharedHttpSignatureMatcher::from_database(&db));
    let (tcp, http, tls) = (read.clone(), read.clone(), read);
    let protocols: [(&str, &str, Start); 3] = [
        (
            "TCP",
            "../pcap/macos_tcp_flags.pcap",
            Box::new(move |mode| {
                let analyzer = HuginnNetTcp::new(MAX_CONNECTIONS)?;
                start!(analyzer.with_matcher(tcp_matcher.clone()), tcp, mode)
            }),
        ),
        (
            "HTTP/1",
            "../pcap/http-simple-get.pcap",
            Box::new(move |mode| {
                let analyzer = HuginnNetHttp::new(MAX_CONNECTIONS)?;
                start!(analyzer.with_matcher(http_matcher.clone()), http, mode)
            }),
        ),
        (
            "TLS",
            "../pcap/tls12.pcap",
            Box::new(move |mode| start!(HuginnNetTls::new(MAX_CONNECTIONS)?, tls, mode)),
        ),
    ];

    for (name, pcap, start) in protocols {
        let packets = repeat_connections(&read_pcap(pcap)?, CONNECTIONS)?;
        println!("{name}");
        check(&start, &send, &packets)?;
        measure(&start, &send, &packets)?;
    }
    Ok(())
}

fn read_pcap(path: &str) -> Result<Vec<Frame>> {
    let mut capture = Capture::file(path)?;
    let mut frames = Vec::new();
    while let Next::Packet(frame) = capture.next_frame()? {
        frames.push(frame);
    }
    Ok(frames)
}

fn open_sender(interface: &str) -> Result<Box<dyn DataLinkSender>> {
    let interface = datalink::interfaces()
        .into_iter()
        .find(|other| other.name == interface)
        .ok_or("no interface to send")?;
    match datalink::channel(&interface, Config::default())? {
        Channel::Ethernet(sender, _) => Ok(sender),
        _ => Err("unhandled channel type".into()),
    }
}

/// Sends some connections, no more than can be read, so that no packet is lost. Parallel mode must give the same results
/// as sequential mode: with a connection split between two workers, they would be others.
fn check(start: &Start, send: &str, packets: &[Frame]) -> Result<()> {
    let packets: Vec<&Frame> = packets.iter().take(CHECKED).collect();
    let mut sequential = Vec::new();
    for workers in MODES {
        let running = start(Mode { workers, keeps_results: true })?;
        let mut sender = open_sender(send)?;
        let mut sent = 0u64;
        for some in packets.chunks(16) {
            for packet in some {
                sender.send_to(&packet.data, None).ok_or("not sent")??;
                sent = sent.saturating_add(1);
            }
            let sent_at = Instant::now();
            while (running.counts)()?.processed < sent {
                if sent_at.elapsed() > START {
                    return Err(format!("{workers:?} workers: packets lost").into());
                }
                thread::yield_now();
            }
        }
        let (counts, mut results) = running.stop()?;
        results.sort_unstable();
        if (counts.processed, counts.dropped) != (sent, 0) {
            return Err(
                format!("{workers:?} workers: not {} packets: {counts:?}", packets.len()).into()
            );
        }
        if counts.workers.contains(&0) {
            return Err(format!("a worker got no packets: {counts:?}").into());
        }
        match workers {
            None => sequential = results,
            Some(_) if results != sequential => {
                return Err(
                    format!("{workers:?} workers: not the results of sequential mode").into()
                );
            }
            Some(_) => println!(
                "  {} packets, the {} results of sequential mode, with workers that read {:?}",
                packets.len(),
                results.len(),
                counts.workers
            ),
        }
    }
    Ok(())
}

/// What happens in a second, and in the whole round.
struct Round {
    processed: f64,
    results: f64,
    /// Part of the packets that the system dropped.
    lost: f64,
    /// Packets sent, all of them processed or counted as dropped.
    sent: u64,
}

/// Sends from several threads without a pause, and measures how many packets are processed.
fn measure(start: &Start, send: &str, packets: &[Frame]) -> Result<()> {
    let mut sequential = None;
    for workers in MODES {
        let mut rounds = Vec::with_capacity(ROUNDS);
        for _ in 0..ROUNDS {
            rounds.push(round(start, send, packets, workers)?);
        }
        rounds.sort_by(|a, b| a.processed.total_cmp(&b.processed));
        let sent: u64 = rounds.iter().map(|round| round.sent).sum();
        let Round { processed, results, lost, .. } = rounds.get(ROUNDS / 2).ok_or("no rounds")?;
        let base = *sequential.get_or_insert(*processed);
        let mode = match workers {
            None => "sequential".to_string(),
            Some(workers) => format!("{workers} workers"),
        };
        let lossless = match without_loss(start, send, packets, workers, *processed)? {
            Lossless::UpTo(rate) => format!("{:.0}K pps", rate / 1e3),
            Lossless::AllSent(rate) => format!("{:.0}K pps or more", rate / 1e3),
            Lossless::None => "not at any rate tried".to_string(),
        };
        println!("  {mode:10} without loss: {lossless}");
        println!(
            "  {mode:10} {:6.0}K pps  {:.2}x   {:5.0}K results/s   {:4.1}% dropped   \
             all the {sent} packets sent are accounted for",
            processed / 1e3,
            processed / base,
            results / 1e3,
            lost * 100.0,
        );
    }
    Ok(())
}

fn round(start: &Start, send: &str, packets: &[Frame], workers: Option<usize>) -> Result<Round> {
    let running = start(Mode { workers, keeps_results: false })?;
    let (stop, sent) = (AtomicBool::new(false), AtomicU64::new(0));
    // A connection is sent by one thread, in order.
    let of_each = packets.len().div_ceil(SENDERS);
    let mut senders = Vec::with_capacity(SENDERS);
    for _ in 0..SENDERS {
        senders.push(open_sender(send)?);
    }
    let (before, after, seconds) = thread::scope(|scope| {
        for (mut sender, packets) in senders.into_iter().zip(packets.chunks(of_each)) {
            let (stop, sent) = (&stop, &sent);
            scope.spawn(move || {
                for some in packets.chunks(64).cycle() {
                    let ok = some
                        .iter()
                        .filter(|packet| matches!(sender.send_to(&packet.data, None), Some(Ok(()))))
                        .count();
                    sent.fetch_add(ok as u64, Ordering::Relaxed);
                    if stop.load(Ordering::Relaxed) {
                        return;
                    }
                }
            });
        }
        thread::sleep(START);
        let (before, from) = ((running.counts)(), Instant::now());
        thread::sleep(MEASURED);
        let (after, seconds) = ((running.counts)(), from.elapsed().as_secs_f64());
        stop.store(true, Ordering::Relaxed);
        (before, after, seconds)
    });
    // What is in the sockets is still read.
    thread::sleep(START);
    let (end, _) = running.stop()?;
    let sent = sent.into_inner();
    if end.processed.checked_add(end.dropped) != Some(sent) {
        return Err(format!("{workers:?} workers: {sent} packets sent, but {end:?}").into());
    }
    let (before, after) = (before?, after?);
    let rate = |before: u64, after: u64| after.saturating_sub(before) as f64 / seconds;
    Ok(Round {
        processed: rate(before.processed, after.processed),
        results: rate(before.results, after.results),
        lost: end.dropped as f64 / sent as f64,
        sent,
    })
}

/// The highest rate at which every packet is processed.
enum Lossless {
    UpTo(f64),
    /// The senders cannot send more.
    AllSent(f64),
    /// Some packet was dropped at every rate.
    None,
}

/// Looks for the highest rate without a dropped packet, between 0 and twice `read`, which is what the
/// mode reads when the packets come without a pause.
fn without_loss(
    start: &Start,
    send: &str,
    packets: &[Frame],
    workers: Option<usize>,
    read: f64,
) -> Result<Lossless> {
    let running = start(Mode { workers, keeps_results: false })?;
    let mut senders = Vec::with_capacity(SENDERS);
    for _ in 0..SENDERS {
        senders.push(open_sender(send)?);
    }
    let mut sent = 0u64;
    // Sends at a rate. Gives the real one, and the packets dropped.
    let mut lost_at = |rate: f64| -> Result<(f64, u64)> {
        let before = (running.counts)()?.dropped;
        let from = Instant::now();
        let now = send_at(rate, &mut senders, packets);
        let real = now as f64 / from.elapsed().as_secs_f64();
        sent = sent.saturating_add(now);
        // What the system dropped is known when there is nothing more to read.
        let sent_at = Instant::now();
        loop {
            let counts = (running.counts)()?;
            if counts.processed.checked_add(counts.dropped) == Some(sent) {
                return Ok((real, counts.dropped.saturating_sub(before)));
            }
            if sent_at.elapsed() > MEASURED {
                return Err(
                    format!("{workers:?} workers: {sent} packets sent, but {counts:?}").into()
                );
            }
            thread::sleep(Duration::from_millis(1));
        }
    };
    // Its threads are new, and the CPU is idle.
    lost_at(read / 2.0)?;
    let (mut low, mut high) = (0.0, read * 2.0);
    let mut found = Lossless::None;
    for _ in 0..RATES {
        let rate = (low + high) / 2.0;
        let (real, lost) = lost_at(rate)?;
        if lost > 0 {
            high = rate;
        } else if real < rate * 0.95 {
            found = Lossless::AllSent(real);
            break;
        } else {
            found = Lossless::UpTo(real);
            low = rate;
        }
    }
    running.stop()?;
    Ok(found)
}

/// Sends `rate` packets each second, in all, for a while. Gives how many it sent: fewer, if the senders
/// are late, as they do not hurry after that.
fn send_at(rate: f64, senders: &mut [Box<dyn DataLinkSender>], packets: &[Frame]) -> u64 {
    let pause = Duration::from_secs_f64((TOGETHER * SENDERS) as f64 / rate);
    let of_each = packets.len().div_ceil(SENDERS);
    let sent = AtomicU64::new(0);
    thread::scope(|scope| {
        for (sender, packets) in senders.iter_mut().zip(packets.chunks(of_each)) {
            let sent = &sent;
            scope.spawn(move || {
                let from = Instant::now();
                let mut next = from;
                for some in packets.chunks(TOGETHER).cycle() {
                    while Instant::now() < next {
                        std::hint::spin_loop();
                    }
                    let now = Instant::now();
                    if now.duration_since(from) > MEASURED {
                        return;
                    }
                    // A short delay is made up for, a long one would end in a burst.
                    if now.duration_since(next) > pause {
                        next = now;
                    }
                    let Some(after) = next.checked_add(pause) else {
                        return;
                    };
                    next = after;
                    let ok = some
                        .iter()
                        .filter(|packet| matches!(sender.send_to(&packet.data, None), Some(Ok(()))))
                        .count();
                    sent.fetch_add(ok as u64, Ordering::Relaxed);
                }
            });
        }
    });
    sent.into_inner()
}
