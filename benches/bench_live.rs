//! Live capture of the four analyzers, sequential and parallel, on a real network interface.
//!
//! Sends many connections through one end of a virtual cable and captures on the other end with
//! `analyze_network`. For each load, counts the fingerprints that are right, incomplete, missing and
//! wrong: with more workers, fewer packets are lost, and fewer fingerprints with them.
//!
//! Run it with `benches/run_live.sh`, which makes the cable in a network of its own: no root, and
//! nothing is sent to the network of the machine. `tcp`, `http`, `tls` or `all` after it gives only that one:
//! `all` is `HuginnNet`, which reads the three protocols.
//! With `check`, it only looks at whether every mode gives the same, and measures nothing: for the CI.
//!
//! It fails if a packet is not accounted for: every one that is sent must be processed, or counted as
//! dropped. Also if a worker gets no packets, or if parallel mode does not give the results of sequential
//! mode.

mod utils {
    pub(crate) mod connections;
    pub(crate) mod paint;
    pub(crate) mod report;
}

use huginn_net::{AnalyzerStats, HuginnNet, HuginnNetStats};
use huginn_net_db::{Database, SharedHttpSignatureMatcher, SharedTcpSignatureMatcher};
use huginn_net_http::HuginnNetHttp;
use huginn_net_tcp as protocol;
use huginn_net_tcp::HuginnNetTcp;
use huginn_net_tcp::shared::link::Frame;
use huginn_net_tls::HuginnNetTls;
use pnet::datalink::{self, Channel, Config, DataLinkSender};
use std::collections::HashSet;
use std::error::Error;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use utils::connections::{Connections, OPEN, thousands};
use utils::paint::{GREEN, RED, YELLOW, paint};
use utils::report::{self, Cell, Unit};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

/// Connections, each one of its own client. After the last one, the first is sent again.
const CONNECTIONS: usize = 12_000;
/// More than the ones that are open, and few, so that an analyzer has forgotten a connection when it is
/// sent again. It would skip one that it remembers.
const MAX_CONNECTIONS: usize = 200;
/// Workers of each mode, `None` in sequential mode.
const MODES: [Option<usize>; 4] = [None, Some(2), Some(4), Some(8)];
const SENDERS: usize = 4;
/// Packets that a sender sends together.
const TOGETHER: usize = 8;
/// What an analyzer needs to open the interface.
const START: Duration = Duration::from_millis(500);
/// More than it takes to process a few packets, also on a busy machine.
const LATE: Duration = Duration::from_secs(5);
/// How long each load is sent.
const MEASURED: Duration = Duration::from_secs(1);
/// A packet is counted before its result is sent.
const LAST_RESULT: Duration = Duration::from_millis(20);

/// How many packets are sent each second.
#[derive(Clone, Copy)]
struct Load {
    name: &'static str,
    rate: f64,
}

/// What 1, 5 and 10 Gbps are with full-size packets, of 1,500 bytes. The ones sent are smaller.
const NETWORK: [Load; 3] = [
    Load { name: " 81K packets/s", rate: 81_274.0 },
    Load { name: "406K packets/s", rate: 406_370.0 },
    Load { name: "813K packets/s", rate: 812_740.0 },
];
/// Every packet is a ClientHello.
const HANDSHAKES: [Load; 3] = [
    Load { name: " 10K handshakes/s", rate: 10_000.0 },
    Load { name: " 50K handshakes/s", rate: 50_000.0 },
    Load { name: "100K handshakes/s", rate: 100_000.0 },
];

/// `part` of `all` in percent, cut and not rounded: it is 100 only if nothing is missing.
fn percent(part: u64, all: u64) -> f64 {
    (part as f64 / all as f64 * 10_000.0).floor() / 100.0
}

/// The metrics that matter here. Each crate has its own type of them.
#[derive(Debug)]
struct Counts {
    processed: u64,
    /// What the system dropped.
    dropped: u64,
    /// What each worker processed, and what it did not read in time. Empty in sequential mode.
    workers: Vec<u64>,
}

/// An analyzer that reads from the interface in its own thread.
struct Running {
    counts: Box<dyn Fn() -> Result<Counts>>,
    /// The results since the last call, in text, in any order.
    results: Box<dyn Fn() -> Vec<String>>,
    cancel: Arc<AtomicBool>,
    thread: JoinHandle<std::result::Result<(), String>>,
}

impl Running {
    /// Gives the results since the last time that they were taken.
    fn stop(self) -> Result<Vec<String>> {
        self.cancel.store(true, Ordering::Relaxed);
        self.thread.join().map_err(|_| "the analyzer panicked")??;
        Ok((self.results)())
    }
}

/// Starts `$analyzer` on `$interface`, with `$workers`, `None` in sequential mode. `$stats` gives its
/// metrics.
macro_rules! start {
    ($analyzer:expr, $interface:expr, $workers:expr) => {
        start!($analyzer, $interface, $workers, Ok)
    };
    ($analyzer:expr, $interface:expr, $workers:expr, $stats:expr) => {{
        let mut analyzer = $analyzer;
        if let Some(workers) = $workers {
            analyzer = analyzer.with_parallel(workers)?;
        }
        let stats = analyzer.stats();
        let cancel = Arc::new(AtomicBool::new(false));
        let (stop, interface) = (Arc::clone(&cancel), $interface.to_string());
        let (sender, results) = mpsc::channel();
        let thread = thread::spawn(move || {
            analyzer
                .analyze_network(&interface, sender, Some(stop))
                .map_err(|e| e.to_string())
        });
        let counts = move || {
            let stats: Result<_> = $stats(stats.snapshot());
            let stats = stats?;
            Ok(Counts {
                processed: stats.processed,
                dropped: stats
                    .dropped
                    .ok_or("the system does not count what it drops")?,
                workers: stats
                    .workers
                    .iter()
                    .map(|worker| Some(worker.processed.saturating_add(worker.dropped?)))
                    .collect::<Option<_>>()
                    .ok_or("the system does not count what it drops")?,
            })
        };
        let results = move || {
            results
                .try_iter()
                .map(|result| format!("{result:?}"))
                .collect()
        };
        thread::sleep(START);
        Ok(Running { counts: Box::new(counts), results: Box::new(results), cancel, thread })
    }};
}

/// Every protocol processes the same packets.
fn first_protocol(stats: HuginnNetStats) -> Result<AnalyzerStats> {
    Ok(stats.tcp.ok_or("TCP is not enabled")?)
}

type Start = Box<dyn Fn(Option<usize>) -> Result<Running>>;

fn main() -> Result<()> {
    let (Ok(send), Ok(read)) = (std::env::var("LIVE_SEND"), std::env::var("LIVE_READ")) else {
        println!("No interfaces: run ./benches/run_live.sh");
        return Ok(());
    };
    let db = Arc::new(Database::load_default()?);
    let tcp_matcher = Arc::new(SharedTcpSignatureMatcher::from_database(&db));
    let http_matcher = Arc::new(SharedHttpSignatureMatcher::from_database(&db));
    let (tcp, http, tls, all) = (read.clone(), read.clone(), read.clone(), read);
    let protocols: [(&str, &str, [Load; 3], Start); 4] = [
        (
            "TCP",
            "../pcap/macos_tcp_flags.pcap",
            NETWORK,
            Box::new(move |workers| {
                let analyzer = HuginnNetTcp::new(MAX_CONNECTIONS)?;
                start!(analyzer.with_matcher(tcp_matcher.clone()), tcp, workers)
            }),
        ),
        (
            "HTTP/1",
            "../pcap/http-simple-get.pcap",
            NETWORK,
            Box::new(move |workers| {
                let analyzer = HuginnNetHttp::new(MAX_CONNECTIONS)?;
                start!(analyzer.with_matcher(http_matcher.clone()), http, workers)
            }),
        ),
        (
            "TLS",
            "../pcap/tls12.pcap",
            HANDSHAKES,
            Box::new(move |workers| start!(HuginnNetTls::new(MAX_CONNECTIONS)?, tls, workers)),
        ),
        (
            "All",
            "../pcap/http-simple-get.pcap",
            NETWORK,
            Box::new(move |workers| {
                let analyzer = HuginnNet::new(MAX_CONNECTIONS)?;
                start!(analyzer.with_database(db.clone()), all, workers, first_protocol)
            }),
        ),
    ];

    // Cargo adds options of its own.
    let (only_check, only): (Vec<String>, Vec<String>) = std::env::args()
        .skip(1)
        .filter(|name| !name.starts_with("--"))
        .partition(|name| name == "check");
    let mut checked = 0usize;
    let mut cells = Vec::new();
    for (name, pcap, loads, start) in protocols {
        if !only.is_empty()
            && !only
                .iter()
                .any(|only| name.to_lowercase().starts_with(only))
        {
            continue;
        }
        let Connections { packets, packets_each } = Connections::of(pcap, CONNECTIONS)?;
        println!("\n{name}");
        let known = check(&start, &send, &packets)?;
        checked = checked.saturating_add(1);
        if !only_check.is_empty() {
            continue;
        }
        let bench = Bench {
            incomplete: known
                .iter()
                .filter_map(|result| without_syn(result))
                .collect(),
            known,
            start,
            send: &send,
            packets: &packets,
            packets_each,
        };
        cells.extend(bench.run(name, &loads)?);
    }
    if checked == 0 {
        return Err(format!("no protocol is {only:?}").into());
    }
    if !only_check.is_empty() {
        return Ok(());
    }
    report::finish(&cells)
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

/// Sends every connection, no faster than it is read, so that no packet is lost. Gives the results. All
/// the modes must give the same: with a connection split between two workers, they would be others.
fn check(start: &Start, send: &str, packets: &[Frame]) -> Result<HashSet<String>> {
    let mut sequential = Vec::new();
    for workers in MODES {
        let running = start(workers)?;
        let mut sender = open_sender(send)?;
        let mut sent = 0u64;
        for some in packets.chunks(16) {
            for packet in some {
                sender.send_to(&packet.data, None).ok_or("not sent")??;
                sent = sent.saturating_add(1);
            }
            let sent_at = Instant::now();
            while (running.counts)()?.processed < sent {
                if sent_at.elapsed() > LATE {
                    return Err(format!("{workers:?} workers: packets lost").into());
                }
                thread::yield_now();
            }
        }
        let counts = (running.counts)()?;
        let mut results = running.stop()?;
        results.sort_unstable();
        if (counts.processed, counts.dropped) != (sent, 0) {
            return Err(format!("{workers:?} workers: {sent} packets sent, but {counts:?}").into());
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
            Some(_) => {}
        }
    }
    let given = sequential.len();
    let known: HashSet<String> = sequential.into_iter().collect();
    if known.len() != given || given == 0 || given % CONNECTIONS != 0 {
        return Err(format!("{given} results, {} of them different", known.len()).into());
    }
    println!(
        "  {} {} connections sent slowly: every mode gave the same {} fingerprints\n",
        paint(GREEN, "ok"),
        thousands(CONNECTIONS as u64),
        thousands(given as u64)
    );
    Ok(known)
}

/// The result of a SYN+ACK when its SYN was lost: the same, but it does not say the MSS of the client.
/// `None` if the result does not have it.
fn without_syn(result: &str) -> Option<String> {
    let (before, mss) = result.split_once("peer_mss: Some(")?;
    let (_, after) = mss.split_once(')')?;
    Some(format!("{before}peer_mss: None{after}"))
}

/// What is sent, and what it must give.
struct Bench<'a> {
    start: Start,
    send: &'a str,
    packets: &'a [Frame],
    /// Packets of each connection.
    packets_each: usize,
    /// The result of every connection.
    known: HashSet<String>,
    /// The results that say less, because another packet was lost.
    incomplete: HashSet<String>,
}

impl Bench<'_> {
    /// Prints what each load gave. For the report, gives the part of the fingerprints that is right.
    fn run(&self, protocol: &str, loads: &[Load]) -> Result<Vec<Cell>> {
        println!(
            "  {:10} | {:17} | {:23} | {:>16} | {:>17} | {:>10} | {:>8} | {:>7}",
            "Mode",
            "Load",
            "% of each worker",
            "Packets lost",
            "Fingerprints ok",
            "Incomplete",
            "Missing",
            "Wrong"
        );
        println!("  {}", "-".repeat(129));
        let mut cells = Vec::new();
        for workers in MODES {
            let mut session = Session::open(self, workers)?;
            let mut name = mode_name(workers);
            for load in loads {
                let given = session.send(load.rate)?;
                given.print(&name, load);
                name.clear();
                cells.push(Cell {
                    protocol: protocol.to_string(),
                    table: "Fingerprints ok, live".to_string(),
                    row: load.name.to_string(),
                    column: mode_name(workers),
                    unit: Unit::Percent,
                    value: given.right as f64 / given.expected as f64 * 100.0,
                });
            }
            session.running.stop()?;
        }
        Ok(cells)
    }
}

fn mode_name(workers: Option<usize>) -> String {
    match workers {
        None => "1 thread".to_string(),
        Some(workers) => format!("{workers} workers"),
    }
}

/// What a load gave.
struct Given {
    /// Packets sent each second.
    rate: f64,
    sent: u64,
    lost: u64,
    /// Packets for each worker. Empty in sequential mode.
    shares: Vec<u64>,
    /// Fingerprints of the connections sent.
    expected: u64,
    right: u64,
    /// Given, but saying less.
    incomplete: u64,
    /// Not one of the fingerprints of the connections sent, or more times than it was sent.
    wrong: u64,
}

impl Given {
    fn is_perfect(&self) -> bool {
        self.right == self.expected && self.wrong == 0
    }

    fn part_right(&self) -> f64 {
        percent(self.right, self.expected)
    }

    /// Green if every fingerprint is right, yellow if it is nearly so.
    fn paint(&self, text: &str) -> String {
        let color = if self.is_perfect() {
            GREEN
        } else if self.part_right() >= 99.0 && self.wrong == 0 {
            YELLOW
        } else {
            RED
        };
        paint(color, text)
    }

    fn print(&self, mode: &str, load: &Load) {
        let right = self.part_right();
        let missing = self
            .expected
            .saturating_sub(self.right)
            .saturating_sub(self.incomplete);
        let fingerprints = format!(
            "{:>9} {right:>6.2}% | {:>10} | {:>8} | {:>7}",
            thousands(self.right),
            thousands(self.incomplete),
            thousands(missing),
            thousands(self.wrong)
        );
        let lost = self.lost as f64 / self.sent as f64 * 100.0;
        let shares: Vec<String> = self
            .shares
            .iter()
            .map(|&packets| format!("{:.0}", packets as f64 / self.sent as f64 * 100.0))
            .collect();
        println!(
            "  {mode:10} | {:17} | {:23} | {:>9} {lost:>5.1}% | {}{}",
            load.name,
            shares.join(" "),
            thousands(self.lost),
            self.paint(&fingerprints),
            if self.rate < load.rate * 0.95 {
                format!("   only {:.0}K pps sent", self.rate / 1e3)
            } else {
                String::new()
            }
        );
    }
}

/// An analyzer, and who sends to it.
struct Session<'a> {
    bench: &'a Bench<'a>,
    workers: Option<usize>,
    running: Running,
    senders: Vec<Box<dyn DataLinkSender>>,
    /// Packets sent until now.
    sent: u64,
    /// The next connection of each sender.
    next: usize,
}

impl<'a> Session<'a> {
    fn open(bench: &'a Bench<'a>, workers: Option<usize>) -> Result<Self> {
        let mut senders = Vec::with_capacity(SENDERS);
        for _ in 0..SENDERS {
            senders.push(open_sender(bench.send)?);
        }
        let running = (bench.start)(workers)?;
        let mut session = Self { bench, workers, running, senders, sent: 0, next: 0 };
        // Its threads are new, and the CPU is idle.
        session.send(10_000.0)?;
        Ok(session)
    }

    /// Sends whole connections at `rate`, and waits for what they give.
    fn send(&mut self, rate: f64) -> Result<Given> {
        let Bench { packets, packets_each, known, .. } = self.bench;
        let share = packets.len().div_ceil(SENDERS);
        let connections =
            rate * MEASURED.as_secs_f64() / packets_each.saturating_mul(SENDERS) as f64;
        // Only whole groups of connections.
        let connections = (connections.ceil() as usize).next_multiple_of(OPEN);
        let from = self.next.saturating_mul(*packets_each);
        let count = connections.saturating_mul(*packets_each);
        self.next = self.next.saturating_add(connections) % (CONNECTIONS / SENDERS);
        let to_send: Vec<Vec<&Frame>> = packets
            .chunks(share)
            .map(|share| share.iter().cycle().skip(from).take(count).collect())
            .collect();
        let before = (self.running.counts)()?;

        let pause = Duration::from_secs_f64((TOGETHER * SENDERS) as f64 / rate);
        let started = Instant::now();
        thread::scope(|scope| {
            let threads: Vec<_> = self
                .senders
                .iter_mut()
                .zip(&to_send)
                .map(|(sender, packets)| scope.spawn(move || send_all(sender, packets, pause)))
                .collect();
            for thread in threads {
                thread.join().map_err(|_| "a sender panicked")??;
            }
            Ok::<(), Box<dyn Error>>(())
        })?;
        let sent = count.saturating_mul(SENDERS) as u64;
        let rate = sent as f64 / started.elapsed().as_secs_f64();
        self.sent = self.sent.saturating_add(sent);

        // What the system dropped is known when there is nothing more to read.
        let waiting = Instant::now();
        let after = loop {
            let counts = (self.running.counts)()?;
            if counts.processed.checked_add(counts.dropped) == Some(self.sent) {
                break counts;
            }
            if waiting.elapsed() > MEASURED {
                let (workers, sent) = (self.workers, self.sent);
                return Err(
                    format!("{workers:?} workers: {sent} packets sent, but {counts:?}").into()
                );
            }
            thread::sleep(Duration::from_millis(1));
        };
        thread::sleep(LAST_RESULT);

        let shares: Vec<u64> = after
            .workers
            .iter()
            .zip(&before.workers)
            .map(|(after, before)| after.saturating_sub(*before))
            .collect();
        if shares.contains(&0) {
            return Err(format!("a worker got no packets: {shares:?}").into());
        }

        let results = (self.running.results)();
        let of_each = known.len() / CONNECTIONS;
        let expected = connections.saturating_mul(SENDERS).saturating_mul(of_each) as u64;
        let count = |some: &HashSet<String>| {
            results
                .iter()
                .filter(|result| some.contains(*result))
                .count() as u64
        };
        let (right, incomplete) = (count(known).min(expected), count(&self.bench.incomplete));
        Ok(Given {
            rate,
            sent,
            lost: after.dropped.saturating_sub(before.dropped),
            shares,
            expected,
            right,
            incomplete,
            wrong: (results.len() as u64)
                .saturating_sub(right)
                .saturating_sub(incomplete),
        })
    }
}

/// Sends `packets`, some of them together and then a pause.
fn send_all(
    sender: &mut Box<dyn DataLinkSender>,
    packets: &[&Frame],
    pause: Duration,
) -> std::result::Result<(), String> {
    let mut next = Instant::now();
    for some in packets.chunks(TOGETHER) {
        while Instant::now() < next {
            std::hint::spin_loop();
        }
        // A short delay is made up for, a long one would end in a burst.
        let now = Instant::now();
        if now.duration_since(next) > pause {
            next = now;
        }
        next = next.checked_add(pause).ok_or("the clock ended")?;
        for packet in some {
            match sender.send_to(&packet.data, None) {
                Some(Ok(())) => {}
                other => return Err(format!("not sent: {other:?}")),
            }
        }
    }
    Ok(())
}
