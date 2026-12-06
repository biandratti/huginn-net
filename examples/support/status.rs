//! Statistics while the analyzer runs: a table kept at the bottom of the terminal, below the
//! results, or log lines when stdout is not a terminal.

use std::collections::HashMap;
use std::io::{self, IsTerminal, Write};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use super::{Kind, paint};

/// Target of the periodic statistics logs while the table is shown: they go to the log file
/// only, since the table already shows the statistics on the terminal.
pub const STATS_TARGET: &str = concat!(module_path!(), "::stats");

/// How often the table is redrawn.
const REFRESH: Duration = Duration::from_secs(1);

/// Width of the table's title rule (cut to the terminal's width).
const RULE_WIDTH: usize = 110;

/// The block kept at the bottom of the terminal, below the results. Results, log lines and the
/// block are written under this lock, so they never interleave. Empty: no block on screen.
static BLOCK: Mutex<Vec<String>> = Mutex::new(Vec::new());

fn block() -> MutexGuard<'static, Vec<String>> {
    BLOCK.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Erases the block. The cursor sits at the end of its last line: back to its first line, then
/// clear to the end of the screen.
fn erase(lines: &[String], out: &mut impl Write) {
    if lines.is_empty() {
        return;
    }
    let _ = write!(out, "\r");
    let up = lines.len().saturating_sub(1);
    if up > 0 {
        let _ = write!(out, "\x1b[{up}A");
    }
    let _ = write!(out, "\x1b[J");
}

/// Draws the block with line wrapping off, so each line takes one row and a narrow terminal
/// cuts it instead of breaking the block. The cursor stays at the end of its last line.
fn draw(lines: &[String], out: &mut impl Write) {
    if lines.is_empty() {
        return;
    }
    let _ = write!(out, "\x1b[?7l{}\x1b[?7h", lines.join("\n"));
}

/// Replaces the block with `lines` (empty: removes it).
fn set_block(lines: Vec<String>) {
    let mut block = block();
    let mut stdout = io::stdout().lock();
    erase(&block, &mut stdout);
    *block = lines;
    draw(&block, &mut stdout);
    let _ = stdout.flush();
}

/// Writes output above the block.
pub fn print_above(out: &mut impl Write, text: &str) {
    let block = block();
    let mut stdout = io::stdout().lock();
    erase(&block, &mut stdout);
    let _ = stdout.flush();
    let _ = out.write_all(text.as_bytes());
    let _ = out.flush();
    draw(&block, &mut stdout);
    let _ = stdout.flush();
}

/// Stderr for the log lines: each one is written above the block.
pub struct StderrAboveStatus;

impl Write for StderrAboveStatus {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        print_above(&mut io::stderr(), &String::from_utf8_lossy(buf));
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        io::stderr().flush()
    }
}

/// One value of the analyzer's metrics, as `metrics()` reports it. Each crate has its own
/// `Metric` type, so the CLIs copy its fields here.
pub struct Sample {
    pub protocol: &'static str,
    pub name: &'static str,
    pub worker: Option<usize>,
    pub result: Option<&'static str>,
    pub value: u64,
}

/// What the monitor reads at each tick: the statistics as text, for the logs, and as metrics,
/// for the table.
pub struct Snapshot {
    pub text: String,
    pub samples: Vec<Sample>,
}

/// Shows the analyzer statistics from its own thread while the analyzer runs (live capture can
/// go long without a result, so this does not wait for results), and logs them once more,
/// final and exact, on [`StatsMonitor::finish`].
///
/// When stdout is a terminal, the statistics stay in a table below the results, redrawn every
/// second, and the logs every `interval` go to the log file only. Otherwise they are logged
/// every `interval`.
pub struct StatsMonitor {
    stop: mpsc::Sender<()>,
    thread: JoinHandle<()>,
}

impl StatsMonitor {
    pub fn start<F>(interval: Option<Duration>, snapshot: F) -> Self
    where
        F: Fn() -> Snapshot + Send + 'static,
    {
        let (stop, stopped) = mpsc::channel::<()>();
        let table = io::stdout().is_terminal();
        let thread = thread::spawn(move || {
            if table {
                show_table(interval, &stopped, &snapshot);
                set_block(Vec::new());
            } else if let Some(interval) = interval {
                while let Err(RecvTimeoutError::Timeout) = stopped.recv_timeout(interval) {
                    tracing::info!("{}", snapshot().text);
                }
            } else {
                let _ = stopped.recv();
            }
            tracing::info!("{}", snapshot().text);
        });
        Self { stop, thread }
    }

    /// Stops the periodic statistics and logs the final ones. Call it once the analyzer has
    /// returned.
    pub fn finish(self) {
        drop(self.stop);
        if self.thread.join().is_err() {
            tracing::error!("statistics thread panicked");
        }
    }
}

/// Redraws the table every [`REFRESH`] until `stopped`, and logs the statistics to the log file
/// every `interval`.
fn show_table<F>(interval: Option<Duration>, stopped: &mpsc::Receiver<()>, snapshot: &F)
where
    F: Fn() -> Snapshot,
{
    let mut table = Table::new();
    let mut next_log = interval.and_then(|interval| Instant::now().checked_add(interval));
    while let Err(RecvTimeoutError::Timeout) = stopped.recv_timeout(REFRESH) {
        let snapshot = snapshot();
        if let Some(at) = next_log.filter(|at| Instant::now() >= *at) {
            tracing::info!(target: STATS_TARGET, "{}", snapshot.text);
            next_log = interval.and_then(|interval| at.checked_add(interval));
        }
        set_block(table.render(&snapshot.samples));
    }
}

/// Counters of one row: a protocol (all its workers) or one worker.
#[derive(Default)]
struct Counts {
    processed: u64,
    filtered: u64,
    errors: u64,
    dropped: u64,
    discarded: u64,
    queued: u64,
    results: Vec<(&'static str, u64)>,
}

impl Counts {
    fn add(&mut self, sample: &Sample) {
        let value = sample.value;
        match sample.name {
            "huginn_net.packets.processed" => self.processed = self.processed.saturating_add(value),
            "huginn_net.packets.filtered" => self.filtered = self.filtered.saturating_add(value),
            "huginn_net.packets.errors" => self.errors = self.errors.saturating_add(value),
            "huginn_net.packets.dropped" => self.dropped = self.dropped.saturating_add(value),
            "huginn_net.packets.discarded" => {
                self.discarded = self.discarded.saturating_add(value);
            }
            "huginn_net.queue.depth" => self.queued = self.queued.saturating_add(value),
            "huginn_net.results" => {
                let kind = sample.result.unwrap_or("?");
                match self.results.iter_mut().find(|(k, _)| *k == kind) {
                    Some((_, count)) => *count = count.saturating_add(value),
                    None => self.results.push((kind, value)),
                }
            }
            _ => {}
        }
    }
}

/// One protocol: its totals and, in parallel mode, each worker.
struct Protocol {
    name: &'static str,
    total: Counts,
    workers: Vec<(usize, Counts)>,
}

/// The statistics table. Keeps the previous counts to show the rate between two redraws.
struct Table {
    started: Instant,
    last: Instant,
    previous: HashMap<(&'static str, Option<usize>), u64>,
}

/// Column widths, shared by the header and the rows.
const NAME: usize = 6;
const PROCESSED: usize = 11;
const RATE: usize = 9;
const FILTERED: usize = 10;
const ERRORS: usize = 8;
const DROPPED: usize = 9;
const DISCARDED: usize = 11;
const QUEUED: usize = 8;

impl Table {
    fn new() -> Self {
        let now = Instant::now();
        Self { started: now, last: now, previous: HashMap::new() }
    }

    fn render(&mut self, samples: &[Sample]) -> Vec<String> {
        let protocols = group(samples);
        let workers = protocols.iter().map(|p| p.workers.len()).max().unwrap_or(0);
        let parallel = workers > 0;
        let now = Instant::now();
        let seconds = now.duration_since(self.last).as_secs_f64();
        self.last = now;

        let mode = if parallel {
            format!("parallel, {workers} workers")
        } else {
            "sequential".to_string()
        };
        let title = format!("── stats · {} · {mode} ", elapsed(now.duration_since(self.started)));
        let rule = "─".repeat(RULE_WIDTH.saturating_sub(title.chars().count()));
        let mut lines = vec![paint(&format!("{title}{rule}"), "2")];

        let mut header = format!(
            "{:<NAME$}{:>PROCESSED$}{:>RATE$}{:>FILTERED$}{:>ERRORS$}",
            "", "PROCESSED", "RATE", "FILTERED", "ERRORS"
        );
        if parallel {
            header.push_str(&format!(
                "{:>DROPPED$}{:>DISCARDED$}{:>QUEUED$}",
                "DROPPED", "DISCARDED", "QUEUED"
            ));
        }
        header.push_str("   RESULTS");
        lines.push(paint(&header, "2"));

        for protocol in &protocols {
            let (label, color) = protocol_style(protocol.name);
            let rate = self.rate(protocol.name, None, protocol.total.processed, seconds);
            let mut line =
                row(&paint(&format!("{label:<NAME$}"), color), &protocol.total, &rate, parallel);
            line.push_str("   ");
            line.push_str(&results(&protocol.total.results));
            lines.push(line);
            for (id, counts) in &protocol.workers {
                let rate = self.rate(protocol.name, Some(*id), counts.processed, seconds);
                let name = paint(&format!("{:<NAME$}", format!("  w{id}")), "2");
                lines.push(row(&name, counts, &rate, parallel));
            }
        }
        lines
    }

    /// Packets per second processed since the previous redraw, for one row.
    fn rate(
        &mut self,
        protocol: &'static str,
        worker: Option<usize>,
        processed: u64,
        seconds: f64,
    ) -> String {
        let previous = self
            .previous
            .insert((protocol, worker), processed)
            .unwrap_or(0);
        let delta = processed.saturating_sub(previous);
        if seconds <= 0.0 {
            return "-".to_string();
        }
        #[allow(clippy::cast_precision_loss)]
        let per_second = delta as f64 / seconds;
        format!("{}/s", compact(per_second))
    }
}

/// Groups the samples by protocol (in the order they come) and, in parallel mode, by worker.
fn group(samples: &[Sample]) -> Vec<Protocol> {
    let mut protocols: Vec<Protocol> = Vec::new();
    for sample in samples {
        let index = match protocols.iter().position(|p| p.name == sample.protocol) {
            Some(index) => index,
            None => {
                protocols.push(Protocol {
                    name: sample.protocol,
                    total: Counts::default(),
                    workers: Vec::new(),
                });
                protocols.len().saturating_sub(1)
            }
        };
        let Some(protocol) = protocols.get_mut(index) else {
            continue;
        };
        protocol.total.add(sample);
        if let Some(id) = sample.worker {
            match protocol.workers.iter_mut().find(|(w, _)| *w == id) {
                Some((_, counts)) => counts.add(sample),
                None => {
                    let mut counts = Counts::default();
                    counts.add(sample);
                    protocol.workers.push((id, counts));
                }
            }
        }
    }
    protocols
}

/// One table row after its name: counters right-aligned under their headers.
fn row(name: &str, counts: &Counts, rate: &str, parallel: bool) -> String {
    let mut line = format!(
        "{name}{}{rate:>RATE$}{}{}",
        paint(&format!("{:>PROCESSED$}", thousands(counts.processed)), "1"),
        quiet(counts.filtered, FILTERED),
        alarm(counts.errors, ERRORS),
    );
    if parallel {
        line.push_str(&alarm(counts.dropped, DROPPED));
        line.push_str(&alarm(counts.discarded, DISCARDED));
        let queued = format!("{:>QUEUED$}", thousands(counts.queued));
        line.push_str(&paint(&queued, if counts.queued > 0 { "1;33" } else { "2" }));
    }
    line
}

/// A counter that is bad news when it is not zero: bold red, dim at zero.
fn alarm(value: u64, width: usize) -> String {
    let text = format!("{:>width$}", thousands(value));
    paint(&text, if value > 0 { "1;31" } else { "2" })
}

/// A counter shown plainly, dim at zero.
fn quiet(value: u64, width: usize) -> String {
    let text = format!("{:>width$}", thousands(value));
    if value > 0 { text } else { paint(&text, "2") }
}

/// Results per kind, each label in the color of its rows above.
fn results(results: &[(&'static str, u64)]) -> String {
    results
        .iter()
        .map(|(kind, count)| {
            let (label, color) = result_style(kind);
            format!("{} {}", paint(label, color), paint(&thousands(*count), "1"))
        })
        .collect::<Vec<_>>()
        .join("  ")
}

fn protocol_style(protocol: &str) -> (&'static str, &'static str) {
    match protocol {
        "tcp" => ("TCP", "1;36"),
        "http" => ("HTTP", "1;34"),
        "tls" => ("TLS", "1;35"),
        _ => ("?", "1"),
    }
}

/// Label and color of a result kind: those of the result rows it counts.
fn result_style(kind: &str) -> (&'static str, &'static str) {
    let kind = match kind {
        "syn" => Kind::Syn,
        "syn_ack" => Kind::SynAck,
        "mtu" => Kind::Mtu,
        "uptime" => Kind::UptimeClient,
        "request" => Kind::HttpRequest,
        "response" => Kind::HttpResponse,
        "client_hello" => Kind::Tls,
        _ => return ("?", "1"),
    };
    let label = match kind {
        Kind::UptimeClient => "UPTIME",
        _ => kind.label(),
    };
    (label, kind.color())
}

/// `1234567` as `1,234,567`.
fn thousands(value: u64) -> String {
    let digits = value.to_string();
    let mut out = String::with_capacity(digits.len().saturating_add(digits.len() / 3));
    for (index, digit) in digits.chars().enumerate() {
        let left = digits.len().saturating_sub(index);
        if index > 0 && left % 3 == 0 {
            out.push(',');
        }
        out.push(digit);
    }
    out
}

/// `1234.0` as `1.2K`, `2500000.0` as `2.5M`.
fn compact(value: f64) -> String {
    if value >= 1_000_000.0 {
        format!("{:.1}M", value / 1_000_000.0)
    } else if value >= 1_000.0 {
        format!("{:.1}K", value / 1_000.0)
    } else {
        format!("{value:.0}")
    }
}

/// `HH:MM:SS`.
fn elapsed(duration: Duration) -> String {
    let seconds = duration.as_secs();
    format!("{:02}:{:02}:{:02}", seconds / 3600, (seconds / 60) % 60, seconds % 60)
}
