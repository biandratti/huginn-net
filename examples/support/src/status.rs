//! Live metrics: a table pinned below the results on a terminal, log lines otherwise.

use std::collections::HashMap;
use std::io::{self, IsTerminal, Write};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::{Kind, paint};

/// Log target of the periodic metrics while the table is shown. Sent to the log file only.
pub(crate) const STATS_TARGET: &str = concat!(module_path!(), "::stats");

/// How often the table is redrawn.
const REFRESH: Duration = Duration::from_secs(1);

/// Width of the title rule.
const RULE_WIDTH: usize = 132;

/// Lines of the block pinned at the bottom of the terminal. Everything printed takes this lock
/// so output never interleaves. Empty: no block.
static BLOCK: Mutex<Vec<String>> = Mutex::new(Vec::new());

fn block() -> MutexGuard<'static, Vec<String>> {
    BLOCK.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Erases the block. Expects the cursor at the end of its last line.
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

/// Draws the block with line wrapping off, so each line takes exactly one row.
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
pub(crate) fn print_above(out: &mut impl Write, text: &str) {
    let block = block();
    let mut stdout = io::stdout().lock();
    erase(&block, &mut stdout);
    let _ = stdout.flush();
    let _ = out.write_all(text.as_bytes());
    let _ = out.flush();
    draw(&block, &mut stdout);
    let _ = stdout.flush();
}

/// Stderr writer that keeps log lines above the block.
pub(crate) struct StderrAboveStatus;

impl Write for StderrAboveStatus {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        print_above(&mut io::stderr(), &String::from_utf8_lossy(buf));
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        io::stderr().flush()
    }
}

/// One metric value. Each crate has its own `Metric` type, so the CLIs copy into this.
pub struct Sample {
    pub protocol: &'static str,
    pub name: &'static str,
    pub worker: Option<usize>,
    pub result: Option<&'static str>,
    pub value: u64,
}

/// The metrics as text for the logs and as values for the table.
pub struct Snapshot {
    pub text: String,
    pub samples: Vec<Sample>,
}

/// Shows metrics from its own thread while the analyzer runs, and logs the final ones on
/// [`StatsMonitor::finish`].
///
/// On a terminal: a table redrawn every second, logs every `interval` to the log file only.
/// Otherwise: logs every `interval`.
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

    /// Stops and logs the final metrics. Call after the analyzer returns.
    pub fn finish(self) {
        drop(self.stop);
        if self.thread.join().is_err() {
            tracing::error!("statistics thread panicked");
        }
    }
}

/// Redraws the table every [`REFRESH`] until `stopped`; logs every `interval`.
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

const PROCESSED: &str = "huginn_net.packets.processed";
const RESULTS: &str = "huginn_net.results";

/// One column of the table. All of it is here: to add a metric, add its line to [`COLUMNS`]. It is shown
/// if some protocol has the metric.
struct Column {
    title: &'static str,
    width: usize,
    cell: Cell,
}

enum Cell {
    /// Packets per second.
    Rate,
    /// The count of a metric.
    Count(&'static str, Style),
}

/// How a count is painted.
#[derive(Clone, Copy)]
enum Style {
    /// Bold.
    Total,
    /// Dim at zero.
    Quiet,
    /// Dim at zero, or bold yellow.
    Waiting,
    /// Dim at zero, or bold red.
    Alarm,
}

const COLUMNS: &[Column] = &[
    column("PROCESSED", 11, Cell::Count(PROCESSED, Style::Total)),
    column("RATE", 9, Cell::Rate),
    column("IGNORED", 11, Cell::Count("huginn_net.packets.ignored", Style::Quiet)),
    column("FILTERED", 10, Cell::Count("huginn_net.packets.filtered", Style::Quiet)),
    column("ERRORS", 8, Cell::Count("huginn_net.packets.errors", Style::Alarm)),
    column("REPEATED", 10, Cell::Count("huginn_net.packets.repeated", Style::Quiet)),
    column("EVICTED", 9, Cell::Count("huginn_net.connections.evicted", Style::Alarm)),
    column("INCOMPLETE", 12, Cell::Count("huginn_net.messages.incomplete", Style::Quiet)),
    column("NO KEYS", 9, Cell::Count("huginn_net.connections.undecrypted", Style::Quiet)),
    column("DROPPED", 9, Cell::Count("huginn_net.packets.dropped", Style::Alarm)),
    column("DISCARDED", 11, Cell::Count("huginn_net.packets.discarded", Style::Alarm)),
    column("QUEUED", 8, Cell::Count("huginn_net.queue.depth", Style::Waiting)),
];

const fn column(title: &'static str, width: usize, cell: Cell) -> Column {
    Column { title, width, cell }
}

/// The columns with a value in some row.
fn columns(samples: &[Sample]) -> Vec<&'static Column> {
    COLUMNS
        .iter()
        .filter(|column| match column.cell {
            Cell::Rate => true,
            Cell::Count(metric, _) => samples.iter().any(|sample| sample.name == metric),
        })
        .collect()
}

impl Style {
    fn paint(self, value: u64, text: &str) -> String {
        match (self, value) {
            (Style::Total, _) => paint(text, "1"),
            (_, 0) => paint(text, "2"),
            (Style::Quiet, _) => text.to_string(),
            (Style::Waiting, _) => paint(text, "1;33"),
            (Style::Alarm, _) => paint(text, "1;31"),
        }
    }
}

/// The samples of one row: a protocol total or one worker.
#[derive(Default)]
struct Counts<'a>(Vec<&'a Sample>);

impl Counts<'_> {
    /// `None` if the row does not have the metric.
    fn of(&self, metric: &str) -> Option<u64> {
        self.0
            .iter()
            .filter(|sample| sample.name == metric)
            .map(|sample| sample.value)
            .reduce(u64::saturating_add)
    }

    /// Results per kind, colored like their result rows.
    fn results(&self) -> String {
        let mut kinds: Vec<(&str, u64)> = Vec::new();
        for sample in self.0.iter().filter(|sample| sample.name == RESULTS) {
            let kind = sample.result.unwrap_or("?");
            match kinds.iter_mut().find(|(k, _)| *k == kind) {
                Some((_, count)) => *count = count.saturating_add(sample.value),
                None => kinds.push((kind, sample.value)),
            }
        }
        kinds
            .iter()
            .map(|(kind, count)| {
                let (label, color) = result_style(kind);
                format!("{} {}", paint(label, color), paint(&thousands(*count), "1"))
            })
            .collect::<Vec<_>>()
            .join("  ")
    }
}

/// A protocol's totals and, in parallel mode, its workers.
struct Protocol<'a> {
    name: &'static str,
    total: Counts<'a>,
    workers: Vec<(usize, Counts<'a>)>,
}

/// Keeps the previous counts to compute rates.
struct Table {
    started: Instant,
    last: Instant,
    previous: HashMap<(&'static str, Option<usize>), u64>,
}

/// Width of the names of the rows.
const NAME: usize = 6;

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

        let mut header = " ".repeat(NAME);
        let columns = columns(samples);
        for Column { title, width, .. } in &columns {
            header.push_str(&format!("{title:>width$}"));
        }
        header.push_str("   RESULTS");
        lines.push(paint(&header, "2"));

        for protocol in &protocols {
            let (label, color) = protocol_style(protocol.name);
            let rate = self.rate(protocol.name, None, protocol.total.of(PROCESSED), seconds);
            let mut line =
                row(&paint(&format!("{label:<NAME$}"), color), &protocol.total, &rate, &columns);
            line.push_str("   ");
            line.push_str(&protocol.total.results());
            lines.push(line);
            for (id, counts) in &protocol.workers {
                let rate = self.rate(protocol.name, Some(*id), counts.of(PROCESSED), seconds);
                let name = paint(&format!("{:<NAME$}", format!("  w{id}")), "2");
                lines.push(row(&name, counts, &rate, &columns));
            }
        }
        lines
    }

    /// Packets per second since the previous redraw.
    fn rate(
        &mut self,
        protocol: &'static str,
        worker: Option<usize>,
        processed: Option<u64>,
        seconds: f64,
    ) -> String {
        let Some(processed) = processed else {
            return "-".to_string();
        };
        let previous = self
            .previous
            .insert((protocol, worker), processed)
            .unwrap_or(0);
        let delta = processed.saturating_sub(previous);
        if seconds <= 0.0 {
            return "-".to_string();
        }
        let per_second = delta as f64 / seconds;
        format!("{}/s", compact(per_second))
    }
}

/// Groups samples by protocol, then by worker.
fn group(samples: &[Sample]) -> Vec<Protocol<'_>> {
    let mut protocols: Vec<Protocol<'_>> = Vec::new();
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
        protocol.total.0.push(sample);
        if let Some(id) = sample.worker {
            match protocol.workers.iter_mut().find(|(w, _)| *w == id) {
                Some((_, counts)) => counts.0.push(sample),
                None => protocol.workers.push((id, Counts(vec![sample]))),
            }
        }
    }
    protocols
}

/// One table row, after its name.
fn row(name: &str, counts: &Counts<'_>, rate: &str, columns: &[&Column]) -> String {
    let mut line = name.to_string();
    for &&Column { width, ref cell, .. } in columns {
        match cell {
            Cell::Rate => line.push_str(&format!("{rate:>width$}")),
            Cell::Count(metric, style) => line.push_str(&match counts.of(metric) {
                Some(count) => style.paint(count, &format!("{:>width$}", thousands(count))),
                // It does not count it.
                None => paint(&format!("{:>width$}", "-"), "2"),
            }),
        }
    }
    line
}

fn protocol_style(protocol: &str) -> (&'static str, &'static str) {
    match protocol {
        "tcp" => ("TCP", "1;36"),
        "http" => ("HTTP", "1;34"),
        "tls" => ("TLS", "1;35"),
        _ => ("?", "1"),
    }
}

/// Label and color of a result kind, matching its result rows.
fn result_style(kind: &str) -> (&'static str, &'static str) {
    let kind = match kind {
        "syn" => Kind::Syn,
        "syn_ack" => Kind::SynAck,
        "client_mtu" => Kind::MtuClient,
        "server_mtu" => Kind::MtuServer,
        "client_uptime" => Kind::UptimeClient,
        "server_uptime" => Kind::UptimeServer,
        "request" => Kind::HttpRequest,
        "response" => Kind::HttpResponse,
        "client_hello" => Kind::Tls,
        _ => return ("?", "1"),
    };
    (kind.label(), kind.color())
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
