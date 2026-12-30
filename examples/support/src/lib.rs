mod status;

use std::fs::{self, OpenOptions};
use std::io::{self, IsTerminal};
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use clap::Subcommand;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::fmt;
use tracing_subscriber::fmt::writer::MakeWriterExt;

use status::{STATS_TARGET, StderrAboveStatus, print_above};
pub use status::{Sample, Snapshot, StatsMonitor};

/// The default of p0f (`MAX_CONN`).
pub const MAX_CONNECTIONS: usize = 1000;

#[derive(clap::Args, Debug)]
pub struct FilterOptions {
    /// Source or destination port
    #[arg(short = 'p', long = "port")]
    pub port: Option<u16>,

    #[arg(short = 'I', long = "ip")]
    pub ip: Option<String>,
}

/// How the analyzer stops after Ctrl-C or at the end of a capture file.
#[derive(clap::Args, Debug)]
pub struct ShutdownOptions {
    /// Seconds to keep capturing after Ctrl-C
    #[arg(long = "drain-delay", value_name = "SECS", default_value_t = 0)]
    pub drain_delay: u64,

    /// Seconds for parallel workers to finish queued packets after capture stops; the rest
    /// are discarded
    #[arg(long = "shutdown-timeout", value_name = "SECS", default_value_t = 5)]
    pub shutdown_timeout: u64,
}

impl ShutdownOptions {
    pub fn drain_delay(&self) -> Duration {
        Duration::from_secs(self.drain_delay)
    }

    pub fn shutdown_timeout(&self) -> Duration {
        Duration::from_secs(self.shutdown_timeout)
    }
}

/// Statistics logging.
#[derive(clap::Args, Debug)]
pub struct StatsOptions {
    /// Seconds between statistics logs (0: only at the end). On a terminal they go to the log
    /// file only
    #[arg(long = "stats-interval", value_name = "SECS", default_value_t = 10)]
    pub stats_interval: u64,
}

impl StatsOptions {
    pub fn interval(&self) -> Option<Duration> {
        (self.stats_interval > 0).then(|| Duration::from_secs(self.stats_interval))
    }
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    Live {
        #[command(subcommand)]
        mode: LiveMode,
    },
    File {
        /// Path to a pcap or pcapng file
        #[arg(short = 'f', long = "file")]
        file: String,
    },
}

#[derive(Subcommand, Debug)]
pub enum LiveMode {
    Single {
        #[arg(short = 'i', long)]
        interface: String,
    },
    Parallel {
        #[arg(short = 'i', long)]
        interface: String,

        #[arg(short = 'w', long = "workers")]
        workers: usize,

        #[arg(short = 'q', long = "queue-size", default_value = "1000")]
        queue_size: usize,
    },
}

/// Logs to stderr and appends to `log_file` (`default.log` when not given), creating its folder.
pub fn initialize_logging(log_file: Option<String>) {
    let path = Path::new(log_file.as_deref().unwrap_or("default.log"));
    if let Some(dir) = path.parent().filter(|dir| !dir.as_os_str().is_empty()) {
        if let Err(e) = fs::create_dir_all(dir) {
            eprintln!("Failed to create log folder {}: {e}", dir.display());
            std::process::exit(1);
        }
    }
    let file = match OpenOptions::new().create(true).append(true).open(path) {
        Ok(file) => Arc::new(file).with_max_level(tracing::Level::INFO),
        Err(e) => {
            eprintln!("Failed to open log file {}: {e}", path.display());
            std::process::exit(1);
        }
    };

    // Periodic statistics go to the log file only; the status block shows them.
    let stderr = (|| StderrAboveStatus).with_filter(|meta| meta.target() != STATS_TARGET);
    let writer = stderr.with_max_level(tracing::Level::INFO).and(file);
    let result = tracing::subscriber::set_global_default(
        fmt()
            .with_env_filter(EnvFilter::from_default_env())
            .with_writer(writer)
            .finish(),
    );

    if let Err(e) = result {
        eprintln!("Failed to set subscriber: {e}");
        std::process::exit(1);
    }
}

pub fn endpoint(ip: &IpAddr, port: u16) -> String {
    format!("{ip}:{port}")
}

const KIND_WIDTH: usize = 13;

#[derive(Debug, Clone, PartialEq)]
pub enum Kind {
    Syn,
    SynAck,
    MtuClient,
    MtuServer,
    UptimeClient,
    UptimeServer,
    HttpRequest,
    HttpResponse,
    Tls,
    TlsS1,
}

impl Kind {
    fn protocol(&self) -> Protocol {
        match self {
            Self::Syn
            | Self::SynAck
            | Self::MtuClient
            | Self::MtuServer
            | Self::UptimeClient
            | Self::UptimeServer => Protocol::Tcp,
            Self::HttpRequest | Self::HttpResponse => Protocol::Http,
            Self::Tls | Self::TlsS1 => Protocol::Tls,
        }
    }

    fn label(&self) -> &'static str {
        match self {
            Self::Syn => "SYN",
            Self::SynAck => "SYNACK",
            Self::MtuClient => "MTU-CLIENT",
            Self::MtuServer => "MTU-SERVER",
            Self::UptimeClient => "UPTIME-CLIENT",
            Self::UptimeServer => "UPTIME-SERVER",
            Self::HttpRequest => "REQUEST",
            Self::HttpResponse => "RESPONSE",
            Self::Tls => "JA4",
            Self::TlsS1 => "S1",
        }
    }

    /// ANSI color of the record label, so each kind is recognizable at a glance.
    fn color(&self) -> &'static str {
        match self {
            Self::Syn => "1;33",
            Self::SynAck => "1;93",
            Self::MtuClient => "1;31",
            Self::MtuServer => "31",
            Self::UptimeClient => "1;96",
            Self::UptimeServer => "1;94",
            Self::HttpRequest => "1;92",
            Self::HttpResponse => "1;91",
            Self::Tls => "1;95",
            Self::TlsS1 => "1;37",
        }
    }
}

pub fn os_match(os: Option<(&str, Option<&str>)>) -> Match {
    os.map_or(Match::Miss, |(name, variant)| Match::hit(named(name, variant)))
}

/// Matcher column for a browser or web server that may be absent.
/// An empty name falls back to the family.
pub fn product(item: Option<(&str, Option<&str>, Option<&str>)>) -> Match {
    item.map_or(Match::Miss, |(name, family, variant)| {
        let base = if name.is_empty() {
            family.unwrap_or("???")
        } else {
            name
        };
        Match::hit(named(base, variant))
    })
}

/// Matcher column for an optional link name (MTU).
pub fn link(name: Option<&str>) -> Match {
    name.map_or(Match::Miss, |name| Match::hit(name.to_string()))
}

fn named(name: &str, variant: Option<&str>) -> String {
    match variant {
        Some(variant) if !variant.is_empty() => format!("{name} {variant}"),
        _ => name.to_string(),
    }
}

#[derive(Clone, Copy)]
enum Protocol {
    Tcp,
    Http,
    Tls,
}

impl Protocol {
    fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "TCP",
            Self::Http => "HTTP",
            Self::Tls => "TLS",
        }
    }

    fn color(self) -> &'static str {
        match self {
            Self::Tcp => "1;36",
            Self::Http => "1;34",
            Self::Tls => "1;35",
        }
    }
}

/// Result shown after the observed signature.
pub enum Match {
    /// A database label. Painted when stdout is a terminal.
    Hit(String),
    /// Looked up, nothing matched (`???`).
    Miss,
    /// This record has no matcher (`—`).
    None,
}

impl Match {
    pub fn hit(text: impl Into<String>) -> Self {
        Self::Hit(text.into())
    }

    fn text(&self) -> &str {
        match self {
            Self::Hit(text) => text,
            Self::Miss => "???",
            Self::None => "—",
        }
    }

    fn color(&self) -> &'static str {
        match self {
            Self::Hit(_) => "1;32",
            Self::Miss | Self::None => "2",
        }
    }
}

/// One analysis record. The layout (columns, widths, colors) lives here.
pub struct Event {
    kind: Kind,
    from: String,
    to: String,
    signature: String,
    matched: Match,
    details: String,
    note: Option<String>,
}

impl Event {
    pub fn new(kind: Kind) -> Self {
        Self {
            kind,
            from: String::new(),
            to: String::new(),
            signature: String::new(),
            matched: Match::None,
            details: String::new(),
            note: None,
        }
    }

    pub fn flow(mut self, from: impl AsRef<str>, to: impl AsRef<str>) -> Self {
        self.from = from.as_ref().to_string();
        self.to = to.as_ref().to_string();
        self
    }

    pub fn between(
        self,
        source_ip: &IpAddr,
        source_port: u16,
        dest_ip: &IpAddr,
        dest_port: u16,
    ) -> Self {
        self.flow(endpoint(source_ip, source_port), endpoint(dest_ip, dest_port))
    }

    pub fn signature(mut self, signature: impl AsRef<str>) -> Self {
        self.signature = signature.as_ref().to_string();
        self
    }

    pub fn matched(mut self, matched: Match) -> Self {
        self.matched = matched;
        self
    }

    /// What the matcher says besides the name: the family of the system, `specific` for an exact match
    /// with a signature of one product, and the `params` of p0f (`generic`, `fuzzy (...)`...).
    pub fn details(mut self, family: Option<&str>, specific: bool, params: impl ToString) -> Self {
        let params = params.to_string();
        let details = [
            family,
            specific.then_some("specific"),
            Some(params.as_str()).filter(|params| *params != "none"),
        ];
        self.details = details.into_iter().flatten().collect::<Vec<_>>().join(", ");
        self
    }

    pub fn note(mut self, note: impl AsRef<str>) -> Self {
        self.note = Some(match self.note {
            Some(before) => format!("{before}  {}", note.as_ref()),
            None => note.as_ref().to_string(),
        });
        self
    }

    pub fn note_opt(self, note: Option<&str>) -> Self {
        match note {
            Some(note) => self.note(note),
            None => self,
        }
    }

    pub fn emit(self) {
        let protocol = self.kind.protocol();
        let mut line = format!(
            "{}  {}  {} → {}  {}  {}",
            paint(&fit(protocol.as_str(), 4), protocol.color()),
            paint(&fit(self.kind.label(), KIND_WIDTH), self.kind.color()),
            fit(&self.from, 22),
            fit(&self.to, 28),
            pad_min(&self.signature, 56),
            paint(self.matched.text(), self.matched.color()),
        );
        if !self.details.is_empty() {
            line.push_str("  ");
            line.push_str(&paint(&format!("[{}]", self.details), "33"));
        }
        if let Some(note) = &self.note {
            line.push_str("  ");
            line.push_str(&paint(note, "2"));
        }
        line.push('\n');
        print_above(&mut io::stdout(), &line);
    }
}

fn paint(text: &str, code: &str) -> String {
    if io::stdout().is_terminal() {
        format!("\x1b[{code}m{text}\x1b[0m")
    } else {
        text.to_string()
    }
}

fn pad_min(value: &str, width: usize) -> String {
    let mut padded = value.to_string();
    padded.extend(std::iter::repeat_n(' ', width.saturating_sub(value.chars().count())));
    padded
}

fn fit(value: &str, width: usize) -> String {
    let count = value.chars().count();
    if count > width {
        let keep = width.saturating_sub(1);
        let mut fitted: String = value.chars().take(keep).collect();
        fitted.push('…');
        fitted
    } else {
        let mut fitted = value.to_string();
        fitted.extend(std::iter::repeat_n(' ', width.saturating_sub(count)));
        fitted
    }
}
