#[cfg(all(feature = "db", feature = "tcp-syn", feature = "http-p0f-request"))]
#[doc(hidden)]
pub mod observed_os;

use crate::error::HuginnNetError;
use crate::output::FingerprintResult;
use crate::process::{self, CapturedPacket, ObservablePackage, ProtocolErrors, StageError};
use crate::stats::{HuginnNetStatsHandle, ProtocolCounters, ResultCounts};
#[cfg(any(
    feature = "http-p0f-request",
    feature = "http-p0f-response",
    feature = "http-akamai"
))]
use huginn_net_http::HttpMatcher;
#[cfg(any(feature = "http-p0f-request", feature = "http-akamai"))]
use huginn_net_http::ObservedOsInput;
use huginn_net_http::http_process::{HttpFlows, HttpProcessors};
#[cfg(any(feature = "http-p0f-request", feature = "http-akamai"))]
use huginn_net_http::process::request_output;
#[cfg(feature = "http-p0f-response")]
use huginn_net_http::process::response_output;
use huginn_net_tcp::ConnectionTracker;
#[cfg(any(feature = "tcp-syn", feature = "tcp-syn-ack", feature = "tcp-mtu"))]
use huginn_net_tcp::matcher_api::TcpMatcher;
#[cfg(any(feature = "tcp-mtu", feature = "tcp-uptime"))]
use huginn_net_tcp::output::HostRole;
#[cfg(feature = "tcp-mtu")]
use huginn_net_tcp::process::mtu_output;
#[cfg(feature = "tcp-syn-ack")]
use huginn_net_tcp::process::syn_ack_output;
#[cfg(feature = "tcp-syn")]
use huginn_net_tcp::process::syn_output;
#[cfg(feature = "tcp-uptime")]
use huginn_net_tcp::process::uptime_output;
use huginn_net_tls::output::TlsClientOutput;
use std::io;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::mpsc::Sender;
use std::time::Duration;
use tracing::debug;

#[cfg(feature = "db")]
use huginn_net_db::Database;

#[cfg(any(feature = "http-p0f-request", feature = "http-akamai"))]
pub use huginn_net_http::observable::ObservableHttpRequest;
#[cfg(feature = "http-p0f-response")]
pub use huginn_net_http::observable::ObservableHttpResponse;
pub use huginn_net_tcp::observable::ObservableTcp;
use huginn_net_tcp::shared::link::{Capture, Frame, may_be_tcp};
use huginn_net_tcp::shared::shutdown::run_capture;
use huginn_net_tcp::{FilterConfig, InvalidConfig};
pub use huginn_net_tls::ObservableTlsClient;

/// Configuration for protocol analysis
#[derive(Debug, Clone)]
pub struct AnalysisConfig {
    /// Enable HTTP protocol analysis
    pub http_enabled: bool,
    /// Enable TCP protocol analysis
    pub tcp_enabled: bool,
    /// Enable TLS protocol analysis
    pub tls_enabled: bool,
    /// Enable fingerprint matching against the database. When false, all quality matched results will be Disabled.
    pub matcher_enabled: bool,
}

impl AnalysisConfig {
    /// An analyzer without protocols would never give a result.
    fn check(&self) -> Result<(), HuginnNetError> {
        if self.tcp_enabled || self.http_enabled || self.tls_enabled {
            Ok(())
        } else {
            Err(HuginnNetError::NoProtocol)
        }
    }
}

impl Default for AnalysisConfig {
    fn default() -> Self {
        Self { http_enabled: true, tcp_enabled: true, tls_enabled: true, matcher_enabled: true }
    }
}

/// A multi-protocol passive fingerprinting analyzer: TCP (p0f-style), HTTP, and TLS (JA4).
///
/// Combines all three protocols in a single sequential pass over each packet,
/// sending a unified [`FingerprintResult`] for each packet with at least one
/// fingerprint. For single-protocol high-throughput use cases, prefer the individual crates
/// (`huginn-net-tcp`, `huginn-net-http`, `huginn-net-tls`) which support
/// parallel worker pools.
///
/// # Examples
///
/// **With p0f database, TCP + HTTP matching enabled (requires `db` feature):**
///
/// ```no_run
/// # #[cfg(feature = "db")]
/// use huginn_net::{Database, HuginnNet};
/// use std::sync::mpsc;
///
/// # #[cfg(all(feature = "db", feature = "tcp-syn", feature = "http-p0f-request"))]
/// fn main() -> Result<(), Box<dyn std::error::Error>> {
///     let db = Database::load_default()?;
///     let (tx, rx) = mpsc::channel();
///     HuginnNet::new(Some(&db), 1000, None)?.analyze_file("capture.pcap", tx, None)?;
///     for result in rx {
///         if let Some(syn) = result.tcp_syn { println!("{syn}"); }
///         for req in result.http_requests { println!("{req}"); }
///         if let Some(tls) = result.tls_client { println!("{tls}"); }
///     }
///     Ok(())
/// }
/// # #[cfg(not(all(feature = "db", feature = "tcp-syn", feature = "http-p0f-request")))]
/// # fn main() {}
/// ```
///
/// **Observation-only, no database, all protocols, matching disabled:**
///
/// ```no_run
/// use huginn_net::{AnalysisConfig, HuginnNet};
/// use std::sync::mpsc;
///
/// # #[cfg(feature = "db")]
/// fn main() -> Result<(), Box<dyn std::error::Error>> {
///     let config = AnalysisConfig { matcher_enabled: false, ..Default::default() };
///     let (tx, rx) = mpsc::channel();
///     HuginnNet::new(None, 1000, Some(config))?.analyze_file("capture.pcap", tx, None)?;
///     Ok(())
/// }
/// # #[cfg(not(feature = "db"))]
/// # fn main() {}
/// ```
///
/// **With metrics:**
///
/// ```no_run
/// use huginn_net::{AnalysisConfig, HuginnNet};
/// use std::sync::mpsc;
///
/// # #[cfg(feature = "db")]
/// fn main() -> Result<(), Box<dyn std::error::Error>> {
///     let config = AnalysisConfig { matcher_enabled: false, ..Default::default() };
///     let mut analyzer = HuginnNet::new(None, 1000, Some(config))?;
///     let stats = analyzer.stats(); // readable from any thread
///     let (tx, rx) = mpsc::channel();
///     analyzer.analyze_file("capture.pcap", tx, None)?;
///     println!("{}", stats.snapshot()); // one line per protocol
///     Ok(())
/// }
/// # #[cfg(not(feature = "db"))]
/// # fn main() {}
/// ```
pub struct HuginnNet<'a> {
    /// Matches TCP with the database. `None` if [`AnalysisConfig::matcher_enabled`] or
    /// [`AnalysisConfig::tcp_enabled`] is off: the results say that matching is disabled.
    #[cfg(feature = "db")]
    pub tcp_matcher: Option<huginn_net_db::TcpSignatureMatcher<'a>>,
    /// Matches HTTP with the database. `None` if [`AnalysisConfig::matcher_enabled`] or
    /// [`AnalysisConfig::http_enabled`] is off: the results say that matching is disabled.
    #[cfg(feature = "db")]
    pub http_matcher: Option<huginn_net_db::HttpSignatureMatcher<'a>>,
    connection_tracker: ConnectionTracker,
    http_flows: HttpFlows,
    #[cfg(any(feature = "http-p0f-request", feature = "http-akamai"))]
    all_http_requests: bool,
    #[cfg(feature = "http-keylog")]
    keylog: Option<huginn_net_http::KeyLog>,
    http_processors: HttpProcessors,
    tls_flows: huginn_net_tls::TlsFlows,
    #[cfg(all(feature = "db", feature = "tcp-syn", feature = "http-p0f-request"))]
    observed_os: observed_os::ObservedOsCache,
    pub(crate) config: AnalysisConfig,
    max_connections: NonZeroUsize,
    filter_config: Option<FilterConfig>,
    drain_delay: Duration,
    counters: ProtocolCounters,
    #[cfg(not(feature = "db"))]
    _lifetime: std::marker::PhantomData<&'a ()>,
}

impl<'a> HuginnNet<'a> {
    /// Creates a new instance of `HuginnNet` with database-backed matchers.
    ///
    /// # Parameters
    /// - `database`: Optional reference to the database containing known TCP/Http signatures from p0f.
    ///   Only loaded if `matcher_enabled` is true and HTTP or TCP analysis is enabled.
    ///   Not needed for TLS-only analysis or when fingerprint matching is disabled.
    /// - `max_connections`: The maximum number of connections to maintain in the connection tracker, HTTP flows and TLS flows.
    /// - `config`: Optional configuration specifying which protocols to analyze. If None, uses default (all enabled).
    ///   When `matcher_enabled` is false, the database won't be loaded and no signature matching will be performed.
    ///
    /// # Returns
    /// A new `HuginnNet` instance initialized with the given database, max connections, and configuration.
    ///
    /// # Errors
    /// `InvalidConfig` if `max_connections` is zero, `NoProtocol` if no protocol is enabled, `NoDatabase` if `matcher_enabled` is true but no database is provided.
    ///
    /// Available only with the `db` feature. Without
    /// `db`, use `HuginnNet::new_observable` for an observation-only
    /// analyzer (no p0f matching).
    #[cfg(feature = "db")]
    pub fn new(
        database: Option<&'a Database>,
        max_connections: usize,
        config: Option<AnalysisConfig>,
    ) -> Result<Self, HuginnNetError> {
        let max_connections =
            NonZeroUsize::new(max_connections).ok_or(InvalidConfig::ZeroMaxConnections)?;
        let config = config.unwrap_or_default();
        config.check()?;

        if config.matcher_enabled
            && (config.tcp_enabled || config.http_enabled)
            && database.is_none()
        {
            return Err(HuginnNetError::NoDatabase);
        }

        let tcp_matcher = if config.matcher_enabled && config.tcp_enabled {
            database.map(|db| huginn_net_db::TcpSignatureMatcher::new(&db.tcp))
        } else {
            None
        };

        let http_matcher = if config.matcher_enabled && config.http_enabled {
            database.map(|db| huginn_net_db::HttpSignatureMatcher::new(&db.http))
        } else {
            None
        };

        Ok(Self {
            tcp_matcher,
            http_matcher,
            connection_tracker: ConnectionTracker::new(max_connections.get()),
            http_flows: HttpFlows::new(max_connections.get()),
            #[cfg(any(feature = "http-p0f-request", feature = "http-akamai"))]
            all_http_requests: false,
            #[cfg(feature = "http-keylog")]
            keylog: None,
            tls_flows: huginn_net_tls::TlsFlows::new(max_connections.get()),
            http_processors: HttpProcessors::new(),
            #[cfg(all(feature = "tcp-syn", feature = "http-p0f-request"))]
            observed_os: observed_os::ObservedOsCache::new(max_connections.get()),
            counters: ProtocolCounters::new(&config),
            config,
            max_connections,
            filter_config: None,
            drain_delay: Duration::ZERO,
        })
    }

    /// Creates a new instance of `HuginnNet` without any p0f signature matcher.
    ///
    /// All TCP/HTTP outputs will report `MatchQuality::Disabled` for fingerprint
    /// matching, but raw observations (TCP/HTTP signatures, TLS JA4 fingerprints,
    /// uptime, MTU values, etc.) are still produced.
    ///
    /// Use this when you want to bring your own matcher implementation, or when
    /// only TLS / observation-level data is needed.
    ///
    /// Available only without the `db` feature. With `db`, use `HuginnNet::new` without a database
    /// and with [`AnalysisConfig::matcher_enabled`] off.
    ///
    /// # Errors
    /// `InvalidConfig` if `max_connections` is zero, `NoProtocol` if no protocol is enabled.
    #[cfg(not(feature = "db"))]
    pub fn new_observable(
        max_connections: usize,
        config: Option<AnalysisConfig>,
    ) -> Result<Self, HuginnNetError> {
        let max_connections =
            NonZeroUsize::new(max_connections).ok_or(InvalidConfig::ZeroMaxConnections)?;
        let config = config.unwrap_or_default();
        config.check()?;
        Ok(Self {
            connection_tracker: ConnectionTracker::new(max_connections.get()),
            http_flows: HttpFlows::new(max_connections.get()),
            #[cfg(any(feature = "http-p0f-request", feature = "http-akamai"))]
            all_http_requests: false,
            #[cfg(feature = "http-keylog")]
            keylog: None,
            tls_flows: huginn_net_tls::TlsFlows::new(max_connections.get()),
            http_processors: HttpProcessors::new(),
            counters: ProtocolCounters::new(&config),
            config,
            max_connections,
            filter_config: None,
            drain_delay: Duration::ZERO,
            _lifetime: std::marker::PhantomData,
        })
    }

    /// Configure packet filtering for this analyzer.
    ///
    /// Filters packets by IP address and/or port before processing.
    /// This is more efficient than processing all packets and filtering later.
    ///
    /// # Parameters
    /// - `filter`: The `FilterConfig` to apply to incoming packets.
    ///
    /// # Returns
    /// A new `HuginnNet` instance with the filter configured.
    pub fn with_filter(mut self, filter: FilterConfig) -> Self {
        self.filter_config = Some(filter);
        self
    }

    /// Reads every HTTP request of a connection, not only the first.
    ///
    /// Also of the connections already open when the capture starts, from their next HTTP/1 request.
    #[cfg(any(feature = "http-p0f-request", feature = "http-akamai"))]
    #[cfg_attr(
        docsrs,
        doc(cfg(any(feature = "http-p0f-request", feature = "http-akamai")))
    )]
    pub fn with_all_http_requests(mut self) -> Self {
        self.all_http_requests = true;
        self.http_flows = self.http_flows.with_all_requests();
        self
    }

    /// Decrypts the TLS connections whose secrets are in `keylog`, and reads their HTTP requests. Not their
    /// responses.
    ///
    /// For live capture, use [`KeyLog::follow`](huginn_net_http::KeyLog::follow). The capture needs the start
    /// of the connection, from its SYN. What is decrypted is in the results as any other request, with its
    /// cookies and URLs: see [`KeyLog`](huginn_net_http::KeyLog).
    #[cfg(feature = "http-keylog")]
    #[cfg_attr(docsrs, doc(cfg(feature = "http-keylog")))]
    pub fn with_keylog(mut self, keylog: huginn_net_http::KeyLog) -> Self {
        self.http_flows = self.http_flows.with_keylog(keylog.clone());
        self.keylog = Some(keylog);
        self
    }

    /// How long the capture goes on after the cancel signal, so that open connections can finish
    /// (builder pattern). Zero by default.
    pub fn with_drain_delay(mut self, drain_delay: Duration) -> Self {
        self.drain_delay = drain_delay;
        self
    }

    /// Metrics handle, one block per enabled protocol. Counters are cumulative across runs.
    /// See [`crate::stats`].
    pub fn stats(&self) -> HuginnNetStatsHandle {
        self.counters.handle()
    }

    /// Each run starts with empty flow state, as in the protocol crates.
    fn clear_flows(&mut self) {
        let max_connections = self.max_connections.get();
        self.connection_tracker = ConnectionTracker::new(max_connections);
        let http_flows = HttpFlows::new(max_connections);
        #[cfg(any(feature = "http-p0f-request", feature = "http-akamai"))]
        let http_flows = if self.all_http_requests {
            http_flows.with_all_requests()
        } else {
            http_flows
        };
        #[cfg(feature = "http-keylog")]
        let http_flows = match &self.keylog {
            Some(keylog) => http_flows.with_keylog(keylog.clone()),
            None => http_flows,
        };
        self.http_flows = http_flows;
        self.tls_flows = huginn_net_tls::TlsFlows::new(max_connections);
        #[cfg(all(feature = "db", feature = "tcp-syn", feature = "http-p0f-request"))]
        {
            self.observed_os = observed_os::ObservedOsCache::new(max_connections);
        }
    }

    fn process_with(
        &mut self,
        mut capture: Capture,
        sender: Sender<FingerprintResult>,
        cancel_signal: Option<Arc<AtomicBool>>,
    ) -> io::Result<()> {
        self.clear_flows();
        let drain_delay = self.drain_delay;
        let counters = self.counters.clone();
        let dropped = |packets| counters.dropped(packets);
        let process = |packet: Frame| {
            if !may_be_tcp(&packet.data, packet.link) {
                self.counters.ignored();
                return true;
            }
            self.counters.processed();
            if let Some(ref filter) = self.filter_config {
                if !huginn_net_tcp::raw_filter::apply(&packet.data, packet.link, filter) {
                    self.counters.filtered();
                    return true;
                }
            }
            let fingerprint = self.fingerprint(CapturedPacket {
                data: &packet.data,
                link: packet.link,
                received: packet.received,
            });
            self.count_flows();
            match fingerprint {
                Ok((result, errors)) => {
                    self.counters.protocol_errors(&errors);
                    if result.is_empty() {
                        return true;
                    }
                    // Counted once sent: `send` takes the result.
                    let kinds = ResultCounts::of(&result);
                    let sent = sender.send(result).is_ok();
                    if sent {
                        self.counters.results(&kinds);
                    }
                    sent
                }
                Err((stage, error)) => {
                    self.counters.failed(stage);
                    debug!("Packet not processed: {error}");
                    true
                }
            }
        };
        let cancel = cancel_signal.as_deref();
        let read = run_capture(&mut capture, cancel, drain_delay, process, dropped);
        self.http_flows.finish(&self.http_processors);
        self.tls_flows.finish();
        self.count_flows();
        read
    }

    fn count_flows(&mut self) {
        self.counters.flows(
            self.connection_tracker.take_counts(),
            self.http_flows.take_counts(),
            self.tls_flows.take_counts(),
        );
    }

    /// Captures and analyzes packets on the specified network interface.
    ///
    /// If the traffic is faster than the analyzer reads, the system drops packets. On Linux,
    /// [`AnalyzerStats::dropped`](crate::AnalyzerStats::dropped) counts them.
    ///
    /// Sends `FingerprintResult` through the provided channel.
    ///
    /// # Parameters
    /// - `interface_name`: The name of the network interface to analyze.
    /// - `sender`: A `Sender` to send `FingerprintResult` objects back to the caller.
    /// - `cancel_signal`: Optional `Arc<AtomicBool>` to signal graceful shutdown.
    ///
    /// # Errors
    /// - If the network interface cannot be found or opened, or disappears while capturing.
    pub fn analyze_network(
        &mut self,
        interface_name: &str,
        sender: Sender<FingerprintResult>,
        cancel_signal: Option<Arc<AtomicBool>>,
    ) -> Result<(), HuginnNetError> {
        let capture = Capture::interface(interface_name)?;
        debug!("Using network interface: {interface_name}");

        Ok(self.process_with(capture, sender, cancel_signal)?)
    }

    /// Analyzes packets from a pcap or pcapng file.
    ///
    /// # Parameters
    /// - `path`: The path to the file to analyze.
    /// - `sender`: A `Sender` to send `FingerprintResult` objects back to the caller.
    /// - `cancel_signal`: Optional `Arc<AtomicBool>` to signal graceful shutdown.
    ///
    /// # Errors
    /// - If the file cannot be opened, its link type is not supported (see
    ///   [`LinkType`](crate::LinkType)), or a packet cannot be read (for example a truncated file).
    ///   Packets read before the error are still processed.
    pub fn analyze_file(
        &mut self,
        path: &str,
        sender: Sender<FingerprintResult>,
        cancel_signal: Option<Arc<AtomicBool>>,
    ) -> Result<(), HuginnNetError> {
        let capture = Capture::file(path)?;

        Ok(self.process_with(capture, sender, cancel_signal)?)
    }

    /// Analyzes one packet. Empty for unreadable or non-TCP packets; a protocol that fails leaves
    /// only its own results empty. Not counted in [`Self::stats`].
    ///
    /// # Parameters
    /// - `packet`: the raw frame, its link type and when it was captured.
    pub fn analyze_tcp(&mut self, packet: CapturedPacket<'_>) -> FingerprintResult {
        match self.fingerprint(packet) {
            Ok((result, _)) => result,
            Err((_, error)) => {
                debug!("Packet not processed: {error}");
                FingerprintResult::default()
            }
        }
    }

    /// Analyzes one packet. The errors, of one protocol or of the whole packet, are for the
    /// metrics.
    fn fingerprint(
        &mut self,
        packet: CapturedPacket<'_>,
    ) -> Result<(FingerprintResult, ProtocolErrors), StageError> {
        let observable_package = ObservablePackage::extract_staged(
            packet,
            &mut self.connection_tracker,
            &mut self.http_flows,
            &self.http_processors,
            &mut self.tls_flows,
            &self.config,
        )?;
        for error in observable_package.errors.iter() {
            debug!("Protocol failed on a packet: {error}");
        }
        // As the HTTP connection, which is followed while its client sends packets.
        #[cfg(all(feature = "db", feature = "tcp-syn", feature = "http-p0f-request"))]
        if self.all_http_requests {
            let source = &observable_package.source;
            self.observed_os.renew(source.ip, source.port);
        }

        #[cfg(any(feature = "tcp-syn", feature = "tcp-syn-ack", feature = "tcp-mtu"))]
        let tcp_matcher: Option<&dyn TcpMatcher> = {
            #[cfg(feature = "db")]
            {
                self.tcp_matcher.as_ref().map(|m| m as &dyn TcpMatcher)
            }
            #[cfg(not(feature = "db"))]
            None
        };
        #[cfg(any(
            feature = "http-p0f-request",
            feature = "http-p0f-response",
            feature = "http-akamai"
        ))]
        let http_matcher: Option<&dyn HttpMatcher> = {
            #[cfg(feature = "db")]
            {
                self.http_matcher.as_ref().map(|m| m as &dyn HttpMatcher)
            }
            #[cfg(not(feature = "db"))]
            None
        };

        let process::IpPort { ip: source_ip, port: source_port } = observable_package.source;
        let process::IpPort { ip: destination_ip, port: destination_port } =
            observable_package.destination;
        #[cfg(any(
            feature = "tcp-syn",
            feature = "tcp-syn-ack",
            feature = "tcp-mtu",
            feature = "tcp-uptime"
        ))]
        let (tcp_source, tcp_destination) = (
            huginn_net_tcp::output::IpPort::new(source_ip, source_port),
            huginn_net_tcp::output::IpPort::new(destination_ip, destination_port),
        );
        #[cfg(any(
            feature = "http-p0f-request",
            feature = "http-p0f-response",
            feature = "http-akamai"
        ))]
        let (http_source, http_destination) = (
            huginn_net_http::output::IpPort::new(source_ip, source_port),
            huginn_net_http::output::IpPort::new(destination_ip, destination_port),
        );

        #[cfg(feature = "tcp-syn")]
        let tcp_syn = observable_package
            .tcp_request
            .map(|sig| syn_output(sig, &tcp_source, &tcp_destination, tcp_matcher));
        #[cfg(all(feature = "db", feature = "tcp-syn", feature = "http-p0f-request"))]
        if let Some(syn) = &tcp_syn {
            let os = syn.os_matched.os.as_ref().map(|os| os.name.clone());
            self.observed_os.remember(source_ip, source_port, os);
        }

        #[cfg(any(feature = "http-p0f-request", feature = "http-akamai"))]
        let transport = observable_package.http_transport;
        #[cfg(any(feature = "http-p0f-request", feature = "http-akamai"))]
        let http_requests = observable_package
            .http_requests
            .into_iter()
            .map(|request| {
                #[cfg(all(feature = "db", feature = "tcp-syn", feature = "http-p0f-request"))]
                let os = self
                    .config
                    .tcp_enabled
                    .then(|| self.observed_os.lookup(source_ip, source_port));
                #[cfg(all(feature = "db", feature = "tcp-syn", feature = "http-p0f-request"))]
                let observed = match &os {
                    None => ObservedOsInput::NoSource,
                    Some(None) => ObservedOsInput::Missing,
                    Some(Some(os)) => ObservedOsInput::Present(os),
                };
                #[cfg(not(all(
                    feature = "db",
                    feature = "tcp-syn",
                    feature = "http-p0f-request"
                )))]
                let observed = ObservedOsInput::NoSource;

                request_output(
                    request,
                    transport,
                    http_source,
                    http_destination,
                    http_matcher,
                    observed,
                )
            })
            .collect();

        let result = FingerprintResult {
            #[cfg(feature = "tcp-syn")]
            tcp_syn,
            #[cfg(feature = "tcp-syn-ack")]
            tcp_syn_ack: observable_package
                .tcp_response
                .map(|sig| syn_ack_output(sig, &tcp_source, &tcp_destination, tcp_matcher)),
            #[cfg(feature = "tcp-mtu")]
            tcp_client_mtu: observable_package.client_mtu.map(|mtu| {
                mtu_output(mtu, HostRole::Client, &tcp_source, &tcp_destination, tcp_matcher)
            }),
            #[cfg(feature = "tcp-mtu")]
            tcp_server_mtu: observable_package.server_mtu.map(|mtu| {
                mtu_output(mtu, HostRole::Server, &tcp_source, &tcp_destination, tcp_matcher)
            }),
            #[cfg(feature = "tcp-uptime")]
            tcp_client_uptime: observable_package.client_uptime.map(|uptime| {
                uptime_output(uptime, HostRole::Client, &tcp_source, &tcp_destination)
            }),
            #[cfg(feature = "tcp-uptime")]
            tcp_server_uptime: observable_package.server_uptime.map(|uptime| {
                uptime_output(uptime, HostRole::Server, &tcp_source, &tcp_destination)
            }),
            #[cfg(any(feature = "http-p0f-request", feature = "http-akamai"))]
            http_requests,
            #[cfg(feature = "http-p0f-response")]
            http_response: observable_package.http_response.map(|response| {
                response_output(response, http_source, http_destination, http_matcher)
            }),
            tls_client: observable_package.tls_client.map(|sig| TlsClientOutput {
                source: huginn_net_tls::output::IpPort::new(source_ip, source_port),
                destination: huginn_net_tls::output::IpPort::new(destination_ip, destination_port),
                sig,
            }),
        };
        Ok((result, observable_package.errors))
    }
}
