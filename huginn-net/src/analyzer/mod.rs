mod matchers;
#[cfg(all(feature = "db", feature = "tcp-syn", feature = "http-p0f-request"))]
#[doc(hidden)]
pub mod observed_os;
#[cfg(feature = "http-p0f-request")]
use matchers::HttpRequestMatchResult;
#[cfg(feature = "http-p0f-response")]
use matchers::HttpResponseMatchResult;

use crate::error::HuginnNetError;
use crate::output::FingerprintResult;
use crate::process::{CapturedPacket, ObservablePackage, ProtocolErrors, StageError};
use crate::stats::{HuginnNetStatsHandle, ProtocolCounters, ResultKinds};
use huginn_net_http::http_process::{HttpFlows, HttpProcessors};
#[cfg(feature = "http-p0f-request")]
use huginn_net_http::output::HttpRequestOutput;
#[cfg(feature = "http-p0f-response")]
use huginn_net_http::output::HttpResponseOutput;
use huginn_net_tcp::ConnectionTracker;
#[cfg(feature = "tcp-mtu")]
use huginn_net_tcp::observable::ObservableMtu;
#[cfg(any(feature = "tcp-mtu", feature = "tcp-uptime"))]
use huginn_net_tcp::output::HostRole;
#[cfg(feature = "tcp-mtu")]
use huginn_net_tcp::output::MTUOutput;
#[cfg(feature = "tcp-syn-ack")]
use huginn_net_tcp::output::SynAckTCPOutput;
#[cfg(feature = "tcp-syn")]
use huginn_net_tcp::output::SynTCPOutput;
#[cfg(feature = "tcp-uptime")]
use huginn_net_tcp::output::UptimeOutput;
use huginn_net_tls::output::TlsClientOutput;
use pcap_file::pcap::PcapReader;
use std::fs::File;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::mpsc::Sender;
use tracing::debug;

#[cfg(feature = "db")]
use huginn_net_db::Database;

#[cfg(feature = "http-p0f-request")]
pub use huginn_net_http::observable::ObservableHttpRequest;
#[cfg(feature = "http-p0f-response")]
pub use huginn_net_http::observable::ObservableHttpResponse;
pub use huginn_net_tcp::observable::ObservableTcp;
use huginn_net_tcp::shared::link::{Frame, LinkType, LiveCapture, is_tcp};
use huginn_net_tcp::shared::shutdown::{Next, run_capture};
use huginn_net_tcp::{FilterConfig, InvalidConfig, ShutdownConfig};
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
            Err(HuginnNetError::MissConfiguration(
                "at least one protocol must be enabled".to_string(),
            ))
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
///     HuginnNet::new(Some(&db), 1000, None)?.analyze_pcap("capture.pcap", tx, None)?;
///     for result in rx {
///         if let Some(syn) = result.tcp_syn { println!("{syn}"); }
///         if let Some(req) = result.http_request { println!("{req}"); }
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
///     HuginnNet::new(None, 1000, Some(config))?.analyze_pcap("capture.pcap", tx, None)?;
///     Ok(())
/// }
/// # #[cfg(not(feature = "db"))]
/// # fn main() {}
/// ```
///
/// **With statistics:**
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
///     analyzer.analyze_pcap("capture.pcap", tx, None)?;
///     println!("{}", stats.snapshot()); // one line per protocol
///     Ok(())
/// }
/// # #[cfg(not(feature = "db"))]
/// # fn main() {}
/// ```
pub struct HuginnNet<'a> {
    #[cfg(feature = "db")]
    pub tcp_matcher: Option<huginn_net_db::TcpSignatureMatcher<'a>>,
    #[cfg(feature = "db")]
    pub http_matcher: Option<huginn_net_db::HttpSignatureMatcher<'a>>,
    connection_tracker: ConnectionTracker,
    http_flows: HttpFlows,
    http_processors: HttpProcessors,
    tls_flows: huginn_net_tls::TlsFlows,
    #[cfg(all(feature = "db", feature = "tcp-syn", feature = "http-p0f-request"))]
    observed_os: observed_os::ObservedOsCache,
    pub(crate) config: AnalysisConfig,
    max_connections: NonZeroUsize,
    filter_config: Option<FilterConfig>,
    shutdown_config: ShutdownConfig,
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
    /// Returns `HuginnNetError::MissConfiguration` if `max_connections` is zero, no protocol is enabled, or `matcher_enabled` is true but no database is provided.
    ///
    /// Available only with the `db` feature (enabled by default). Without
    /// `db`, use `HuginnNet::new_observable` for an observation-only
    /// analyzer (no p0f matching).
    #[cfg(feature = "db")]
    pub fn new(
        database: Option<&'a Database>,
        max_connections: usize,
        config: Option<AnalysisConfig>,
    ) -> Result<Self, HuginnNetError> {
        let max_connections = NonZeroUsize::new(max_connections).ok_or_else(|| {
            HuginnNetError::MissConfiguration(InvalidConfig::ZeroMaxConnections.to_string())
        })?;
        let config = config.unwrap_or_default();
        config.check()?;

        if config.matcher_enabled
            && (config.tcp_enabled || config.http_enabled)
            && database.is_none()
        {
            return Err(HuginnNetError::MissConfiguration(
                "Database is required when matcher is enabled".to_string(),
            ));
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
            tls_flows: huginn_net_tls::TlsFlows::new(max_connections.get()),
            http_processors: HttpProcessors::new(),
            #[cfg(all(feature = "tcp-syn", feature = "http-p0f-request"))]
            observed_os: observed_os::ObservedOsCache::new(max_connections.get()),
            counters: ProtocolCounters::new(&config),
            config,
            max_connections,
            filter_config: None,
            shutdown_config: ShutdownConfig::default(),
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
    /// Available only without the `db` feature. With `db`, use
    /// [`HuginnNet::new`] and pass `None` as the database to disable matching.
    ///
    /// # Errors
    /// Returns `HuginnNetError::MissConfiguration` if `max_connections` is zero or no protocol is enabled.
    #[cfg(not(feature = "db"))]
    pub fn new_observable(
        max_connections: usize,
        config: Option<AnalysisConfig>,
    ) -> Result<Self, HuginnNetError> {
        let max_connections = NonZeroUsize::new(max_connections).ok_or_else(|| {
            HuginnNetError::MissConfiguration(InvalidConfig::ZeroMaxConnections.to_string())
        })?;
        let config = config.unwrap_or_default();
        config.check()?;
        Ok(Self {
            connection_tracker: ConnectionTracker::new(max_connections.get()),
            http_flows: HttpFlows::new(max_connections.get()),
            tls_flows: huginn_net_tls::TlsFlows::new(max_connections.get()),
            http_processors: HttpProcessors::new(),
            counters: ProtocolCounters::new(&config),
            config,
            max_connections,
            filter_config: None,
            shutdown_config: ShutdownConfig::default(),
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

    /// Set how analysis stops. Only `drain_delay` applies; `shutdown_timeout` is ignored
    /// (sequential, no queue). See [`ShutdownConfig`].
    pub fn with_shutdown(mut self, config: ShutdownConfig) -> Self {
        self.shutdown_config = config;
        self
    }

    /// Statistics handle, one block per enabled protocol. Counters are cumulative across runs.
    /// See [`crate::stats`].
    pub fn stats(&self) -> HuginnNetStatsHandle {
        self.counters.handle()
    }

    /// Each run starts with empty flow state, as in the protocol crates.
    fn clear_flows(&mut self) {
        let max_connections = self.max_connections.get();
        self.connection_tracker = ConnectionTracker::new(max_connections);
        self.http_flows = HttpFlows::new(max_connections);
        self.tls_flows = huginn_net_tls::TlsFlows::new(max_connections);
        #[cfg(all(feature = "db", feature = "tcp-syn", feature = "http-p0f-request"))]
        {
            self.observed_os = observed_os::ObservedOsCache::new(max_connections);
        }
    }

    fn process_with<F>(
        &mut self,
        packet_fn: F,
        sender: Sender<FingerprintResult>,
        cancel_signal: Option<Arc<AtomicBool>>,
    ) -> Result<(), HuginnNetError>
    where
        F: FnMut() -> Next<HuginnNetError>,
    {
        self.clear_flows();
        let drain_delay = self.shutdown_config.drain_delay;
        run_capture(packet_fn, cancel_signal.as_deref(), drain_delay, |packet| {
            if !is_tcp(&packet.data, packet.link) {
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
            self.counters.evicted(
                self.connection_tracker.take_evicted(),
                self.http_flows.take_evicted(),
                self.tls_flows.take_evicted(),
            );
            match fingerprint {
                Ok((result, errors)) => {
                    self.counters.protocol_errors(&errors);
                    if result.is_empty() {
                        return true;
                    }
                    // Counted once sent: `send` takes the result.
                    let kinds = ResultKinds::of(&result);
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
        })
    }

    /// Captures and analyzes packets on the specified network interface.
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
        let mut capture = LiveCapture::open(interface_name)
            .map_err(|e| HuginnNetError::MissConfiguration(e.to_string()))?;
        debug!("Using network interface: {interface_name}");

        self.process_with(
            move || match capture.next_frame() {
                Ok(Some(frame)) => Next::Packet(frame),
                Ok(None) => Next::Idle,
                Err(e) => Next::Fatal(HuginnNetError::MissConfiguration(format!(
                    "Error receiving packet: {e}"
                ))),
            },
            sender,
            cancel_signal,
        )
    }

    /// Analyzes packets from a PCAP file.
    ///
    /// # Parameters
    /// - `pcap_path`: The path to the PCAP file to analyze.
    /// - `sender`: A `Sender` to send `FingerprintResult` objects back to the caller.
    /// - `cancel_signal`: Optional `Arc<AtomicBool>` to signal graceful shutdown.
    ///
    /// # Errors
    /// - If the PCAP file cannot be opened, its link type is not supported (see [`LinkType`]), or a
    ///   packet cannot be read (for example a truncated file). Packets read before the error are
    ///   still processed.
    pub fn analyze_pcap(
        &mut self,
        pcap_path: &str,
        sender: Sender<FingerprintResult>,
        cancel_signal: Option<Arc<AtomicBool>>,
    ) -> Result<(), HuginnNetError> {
        let file = File::open(pcap_path).map_err(|e| {
            HuginnNetError::MissConfiguration(format!("Failed to open PCAP file: {e}"))
        })?;
        let mut pcap_reader = PcapReader::new(file).map_err(|e| {
            HuginnNetError::MissConfiguration(format!("Failed to create PCAP reader: {e}"))
        })?;
        let link = LinkType::from_pcap(pcap_reader.header().datalink)
            .map_err(|e| HuginnNetError::MissConfiguration(e.to_string()))?;

        self.process_with(
            move || match pcap_reader.next_packet() {
                Some(Ok(packet)) => match Frame::from_pcap(link, &packet) {
                    Ok(frame) => Next::Packet(frame),
                    Err(e) => Next::Fatal(HuginnNetError::Parse(format!(
                        "Error reading PCAP packet: {e}"
                    ))),
                },
                Some(Err(e)) => {
                    Next::Fatal(HuginnNetError::Parse(format!("Error reading PCAP packet: {e}")))
                }
                None => Next::End,
            },
            sender,
            cancel_signal,
        )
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
    /// statistics.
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

        #[cfg(feature = "tcp-mtu")]
        let mtu_output = |observable_mtu: ObservableMtu, role: HostRole| {
            #[cfg(feature = "db")]
            let link_quality = self.match_mtu(&observable_mtu.value);
            #[cfg(not(feature = "db"))]
            let link_quality = Self::match_mtu(&observable_mtu.value);

            MTUOutput {
                source: huginn_net_tcp::output::IpPort::new(
                    observable_package.source.ip,
                    observable_package.source.port,
                ),
                destination: huginn_net_tcp::output::IpPort::new(
                    observable_package.destination.ip,
                    observable_package.destination.port,
                ),
                role,
                link: link_quality,
                mtu: observable_mtu.value,
            }
        };
        #[cfg(feature = "tcp-mtu")]
        let client_mtu: Option<MTUOutput> = observable_package
            .client_mtu
            .map(|mtu| mtu_output(mtu, HostRole::Client));
        #[cfg(feature = "tcp-mtu")]
        let server_mtu: Option<MTUOutput> = observable_package
            .server_mtu
            .map(|mtu| mtu_output(mtu, HostRole::Server));

        #[cfg(feature = "tcp-syn")]
        let syn: Option<SynTCPOutput> = observable_package.tcp_request.map(|observable_tcp| {
            #[cfg(feature = "db")]
            let os_quality = self.match_tcp_request(&observable_tcp);
            #[cfg(not(feature = "db"))]
            let os_quality = Self::match_tcp_request(&observable_tcp);
            #[cfg(all(feature = "db", feature = "http-p0f-request"))]
            if let Some(os) = os_quality.os.as_ref() {
                self.observed_os.remember(
                    observable_package.source.ip,
                    observable_package.source.port,
                    os.name.clone(),
                );
            }

            SynTCPOutput {
                source: huginn_net_tcp::output::IpPort::new(
                    observable_package.source.ip,
                    observable_package.source.port,
                ),
                destination: huginn_net_tcp::output::IpPort::new(
                    observable_package.destination.ip,
                    observable_package.destination.port,
                ),
                os_matched: os_quality,
                sig: observable_tcp,
            }
        });

        #[cfg(feature = "tcp-syn-ack")]
        let syn_ack: Option<SynAckTCPOutput> =
            observable_package.tcp_response.map(|observable_tcp| {
                #[cfg(feature = "db")]
                let os_quality = self.match_tcp_response(&observable_tcp);
                #[cfg(not(feature = "db"))]
                let os_quality = Self::match_tcp_response(&observable_tcp);

                SynAckTCPOutput {
                    source: huginn_net_tcp::output::IpPort::new(
                        observable_package.source.ip,
                        observable_package.source.port,
                    ),
                    destination: huginn_net_tcp::output::IpPort::new(
                        observable_package.destination.ip,
                        observable_package.destination.port,
                    ),
                    os_matched: os_quality,
                    sig: observable_tcp,
                }
            });

        #[cfg(feature = "tcp-uptime")]
        let client_uptime: Option<UptimeOutput> =
            observable_package.client_uptime.map(|update| UptimeOutput {
                source: huginn_net_tcp::output::IpPort::new(
                    observable_package.source.ip,
                    observable_package.source.port,
                ),
                destination: huginn_net_tcp::output::IpPort::new(
                    observable_package.destination.ip,
                    observable_package.destination.port,
                ),
                role: HostRole::Client,
                days: update.days,
                hours: update.hours,
                min: update.min,
                up_mod_days: update.up_mod_days,
                freq: update.freq,
            });

        #[cfg(feature = "tcp-uptime")]
        let server_uptime: Option<UptimeOutput> =
            observable_package.server_uptime.map(|update| UptimeOutput {
                source: huginn_net_tcp::output::IpPort::new(
                    observable_package.source.ip,
                    observable_package.source.port,
                ),
                destination: huginn_net_tcp::output::IpPort::new(
                    observable_package.destination.ip,
                    observable_package.destination.port,
                ),
                role: HostRole::Server,
                days: update.days,
                hours: update.hours,
                min: update.min,
                up_mod_days: update.up_mod_days,
                freq: update.freq,
            });

        #[cfg(feature = "http-p0f-request")]
        let http_request: Option<HttpRequestOutput> =
            observable_package
                .http_request
                .map(|observable_http_request| {
                    #[cfg(all(feature = "db", feature = "tcp-syn"))]
                    let observed_os = if self.config.tcp_enabled {
                        self.observed_os
                            .lookup(observable_package.source.ip, observable_package.source.port)
                    } else {
                        None
                    };
                    #[cfg(all(feature = "db", feature = "tcp-syn"))]
                    let observed = if self.config.tcp_enabled {
                        match observed_os.as_ref() {
                            Some(os) => huginn_net_http::ObservedOsInput::Present(os),
                            None => huginn_net_http::ObservedOsInput::Missing,
                        }
                    } else {
                        huginn_net_http::ObservedOsInput::NoSource
                    };
                    #[cfg(not(all(feature = "db", feature = "tcp-syn")))]
                    let observed = huginn_net_http::ObservedOsInput::NoSource;

                    #[cfg(feature = "db")]
                    let HttpRequestMatchResult { browser_quality, params, ua_os } =
                        self.match_http_request(&observable_http_request, observed);
                    #[cfg(not(feature = "db"))]
                    let HttpRequestMatchResult { browser_quality, params, ua_os } =
                        Self::match_http_request(&observable_http_request, observed);

                    HttpRequestOutput {
                        source: huginn_net_http::output::IpPort::new(
                            observable_package.source.ip,
                            observable_package.source.port,
                        ),
                        destination: huginn_net_http::output::IpPort::new(
                            observable_package.destination.ip,
                            observable_package.destination.port,
                        ),
                        lang: observable_http_request.lang.clone(),
                        browser_matched: browser_quality,
                        params,
                        ua_os,
                        sig: observable_http_request,
                    }
                });

        #[cfg(feature = "http-p0f-response")]
        let http_response: Option<HttpResponseOutput> =
            observable_package
                .http_response
                .map(|observable_http_response| {
                    #[cfg(feature = "db")]
                    let HttpResponseMatchResult { web_server_quality, params } =
                        self.match_http_response(&observable_http_response);
                    #[cfg(not(feature = "db"))]
                    let HttpResponseMatchResult { web_server_quality, params } =
                        Self::match_http_response(&observable_http_response);

                    HttpResponseOutput {
                        source: huginn_net_http::output::IpPort::new(
                            observable_package.source.ip,
                            observable_package.source.port,
                        ),
                        destination: huginn_net_http::output::IpPort::new(
                            observable_package.destination.ip,
                            observable_package.destination.port,
                        ),
                        web_server_matched: web_server_quality,
                        params,
                        sig: observable_http_response,
                    }
                });

        let tls_client: Option<TlsClientOutput> =
            observable_package
                .tls_client
                .map(|observable_tls| TlsClientOutput {
                    source: huginn_net_tls::output::IpPort::new(
                        observable_package.source.ip,
                        observable_package.source.port,
                    ),
                    destination: huginn_net_tls::output::IpPort::new(
                        observable_package.destination.ip,
                        observable_package.destination.port,
                    ),
                    sig: observable_tls,
                });

        let result = FingerprintResult {
            #[cfg(feature = "tcp-syn")]
            tcp_syn: syn,
            #[cfg(feature = "tcp-syn-ack")]
            tcp_syn_ack: syn_ack,
            #[cfg(feature = "tcp-mtu")]
            tcp_client_mtu: client_mtu,
            #[cfg(feature = "tcp-mtu")]
            tcp_server_mtu: server_mtu,
            #[cfg(feature = "tcp-uptime")]
            tcp_client_uptime: client_uptime,
            #[cfg(feature = "tcp-uptime")]
            tcp_server_uptime: server_uptime,
            #[cfg(feature = "http-p0f-request")]
            http_request,
            #[cfg(feature = "http-p0f-response")]
            http_response,
            tls_client,
        };
        Ok((result, observable_package.errors))
    }
}
