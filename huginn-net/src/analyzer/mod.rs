mod matchers;
#[cfg(all(feature = "db", feature = "tcp-syn", feature = "http-p0f-request"))]
#[doc(hidden)]
pub mod observed_os;
#[cfg(feature = "http-p0f-request")]
use matchers::HttpRequestMatchResult;
#[cfg(feature = "http-p0f-response")]
use matchers::HttpResponseMatchResult;
use matchers::cache_sizes;

use crate::error::HuginnNetError;
use crate::output::FingerprintResult;
use crate::process::ObservablePackage;
use huginn_net_http::http_process::{FlowKey, HttpProcessors, TcpFlow};
#[cfg(feature = "http-p0f-request")]
use huginn_net_http::output::HttpRequestOutput;
#[cfg(feature = "http-p0f-response")]
use huginn_net_http::output::HttpResponseOutput;
use huginn_net_tcp::ConnectionTracker;
#[cfg(feature = "tcp-mtu")]
use huginn_net_tcp::output::MTUOutput;
#[cfg(feature = "tcp-syn-ack")]
use huginn_net_tcp::output::SynAckTCPOutput;
#[cfg(feature = "tcp-syn")]
use huginn_net_tcp::output::SynTCPOutput;
#[cfg(feature = "tcp-uptime")]
use huginn_net_tcp::output::{UptimeOutput, UptimeRole};
use huginn_net_tls::output::TlsClientOutput;
use pcap_file::pcap::PcapReader;
use pnet::datalink::{self, Channel, Config};
use std::fs::File;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use tracing::{debug, error};
use ttl_cache::TtlCache;

#[cfg(feature = "db")]
use huginn_net_db::Database;

#[cfg(feature = "http-p0f-request")]
pub use huginn_net_http::observable::ObservableHttpRequest;
#[cfg(feature = "http-p0f-response")]
pub use huginn_net_http::observable::ObservableHttpResponse;
use huginn_net_tcp::FilterConfig;
pub use huginn_net_tcp::observable::ObservableTcp;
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

impl Default for AnalysisConfig {
    fn default() -> Self {
        Self { http_enabled: true, tcp_enabled: true, tls_enabled: true, matcher_enabled: true }
    }
}

/// A multi-protocol passive fingerprinting analyzer: TCP (p0f-style), HTTP, and TLS (JA4).
///
/// Combines all three protocols in a single sequential pass over each packet,
/// producing a unified [`FingerprintResult`] per packet. For single-protocol
/// high-throughput use cases, prefer the individual crates
/// (`huginn-net-tcp`, `huginn-net-http`, `huginn-net-tls`) which support
/// parallel worker pools.
///
/// # Examples
///
/// **With p0f database, TCP + HTTP matching enabled (requires `db` feature):**
///
/// ```no_run
/// # #[cfg(all(feature = "db", feature = "tcp-syn", feature = "http-p0f-request"))] {
/// use huginn_net::{Database, HuginnNet};
/// use std::sync::mpsc;
///
/// let db = Database::load_default().unwrap();
/// let (tx, rx) = mpsc::channel();
/// HuginnNet::new(Some(&db), 1000, None)
///     .unwrap()
///     .analyze_pcap("capture.pcap", tx, None)
///     .unwrap();
/// for result in rx {
///     if let Some(syn) = result.tcp_syn   { println!("{syn}"); }
///     if let Some(req) = result.http_request { println!("{req}"); }
///     if let Some(tls) = result.tls_client  { println!("{tls}"); }
/// }
/// # }
/// ```
///
/// **Observation-only, no database, all protocols, matching disabled:**
///
/// ```no_run
/// # #[cfg(feature = "db")] {
/// use huginn_net::{AnalysisConfig, HuginnNet};
/// use std::sync::mpsc;
///
/// let config = AnalysisConfig { matcher_enabled: false, ..Default::default() };
/// let (tx, rx) = mpsc::channel();
/// HuginnNet::new(None, 1000, Some(config))
///     .unwrap()
///     .analyze_pcap("capture.pcap", tx, None)
///     .unwrap();
/// # }
/// ```
pub struct HuginnNet<'a> {
    #[cfg(feature = "db")]
    pub tcp_matcher: Option<huginn_net_db::TcpSignatureMatcher<'a>>,
    #[cfg(feature = "db")]
    pub http_matcher: Option<huginn_net_db::HttpSignatureMatcher<'a>>,
    connection_tracker: ConnectionTracker,
    http_flows: TtlCache<FlowKey, TcpFlow>,
    http_processors: HttpProcessors,
    #[cfg(all(feature = "db", feature = "tcp-syn", feature = "http-p0f-request"))]
    observed_os: observed_os::ObservedOsCache,
    pub(crate) config: AnalysisConfig,
    filter_config: Option<FilterConfig>,
    #[cfg(feature = "http-akamai-keylog")]
    keylog: Option<huginn_net_http::KeylogTracker>,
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
    /// - `max_connections`: The maximum number of connections to maintain in the connection tracker and HTTP flows.
    /// - `config`: Optional configuration specifying which protocols to analyze. If None, uses default (all enabled).
    ///   When `matcher_enabled` is false, the database won't be loaded and no signature matching will be performed.
    ///
    /// # Returns
    /// A new `HuginnNet` instance initialized with the given database, max connections, and configuration.
    ///
    /// # Errors
    /// Returns `HuginnNetError::MissConfiguration` if `matcher_enabled` is true but no database is provided.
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
        let config = config.unwrap_or_default();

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

        let (connection_tracker_size, http_flows_size) = cache_sizes(&config, max_connections);

        Ok(Self {
            tcp_matcher,
            http_matcher,
            connection_tracker: ConnectionTracker::new(connection_tracker_size),
            http_flows: TtlCache::new(http_flows_size),
            http_processors: HttpProcessors::new(),
            #[cfg(all(feature = "tcp-syn", feature = "http-p0f-request"))]
            observed_os: observed_os::ObservedOsCache::new(connection_tracker_size),
            config,
            filter_config: None,
            #[cfg(feature = "http-akamai-keylog")]
            keylog: None,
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
    #[cfg(not(feature = "db"))]
    pub fn new_observable(
        max_connections: usize,
        config: Option<AnalysisConfig>,
    ) -> Result<Self, HuginnNetError> {
        let config = config.unwrap_or_default();
        let (connection_tracker_size, http_flows_size) = cache_sizes(&config, max_connections);

        Ok(Self {
            connection_tracker: ConnectionTracker::new(connection_tracker_size),
            http_flows: TtlCache::new(http_flows_size),
            http_processors: HttpProcessors::new(),
            config,
            filter_config: None,
            #[cfg(feature = "http-akamai-keylog")]
            keylog: None,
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

    /// Enables Akamai HTTP/2 fingerprints for HTTP/2-over-TLS connections decrypted with a
    /// TLS key log (NSS `SSLKEYLOGFILE` format). Results arrive in
    /// [`FingerprintResult::http_akamai`], next to the TLS and TCP results of the same
    /// connection. Decrypted bytes only feed the Akamai fingerprint.
    ///
    /// # Errors
    /// `HuginnNetError::MissConfiguration` when the settings are out of range or the key log
    /// cannot be read or followed.
    #[cfg(feature = "http-akamai-keylog")]
    pub fn with_keylog(
        mut self,
        config: huginn_net_http::KeylogConfig,
    ) -> Result<Self, HuginnNetError> {
        let capacity = self.http_flows.capacity().max(1);
        let tracker = huginn_net_http::KeylogTracker::new(config, capacity)
            .map_err(|e| HuginnNetError::MissConfiguration(e.to_string()))?;
        self.keylog = Some(tracker);
        Ok(self)
    }

    /// Key log decryption counters (all zero when [`Self::with_keylog`] was not called).
    #[cfg(feature = "http-akamai-keylog")]
    #[must_use]
    pub fn keylog_stats(&self) -> huginn_net_http::KeylogStats {
        self.keylog
            .as_ref()
            .map(huginn_net_http::KeylogTracker::stats)
            .unwrap_or_default()
    }

    /// Feeds one frame to the key log tracker, if configured.
    #[cfg(feature = "http-akamai-keylog")]
    fn keylog_packet(&mut self, packet: &[u8]) -> Option<huginn_net_http::AkamaiOutput> {
        use crate::parser::packet::{IpPacket, parse_packet};
        let tracker = self.keylog.as_mut()?;
        match parse_packet(packet) {
            IpPacket::Ipv4(data) => {
                pnet::packet::ipv4::Ipv4Packet::new(data).and_then(|p| tracker.process_ipv4(&p))
            }
            IpPacket::Ipv6(data) => {
                pnet::packet::ipv6::Ipv6Packet::new(data).and_then(|p| tracker.process_ipv6(&p))
            }
            IpPacket::None => None,
        }
    }

    /// Sends results of connections that completed while waiting for a late secret.
    /// Returns `false` when the receiver is gone.
    #[cfg(feature = "http-akamai-keylog")]
    fn send_keylog_sweep(&mut self, sender: &Sender<FingerprintResult>, force: bool) -> bool {
        let Some(tracker) = self.keylog.as_mut() else {
            return true;
        };
        let outputs = if force {
            tracker.sweep(true)
        } else {
            tracker.sweep_due()
        };
        for out in outputs {
            let result = FingerprintResult { http_akamai: Some(out), ..FingerprintResult::empty() };
            if sender.send(result).is_err() {
                return false;
            }
        }
        true
    }

    fn process_with<F>(
        &mut self,
        mut packet_fn: F,
        sender: Sender<FingerprintResult>,
        cancel_signal: Option<Arc<AtomicBool>>,
    ) -> Result<(), HuginnNetError>
    where
        F: FnMut() -> Option<Result<Vec<u8>, HuginnNetError>>,
    {
        while let Some(packet_result) = packet_fn() {
            if let Some(ref cancel) = cancel_signal {
                if cancel.load(Ordering::Relaxed) {
                    debug!("Cancellation signal received, stopping packet processing");
                    break;
                }
            }

            match packet_result {
                Ok(packet) => {
                    if let Some(ref filter) = self.filter_config {
                        if !huginn_net_tcp::raw_filter::apply(&packet, filter) {
                            debug!("Filtered out packet before parsing");
                            continue;
                        }
                    }

                    let output = self.analyze_tcp(&packet);
                    if sender.send(output).is_err() {
                        error!("Receiver dropped, stopping packet processing");
                        break;
                    }
                }
                Err(e) => {
                    error!("Failed to read packet: {}", e);
                }
            }

            #[cfg(feature = "http-akamai-keylog")]
            if !self.send_keylog_sweep(&sender, false) {
                return Ok(());
            }
        }

        // End of input (or cancelled): connections still waiting for a secret can't complete.
        #[cfg(feature = "http-akamai-keylog")]
        self.send_keylog_sweep(&sender, true);
        Ok(())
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
    /// - If the network interface cannot be found or a channel cannot be created.
    pub fn analyze_network(
        &mut self,
        interface_name: &str,
        sender: Sender<FingerprintResult>,
        cancel_signal: Option<Arc<AtomicBool>>,
    ) -> Result<(), HuginnNetError> {
        let interfaces = datalink::interfaces();
        let interface = interfaces
            .into_iter()
            .find(|iface| iface.name == interface_name)
            .ok_or_else(|| {
                HuginnNetError::MissConfiguration(format!(
                    "Could not find network interface: {interface_name}"
                ))
            })?;

        debug!("Using network interface: {}", interface.name);

        let config = Config { promiscuous: true, ..Config::default() };

        let (_tx, mut rx) = match datalink::channel(&interface, config) {
            Ok(Channel::Ethernet(tx, rx)) => (tx, rx),
            Ok(_) => {
                return Err(HuginnNetError::MissConfiguration(
                    "Unhandled channel type".to_string(),
                ));
            }
            Err(e) => {
                return Err(HuginnNetError::MissConfiguration(format!(
                    "Unable to create channel: {e}"
                )));
            }
        };

        self.process_with(
            move || match rx.next() {
                Ok(packet) => Some(Ok(packet.to_vec())),
                Err(e) => Some(Err(HuginnNetError::MissConfiguration(format!(
                    "Error receiving packet: {e}"
                )))),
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
    /// - If the PCAP file cannot be opened or read.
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

        self.process_with(
            move || match pcap_reader.next_packet() {
                Some(Ok(packet)) => Some(Ok(packet.data().to_vec())),
                Some(Err(e)) => Some(Err(HuginnNetError::MissConfiguration(format!(
                    "Error reading PCAP packet: {e}"
                )))),
                None => None,
            },
            sender,
            cancel_signal,
        )
    }

    /// Analyzes a TCP packet and returns a `FingerprintResult` object.
    ///
    /// # Parameters
    /// - `packet`: A reference to the TCP packet to analyze.
    ///
    /// # Returns
    /// A `FingerprintResult` object containing the analysis results.
    pub fn analyze_tcp(&mut self, packet: &[u8]) -> FingerprintResult {
        #[cfg(feature = "http-akamai-keylog")]
        let akamai = self.keylog_packet(packet);
        #[cfg_attr(not(feature = "http-akamai-keylog"), allow(unused_mut))]
        let mut result = self.analyze_observable(packet);
        #[cfg(feature = "http-akamai-keylog")]
        if akamai.is_some() {
            result.http_akamai = akamai;
        }
        result
    }

    fn analyze_observable(&mut self, packet: &[u8]) -> FingerprintResult {
        match ObservablePackage::extract(
            packet,
            &mut self.connection_tracker,
            &mut self.http_flows,
            &self.http_processors,
            &self.config,
        ) {
            Ok(observable_package) => {
                #[cfg(feature = "tcp-mtu")]
                let mtu: Option<MTUOutput> = observable_package.mtu.map(|observable_mtu| {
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
                        link: link_quality,
                        mtu: observable_mtu.value,
                    }
                });

                #[cfg(feature = "tcp-syn")]
                let syn: Option<SynTCPOutput> =
                    observable_package.tcp_request.map(|observable_tcp| {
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
                        role: UptimeRole::Client,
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
                        role: UptimeRole::Server,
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
                                self.observed_os.lookup(
                                    observable_package.source.ip,
                                    observable_package.source.port,
                                )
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
                let http_response: Option<HttpResponseOutput> = observable_package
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

                #[cfg(any(feature = "http-akamai-cleartext", feature = "http-akamai-keylog"))]
                let http_akamai: Option<huginn_net_http::AkamaiOutput> =
                    observable_package.http_akamai;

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

                FingerprintResult {
                    #[cfg(feature = "tcp-syn")]
                    tcp_syn: syn,
                    #[cfg(feature = "tcp-syn-ack")]
                    tcp_syn_ack: syn_ack,
                    #[cfg(feature = "tcp-mtu")]
                    tcp_mtu: mtu,
                    #[cfg(feature = "tcp-uptime")]
                    tcp_client_uptime: client_uptime,
                    #[cfg(feature = "tcp-uptime")]
                    tcp_server_uptime: server_uptime,
                    #[cfg(feature = "http-p0f-request")]
                    http_request,
                    #[cfg(feature = "http-p0f-response")]
                    http_response,
                    #[cfg(any(feature = "http-akamai-cleartext", feature = "http-akamai-keylog"))]
                    http_akamai,
                    tls_client,
                }
            }
            Err(error) => {
                debug!("Fail to process signature: {}", error);
                FingerprintResult::empty()
            }
        }
    }
}
