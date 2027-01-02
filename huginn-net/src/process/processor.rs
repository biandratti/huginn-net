//! Reads each packet for every protocol: one processor per sequential run or per worker.

use super::{CapturedPacket, IpPort, ObservablePackage, ProtocolErrors, Stage, StageError};
use crate::AnalysisConfig;
#[cfg(all(feature = "db", feature = "tcp-syn", feature = "http-p0f-request"))]
use crate::analyzer::observed_os::ObservedOsCache;
use crate::error::HuginnNetError;
use crate::output::FingerprintResult;
use crate::stats::PROTOCOLS;
#[cfg(feature = "db")]
use huginn_net_db::Database;
#[cfg(all(
    feature = "db",
    any(
        feature = "http-p0f-request",
        feature = "http-p0f-response",
        feature = "http-akamai"
    )
))]
use huginn_net_db::HttpSignatureMatcher;
#[cfg(all(
    feature = "db",
    any(feature = "tcp-syn", feature = "tcp-syn-ack", feature = "tcp-mtu")
))]
use huginn_net_db::TcpSignatureMatcher;
#[cfg(any(
    feature = "http-p0f-request",
    feature = "http-p0f-response",
    feature = "http-akamai"
))]
use huginn_net_http::HttpMatcher;
#[cfg(feature = "http-keylog")]
use huginn_net_http::KeyLog;
#[cfg(any(feature = "http-p0f-request", feature = "http-akamai"))]
use huginn_net_http::ObservedOsInput;
use huginn_net_http::http_process::{HttpFlows, HttpProcessors};
#[cfg(any(feature = "http-p0f-request", feature = "http-akamai"))]
use huginn_net_http::process::request_output;
#[cfg(feature = "http-p0f-response")]
use huginn_net_http::process::response_output;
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
use huginn_net_tcp::shared::link::{Frame, may_be_tcp};
use huginn_net_tcp::shared::pool::{Outcome, Processor, hash_connection};
use huginn_net_tcp::shared::stats::{FlowCounts, Protocol};
use huginn_net_tcp::{ConnectionTracker, FilterConfig, raw_filter};
use huginn_net_tls::TlsFlows;
use huginn_net_tls::output::TlsClientOutput;
use std::fmt;
use std::num::NonZeroUsize;
#[cfg(feature = "db")]
use std::sync::Arc;

/// What the user chose, the same for every worker.
#[derive(Clone)]
pub(crate) struct Settings {
    /// Of each worker.
    pub(crate) max_connections: NonZeroUsize,
    pub(crate) config: AnalysisConfig,
    /// Without it the results say that matching is disabled.
    #[cfg(feature = "db")]
    pub(crate) database: Option<Arc<Database>>,
    pub(crate) filter: Option<FilterConfig>,
    #[cfg(any(feature = "http-p0f-request", feature = "http-akamai"))]
    pub(crate) all_http_requests: bool,
    #[cfg(feature = "http-keylog")]
    pub(crate) keylog: Option<KeyLog>,
}

/// Reads packets for every enabled protocol. Owns their connections.
pub(crate) struct PacketProcessor {
    settings: Settings,
    connection_tracker: ConnectionTracker,
    http_flows: HttpFlows,
    http_processors: HttpProcessors,
    tls_flows: TlsFlows,
    #[cfg(all(feature = "db", feature = "tcp-syn", feature = "http-p0f-request"))]
    observed_os: ObservedOsCache,
}

/// Why a packet was not processed, or not by every protocol.
pub(crate) enum PacketError {
    /// By none of them.
    Packet(HuginnNetError),
    /// By these.
    Protocols(ProtocolErrors),
}

impl fmt::Display for PacketError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Packet(error) => error.fmt(f),
            Self::Protocols(errors) => {
                for (index, error) in errors.iter().enumerate() {
                    let separator = if index == 0 { "" } else { "; " };
                    write!(f, "{separator}{error}")?;
                }
                Ok(())
            }
        }
    }
}

impl PacketProcessor {
    pub(crate) fn new(settings: Settings) -> Self {
        let max_connections = settings.max_connections.get();
        let http_flows = HttpFlows::new(max_connections);
        #[cfg(any(feature = "http-p0f-request", feature = "http-akamai"))]
        let http_flows = if settings.all_http_requests {
            http_flows.with_all_requests()
        } else {
            http_flows
        };
        #[cfg(feature = "http-keylog")]
        let http_flows = match &settings.keylog {
            Some(keylog) => http_flows.with_keylog(keylog.clone()),
            None => http_flows,
        };
        Self {
            settings,
            connection_tracker: ConnectionTracker::new(max_connections),
            http_flows,
            http_processors: HttpProcessors::new(),
            tls_flows: TlsFlows::new(max_connections),
            #[cfg(all(feature = "db", feature = "tcp-syn", feature = "http-p0f-request"))]
            observed_os: ObservedOsCache::new(max_connections),
        }
    }

    /// What `packet` shows in each protocol, and the protocols that failed.
    pub(crate) fn fingerprint(
        &mut self,
        packet: CapturedPacket<'_>,
    ) -> Result<(FingerprintResult, ProtocolErrors), StageError> {
        let observable_package = ObservablePackage::extract_staged(
            packet,
            &mut self.connection_tracker,
            &mut self.http_flows,
            &self.http_processors,
            &mut self.tls_flows,
            &self.settings.config,
        )?;
        // As the HTTP connection, which is followed while its client sends packets.
        #[cfg(all(feature = "db", feature = "tcp-syn", feature = "http-p0f-request"))]
        if self.settings.all_http_requests {
            let source = &observable_package.source;
            self.observed_os.renew(source.ip, source.port);
        }

        #[cfg(all(
            feature = "db",
            any(feature = "tcp-syn", feature = "tcp-syn-ack", feature = "tcp-mtu")
        ))]
        let tcp_matcher = self
            .settings
            .database
            .as_deref()
            .map(|database| TcpSignatureMatcher::new(&database.tcp));
        #[cfg(all(
            feature = "db",
            any(feature = "tcp-syn", feature = "tcp-syn-ack", feature = "tcp-mtu")
        ))]
        let tcp_matcher = tcp_matcher
            .as_ref()
            .map(|matcher| matcher as &dyn TcpMatcher);
        #[cfg(all(
            not(feature = "db"),
            any(feature = "tcp-syn", feature = "tcp-syn-ack", feature = "tcp-mtu")
        ))]
        let tcp_matcher: Option<&dyn TcpMatcher> = None;
        #[cfg(all(
            feature = "db",
            any(
                feature = "http-p0f-request",
                feature = "http-p0f-response",
                feature = "http-akamai"
            )
        ))]
        let http_matcher = self
            .settings
            .database
            .as_deref()
            .map(|database| HttpSignatureMatcher::new(&database.http));
        #[cfg(all(
            feature = "db",
            any(
                feature = "http-p0f-request",
                feature = "http-p0f-response",
                feature = "http-akamai"
            )
        ))]
        let http_matcher = http_matcher
            .as_ref()
            .map(|matcher| matcher as &dyn HttpMatcher);
        #[cfg(all(
            not(feature = "db"),
            any(
                feature = "http-p0f-request",
                feature = "http-p0f-response",
                feature = "http-akamai"
            )
        ))]
        let http_matcher: Option<&dyn HttpMatcher> = None;

        let IpPort { ip: source_ip, port: source_port } = observable_package.source;
        let IpPort { ip: destination_ip, port: destination_port } = observable_package.destination;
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
                    .settings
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

impl Processor for PacketProcessor {
    type Output = FingerprintResult;
    type Error = PacketError;
    type FlowCounts = [FlowCounts; 3];
    const NAME: &'static str = "huginn-net";
    const PROTOCOLS: &'static [Protocol<FingerprintResult>] = PROTOCOLS;

    fn process(
        &mut self,
        packet: &Frame,
    ) -> Result<Outcome<FingerprintResult, PacketError>, PacketError> {
        if let Some(filter) = &self.settings.filter {
            if !raw_filter::apply(&packet.data, packet.link, filter) {
                return Ok(Outcome::Filtered);
            }
        }
        let fingerprint = self.fingerprint(CapturedPacket {
            data: &packet.data,
            link: packet.link,
            received: packet.received,
        });
        let (result, errors) = match fingerprint {
            Ok(fingerprint) => fingerprint,
            // Nothing to report, not an error.
            Err((Stage::NotTcp, _)) => return Ok(Outcome::Nothing),
            Err((Stage::Packet, error)) => return Err(PacketError::Packet(error)),
        };
        let has_errors = errors.iter().next().is_some();
        match (result.is_empty(), has_errors) {
            (true, false) => Ok(Outcome::Nothing),
            (true, true) => Err(PacketError::Protocols(errors)),
            (false, false) => Ok(Outcome::Result(result)),
            (false, true) => Ok(Outcome::ResultAndError(result, PacketError::Protocols(errors))),
        }
    }

    fn finish(&mut self) {
        self.http_flows.finish(&self.http_processors);
        self.tls_flows.finish();
    }

    fn take_counts(&mut self) -> [FlowCounts; 3] {
        let http = self.http_flows.take_counts();
        let tls = self.tls_flows.take_counts();
        // Each crate has its own type.
        [
            self.connection_tracker.take_counts(),
            FlowCounts {
                repeated: http.repeated,
                evicted: http.evicted,
                incomplete: http.incomplete,
                undecrypted: http.undecrypted,
            },
            FlowCounts {
                repeated: tls.repeated,
                evicted: tls.evicted,
                incomplete: tls.incomplete,
                undecrypted: tls.undecrypted,
            },
        ]
    }

    fn failed(error: &PacketError) -> impl IntoIterator<Item = bool> {
        match error {
            PacketError::Packet(_) => [true; 3],
            PacketError::Protocols(ProtocolErrors { tcp, http, tls }) => {
                [tcp.is_some(), http.is_some(), tls.is_some()]
            }
        }
    }

    fn accepts(packet: &Frame) -> bool {
        may_be_tcp(&packet.data, packet.link)
    }

    fn route(packet: &Frame) -> Option<usize> {
        hash_connection(&packet.data, packet.link)
    }
}
