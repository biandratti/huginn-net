#[cfg(any(feature = "http-p0f-request", feature = "http-akamai"))]
use huginn_net_http::output::HttpRequestOutput;
#[cfg(feature = "http-p0f-response")]
use huginn_net_http::output::HttpResponseOutput;
#[cfg(feature = "tcp-mtu")]
use huginn_net_tcp::output::MTUOutput;
#[cfg(feature = "tcp-syn-ack")]
use huginn_net_tcp::output::SynAckTCPOutput;
#[cfg(feature = "tcp-syn")]
use huginn_net_tcp::output::SynTCPOutput;
#[cfg(feature = "tcp-uptime")]
use huginn_net_tcp::output::UptimeOutput;
use huginn_net_tls::output::TlsClientOutput;

/// Represents the output from the Huginn Net analyzer.
///
/// This struct contains various optional outputs that can be derived
/// from analyzing TCP, HTTP, and TLS packets.
#[derive(Debug, Default)]
#[cfg_attr(feature = "json", derive(serde::Serialize))]
pub struct FingerprintResult {
    /// Information derived from TCP SYN packets.
    ///
    /// Present only when the `tcp-syn` feature is enabled.
    #[cfg(feature = "tcp-syn")]
    pub tcp_syn: Option<SynTCPOutput>,

    /// Information derived from TCP SYN-ACK packets.
    ///
    /// Present only when the `tcp-syn-ack` feature is enabled.
    #[cfg(feature = "tcp-syn-ack")]
    pub tcp_syn_ack: Option<SynAckTCPOutput>,

    /// The Maximum Transmission Unit (MTU) of the link of the TCP client.
    ///
    /// Present only when the `tcp-mtu` feature is enabled.
    #[cfg(feature = "tcp-mtu")]
    pub tcp_client_mtu: Option<MTUOutput>,

    /// The Maximum Transmission Unit (MTU) of the link of the TCP server.
    ///
    /// Present only when the `tcp-mtu` feature is enabled.
    #[cfg(feature = "tcp-mtu")]
    pub tcp_server_mtu: Option<MTUOutput>,

    /// Information about the TCP client system uptime.
    ///
    /// Present only when the `tcp-uptime` feature is enabled.
    #[cfg(feature = "tcp-uptime")]
    pub tcp_client_uptime: Option<UptimeOutput>,

    /// Information about the TCP server system uptime.
    ///
    /// Present only when the `tcp-uptime` feature is enabled.
    #[cfg(feature = "tcp-uptime")]
    pub tcp_server_uptime: Option<UptimeOutput>,

    /// The HTTP requests that end in the packet: at most one, unless
    /// [every request is read](crate::HuginnNet::with_all_http_requests).
    ///
    /// Present only when the `http-p0f-request` or the `http-akamai` feature is enabled.
    #[cfg(any(feature = "http-p0f-request", feature = "http-akamai"))]
    pub http_requests: Vec<HttpRequestOutput>,

    /// Information derived from HTTP response headers.
    ///
    /// Present only when the `http-p0f-response` feature is enabled.
    #[cfg(feature = "http-p0f-response")]
    pub http_response: Option<HttpResponseOutput>,

    /// Information derived from TLS ClientHello analysis using JA4 fingerprinting.
    /// JA4 methodology by FoxIO, LLC. The first version was based on FoxIO's JA4 code.
    pub tls_client: Option<TlsClientOutput>,
}

impl FingerprintResult {
    /// Whether no protocol has a result.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        [
            #[cfg(feature = "tcp-syn")]
            self.tcp_syn.is_none(),
            #[cfg(feature = "tcp-syn-ack")]
            self.tcp_syn_ack.is_none(),
            #[cfg(feature = "tcp-mtu")]
            self.tcp_client_mtu.is_none(),
            #[cfg(feature = "tcp-mtu")]
            self.tcp_server_mtu.is_none(),
            #[cfg(feature = "tcp-uptime")]
            self.tcp_client_uptime.is_none(),
            #[cfg(feature = "tcp-uptime")]
            self.tcp_server_uptime.is_none(),
            #[cfg(any(feature = "http-p0f-request", feature = "http-akamai"))]
            self.http_requests.is_empty(),
            #[cfg(feature = "http-p0f-response")]
            self.http_response.is_none(),
            self.tls_client.is_none(),
        ]
        .into_iter()
        .all(std::convert::identity)
    }
}
