/// The connections and the HTTP data of their packets.
pub mod flow;
pub mod processor;
#[cfg(any(feature = "p0f-request", feature = "akamai"))]
mod requests;
#[cfg(feature = "keylog")]
mod tls;

pub use flow::{HttpFlows, HttpProcessors, ObservableHttpPackage};
pub use processor::HttpPacketProcessor;

use self::flow::{Segment, process_segment};
use crate::error::HuginnNetHttpError;
use crate::http::ObservedOsSource;
#[cfg(any(feature = "p0f-request", feature = "akamai"))]
use crate::http::observable::ObservableHttpRequest;
#[cfg(feature = "p0f-response")]
use crate::http::observable::ObservableHttpResponse;
#[cfg(feature = "p0f-request")]
use crate::http::{HttpParams, UaOsAgreement, check_ua_os_agreement};
#[cfg(any(feature = "p0f-request", feature = "p0f-response"))]
use crate::http::{MatchedSignatureNotes, build_params};
#[cfg(any(feature = "p0f-request", feature = "akamai"))]
use crate::http::{ObservedOsInput, Transport};
use crate::matcher_api::HttpMatcher;
#[cfg(feature = "p0f-request")]
use crate::output::BrowserQualityMatched;
#[cfg(any(feature = "p0f-request", feature = "akamai"))]
use crate::output::HttpRequestOutput;
use crate::output::{HttpAnalysisResult, IpPort};
#[cfg(feature = "p0f-response")]
use crate::output::{HttpResponseOutput, WebServerQualityMatched};
#[cfg(any(feature = "p0f-request", feature = "p0f-response"))]
use crate::output::{MatchQuality, OsKind};
use pnet::packet::ipv4::Ipv4Packet;
use pnet::packet::ipv6::Ipv6Packet;
use std::sync::Arc;

/// Thread-safe HTTP matcher, e.g. `huginn_net_db::SharedHttpSignatureMatcher`.
pub type SharedHttpMatcher = Arc<dyn HttpMatcher + Send + Sync>;

/// Thread-safe observed-OS source.
pub type SharedObservedOsSource = Arc<dyn ObservedOsSource + Send + Sync>;

/// Reads the HTTP data of an IPv4 packet and matches it. The error is of the HTTP data: see
/// [`ObservableHttpPackage::error`].
///
/// # Errors
/// If the packet has no whole TCP header.
#[inline]
pub fn process_ipv4_packet(
    ipv4: &Ipv4Packet<'_>,
    http_flows: &mut HttpFlows,
    http_processors: &HttpProcessors,
    matcher: Option<&dyn HttpMatcher>,
    os_source: Option<&dyn ObservedOsSource>,
) -> Result<(HttpAnalysisResult, Option<HuginnNetHttpError>), HuginnNetHttpError> {
    process(&Segment::ipv4(ipv4)?, http_flows, http_processors, matcher, os_source)
}

/// Reads the HTTP data of an IPv6 packet and matches it. The error is of the HTTP data: see
/// [`ObservableHttpPackage::error`].
///
/// # Errors
/// If the packet has no whole TCP header.
#[inline]
pub fn process_ipv6_packet(
    ipv6: &Ipv6Packet<'_>,
    http_flows: &mut HttpFlows,
    http_processors: &HttpProcessors,
    matcher: Option<&dyn HttpMatcher>,
    os_source: Option<&dyn ObservedOsSource>,
) -> Result<(HttpAnalysisResult, Option<HuginnNetHttpError>), HuginnNetHttpError> {
    process(&Segment::ipv6(ipv6)?, http_flows, http_processors, matcher, os_source)
}

fn process(
    segment: &Segment<'_>,
    http_flows: &mut HttpFlows,
    http_processors: &HttpProcessors,
    matcher: Option<&dyn HttpMatcher>,
    os_source: Option<&dyn ObservedOsSource>,
) -> Result<(HttpAnalysisResult, Option<HuginnNetHttpError>), HuginnNetHttpError> {
    let mut http_package = process_segment(segment, http_flows, http_processors)?;
    let error = http_package.error.take();
    let port = |(ip, port)| IpPort { ip, port };
    let (source, destination) = (port(segment.source), port(segment.destination));
    Ok((build_http_result(http_package, source, destination, matcher, os_source), error))
}

fn build_http_result(
    http_package: ObservableHttpPackage,
    source: IpPort,
    destination: IpPort,
    matcher: Option<&dyn HttpMatcher>,
    os_source: Option<&dyn ObservedOsSource>,
) -> HttpAnalysisResult {
    #[cfg(not(any(feature = "p0f-request", feature = "p0f-response", feature = "akamai")))]
    let _ = (&http_package, &source, &destination, &matcher, &os_source);
    #[cfg(all(
        feature = "p0f-response",
        not(any(feature = "p0f-request", feature = "akamai"))
    ))]
    let _ = os_source;

    #[cfg(any(feature = "p0f-request", feature = "akamai"))]
    let transport = http_package.transport;

    HttpAnalysisResult {
        #[cfg(any(feature = "p0f-request", feature = "akamai"))]
        http_requests: http_package
            .http_requests
            .into_iter()
            .map(|request| {
                let os = os_source.map(|os| os.observed_os(source.ip, source.port));
                let observed = match &os {
                    None => ObservedOsInput::NoSource,
                    Some(None) => ObservedOsInput::Missing,
                    Some(Some(os)) => ObservedOsInput::Present(os),
                };
                request_output(request, transport, source, destination, matcher, observed)
            })
            .collect(),
        #[cfg(feature = "p0f-response")]
        http_response: http_package
            .http_response
            .map(|http_response| response_output(http_response, source, destination, matcher)),
    }
}

/// The result of a request. Without `p0f-request`, `matcher` and `observed` are not used.
#[cfg(any(feature = "p0f-request", feature = "akamai"))]
#[doc(hidden)]
pub fn request_output(
    request: ObservableHttpRequest,
    transport: Transport,
    source: IpPort,
    destination: IpPort,
    matcher: Option<&dyn HttpMatcher>,
    observed: ObservedOsInput<'_>,
) -> HttpRequestOutput {
    #[cfg(feature = "p0f-request")]
    let (params, browser_matched, ua_os) = match_request(&request, matcher, observed);
    #[cfg(not(feature = "p0f-request"))]
    let _ = (matcher, observed);

    HttpRequestOutput {
        source,
        destination,
        transport,
        lang: request.lang.clone(),
        #[cfg(feature = "p0f-request")]
        params,
        #[cfg(feature = "p0f-request")]
        browser_matched,
        #[cfg(feature = "p0f-request")]
        ua_os,
        sig: request,
    }
}

/// Compares the p0f fingerprint of a request with the signatures.
#[cfg(feature = "p0f-request")]
fn match_request(
    request: &ObservableHttpRequest,
    matcher: Option<&dyn HttpMatcher>,
    observed: ObservedOsInput<'_>,
) -> (HttpParams, BrowserQualityMatched, UaOsAgreement) {
    let found = matcher.and_then(|matcher| matcher.match_http_request(&request.p0f));
    let notes = found.as_ref().map(|found| MatchedSignatureNotes {
        dishonest: found.dishonest,
        generic: found.browser.kind == OsKind::Generic,
    });
    let quality = match (&found, matcher) {
        (Some(found), _) => MatchQuality::Matched(found.rank.clone()),
        (None, Some(_)) => MatchQuality::NotMatched,
        (None, None) => MatchQuality::Disabled,
    };
    let user_agent = request.user_agent.as_deref();
    let ua_os = check_ua_os_agreement(user_agent, found.as_ref(), matcher, observed);
    let browser = found.map(|found| found.browser);
    (
        build_params(&request.p0f.expsw, notes),
        BrowserQualityMatched { browser, quality },
        ua_os,
    )
}

/// The result of a response.
#[cfg(feature = "p0f-response")]
#[doc(hidden)]
pub fn response_output(
    http_response: ObservableHttpResponse,
    source: IpPort,
    destination: IpPort,
    matcher: Option<&dyn HttpMatcher>,
) -> HttpResponseOutput {
    let (web_server_quality, notes) = match matcher {
        Some(m) => match m.match_http_response(&http_response.p0f) {
            Some(resp_match) => {
                let notes = MatchedSignatureNotes {
                    dishonest: resp_match.dishonest,
                    generic: resp_match.web_server.kind == OsKind::Generic,
                };
                (
                    WebServerQualityMatched {
                        web_server: Some(resp_match.web_server),
                        quality: MatchQuality::Matched(resp_match.rank),
                    },
                    Some(notes),
                )
            }
            None => (
                WebServerQualityMatched { web_server: None, quality: MatchQuality::NotMatched },
                None,
            ),
        },
        None => (
            WebServerQualityMatched { web_server: None, quality: MatchQuality::Disabled },
            None,
        ),
    };

    HttpResponseOutput {
        source,
        destination,
        params: build_params(&http_response.p0f.expsw, notes),
        web_server_matched: web_server_quality,
        sig: http_response,
    }
}
