#[cfg(feature = "akamai")]
use super::frames::Http2Frame;
use super::frames::Http2FrameType;
use super::parser as http2_parser;
use super::parser::{Http2FrameHeader, ReadRequest};
#[cfg(any(feature = "p0f-request", feature = "akamai"))]
use super::requests::Http2Requests;
#[cfg(feature = "akamai")]
use crate::akamai::{Akamai, PseudoHeader, extractor::fingerprint};
use crate::error::HuginnNetHttpError;
use crate::http::common::{self as http_common, Message};
use crate::http::languages as http_languages;
use crate::http::names;
use crate::http::observable::{ObservableHttpRequest, ObservableHttpResponse};
use crate::shared::parse::Parsed;

pub use crate::http::common::extract_traffic_classification;

/// Detects HTTP/2 requests and responses and turns them into observations.
pub struct Http2Processor {
    parser: http2_parser::Http2Parser,
}

impl Default for Http2Processor {
    fn default() -> Self {
        Self::new()
    }
}

impl Http2Processor {
    /// A processor with the default parser.
    pub fn new() -> Self {
        Self { parser: http2_parser::Http2Parser::new() }
    }

    /// A request starts with the connection preface (RFC 9113 section 3.4).
    pub fn can_process_request(&self, data: &[u8]) -> bool {
        http2_parser::is_http2_traffic(data)
    }

    /// A response has no preface: its first bytes must look like a frame header.
    pub fn can_process_response(&self, data: &[u8]) -> bool {
        looks_like_http2_response(data)
    }

    /// Whether the first frame is SETTINGS, on stream 0: how a server must start an HTTP/2 connection
    /// (RFC 9113, 3.4 and 6.5).
    #[cfg(feature = "p0f-response")]
    pub(crate) fn starts_server_connection(&self, data: &[u8]) -> bool {
        let (frames, _) = self.parser.parse_frames(data);
        frames.first().is_some_and(|frame| {
            frame.frame_type == Http2FrameType::Settings && frame.stream_id == 0
        })
    }

    /// Whether `data`, without a whole response, has the start of one: a server also sends other frames
    /// before it.
    #[cfg(feature = "p0f-response")]
    pub(crate) fn has_started_response(&self, data: &[u8]) -> bool {
        let (frames, rest) = self.parser.split_frames(data);
        self.starts_server_connection(data)
            && (frames
                .iter()
                .any(|frame| frame.frame_type == Http2FrameType::Headers)
                || Http2FrameHeader::read(rest)
                    .is_some_and(|header| header.frame_type == Http2FrameType::Headers))
    }

    /// The first request of a connection, from its preface.
    pub fn process_request(
        &self,
        data: &[u8],
    ) -> Result<Parsed<ObservableHttpRequest>, HuginnNetHttpError> {
        parse_http2_request(data, &self.parser)
    }

    /// Reads the next frame of a connection. Returns its size, and the request if it ends one, or why
    /// it is not valid.
    #[cfg(any(feature = "p0f-request", feature = "akamai"))]
    pub(crate) fn read_request(
        &self,
        requests: &mut Http2Requests,
        data: &[u8],
    ) -> Result<Parsed<ObservedFrame>, HuginnNetHttpError> {
        http_common::observe(
            requests.read(&self.parser, data),
            Message::Http2Request,
            |(size, read)| {
                let observe = |read: Result<ReadRequest, _>| {
                    read.map(observe_request)
                        .map_err(|error| http_common::parse_error(error, Message::Http2Request))
                };
                (size, read.map(observe))
            },
        )
    }

    /// The first final response of a connection.
    pub fn process_response(
        &self,
        data: &[u8],
    ) -> Result<Parsed<ObservableHttpResponse>, HuginnNetHttpError> {
        parse_http2_response(data, &self.parser)
    }
}

/// The size of a frame, and the request that it ends.
#[cfg(any(feature = "p0f-request", feature = "akamai"))]
type ObservedFrame = (usize, Option<Result<ObservableHttpRequest, HuginnNetHttpError>>);

/// What is observed of a request, with its fingerprints.
fn observe_request(read: ReadRequest) -> ObservableHttpRequest {
    let observable = convert_http2_request_to_observable(read.request);
    #[cfg(feature = "akamai")]
    let observable = ObservableHttpRequest {
        akamai: akamai(&read.frames, read.pseudo_header_order),
        ..observable
    };
    observable
}

/// The Akamai fingerprint of the connection that starts with `frames`.
#[cfg(feature = "akamai")]
fn akamai(frames: &[Http2Frame], pseudo_header_order: Vec<PseudoHeader>) -> Option<Akamai> {
    // A name that is not UTF-8 was read with this character: there is no order to give.
    let is_broken = |header: &PseudoHeader| match header {
        PseudoHeader::Unknown(name) => name.contains(char::REPLACEMENT_CHARACTER),
        _ => false,
    };
    if pseudo_header_order.iter().any(is_broken) {
        return None;
    }
    let Ok(akamai) = fingerprint(frames, || Ok(pseudo_header_order)) else {
        // The frame that is broken is in `malformed`: the request is still valid.
        return None;
    };
    Some(akamai)
}

/// The usual headers that a request does not have.
#[cfg(feature = "p0f-request")]
fn absent_headers(req: &http2_parser::Http2Request) -> Vec<crate::http::Header> {
    let mut absent = http_common::absent_headers(&req.headers, true);
    // `:authority` carries the host in HTTP/2 (RFC 9113, 8.3.1).
    if req.authority.is_some() {
        absent.retain(|header| !header.name.eq_ignore_ascii_case(names::HOST));
    }
    absent
}

/// What is observed of a parsed request. Without `akamai`, which is of the frames: use
/// [`Http2Processor::process_request`] to get it.
pub fn convert_http2_request_to_observable(
    req: http2_parser::Http2Request,
) -> ObservableHttpRequest {
    let user_agent = http_common::header_value(&req.headers, names::USER_AGENT);
    let lang = http_common::header_value(&req.headers, names::ACCEPT_LANGUAGE)
        .and_then(http_languages::get_highest_quality_language);

    ObservableHttpRequest {
        #[cfg(feature = "p0f-request")]
        p0f: crate::observable::P0fHttpRequest {
            version: req.version,
            horder: http_common::signature_headers(&req.headers, true, str::eq_ignore_ascii_case),
            habsent: absent_headers(&req),
            expsw: extract_traffic_classification(user_agent.as_deref()),
        },
        version: req.version,
        lang,
        user_agent,
        headers: req.headers,
        malformed: req.malformed,
        #[cfg(feature = "akamai")]
        akamai: None,
        cookies: req.cookies,
        referer: req.referer,
        method: Some(req.method),
        uri: req.path,
        authority: req.authority,
    }
}

/// What is observed of a parsed response.
pub fn convert_http2_response_to_observable(
    res: http2_parser::Http2Response,
) -> ObservableHttpResponse {
    ObservableHttpResponse {
        p0f: crate::observable::P0fHttpResponse {
            version: res.version,
            horder: http_common::signature_headers(&res.headers, false, str::eq_ignore_ascii_case),
            habsent: http_common::absent_headers(&res.headers, false),
            expsw: extract_traffic_classification(res.server.as_deref()),
        },
        headers: res.headers,
        malformed: Vec::new(),
        status_code: Some(res.status),
    }
}

/// Parse HTTP/2 request and convert to ObservableHttpRequest
pub fn parse_http2_request(
    data: &[u8],
    parser: &http2_parser::Http2Parser,
) -> Result<Parsed<ObservableHttpRequest>, HuginnNetHttpError> {
    http_common::observe(parser.read_request(data), Message::Http2Request, observe_request)
}

fn parse_http2_response(
    data: &[u8],
    parser: &http2_parser::Http2Parser,
) -> Result<Parsed<ObservableHttpResponse>, HuginnNetHttpError> {
    http_common::observe(
        parser.parse_response(data),
        Message::Http2Response,
        convert_http2_response_to_observable,
    )
}

/// Whether the data starts with something shaped like an HTTP/2 frame header (RFC 9113
/// section 4.1): a length within the default `SETTINGS_MAX_FRAME_SIZE` of 16384 and a known
/// frame type, the ten of RFC 9113 plus ALTSVC (10, RFC 7838). Responses carry no preface, so
/// this is the only cheap test.
pub fn looks_like_http2_response(data: &[u8]) -> bool {
    let Some(header) = Http2FrameHeader::read(data) else {
        return false;
    };
    header.length <= 16384 && !matches!(header.frame_type, Http2FrameType::Unknown(11..))
}
