use super::parser as http2_parser;
use crate::error::HuginnNetHttpError;
use crate::http;
use crate::http::common as http_common;
use crate::http::common::HttpProcessor;
use crate::http::languages as http_languages;
use crate::http::observable::{ObservableHttpRequest, ObservableHttpResponse};

pub use crate::http::common::extract_traffic_classification;

/// HTTP/2 Protocol Processor
///
/// Implements the HttpProcessor trait for HTTP/2 protocol.
/// Handles both request and response processing with proper protocol detection.
/// Contains a parser instance that is created once and reused.
pub struct Http2Processor {
    parser: http2_parser::Http2Parser,
}

impl Http2Processor {
    pub fn new() -> Self {
        Self { parser: http2_parser::Http2Parser::new() }
    }
}

impl Default for Http2Processor {
    fn default() -> Self {
        Self::new()
    }
}

impl HttpProcessor for Http2Processor {
    fn can_process_request(&self, data: &[u8]) -> bool {
        // VERY SPECIFIC: HTTP/2 requests MUST start with exact connection preface
        if data.len() < 24 {
            // Minimum for preface
            return false;
        }

        // SPECIFIC: Must start with exact HTTP/2 connection preface
        http2_parser::is_http2_traffic(data)
    }

    fn can_process_response(&self, data: &[u8]) -> bool {
        // VERY SPECIFIC: HTTP/2 responses are frame-based, not text-based
        if data.len() < 9 {
            // Minimum frame header size
            return false;
        }

        // SPECIFIC: Must NOT look like HTTP/1.x first
        let data_str = String::from_utf8_lossy(&data[..data.len().min(20)]);
        if data_str.starts_with("HTTP/1.") {
            return false;
        }

        // SPECIFIC: Must look like valid HTTP/2 frame
        looks_like_http2_response(data)
    }

    fn process_request(
        &self,
        data: &[u8],
    ) -> Result<Option<ObservableHttpRequest>, HuginnNetHttpError> {
        parse_http2_request(data, &self.parser)
    }

    fn process_response(
        &self,
        data: &[u8],
    ) -> Result<Option<ObservableHttpResponse>, HuginnNetHttpError> {
        parse_http2_response(data, &self.parser)
    }

    fn supported_version(&self) -> http::Version {
        http::Version::V20
    }

    fn name(&self) -> &'static str {
        "HTTP/2"
    }
}

pub fn convert_http2_request_to_observable(
    req: http2_parser::Http2Request,
) -> ObservableHttpRequest {
    let user_agent = http_common::header_value(&req.headers, "user-agent");
    let lang = http_common::header_value(&req.headers, "accept-language")
        .and_then(http_languages::get_highest_quality_language);

    ObservableHttpRequest {
        matching: crate::observable::HttpRequestObservation {
            version: req.version,
            horder: http_common::signature_headers(&req.headers, true, str::eq_ignore_ascii_case),
            habsent: http_common::absent_headers(&req.headers, true),
            expsw: extract_traffic_classification(user_agent.as_deref()),
        },
        lang,
        user_agent,
        headers: req.headers,
        cookies: req.cookies,
        referer: req.referer,
        method: Some(req.method),
        uri: Some(req.path),
    }
}

pub fn convert_http2_response_to_observable(
    res: http2_parser::Http2Response,
) -> ObservableHttpResponse {
    ObservableHttpResponse {
        matching: crate::observable::HttpResponseObservation {
            version: res.version,
            horder: http_common::signature_headers(&res.headers, false, str::eq_ignore_ascii_case),
            habsent: http_common::absent_headers(&res.headers, false),
            expsw: extract_traffic_classification(res.server.as_deref()),
        },
        headers: res.headers,
        status_code: Some(res.status),
    }
}

/// Parse HTTP/2 request and convert to ObservableHttpRequest
pub fn parse_http2_request(
    data: &[u8],
    parser: &http2_parser::Http2Parser,
) -> Result<Option<ObservableHttpRequest>, HuginnNetHttpError> {
    http_common::observe(
        parser.parse_request(data),
        "HTTP/2 request",
        convert_http2_request_to_observable,
    )
}

fn parse_http2_response(
    data: &[u8],
    parser: &http2_parser::Http2Parser,
) -> Result<Option<ObservableHttpResponse>, HuginnNetHttpError> {
    http_common::observe(
        parser.parse_response(data),
        "HTTP/2 response",
        convert_http2_response_to_observable,
    )
}

/// Whether the data starts with something shaped like an HTTP/2 frame header (RFC 9113
/// section 4.1): a length within the default `SETTINGS_MAX_FRAME_SIZE` of 16384 and a frame
/// type defined by RFC 9113. Responses carry no preface, so this is the only cheap test.
pub fn looks_like_http2_response(data: &[u8]) -> bool {
    match data {
        [l0, l1, l2, frame_type, _, _, _, _, _, ..] => {
            u32::from_be_bytes([0, *l0, *l1, *l2]) <= 16384 && *frame_type <= 10
        }
        _ => false,
    }
}
