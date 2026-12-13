use super::parser as http2_parser;
use crate::error::HuginnNetHttpError;
use crate::http;
use crate::http::Header;
use crate::http::common as http_common;
use crate::http::common::HttpProcessor;
use crate::http::languages as http_languages;
use crate::http::observable::{ObservableHttpRequest, ObservableHttpResponse};
use tracing::debug;

/// HTTP/2 Protocol Processor
///
/// Implements the HttpProcessor trait for HTTP/2 protocol.
/// Handles both request and response processing with proper protocol detection.
/// Contains a parser instance that is created once and reused.
pub struct Http2Processor {
    parser: http2_parser::Http2Parser<'static>,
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
    // Create map once for all lookups (only headers with values)
    let mut headers_map = std::collections::HashMap::new();
    for header in &req.headers {
        if let Some(ref value) = header.value {
            headers_map.insert(header.name.to_lowercase(), value.as_str());
        }
    }

    let lang = headers_map
        .get("accept-language")
        .and_then(|accept_language| {
            http_languages::get_highest_quality_language(accept_language.to_string())
        });

    let headers_in_order = convert_http2_headers_to_http_format(&req.headers, true);
    let headers_absent = build_absent_headers_from_http2(&req.headers, true);

    let user_agent = headers_map.get("user-agent").map(|s| s.to_string());

    ObservableHttpRequest {
        matching: crate::observable::HttpRequestObservation {
            version: req.version,
            horder: headers_in_order,
            habsent: headers_absent,
            expsw: extract_traffic_classification(user_agent.as_deref()),
        },
        lang,
        user_agent,
        headers: req.headers,
        cookies: req.cookies.clone(),
        referer: req.referer.clone(),
        method: Some(req.method),
        uri: Some(req.path),
    }
}

pub fn convert_http2_response_to_observable(
    res: http2_parser::Http2Response,
) -> ObservableHttpResponse {
    let headers_in_order = convert_http2_headers_to_http_format(&res.headers, false);
    let headers_absent = build_absent_headers_from_http2(&res.headers, false);

    ObservableHttpResponse {
        matching: crate::observable::HttpResponseObservation {
            version: res.version,
            horder: headers_in_order,
            habsent: headers_absent,
            expsw: extract_traffic_classification(res.server.as_deref()),
        },
        headers: res.headers,
        status_code: Some(res.status),
    }
}

fn convert_http2_headers_to_http_format(
    headers: &[http_common::HttpHeader],
    is_request: bool,
) -> Vec<Header> {
    let mut headers_in_order: Vec<Header> = Vec::with_capacity(headers.len());
    let optional_list = if is_request {
        http::request_optional_headers()
    } else {
        http::response_optional_headers()
    };
    let skip_value_list = if is_request {
        http::request_skip_value_headers()
    } else {
        http::response_skip_value_headers()
    };

    // HTTP/2 header names are lowercase; the lists use HTTP/1 spelling.
    for header in headers {
        let in_list = |list: &[&str]| list.iter().any(|n| n.eq_ignore_ascii_case(&header.name));
        if in_list(&optional_list) {
            headers_in_order.push(Header::new(&header.name).optional());
        } else if in_list(&skip_value_list) {
            headers_in_order.push(Header::new(&header.name));
        } else {
            headers_in_order
                .push(Header::new(&header.name).with_optional_value(header.value.clone()));
        }
    }

    headers_in_order
}

fn build_absent_headers_from_http2(
    headers: &[http_common::HttpHeader],
    is_request: bool,
) -> Vec<Header> {
    let common_list: Vec<&str> = if is_request {
        http::request_common_headers()
    } else {
        http::response_common_headers()
    };

    let current_headers: Vec<String> = headers.iter().map(|h| h.name.to_lowercase()).collect();

    let mut headers_absent: Vec<Header> = Vec::with_capacity(common_list.len());
    for header in &common_list {
        if !current_headers.contains(&header.to_lowercase()) {
            headers_absent.push(Header::new(header));
        }
    }
    headers_absent
}

/// Parse HTTP/2 request and convert to ObservableHttpRequest
///
/// This function parses HTTP/2 request data and converts it to an ObservableHttpRequest
/// that can be used for fingerprinting and analysis.
pub fn parse_http2_request(
    data: &[u8],
    parser: &http2_parser::Http2Parser<'_>,
) -> Result<Option<ObservableHttpRequest>, HuginnNetHttpError> {
    match parser.parse_request(data) {
        Ok(Some(req)) => {
            let observable = convert_http2_request_to_observable(req);
            Ok(Some(observable))
        }
        Ok(None) => {
            debug!("Incomplete HTTP/2 request data");
            Ok(None)
        }
        Err(e) => {
            debug!("Failed to parse HTTP/2 request: {}", e);
            Err(HuginnNetHttpError::Parse(format!("Failed to parse HTTP/2 request: {e}")))
        }
    }
}

fn parse_http2_response(
    data: &[u8],
    parser: &http2_parser::Http2Parser<'_>,
) -> Result<Option<ObservableHttpResponse>, HuginnNetHttpError> {
    match parser.parse_response(data) {
        Ok(Some(res)) => {
            let observable = convert_http2_response_to_observable(res);
            Ok(Some(observable))
        }
        Ok(None) => {
            debug!("Incomplete HTTP/2 response data");
            Ok(None)
        }
        Err(e) => {
            debug!("Failed to parse HTTP/2 response: {}", e);
            Err(HuginnNetHttpError::Parse(format!("Failed to parse HTTP/2 response: {e}")))
        }
    }
}

pub fn extract_traffic_classification(value: Option<&str>) -> String {
    value.unwrap_or("???").to_string()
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
