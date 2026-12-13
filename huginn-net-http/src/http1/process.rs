use super::parser as http1_parser;
use crate::error::HuginnNetHttpError;
use crate::http;
use crate::http::common as http_common;
use crate::http::common::HttpProcessor;
use crate::http::languages as http_languages;
use crate::http::observable::{ObservableHttpRequest, ObservableHttpResponse};
use crate::http2::parser as http2_parser;
use crate::http2::process as http2_process;

/// HTTP/1.x Protocol Processor
///
/// Implements the HttpProcessor trait for HTTP/1.0 and HTTP/1.1 protocols.
/// Handles both request and response processing with proper protocol detection.
/// Contains a parser instance that is created once and reused.
pub struct Http1Processor {
    parser: http1_parser::Http1Parser,
}

impl Http1Processor {
    pub fn new() -> Self {
        Self { parser: http1_parser::Http1Parser::new() }
    }
}

impl Default for Http1Processor {
    fn default() -> Self {
        Self::new()
    }
}

impl HttpProcessor for Http1Processor {
    fn can_process_request(&self, data: &[u8]) -> bool {
        if data.len() < 16 {
            // Minimum for "GET / HTTP/1.1\r\n"
            return false;
        }

        // VERY SPECIFIC: Must NOT be HTTP/2 first
        if http2_parser::is_http2_traffic(data) {
            return false;
        }

        // Exactly three tokens: a known method, a target and HTTP/1.0 or HTTP/1.1.
        let mut tokens = first_line(data)
            .split(u8::is_ascii_whitespace)
            .filter(|token| !token.is_empty());
        let (Some(method), Some(_target), Some(version), None) =
            (tokens.next(), tokens.next(), tokens.next(), tokens.next())
        else {
            return false;
        };
        std::str::from_utf8(method).is_ok_and(http1_parser::is_valid_method)
            && is_http1_version(version)
    }

    fn can_process_response(&self, data: &[u8]) -> bool {
        if data.len() < 12 {
            // Minimum for "HTTP/1.1 200"
            return false;
        }

        // VERY SPECIFIC: Must NOT look like HTTP/2 frames
        if http2_process::looks_like_http2_response(data) {
            return false;
        }

        // HTTP/1.0 or HTTP/1.1, one space, a three-digit status code.
        let mut tokens = first_line(data).splitn(3, |&byte| byte == b' ');
        let (Some(version), Some(status)) = (tokens.next(), tokens.next()) else {
            return false;
        };
        is_http1_version(version) && status.len() == 3 && status.iter().all(u8::is_ascii_digit)
    }

    fn process_request(
        &self,
        data: &[u8],
    ) -> Result<Option<ObservableHttpRequest>, HuginnNetHttpError> {
        parse_http1_request(data, &self.parser)
    }

    fn process_response(
        &self,
        data: &[u8],
    ) -> Result<Option<ObservableHttpResponse>, HuginnNetHttpError> {
        parse_http1_response(data, &self.parser)
    }

    fn supported_version(&self) -> http::Version {
        http::Version::V11 // Primary version, but also supports V10
    }

    fn name(&self) -> &'static str {
        "HTTP/1.x"
    }
}

fn convert_http1_request_to_observable(req: http1_parser::Http1Request) -> ObservableHttpRequest {
    let lang = req
        .accept_language
        .and_then(http_languages::get_highest_quality_language);

    ObservableHttpRequest {
        matching: crate::observable::HttpRequestObservation {
            version: req.version,
            horder: http_common::signature_headers(&req.headers, true, |a, b| a == b),
            habsent: http_common::absent_headers(&req.headers, true),
            expsw: http_common::extract_traffic_classification(req.user_agent.as_deref()),
        },
        lang,
        user_agent: req.user_agent,
        headers: req.headers,
        cookies: req.cookies,
        referer: req.referer,
        method: Some(req.method),
        uri: Some(req.uri),
    }
}

fn convert_http1_response_to_observable(
    res: http1_parser::Http1Response,
) -> ObservableHttpResponse {
    ObservableHttpResponse {
        matching: crate::observable::HttpResponseObservation {
            version: res.version,
            horder: http_common::signature_headers(&res.headers, false, |a, b| a == b),
            habsent: http_common::absent_headers(&res.headers, false),
            expsw: http_common::extract_traffic_classification(res.server.as_deref()),
        },
        headers: res.headers,
        status_code: Some(res.status_code),
    }
}

pub fn parse_http1_request(
    data: &[u8],
    parser: &http1_parser::Http1Parser,
) -> Result<Option<ObservableHttpRequest>, HuginnNetHttpError> {
    http_common::observe(
        parser.parse_request(data),
        "HTTP/1.x request",
        convert_http1_request_to_observable,
    )
}

pub fn parse_http1_response(
    data: &[u8],
    parser: &http1_parser::Http1Parser,
) -> Result<Option<ObservableHttpResponse>, HuginnNetHttpError> {
    http_common::observe(
        parser.parse_response(data),
        "HTTP/1.x response",
        convert_http1_response_to_observable,
    )
}

/// First line of the data, without its line ending.
fn first_line(data: &[u8]) -> &[u8] {
    let line = data.split(|&byte| byte == b'\n').next().unwrap_or(data);
    line.strip_suffix(b"\r").unwrap_or(line)
}

fn is_http1_version(token: &[u8]) -> bool {
    token == b"HTTP/1.0" || token == b"HTTP/1.1"
}
