use super::parser as http1_parser;
use crate::error::HuginnNetHttpError;
use crate::http::common::{self as http_common, Message};
use crate::http::languages as http_languages;
use crate::http::observable::{ObservableHttpRequest, ObservableHttpResponse};
use crate::shared::parse::Parsed;

/// Detects HTTP/1.0 and HTTP/1.1 requests and responses and turns them into observations.
pub struct Http1Processor {
    parser: http1_parser::Http1Parser,
}

impl Default for Http1Processor {
    fn default() -> Self {
        Self::new()
    }
}

impl Http1Processor {
    /// A processor with the default parser.
    pub fn new() -> Self {
        Self { parser: http1_parser::Http1Parser::new() }
    }

    /// The first line has exactly three words: a method (RFC 9110 token), a target and
    /// HTTP/1.0 or HTTP/1.1. The HTTP/2 preface (`PRI * HTTP/2.0`) fails on the version.
    pub fn can_process_request(&self, data: &[u8]) -> bool {
        let mut tokens = first_line(data)
            .split(u8::is_ascii_whitespace)
            .filter(|token| !token.is_empty());
        let (Some(method), Some(_target), Some(version), None) =
            (tokens.next(), tokens.next(), tokens.next(), tokens.next())
        else {
            return false;
        };
        method.iter().all(|&byte| http1_parser::is_tchar(byte)) && is_http1_version(version)
    }

    /// The first line is HTTP/1.0 or HTTP/1.1, one space and a three-digit status code.
    pub fn can_process_response(&self, data: &[u8]) -> bool {
        let mut tokens = first_line(data).splitn(3, |&byte| byte == b' ');
        let (Some(version), Some(status)) = (tokens.next(), tokens.next()) else {
            return false;
        };
        is_http1_version(version) && status.len() == 3 && status.iter().all(u8::is_ascii_digit)
    }

    /// The request at the start of `data`.
    pub fn process_request(
        &self,
        data: &[u8],
    ) -> Result<Parsed<ObservableHttpRequest>, HuginnNetHttpError> {
        parse_http1_request(data, &self.parser)
    }

    /// As [`Self::process_request`], with the size of the head.
    #[cfg(any(feature = "p0f-request", feature = "akamai"))]
    pub(crate) fn read_request(
        &self,
        data: &[u8],
    ) -> Result<Parsed<(ObservableHttpRequest, usize)>, HuginnNetHttpError> {
        http_common::observe(
            self.parser.read_request(data),
            Message::Http1Request,
            |(request, size)| (convert_http1_request_to_observable(request), size),
        )
    }

    /// The final response at the start of `data`.
    pub fn process_response(
        &self,
        data: &[u8],
    ) -> Result<Parsed<ObservableHttpResponse>, HuginnNetHttpError> {
        parse_http1_response(data, &self.parser)
    }
}

fn convert_http1_request_to_observable(req: http1_parser::Http1Request) -> ObservableHttpRequest {
    let lang = req
        .accept_language
        .and_then(http_languages::get_highest_quality_language);

    ObservableHttpRequest {
        #[cfg(feature = "p0f-request")]
        p0f: crate::observable::P0fHttpRequest {
            version: req.version,
            horder: http_common::signature_headers(&req.headers, true, |a, b| a == b),
            habsent: http_common::absent_headers(&req.headers, true),
            expsw: http_common::extract_traffic_classification(req.user_agent.as_deref()),
        },
        version: req.version,
        lang,
        user_agent: req.user_agent,
        headers: req.headers,
        malformed: req.malformed,
        #[cfg(feature = "akamai")]
        akamai: None,
        cookies: req.cookies,
        referer: req.referer,
        method: Some(req.method),
        uri: Some(req.uri),
        authority: None,
    }
}

fn convert_http1_response_to_observable(
    res: http1_parser::Http1Response,
) -> ObservableHttpResponse {
    ObservableHttpResponse {
        p0f: crate::observable::P0fHttpResponse {
            version: res.version,
            horder: http_common::signature_headers(&res.headers, false, |a, b| a == b),
            habsent: http_common::absent_headers(&res.headers, false),
            expsw: http_common::extract_traffic_classification(res.server.as_deref()),
        },
        headers: res.headers,
        malformed: res.malformed,
        status_code: Some(res.status_code),
    }
}

/// The request at the start of `data`.
pub fn parse_http1_request(
    data: &[u8],
    parser: &http1_parser::Http1Parser,
) -> Result<Parsed<ObservableHttpRequest>, HuginnNetHttpError> {
    http_common::observe(
        parser.parse_request(data),
        Message::Http1Request,
        convert_http1_request_to_observable,
    )
}

/// The final response at the start of `data`.
pub fn parse_http1_response(
    data: &[u8],
    parser: &http1_parser::Http1Parser,
) -> Result<Parsed<ObservableHttpResponse>, HuginnNetHttpError> {
    http_common::observe(
        parser.parse_response(data),
        Message::Http1Response,
        convert_http1_response_to_observable,
    )
}

/// First line of the data, without its line ending. It may not have arrived whole.
fn first_line(data: &[u8]) -> &[u8] {
    match data.iter().position(|&byte| byte == b'\n') {
        Some(end) => http1_parser::without_cr(data.split_at(end).0),
        None => http1_parser::without_cr(data),
    }
}

fn is_http1_version(token: &[u8]) -> bool {
    token == b"HTTP/1.0" || token == b"HTTP/1.1"
}
