use huginn_net_http::Parsed;
use huginn_net_http::http;
use huginn_net_http::http::Header;
use huginn_net_http::http1_process::{parse_http1_request, parse_http1_response};
use huginn_net_http::{http_common, http1_parser};

#[test]
fn test_parse_http1_request() {
    let valid_request = b"GET / HTTP/1.1\r\n\
        Host: example.com\r\n\
        Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7\r\n\
        Accept-Language: en-US,en;q=0.9,es;q=0.8\r\n\
        Cache-Control: max-age=0\r\n\
        Connection: keep-alive\r\n\
        If-Modified-Since: Thu, 17 Oct 2019 07:18:26 GMT\r\n\
        If-None-Match: \"3147526947\"\r\n\
        Upgrade-Insecure-Requests: 1\r\n\
        User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36\r\n\
        \r\n";
    let parser = http1_parser::Http1Parser::new();
    match parse_http1_request(valid_request, &parser) {
        Ok(Parsed::Complete(request)) => {
            assert_eq!(request.lang, Some("English".to_string()));
            assert_eq!(request.user_agent, Some("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36".to_string()));
            assert_eq!(request.version, http::Version::V11);
            #[cfg(feature = "p0f-request")]
            check_p0f(&request.p0f);
        }
        Ok(Parsed::Incomplete) => panic!("Incomplete HTTP request"),
        Err(e) => panic!("Failed to parse HTTP request: {e}"),
    }
}

#[cfg(feature = "p0f-request")]
fn check_p0f(p0f: &huginn_net_http::P0fHttpRequest) {
    assert_eq!(p0f.version, http::Version::V11);

    let expected_horder = vec![
                    Header::new("Host"),
                    Header::new("Accept").with_value("text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7"),
                    Header::new("Accept-Language").with_value("en-US,en;q=0.9,es;q=0.8"),
                    Header::new("Cache-Control").optional(),
                    Header::new("Connection").with_value("keep-alive"),
                    Header::new("If-Modified-Since").optional(),
                    Header::new("If-None-Match").optional(),
                    Header::new("Upgrade-Insecure-Requests").with_value("1"),
                    Header::new("User-Agent"),
                ];
    assert_eq!(p0f.horder, expected_horder);

    let expected_habsent = vec![
        Header::new("Accept-Encoding"),
        Header::new("Accept-Charset"),
        Header::new("Keep-Alive"),
    ];
    assert_eq!(p0f.habsent, expected_habsent);

    assert_eq!(
        p0f.expsw,
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    );
}

#[test]
fn test_parse_http1_response() {
    let valid_response = b"HTTP/1.1 200 OK\r\n\
        Server: Apache\r\n\
        Content-Type: text/html; charset=UTF-8\r\n\
        Content-Length: 112\r\n\
        Connection: keep-alive\r\n\
        \r\n\
        <html><body><h1>It works!</h1></body></html>";

    let parser = http1_parser::Http1Parser::new();
    match parse_http1_response(valid_response, &parser) {
        Ok(Parsed::Complete(response)) => {
            assert_eq!(response.p0f.expsw, "Apache");
            assert_eq!(response.p0f.version, http::Version::V11);

            let expected_horder = vec![
                Header::new("Server"),
                Header::new("Content-Type"),
                Header::new("Content-Length").optional(),
                Header::new("Connection").with_value("keep-alive"),
            ];
            assert_eq!(response.p0f.horder, expected_horder);

            let expected_absent =
                vec![Header::new("Keep-Alive"), Header::new("Accept-Ranges"), Header::new("Date")];
            assert_eq!(response.p0f.habsent, expected_absent);
        }
        Ok(Parsed::Incomplete) => panic!("Incomplete HTTP response"),
        Err(e) => panic!("Failed to parse HTTP response: {e}"),
    }
}

#[test]
fn test_params_without_software_are_anonymous() {
    let params = http_common::build_params(http::UNKNOWN_SOFTWARE, None);

    assert_eq!(params, http::HttpParams { dishonest: false, anonymous: true, generic: false });
    assert_eq!(params.to_string(), "anonymous");
}

#[test]
fn test_params_are_empty_when_nothing_stands_out() {
    let notes = http_common::MatchedSignatureNotes { dishonest: false, generic: false };
    let params = http_common::build_params("Mozilla/5.0", Some(notes));

    assert!(params.is_empty());
    assert_eq!(params.to_string(), "none");
}

#[test]
fn test_params_report_a_dishonest_software_string() {
    let notes = http_common::MatchedSignatureNotes { dishonest: true, generic: false };
    let params = http_common::build_params("Mozilla/5.0", Some(notes));

    assert_eq!(params, http::HttpParams { dishonest: true, anonymous: false, generic: false });
    assert_eq!(params.to_string(), "dishonest");
}

#[test]
fn test_params_combine_because_p0f_reports_them_together() {
    let notes = http_common::MatchedSignatureNotes { dishonest: true, generic: true };
    let params = http_common::build_params(http::UNKNOWN_SOFTWARE, Some(notes));

    assert_eq!(params.to_string(), "dishonest anonymous generic");
}

#[test]
fn test_params_without_a_match_cannot_be_dishonest_or_generic() {
    let params = http_common::build_params("Mozilla/5.0", None);

    assert!(params.is_empty());
}

#[test]
fn test_malformed_header_line_reaches_the_observation() {
    let parser = http1_parser::Http1Parser::new();
    let data = b"GET / HTTP/1.1\r\nHost : example.com\r\nAccept: */*\r\n\r\n";

    let request = match parse_http1_request(data, &parser) {
        Ok(Parsed::Complete(request)) => request,
        other => panic!("request must parse, got {other:?}"),
    };
    // Only the valid header is in `headers`; the line httparse skipped is still visible.
    assert_eq!(request.headers.len(), 1);
    #[cfg(feature = "p0f-request")]
    assert_eq!(request.p0f.horder.len(), 1);
    assert_eq!(request.malformed.len(), 1);
    assert_eq!(request.malformed[0].content, b"Host : example.com");
}

#[cfg(feature = "p0f-request")]
#[test]
fn test_cookie_and_referer_are_in_the_signature_at_their_place() {
    let parser = http1_parser::Http1Parser::new();
    let data = b"GET / HTTP/1.1\r\nHost: example.com\r\nReferer: https://example.org/\r\nAccept: */*\r\nCookie: session=abc123\r\n\r\n";

    let request = match parse_http1_request(data, &parser) {
        Ok(Parsed::Complete(request)) => request,
        other => panic!("request must parse, got {other:?}"),
    };
    // Both are optional headers in p0f: the name with `?`, never the value.
    assert_eq!(
        request.to_string(),
        "1:Host,?Referer,Accept=[*/*],?Cookie:User-Agent,Connection,Accept-Encoding,Accept-Language,Accept-Charset,Keep-Alive:???"
    );
    assert_eq!(request.referer.as_deref(), Some("https://example.org/"));
    assert_eq!(request.cookies.len(), 1);
}
