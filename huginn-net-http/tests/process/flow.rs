use huginn_net_http::Parsed;
use huginn_net_http::http;
use huginn_net_http::http_common;
use huginn_net_http::http1_process;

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
    match http1_process::Http1Processor::new().process_request(valid_request) {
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
                    http::Header::new("Host"),
                    http::Header::new("Accept").with_value("text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7"),
                    http::Header::new("Accept-Language").with_value("en-US,en;q=0.9,es;q=0.8"),
                    http::Header::new("Cache-Control").optional(),
                    http::Header::new("Connection").with_value("keep-alive"),
                    http::Header::new("If-Modified-Since").optional(),
                    http::Header::new("If-None-Match").optional(),
                    http::Header::new("Upgrade-Insecure-Requests").with_value("1"),
                    http::Header::new("User-Agent"),
                ];
    assert_eq!(p0f.horder, expected_horder);

    let expected_habsent = vec![
        http::Header::new("Accept-Encoding"),
        http::Header::new("Accept-Charset"),
        http::Header::new("Keep-Alive"),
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

    match http1_process::Http1Processor::new().process_response(valid_response) {
        Ok(Parsed::Complete(response)) => {
            assert_eq!(response.p0f.expsw, "Apache");
            assert_eq!(response.p0f.version, http::Version::V11);

            let expected_horder = vec![
                http::Header::new("Server"),
                http::Header::new("Content-Type"),
                http::Header::new("Content-Length").optional(),
                http::Header::new("Connection").with_value("keep-alive"),
            ];
            assert_eq!(response.p0f.horder, expected_horder);

            let expected_absent = vec![
                http::Header::new("Keep-Alive"),
                http::Header::new("Accept-Ranges"),
                http::Header::new("Date"),
            ];
            assert_eq!(response.p0f.habsent, expected_absent);
        }
        Ok(Parsed::Incomplete) => panic!("Incomplete HTTP response"),
        Err(e) => panic!("Failed to parse HTTP response: {e}"),
    }
}

#[test]
fn test_params_for_empty_sw() {
    let params: http::HttpParams = http_common::build_params("", None);
    assert!(params.anonymous);
}
