use huginn_net_db::HttpDatabase;
use huginn_net_db::db_matching_trait::FingerprintDb;
use huginn_net_http::Parsed;
use huginn_net_http::http1_parser::Http1Parser;
use huginn_net_http::http1_process::parse_http1_request;

/// `(name, flavor)` of the signature that matches the request, if any.
fn matched_label(request: &str) -> Option<(String, Option<String>)> {
    let db = match HttpDatabase::load_default() {
        Ok(db) => db,
        Err(e) => panic!("Failed to create default database: {e}"),
    };
    let observed = match parse_http1_request(request.as_bytes(), &Http1Parser::new()) {
        Ok(Parsed::Complete(observed)) => observed,
        other => panic!("request must parse, got {other:?}"),
    };
    db.http_request
        .find_best_match(&observed.matching)
        .map(|found| (found.label.name.clone(), found.label.flavor.clone()))
}

const FIREFOX_UA: &str =
    "User-Agent: Mozilla/5.0 (Windows NT 6.1; rv:10.0) Gecko/20100101 Firefox/10.0\r\n";

#[test]
fn signature_with_a_required_referer_matches() {
    // Google Web Preview: `1:Referer,User-Agent,Accept-Encoding=[gzip,deflate],Host,X-Forwarded-For`
    let request = "GET / HTTP/1.1\r\n\
        Referer: http://www.google.com/search\r\n\
        User-Agent: Mozilla/5.0 (en-us) AppleWebKit/525.13 (KHTML, like Gecko; Google Web Preview)\r\n\
        Accept-Encoding: gzip,deflate\r\n\
        Host: example.com\r\n\
        X-Forwarded-For: 192.0.2.7\r\n\
        \r\n";
    assert_eq!(matched_label(request), Some(("Google Web Preview".to_string(), None)));
}

#[test]
fn signature_with_referer_absent_rejects_a_request_that_has_it() {
    // "Firefox 10.x or Safari 5.x" lists Referer among the headers that must not be there.
    let head = format!(
        "GET / HTTP/1.1\r\n\
        Host: example.com\r\n\
        {FIREFOX_UA}\
        Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\n\
        Accept-Language: en-us\r\n\
        Accept-Encoding: gzip, deflate\r\n\
        Connection: keep-alive\r\n"
    );
    let label = Some(("Firefox".to_string(), Some("10.x or Safari 5.x".to_string())));

    assert_eq!(matched_label(&format!("{head}\r\n")), label);
    assert_ne!(matched_label(&format!("{head}Referer: http://example.org/\r\n\r\n")), label);
}

#[test]
fn optional_referer_matches_only_at_the_place_the_signature_gives() {
    // "Firefox 10.x or newer" has `?Referer` right before or right after Connection.
    let request = |tail: &str| {
        format!(
            "GET / HTTP/1.1\r\n\
            Host: example.com\r\n\
            {FIREFOX_UA}\
            Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\n\
            Accept-Language: en-us,en;q=0.5\r\n\
            Accept-Encoding: gzip, deflate\r\n\
            {tail}\r\n"
        )
    };
    let label = Some(("Firefox".to_string(), Some("10.x or newer".to_string())));
    let referer = "Referer: http://example.org/\r\n";
    let connection = "Connection: keep-alive\r\n";

    assert_eq!(matched_label(&request(connection)), label);
    assert_eq!(matched_label(&request(&format!("{connection}{referer}"))), label);
    assert_eq!(matched_label(&request(&format!("{referer}{connection}"))), label);

    // Referer as the first header is none of those places.
    let first = request(connection).replacen("Host:", "Referer: http://example.org/\r\nHost:", 1);
    assert_ne!(matched_label(&first), label);
}
