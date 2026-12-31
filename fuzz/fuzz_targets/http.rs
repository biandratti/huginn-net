//! A TCP connection with HTTP.

use crate::connection::{Side, check_segments};
use huginn_net_http::shared::link::Frame;
use huginn_net_http::shared::pool::{Outcome, Processor};
use huginn_net_http::{HttpPacketProcessor, LinkType};
use std::time::SystemTime;

/// Checks that the results of `data`, sent by either side, do not depend on its segments.
pub(crate) fn check_http(data: &[u8]) {
    let first = |packets| {
        let results = read(HttpPacketProcessor::new(1, None, None, None), packets);
        assert!(results.len() <= 1, "the first message only: {results:?}");
        results.into_iter().next()
    };
    let all = |packets| {
        let http = HttpPacketProcessor::new(1, None, None, None).with_all_requests();
        Some(read(http, packets).join("\n\n"))
    };
    let request = check_segments(Side::Client, data, first);
    check_segments(Side::Server, data, first);
    let requests = check_segments(Side::Client, data, all).unwrap_or_default();
    match request {
        Some(request) => assert!(requests.starts_with(&request)),
        None => assert_eq!(requests, ""),
    }
}

fn read(mut http: HttpPacketProcessor, packets: Vec<Vec<u8>>) -> Vec<String> {
    let mut results = Vec::new();
    for packet in packets {
        let frame =
            Frame { link: LinkType::RawIp, received: SystemTime::UNIX_EPOCH, data: packet.into() };
        let result = match http.process(&frame) {
            Ok(Outcome::Result(result) | Outcome::ResultAndError(result, _)) => result,
            _ => continue,
        };
        let requests = result.http_requests.iter();
        results.extend(requests.map(|request| format!("{request}\n{request:?}")));
        let response = result.http_response.iter();
        results.extend(response.map(|response| format!("{response}\n{response:?}")));
    }
    results
}
