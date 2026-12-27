//! A TCP connection with HTTP.

use crate::connection::{Side, check_segments};
use huginn_net_http::shared::link::Frame;
use huginn_net_http::shared::pool::{Outcome, Processor};
use huginn_net_http::{HttpPacketProcessor, LinkType};
use std::time::SystemTime;

/// Checks that the result of `data`, sent by either side, does not depend on its segments.
pub(crate) fn check_http(data: &[u8]) {
    check_segments(Side::Client, data, read);
    check_segments(Side::Server, data, read);
}

fn read(packets: Vec<Vec<u8>>) -> Option<String> {
    let mut http = HttpPacketProcessor::new(1, None, None, None);
    let mut results = packets.into_iter().filter_map(|packet| {
        let frame =
            Frame { link: LinkType::RawIp, received: SystemTime::UNIX_EPOCH, data: packet.into() };
        let Ok(Outcome::Result(result)) = http.process(&frame) else {
            return None;
        };
        Some(match (result.http_request, result.http_response) {
            (Some(request), None) => format!("{request}\n{request:?}"),
            (None, Some(response)) => format!("{response}\n{response:?}"),
            both => panic!("one side gives one result: {both:?}"),
        })
    });
    let first = results.next();
    assert_eq!(results.next(), None, "the first message only");
    first
}
