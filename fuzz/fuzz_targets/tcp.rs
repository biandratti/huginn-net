//! An IP packet with TCP.
#![no_main]

use huginn_net_tcp::shared::link::Frame;
use huginn_net_tcp::shared::pool::{Outcome, Processor};
use huginn_net_tcp::{LinkType, TcpPacketProcessor};
use libfuzzer_sys::fuzz_target;
use std::time::SystemTime;

fuzz_target!(|data: &[u8]| {
    let frame =
        Frame { link: LinkType::RawIp, received: SystemTime::UNIX_EPOCH, data: data.into() };
    let mut processor = TcpPacketProcessor::new(10, None, None);
    let Ok(Outcome::Result(result)) = processor.process(&frame) else {
        return;
    };
    let _ = result.syn.map(|syn| syn.to_string());
    let _ = result.syn_ack.map(|syn_ack| syn_ack.to_string());
    let _ = result.client_mtu.map(|mtu| mtu.to_string());
    let _ = result.server_mtu.map(|mtu| mtu.to_string());
});
