//! Uptime from whole packets: which side it belongs to, and its time.

use crate::support::time;
use huginn_net_tcp::shared::link::{Frame, LinkType};
use huginn_net_tcp::shared::pool::{Outcome, Processor};
use huginn_net_tcp::{TcpAnalysisResult, TcpPacketProcessor};

const SYN: u8 = 0x02;
const ACK: u8 = 0x10;
const SYN_ACK: u8 = 0x12;

type Endpoint = (u8, u16);

/// IPv4 + TCP with a timestamps option.
fn packet(from: Endpoint, to: Endpoint, flags: u8, ts_val: u32, at_ms: u64) -> Frame {
    let mut packet = vec![0u8; 52];
    packet[0] = 0x45;
    packet[3] = 52; // total length
    packet[9] = 6; // TCP
    packet[12..16].copy_from_slice(&[10, 0, 0, from.0]);
    packet[16..20].copy_from_slice(&[10, 0, 0, to.0]);
    packet[20..22].copy_from_slice(&from.1.to_be_bytes());
    packet[22..24].copy_from_slice(&to.1.to_be_bytes());
    packet[32] = 8 << 4; // data offset
    packet[33] = flags;
    packet[40..44].copy_from_slice(&[1, 1, 8, 10]);
    packet[44..48].copy_from_slice(&ts_val.to_be_bytes());
    let mut frame = Frame::new(LinkType::RawIp, packet);
    frame.received = time(at_ms);
    frame
}

fn process(processor: &mut TcpPacketProcessor, frame: &Frame) -> Option<TcpAnalysisResult> {
    match processor.process(frame) {
        Ok(Outcome::Result(result)) => Some(result),
        Ok(_) => None,
        Err(e) => panic!("packet failed: {e}"),
    }
}

/// Uptimes `(client, server)` reported for one more packet of each side, 100 ms after the first.
fn reported(ports: (u16, u16), handshake: bool) -> [(bool, bool); 2] {
    let (client, server) = ((1, ports.0), (2, ports.1));
    let (first, second) = if handshake {
        (SYN, SYN_ACK)
    } else {
        (ACK, ACK)
    };
    let mut processor = TcpPacketProcessor::new(100, None, None);
    process(&mut processor, &packet(client, server, first, 1_000_000, 0));
    process(&mut processor, &packet(server, client, second, 5_000_000, 0));
    [
        packet(client, server, ACK, 1_000_100, 100),
        packet(server, client, ACK, 5_000_100, 100),
    ]
    .map(|frame| {
        process(&mut processor, &frame)
            .map_or((false, false), |r| (r.client_uptime.is_some(), r.server_uptime.is_some()))
    })
}

/// The handshake tells the client, whatever the ports are.
#[test]
fn test_uptime_goes_to_the_side_that_sent_the_packet() {
    for ports in [(50_000, 443), (50_000, 8443), (1000, 80), (80, 50_000)] {
        assert_eq!(reported(ports, true), [(true, false), (false, true)], "{ports:?}");
        assert_eq!(reported(ports, false), [(false, false); 2], "{ports:?}");
    }
}

/// The time is the one of the capture: a packet that waits in a queue is not a slower clock.
#[test]
fn test_uptime_uses_the_time_of_the_capture() {
    let (client, server) = ((1, 50_000), (2, 443));
    let mut processor = TcpPacketProcessor::new(100, None, None);
    process(&mut processor, &packet(client, server, SYN, 1_000_000, 0));
    let uptime = process(&mut processor, &packet(client, server, ACK, 1_000_500, 500))
        .and_then(|result| result.client_uptime)
        .unwrap_or_else(|| panic!("no uptime"));
    assert_eq!(uptime.freq, 1000.0);
}
