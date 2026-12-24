//! TCP timestamps read from packets: big-endian (RFC 7323, 3.2).

use huginn_net_tcp::tcp_process::{ObservableTCPPackage, process_tcp_ipv4};
use huginn_net_tcp::uptime::check_ts_tcp;
use huginn_net_tcp::{Connection, ConnectionKey, ConnectionTracker, TcpTimestamp};
use pnet::packet::ip::IpNextHeaderProtocols;
use pnet::packet::ipv4::{Ipv4Packet, MutableIpv4Packet};
use pnet::packet::tcp::{MutableTcpPacket, TcpFlags};
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;
use ttl_cache::TtlCache;

const CLIENT: (Ipv4Addr, u16) = (Ipv4Addr::new(10, 0, 0, 1), 50000);
const SERVER: (Ipv4Addr, u16) = (Ipv4Addr::new(10, 0, 0, 2), 80);
const SYN_ACK: u8 = TcpFlags::SYN | TcpFlags::ACK;

/// IPv4 + TCP with a timestamps option holding `ts` (TSval, then TSecr) as sent on the wire.
fn packet(from: (Ipv4Addr, u16), to: (Ipv4Addr, u16), flags: u8, ts: [u8; 8]) -> Vec<u8> {
    let mut buffer = vec![0u8; 52];
    {
        let mut ip = MutableIpv4Packet::new(&mut buffer)
            .unwrap_or_else(|| panic!("buffer too small for IPv4"));
        ip.set_version(4);
        ip.set_header_length(5);
        ip.set_total_length(52);
        ip.set_ttl(64);
        ip.set_next_level_protocol(IpNextHeaderProtocols::Tcp);
        ip.set_source(from.0);
        ip.set_destination(to.0);
    }
    {
        let mut tcp = MutableTcpPacket::new(&mut buffer[20..])
            .unwrap_or_else(|| panic!("buffer too small for TCP"));
        tcp.set_source(from.1);
        tcp.set_destination(to.1);
        tcp.set_sequence(1000);
        tcp.set_data_offset(8);
        tcp.set_flags(flags);
        tcp.set_window(65535);
    }
    // NOP, NOP, kind 8, length 10.
    buffer[40..44].copy_from_slice(&[1, 1, 8, 10]);
    buffer[44..].copy_from_slice(&ts);
    buffer
}

fn process(tracker: &mut ConnectionTracker, bytes: &[u8]) -> ObservableTCPPackage {
    let ip = Ipv4Packet::new(bytes).unwrap_or_else(|| panic!("invalid IPv4 packet"));
    process_tcp_ipv4(&ip, tracker).unwrap_or_else(|e| panic!("processing failed: {e}"))
}

fn connection(from: (Ipv4Addr, u16), to: (Ipv4Addr, u16)) -> Connection {
    Connection {
        src_ip: IpAddr::V4(from.0),
        src_port: from.1,
        dst_ip: IpAddr::V4(to.0),
        dst_port: to.1,
    }
}

/// The TSval the library read from the SYN or SYN+ACK of one side.
fn read_ts_val(tracker: &ConnectionTracker, connection: Connection, is_client: bool) -> u32 {
    tracker
        .timestamp(&ConnectionKey { connection, is_client })
        .map(|timestamp| timestamp.ts_val)
        .unwrap_or_else(|| panic!("no timestamp kept, client: {is_client}"))
}

#[test]
fn test_ts_val_is_read_as_big_endian() {
    let mut tracker = ConnectionTracker::new(100);
    let syn = [0x12, 0x34, 0x56, 0x78, 0, 0, 0, 0];
    let syn_ack = [0x87, 0x65, 0x43, 0x21, 0x12, 0x34, 0x56, 0x78];
    process(&mut tracker, &packet(CLIENT, SERVER, TcpFlags::SYN, syn));
    process(&mut tracker, &packet(SERVER, CLIENT, SYN_ACK, syn_ack));

    assert_eq!(read_ts_val(&tracker, connection(CLIENT, SERVER), true), 0x1234_5678);
    assert_eq!(read_ts_val(&tracker, connection(SERVER, CLIENT), false), 0x8765_4321);
}

/// `ts1-` and `ts2+` in p0f: TSval zero, and TSecr not zero in a SYN.
#[cfg(feature = "syn")]
#[test]
fn test_zero_ts_val_and_non_zero_ts_ecr_are_quirks() {
    use huginn_net_tcp::tcp::Quirk;

    let quirks = |ts: [u8; 8]| {
        let mut tracker = ConnectionTracker::new(100);
        let observed = process(&mut tracker, &packet(CLIENT, SERVER, TcpFlags::SYN, ts))
            .tcp_request
            .unwrap_or_else(|| panic!("SYN not observed"));
        let quirks = observed.matching.quirks;
        (
            quirks.contains(Quirk::OwnTimestampZero),
            quirks.contains(Quirk::PeerTimestampNonZero),
        )
    };
    assert_eq!(quirks([0, 0, 0, 0, 0, 0, 0, 0]), (true, false));
    assert_eq!(quirks([0, 0, 0, 1, 0, 0, 0, 0]), (false, false));
    assert_eq!(quirks([0, 0, 0, 1, 0, 0, 0, 1]), (false, true));
}

/// 1 h 1 min at 1000 Hz, with the reference sent 10 s before.
#[test]
fn test_uptime_from_the_ts_val_of_a_packet() {
    let mut tracker = ConnectionTracker::new(100);
    let syn = [0x00, 0x37, 0xd8, 0xe0, 0, 0, 0, 0];
    process(&mut tracker, &packet(CLIENT, SERVER, TcpFlags::SYN, syn));
    let ts_val = read_ts_val(&tracker, connection(CLIENT, SERVER), true);
    assert_eq!(ts_val, 3_660_000);

    let connection = connection(CLIENT, SERVER);
    let mut references = TtlCache::new(100);
    let sent = TcpTimestamp::now(0).recv_time_ms.saturating_sub(10_000);
    references.insert(
        ConnectionKey { connection: connection.clone(), is_client: true },
        TcpTimestamp::new(ts_val.saturating_sub(10_000), sent),
        Duration::from_secs(60),
    );
    let (uptime, _) = check_ts_tcp(&mut references, &connection, true, ts_val);
    let uptime = uptime.unwrap_or_else(|| panic!("no uptime"));
    assert_eq!((uptime.days, uptime.hours, uptime.min), (0, 1, 1));
}
