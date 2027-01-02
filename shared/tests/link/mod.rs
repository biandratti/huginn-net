//! Link layer tests: where each capture type places the IP packet.

mod capture;
#[cfg(target_os = "linux")]
mod drops;
mod payload;
mod pcap;
mod pcapng;

use crate::lib::shared::link::{
    IpPacket, LinkType, LiveCapture, Next, Source, TcpEndpoints, parse_packet,
};
use pcap_file::DataLink;
use pnet::datalink::{DataLinkReceiver, NetworkInterface};
use std::collections::VecDeque;
use std::io;
#[cfg(target_os = "linux")]
use std::num::NonZeroUsize;
use std::thread;
use std::time::{Duration, Instant};

/// IPv4 + TCP ports, from `src`.
fn ipv4(src: [u8; 4]) -> Vec<u8> {
    let mut packet = vec![0u8; 40];
    packet[0] = 0x45;
    packet[9] = 6;
    packet[12..16].copy_from_slice(&src);
    packet
}

/// IPv6 + TCP ports.
fn ipv6() -> Vec<u8> {
    let mut packet = vec![0u8; 60];
    packet[0] = 0x60;
    packet[6] = 6;
    packet
}

/// The link header of a frame that carries `ethertype`.
fn header(link: LinkType, ethertype: [u8; 2]) -> Vec<u8> {
    let (len, at): (usize, usize) = match link {
        LinkType::Ethernet => (14, 12),
        LinkType::LinuxSll => (16, 14),
        LinkType::LinuxSll2 => (20, 0),
        other => panic!("{other:?} has no EtherType"),
    };
    let mut header = vec![0u8; len];
    header[at..at.saturating_add(2)].copy_from_slice(&ethertype);
    header
}

const WITH_ETHERTYPE: [LinkType; 3] = [LinkType::Ethernet, LinkType::LinuxSll, LinkType::LinuxSll2];

#[test]
fn test_link_types_of_a_capture_file() {
    let known = [
        (0, LinkType::Null),
        (108, LinkType::Null),
        (1, LinkType::Ethernet),
        (101, LinkType::RawIp),
        (228, LinkType::RawIp),
        (229, LinkType::RawIp),
        (113, LinkType::LinuxSll),
        (276, LinkType::LinuxSll2),
    ];
    for (number, link) in known {
        assert_eq!(LinkType::from_datalink(DataLink::from(number)), Ok(link), "{number}");
    }
}

/// 802.11 with radiotap: an error, not a capture without results.
#[test]
fn test_unsupported_link_type_is_an_error() {
    match LinkType::from_datalink(DataLink::from(127)) {
        Err(e) => assert_eq!(e.to_string(), "unsupported link type 127 (IEEE802_11_RADIOTAP)"),
        Ok(link) => panic!("read as {link:?}"),
    }
}

#[test]
fn test_live_capture_of_an_unknown_interface_is_an_error() {
    match LiveCapture::open("no-such-interface") {
        Err(e) => assert_eq!(e.kind(), io::ErrorKind::NotFound),
        Ok(_) => panic!("opened"),
    }
}

/// Gives what a read of the interface returned, one at a time.
struct Reads {
    reads: VecDeque<io::Result<Vec<u8>>>,
    last: Vec<u8>,
}

impl DataLinkReceiver for Reads {
    fn next(&mut self) -> io::Result<&[u8]> {
        self.last = self
            .reads
            .pop_front()
            .unwrap_or_else(|| panic!("read too often"))?;
        Ok(&self.last)
    }
}

fn interface() -> NetworkInterface {
    NetworkInterface {
        name: "test0".to_string(),
        description: String::new(),
        index: 1,
        mac: None,
        ips: Vec::new(),
        flags: 0,
    }
}

fn capture(reads: Vec<io::Result<Vec<u8>>>, exists: bool) -> LiveCapture {
    let receiver = Reads { reads: reads.into(), last: Vec::new() };
    LiveCapture::from_parts(Box::new(receiver), &interface(), Box::new(move || exists))
}

/// The error of `pnet` while an interface is down, at once in each read.
fn down() -> io::Result<Vec<u8>> {
    Err(io::Error::other("Unexpected poll event"))
}

/// What a capture waits after a read that fails.
const RETRY: Duration = Duration::from_millis(10);

/// Whether `done` holds once. For what takes no time, but can be late on a busy machine.
fn happens(done: impl FnMut(u32) -> bool) -> bool {
    (0..100).any(done)
}

/// Linux gives the error of an interface that was down with its first packet, and the packets that
/// follow are waiting.
#[test]
fn test_live_capture_goes_on_at_once_after_the_error_of_the_socket() {
    let goes_on_at_once = |_| {
        let error = Err(io::Error::from(io::ErrorKind::NetworkDown));
        let mut capture = capture(vec![error, Ok(ipv4([10, 0, 0, 1]))], true);
        let start = Instant::now();
        assert!(matches!(capture.next_frame(), Ok(Next::Idle)));
        assert!(matches!(capture.next_frame(), Ok(Next::Packet(_))));
        start.elapsed() < RETRY
    };
    assert!(happens(goes_on_at_once), "a pause with packets waiting");
}

#[test]
fn test_live_capture_waits_while_the_interface_is_down() {
    let packet = ipv4([10, 0, 0, 1]);
    let mut capture = capture(vec![down(), down(), Ok(packet.clone())], true);
    for _ in 0..2 {
        let start = Instant::now();
        assert!(matches!(capture.next_frame(), Ok(Next::Idle)));
        assert!(start.elapsed() >= RETRY, "no pause before the next read");
    }
    match capture.next_frame() {
        Ok(Next::Packet(frame)) => assert_eq!(*frame.data, *packet),
        Ok(_) => panic!("no frame once it is up"),
        Err(e) => panic!("no frame once it is up: {e}"),
    }
}

#[test]
fn test_live_capture_ends_when_the_interface_is_gone() {
    match capture(vec![down()], false).next_frame() {
        Err(e) => assert_eq!(e.to_string(), "the interface is gone: Unexpected poll event"),
        Ok(_) => panic!("goes on"),
    }
}

/// While a group of captures is opened, a packet can be in two of them.
#[test]
fn test_a_capture_of_a_group_throws_away_what_it_reads_at_first() {
    let (early, late) = (ipv4([10, 0, 0, 1]), ipv4([10, 0, 0, 2]));
    let throws_away_the_first_ones = |_| {
        let reads = vec![Ok(early.clone()), Ok(early.clone()), Ok(late.clone())];
        let mut capture = capture(reads, true).settling();
        let thrown_away = [capture.next_frame(), capture.next_frame()];
        thread::sleep(Duration::from_millis(20));
        match capture.next_frame() {
            Ok(Next::Packet(frame)) => assert_eq!(*frame.data, *late),
            Ok(_) => panic!("still throws packets away"),
            Err(e) => panic!("cannot read: {e}"),
        }
        thrown_away
            .iter()
            .all(|read| matches!(read, Ok(Next::Idle)))
    };
    assert!(happens(throws_away_the_first_ones), "gives them");
}

/// Nothing was waiting, so it came after the group was open.
#[test]
fn test_a_capture_of_a_group_keeps_a_packet_that_takes_long_to_arrive() {
    struct Quiet(Vec<u8>);
    impl DataLinkReceiver for Quiet {
        fn next(&mut self) -> io::Result<&[u8]> {
            thread::sleep(Duration::from_millis(20));
            Ok(&self.0)
        }
    }

    let receiver = Box::new(Quiet(ipv4([10, 0, 0, 1])));
    let mut capture = LiveCapture::from_parts(receiver, &interface(), Box::new(|| true)).settling();
    assert!(matches!(capture.next_frame(), Ok(Next::Packet(_))), "its first packet is lost");
}

#[cfg(target_os = "linux")]
#[test]
fn test_a_group_on_an_unknown_interface_is_an_error() {
    match LiveCapture::open_group("no-such-interface", NonZeroUsize::MIN) {
        Err(e) => assert_eq!(e.kind(), io::ErrorKind::NotFound),
        Ok(_) => panic!("opened"),
    }
}

/// `pnet` cuts off what does not fit in its buffer, 4096 bytes by default.
#[test]
fn test_live_capture_reads_the_largest_ip_packet() {
    assert!(LiveCapture::config().read_buffer_size >= usize::from(u16::MAX));
}

#[test]
fn test_ip_packet_after_an_ethertype() {
    for link in WITH_ETHERTYPE {
        for (ethertype, ip) in [([0x08, 0x00], ipv4([10, 0, 0, 1])), ([0x86, 0xDD], ipv6())] {
            let frame = [header(link, ethertype), ip.clone()].concat();
            assert_eq!(link.ip_packet(&frame), Some(ip.as_slice()), "{link:?}");
        }
    }
}

/// The address family of IPv6 is 24, 28 or 30 depending on the system, and its byte order that of
/// the machine that captured.
#[test]
fn test_ip_packet_after_an_address_family() {
    let families = [[2, 0, 0, 0], [0, 0, 0, 2], [24, 0, 0, 0], [28, 0, 0, 0], [30, 0, 0, 0]];
    for family in families {
        for ip in [ipv4([10, 0, 0, 1]), ipv6()] {
            let frame = [family.to_vec(), ip.clone()].concat();
            assert_eq!(LinkType::Null.ip_packet(&frame), Some(ip.as_slice()), "{family:?}");
        }
    }
}

/// Bytes 12 and 13 of an IPv4 packet are the start of its source address: 8.0.x.x looks like the
/// EtherType of IPv4.
#[test]
fn test_raw_ip_from_8_0_is_not_read_as_ethernet() {
    let packet = ipv4([8, 0, 1, 1]);
    assert_eq!(LinkType::RawIp.ip_packet(&packet), Some(packet.as_slice()));
}

/// The first byte of an Ethernet frame is the destination MAC: 0x45 looks like an IPv4 header.
#[test]
fn test_ethernet_without_ip_is_not_read_as_raw_ip() {
    let mut arp = [header(LinkType::Ethernet, [0x08, 0x06]), vec![0u8; 46]].concat();
    arp[0] = 0x45;
    assert_eq!(LinkType::Ethernet.ip_packet(&arp), None);
    assert!(matches!(parse_packet(&arp, LinkType::Ethernet), IpPacket::None));
}

#[test]
fn test_cut_off_frames_have_no_ip_packet() {
    for link in WITH_ETHERTYPE {
        let header = header(link, [0x08, 0x00]);
        for len in 0..=header.len() {
            assert_eq!(link.ip_packet(&header[..len]), None, "{link:?}, {len} bytes");
        }
    }
    for link in [LinkType::RawIp, LinkType::Null] {
        assert_eq!(link.ip_packet(&[]), None);
    }
}

/// Not a packet without IP: nothing says what it had.
#[test]
fn test_cut_off_ip_headers_are_told_apart() {
    for (packet, header) in [(ipv4([10, 0, 0, 1]), 20), (ipv6(), 40)] {
        for len in 1..header {
            let cut = parse_packet(&packet[..len], LinkType::RawIp);
            assert!(matches!(cut, IpPacket::CutOff), "{len} of {header}: {cut:?}");
        }
        let whole = parse_packet(&packet[..header], LinkType::RawIp);
        assert!(!matches!(whole, IpPacket::CutOff | IpPacket::None), "{header}: {whole:?}");
    }
}

#[test]
fn test_parse_packet_reads_both_versions() {
    let v4 = ipv4([10, 0, 0, 1]);
    assert!(matches!(parse_packet(&v4, LinkType::RawIp), IpPacket::Ipv4(_)));
    assert!(matches!(parse_packet(&ipv6(), LinkType::RawIp), IpPacket::Ipv6(_)));
}

#[test]
fn test_tcp_endpoints_of_both_versions() {
    let mut v4 = ipv4([10, 0, 0, 1]);
    v4[3] = 40;
    v4[16..20].copy_from_slice(&[10, 0, 0, 2]);
    let mut v6 = ipv6();
    v6[5] = 20;
    v6[23] = 1;
    v6[39] = 2;
    let cases = [(v4, 20, "10.0.0.1", "10.0.0.2"), (v6, 40, "::1", "::2")];
    for (mut packet, tcp, src_ip, dst_ip) in cases {
        packet[tcp..][..4].copy_from_slice(&[0xC3, 0x50, 0x01, 0xBB]);
        let endpoints = TcpEndpoints::of(&packet, LinkType::RawIp)
            .unwrap_or_else(|| panic!("no endpoints from {src_ip}"));
        assert_eq!(endpoints.src_ip.to_string(), src_ip);
        assert_eq!(endpoints.dst_ip.to_string(), dst_ip);
        assert_eq!((endpoints.src_port, endpoints.dst_port), (50000, 443));
    }
}

/// Whatever the header says about its size, and wherever the packet is cut off.
#[test]
fn test_tcp_endpoints_of_malformed_headers_do_not_panic() {
    for ihl in 0..16u8 {
        for total_length in [0u16, 1, 19, 20, 39, 40, 60, 80, u16::MAX] {
            let mut packet = [0u8; 80];
            packet[2..4].copy_from_slice(&total_length.to_be_bytes());
            packet[9] = 6;
            packet[0] = 0x40 | ihl;
            for len in 0..=packet.len() {
                let _ = TcpEndpoints::of(&packet[..len], LinkType::RawIp);
            }
        }
    }
    for payload_length in [0u16, 1, 19, 20, 40, u16::MAX] {
        let mut packet = ipv6();
        packet[4..6].copy_from_slice(&payload_length.to_be_bytes());
        for len in 0..=packet.len() {
            let _ = TcpEndpoints::of(&packet[..len], LinkType::RawIp);
        }
    }
}

/// The EtherType of the IP packet is after the last tag.
#[test]
fn test_ip_packet_after_vlan_tags() {
    let ip = ipv4([10, 0, 0, 1]);
    for link in WITH_ETHERTYPE {
        for (ethertype, tags) in [
            ([0x81, 0x00], &[0, 5, 0x08, 0x00][..]),
            ([0x88, 0xA8], &[0, 5, 0x81, 0x00, 0, 7, 0x08, 0x00]),
            ([0x91, 0x00], &[0, 5, 0x81, 0x00, 0, 7, 0x08, 0x00]),
        ] {
            let frame = [&header(link, ethertype), tags, &ip].concat();
            assert_eq!(link.ip_packet(&frame), Some(ip.as_slice()), "{link:?} {tags:?}");
            for len in 0..frame.len().saturating_sub(ip.len()) {
                assert_eq!(link.ip_packet(&frame[..len]), None, "{link:?} cut at {len}");
            }
        }
        let arp = [&header(link, [0x81, 0x00]), [0, 5, 0x08, 0x06].as_slice(), &ip].concat();
        assert_eq!(link.ip_packet(&arp), None, "{link:?} ARP");
    }
}
