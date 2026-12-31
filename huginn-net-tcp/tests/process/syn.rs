//! The fingerprint of a SYN, from the bytes of its packet.

use crate::packets::{ipv4_syn, ipv6_syn};
use huginn_net_tcp::shared::link::{Frame, LinkType};
use huginn_net_tcp::shared::pool::{Outcome, Processor};
use huginn_net_tcp::tcp::{Quirk, QuirkSet};
use huginn_net_tcp::{Malformed, ObservableTcp, TcpPacketProcessor};

/// What is observed of a SYN.
fn observed(packet: &Frame) -> ObservableTcp {
    match TcpPacketProcessor::new(100, None, None).process(packet) {
        Ok(Outcome::Result(result)) => result.syn.map(|syn| syn.sig),
        _ => None,
    }
    .unwrap_or_else(|| panic!("no SYN fingerprint"))
}

/// A malformed option gives the quirk `bad`, as in p0f, and is kept as sent.
#[test]
fn test_malformed_tcp_option_is_a_quirk() {
    // IPv4 and TCP headers, and 4 bytes of options: an MSS of 1460.
    let mut syn = vec![0u8; 44];
    syn[0] = 0x45;
    syn[3] = 44; // total length
    syn[8] = 64; // TTL
    syn[9] = 6; // TCP
    syn[32] = 6 << 4; // data offset
    syn[33] = 0x02; // SYN
    syn[40..44].copy_from_slice(&[2, 4, 0x05, 0xb4]);
    let mut malformed = syn.clone();
    malformed[41] = 5; // the MSS option is always 4 bytes long

    let broken = Malformed { position: 0, content: vec![2, 5, 0x05, 0xb4] };
    for (packet, expected) in [(syn, vec![]), (malformed, vec![broken])] {
        let sig = observed(&Frame::new(LinkType::RawIp, packet));
        let signature = sig.to_string();
        assert_eq!(signature.contains("bad"), !expected.is_empty(), "{signature}");
        assert_eq!(sig.malformed, expected);
        assert!(signature.contains(":1460:"), "{signature}");
    }
}

#[test]
fn test_ipv6_syn_has_no_ip_options() {
    let packet = ipv6_syn(6, &[]);
    assert!(TcpPacketProcessor::accepts(&packet));

    let sig = observed(&packet);
    assert_eq!(sig.p0f.olen, 0);
    assert_eq!(sig.p0f.mss, Some(1440));
}

/// `olen` is the length of the IPv6 extension headers, as p0f defines it.
#[test]
fn test_ipv6_syn_behind_an_extension_header() {
    // Fragment header of a packet that is whole, next header TCP.
    let packet = ipv6_syn(44, &[6, 0, 0, 0, 0, 0, 0, 1]);
    assert!(TcpPacketProcessor::accepts(&packet));
    assert_eq!(TcpPacketProcessor::route(&packet), TcpPacketProcessor::route(&ipv6_syn(6, &[])));

    let sig = observed(&packet);
    assert_eq!(sig.p0f.olen, 8);
    assert_eq!(sig.p0f.mss, Some(1440));
}

/// The window is only compared with the MSS - 12 when the sender's timestamp, the last one of the
/// packet, was read and is not 0. The signatures are the ones p0f 3.09b prints for these packets.
#[test]
fn test_window_of_a_syn_with_an_odd_timestamp() {
    const MSS: [u8; 4] = [2, 4, 0x05, 0x64]; // 1380
    const ZERO: [u8; 10] = [8, 10, 0, 0, 0, 0, 0, 0, 0, 0];
    const NOT_ZERO: [u8; 10] = [8, 10, 0, 0, 0x30, 0x39, 0, 0, 0, 0];
    let cut = [&MSS[..], &[1, 1], &NOT_ZERO[..6]].concat();
    let zero_first = [&MSS[..], &ZERO, &NOT_ZERO].concat();
    let zero_last = [&MSS[..], &NOT_ZERO, &ZERO].concat();

    for (options, expected) in [
        (cut, "4:64+0:0:1380:5472,0:mss,nop,nop,ts:df,bad:0"),
        (zero_first, "4:64+0:0:1380:mss*4,0:mss,ts,ts:df,ts1-:0"),
        (zero_last, "4:64+0:0:1380:5472,0:mss,ts,ts:df,ts1-:0"),
    ] {
        assert_eq!(observed(&ipv4_syn(&options)).to_string(), expected);
    }
}

/// The quirks of a SYN over IPv4 (first 20 bytes) or IPv6 (first 40).
fn syn_quirks(ip: &[u8]) -> QuirkSet {
    let tcp = [0, 80, 0, 80, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 2, 1, 0, 0, 0, 0, 0];
    observed(&Frame::new(LinkType::RawIp, [ip, &tcp].concat()))
        .p0f
        .quirks
}

#[test]
fn test_ecn_is_the_last_two_bits_of_the_type_of_service() {
    for (service, ecn) in [(0, false), (1, true), (2, true), (3, true), (4, false)] {
        let ipv4 = [&[0x45, service, 0, 40, 0, 1, 0, 0, 64, 6], [0; 10].as_slice()].concat();
        assert_eq!(syn_quirks(&ipv4).contains(Quirk::Ecn), ecn, "IPv4, {service}");
        let ipv6 = [&[0x60, service << 4, 0, 0, 0, 20, 6, 64], [0; 32].as_slice()].concat();
        assert_eq!(syn_quirks(&ipv6).contains(Quirk::Ecn), ecn, "IPv6, {service}");
    }
}

#[test]
fn test_the_flag_that_must_be_zero_is_the_first_one() {
    for (flags, must_be_zero) in [(0, false), (0x40, false), (0x80, true)] {
        let ipv4 = [&[0x45, 0, 0, 40, 0, 1, flags, 0, 64, 6], [0; 10].as_slice()].concat();
        assert_eq!(syn_quirks(&ipv4).contains(Quirk::MustBeZero), must_be_zero, "{flags}");
    }
}
