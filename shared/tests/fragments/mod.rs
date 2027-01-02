//! IP fragment tests. A packet is split here, and must come back byte by byte.

use crate::lib::shared::fragments::Fragments;
use crate::lib::shared::link::{Frame, LinkType};
use pnet::packet::ipv4::{Ipv4Packet, checksum};
use std::time::{Duration, SystemTime};

const TCP: u8 = 6;
const UDP: u8 = 17;
const ROUTING: u8 = 43;
const DESTINATION: u8 = 60;
const HOP_BY_HOP: u8 = 0;
const FRAGMENT: u8 = 44;
/// The limit of the bytes that wait.
const MAX_SIZE: usize = 4 * 1024 * 1024;

/// A fragment before it is a packet.
#[derive(Clone)]
struct Part {
    id: u16,
    offset: usize,
    more: bool,
    data: Vec<u8>,
}

fn part(offset: usize, more: bool, data: &[u8]) -> Part {
    Part { id: 1, offset, more, data: data.to_vec() }
}

fn to_u16(number: usize) -> [u8; 2] {
    u16::try_from(number)
        .unwrap_or_else(|e| panic!("{number}: {e}"))
        .to_be_bytes()
}

/// An IPv4 packet with options. "Do not fragment" is set, which some systems do in fragments too.
fn ipv4(protocol: u8, Part { id, offset, more, data }: &Part) -> Vec<u8> {
    let mut packet = vec![0x46, 0x10, 0, 0, 0, 0, 0, 0, 64, protocol, 0, 0];
    packet.extend([10, 0, 0, 1, 10, 0, 0, 2, 1, 1, 1, 0]);
    packet.extend(data);
    let total = to_u16(packet.len());
    packet[2..4].copy_from_slice(&total);
    packet[4..6].copy_from_slice(&id.to_be_bytes());
    let flags = if *more { 0x6000 } else { 0x4000 };
    packet[6..8].copy_from_slice(&to_u16((offset / 8) | flags));
    let sum = Ipv4Packet::new(&packet).map(|ip| checksum(&ip));
    let sum = sum.unwrap_or_else(|| panic!("not IPv4"));
    packet[10..12].copy_from_slice(&sum.to_be_bytes());
    packet
}

/// An IPv6 packet: `headers` is what its next header says, and the extension headers.
fn ipv6(next: u8, rest: &[u8]) -> Vec<u8> {
    let mut packet = vec![0u8; 40];
    packet[0] = 0x60;
    packet[4..6].copy_from_slice(&to_u16(rest.len()));
    packet[6] = next;
    packet[7] = 64;
    packet[39] = 1;
    [&packet, rest].concat()
}

/// The extension headers of 8 bytes of these types, and what follows them.
fn with_extensions(types: &[u8], next: u8) -> (u8, Vec<u8>) {
    let chain = [types, &[next]].concat();
    let headers = chain[1..]
        .iter()
        .flat_map(|next| [*next, 0, 0, 0, 0, 0, 0, 0]);
    (chain[0], headers.collect())
}

/// An IPv6 fragment that follows `extensions`.
fn ipv6_fragment(extensions: &[u8], next: u8, Part { id, offset, more, data }: &Part) -> Vec<u8> {
    let (first, headers) = with_extensions(extensions, FRAGMENT);
    let [id_high, id_low] = id.to_be_bytes();
    let [high, low] = to_u16(offset | usize::from(*more));
    ipv6(
        first,
        &[
            headers.as_slice(),
            &[next, 0, high, low, 0, 0, id_high, id_low],
            data.as_slice(),
        ]
        .concat(),
    )
}

fn frame(data: Vec<u8>) -> Frame {
    at(0, data)
}

fn at(seconds: u64, data: Vec<u8>) -> Frame {
    let received = SystemTime::UNIX_EPOCH
        .checked_add(Duration::from_secs(seconds))
        .unwrap_or_else(|| panic!("too late"));
    Frame { link: LinkType::RawIp, received, data: data.into() }
}

/// The parts of `data`, each of `size` bytes.
fn split(data: &[u8], size: usize) -> Vec<Part> {
    (0..)
        .step_by(size)
        .zip(data.chunks(size))
        .map(|(offset, chunk)| part(offset, offset.saturating_add(chunk.len()) < data.len(), chunk))
        .collect()
}

fn data(size: usize) -> Vec<u8> {
    (0..=255u8).cycle().take(size).collect()
}

/// The packets that come out, and how many could not be joined.
fn join(frames: impl IntoIterator<Item = Frame>) -> (Vec<Vec<u8>>, u64) {
    let mut fragments = Fragments::default();
    let joined = frames
        .into_iter()
        .filter_map(|frame| fragments.join(frame))
        .map(|frame| frame.data.into_vec())
        .collect();
    fragments.finish();
    assert_eq!(fragments.size(), 0);
    (joined, fragments.take_not_joined())
}

/// Checks that the packet is given up with the last of `frames`, and that what comes of it later is
/// thrown away.
fn assert_given_up(frames: Vec<Frame>, later: Frame, name: &str) {
    let mut fragments = Fragments::default();
    for frame in frames {
        assert_eq!(fragments.take_not_joined(), 0, "{name}");
        assert_eq!(fragments.join(frame), None, "{name}");
    }
    assert_eq!(fragments.take_not_joined(), 1, "{name}");
    assert_eq!(fragments.join(later), None, "{name}");
    fragments.finish();
    assert_eq!((fragments.take_not_joined(), fragments.size()), (0, 0), "{name}");
}

/// Each order of three things.
const ORDERS: [[usize; 3]; 6] = [[0, 1, 2], [0, 2, 1], [1, 0, 2], [1, 2, 0], [2, 0, 1], [2, 1, 0]];

#[test]
fn test_ipv4_fragments_in_any_order() {
    let data = data(44);
    let parts = split(&data, 16);
    let whole = ipv4(TCP, &part(0, false, &data));
    for order in ORDERS {
        let frames = order.map(|index| frame(ipv4(TCP, &parts[index])));
        assert_eq!(join(frames), (vec![whole.clone()], 0), "{order:?}");
    }
}

/// The fragment header can have extension headers before it, and others after it that are split too.
#[test]
fn test_ipv6_fragments_in_any_order() {
    for before in [&[][..], &[HOP_BY_HOP], &[HOP_BY_HOP, DESTINATION, ROUTING]] {
        for after in [&[][..], &[DESTINATION], &[ROUTING, DESTINATION]] {
            let (next, mut data) = with_extensions(after, TCP);
            data.extend(self::data(20));
            let parts = split(&data, data.len().div_ceil(3).next_multiple_of(8));
            let (first, headers) = with_extensions(before, next);
            let whole = ipv6(first, &[headers, data].concat());
            for order in ORDERS {
                let frames = order
                    .iter()
                    .filter_map(|&index| parts.get(index))
                    .map(|part| frame(ipv6_fragment(before, next, part)));
                assert_eq!(join(frames), (vec![whole.clone()], 0), "{before:?} {after:?}");
            }
        }
    }
}

#[test]
fn test_what_is_not_a_tcp_fragment_is_not_changed() {
    for (name, packet) in [
        ("whole", ipv4(TCP, &part(0, false, b"data"))),
        ("UDP", ipv4(UDP, &part(0, true, b"12345678"))),
        ("IPv6 UDP", ipv6_fragment(&[], UDP, &part(0, true, b"12345678"))),
        // A fragment header in a whole packet (RFC 8200, 4.5).
        ("IPv6 whole", ipv6_fragment(&[], TCP, &part(0, false, b"data"))),
        ("IPv4 cut off", ipv4(TCP, &part(0, true, b"12345678"))[..19].to_vec()),
        (
            "IPv6 cut off",
            ipv6_fragment(&[], TCP, &part(0, true, b"12345678"))[..47].to_vec(),
        ),
        ("empty", Vec::new()),
    ] {
        assert_eq!(join([frame(packet.clone())]), (vec![packet], 0), "{name}");
    }
}

/// What the frame has around the IP packet is not in the joined one, which has the time of its last
/// fragment.
#[test]
fn test_the_joined_frame_is_the_ip_packet() {
    let data = data(12);
    let mut fragments = Fragments::default();
    let mut joined = None;
    for (seconds, part) in (0..).zip(split(&data, 8)) {
        assert_eq!(joined, None);
        let mut ethernet = vec![0u8; 14];
        ethernet[12] = 0x08;
        let padded = [ethernet, ipv4(TCP, &part), vec![0xFF; 9]].concat();
        joined = fragments.join(Frame { link: LinkType::Ethernet, ..at(seconds, padded) });
    }
    assert_eq!(joined, Some(at(1, ipv4(TCP, &part(0, false, &data)))));
}

#[test]
fn test_packets_with_their_fragments_mixed() {
    let data = [data(24), vec![7; 24]];
    let parts = data.each_ref().map(|data| split(data, 8));
    let mut frames = Vec::new();
    for index in [2, 0, 1] {
        frames.push(frame(ipv4(TCP, &parts[0][index])));
        frames.push(frame(ipv4(TCP, &Part { id: 2, ..parts[1][index].clone() })));
        // The same number, between other addresses.
        frames.push(frame(ipv6_fragment(&[], TCP, &parts[1][index])));
    }
    let expected = vec![
        ipv4(TCP, &part(0, false, &data[0])),
        ipv4(TCP, &Part { id: 2, ..part(0, false, &data[1]) }),
        ipv6(TCP, &data[1]),
    ];
    assert_eq!(join(frames), (expected, 0));
}

#[test]
fn test_a_repeated_fragment_is_skipped() {
    let data = data(20);
    let parts = split(&data, 8);
    let frames = [0, 0, 2, 2, 0, 1].map(|index| frame(ipv4(TCP, &parts[index])));
    assert_eq!(join(frames), (vec![ipv4(TCP, &part(0, false, &data))], 0));
}

/// The bad one comes before the one that is missing.
#[test]
fn test_fragments_that_are_not_valid() {
    let data = data(24);
    let good = split(&data, 8);
    for (name, missing, bad) in [
        ("same place, other data", 0, part(8, true, &[9; 8])),
        ("same place, longer", 0, part(8, true, &data[8..])),
        ("over the end of the one before", 2, part(8, true, &data[8..])),
        ("over the start of the next one", 0, part(0, true, &data[..16])),
        ("inside another", 0, part(16, false, &data[16..20])),
        ("another last one", 1, part(8, false, &data[8..16])),
        ("after the last one", 1, part(24, true, &data[..8])),
        ("the last one, with more to come", 1, part(16, true, &data[16..])),
        ("the last one, before another", 1, part(8, false, &data[8..12])),
        ("empty", 1, part(8, true, &[])),
        ("not a multiple of 8", 2, part(16, true, &data[16..23])),
    ] {
        let mut parts = good.clone();
        let later = parts.remove(missing);
        parts.push(bad);
        let ipv4 = |part| frame(ipv4(TCP, part));
        assert_given_up(parts.iter().map(ipv4).collect(), ipv4(&later), name);
        let ipv6 = |part| frame(ipv6_fragment(&[], TCP, part));
        assert_given_up(parts.iter().map(ipv6).collect(), ipv6(&later), name);
    }
}

#[test]
fn test_the_last_fragment_before_one_that_came() {
    let packet = |offset, more| frame(ipv4(TCP, &part(offset, more, &[0; 8])));
    assert_given_up(vec![packet(16, true), packet(8, false)], packet(0, true), "before");
}

/// 65,535 bytes: in IPv4 with the header (RFC 791, 3.1), and in IPv6 without it (RFC 8200, 3).
#[test]
fn test_the_largest_packet() {
    let fits = data(65_535 - 24);
    let parts = |data: &[u8]| split(data, 1_480);
    let ipv4_frames = |data: &[u8]| parts(data).into_iter().map(|part| frame(ipv4(TCP, &part)));
    let expected = ipv4(TCP, &part(0, false, &fits));
    assert_eq!(join(ipv4_frames(&fits)), (vec![expected], 0));
    assert_eq!(join(ipv4_frames(&data(65_536 - 24))), (vec![], 1));

    let ipv6_frames = |data: &[u8]| {
        parts(data)
            .into_iter()
            .map(|part| frame(ipv6_fragment(&[HOP_BY_HOP], TCP, &part)))
    };
    let fits = data(65_535 - 8);
    let (first, headers) = with_extensions(&[HOP_BY_HOP], TCP);
    let expected = ipv6(first, &[headers, fits.clone()].concat());
    assert_eq!(join(ipv6_frames(&fits)), (vec![expected], 0));
    assert_eq!(join(ipv6_frames(&data(65_536 - 8))), (vec![], 1));
    // Without the first fragment, whose header counts too.
    let packet = |offset, more| frame(ipv4(TCP, &part(offset, more, &[0; 8])));
    assert_given_up(vec![packet(65_528, false)], packet(0, true), "one byte more");
}

/// Without the bytes that the capture did not keep there is no packet.
#[test]
fn test_a_fragment_cut_off_by_the_capture() {
    let parts = split(&data(24), 8);
    let ipv4 = [0, 1, 2].map(|index| ipv4(TCP, &parts[index]));
    let ipv6 = [0, 1, 2].map(|index| ipv6_fragment(&[], TCP, &parts[index]));
    // From the end of the headers.
    for (packets, sizes) in [(ipv4, 24..32), (ipv6, 48..56)] {
        for size in sizes {
            let [first, second, last] = packets.clone();
            let frames = [first, second[..size].to_vec(), last].map(frame);
            assert_eq!(join(frames), (vec![], 1), "{size}");
        }
    }
}

/// 30 seconds from its first fragment.
#[test]
fn test_a_packet_waits_for_its_fragments() {
    let data = data(24);
    let parts = split(&data, 8);
    let frames =
        |last| [(0, 0), (20, 1), (last, 2)].map(|(time, index)| at(time, ipv4(TCP, &parts[index])));
    assert_eq!(join(frames(30)), (vec![ipv4(TCP, &part(0, false, &data))], 0));
    // The one that was late starts another packet.
    assert_eq!(join(frames(31)), (vec![], 2));
}

/// Also if its place in the list is after one from the future.
#[test]
fn test_an_old_packet_is_given_up_after_the_clock_went_back() {
    let parts = split(&data(16), 8);
    let mut fragments = Fragments::default();
    let other = Part { id: 2, ..parts[0].clone() };
    for (time, part) in [(500, &other), (0, &parts[0]), (31, &parts[1])] {
        assert_eq!(fragments.join(at(time, ipv4(TCP, part))), None);
    }
    assert_eq!(fragments.take_not_joined(), 1);
}

#[test]
fn test_the_bytes_that_wait_have_a_limit() {
    let largest = data(65_480);
    let first = |id| frame(ipv4(TCP, &Part { id, ..part(0, true, &largest) }));
    let last = |id| frame(ipv4(TCP, &Part { id, ..part(largest.len(), false, b"end") }));
    let mut fragments = Fragments::default();
    for id in 0..200 {
        assert_eq!(fragments.join(first(id)), None);
        assert!(fragments.size() <= MAX_SIZE);
    }
    let given_up = fragments.take_not_joined();
    assert!((136..=140).contains(&given_up), "{given_up}");
    // The oldest were given up.
    assert!(fragments.join(last(199)).is_some());
    assert!(fragments.join(last(0)).is_none());
}

/// The smallest fragments, which cost more than their data.
#[test]
fn test_small_fragments_have_the_same_limit() {
    let mut fragments = Fragments::default();
    for id in 0..40_000u16 {
        let small = Part { id, ..part(8, true, &[0; 8]) };
        assert_eq!(fragments.join(frame(ipv4(TCP, &small))), None);
    }
    assert!(fragments.size() <= MAX_SIZE);
    assert!(fragments.take_not_joined() > 20_000);
}
