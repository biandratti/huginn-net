//! Reading capture files.

use crate::lib::shared::link::{CaptureFile, Frame, LinkType};
use pcap_file::pcapng::blocks::{
    ENHANCED_PACKET_BLOCK, INTERFACE_DESCRIPTION_BLOCK, NAME_RESOLUTION_BLOCK, PACKET_BLOCK,
    SECTION_HEADER_BLOCK, SIMPLE_PACKET_BLOCK,
};
use std::io;
use std::path::PathBuf;
use std::time::{Duration, SystemTime};

const ETHERNET: u8 = 1;
const RAW: u8 = 101;
const RADIOTAP: u8 = 127;

/// A little-endian pcapng block.
fn block(kind: u32, body: &[u8]) -> Vec<u8> {
    let len = u32::try_from(body.len().saturating_add(12)).unwrap_or_else(|e| panic!("{e}"));
    [&kind.to_le_bytes(), &len.to_le_bytes(), body, &len.to_le_bytes()].concat()
}

fn section() -> Vec<u8> {
    let magic = 0x1A2B_3C4Du32.to_le_bytes();
    block(SECTION_HEADER_BLOCK, &[magic.as_slice(), &[1, 0, 0, 0], &[0xFF; 8]].concat())
}

fn interface(link: u8, options: &[u8]) -> Vec<u8> {
    block(INTERFACE_DESCRIPTION_BLOCK, &[&[link, 0, 0, 0, 0, 0, 0, 0], options].concat())
}

/// A packet of 4 bytes, captured `time` ticks after 1970.
fn packet(kind: u32, interface: u8, time: u8, data: [u8; 4]) -> Vec<u8> {
    let header = [interface, 0, 0, 0, 0, 0, 0, 0, time, 0, 0, 0, 4, 0, 0, 0, 4, 0, 0, 0];
    block(kind, &[header.as_slice(), &data].concat())
}

/// Every frame of a file with `bytes`, or its first error.
fn read(name: &str, bytes: &[u8]) -> (Vec<Frame>, Option<io::Error>) {
    let name = format!("{}-file-{name}-{}", env!("CARGO_PKG_NAME"), std::process::id());
    let path: PathBuf = std::env::temp_dir().join(name);
    std::fs::write(&path, bytes).unwrap_or_else(|e| panic!("write failed: {e}"));
    let opened = CaptureFile::open(&path.to_string_lossy());
    let _ = std::fs::remove_file(&path);
    let mut frames = Vec::new();
    let mut file = match opened {
        Ok(file) => file,
        Err(e) => return (frames, Some(e)),
    };
    loop {
        match file.next_frame() {
            Ok(Some(frame)) => frames.push(frame),
            Ok(None) => return (frames, None),
            Err(e) => return (frames, Some(e)),
        }
    }
}

fn frame(link: LinkType, time: Duration, data: [u8; 4]) -> Frame {
    Frame::captured(link, time, &data).unwrap_or_else(|e| panic!("{e}"))
}

#[test]
fn test_each_pcapng_interface_has_its_link_type_and_clock() {
    // `if_tsresol`: milliseconds. Without it, microseconds.
    let milliseconds = [9, 0, 1, 0, 3, 0, 0, 0, 0, 0, 0, 0];
    let file = [
        section(),
        interface(ETHERNET, &[]),
        packet(ENHANCED_PACKET_BLOCK, 0, 5, [1; 4]),
        interface(RAW, &milliseconds),
        block(NAME_RESOLUTION_BLOCK, &[0; 4]),
        packet(ENHANCED_PACKET_BLOCK, 1, 7, [2; 4]),
        packet(PACKET_BLOCK, 0, 9, [3; 4]),
        // The interfaces of a section are only its own.
        section(),
        interface(RAW, &[]),
        packet(ENHANCED_PACKET_BLOCK, 0, 11, [4; 4]),
    ]
    .concat();
    let (frames, error) = read("interfaces", &file);
    assert!(error.is_none(), "{error:?}");
    let expected = [
        frame(LinkType::Ethernet, Duration::from_micros(5), [1; 4]),
        frame(LinkType::RawIp, Duration::from_millis(7), [2; 4]),
        frame(LinkType::Ethernet, Duration::from_micros(9), [3; 4]),
        frame(LinkType::RawIp, Duration::from_micros(11), [4; 4]),
    ];
    assert_eq!(frames, expected);
}

/// The frames before the error are read.
#[test]
fn test_what_cannot_be_read_in_a_pcapng_is_an_error() {
    let first = packet(ENHANCED_PACKET_BLOCK, 0, 5, [1; 4]);
    let unsupported = "unsupported pcap link type 127 (IEEE802_11_RADIOTAP)";
    for (name, last, message) in [
        (
            "simple",
            block(SIMPLE_PACKET_BLOCK, &[4, 0, 0, 0, 1, 2, 3, 4]),
            "a packet without capture time",
        ),
        ("unsupported", packet(ENHANCED_PACKET_BLOCK, 1, 5, [1; 4]), unsupported),
        ("no-interface", packet(ENHANCED_PACKET_BLOCK, 2, 5, [1; 4]), ""),
        ("truncated", first[..20].to_vec(), ""),
    ] {
        let start = [section(), interface(ETHERNET, &[]), interface(RADIOTAP, &[]), first.clone()];
        let (frames, error) = read(name, &[start.concat(), last].concat());
        assert_eq!(frames.len(), 1, "{name}");
        let error = error.unwrap_or_else(|| panic!("{name}: no error"));
        assert!(error.to_string().contains(message), "{name}: {error}");
    }
}

/// Wireshark can list interfaces without packets.
#[test]
fn test_unsupported_interface_without_packets_is_ignored() {
    let file = [
        section(),
        interface(RADIOTAP, &[]),
        interface(ETHERNET, &[]),
        packet(ENHANCED_PACKET_BLOCK, 1, 5, [1; 4]),
    ];
    let (frames, error) = read("unused", &file.concat());
    assert!(error.is_none(), "{error:?}");
    assert_eq!(frames.len(), 1);
}

#[test]
fn test_other_files_are_an_error() {
    let pcapng = section();
    for (name, bytes) in [
        ("empty", &[][..]),
        ("text", b"not a capture file, but long enough"),
        ("magic", &pcapng[..4]),
        ("section", &pcapng[..20]),
    ] {
        let (frames, error) = read(name, bytes);
        assert!(frames.is_empty() && error.is_some(), "{name}");
    }
    assert!(CaptureFile::open("no-such-file").is_err());
}

#[test]
fn test_time_of_a_pcap() {
    let header = [
        0xA1B2_C3D4u32.to_le_bytes(),
        [2, 0, 4, 0],
        [0; 4],
        [0; 4],
        [0xFF, 0xFF, 0, 0],
        [ETHERNET, 0, 0, 0],
    ];
    let packet = [[3, 0, 0, 0], [5, 0, 0, 0], [4, 0, 0, 0], [4, 0, 0, 0], [1; 4]];
    let (frames, error) = read("pcap", &[header.concat(), packet.concat()].concat());
    assert!(error.is_none(), "{error:?}");
    let time = SystemTime::UNIX_EPOCH.checked_add(Duration::from_micros(3_000_005));
    assert_eq!(frames.first().map(|frame| frame.received), time);
}

/// Written by Wireshark (`mergecap`) from an Ethernet and a loopback capture.
#[test]
fn test_wireshark_pcapng_with_two_interfaces() {
    let read = |name: &str| {
        let bytes = std::fs::read(format!("../pcap/{name}")).unwrap_or_else(|e| panic!("{e}"));
        let (frames, error) = read(name, &bytes);
        assert!(error.is_none(), "{name}: {error:?}");
        frames
    };
    let mut expected = [read("twovlan.pcap"), read("tls-alpn-h2.pcap")].concat();
    expected.sort_by_key(|frame| frame.received);
    assert_eq!(expected.len(), 15);
    assert_eq!(read("two-interfaces.pcapng"), expected);
}
