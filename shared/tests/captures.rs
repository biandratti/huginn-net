//! The traffic of a pcap written again as other systems and programs capture it.

use pcap_file::DataLink;
use pcap_file::pcap::{PcapHeader, PcapPacket, PcapReader, PcapWriter};
use pcap_file::pcapng::PcapNgWriter;
use pcap_file::pcapng::blocks::enhanced_packet::EnhancedPacketBlock;
use pcap_file::pcapng::blocks::interface_description::InterfaceDescriptionBlock;
use std::fs::File;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

const ETHERNET_HEADER: usize = 14;
/// The two addresses, before the EtherType.
const ETHERNET_ADDRESSES: usize = 12;
/// A smaller Ethernet frame is padded.
const ETHERNET_MIN: usize = 60;
const IPV4_HEADER: usize = 20;

type Packets = Vec<(Duration, Vec<u8>)>;

/// A capture file, removed at the end.
pub(crate) struct Capture {
    path: PathBuf,
}

impl Capture {
    fn create() -> (Self, File) {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let number = NEXT.fetch_add(1, Ordering::Relaxed);
        let name = format!("{}-{}-{number}.pcap", env!("CARGO_PKG_NAME"), std::process::id());
        let path = std::env::temp_dir().join(name);
        let file = File::create(&path).unwrap_or_else(|e| panic!("create failed: {e}"));
        (Self { path }, file)
    }

    pub(crate) fn path(&self) -> &str {
        self.path.to_str().unwrap_or_else(|| panic!("not UTF-8"))
    }
}

impl Drop for Capture {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

fn len(data: &[u8]) -> u32 {
    u32::try_from(data.len()).unwrap_or_else(|e| panic!("too large: {e}"))
}

/// The frames of `source`, an Ethernet pcap, changed by `change`.
fn frames(source: &str, change: impl Fn(&[u8]) -> Vec<u8>) -> Packets {
    let file = File::open(source).unwrap_or_else(|e| panic!("open failed: {e}"));
    let mut reader = PcapReader::new(file).unwrap_or_else(|e| panic!("read failed: {e}"));
    assert_eq!(reader.header().datalink, DataLink::ETHERNET);
    let mut packets = Vec::new();
    while let Some(packet) = reader.next_packet() {
        let packet = packet.unwrap_or_else(|e| panic!("bad packet: {e}"));
        packets.push((packet.timestamp(), change(packet.data())));
    }
    packets
}

fn pcap(datalink: DataLink, packets: &Packets) -> Capture {
    let (capture, file) = Capture::create();
    let header = PcapHeader { datalink, ..Default::default() };
    let mut writer =
        PcapWriter::with_header(file, header).unwrap_or_else(|e| panic!("header: {e}"));
    for (time, data) in packets {
        let packet = PcapPacket::new(*time, len(data), data.as_slice())
            .unwrap_or_else(|e| panic!("invalid packet: {e}"));
        writer
            .write_packet(&packet)
            .unwrap_or_else(|e| panic!("write failed: {e}"));
    }
    capture
}

/// Each packet comes from one of `interfaces`, in turns.
fn pcapng(interfaces: &[(DataLink, Packets)]) -> Capture {
    let (capture, file) = Capture::create();
    let mut writer = PcapNgWriter::new(file).unwrap_or_else(|e| panic!("header: {e}"));
    for (datalink, _) in interfaces {
        writer
            .write_pcapng_block(InterfaceDescriptionBlock::new(*datalink, 0))
            .unwrap_or_else(|e| panic!("interface: {e}"));
    }
    let count = interfaces.first().map_or(0, |(_, packets)| packets.len());
    for (number, (interface_id, (_, packets))) in (0..count).zip((0u32..).zip(interfaces).cycle()) {
        let (timestamp, data) = &packets[number];
        let block = EnhancedPacketBlock {
            interface_id,
            timestamp: *timestamp,
            original_len: len(data),
            data: data.into(),
            options: Vec::new(),
        };
        writer
            .write_pcapng_block(block)
            .unwrap_or_else(|e| panic!("write failed: {e}"));
    }
    capture
}

/// The IP packets of `source` after `header`.
pub(crate) fn with_header(source: &str, datalink: DataLink, header: &[u8]) -> Capture {
    pcap(datalink, &frames(source, |frame| [header, &frame[ETHERNET_HEADER..]].concat()))
}

/// `frame` with VLAN `tags`.
fn tagged(frame: &[u8], tags: &[u8]) -> Vec<u8> {
    let (addresses, rest) = frame.split_at(ETHERNET_ADDRESSES);
    [addresses, tags, rest].concat()
}

/// The IPv4 packets of `source` split into fragments of 24 bytes: the first one does not have all of the
/// TCP header. With `backwards`, the last one comes first.
fn fragments(source: &str, backwards: bool) -> Packets {
    const SIZE: usize = 24;
    let mut packets = Vec::new();
    for (time, frame) in frames(source, <[u8]>::to_vec) {
        assert_eq!(frame[ETHERNET_HEADER], 0x45, "IPv4 without options");
        let (headers, _) = frame.split_at(ETHERNET_HEADER.saturating_add(IPV4_HEADER));
        let total = usize::from(u16::from_be_bytes([frame[16], frame[17]]));
        let data = &frame[ETHERNET_HEADER..][IPV4_HEADER..total];
        let mut parts: Vec<Vec<u8>> = (0usize..)
            .step_by(SIZE)
            .zip(data.chunks(SIZE))
            .map(|(offset, chunk)| {
                let mut part = [headers, chunk].concat();
                let more = u16::from(offset.saturating_add(chunk.len()) < data.len()) << 13;
                let flags = u16::from_be_bytes([frame[20], frame[21]]) | more;
                let length = len(&part[ETHERNET_HEADER..]).to_be_bytes();
                part[16..18].copy_from_slice(&length[2..]);
                let offset = len(&data[..offset]) as u16 / 8;
                part[20..22].copy_from_slice(&(flags | offset).to_be_bytes());
                part
            })
            .collect();
        if backwards {
            parts.reverse();
        }
        packets.extend(parts.into_iter().map(|part| (time, part)));
    }
    packets
}

/// Captures with the same results as `source`, and what they are.
pub(crate) fn same_traffic(source: &str) -> Vec<(&'static str, Capture)> {
    let mut sll = [0u8; 16];
    sll[14] = 0x08;
    let mut sll2 = [0u8; 20];
    sll2[0] = 0x08;
    let raw = |frame: &[u8]| frame[ETHERNET_HEADER..].to_vec();
    let vlan = |tags: &'static [u8]| {
        pcap(DataLink::ETHERNET, &frames(source, |frame| tagged(frame, tags)))
    };
    let no_total_length = |frame: &[u8]| {
        let mut frame = frame.to_vec();
        if frame.len() > ETHERNET_MIN {
            frame[16..18].fill(0);
        }
        frame
    };
    vec![
        ("raw", with_header(source, DataLink::RAW, &[])),
        ("raw IPv4", with_header(source, DataLink::IPV4, &[])),
        ("null", with_header(source, DataLink::NULL, &[2, 0, 0, 0])),
        ("loop", with_header(source, DataLink::LOOP, &[0, 0, 0, 2])),
        ("cooked", with_header(source, DataLink::LINUX_SLL, &sll)),
        ("cooked v2", with_header(source, DataLink::LINUX_SLL2, &sll2)),
        ("VLAN", vlan(&[0x81, 0x00, 0x00, 0x05])),
        ("two VLAN tags", vlan(&[0x88, 0xA8, 0x00, 0x05, 0x81, 0x00, 0x00, 0x07])),
        ("no total length", pcap(DataLink::ETHERNET, &frames(source, no_total_length))),
        ("fragments", pcap(DataLink::ETHERNET, &fragments(source, false))),
        ("fragments backwards", pcap(DataLink::ETHERNET, &fragments(source, true))),
        ("pcapng", pcapng(&[(DataLink::ETHERNET, frames(source, <[u8]>::to_vec))])),
        (
            "pcapng with two link types",
            pcapng(&[
                (DataLink::ETHERNET, frames(source, <[u8]>::to_vec)),
                (DataLink::RAW, frames(source, raw)),
            ]),
        ),
    ]
}

/// The TCP segments of `source`, whose IPv4 packets have no options, over IPv6. With `extensions`,
/// 16 bytes of extension headers go before them.
pub(crate) fn over_ipv6(source: &str, extensions: bool) -> Capture {
    const TCP: u8 = 6;
    // Hop-by-hop options, then destination options. Each with 4 bytes of padding.
    const EXTENSIONS: [u8; 16] = [60, 0, 1, 4, 0, 0, 0, 0, TCP, 0, 1, 4, 0, 0, 0, 0];
    let convert = |frame: &[u8]| {
        let ipv4 = &frame[ETHERNET_HEADER..];
        assert_eq!(ipv4[0], 0x45, "IPv4 without options");
        let total = usize::from(u16::from_be_bytes([ipv4[2], ipv4[3]]));
        let (next, extensions): (u8, &[u8]) = if extensions {
            (0, &EXTENSIONS)
        } else {
            (TCP, &[])
        };
        let payload = [extensions, &ipv4[IPV4_HEADER..total]].concat();
        let length = u16::try_from(payload.len()).unwrap_or_else(|e| panic!("too large: {e}"));
        let mut header = vec![0u8; 40];
        header[0] = 0x60;
        header[4..6].copy_from_slice(&length.to_be_bytes());
        header[6] = next;
        header[7] = ipv4[8];
        header[20..24].copy_from_slice(&ipv4[12..16]);
        header[36..40].copy_from_slice(&ipv4[16..20]);
        [header, payload].concat()
    };
    pcap(DataLink::RAW, &frames(source, convert))
}
