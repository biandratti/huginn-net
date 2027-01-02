//! Repeats a capture as many connections, each one of its own client.
//!
//! Every packet of a connection goes to the same worker. The same connection repeated would give all
//! the work to one of them, and the others would do nothing. The connections are mixed, as in a network.

use crate::protocol::packet_parser::{IpPacket, parse_packet};
use crate::protocol::shared::link::{Capture, Frame, Next, Source, TcpEndpoints};
use pnet::packet::Packet;
use std::error::Error;
use std::net::IpAddr;

/// Port of the first client. The next ones follow.
const FIRST_PORT: u16 = 10_000;

/// Connections that are open at the same time. A sender of the live bench has its own.
pub(crate) const OPEN: usize = 25;

/// The packets of many connections.
pub(crate) struct Connections {
    /// One packet of each of the `OPEN` connections in turn.
    pub(crate) packets: Vec<Frame>,
    pub(crate) packets_each: usize,
}

impl Connections {
    /// `pcap`, a capture of one connection, `repeat` times.
    pub(crate) fn of(pcap: &str, repeat: usize) -> Result<Self, Box<dyn Error>> {
        let mut capture = Capture::file(pcap)?;
        let mut connection = Vec::new();
        while let Next::Packet(frame) = capture.next_frame()? {
            connection.push(frame);
        }
        let packets_each = connection.len();
        let repeated = repeat_connections(&connection, repeat)?;
        let mut packets = Vec::with_capacity(repeated.len());
        for open in repeated.chunks(packets_each.saturating_mul(OPEN)) {
            for turn in 0..packets_each {
                packets.extend(open.iter().skip(turn).step_by(packets_each).cloned());
            }
        }
        Ok(Self { packets, packets_each })
    }
}

/// `packets`, a capture of one connection, `repeat` times. The client is who sends the first one.
fn repeat_connections(packets: &[Frame], repeat: usize) -> Result<Vec<Frame>, Box<dyn Error>> {
    let first = packets.first().ok_or("the capture is empty")?;
    let ends = TcpEndpoints::of(&first.data, first.link).ok_or("the first packet is not TCP")?;
    let client = (ends.src_ip, ends.src_port);

    let mut repeated = Vec::with_capacity(packets.len().saturating_mul(repeat));
    for number in 0..u16::try_from(repeat)? {
        for packet in packets {
            repeated.push(with_client(packet, client, number)?);
        }
    }
    Ok(repeated)
}

/// A copy of `packet` where `client` has other values in the last two bytes of its address, and
/// another port. The checksums are not calculated again: nothing here reads them.
fn with_client(
    packet: &Frame,
    client: (IpAddr, u16),
    number: u16,
) -> Result<Frame, Box<dyn Error>> {
    let ends = TcpEndpoints::of(&packet.data, packet.link).ok_or("a packet is not TCP")?;
    let sends = (ends.src_ip, ends.src_port) == client;
    if !sends && (ends.dst_ip, ends.dst_port) != client {
        return Err("the capture has more than one connection".into());
    }

    // Where the last two bytes of the address of the client are in the IP header.
    let parsed = parse_packet(&packet.data, packet.link);
    let (ip, address) = match &parsed {
        IpPacket::Ipv4(ip) => (ip.packet(), if sends { 14 } else { 18 }),
        IpPacket::Ipv6(ip) => (ip.packet(), if sends { 22 } else { 38 }),
        IpPacket::CutOff | IpPacket::None => return Err("a packet is not IP".into()),
    };
    let tcp = parsed.payload().ok_or("a packet has no TCP")?.data;
    let address = offset(&packet.data, ip)?.saturating_add(address);
    let port = offset(&packet.data, tcp)?.saturating_add(if sends { 0 } else { 2 });

    let mut copy = packet.clone();
    write(&mut copy.data, address, number)?;
    write(
        &mut copy.data,
        port,
        FIRST_PORT
            .checked_add(number)
            .ok_or("too many connections")?,
    )?;
    Ok(copy)
}

/// Where `part`, a slice of `frame`, starts.
fn offset(frame: &[u8], part: &[u8]) -> Result<usize, Box<dyn Error>> {
    let offset = (part.as_ptr() as usize).checked_sub(frame.as_ptr() as usize);
    Ok(offset.ok_or("not a part of the frame")?)
}

fn write(data: &mut [u8], at: usize, value: u16) -> Result<(), Box<dyn Error>> {
    let place = data
        .get_mut(at..at.saturating_add(2))
        .ok_or("a packet is cut off")?;
    place.copy_from_slice(&value.to_be_bytes());
    Ok(())
}

/// `12345` as `12,345`.
pub(crate) fn thousands(number: u64) -> String {
    let digits = number.to_string();
    let mut text = String::new();
    for (place, digit) in digits.chars().enumerate() {
        if place > 0 && digits.len().saturating_sub(place) % 3 == 0 {
            text.push(',');
        }
        text.push(digit);
    }
    text
}
