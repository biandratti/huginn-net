//! The packets of a connection.

use huginn_net_http::HuginnNetHttpError;
use huginn_net_http::http_process::{
    HttpFlows, HttpProcessors, ObservableHttpPackage, process_http_ipv4,
};
use pnet::packet::ip::IpNextHeaderProtocols;
use pnet::packet::ipv4::{Ipv4Packet, MutableIpv4Packet};
use pnet::packet::tcp::{MutableTcpPacket, TcpFlags};
use std::net::Ipv4Addr;

const CLIENT: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
const SERVER: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
const CLIENT_PORT: u16 = 50000;
const SERVER_PORT: u16 = 80;

pub(crate) const REQUEST: &[u8] =
    b"GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: curl/8.0\r\nAccept: */*\r\n\r\n";
pub(crate) const RESPONSE: &[u8] =
    b"HTTP/1.1 200 OK\r\nServer: nginx\r\nContent-Type: text/html\r\nContent-Length: 0\r\n\r\n";

#[derive(Clone, Copy)]
pub(crate) enum Dir {
    ToServer,
    ToClient,
}

/// An IPv4 + TCP packet (no link layer).
pub(crate) fn packet(dir: Dir, seq: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
    let (src, dst, sport, dport) = match dir {
        Dir::ToServer => (CLIENT, SERVER, CLIENT_PORT, SERVER_PORT),
        Dir::ToClient => (SERVER, CLIENT, SERVER_PORT, CLIENT_PORT),
    };
    let total = 40usize.saturating_add(payload.len());
    let mut buffer = vec![0u8; total];
    {
        let mut ip = MutableIpv4Packet::new(&mut buffer)
            .unwrap_or_else(|| panic!("buffer too small for IPv4"));
        ip.set_version(4);
        ip.set_header_length(5);
        ip.set_total_length(u16::try_from(total).unwrap_or_else(|e| panic!("too long: {e}")));
        ip.set_ttl(64);
        ip.set_next_level_protocol(IpNextHeaderProtocols::Tcp);
        ip.set_source(src);
        ip.set_destination(dst);
    }
    {
        let mut tcp = MutableTcpPacket::new(&mut buffer[20..])
            .unwrap_or_else(|| panic!("buffer too small for TCP"));
        tcp.set_source(sport);
        tcp.set_destination(dport);
        tcp.set_sequence(seq);
        tcp.set_data_offset(5);
        tcp.set_flags(flags);
        tcp.set_window(65535);
        tcp.set_payload(payload);
    }
    buffer
}

pub(crate) struct Flows {
    pub(crate) connections: HttpFlows,
    pub(crate) processors: HttpProcessors,
}

impl Flows {
    pub(crate) fn new() -> Self {
        Self { connections: HttpFlows::new(100), processors: HttpProcessors::new() }
    }

    pub(crate) fn feed(
        &mut self,
        dir: Dir,
        seq: u32,
        flags: u8,
        payload: &[u8],
    ) -> ObservableHttpPackage {
        self.feed_packet(&packet(dir, seq, flags, payload))
    }

    pub(crate) fn feed_packet(&mut self, bytes: &[u8]) -> ObservableHttpPackage {
        let read = self
            .try_packet(bytes)
            .unwrap_or_else(|e| panic!("processing failed: {e}"));
        if let Some(error) = &read.error {
            panic!("broken HTTP: {error}");
        }
        read
    }

    pub(crate) fn try_packet(
        &mut self,
        bytes: &[u8],
    ) -> Result<ObservableHttpPackage, HuginnNetHttpError> {
        let ip = Ipv4Packet::new(bytes).unwrap_or_else(|| panic!("invalid IPv4 packet"));
        process_http_ipv4(&ip, &mut self.connections, &self.processors)
    }

    /// Sends `data` in segments of `size` bytes. Returns how many heads were read and how many errors.
    pub(crate) fn send(&mut self, dir: Dir, data: &[u8], size: usize) -> (usize, usize) {
        let mut seq = match dir {
            Dir::ToServer => 1001u32,
            Dir::ToClient => 5001,
        };
        let (mut heads, mut errors) = (0usize, 0usize);
        for segment in data.chunks(size) {
            let read = self
                .try_packet(&packet(dir, seq, PSH_ACK, segment))
                .unwrap_or_else(|e| panic!("processing failed: {e}"));
            if !read.http_requests.is_empty() || read.http_response.is_some() {
                heads = heads.saturating_add(1);
            }
            if read.error.is_some() {
                errors = errors.saturating_add(1);
            }
            seq = seq.wrapping_add(u32::try_from(segment.len()).unwrap_or(0));
        }
        (heads, errors)
    }

    pub(crate) fn tracked(&mut self) -> usize {
        self.connections.tracked()
    }

    pub(crate) fn handshake(&mut self) {
        self.feed(Dir::ToServer, 1000, TcpFlags::SYN, &[]);
        self.feed(Dir::ToClient, 5000, TcpFlags::SYN | TcpFlags::ACK, &[]);
    }
}

pub(crate) const PSH_ACK: u8 = TcpFlags::PSH | TcpFlags::ACK;
