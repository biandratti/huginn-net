//! Whole packets with a fixed capture time, so no test depends on the clock.

use huginn_net_tcp::shared::link::{Frame, LinkType};
use huginn_net_tcp::shared::pool::{Outcome, Processor};
use huginn_net_tcp::{HostRole, TcpPacketProcessor, UptimeOutput};
use std::time::{Duration, SystemTime};

const SYN: u8 = 0x02;
const SYN_ACK: u8 = 0x12;
const ACK: u8 = 0x10;
const CLIENT_SEQUENCE: u32 = 1000;
const SERVER_SEQUENCE: u32 = 5000;

/// TSval and capture time in milliseconds.
pub(crate) type Packet = (u32, u64);

/// The packets of one connection, from `10.0.0.1` to `10.0.0.2`.
pub(crate) struct Flow {
    processor: TcpPacketProcessor,
    /// Ports of the client and the server.
    ports: (u16, u16),
}

impl Flow {
    pub(crate) fn new() -> Self {
        Self::with_ports((50_000, 80))
    }

    pub(crate) fn with_ports(ports: (u16, u16)) -> Self {
        Self { processor: TcpPacketProcessor::new(10, None, None), ports }
    }

    pub(crate) fn syn(&mut self, packet: Packet) {
        assert!(
            self.send(HostRole::Client, SYN, CLIENT_SEQUENCE, packet)
                .is_none()
        );
    }

    pub(crate) fn syn_ack(&mut self, packet: Packet) {
        assert!(
            self.send(HostRole::Server, SYN_ACK, SERVER_SEQUENCE, packet)
                .is_none()
        );
    }

    /// The uptime after an ACK of the client.
    pub(crate) fn client(&mut self, packet: Packet) -> Option<UptimeOutput> {
        self.send(HostRole::Client, ACK, CLIENT_SEQUENCE + 1, packet)
    }

    /// The uptime after an ACK of the server.
    pub(crate) fn server(&mut self, packet: Packet) -> Option<UptimeOutput> {
        self.send(HostRole::Server, ACK, SERVER_SEQUENCE + 1, packet)
    }

    /// The uptime after a packet without data.
    fn send(
        &mut self,
        sender: HostRole,
        flags: u8,
        sequence: u32,
        (ts_val, at_ms): Packet,
    ) -> Option<UptimeOutput> {
        let client = ([10, 0, 0, 1], self.ports.0);
        let server = ([10, 0, 0, 2], self.ports.1);
        let (from, to) = match sender {
            HostRole::Client => (client, server),
            HostRole::Server => (server, client),
        };
        let mut packet = vec![0u8; 52];
        packet[0] = 0x45;
        packet[3] = 52; // total length
        packet[9] = 6; // TCP
        packet[12..16].copy_from_slice(&from.0);
        packet[16..20].copy_from_slice(&to.0);
        packet[20..22].copy_from_slice(&from.1.to_be_bytes());
        packet[22..24].copy_from_slice(&to.1.to_be_bytes());
        packet[24..28].copy_from_slice(&sequence.to_be_bytes());
        packet[32] = 8 << 4; // data offset
        packet[33] = flags;
        packet[40..44].copy_from_slice(&[1, 1, 8, 10]);
        packet[44..48].copy_from_slice(&ts_val.to_be_bytes());
        let mut frame = Frame::new(LinkType::RawIp, packet);
        frame.received = SystemTime::UNIX_EPOCH
            .checked_add(Duration::from_millis(at_ms))
            .unwrap_or_else(|| panic!("time out of range"));

        let result = match self.processor.process(&frame) {
            Ok(Outcome::Result(result)) => result,
            Ok(_) => return None,
            Err(e) => panic!("packet failed: {e}"),
        };
        let uptime = match (result.client_uptime, result.server_uptime) {
            (Some(uptime), None) => {
                assert_eq!(uptime.role, HostRole::Client);
                uptime
            }
            (None, Some(uptime)) => {
                assert_eq!(uptime.role, HostRole::Server);
                uptime
            }
            (None, None) => return None,
            (Some(_), Some(_)) => panic!("one packet, two uptimes"),
        };
        assert_eq!(uptime.role, sender);
        assert_eq!(uptime.source.port, from.1);
        Some(uptime)
    }
}

/// The uptime reported for a client that answers a SYN+ACK this time after its SYN.
pub(crate) fn uptime_between(syn: Packet, second: Packet) -> Option<UptimeOutput> {
    let mut flow = Flow::new();
    flow.syn(syn);
    flow.syn_ack((0, syn.1));
    flow.client(second)
}
