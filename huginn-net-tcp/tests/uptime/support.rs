//! Packets with a fixed reception time, so no test depends on the clock.

use huginn_net_tcp::uptime::ObservableUptime;
use huginn_net_tcp::{Connection, TcpTimestamp, TimestampTracker, UptimeRole};
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, SystemTime};

/// TSval and reception time in milliseconds.
pub(crate) type Packet = (u32, u64);

pub(crate) fn time(ms: u64) -> SystemTime {
    SystemTime::UNIX_EPOCH
        .checked_add(Duration::from_millis(ms))
        .unwrap_or_else(|| panic!("time out of range"))
}

fn timestamp((ts_val, at_ms): Packet) -> TcpTimestamp {
    TcpTimestamp { ts_val, received: time(at_ms) }
}

/// The packets of one connection.
pub(crate) struct Flow(TimestampTracker);

impl Flow {
    pub(crate) fn new() -> Self {
        Self(TimestampTracker::new(10))
    }

    pub(crate) fn syn(&mut self, packet: Packet) {
        self.0.syn(connection(1, 2), timestamp(packet));
    }

    pub(crate) fn syn_ack(&mut self, packet: Packet) {
        self.0.syn_ack(connection(2, 1), timestamp(packet));
    }

    /// The uptime after a packet of the client.
    pub(crate) fn client(&mut self, packet: Packet) -> Option<ObservableUptime> {
        self.receive(connection(1, 2), UptimeRole::Client, packet)
    }

    /// The uptime after a packet of the server.
    pub(crate) fn server(&mut self, packet: Packet) -> Option<ObservableUptime> {
        self.receive(connection(2, 1), UptimeRole::Server, packet)
    }

    fn receive(
        &mut self,
        sender: Connection,
        expected: UptimeRole,
        packet: Packet,
    ) -> Option<ObservableUptime> {
        let (role, uptime) = self.0.uptime(&sender, timestamp(packet))?;
        assert_eq!(role, expected);
        Some(uptime)
    }
}

fn connection(from: u8, to: u8) -> Connection {
    let ip = |host| IpAddr::V4(Ipv4Addr::new(10, 0, 0, host));
    let port = |host| if host == 1 { 50000 } else { 80 };
    Connection { src_ip: ip(from), src_port: port(from), dst_ip: ip(to), dst_port: port(to) }
}

/// The uptime reported for a client that sends a SYN and another packet.
pub(crate) fn uptime_between(syn: Packet, second: Packet) -> Option<ObservableUptime> {
    let mut flow = Flow::new();
    flow.syn(syn);
    flow.client(second)
}
