//! Packets with a fixed reception time, so no test depends on the clock.

use huginn_net_tcp::uptime::ObservableUptime;
use huginn_net_tcp::uptime::calculator::check_ts_tcp_at;
use huginn_net_tcp::{Connection, ConnectionKey, TcpTimestamp};
use std::net::{IpAddr, Ipv4Addr};
use ttl_cache::TtlCache;

/// TSval and reception time in milliseconds.
pub(crate) type Packet = (u32, u64);

/// The packets of one connection.
pub(crate) struct Flow(TtlCache<ConnectionKey, TcpTimestamp>);

impl Flow {
    pub(crate) fn new() -> Self {
        Self(TtlCache::new(10))
    }

    /// The uptimes after a packet of the client, as `(client, server)`.
    pub(crate) fn client(
        &mut self,
        packet: Packet,
    ) -> (Option<ObservableUptime>, Option<ObservableUptime>) {
        self.receive(connection(1, 2), true, packet)
    }

    /// The uptimes after a packet of the server, as `(client, server)`.
    pub(crate) fn server(
        &mut self,
        packet: Packet,
    ) -> (Option<ObservableUptime>, Option<ObservableUptime>) {
        self.receive(connection(2, 1), false, packet)
    }

    fn receive(
        &mut self,
        connection: Connection,
        from_client: bool,
        (ts_val, at_ms): Packet,
    ) -> (Option<ObservableUptime>, Option<ObservableUptime>) {
        check_ts_tcp_at(&mut self.0, &connection, from_client, TcpTimestamp::new(ts_val, at_ms))
    }
}

fn connection(from: u8, to: u8) -> Connection {
    let ip = |host| IpAddr::V4(Ipv4Addr::new(10, 0, 0, host));
    let port = |host| if host == 1 { 50000 } else { 80 };
    Connection { src_ip: ip(from), src_port: port(from), dst_ip: ip(to), dst_port: port(to) }
}

/// The uptime reported for a client that sends these two packets.
pub(crate) fn uptime_between(first: Packet, second: Packet) -> Option<ObservableUptime> {
    let mut flow = Flow::new();
    let (client, server) = flow.client(first);
    assert!(client.is_none() && server.is_none(), "one packet gives no uptime");
    let (client, server) = flow.client(second);
    assert!(server.is_none(), "a client packet gives no server uptime");
    client
}
