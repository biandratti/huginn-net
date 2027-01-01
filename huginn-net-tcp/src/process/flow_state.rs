//! The connections being followed, with the rules of p0f (`flow_dispatch` in `process.c`).
//!
//! Two differences on purpose. A SYN+ACK whose SYN was not seen is still reported, once: a capture
//! may only have one direction. And a connection is followed whatever it carries, while p0f stops
//! when its data is read as HTTP or is not HTTP.

#[cfg(feature = "uptime")]
use crate::output::HostRole;
use crate::shared::connections::Connections;
use crate::shared::stats::FlowCounts;
#[cfg(feature = "uptime")]
use crate::tcp::syn_options::parse_timestamp;
use crate::tcp::{TcpOptions, parse_options_raw};
#[cfg(feature = "uptime")]
use crate::uptime::{Clock, ObservableUptime, TcpTimestamp};
use pnet::packet::tcp::TcpFlags;
use std::net::IpAddr;
use std::time::{Duration, SystemTime};

/// How long a connection is followed since it started (`CONN_MAX_AGE`).
const CONNECTION_MAX_AGE: Duration = Duration::from_secs(30);

const SYN: u8 = TcpFlags::SYN;
const SYN_ACK: u8 = TcpFlags::SYN | TcpFlags::ACK;
const ACK: u8 = TcpFlags::ACK;

type Endpoint = (IpAddr, u16);

/// The two ends of a connection, in the same order for the packets of both.
#[derive(Clone, PartialEq, Eq, Hash)]
struct FlowKey(Endpoint, Endpoint);

impl FlowKey {
    fn new(a: Endpoint, b: Endpoint) -> Self {
        if a <= b { Self(a, b) } else { Self(b, a) }
    }
}

/// What a packet tells about its connection.
pub(super) struct Segment<'a> {
    pub(super) sender: Endpoint,
    pub(super) receiver: Endpoint,
    /// The SYN, ACK, FIN and RST flags.
    pub(super) tcp_type: u8,
    pub(super) sequence: u32,
    /// Bytes of data on the wire.
    pub(super) payload_len: u32,
    /// The TCP options, not parsed: most packets need none, or only the timestamp.
    pub(super) raw_options: &'a [u8],
    pub(super) received: SystemTime,
}

/// What there is to report of a packet.
pub(super) enum Event {
    /// The SYN of a new connection.
    Syn(TcpOptions),
    /// The first SYN+ACK of a connection, with the MSS of the client if its SYN had one.
    SynAck {
        options: TcpOptions,
        peer_mss: Option<u16>,
    },
    /// The uptime of the host that sent the packet.
    #[cfg(feature = "uptime")]
    Uptime(HostRole, ObservableUptime),
    /// Nothing new: a copy, or a packet that no rule uses.
    Nothing,
}

/// One end of a connection.
#[derive(Default)]
struct Side {
    /// The sequence number of its next packet. `None` until its SYN or SYN+ACK is seen.
    next_sequence: Option<u32>,
    #[cfg(feature = "uptime")]
    clock: Clock,
}

impl Side {
    /// After its SYN or SYN+ACK, that takes one sequence number.
    fn new(handshake: &Segment<'_>, options: &TcpOptions) -> Self {
        #[cfg(not(feature = "uptime"))]
        let _ = options;
        Self {
            next_sequence: Some(handshake.sequence.wrapping_add(1)),
            #[cfg(feature = "uptime")]
            clock: Clock::new(handshake.at(options.timestamp)),
        }
    }
}

struct Flow {
    client: Endpoint,
    started: SystemTime,
    syn_mss: Option<u16>,
    /// The SYN+ACK was seen.
    acked: bool,
    client_side: Side,
    server_side: Side,
}

impl Flow {
    fn is_old(&self, now: SystemTime) -> bool {
        // A clock set back does not end a connection.
        now.duration_since(self.started)
            .is_ok_and(|age| age > CONNECTION_MAX_AGE)
    }

    /// Whether nothing more will be reported of it.
    #[cfg(feature = "uptime")]
    fn is_done(&self) -> bool {
        self.acked
            && !self.client_side.clock.is_measuring()
            && !self.server_side.clock.is_measuring()
    }

    /// Whether nothing more will be reported of it.
    #[cfg(not(feature = "uptime"))]
    fn is_done(&self) -> bool {
        // After the SYN, only the SYN+ACK is reported.
        self.acked || cfg!(not(any(feature = "syn-ack", feature = "mtu")))
    }

    fn sender(&mut self, segment: &Segment<'_>) -> &mut Side {
        if self.client == segment.sender {
            &mut self.client_side
        } else {
            &mut self.server_side
        }
    }
}

/// The uptime of the sender, the first time it can be measured.
#[cfg(feature = "uptime")]
fn measure(flow: &mut Flow, segment: &Segment<'_>) -> Event {
    let role = if flow.client == segment.sender {
        HostRole::Client
    } else {
        HostRole::Server
    };
    let clock = &mut flow.sender(segment).clock;
    if !clock.is_measuring() {
        return Event::Nothing;
    }
    segment
        .at(parse_timestamp(segment.raw_options))
        .and_then(|timestamp| clock.measure(timestamp))
        .map_or(Event::Nothing, |uptime| Event::Uptime(role, uptime))
}

#[cfg(not(feature = "uptime"))]
fn measure(_flow: &mut Flow, _segment: &Segment<'_>) -> Event {
    Event::Nothing
}

#[cfg(feature = "uptime")]
impl Segment<'_> {
    /// Its timestamp, with when it was captured.
    fn at(&self, timestamp: Option<u32>) -> Option<TcpTimestamp> {
        timestamp.map(|ts_val| TcpTimestamp { ts_val, received: self.received })
    }
}

pub(crate) struct FlowTable {
    flows: Connections<FlowKey, Flow>,
    counts: FlowCounts,
}

impl FlowTable {
    pub(super) fn new(max_connections: usize) -> Self {
        Self {
            flows: Connections::new(max_connections, CONNECTION_MAX_AGE),
            counts: FlowCounts::default(),
        }
    }

    /// What was counted since the last call.
    pub(super) fn take_counts(&mut self) -> FlowCounts {
        std::mem::take(&mut self.counts)
    }

    fn insert(&mut self, key: FlowKey, flow: Flow) {
        let now = flow.started;
        let evicted = self.flows.insert(key, flow, drop);
        if evicted.is_some_and(|flow| !flow.is_done() && !flow.is_old(now)) {
            self.counts.evicted = self.counts.evicted.saturating_add(1);
        }
    }

    /// Follows one packet of a connection.
    pub(super) fn follow(&mut self, segment: &Segment<'_>) -> Event {
        let key = FlowKey::new(segment.sender, segment.receiver);
        let flow = self
            .flows
            .get_mut(&key)
            .filter(|flow| !flow.is_old(segment.received));

        match (segment.tcp_type, flow) {
            (SYN, Some(flow))
                if flow.client == segment.sender
                    && flow.client_side.next_sequence == Some(segment.sequence.wrapping_add(1)) =>
            {
                // The same SYN sent again.
                self.counts.repeated = self.counts.repeated.saturating_add(1);
                Event::Nothing
            }
            (SYN, _) => {
                let options = parse_options_raw(segment.raw_options);
                let flow = Flow {
                    client: segment.sender,
                    started: segment.received,
                    syn_mss: options.mss.filter(|&mss| mss != 0),
                    acked: false,
                    client_side: Side::new(segment, &options),
                    server_side: Side::default(),
                };
                self.insert(key, flow);
                Event::Syn(options)
            }
            (SYN_ACK, Some(flow)) => {
                if flow.client == segment.sender {
                    return Event::Nothing;
                }
                if flow.acked {
                    self.counts.repeated = self.counts.repeated.saturating_add(1);
                    return Event::Nothing;
                }
                flow.acked = true;
                let options = parse_options_raw(segment.raw_options);
                flow.server_side = Side::new(segment, &options);
                Event::SynAck { options, peer_mss: flow.syn_mss }
            }
            (SYN_ACK, None) => {
                // Kept only to report its copies once: without the SYN there is no uptime.
                let flow = Flow {
                    client: segment.receiver,
                    started: segment.received,
                    syn_mss: None,
                    acked: true,
                    client_side: Side::default(),
                    server_side: Side::default(),
                };
                self.insert(key, flow);
                Event::SynAck { options: parse_options_raw(segment.raw_options), peer_mss: None }
            }
            (_, None) => Event::Nothing,
            (ACK, Some(flow)) => {
                if !flow.acked {
                    // The SYN+ACK is missing: the handshake cannot be trusted.
                    self.flows.remove(&key);
                    return Event::Nothing;
                }
                let side = flow.sender(segment);
                if side.next_sequence != Some(segment.sequence) {
                    // Sent again, out of order, or after a packet that was lost.
                    return Event::Nothing;
                }
                side.next_sequence = Some(segment.sequence.wrapping_add(segment.payload_len));
                measure(flow, segment)
            }
            (_, Some(flow)) => {
                // FIN or RST: the last packet that counts.
                let event = measure(flow, segment);
                self.flows.remove(&key);
                event
            }
        }
    }
}
