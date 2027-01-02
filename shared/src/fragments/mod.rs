//! Joins the IP packets that were split on their way.
//!
//! For one thread that reads every packet, before the worker of the packet is chosen: only the first
//! fragment has the ports.

mod fragment;
mod parts;

use crate::shared::link::Frame;
use fragment::{Fragment, Key};
use linked_hash_map::LinkedHashMap;
use parts::{NotJoined, Parts, Progress};
use std::time::{Duration, SystemTime};
use tracing::debug;

/// How long a packet waits for its fragments, from the first one that came. As Linux with IPv4; the
/// RFCs say 15 seconds (RFC 791, 3.2) and 60 (RFC 8200, 4.5).
const MAX_AGE: Duration = Duration::from_secs(30);

/// Bytes that can wait, as in Linux (`ipfrag_high_thresh`). The oldest packet goes first.
const MAX_SIZE: usize = 4 * 1024 * 1024;

/// About what a packet that waits takes, apart from its fragments.
const PACKET_SIZE: usize = 256;

/// The packets with fragments missing.
#[derive(Debug, Default)]
pub struct Fragments {
    /// The oldest first.
    packets: LinkedHashMap<Key, Packet>,
    /// Bytes of all of them.
    size: usize,
    /// Packets given up since the last [`Self::take_not_joined`].
    not_joined: u64,
}

#[derive(Debug)]
struct Packet {
    since: SystemTime,
    size: usize,
    state: State,
}

#[derive(Debug)]
enum State {
    Waiting(Parts),
    /// Given up. Kept so that the rest of its fragments do not start another packet.
    Broken,
}

impl Packet {
    /// Not if the clock went back.
    fn is_expired(&self, now: SystemTime) -> bool {
        matches!(now.duration_since(self.since), Ok(age) if age > MAX_AGE)
    }
}

impl Fragments {
    /// The packet that `frame` is, or the one that it completes, which starts at its IP header. `None`
    /// if it is a fragment of a packet that is not complete.
    ///
    /// What is not a fragment of a TCP packet comes back as it is.
    #[inline]
    pub fn join(&mut self, frame: Frame) -> Option<Frame> {
        match Fragment::of(&frame) {
            None => Some(frame),
            Some(fragment) => self.add(&fragment, frame.received),
        }
    }

    fn add(&mut self, fragment: &Fragment<'_>, received: SystemTime) -> Option<Frame> {
        self.expire(received, fragment.key);
        let packets = &mut self.packets;
        let packet = packets.entry(fragment.key).or_insert_with(|| {
            self.size = self.size.saturating_add(PACKET_SIZE);
            Packet { since: received, size: PACKET_SIZE, state: State::Waiting(Parts::default()) }
        });
        let State::Waiting(parts) = &mut packet.state else {
            return None;
        };
        match parts.add(fragment) {
            Ok(Progress::Complete(data)) => {
                if let Some(packet) = self.packets.remove(&fragment.key) {
                    self.size = self.size.saturating_sub(packet.size);
                }
                Some(Frame::joined(received, data))
            }
            Ok(Progress::Waiting { added }) => {
                packet.size = packet.size.saturating_add(added);
                self.size = self.size.saturating_add(added);
                while self.size > MAX_SIZE {
                    let Some((_, oldest)) = self.packets.pop_front() else {
                        break;
                    };
                    self.forget(&oldest, NotJoined::NoRoom);
                }
                None
            }
            Err(reason) => {
                let parts_size = packet.size.saturating_sub(PACKET_SIZE);
                self.size = self.size.saturating_sub(parts_size);
                packet.size = PACKET_SIZE;
                packet.state = State::Broken;
                self.give_up(reason);
                None
            }
        }
    }

    /// Removes the packets that are too old. The one of `key` too if the clock went back and it is not
    /// among the oldest.
    fn expire(&mut self, now: SystemTime, key: Key) {
        while self
            .packets
            .front()
            .is_some_and(|(_, packet)| packet.is_expired(now))
        {
            if let Some((_, packet)) = self.packets.pop_front() {
                self.forget(&packet, NotJoined::Missing);
            }
        }
        if self
            .packets
            .get(&key)
            .is_some_and(|packet| packet.is_expired(now))
        {
            if let Some(packet) = self.packets.remove(&key) {
                self.forget(&packet, NotJoined::Missing);
            }
        }
    }

    /// After removing `packet`.
    fn forget(&mut self, packet: &Packet, reason: NotJoined) {
        self.size = self.size.saturating_sub(packet.size);
        if matches!(packet.state, State::Waiting(_)) {
            self.give_up(reason);
        }
    }

    fn give_up(&mut self, reason: NotJoined) {
        self.not_joined = self.not_joined.saturating_add(1);
        debug!("IP fragments not joined: {reason}");
    }

    /// Gives up every packet: there are no more fragments.
    pub fn finish(&mut self) {
        while let Some((_, packet)) = self.packets.pop_front() {
            self.forget(&packet, NotJoined::Missing);
        }
    }

    /// How many packets could not be joined since the last call.
    #[inline]
    pub fn take_not_joined(&mut self) -> u64 {
        std::mem::take(&mut self.not_joined)
    }

    /// Bytes that wait, about.
    #[doc(hidden)]
    pub fn size(&self) -> usize {
        self.size
    }
}
