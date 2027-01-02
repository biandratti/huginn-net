//! The fragments of one packet.

use super::fragment::{Fragment, Header, OFFSET_UNIT, Version};
use pnet::packet::ipv4::{self, Ipv4Flags, MutableIpv4Packet};
use pnet::packet::ipv6::{Ipv6Packet, MutableIpv6Packet};
use std::collections::BTreeMap;
use std::fmt;

/// About what a fragment takes, apart from its data.
const PART_SIZE: usize = 64;

/// What came of a packet. Its fragments never overlap.
#[derive(Debug, Default)]
pub(super) struct Parts {
    /// From the first fragment.
    header: Option<OwnedHeader>,
    /// By offset.
    data: BTreeMap<usize, Box<[u8]>>,
    /// Bytes in `data`.
    received: usize,
    /// Size of the data of the whole packet, known with the last fragment.
    total: Option<usize>,
}

#[derive(Debug)]
struct OwnedHeader {
    bytes: Box<[u8]>,
    version: Version,
}

/// What a fragment did.
pub(super) enum Progress {
    /// Others are missing. It takes `added` bytes more.
    Waiting { added: usize },
    /// The joined packet.
    Complete(Vec<u8>),
}

/// Why a packet cannot be joined.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum NotJoined {
    /// The capture does not have all the bytes of a fragment.
    CutOff,
    /// A fragment that cannot have that length: it is empty, or is not the last one and its length is
    /// not a multiple of 8.
    WrongLength,
    /// Two fragments have the same part, or one goes after the last.
    Overlap,
    /// Above the 65,535 bytes of an IP packet.
    TooLarge,
    /// Not all of them came.
    Missing,
    /// Too many packets waiting.
    NoRoom,
}

impl fmt::Display for NotJoined {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::CutOff => "one is cut off",
            Self::WrongLength => "one has a wrong length",
            Self::Overlap => "they overlap",
            Self::TooLarge => "the packet is too large",
            Self::Missing => "some are missing",
            Self::NoRoom => "too many are waiting",
        })
    }
}

impl Parts {
    /// Adds a fragment. A copy of one that came before changes nothing.
    ///
    /// After an error the packet must be given up: no fragment of it can be trusted (RFC 8200, 4.5, and
    /// the same in IPv4).
    pub(super) fn add(&mut self, fragment: &Fragment<'_>) -> Result<Progress, NotJoined> {
        let Fragment { offset, is_last, .. } = *fragment;
        let data = fragment.data.ok_or(NotJoined::CutOff)?;
        if data.is_empty() || (!is_last && data.len() % OFFSET_UNIT != 0) {
            return Err(NotJoined::WrongLength);
        }
        let end = offset
            .checked_add(data.len())
            .filter(|&end| end <= usize::from(u16::MAX))
            .ok_or(NotJoined::TooLarge)?;
        if self.data.get(&offset).is_some_and(|known| **known == *data)
            && is_last == (self.total == Some(end))
        {
            return Ok(Progress::Waiting { added: 0 });
        }
        self.check_place(offset, end, is_last)?;

        let mut added = data.len().saturating_add(PART_SIZE);
        if offset == 0 {
            let Header { bytes, version } = fragment.header;
            added = added.saturating_add(bytes.len());
            self.header = Some(OwnedHeader { bytes: bytes.into(), version });
        }
        if is_last {
            self.total = Some(end);
        }
        self.received = self.received.saturating_add(data.len());
        self.data.insert(offset, data.into());
        match &self.header {
            // They do not overlap, so as many bytes as the total are all of them.
            Some(header) if self.total == Some(self.received) => {
                self.join(header).map(Progress::Complete)
            }
            Some(_) | None => Ok(Progress::Waiting { added }),
        }
    }

    /// Checks that nothing else is between `start` and `end`, and that the last fragment is the last.
    fn check_place(&self, start: usize, end: usize, is_last: bool) -> Result<(), NotJoined> {
        // They do not overlap, so of those that start before `end`, the last one ends the last.
        let taken = self.data.range(..end).next_back();
        let is_taken = taken.is_some_and(|(at, data)| at.saturating_add(data.len()) > start);
        let is_after_the_last = match self.total {
            Some(total) => is_last || end > total,
            None => is_last && self.data.range(end..).next().is_some(),
        };
        if is_taken || is_after_the_last {
            return Err(NotJoined::Overlap);
        }
        Ok(())
    }

    /// The packet, as if it had not been split: with the header of the first fragment (RFC 791, 3.2;
    /// RFC 8200, 4.5).
    fn join(&self, header: &OwnedHeader) -> Result<Vec<u8>, NotJoined> {
        let size = header.bytes.len().saturating_add(self.received);
        let mut packet = Vec::with_capacity(size);
        packet.extend_from_slice(&header.bytes);
        for data in self.data.values() {
            packet.extend_from_slice(data);
        }
        match header.version {
            Version::V4 => {
                let total = u16::try_from(size).map_err(|_| NotJoined::TooLarge)?;
                let mut ip = MutableIpv4Packet::new(&mut packet).ok_or(NotJoined::WrongLength)?;
                ip.set_total_length(total);
                ip.set_flags(ip.get_flags() & !Ipv4Flags::MoreFragments);
                ip.set_fragment_offset(0);
                ip.set_checksum(ipv4::checksum(&ip.to_immutable()));
            }
            Version::V6 { next_header_at, next_header } => {
                let length = size.saturating_sub(Ipv6Packet::minimum_packet_size());
                let length = u16::try_from(length).map_err(|_| NotJoined::TooLarge)?;
                *packet
                    .get_mut(next_header_at)
                    .ok_or(NotJoined::WrongLength)? = next_header.0;
                let mut ip = MutableIpv6Packet::new(&mut packet).ok_or(NotJoined::WrongLength)?;
                ip.set_payload_length(length);
            }
        }
        Ok(packet)
    }
}
