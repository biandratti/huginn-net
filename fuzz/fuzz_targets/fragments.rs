//! IP fragments in any order, against a slow reassembly that is easy to check.
#![no_main]

use huginn_net_tcp::shared::fragments::Fragments;
use huginn_net_tcp::shared::link::{Frame, LinkType};
use libfuzzer_sys::fuzz_target;
use std::collections::BTreeMap;
use std::time::SystemTime;

const TCP: u8 = 6;
const FRAGMENT: u8 = 44;
/// The limit of the bytes that wait.
const MAX_SIZE: usize = 4 * 1024 * 1024;

/// A packet, as the slow way sees it: each byte of its data, and where the last fragment ends.
#[derive(Default)]
struct Slow {
    bytes: BTreeMap<usize, u8>,
    parts: Vec<(usize, bool, Vec<u8>)>,
    end: Option<usize>,
    is_broken: bool,
}

impl Slow {
    /// The data, once complete.
    fn add(&mut self, offset: usize, is_last: bool, data: &[u8]) -> Option<Vec<u8>> {
        let part = (offset, is_last, data.to_vec());
        if self.is_broken || self.parts.contains(&part) {
            return None;
        }
        let end = offset.saturating_add(data.len());
        let is_taken = (offset..end).any(|at| self.bytes.contains_key(&at));
        let ends = [self.end, is_last.then_some(end)];
        self.bytes.extend((offset..).zip(data.iter().copied()));
        let past_the_end = ends.iter().flatten().any(|&last| {
            self.bytes
                .last_key_value()
                .is_some_and(|(&at, _)| at >= last)
        });
        if is_taken
            || past_the_end
            || ends.iter().all(Option::is_some)
            || data.is_empty()
            || (!is_last && data.len() % 8 != 0)
        {
            self.is_broken = true;
            return None;
        }
        self.parts.push(part);
        self.end = ends.into_iter().flatten().next();
        (self.end == Some(self.bytes.len())).then(|| self.bytes.values().copied().collect())
    }
}

/// The packet, and the one without fragments, whose data goes at the end.
fn packet(is_ipv6: bool, id: u8, offset: u16, is_last: bool, data: &[u8]) -> Vec<u8> {
    let size = data.len() as u16;
    let (mut packet, length) = if is_ipv6 {
        let [high, low] = (offset << 3 | u16::from(!is_last)).to_be_bytes();
        let mut packet = vec![0; 40];
        packet[0] = 0x60;
        packet[6] = FRAGMENT;
        packet.extend([TCP, 0, high, low, 0, 0, 0, id]);
        (packet, 4..6)
    } else {
        let [high, low] = (offset | (u16::from(!is_last) << 13)).to_be_bytes();
        let mut packet = vec![0x45, 0, 0, 0, 0, id, high, low, 64, TCP];
        packet.resize(20, 0);
        (packet, 2..4)
    };
    let header = if is_ipv6 { 8 } else { 20 };
    packet[length].copy_from_slice(&(size.saturating_add(header)).to_be_bytes());
    packet.extend(data);
    packet
}

fuzz_target!(|input: &[u8]| {
    let mut fragments = Fragments::default();
    let mut slow: BTreeMap<(bool, u8), Slow> = BTreeMap::new();
    let mut broken = 0u64;
    let mut rest = input;
    // Two bytes for each fragment: packet, last, offset and size. Then its data.
    while let Some((&[first, second], after)) = rest.split_first_chunk() {
        let (is_ipv6, id, is_last) = (first & 1 != 0, first >> 1 & 1, first >> 2 & 1 != 0);
        let offset = u16::from(first >> 3);
        let (data, after) = after.split_at(usize::from(second >> 2).min(after.len()));
        rest = after;
        if offset == 0 && is_last {
            continue;
        }
        let expected = slow.entry((is_ipv6, id)).or_default();
        let was_broken = expected.is_broken;
        let whole = expected.add(usize::from(offset) * 8, is_last, data);
        broken = broken.saturating_add(u64::from(expected.is_broken && !was_broken));
        if whole.is_some() {
            slow.remove(&(is_ipv6, id));
        }
        let data = packet(is_ipv6, id, offset, is_last, data).into();
        let received = SystemTime::UNIX_EPOCH;
        let joined = fragments.join(Frame { link: LinkType::RawIp, received, data });
        let header = if is_ipv6 { 40 } else { 20 };
        let joined = joined.map(|joined| joined.data[header..].to_vec());
        assert_eq!(joined, whole);
    }
    assert_eq!(fragments.take_not_joined(), broken);

    // Anything, as frames of 64 bytes.
    for link in [LinkType::RawIp, LinkType::Ethernet, LinkType::LinuxSll] {
        for data in input.chunks(64) {
            fragments.join(Frame { link, received: SystemTime::UNIX_EPOCH, data: data.into() });
        }
    }
    assert!(fragments.size() <= MAX_SIZE);
    fragments.finish();
    assert_eq!(fragments.size(), 0);
});
