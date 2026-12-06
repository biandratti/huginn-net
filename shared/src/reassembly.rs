//! Reassembly of the first bytes of one direction of a TCP connection, enough to read a protocol
//! head (an HTTP request or response head, a TLS ClientHello) from segments that may arrive out of
//! order, retransmitted or overlapping.

/// What a reader makes of the bytes reassembled so far, always the start of the direction.
#[derive(Debug, PartialEq, Eq)]
pub enum Head<T> {
    /// Not enough bytes yet.
    Incomplete,
    /// The head is complete.
    Parsed(T),
    /// The bytes cannot start the expected head: the direction is given up.
    Rejected,
}

/// A segment that arrived before the bytes in front of it.
struct Pending {
    /// Offset of its first byte from the start of the direction.
    position: u32,
    data: Vec<u8>,
}

/// The first bytes of one direction of a TCP connection, reassembled until a reader parses or
/// rejects them, or until more than a limit of bytes is held.
///
/// Each byte is copied once: in-order bytes are appended to the reassembled head, a segment past
/// a gap waits until the gap is filled. Bytes already held (retransmissions, overlaps) are
/// skipped, and the reader runs only when the head grows.
pub struct StreamHead {
    /// Sequence number of the first byte of the direction: its SYN's sequence number plus one, or
    /// the sequence number of the first segment fed when no SYN was seen.
    start: Option<u32>,
    /// Contiguous bytes from the start.
    head: Vec<u8>,
    /// Segments past a gap, ordered by position, one per position.
    pending: Vec<Pending>,
    /// Bytes held in `pending`.
    pending_bytes: usize,
    /// Parsed, rejected or over the limit: later segments are ignored.
    done: bool,
}

impl StreamHead {
    /// An empty direction whose start is not known yet.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            start: None,
            head: Vec::new(),
            pending: Vec::new(),
            pending_bytes: 0,
            done: false,
        }
    }

    /// Records the direction's SYN (or SYN+ACK) sequence number, if nothing was fed yet. Positions
    /// are offsets from it, which keeps the order right across a sequence-number wrap and places
    /// segments that arrive before the first one.
    pub fn begin(&mut self, syn_sequence: u32) {
        if self.head.is_empty() && self.pending.is_empty() {
            self.start = Some(syn_sequence.wrapping_add(1));
        }
    }

    /// Whether the direction was parsed or given up.
    #[must_use]
    pub const fn is_done(&self) -> bool {
        self.done
    }

    /// Adds the segment at `sequence` and, when the head grew, runs `read` on it.
    ///
    /// Returns the parsed value once. The direction is done once `read` parses or rejects the
    /// head, or once more than `limit` bytes are held without a parse. A segment starting at or
    /// past `limit` bytes from the start (or before the start) is ignored. Without a SYN, the first
    /// segment fed is taken as the start.
    pub fn feed<T>(
        &mut self,
        sequence: u32,
        payload: &[u8],
        limit: usize,
        read: impl FnOnce(&[u8]) -> Head<T>,
    ) -> Option<T> {
        if self.done || payload.is_empty() {
            return None;
        }
        let start = *self.start.get_or_insert(sequence);
        let position = sequence.wrapping_sub(start);
        let Ok(offset) = usize::try_from(position) else {
            return None;
        };
        if offset >= limit {
            return None;
        }

        if offset > self.head.len() {
            self.hold(position, payload);
            if self.head.len().saturating_add(self.pending_bytes) > limit {
                self.close();
            }
            return None;
        }
        if !self.append(offset, payload) {
            return None;
        }
        while let Some(next) = self.pending.first() {
            let Ok(next_offset) = usize::try_from(next.position) else {
                break;
            };
            if next_offset > self.head.len() {
                break;
            }
            let next = self.pending.remove(0);
            self.pending_bytes = self.pending_bytes.saturating_sub(next.data.len());
            self.append(next_offset, &next.data);
        }

        match read(&self.head) {
            Head::Parsed(value) => {
                self.close();
                Some(value)
            }
            Head::Rejected => {
                self.close();
                None
            }
            Head::Incomplete => {
                if self.head.len().saturating_add(self.pending_bytes) > limit {
                    self.close();
                }
                None
            }
        }
    }

    /// Appends the part of `data` (at `offset`, not past the head's end) beyond the head's end.
    /// Returns whether the head grew.
    fn append(&mut self, offset: usize, data: &[u8]) -> bool {
        let held = self.head.len().saturating_sub(offset);
        match data.get(held..) {
            Some(new) if !new.is_empty() => {
                self.head.extend_from_slice(new);
                true
            }
            _ => false,
        }
    }

    /// Keeps a segment past a gap, unless one is already held at its position.
    fn hold(&mut self, position: u32, data: &[u8]) {
        let at = self.pending.partition_point(|p| p.position < position);
        if self.pending.get(at).is_some_and(|p| p.position == position) {
            return;
        }
        self.pending
            .insert(at, Pending { position, data: data.to_vec() });
        self.pending_bytes = self.pending_bytes.saturating_add(data.len());
    }

    /// Marks the direction done and frees its buffers.
    pub fn close(&mut self) {
        self.done = true;
        self.head = Vec::new();
        self.pending = Vec::new();
        self.pending_bytes = 0;
    }
}

impl Default for StreamHead {
    fn default() -> Self {
        Self::new()
    }
}
