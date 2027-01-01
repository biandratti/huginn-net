//! [`StreamHead`]: in-order bytes from where the reading is, plus the segments held past a gap.

/// What has arrived of a direction, for its reader.
#[derive(Debug, Clone, Copy)]
pub struct Received<'a> {
    /// The bytes in order, from the start.
    pub data: &'a [u8],
    /// More bytes than the limit are held. Nothing else will be read, so a head that is not complete
    /// will never be.
    pub is_full: bool,
}

/// Result of reading the reassembled head.
#[derive(Debug, PartialEq, Eq)]
pub enum Head<T> {
    /// Not enough bytes yet.
    Incomplete,
    /// The head is complete.
    Parsed(T),
    /// Not the expected protocol; the direction is given up.
    Rejected,
}

/// Bytes held past a gap.
struct Pending {
    /// Offset from the start of the direction.
    offset: usize,
    data: Vec<u8>,
}

impl Pending {
    fn end(&self) -> usize {
        self.offset.saturating_add(self.data.len())
    }
}

/// The next bytes to read of one TCP direction.
///
/// [`Self::feed`] reads only its first bytes. To read more, [`Self::push`] each segment, and
/// [`Self::consume`] what was read of [`Self::head`].
pub struct StreamHead {
    /// Sequence number of the first byte: SYN + 1, or the first segment fed if no SYN was seen. Moves
    /// with what is consumed.
    start: Option<u32>,
    /// Consumed bytes still to come. Nothing is held meanwhile.
    skip: usize,
    /// Contiguous bytes from the start.
    head: Vec<u8>,
    /// Bytes past a gap, ordered by offset. Never overlapping or touching.
    pending: Vec<Pending>,
    /// Bytes held in `pending`.
    pending_bytes: usize,
    /// Parsed, rejected or over the limit.
    done: bool,
}

impl StreamHead {
    /// Creates an empty head with no known start.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            start: None,
            skip: 0,
            head: Vec::new(),
            pending: Vec::new(),
            pending_bytes: 0,
            done: false,
        }
    }

    /// Creates an empty head for the direction whose SYN carried `syn_sequence`.
    #[must_use]
    pub const fn from_syn(syn_sequence: u32) -> Self {
        Self::starting_at(syn_sequence.wrapping_add(1))
    }

    /// Creates an empty head whose first byte is at `sequence`.
    #[must_use]
    pub const fn starting_at(sequence: u32) -> Self {
        let mut head = Self::new();
        head.start = Some(sequence);
        head
    }

    /// Sets the start from the SYN (or SYN+ACK) sequence number, unless data was already fed.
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

    /// Adds the segment at `sequence` and runs `read` if the head grew, or if more than `limit` bytes are
    /// held. Returns the parsed value once.
    ///
    /// Done once `read` parses or rejects, or more than `limit` bytes are held. Segments starting
    /// before the start or more than `limit` bytes past it are ignored. Without a SYN, the first segment fed
    /// sets the start.
    pub fn feed<T>(
        &mut self,
        sequence: u32,
        payload: &[u8],
        limit: usize,
        read: impl FnOnce(Received<'_>) -> Head<T>,
    ) -> Option<T> {
        let grew = self.push(sequence, payload, limit);
        let is_full = self.held() > limit;
        if !grew && !is_full {
            return None;
        }
        let head = read(Received { data: &self.head, is_full });
        if is_full || !matches!(head, Head::Incomplete) {
            self.close();
        }
        match head {
            Head::Parsed(value) => Some(value),
            Head::Rejected | Head::Incomplete => None,
        }
    }

    /// Adds the segment at `sequence`. Returns whether the head grew.
    ///
    /// What comes before the start is ignored, and so is a segment more than `limit` bytes past it.
    /// Without a SYN, the first segment sets the start.
    pub fn push(&mut self, sequence: u32, payload: &[u8], limit: usize) -> bool {
        if self.done || payload.is_empty() {
            return false;
        }
        let start = *self.start.get_or_insert(sequence);
        let ahead = sequence.wrapping_sub(start);
        // Sequence numbers wrap: past half of them, it is behind (RFC 9293, 3.4).
        let (offset, repeated) = if ahead <= u32::MAX / 2 {
            (ahead, 0)
        } else {
            (0, start.wrapping_sub(sequence))
        };
        let (Ok(offset), Ok(repeated)) = (usize::try_from(offset), usize::try_from(repeated))
        else {
            return false;
        };
        let Some(payload) = payload.get(repeated..) else {
            return false;
        };
        let (offset, payload) = self.skip_consumed(offset, payload);
        if offset > limit {
            return false;
        }

        if offset > self.head.len() {
            self.hold(offset, payload);
            return false;
        }
        if !self.append(offset, payload) {
            return false;
        }
        while self
            .pending
            .first()
            .is_some_and(|next| next.offset <= self.head.len())
        {
            let next = self.pending.remove(0);
            self.pending_bytes = self.pending_bytes.saturating_sub(next.data.len());
            self.append(next.offset, &next.data);
        }
        true
    }

    /// Whether [`Self::push`] ignores a segment because it is more than `limit` bytes past the start.
    #[must_use]
    pub fn is_too_far(&self, sequence: u32, limit: usize) -> bool {
        self.start.is_some_and(|start| {
            let ahead = sequence.wrapping_sub(start);
            ahead <= u32::MAX / 2 && ahead as usize > self.skip.saturating_add(limit)
        })
    }

    /// Moves the start over the consumed bytes that this segment has, or that were sent before it.
    /// Returns the rest of the segment.
    fn skip_consumed<'d>(&mut self, offset: usize, payload: &'d [u8]) -> (usize, &'d [u8]) {
        let skipped = self.skip.min(offset.saturating_add(payload.len()));
        self.skip = self.skip.saturating_sub(skipped);
        self.advance(skipped);
        // `skipped` never goes past the end of the segment.
        let (_, rest) = payload.split_at(skipped.saturating_sub(offset));
        (offset.saturating_sub(skipped), rest)
    }

    /// Moves the start. Sequence numbers wrap, so the upper bits of `count` do not matter.
    fn advance(&mut self, count: usize) {
        self.start = self.start.map(|start| start.wrapping_add(count as u32));
    }

    /// Contiguous bytes from the start.
    #[must_use]
    pub fn head(&self) -> &[u8] {
        &self.head
    }

    /// Bytes held, also the ones past a gap.
    #[must_use]
    pub fn held(&self) -> usize {
        self.head.len().saturating_add(self.pending_bytes)
    }

    /// Drops the next `count` bytes, also the ones that have not arrived.
    pub fn consume(&mut self, count: usize) {
        let read = count.min(self.head.len());
        self.head.drain(..read);
        self.advance(read);
        self.skip = count.saturating_sub(read);

        self.pending_bytes = 0;
        // The offsets are from here, and a segment with consumed bytes moves the start.
        let Some(start) = self.start else {
            return;
        };
        for held in std::mem::take(&mut self.pending) {
            // Pushed again: it may have consumed bytes, or follow the head now.
            let offset = held.offset.saturating_sub(read);
            self.push(start.wrapping_add(offset as u32), &held.data, usize::MAX);
        }
    }

    /// Reads again from `sequence`, after [`Self::close`]. Returns whether it does: not if that comes
    /// before what was read.
    pub fn restart(&mut self, sequence: u32) -> bool {
        let is_ahead = self
            .start
            .is_none_or(|start| sequence.wrapping_sub(start) <= u32::MAX / 2);
        let restarts = self.done && is_ahead;
        if restarts {
            *self = Self::starting_at(sequence);
        }
        restarts
    }

    /// Appends the part of `data` (at `offset`, within the head) past the head's end. Returns
    /// whether the head grew.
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

    /// Keeps a segment past a gap, merged with the held bytes it overlaps or touches. Bytes
    /// already held win.
    fn hold(&mut self, offset: usize, data: &[u8]) {
        let end = offset.saturating_add(data.len());
        let first = self.pending.partition_point(|p| p.end() < offset);
        let last = self.pending.partition_point(|p| p.offset <= end);
        let Some(merged) = self.pending.get(first..last) else {
            return;
        };
        let start = merged.first().map_or(offset, |p| p.offset.min(offset));
        let stop = merged.last().map_or(end, |p| p.end().max(end));

        let mut bytes = vec![0; stop.saturating_sub(start)];
        for (at, held) in std::iter::once((offset, data))
            .chain(merged.iter().map(|p| (p.offset, p.data.as_slice())))
        {
            let from = at.saturating_sub(start);
            if let Some(target) = bytes.get_mut(from..from.saturating_add(held.len())) {
                target.copy_from_slice(held);
            }
        }

        let removed: usize = merged.iter().map(|p| p.data.len()).sum();
        self.pending_bytes = self
            .pending_bytes
            .saturating_sub(removed)
            .saturating_add(bytes.len());
        self.pending
            .splice(first..last, std::iter::once(Pending { offset: start, data: bytes }));
    }

    /// Marks the direction done and frees its buffers.
    pub fn close(&mut self) {
        self.done = true;
        self.skip = 0;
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
