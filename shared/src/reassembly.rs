//! Reassembles the start of one TCP direction, enough to parse an HTTP head or a TLS
//! ClientHello.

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

/// The first bytes of one TCP direction, buffered until a reader parses or rejects them or a
/// byte limit is exceeded. The reader runs only when the head grows.
pub struct StreamHead {
    /// Sequence number of the first byte: SYN + 1, or the first segment fed if no SYN was seen.
    start: Option<u32>,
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
            head: Vec::new(),
            pending: Vec::new(),
            pending_bytes: 0,
            done: false,
        }
    }

    /// Creates an empty head for the direction whose SYN carried `syn_sequence`.
    #[must_use]
    pub const fn from_syn(syn_sequence: u32) -> Self {
        let mut head = Self::new();
        head.start = Some(syn_sequence.wrapping_add(1));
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

    /// Adds the segment at `sequence` and runs `read` if the head grew. Returns the parsed value
    /// once.
    ///
    /// Done once `read` parses or rejects, or more than `limit` bytes are held. Segments starting
    /// before the start or `limit` bytes past it are ignored. Without a SYN, the first segment fed
    /// sets the start.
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
            self.hold(offset, payload);
            if self.head.len().saturating_add(self.pending_bytes) > limit {
                self.close();
            }
            return None;
        }
        if !self.append(offset, payload) {
            return None;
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
