pub const HTTP2_CONNECTION_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// Frame type (RFC 9113 section 6). Types without a variant, such as ALTSVC or ORIGIN, are
/// `Unknown` and are ignored, as section 4.1 requires.
#[derive(Debug, Clone, PartialEq)]
pub enum Http2FrameType {
    Data,
    Headers,
    Priority,
    RstStream,
    Settings,
    PushPromise,
    Ping,
    GoAway,
    WindowUpdate,
    Continuation,
    Unknown(u8),
}

impl From<u8> for Http2FrameType {
    fn from(frame_type: u8) -> Self {
        match frame_type {
            0x0 => Http2FrameType::Data,
            0x1 => Http2FrameType::Headers,
            0x2 => Http2FrameType::Priority,
            0x3 => Http2FrameType::RstStream,
            0x4 => Http2FrameType::Settings,
            0x5 => Http2FrameType::PushPromise,
            0x6 => Http2FrameType::Ping,
            0x7 => Http2FrameType::GoAway,
            0x8 => Http2FrameType::WindowUpdate,
            0x9 => Http2FrameType::Continuation,
            other => Http2FrameType::Unknown(other),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Http2Frame {
    pub frame_type: Http2FrameType,
    pub stream_id: u32,
    pub flags: u8,
    pub payload: Vec<u8>,
}

impl Http2Frame {
    /// Creates a new HTTP/2 frame
    ///
    /// # Parameters
    /// - `frame_type_byte`: Raw frame type byte (0x0-0x9 for standard types)
    /// - `flags`: Frame flags byte
    /// - `stream_id`: Stream identifier
    /// - `payload`: Frame payload data
    ///
    /// # Example
    /// ```no_run
    /// use huginn_net_http::Http2Frame;
    ///
    /// // Create a SETTINGS frame (type 0x4)
    /// let frame = Http2Frame::new(0x4, 0x0, 0, vec![0x00, 0x03, 0x00, 0x00, 0x00, 0x64]);
    /// ```
    #[must_use]
    pub fn new(frame_type_byte: u8, flags: u8, stream_id: u32, payload: Vec<u8>) -> Self {
        Self { frame_type: Http2FrameType::from(frame_type_byte), stream_id, flags, payload }
    }

    /// Returns the total size of the frame in bytes (header + payload)
    ///
    /// HTTP/2 frames have a 9-byte header (3 bytes length + 1 byte type + 1 byte flags + 4 bytes stream ID)
    /// followed by the payload.
    ///
    /// # Returns
    /// The total size of the frame: 9 bytes (header) + payload length
    ///
    /// # Example
    /// ```no_run
    /// use huginn_net_http::Http2Frame;
    ///
    /// let frame = Http2Frame::new(0x4, 0x0, 0, vec![0x00, 0x03, 0x00, 0x00, 0x00, 0x64]);
    /// assert_eq!(frame.total_size(), 9 + 6); // 9 bytes header + 6 bytes payload
    /// ```
    #[must_use]
    pub fn total_size(&self) -> usize {
        9_usize.saturating_add(self.payload.len())
    }
}

/// Frame flags this crate reads (RFC 9113 section 6). A bit only has meaning together with the
/// frame type: 0x01 is ACK on SETTINGS and END_STREAM on HEADERS.
pub(crate) mod flag {
    /// SETTINGS: acknowledges the peer's settings and carries no parameters.
    #[cfg(feature = "akamai")]
    pub(crate) const ACK: u8 = 0x01;
    /// HEADERS, CONTINUATION: last fragment of the header block.
    pub(crate) const END_HEADERS: u8 = 0x04;
    /// HEADERS: the payload starts with a pad length and ends with that much padding.
    pub(crate) const PADDED: u8 = 0x08;
    /// HEADERS: 5 bytes of priority fields come before the header block.
    pub(crate) const PRIORITY: u8 = 0x20;
}

/// Header block fragment of a HEADERS payload, without padding and priority fields
/// (RFC 9113 section 6.2).
pub(crate) fn headers_fragment(flags: u8, payload: &[u8]) -> Result<&[u8], String> {
    let mut fragment = payload;
    if flags & flag::PADDED != 0 {
        let Some((&pad_len, rest)) = fragment.split_first() else {
            return Err("PADDED flag set but payload is empty".into());
        };
        let pad = usize::from(pad_len);
        let end = rest.len().checked_sub(pad).ok_or_else(|| {
            format!("pad length {pad} exceeds remaining payload of {} bytes", rest.len())
        })?;
        fragment = &rest[..end];
    }
    if flags & flag::PRIORITY != 0 {
        fragment = fragment.get(5..).ok_or_else(|| {
            format!("PRIORITY flag set but only {} bytes remain (need 5)", fragment.len())
        })?;
    }
    Ok(fragment)
}

/// Header blocks of a stream, in arrival order: each HEADERS fragment joined with the
/// CONTINUATION fragments that follow it up to END_HEADERS (RFC 9113 section 4.3).
///
/// `None` while the last block is still waiting for END_HEADERS: an open block can end on a
/// header boundary and decode as a shorter header list.
pub(crate) fn header_blocks(
    frames: &[Http2Frame],
    stream_id: u32,
) -> Result<Option<Vec<Vec<u8>>>, String> {
    let mut blocks: Vec<Vec<u8>> = Vec::new();
    let mut open = false;
    for frame in frames.iter().filter(|f| f.stream_id == stream_id) {
        match frame.frame_type {
            Http2FrameType::Headers => {
                blocks.push(headers_fragment(frame.flags, &frame.payload)?.to_vec());
            }
            Http2FrameType::Continuation if open => {
                if let Some(block) = blocks.last_mut() {
                    block.extend_from_slice(&frame.payload);
                }
            }
            _ => continue,
        }
        open = frame.flags & flag::END_HEADERS == 0;
    }
    Ok((!open).then_some(blocks))
}

/// Number of frames up to the end of the first request header block: the first HEADERS frame of
/// a stream other than 0 and its CONTINUATION frames, through END_HEADERS.
///
/// `None` while no request has arrived or its header block is still open.
#[cfg(feature = "akamai")]
pub(crate) fn first_request_end(frames: &[Http2Frame]) -> Option<usize> {
    let start = frames
        .iter()
        .position(|f| f.frame_type == Http2FrameType::Headers && f.stream_id > 0)?;
    let stream_id = frames.get(start)?.stream_id;
    let last = frames.iter().enumerate().skip(start).find(|(_, f)| {
        f.stream_id == stream_id
            && matches!(f.frame_type, Http2FrameType::Headers | Http2FrameType::Continuation)
            && f.flags & flag::END_HEADERS != 0
    })?;
    last.0.checked_add(1)
}

/// SETTINGS parameters as `(id, value)` pairs, in wire order (RFC 9113 section 6.5.1).
pub(crate) fn settings_pairs(payload: &[u8]) -> impl Iterator<Item = (u16, u32)> + '_ {
    payload.chunks_exact(6).filter_map(|pair| {
        let id = u16::from_be_bytes(pair.get(..2)?.try_into().ok()?);
        let value = u32::from_be_bytes(pair.get(2..)?.try_into().ok()?);
        Some((id, value))
    })
}
