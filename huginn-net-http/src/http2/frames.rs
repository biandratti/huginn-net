use super::parser::Http2ParseError;
use crate::shared::malformed::Malformed;

/// What a client sends first (RFC 9113, 3.4).
pub const HTTP2_CONNECTION_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// Frame type (RFC 9113 section 6). Types without a variant, such as ALTSVC or ORIGIN, are
/// `Unknown` and are ignored, as section 4.1 requires.
#[derive(Debug, Clone, PartialEq)]
pub enum Http2FrameType {
    /// DATA (0).
    Data,
    /// HEADERS (1).
    Headers,
    /// PRIORITY (2).
    Priority,
    /// RST_STREAM (3).
    RstStream,
    /// SETTINGS (4).
    Settings,
    /// PUSH_PROMISE (5).
    PushPromise,
    /// PING (6).
    Ping,
    /// GOAWAY (7).
    GoAway,
    /// WINDOW_UPDATE (8).
    WindowUpdate,
    /// CONTINUATION (9).
    Continuation,
    /// Any other one.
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

/// A frame (RFC 9113, 4.1).
#[derive(Debug, Clone)]
pub struct Http2Frame {
    /// Its type.
    pub frame_type: Http2FrameType,
    /// Its stream. 0 is the connection.
    pub stream_id: u32,
    /// Its flags. Their meaning depends on the type.
    pub flags: u8,
    /// What follows its header, as sent.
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
    /// HEADERS, PUSH_PROMISE, CONTINUATION: last fragment of the header block.
    pub(crate) const END_HEADERS: u8 = 0x04;
    /// HEADERS, PUSH_PROMISE: the payload starts with a pad length and ends with that much padding.
    pub(crate) const PADDED: u8 = 0x08;
    /// HEADERS: 5 bytes of priority fields come before the header block.
    pub(crate) const PRIORITY: u8 = 0x20;
}

fn broken_block(reason: impl Into<String>) -> Http2ParseError {
    Http2ParseError::MalformedHeaderBlock(reason.into())
}

/// `payload` without its padding (RFC 9113, 6.2 and 6.6).
fn without_padding(flags: u8, payload: &[u8]) -> Result<&[u8], Http2ParseError> {
    if flags & flag::PADDED == 0 {
        return Ok(payload);
    }
    let Some((&pad_len, rest)) = payload.split_first() else {
        return Err(broken_block("PADDED flag set but payload is empty"));
    };
    let pad = usize::from(pad_len);
    let end = rest.len().checked_sub(pad).ok_or_else(|| {
        broken_block(format!("pad length {pad} exceeds remaining payload of {} bytes", rest.len()))
    })?;
    Ok(&rest[..end])
}

/// Header block fragment of a HEADERS payload, without padding and priority fields
/// (RFC 9113 section 6.2).
fn headers_fragment(flags: u8, payload: &[u8]) -> Result<&[u8], Http2ParseError> {
    let fragment = without_padding(flags, payload)?;
    if flags & flag::PRIORITY == 0 {
        return Ok(fragment);
    }
    fragment.get(5..).ok_or_else(|| {
        broken_block(format!("PRIORITY flag set but only {} bytes remain (need 5)", fragment.len()))
    })
}

/// Header block fragment of a PUSH_PROMISE payload, after the promised stream (RFC 9113, 6.6).
fn promise_fragment(flags: u8, payload: &[u8]) -> Result<&[u8], Http2ParseError> {
    without_padding(flags, payload)?
        .get(4..)
        .ok_or_else(|| broken_block("PUSH_PROMISE without a promised stream"))
}

/// A header block: the fragment of a HEADERS or PUSH_PROMISE frame joined with those of the
/// CONTINUATION frames after it (RFC 9113, 4.3).
pub(crate) struct HeaderBlock {
    pub(crate) stream_id: u32,
    /// In a PUSH_PROMISE: a request that the server makes up, not a message of its sender.
    pub(crate) is_promise: bool,
    pub(crate) fragment: Vec<u8>,
    /// How many frames follow it.
    pub(crate) frames_left: usize,
}

/// The header blocks of every stream in the order they were sent, which is the one HPACK needs. Ends
/// at a block that waits for END_HEADERS: it could decode as a shorter header list.
pub(crate) fn header_blocks(
    frames: &[Http2Frame],
) -> impl Iterator<Item = Result<HeaderBlock, Http2ParseError>> + '_ {
    let mut frames = frames.iter();
    std::iter::from_fn(move || {
        let start = frames.find(|f| {
            f.stream_id > 0
                && matches!(f.frame_type, Http2FrameType::Headers | Http2FrameType::PushPromise)
        })?;
        let is_promise = start.frame_type == Http2FrameType::PushPromise;
        let fragment = if is_promise {
            promise_fragment(start.flags, &start.payload)
        } else {
            headers_fragment(start.flags, &start.payload)
        };
        let mut fragment = match fragment {
            Ok(fragment) => fragment.to_vec(),
            Err(error) => return Some(Err(error)),
        };
        let mut last = start;
        while last.flags & flag::END_HEADERS == 0 {
            last = frames.next()?;
            if last.frame_type != Http2FrameType::Continuation || last.stream_id != start.stream_id
            {
                return Some(Err(broken_block(format!("{:?} frame inside it", last.frame_type))));
            }
            fragment.extend_from_slice(&last.payload);
        }
        Some(Ok(HeaderBlock {
            stream_id: start.stream_id,
            is_promise,
            fragment,
            frames_left: frames.len(),
        }))
    })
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

/// Whether the type of a frame allows a payload of `size` bytes. Only SETTINGS, WINDOW_UPDATE and
/// PRIORITY are checked (RFC 9113, 6.5, 6.9 and 6.3).
pub(crate) fn is_valid_size(frame_type: &Http2FrameType, size: usize) -> bool {
    match frame_type {
        Http2FrameType::Settings => size % 6 == 0,
        Http2FrameType::WindowUpdate => size == 4,
        Http2FrameType::Priority => size == 5,
        _ => true,
    }
}

/// The payloads of the frames of a wrong size, with their position in `frames`.
pub(crate) fn malformed_frames(frames: &[Http2Frame]) -> Vec<Malformed> {
    frames
        .iter()
        .enumerate()
        .filter(|(_, frame)| !is_valid_size(&frame.frame_type, frame.payload.len()))
        .map(|(position, frame)| Malformed { position, content: frame.payload.clone() })
        .collect()
}

/// A number of 31 bits, such as a stream id. The first bit of its 4 bytes is not part of it:
/// reserved, and ignored as RFC 9113, 4.1 asks, or the exclusive flag of a priority.
pub(crate) fn read_u31(bytes: [u8; 4]) -> u32 {
    u32::from_be_bytes(bytes) & 0x7FFF_FFFF
}

/// SETTINGS parameters as `(id, value)` pairs, in wire order (RFC 9113 section 6.5.1).
/// `None` if `payload` is not a whole number of them.
pub(crate) fn settings_pairs(payload: &[u8]) -> Option<Vec<(u16, u32)>> {
    payload
        .chunks(6)
        .map(|pair| match *pair {
            [i0, i1, v0, v1, v2, v3] => {
                Some((u16::from_be_bytes([i0, i1]), u32::from_be_bytes([v0, v1, v2, v3])))
            }
            _ => None,
        })
        .collect()
}
