//! Every request of a connection.

use super::frames::{Http2Frame, Http2FrameType, header_blocks};
use super::parser::{Http2FrameHeader, Http2Message, Http2ParseError, Http2Parser, ReadRequest};
use crate::shared::parse::{Malformed, Parsed};
use loona_hpack::Decoder;

/// Largest HPACK table of a connection. The number is our choice, to bound its memory: a client uses
/// 4096 bytes unless its server allows more (`SETTINGS_HEADER_TABLE_SIZE`, RFC 9113, 6.5.2).
const MAX_HPACK_TABLE_BYTES: usize = 64 * 1024;

/// The size of a frame, and the request that it ends.
type ReadFrame = (usize, Option<Result<ReadRequest, Http2ParseError>>);

/// Reads the requests that follow the connection preface, on any stream.
///
/// All of them share one HPACK table, so every header block is decoded, in the order they were sent.
pub(crate) struct Http2Requests {
    decoder: Decoder<'static>,
    /// Frames of a header block that has not ended.
    open: Vec<Http2Frame>,
    /// Stream of the last request. A new one has a higher number (RFC 9113, 5.1.1).
    last_stream: u32,
    /// Frames read.
    frames: usize,
    /// The broken frames since the last request.
    malformed: Vec<Malformed>,
    /// The frames before the first request that are in the Akamai fingerprint.
    #[cfg(feature = "akamai")]
    opening: Vec<Http2Frame>,
}

impl Http2Requests {
    pub(crate) fn new() -> Self {
        let mut decoder = Decoder::new();
        decoder.set_max_allowed_table_size(MAX_HPACK_TABLE_BYTES);
        Self {
            decoder,
            open: Vec::new(),
            last_stream: 0,
            frames: 0,
            malformed: Vec::new(),
            #[cfg(feature = "akamai")]
            opening: Vec::new(),
        }
    }

    /// Bytes held for the next request.
    pub(crate) fn held(&self) -> usize {
        let malformed = |malformed: &Malformed| {
            malformed
                .content
                .len()
                .saturating_add(size_of::<Malformed>())
        };
        let open = self.open.iter().map(Http2Frame::total_size);
        let held = open.chain(self.malformed.iter().map(malformed));
        #[cfg(feature = "akamai")]
        let held = held.chain(self.opening.iter().map(|frame| {
            // They are small and can be many.
            frame.payload.len().saturating_add(size_of::<Http2Frame>())
        }));
        held.sum()
    }

    /// Whether the headers of a new request have started to arrive. `data` has the next frame.
    pub(crate) fn has_started_request(&self, data: &[u8]) -> bool {
        let is_new = |frame_type: &Http2FrameType, stream_id| {
            *frame_type == Http2FrameType::Headers && stream_id > self.last_stream
        };
        match self.open.first() {
            Some(frame) => is_new(&frame.frame_type, frame.stream_id),
            None => Http2FrameHeader::read(data)
                .is_some_and(|header| is_new(&header.frame_type, header.stream_id)),
        }
    }

    /// Whether a frame outside a header block is in the Akamai fingerprint.
    #[cfg(feature = "akamai")]
    fn is_opening(&self, frame_type: &Http2FrameType) -> bool {
        self.last_stream == 0
            && matches!(
                frame_type,
                Http2FrameType::Settings | Http2FrameType::WindowUpdate | Http2FrameType::Priority
            )
    }

    /// Reads the frame at the start of `data`. Returns its size, and the request with its frames if
    /// it ends one, or why that request is not valid. Only the frames with headers, the broken ones
    /// and those of the Akamai fingerprint are needed whole.
    ///
    /// # Errors
    /// If the ones after it cannot be read.
    pub(super) fn read(
        &mut self,
        parser: &Http2Parser,
        data: &[u8],
    ) -> Result<Parsed<ReadFrame>, Http2ParseError> {
        let Some(header) = Http2FrameHeader::read(data) else {
            return Ok(Parsed::Incomplete);
        };
        // The server may allow larger ones, which are for data.
        if header.frame_type != Http2FrameType::Data {
            parser.check_size(&header)?;
        }
        let starts_block = header.stream_id > 0
            && matches!(header.frame_type, Http2FrameType::Headers | Http2FrameType::PushPromise);
        let is_header = starts_block || !self.open.is_empty();
        let is_broken = !header.has_valid_size();
        #[cfg(feature = "akamai")]
        let is_opening = self.is_opening(&header.frame_type);
        #[cfg(not(feature = "akamai"))]
        let is_opening = false;
        if !is_header && !is_broken && !is_opening {
            self.frames = self.frames.saturating_add(1);
            return Ok(Parsed::Complete((header.total_size(), None)));
        }
        let Some((frame, _)) = header.with_payload(data) else {
            return Ok(Parsed::Incomplete);
        };
        let size = frame.total_size();
        let position = self.frames;
        self.frames = self.frames.saturating_add(1);
        if !is_header {
            #[cfg(feature = "akamai")]
            if is_opening {
                self.opening.push(frame.clone());
            }
            if is_broken {
                self.malformed
                    .push(Malformed { position, content: frame.payload });
            }
            return Ok(Parsed::Complete((size, None)));
        }
        self.open.push(frame);
        // `None` while the block waits for END_HEADERS.
        let Some(block) = header_blocks(&self.open).next() else {
            return Ok(Parsed::Complete((size, None)));
        };
        let block = block?;
        let frames = std::mem::take(&mut self.open);
        let fields = parser.decode_block(&mut self.decoder, &block.fragment)?;
        // The rest are trailers.
        if block.is_promise || block.stream_id <= self.last_stream {
            return Ok(Parsed::Complete((size, None)));
        }
        self.last_stream = block.stream_id;
        #[cfg(feature = "akamai")]
        let frames = [std::mem::take(&mut self.opening), frames].concat();
        let message = Http2Message::new(block.stream_id, fields);
        let malformed = std::mem::take(&mut self.malformed);
        let read = ReadRequest::new(message, frames).map(|mut read| {
            read.request.malformed = malformed;
            read
        });
        Ok(Parsed::Complete((size, Some(read))))
    }
}
