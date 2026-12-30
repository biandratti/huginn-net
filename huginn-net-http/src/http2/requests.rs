//! Every request of a connection.

use super::frames::{Http2Frame, Http2FrameType, header_blocks, settings_pairs};
use super::parser::{Http2FrameHeader, Http2Message, Http2ParseError, Http2Parser, Http2Request};
use crate::shared::malformed::Malformed;
use crate::shared::parsed::Parsed;
use loona_hpack::Decoder;

/// Largest HPACK table of a connection. The number is our choice, to bound its memory: a client uses
/// 4096 bytes unless its server allows more (`SETTINGS_HEADER_TABLE_SIZE`, RFC 9113, 6.5.2).
const MAX_HPACK_TABLE_BYTES: usize = 64 * 1024;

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
    /// The broken SETTINGS since the last request.
    malformed: Vec<Malformed>,
}

impl Http2Requests {
    pub(crate) fn new() -> Self {
        let mut decoder = Decoder::new();
        decoder.set_max_allowed_table_size(MAX_HPACK_TABLE_BYTES);
        Self { decoder, open: Vec::new(), last_stream: 0, frames: 0, malformed: Vec::new() }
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
        open.chain(self.malformed.iter().map(malformed)).sum()
    }

    /// Reads the frame at the start of `data`. Returns its size, and the request if it ends one. Only
    /// SETTINGS and the frames with headers are needed whole.
    pub(crate) fn read(
        &mut self,
        parser: &Http2Parser,
        data: &[u8],
    ) -> Result<Parsed<(usize, Option<Http2Request>)>, Http2ParseError> {
        let Some(header) = Http2FrameHeader::read(data) else {
            return Ok(Parsed::Incomplete);
        };
        // The server may allow larger ones, which are for data.
        if header.frame_type != Http2FrameType::Data {
            parser.check_size(&header)?;
        }
        let starts_block = header.stream_id > 0
            && matches!(header.frame_type, Http2FrameType::Headers | Http2FrameType::PushPromise);
        let is_settings = header.frame_type == Http2FrameType::Settings;
        if self.open.is_empty() && !starts_block && !is_settings {
            self.frames = self.frames.saturating_add(1);
            return Ok(Parsed::Complete((header.total_size(), None)));
        }
        let Some((frame, _)) = header.with_payload(data) else {
            return Ok(Parsed::Incomplete);
        };
        let size = frame.total_size();
        let position = self.frames;
        self.frames = self.frames.saturating_add(1);
        if self.open.is_empty() && is_settings {
            if settings_pairs(&frame.payload).is_none() {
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
        let block = block.map_err(|_| Http2ParseError::HpackDecodingFailed)?;
        let frames = std::mem::take(&mut self.open);
        let fields = parser.decode_block(&mut self.decoder, &block.fragment)?;
        // The rest are trailers.
        if block.is_promise || block.stream_id <= self.last_stream {
            return Ok(Parsed::Complete((size, None)));
        }
        self.last_stream = block.stream_id;
        let message = Http2Message::new(block.stream_id, fields);
        let request = Http2Parser::request(message, &frames)?;
        let malformed = std::mem::take(&mut self.malformed);
        Ok(Parsed::Complete((size, Some(Http2Request { malformed, ..request }))))
    }
}
