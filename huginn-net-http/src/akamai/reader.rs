use super::ParsedAkamai;
use super::extractor::{check_next_frame, extract_akamai_fingerprint};
use crate::error::HuginnNetHttpError;
use crate::http2::frames::{HTTP2_CONNECTION_PREFACE, Http2Frame};
use crate::http2::parser::Http2Parser;
use crate::shared::parsed::Parsed;

/// Akamai fingerprint reader with incremental parsing support
///
/// Takes the client bytes of an HTTP/2 connection as they arrive, from its start, and gives the
/// Akamai fingerprint once the first request has arrived: the fingerprint ends with the
/// pseudo-header order, which is in the first request HEADERS frame. The connection preface is
/// skipped when present.
///
/// # Example
/// ```no_run
/// use huginn_net_http::HuginnNetHttpError;
/// use huginn_net_http::akamai_reader::AkamaiReader;
///
/// fn main() -> Result<(), HuginnNetHttpError> {
///     let mut reader = AkamaiReader::new();
///
///     // Add data as it arrives: preface, SETTINGS, ..., the first HEADERS
///     reader.add_bytes(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")?;
///     reader.add_bytes(b"\x00\x00\x06\x04\x00\x00\x00\x00\x00")?;
///
///     // Ready once the first request header block has arrived
///     if let Some(parsed) = reader.parsed() {
///         println!("Akamai: {}", parsed.akamai);
///     }
///     Ok(())
/// }
/// ```
pub struct AkamaiReader {
    parser: Http2Parser,
    /// The start of the connection is still to be read. Only there can the preface be.
    at_start: bool,
    /// Bytes received and not yet parsed: the start of a frame, or of the preface. Its end can come in
    /// another read. Empty, without memory, once the reading ends, and so is `frames`.
    pending: Vec<u8>,
    /// Most bytes to read while it waits for the first request.
    max_captured_bytes: usize,
    /// Bytes taken since the start of the connection, at most `max_captured_bytes`.
    received: usize,
    /// Frames parsed so far: the fingerprint needs all of them, not only the last batch.
    frames: Vec<Http2Frame>,
    /// What was read. `None` until the first request is complete, and after an error.
    parsed: Option<ParsedAkamai>,
    /// The fingerprint was returned or an error ended the capture: later bytes are ignored.
    finished: bool,
}

impl AkamaiReader {
    /// Default for the bytes of the connection to read while it waits for the first request. A client that has not sent its first request by then gets [`NoRequestHeaders`].
    ///
    /// Real clients send it within the first few kilobytes; the limit leaves room for a request
    /// with very large cookies. The number is our choice: HTTP has no limit for a header section
    /// (RFC 9110, 5.4). It is four times the longest frame a client may send by default, 2^14 bytes
    /// (RFC 9113, 4.2).
    ///
    /// [`NoRequestHeaders`]: HuginnNetHttpError::NoRequestHeaders
    pub const DEFAULT_MAX_CAPTURED_BYTES: usize = 64 * 1024;

    /// Create an Akamai fingerprint reader that reads at most [`Self::DEFAULT_MAX_CAPTURED_BYTES`]
    ///
    /// # Returns
    /// A new `AkamaiReader` instance ready to process HTTP/2 data
    #[must_use]
    pub fn new() -> Self {
        Self::with_max_captured_bytes(Self::DEFAULT_MAX_CAPTURED_BYTES)
    }

    /// Create an Akamai fingerprint reader that reads at most `max_captured_bytes` of the
    /// connection while it waits for the first request
    ///
    /// The limit bounds the memory one connection can hold. [`Self::reset`] keeps it.
    #[must_use]
    pub fn with_max_captured_bytes(max_captured_bytes: usize) -> Self {
        Self {
            parser: Http2Parser::new(),
            at_start: true,
            pending: Vec::new(),
            max_captured_bytes,
            received: 0,
            frames: Vec::new(),
            parsed: None,
            finished: false,
        }
    }

    /// Add bytes and attempt to extract the fingerprint
    ///
    /// Frames are kept across calls, so SETTINGS, WINDOW_UPDATE, PRIORITY and HEADERS can arrive
    /// in separate reads, split at any byte.
    ///
    /// # Parameters
    /// - `data`: New bytes of the connection, in order
    ///
    /// # Returns
    /// - `Ok(Parsed::Complete(ParsedAkamai))` from the call that completes the first request
    ///   header block (HEADERS and its CONTINUATION frames). Later calls give the same
    /// - `Ok(Parsed::Incomplete)` if more data is needed
    /// - `Err(NoSettingsFrame)` if the first request arrived with no SETTINGS frame before it
    /// - `Err(MalformedFrame)` if a SETTINGS, WINDOW_UPDATE or PRIORITY frame that the fingerprint uses
    ///   has an invalid size, or a frame is too large
    /// - `Err(MalformedPseudoHeaders)` if the HEADERS frame is present but its payload is
    ///   corrupt, or the request has no pseudo-header
    /// - `Err(NoRequestHeaders)` if the first request did not arrive within the limit of
    ///   captured bytes
    ///
    /// After an error every call is an error, until [`Self::reset`].
    ///
    /// # Example
    /// ```no_run
    /// use huginn_net_http::Parsed;
    /// use huginn_net_http::akamai_reader::AkamaiReader;
    ///
    /// # fn read() -> Vec<u8> { Vec::new() }
    /// let mut reader = AkamaiReader::new();
    /// loop {
    ///     match reader.add_bytes(&read()) {
    ///         Ok(Parsed::Complete(parsed)) => {
    ///             println!("Got fingerprint: {}", parsed.akamai);
    ///             break;
    ///         }
    ///         Ok(Parsed::Incomplete) => continue, // need more data
    ///         Err(e) => {
    ///             eprintln!("Error: {e}");
    ///             break;
    ///         }
    ///     }
    /// }
    /// ```
    pub fn add_bytes(&mut self, data: &[u8]) -> Result<Parsed<ParsedAkamai>, HuginnNetHttpError> {
        if self.finished {
            return self.parsed.clone().map(Parsed::Complete).ok_or_else(|| {
                HuginnNetHttpError::Parse("the reader failed before: reset it".to_string())
            });
        }

        // Only the bytes that still fit under the limit are taken.
        let room = self.max_captured_bytes.saturating_sub(self.received);
        let (data, _over_the_limit) = data.split_at(data.len().min(room));
        self.received = self.received.saturating_add(data.len());
        self.pending.extend_from_slice(data);

        // A preface that is cut off has to wait for its end.
        let is_cut_off = self.pending.len() < HTTP2_CONNECTION_PREFACE.len()
            && HTTP2_CONNECTION_PREFACE.starts_with(&self.pending);
        if !(self.at_start && is_cut_off) {
            let (frames, rest) = if self.at_start {
                self.parser.split_frames(&self.pending)
            } else {
                self.parser.split_frames_only(&self.pending)
            };
            let consumed = self.pending.len().saturating_sub(rest.len());
            self.pending.drain(..consumed);
            self.at_start = false;
            self.frames.extend(frames);
        }

        let result = self.read();
        match &result {
            Ok(Parsed::Incomplete) => return result,
            Ok(Parsed::Complete(parsed)) => self.parsed = Some(parsed.clone()),
            Err(_) => {}
        }
        self.finish();
        result
    }

    /// The fingerprint of what has arrived.
    fn read(&self) -> Result<Parsed<ParsedAkamai>, HuginnNetHttpError> {
        let parsed = extract_akamai_fingerprint(&self.frames)?;
        if parsed == Parsed::Incomplete {
            check_next_frame(&self.parser, &self.pending)?;
            if self.received >= self.max_captured_bytes {
                return Err(HuginnNetHttpError::NoRequestHeaders);
            }
        }
        Ok(parsed)
    }

    /// Stops the capture and frees what it held.
    fn finish(&mut self) {
        self.finished = true;
        self.pending = Vec::new();
        self.frames = Vec::new();
    }

    /// What was read, if the fingerprint is complete
    #[must_use]
    pub fn parsed(&self) -> Option<&ParsedAkamai> {
        self.parsed.as_ref()
    }

    /// Whether the fingerprint has been read
    ///
    /// # Returns
    /// `true` if it has, `false` otherwise
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.parsed.is_some()
    }

    /// Reset the reader to process a new connection
    ///
    /// Clears the parsing state, allowing the reader to be reused with the same limit.
    pub fn reset(&mut self) {
        *self = Self::with_max_captured_bytes(self.max_captured_bytes);
    }
}

impl Default for AkamaiReader {
    fn default() -> Self {
        Self::new()
    }
}
