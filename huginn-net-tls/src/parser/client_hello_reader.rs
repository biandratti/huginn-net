use crate::error::HuginnNetTlsError;
use crate::fingerprint::ParsedTls;
use crate::process::tls::{MAX_CLIENT_HELLO, parse_tls_client_hello};
use crate::shared::parsed::Parsed;

/// TLS ClientHello reader with incremental parsing support
///
/// This struct manages reading and parsing TLS ClientHello messages incrementally,
/// handling cases where the ClientHello arrives in multiple TCP packets or TLS records.
///
/// # Example
/// ```no_run
/// use huginn_net_tls::{HuginnNetTlsError, Parsed, TlsClientHelloReader};
/// use std::io::Read;
/// use std::net::TcpListener;
///
/// fn main() -> Result<(), HuginnNetTlsError> {
///     let (mut connection, _) = TcpListener::bind("127.0.0.1:8443")?.accept()?;
///     let mut reader = TlsClientHelloReader::new();
///     let mut data = [0; 4096];
///     loop {
///         let size = connection.read(&mut data)?;
///         if size == 0 {
///             println!("The connection ended before the ClientHello");
///             return Ok(());
///         }
///         if let Parsed::Complete(parsed) = reader.add_bytes(&data[..size])? {
///             println!("{}", parsed.ja4);
///             return Ok(());
///         }
///     }
/// }
/// ```
pub struct TlsClientHelloReader {
    /// What has arrived of the ClientHello. It can come in several reads, and the parser needs all of it
    /// from the start each time. Empty, without memory, once the reading ends.
    buffer: Vec<u8>,
    /// What was read. `None` until the ClientHello is complete, and after an error.
    parsed: Option<ParsedTls>,
    /// The ClientHello was read, or an error ended the reading: later bytes are ignored.
    finished: bool,
}

impl TlsClientHelloReader {
    /// Create a new TLS ClientHello reader
    ///
    /// # Returns
    /// A new `TlsClientHelloReader` instance ready to process TLS ClientHello data
    #[must_use]
    pub fn new() -> Self {
        Self { buffer: Vec::new(), parsed: None, finished: false }
    }

    /// Add bytes to the buffer and attempt to parse ClientHello
    ///
    /// This method handles incremental data arrival, parsing the ClientHello as soon
    /// as enough data is available.
    ///
    /// # Parameters
    /// - `data`: New bytes to add to the buffer
    ///
    /// # Returns
    /// - `Ok(Parsed::Complete(ParsedTls))` from the call that completes the ClientHello. Later calls
    ///   give the same
    /// - `Ok(Parsed::Incomplete)` if more data is needed
    /// - `Err(HuginnNetTlsError::NotClientHello)` if the data is not a ClientHello
    /// - `Err(HuginnNetTlsError)` if parsing fails, or the ClientHello is not complete after 16 KB
    ///   (the longest TLS record, RFC 9846, 5.1)
    ///
    /// After an error every call is an error, until [`Self::reset`].
    pub fn add_bytes(&mut self, data: &[u8]) -> Result<Parsed<ParsedTls>, HuginnNetTlsError> {
        if self.finished {
            return self.parsed.clone().map(Parsed::Complete).ok_or_else(|| {
                HuginnNetTlsError::Parse("the reader failed before: reset it".to_string())
            });
        }
        self.buffer.extend_from_slice(data);

        let result = self.read();
        match &result {
            Ok(Parsed::Incomplete) => return result,
            Ok(Parsed::Complete(parsed)) => self.parsed = Some(parsed.clone()),
            Err(_) => {}
        }
        self.finished = true;
        self.buffer = Vec::new();
        result
    }

    /// The ClientHello of what has arrived.
    fn read(&self) -> Result<Parsed<ParsedTls>, HuginnNetTlsError> {
        let parsed = parse_tls_client_hello(&self.buffer)?;
        if matches!(parsed, Parsed::Incomplete) && self.buffer.len() > MAX_CLIENT_HELLO {
            return Err(HuginnNetTlsError::Parse("ClientHello too large".to_string()));
        }
        Ok(parsed)
    }

    /// What was read, if the ClientHello has been read
    #[must_use]
    pub fn parsed(&self) -> Option<&ParsedTls> {
        self.parsed.as_ref()
    }

    /// Whether the ClientHello has been read
    ///
    /// # Returns
    /// `true` if it has, `false` otherwise
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.parsed.is_some()
    }

    /// Reset the reader to process a new ClientHello
    ///
    /// Forgets what has arrived and what was read.
    pub fn reset(&mut self) {
        *self = Self::new();
    }

    /// Get the current buffer size
    ///
    /// Returns the number of bytes currently accumulated in the buffer.
    #[must_use]
    pub fn buffer_len(&self) -> usize {
        self.buffer.len()
    }
}

impl Default for TlsClientHelloReader {
    fn default() -> Self {
        Self::new()
    }
}
