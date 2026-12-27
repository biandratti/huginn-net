use crate::error::HuginnNetTlsError;
use crate::fingerprint::Signature;
use crate::process::tls::{MAX_CLIENT_HELLO, parse_tls_client_hello};
use crate::shared::parsed::Parsed;

/// TLS ClientHello reader with incremental parsing support
///
/// This struct manages reading and parsing TLS ClientHello messages incrementally,
/// handling cases where the ClientHello arrives in multiple TCP packets or TLS records.
///
/// # Example
/// ```no_run
/// use huginn_net_tls::TlsClientHelloReader;
///
/// let mut reader = TlsClientHelloReader::new();
///
/// // Add bytes incrementally
/// reader.add_bytes(&[0x16, 0x03, 0x01, 0x00, 0x4a]);
/// reader.add_bytes(&[/* more bytes */]);
///
/// if let Some(signature) = reader.get_signature() {
///     println!("Got TLS signature");
/// }
/// ```
pub struct TlsClientHelloReader {
    buffer: Vec<u8>,
    signature: Option<Signature>,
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
        Self { buffer: Vec::with_capacity(8192), signature: None, finished: false }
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
    /// - `Ok(Parsed::Complete(Signature))` from the call that completes the ClientHello. Later calls
    ///   give the same
    /// - `Ok(Parsed::Incomplete)` if more data is needed
    /// - `Err(HuginnNetTlsError::NotClientHello)` if the data is not a ClientHello
    /// - `Err(HuginnNetTlsError)` if parsing fails, or the ClientHello is not complete after 16 KB
    ///   (the longest TLS record, RFC 9846, 5.1)
    ///
    /// After an error every call is an error, until [`Self::reset`].
    pub fn add_bytes(&mut self, data: &[u8]) -> Result<Parsed<Signature>, HuginnNetTlsError> {
        if self.finished {
            return self.signature.clone().map(Parsed::Complete).ok_or_else(|| {
                HuginnNetTlsError::Parse("the reader failed before: reset it".to_string())
            });
        }
        self.buffer.extend_from_slice(data);

        let result = self.read();
        match &result {
            Ok(Parsed::Incomplete) => return result,
            Ok(Parsed::Complete(signature)) => self.signature = Some(signature.clone()),
            Err(_) => {}
        }
        self.finished = true;
        self.buffer.clear();
        result
    }

    /// The ClientHello of what has arrived.
    fn read(&self) -> Result<Parsed<Signature>, HuginnNetTlsError> {
        let signature = parse_tls_client_hello(&self.buffer)?;
        if matches!(signature, Parsed::Incomplete) && self.buffer.len() > MAX_CLIENT_HELLO {
            return Err(HuginnNetTlsError::Parse("ClientHello too large".to_string()));
        }
        Ok(signature)
    }

    /// Get the parsed signature if available
    ///
    /// # Returns
    /// - `Some(Signature)` if signature has been parsed
    /// - `None` if signature not yet available
    #[must_use]
    pub fn get_signature(&self) -> Option<&Signature> {
        self.signature.as_ref()
    }

    /// Check if signature has been parsed
    ///
    /// # Returns
    /// `true` if signature is available, `false` otherwise
    #[must_use]
    pub fn signature_parsed(&self) -> bool {
        self.signature.is_some()
    }

    /// Reset the reader to process a new ClientHello
    ///
    /// Clears the buffer and resets parsing state, allowing the reader to be reused.
    pub fn reset(&mut self) {
        self.buffer.clear();
        self.signature = None;
        self.finished = false;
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
