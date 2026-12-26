use crate::error::HuginnNetTlsError;
use crate::fingerprint::Signature;
use crate::process::tls::{MAX_CLIENT_HELLO, read_client_hello};
use tracing::debug;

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
}

impl TlsClientHelloReader {
    /// Create a new TLS ClientHello reader
    ///
    /// # Returns
    /// A new `TlsClientHelloReader` instance ready to process TLS ClientHello data
    #[must_use]
    pub fn new() -> Self {
        Self { buffer: Vec::with_capacity(8192), signature: None }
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
    /// - `Ok(Some(Signature))` if ClientHello was successfully parsed
    /// - `Ok(None)` if more data is needed or signature already parsed
    /// - `Err(HuginnNetTlsError)` if parsing fails, or the ClientHello is not complete after 16 KB
    ///   (the longest TLS record, RFC 9846, 5.1). The bytes are discarded
    pub fn add_bytes(&mut self, data: &[u8]) -> Result<Option<Signature>, HuginnNetTlsError> {
        if self.signature.is_some() {
            debug!("Signature already parsed, skipping new bytes.");
            return Ok(None);
        }

        self.buffer.extend_from_slice(data);

        match read_client_hello(&self.buffer) {
            Ok(Some(signature)) => {
                self.buffer.clear();
                self.signature = Some(signature.clone());
                Ok(Some(signature))
            }
            Ok(None) if self.buffer.len() > MAX_CLIENT_HELLO => {
                self.reset();
                Err(HuginnNetTlsError::Parse("ClientHello too large".to_string()))
            }
            Ok(None) => Ok(None),
            Err(HuginnNetTlsError::NotClientHello) => {
                debug!("Not a ClientHello, discarding the buffer");
                self.reset();
                Ok(None)
            }
            Err(e) => {
                self.reset();
                Err(e)
            }
        }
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
