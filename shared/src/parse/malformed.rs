//! [`Malformed`]: what was sent but is not valid, in every observation.

/// A piece of the data that is not valid, as it was sent.
///
/// It is not an error, because the fingerprint can be read without it. Its value is missing from the
/// field where it would be, unless it could still be read, as p0f does with some TCP options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Malformed {
    /// Its place in the list of the observation: the TCP options, the TLS extensions, the HTTP/1
    /// headers or the HTTP/2 frames. The field that has it says which one.
    pub position: usize,
    /// Its bytes.
    pub content: Vec<u8>,
}
