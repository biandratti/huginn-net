//! The body of a request, which is skipped to find where the next request starts. Only used when
//! every request of a connection is read (`with_all_requests`): no signature needs the body.

use crate::error::HuginnNetHttpError;
use crate::http::observable::ObservableHttpRequest;
use crate::http::{Version, names};
use crate::shared::parsed::Parsed;

/// The part of a body that comes next. Its bytes are not read, only counted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Body {
    /// This many bytes, up to the end.
    Bytes(usize),
    /// The line with the size of a chunk.
    ChunkSize,
    /// The line ending after the data of a chunk.
    ChunkEnd,
    /// The lines after the last chunk, up to an empty one.
    Trailers,
}

impl Body {
    /// The body of `request` (RFC 9112, 6.3).
    ///
    /// # Errors
    /// If its size is unknown. A server must answer 400 too.
    pub(crate) fn of(request: &ObservableHttpRequest) -> Result<Self, HuginnNetHttpError> {
        if let Some(malformed) = request.malformed.first() {
            // It may be the header with the size.
            let line = String::from_utf8_lossy(&malformed.content);
            return Err(broken(format!("malformed header before a body: {line}")));
        }
        let values = |name: &'static str| {
            request
                .headers
                .iter()
                .filter(move |header| header.name.eq_ignore_ascii_case(name))
                .filter_map(|header| header.value.as_deref())
                .flat_map(|value| value.split(','))
                .map(str::trim)
        };
        if let Some(last) = values(names::TRANSFER_ENCODING).next_back() {
            return if last.eq_ignore_ascii_case(names::CHUNKED) && request.version == Version::V11 {
                Ok(Self::ChunkSize)
            } else {
                Err(broken(format!("Transfer-Encoding without a known end: {last}")))
            };
        }
        let mut lengths = values(names::CONTENT_LENGTH);
        let Some(length) = lengths.next() else {
            return Ok(Self::Bytes(0));
        };
        // The same length can be repeated.
        if !length.bytes().all(|byte| byte.is_ascii_digit()) || lengths.any(|other| other != length)
        {
            return Err(broken(format!("Content-Length is not one number: {length}")));
        }
        length
            .parse()
            .map(Self::Bytes)
            .map_err(|e| broken(format!("Content-Length {length}: {e}")))
    }

    /// Reads this part at the start of `data`. Returns its size, and the part after it.
    ///
    /// # Errors
    /// If the chunks are broken (RFC 9112, 7.1).
    pub(crate) fn read(
        self,
        data: &[u8],
    ) -> Result<Parsed<(usize, Option<Self>)>, HuginnNetHttpError> {
        match self {
            Self::Bytes(count) => Ok(Parsed::Complete((count, None))),
            Self::ChunkSize => {
                // `parse_chunk_size` takes a line without a number as 0.
                if data.first().is_some_and(|byte| !byte.is_ascii_hexdigit()) {
                    return Err(broken("chunk without a size"));
                }
                let (line, size) = match httparse::parse_chunk_size(data) {
                    Ok(httparse::Status::Complete(read)) => read,
                    Ok(httparse::Status::Partial) => return Ok(Parsed::Incomplete),
                    Err(_) => return Err(broken("chunk with a broken size")),
                };
                let next = if size == 0 {
                    Self::Trailers
                } else {
                    Self::ChunkEnd
                };
                usize::try_from(size)
                    .ok()
                    .and_then(|size| size.checked_add(line))
                    .map(|count| Parsed::Complete((count, Some(next))))
                    .ok_or_else(|| broken(format!("chunk of {size} bytes")))
            }
            Self::ChunkEnd if data.starts_with(b"\r\n") => {
                Ok(Parsed::Complete((2, Some(Self::ChunkSize))))
            }
            Self::ChunkEnd if b"\r\n".starts_with(data) => Ok(Parsed::Incomplete),
            Self::ChunkEnd => Err(broken("chunk longer than its size")),
            Self::Trailers => {
                let line = data.split_inclusive(|&byte| byte == b'\n').next();
                let Some(line) = line.filter(|line| line.ends_with(b"\n")) else {
                    return Ok(Parsed::Incomplete);
                };
                let is_last = matches!(line, b"\r\n" | b"\n");
                Ok(Parsed::Complete((line.len(), (!is_last).then_some(Self::Trailers))))
            }
        }
    }
}

fn broken(reason: impl Into<String>) -> HuginnNetHttpError {
    HuginnNetHttpError::Parse(reason.into())
}
