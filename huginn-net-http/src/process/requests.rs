//! The requests that a client sends over one connection.

use super::flow::{HttpProcessors, MAX_BUFFERED_BYTES, may_start_request};
use crate::error::HuginnNetHttpError;
use crate::http::names;
use crate::http::observable::ObservableHttpRequest;
use crate::http1::body::Body;
use crate::http2::HTTP2_CONNECTION_PREFACE;
use crate::http2::requests::Http2Requests;
use crate::shared::parse::Parsed;
use crate::shared::reassembly::StreamHead;

/// What comes next in the data of the client.
enum Next {
    /// A request. `is_http` if data that is not one would be broken, and not another protocol.
    Request { is_http: bool },
    /// A part of the body of an HTTP/1 request, and `is_http` for what follows the body.
    Body(Body, bool),
    /// A frame of HTTP/2.
    Frame(Box<Http2Requests>),
}

/// What reading the next part gave.
enum Progress {
    /// This many bytes are done.
    Read(usize),
    /// The part has not arrived.
    Wait,
    /// Nothing else is read.
    End,
}

/// The requests that end in a segment.
#[derive(Default)]
pub(super) struct ReadRequests {
    pub(super) requests: Vec<ObservableHttpRequest>,
    /// Why one cannot be read. The first, if there are several.
    pub(super) error: Option<HuginnNetHttpError>,
    /// How they were read, if not as they were sent.
    #[cfg(feature = "keylog")]
    pub(super) decrypted: Option<crate::http::Transport>,
}

impl ReadRequests {
    /// Adds what was read later.
    #[cfg(feature = "keylog")]
    pub(super) fn add(&mut self, later: Self) {
        self.requests.extend(later.requests);
        if let Some(error) = later.error {
            self.fail(error);
        }
    }

    pub(super) fn fail(&mut self, error: HuginnNetHttpError) {
        if self.error.is_none() {
            self.error = Some(error);
        }
    }
}

/// Reads the first request, or every one.
pub(super) struct RequestReader {
    /// What has arrived and is not read yet. A request can come in several segments, out of order.
    stream: StreamHead,
    /// What the first byte of `stream` belongs to. In HTTP/2 it holds the HPACK table and the frames of
    /// the next request.
    next: Next,
    /// Whether to read every request.
    all: bool,
}

impl RequestReader {
    pub(super) fn new(stream: StreamHead, all: bool) -> Self {
        Self { stream, next: Next::Request { is_http: false }, all }
    }

    /// Whether there is nothing else to read.
    pub(super) fn is_done(&self) -> bool {
        self.stream.is_done()
    }

    /// Reads nothing else, and frees what it held.
    pub(super) fn close(&mut self) {
        self.stream.close();
        self.next = Next::Request { is_http: false };
    }

    /// Reads again from `sequence`, once done.
    pub(super) fn restart(&mut self, sequence: u32) {
        self.stream.restart(sequence);
    }

    /// The requests that end in this segment.
    pub(super) fn feed(
        &mut self,
        sequence: u32,
        payload: &[u8],
        processors: &HttpProcessors,
    ) -> ReadRequests {
        let mut read = ReadRequests::default();
        // The first request can still be complete without this segment.
        let is_lost =
            self.all && !payload.is_empty() && self.stream.is_too_far(sequence, MAX_BUFFERED_BYTES);
        if self.stream.push(sequence, payload, MAX_BUFFERED_BYTES) {
            if let Err(error) = self.read(processors, &mut read) {
                read.fail(error);
                self.close();
            }
        }
        let arrived = self.stream.head().len().saturating_add(self.held_frames());
        let is_full = arrived > MAX_BUFFERED_BYTES || self.stream.held() > MAX_BUFFERED_BYTES;
        if !self.stream.is_done() && (is_lost || is_full) {
            if self.is_http(processors) {
                let error = if arrived > MAX_BUFFERED_BYTES {
                    "HTTP head too large"
                } else {
                    "Part of an HTTP request is missing"
                };
                read.fail(HuginnNetHttpError::Parse(error.to_string()));
            }
            self.close();
        }
        read
    }

    /// Bytes held of an HTTP/2 request that has not ended.
    fn held_frames(&self) -> usize {
        match &self.next {
            Next::Frame(http2) => http2.held(),
            Next::Request { .. } | Next::Body(..) => 0,
        }
    }

    /// Whether the data is HTTP, for certain.
    fn is_http(&self, processors: &HttpProcessors) -> bool {
        match self.next {
            Next::Request { is_http } => is_http || processors.is_request(self.stream.head()),
            Next::Body(..) | Next::Frame(_) => true,
        }
    }

    /// Whether a request has started to arrive and is not complete. Not known if it may be another
    /// protocol, or if its first packet is missing.
    pub(super) fn is_half_read(&self, processors: &HttpProcessors) -> bool {
        match &self.next {
            Next::Request { is_http: true } => self.stream.held() > 0,
            Next::Request { is_http: false } => processors.is_request(self.stream.head()),
            // The request before it was read.
            Next::Body(..) => false,
            Next::Frame(http2) => http2.has_started_request(self.stream.head()),
        }
    }

    /// Reads the data that has arrived.
    ///
    /// # Errors
    /// If nothing else can be read.
    fn read(
        &mut self,
        processors: &HttpProcessors,
        read: &mut ReadRequests,
    ) -> Result<(), HuginnNetHttpError> {
        loop {
            let arrived = self.stream.head().len();
            let mut done = 0;
            let progress = self.read_parts(&mut done, processors, read);
            self.stream.consume(done);
            if matches!(progress?, Progress::End) {
                self.close();
            }
            // After a body that goes past a gap, what was held may be next.
            if done <= arrived || self.stream.head().is_empty() {
                return Ok(());
            }
        }
    }

    /// Reads parts until one has not arrived, or nothing else is read. `done` has the bytes read.
    fn read_parts(
        &mut self,
        done: &mut usize,
        processors: &HttpProcessors,
        read: &mut ReadRequests,
    ) -> Result<Progress, HuginnNetHttpError> {
        loop {
            // A body may end past what has arrived.
            let Some(data) = self.stream.head().get(*done..) else {
                return Ok(Progress::Wait);
            };
            let progress = match &mut self.next {
                &mut Next::Request { is_http } => {
                    let (progress, next) =
                        read_start(data, is_http, self.all, processors, &mut read.requests)?;
                    if let Some(next) = next {
                        self.next = next;
                    }
                    progress
                }
                &mut Next::Body(body, is_http) => match body.read(data)? {
                    Parsed::Complete((size, next)) => {
                        self.next = match next {
                            Some(body) => Next::Body(body, is_http),
                            None => Next::Request { is_http },
                        };
                        Progress::Read(size)
                    }
                    Parsed::Incomplete => Progress::Wait,
                },
                Next::Frame(http2) => match processors.http2.read_request(http2, data)? {
                    Parsed::Complete((size, None)) => Progress::Read(size),
                    Parsed::Complete((size, Some(request))) => {
                        match request {
                            Ok(request) => read.requests.push(request),
                            Err(error) => read.fail(error),
                        }
                        if self.all {
                            Progress::Read(size)
                        } else {
                            Progress::End
                        }
                    }
                    Parsed::Incomplete => Progress::Wait,
                },
            };
            match progress {
                Progress::Read(size) => *done = done.saturating_add(size),
                Progress::Wait | Progress::End => return Ok(progress),
            }
        }
    }
}

/// Reads the head of an HTTP/1 request, or the preface of HTTP/2. Returns what to read next, if it
/// changes.
fn read_start(
    data: &[u8],
    is_http: bool,
    all: bool,
    processors: &HttpProcessors,
    requests: &mut Vec<ObservableHttpRequest>,
) -> Result<(Progress, Option<Next>), HuginnNetHttpError> {
    // Some clients send an empty line after a body (RFC 9112, 2.2).
    if is_http && data.starts_with(b"\r\n") {
        return Ok((Progress::Read(2), None));
    }
    if data.starts_with(HTTP2_CONNECTION_PREFACE) {
        let next = Next::Frame(Box::new(Http2Requests::new()));
        return Ok((Progress::Read(HTTP2_CONNECTION_PREFACE.len()), Some(next)));
    }
    if !processors.http1.can_process_request(data) {
        return if may_start_request(data) || (is_http && data == b"\r") {
            Ok((Progress::Wait, None))
        } else if is_http {
            Err(HuginnNetHttpError::Parse("Not a request after the last one".to_string()))
        } else {
            Ok((Progress::End, None))
        };
    }
    let Parsed::Complete((request, size)) = processors.http1.read_request(data)? else {
        return Ok((Progress::Wait, None));
    };
    if !all {
        requests.push(request);
        return Ok((Progress::End, None));
    }
    let body = Body::of(&request);
    // Another protocol may follow (RFC 9110, 7.8 and 9.3.6).
    let may_switch = request.method.as_deref() == Some(names::CONNECT)
        || request
            .headers
            .iter()
            .any(|header| header.name.eq_ignore_ascii_case(names::UPGRADE));
    requests.push(request);
    Ok((Progress::Read(size), Some(Next::Body(body?, !may_switch))))
}
