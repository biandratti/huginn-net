//! Reassembles the start of one TCP direction, enough to parse an HTTP head or a TLS
//! ClientHello.

mod stream_head;

pub use stream_head::{Head, Received, StreamHead};
