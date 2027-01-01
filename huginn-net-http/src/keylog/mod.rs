//! Decrypts what a client sends over TLS, with the secrets that the client wrote to a key log.
//!
//! Only the connections in the [`KeyLog`] are decrypted, and only the data of their client. Nothing
//! here breaks TLS: without the secrets there is nothing to read.

mod error;
mod handshake;
mod store;

#[doc(hidden)]
pub mod client;
#[doc(hidden)]
pub mod record;
#[doc(hidden)]
pub mod schedule;

pub use error::DecryptError;
pub(crate) use handshake::{ClientHello, HelloReader, ServerHello};
pub use store::KeyLog;
