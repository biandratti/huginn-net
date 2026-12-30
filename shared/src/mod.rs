//! Code shared by the protocol crates.
//!
//! Symlinked into each crate as `src/shared`; `cargo package` copies the files. Only `std`,
//! `crossbeam-channel`, `pcap-file`, `pnet`, `tracing` and `ttl_cache` may be used here. Crates plug
//! in via [`pool::Processor`].

pub mod connections;
pub mod filter;
pub mod link;
pub mod malformed;
pub mod parsed;
pub mod pool;
pub mod reassembly;
pub mod shutdown;
pub mod stats;
