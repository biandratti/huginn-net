//! Code shared by the protocol crates.
//!
//! Symlinked into each crate as `src/shared`; `cargo package` copies the files. Only `std`,
//! `crossbeam-channel`, `linked-hash-map`, `pcap-file`, `pnet`, `rustix` (on Linux) and `tracing` may be
//! used here. Crates plug in via [`pool::Processor`].

pub mod connections;
pub mod filter;
pub mod fragments;
pub mod link;
pub mod parse;
pub mod pool;
pub mod reassembly;
pub mod shutdown;
pub mod stats;
