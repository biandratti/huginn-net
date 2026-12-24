//! Code shared by the protocol crates.
//!
//! Symlinked into each crate as `src/shared`; `cargo package` copies the files. Only `std`,
//! `crossbeam-channel`, `pnet` and `tracing` may be used here. Crates plug in via [`pool::Processor`].

pub mod filter;
pub mod pool;
pub mod reassembly;
pub mod route;
pub mod shutdown;
pub mod stats;
