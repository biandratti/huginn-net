//! Code shared by the protocol crates.
//!
//! This folder lives once at the repository root (`shared/`) and is linked into each protocol
//! crate as `src/shared` with a symlink. `cargo package` stores the linked files as regular
//! files, so every published crate carries its own copy and nothing extra is published.
//!
//! Every protocol crate compiles these files, so they may only use `std`, `crossbeam-channel`
//! and `tracing`, and they reach the rest of the crate only through the [`pool::Processor`]
//! trait.

pub mod pool;
pub mod reassembly;
pub mod route;
pub mod shutdown;
pub mod stats;
