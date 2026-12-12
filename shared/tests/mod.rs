//! Tests of the shared code (`shared/src`).
//!
//! Symlinked into each crate as `tests/shared/cases`; the crate under test is `crate::lib`.

mod config;
mod pool;
mod reassembly;
mod route;
mod shutdown;
mod stats;
mod support;
