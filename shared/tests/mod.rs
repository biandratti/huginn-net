//! Tests of the shared code (`shared/src`).
//!
//! Symlinked into each crate as `tests/shared/cases`; the crate under test is `crate::lib`.

mod connections;
mod filter;
mod fragments;
mod link;
mod pool;
mod reassembly;
mod shutdown;
mod stats;
mod support;
