//! Tests of the shared code (`shared/src`).
//!
//! This folder lives once at the repository root and is linked into each protocol crate as
//! `tests/shared/cases`. The crate's own `tests/shared/main.rs` names the crate under test as
//! `lib`, so these files reach the shared code as `crate::lib::shared`.

mod config;
mod pool;
mod reassembly;
mod route;
mod shutdown;
mod stats;
mod support;
