//! Packet processing for sequential and parallel mode.
//!
//! Each protocol crate implements [`Processor`]; counting, the worker pool and [`run`] are shared.

mod config;
mod processor;
mod route;
mod runner;
mod worker;

pub use config::{InvalidConfig, ParallelConfig};
pub use processor::{Outcome, Processor, process_one};
pub use route::hash_connection;
pub use runner::run;
pub use worker::WorkerPool;
