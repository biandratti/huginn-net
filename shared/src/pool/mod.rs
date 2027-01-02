//! Packet processing for sequential and parallel mode.
//!
//! Each protocol crate implements [`Processor`]; counting, the workers and each way to [`Run`] an
//! analysis are shared.

mod config;
mod error;
mod live;
mod processor;
mod readers;
mod route;
mod runner;
mod worker;

pub use config::{InvalidConfig, worker_count};
pub use error::RunError;
pub use processor::{Outcome, Processor, process_one};
pub use route::hash_connection;
pub use runner::Run;
pub use worker::WorkerPool;
