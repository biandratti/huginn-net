//! How an analyzer stops, in sequential and parallel mode.
//!
//! ```text
//!   RUNNING      capture and process packets
//!      |
//!      | cancel signal                    end of input or read error (pcap)
//!      v                                                    |
//!   DRAINING     keep capturing and processing              |
//!      |         for drain_delay                            |
//!      |                                                    |
//!      | drain_delay elapsed, end of input or read error    |
//!      v                                                    |
//!   FINISHING    capture stopped; workers finish the  <-----+
//!      |         packets already in their queues
//!      |
//!      | queues empty, or shutdown_timeout elapsed
//!      | (packets still queued are discarded)
//!      v
//!   STOPPED      analyze_network / analyze_file returns
//! ```
//!
//! - DRAINING is skipped when `drain_delay` is zero.
//! - FINISHING is immediate in sequential mode (no queue).
//! - Packets cut at the `shutdown_timeout` deadline are counted as `discarded`.
//! - After a pcap read error, `analyze_file` returns that error once STOPPED.

mod capture;
mod config;

pub use capture::{CAPTURE_POLL_INTERVAL, run_capture};
pub use config::ShutdownConfig;
