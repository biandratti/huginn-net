//! How an analyzer stops, in sequential and parallel mode.
//!
//! ```text
//!   RUNNING      capture and process packets
//!      |
//!      | cancel signal               end of input, or read error
//!      v                                        |
//!   DRAINING     keep capturing and processing  |
//!      |         for the drain delay            |
//!      |                                        |
//!      v                                        |
//!   FINISHING    capture stopped; workers  <----+
//!      |         finish the packets in their queues
//!      v
//!   STOPPED      analyze_network / analyze_file returns
//! ```
//!
//! - DRAINING is skipped when the drain delay is zero.
//! - FINISHING is immediate without queues: in sequential mode, and in live capture on Linux.
//! - After a read error, `analyze_*` returns that error once STOPPED.

mod capture;

pub use capture::{CAPTURE_POLL_INTERVAL, run_capture};
