//! Shutdown settings.

use std::time::Duration;

/// How an analyzer stops. Set with `with_shutdown` on the analyzer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShutdownConfig {
    /// Time to keep capturing after the cancel signal. Default: zero.
    pub drain_delay: Duration,
    /// Time for parallel workers to finish queued packets after capture stops; the rest are
    /// counted as `discarded`. Default: 5 seconds.
    pub shutdown_timeout: Duration,
}

impl Default for ShutdownConfig {
    fn default() -> Self {
        Self { drain_delay: Duration::ZERO, shutdown_timeout: Duration::from_secs(5) }
    }
}
