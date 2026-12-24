//! `ShutdownConfig` tests.

use crate::lib::shared::shutdown::ShutdownConfig;
use std::time::Duration;

#[test]
fn test_shutdown_config_defaults() {
    let config = ShutdownConfig::default();
    assert_eq!(config.drain_delay, Duration::ZERO);
    assert_eq!(config.shutdown_timeout, Duration::from_secs(5));
}
