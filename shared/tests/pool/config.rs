//! `ParallelConfig` tests.

use crate::lib::shared::pool::{InvalidConfig, ParallelConfig};

#[test]
fn test_parallel_config_defaults() {
    let config = ParallelConfig::new(4).unwrap_or_else(|e| panic!("valid config refused: {e}"));
    assert_eq!(config.workers(), 4);
    assert_eq!(config.queue_size(), 1000);
}

#[test]
fn test_parallel_config_queue_size() {
    let config = ParallelConfig::new(2)
        .and_then(|c| c.with_queue_size(64))
        .unwrap_or_else(|e| panic!("valid config refused: {e}"));
    assert_eq!(config.workers(), 2);
    assert_eq!(config.queue_size(), 64);
}

#[test]
fn test_parallel_config_rejects_zero_workers() {
    assert_eq!(ParallelConfig::new(0), Err(InvalidConfig::ZeroWorkers));
}

#[test]
fn test_parallel_config_rejects_zero_queue_size() {
    let config = ParallelConfig::new(1).and_then(|c| c.with_queue_size(0));
    assert_eq!(config, Err(InvalidConfig::ZeroQueueSize));
}

#[test]
fn test_invalid_config_display() {
    assert_eq!(
        InvalidConfig::ZeroMaxConnections.to_string(),
        "max_connections must be at least 1"
    );
    assert_eq!(
        InvalidConfig::ZeroWorkers.to_string(),
        "parallel mode needs at least one worker"
    );
    assert_eq!(
        InvalidConfig::ZeroQueueSize.to_string(),
        "the worker queue size must be at least 1"
    );
    assert_eq!(
        InvalidConfig::IpAddress("a".to_string()).to_string(),
        "not an IP address: \"a\""
    );
    assert_eq!(
        InvalidConfig::Subnet("a".to_string()).to_string(),
        "not a subnet in CIDR notation: \"a\""
    );
}
