//! The number of workers, and the errors of a configuration.

use crate::lib::shared::pool::{InvalidConfig, worker_count};

#[test]
fn test_worker_count() {
    assert_eq!(worker_count(4).map(usize::from), Ok(4));
    assert_eq!(worker_count(0), Err(InvalidConfig::ZeroWorkers));
}

#[test]
fn test_invalid_config_display() {
    let texts = [
        (InvalidConfig::ZeroMaxConnections, "max_connections must be at least 1"),
        (InvalidConfig::ZeroWorkers, "parallel mode needs at least one worker"),
        (InvalidConfig::IpAddress("a".to_string()), "not an IP address: \"a\""),
        (InvalidConfig::Subnet("a".to_string()), "not a subnet in CIDR notation: \"a\""),
    ];
    for (error, text) in texts {
        assert_eq!(error.to_string(), text);
    }
}
