//! Why an analyzer cannot be built.

use std::fmt;
use std::num::NonZeroUsize;

/// Why an analyzer or its filters could not be built.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum InvalidConfig {
    /// `max_connections` was zero.
    ZeroMaxConnections,
    /// Parallel mode with zero workers.
    ZeroWorkers,
    /// This text of an IP filter is not an IP address.
    IpAddress(String),
    /// This text of a subnet filter is not a subnet in CIDR notation.
    Subnet(String),
}

impl fmt::Display for InvalidConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroMaxConnections => write!(f, "max_connections must be at least 1"),
            Self::ZeroWorkers => write!(f, "parallel mode needs at least one worker"),
            Self::IpAddress(text) => write!(f, "not an IP address: {text:?}"),
            Self::Subnet(text) => write!(f, "not a subnet in CIDR notation: {text:?}"),
        }
    }
}

impl std::error::Error for InvalidConfig {}

/// The number of workers of parallel mode.
///
/// # Errors
///
/// [`InvalidConfig::ZeroWorkers`].
pub fn worker_count(workers: usize) -> Result<NonZeroUsize, InvalidConfig> {
    NonZeroUsize::new(workers).ok_or(InvalidConfig::ZeroWorkers)
}
