//! Worker-pool settings.

use std::fmt;
use std::num::NonZeroUsize;

const DEFAULT_QUEUE_SIZE: NonZeroUsize = match NonZeroUsize::new(1000) {
    Some(size) => size,
    None => NonZeroUsize::MIN,
};

/// Worker-pool settings for parallel mode.
///
/// - `workers`: worker threads. Packets of one flow always go to the same worker.
/// - `queue_size`: packets per worker queue; packets are dropped when it is full. Default: 1000.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParallelConfig {
    pub(super) workers: NonZeroUsize,
    queue_size: NonZeroUsize,
}

impl ParallelConfig {
    /// Creates a config with `workers` threads and the default queue size. Fails if zero.
    pub fn new(workers: usize) -> Result<Self, InvalidConfig> {
        let workers = NonZeroUsize::new(workers).ok_or(InvalidConfig::ZeroWorkers)?;
        Ok(Self { workers, queue_size: DEFAULT_QUEUE_SIZE })
    }

    /// Sets the per-worker queue size. Fails if zero.
    pub fn with_queue_size(self, queue_size: usize) -> Result<Self, InvalidConfig> {
        let queue_size = NonZeroUsize::new(queue_size).ok_or(InvalidConfig::ZeroQueueSize)?;
        Ok(Self { queue_size, ..self })
    }

    /// Number of worker threads.
    pub fn workers(&self) -> usize {
        self.workers.get()
    }

    /// Packets each worker can hold.
    pub fn queue_size(&self) -> usize {
        self.queue_size.get()
    }
}

/// Why an analyzer or its [`ParallelConfig`] could not be built.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum InvalidConfig {
    /// `max_connections` was zero.
    ZeroMaxConnections,
    /// `workers` was zero.
    ZeroWorkers,
    /// `queue_size` was zero.
    ZeroQueueSize,
}

impl fmt::Display for InvalidConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroMaxConnections => write!(f, "max_connections must be at least 1"),
            Self::ZeroWorkers => write!(f, "parallel mode needs at least one worker"),
            Self::ZeroQueueSize => write!(f, "the worker queue size must be at least 1"),
        }
    }
}

impl std::error::Error for InvalidConfig {}
