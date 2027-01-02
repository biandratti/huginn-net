//! Why an analysis did not end well.

use std::{fmt, io, thread};

/// Why a [`Run`](super::Run) failed.
#[derive(Debug)]
pub enum RunError {
    /// The packets cannot be read, or a worker thread could not be started.
    Io(io::Error),
    /// How many workers panicked. The packets that they had left were not processed.
    WorkerPanic(usize),
}

impl fmt::Display for RunError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "{error}"),
            Self::WorkerPanic(workers) => write!(f, "{workers} worker(s) panicked"),
        }
    }
}

impl std::error::Error for RunError {}

impl From<io::Error> for RunError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// How a run ended, from what each of its worker threads gave when it was joined.
///
/// # Errors
///
/// [`RunError::WorkerPanic`] if any panicked, or else the first error.
pub(super) fn ended(
    workers: impl Iterator<Item = thread::Result<io::Result<()>>>,
) -> Result<(), RunError> {
    let mut panicked = 0usize;
    let mut read = Ok(());
    for worker in workers {
        match worker {
            Ok(ended) => read = read.and(ended),
            Err(_panic) => panicked = panicked.saturating_add(1),
        }
    }
    if panicked > 0 {
        return Err(RunError::WorkerPanic(panicked));
    }
    Ok(read?)
}
