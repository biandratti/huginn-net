//! One analysis of a network interface.

use super::error::RunError;
use super::processor::Processor;
use super::runner::Run;
use crate::shared::link::LiveCapture;
use std::num::NonZeroUsize;
use tracing::debug;

impl<P: Processor> Run<'_, P> {
    /// Reads `interface`, inline if `workers` is `None`.
    ///
    /// In parallel mode on Linux each worker reads from the interface, and the kernel shares the
    /// connections between them. The other systems cannot do that: one thread reads the packets and
    /// queues them to the workers, as with a file.
    ///
    /// # Errors
    ///
    /// If the interface cannot be opened or is gone, or as [`Self::read`].
    pub fn read_interface(
        &self,
        interface: &str,
        workers: Option<NonZeroUsize>,
        make: impl FnMut() -> P,
    ) -> Result<(), RunError> {
        #[cfg(target_os = "linux")]
        if let Some(workers) = workers {
            let captures = LiveCapture::open_group(interface, workers)?;
            debug!("Reading from {interface} in {workers} threads");
            return self.read_each(captures, make);
        }
        let mut capture = LiveCapture::open(interface)?;
        debug!("Reading from {interface}");
        self.read(&mut capture, workers, make)
    }
}
