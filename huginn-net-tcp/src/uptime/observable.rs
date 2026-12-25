/// Observable Uptime signals
#[derive(Debug, Clone, PartialEq)]
pub struct ObservableUptime {
    /// Whole days since the host started.
    pub days: u32,
    /// Hours, on top of `days`.
    pub hours: u32,
    /// Minutes, on top of `hours`.
    pub min: u32,
    /// Days after which the timestamps, and so the uptime, start over.
    pub up_mod_days: u32,
    /// Frequency measured, in Hz (`raw_freq` in p0f). The uptime is calculated with it rounded.
    pub freq: f64,
}
