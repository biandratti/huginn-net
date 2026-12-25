#[cfg(feature = "uptime")]
mod backward_ts;
#[cfg(feature = "uptime")]
mod calculator;
#[cfg(feature = "uptime")]
mod captures;
#[cfg(feature = "uptime")]
mod endianness;
#[cfg(feature = "uptime")]
mod freq_rounding;
#[cfg(feature = "syn")]
mod quirks;
#[cfg(feature = "uptime")]
mod sides;
#[cfg(feature = "uptime")]
mod support;
#[cfg(feature = "uptime")]
mod tracker_flow;

#[cfg(feature = "uptime")]
use support::uptime_between;
