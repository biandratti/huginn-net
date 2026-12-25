//! The clock of a host, from two of its timestamps. Limits and rounding are the ones of p0f.

use super::observable::ObservableUptime;
use super::tracker::{CONNECTION_MAX_AGE, TcpTimestamp};
use std::num::NonZeroU32;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Closer packets are not measured: the delays of the network would weigh too much (`MIN_TWAIT`).
const MIN_WAIT: Duration = Duration::from_millis(25);
/// Fewer ticks are not measured.
const MIN_TICKS: u32 = 5;
/// Within this time a timestamp may be a bit older than the one before: packets out of order
/// (`TSTAMP_GRACE`).
const GRACE: Duration = Duration::from_millis(100);
/// How much older, in thousands of ticks (`MAX_TSCALE / TSTAMP_GRACE`).
const GRACE_KILOTICKS: u32 = 15;
/// Slowest clock in Hz (`MIN_TSCALE`). RFC 7323, section 5.4: from 1 to 1000 Hz.
const MIN_HZ: f64 = 0.7;
/// Fastest clock in Hz (`MAX_TSCALE`).
const MAX_HZ: f64 = 1500.0;

const MINUTES_PER_HOUR: u32 = 60;
const HOURS_PER_DAY: u32 = 24;
const SECONDS_PER_MINUTE: u32 = 60;
const SECONDS_PER_DAY: u32 = 86_400;

/// Why two timestamps give no uptime.
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoFrequency {
    /// Too early or too late to measure. The next packet may do.
    NotYet,
    /// The timestamps are not the ones of a clock.
    NotAClock,
}

/// The uptime of a host when it sent `current`, with its clock measured since `reference`.
#[doc(hidden)]
pub fn measure(
    reference: TcpTimestamp,
    current: TcpTimestamp,
) -> Result<ObservableUptime, NoFrequency> {
    let elapsed = whole_millis(current.received)
        .zip(whole_millis(reference.received))
        .and_then(|(current, reference)| current.checked_sub(reference))
        .ok_or(NoFrequency::NotYet)?;
    if elapsed < MIN_WAIT || elapsed > CONNECTION_MAX_AGE {
        return Err(NoFrequency::NotYet);
    }

    let ticks = current.ts_val.wrapping_sub(reference.ts_val);
    let ticks_back = !ticks;
    if ticks < MIN_TICKS || (elapsed < GRACE && ticks_back / 1000 < GRACE_KILOTICKS) {
        return Err(NoFrequency::NotYet);
    }
    if ticks > ticks_back {
        return Err(NoFrequency::NotAClock);
    }
    let freq = f64::from(ticks) / elapsed.as_secs_f64();
    if !(MIN_HZ..=MAX_HZ).contains(&freq) {
        return Err(NoFrequency::NotAClock);
    }

    let hz = round_frequency(freq);
    let minutes = current.ts_val / hz / SECONDS_PER_MINUTE;
    let hours = minutes / MINUTES_PER_HOUR;
    Ok(ObservableUptime {
        days: hours / HOURS_PER_DAY,
        hours: hours % HOURS_PER_DAY,
        min: minutes % MINUTES_PER_HOUR,
        up_mod_days: u32::MAX / hz / SECONDS_PER_DAY,
        freq,
    })
}

/// The time in whole milliseconds, as p0f counts it. `None` before 1970.
fn whole_millis(time: SystemTime) -> Option<Duration> {
    let millis = time.duration_since(UNIX_EPOCH).ok()?.as_millis();
    u64::try_from(millis).ok().map(Duration::from_millis)
}

/// The clock closest to a measured frequency, in Hz.
#[doc(hidden)]
pub fn round_frequency(freq: f64) -> NonZeroU32 {
    let freq = freq as u32;
    let rounded = match freq {
        0..=10 => freq,
        11..=50 => (freq.saturating_add(3) / 5).saturating_mul(5),
        51..=100 => (freq.saturating_add(7) / 10).saturating_mul(10),
        101..=500 => (freq.saturating_add(33) / 50).saturating_mul(50),
        _ => (freq.saturating_add(67) / 100).saturating_mul(100),
    };
    // Below 1 Hz it is 1 Hz.
    NonZeroU32::new(rounded).unwrap_or(NonZeroU32::MIN)
}
