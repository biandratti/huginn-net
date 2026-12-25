//! TCP timestamps read from packets: big-endian (RFC 7323, 3.2).

use crate::uptime_between;

/// 1 h 1 min at 1000 Hz. In the other byte order it is neither this time nor this clock.
#[test]
fn test_ts_val_is_read_as_big_endian() {
    let ts_val = u32::from_be_bytes([0x00, 0x37, 0xd8, 0xe0]);
    let uptime = uptime_between((ts_val - 10_000, 0), (ts_val, 10_000));
    let uptime = uptime.unwrap_or_else(|| panic!("no uptime"));
    assert_eq!((uptime.days, uptime.hours, uptime.min), (0, 1, 1));
    assert_eq!(uptime.freq, 1000.0);
}
