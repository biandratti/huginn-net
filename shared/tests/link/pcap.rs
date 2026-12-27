//! Pcap files.

use crate::cases::support::read;
use pcap_file::DataLink;
use std::time::{Duration, SystemTime};

#[test]
fn test_time_of_a_pcap() {
    let header = [
        0xA1B2_C3D4u32.to_le_bytes(),
        [2, 0, 4, 0],
        [0; 4],
        [0; 4],
        [0xFF, 0xFF, 0, 0],
        u32::from(DataLink::ETHERNET).to_le_bytes(),
    ];
    let packet = [[3, 0, 0, 0], [5, 0, 0, 0], [4, 0, 0, 0], [4, 0, 0, 0], [1; 4]];
    let (frames, error) = read(&[header.concat(), packet.concat()].concat());
    assert!(error.is_none(), "{error:?}");
    let time = SystemTime::UNIX_EPOCH.checked_add(Duration::from_micros(3_000_005));
    assert_eq!(frames.first().map(|frame| frame.received), time);
}
