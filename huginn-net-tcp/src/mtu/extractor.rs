use super::observable::ObservableMtu;
use crate::tcp::IpVersion;
use crate::tcp::window_size::{MIN_TCP4, MIN_TCP6};

/// MTU of the link of a host, from the MSS it announces, as p0f does.
///
/// The MSS leaves room for an IP and a TCP header without options, whatever options the packet has
/// (RFC 9293, section 3.7.1).
///
/// `None` if the MSS is 0, or too large for the MTU to fit in 16 bits.
#[inline]
pub fn mtu_from_mss(version: IpVersion, mss: u16) -> Option<ObservableMtu> {
    let headers = match version {
        IpVersion::V4 => MIN_TCP4,
        IpVersion::V6 => MIN_TCP6,
        IpVersion::Any => return None,
    };
    let mss = Some(mss).filter(|&mss| mss != 0)?;
    mss.checked_add(headers)
        .map(|value| ObservableMtu { value })
}
