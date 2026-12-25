use super::config::FilterConfig;
use crate::shared::link::{LinkType, TcpEndpoints};
use tracing::debug;

/// Apply raw filter check on the bytes of a frame, from a capture of type `link`
///
/// Reads only IPs and ports, before the packet is processed.
///
/// # Returns
///
/// - `true`: Packet should be processed (passed filter or no filter)
/// - `false`: Packet should be dropped (failed filter)
pub fn apply(frame: &[u8], link: LinkType, filter: &FilterConfig) -> bool {
    if let Some(TcpEndpoints { src_ip, dst_ip, src_port, dst_port }) = TcpEndpoints::of(frame, link)
    {
        filter.should_process(&src_ip, &dst_ip, src_port, dst_port)
    } else {
        debug!("No TCP endpoints in the packet");
        true
    }
}
