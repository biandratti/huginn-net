use pnet::packet::ipv4::Ipv4Packet;

/// Reads the options of an IPv4 header.
pub struct IpOptions;

impl IpOptions {
    /// Their length in bytes, as the header says it.
    #[inline]
    pub fn calculate_ipv4_length(packet: &Ipv4Packet<'_>) -> u8 {
        // IHL (Internet Header Length) is in 32-bit words
        // Subtract minimum header length (20 bytes = 5 words)
        let ihl = packet.get_header_length();
        let options_length: u8 = if ihl > 5 {
            // convert words to bytes
            ihl.saturating_sub(5).saturating_mul(4)
        } else {
            0 // No options: standard header only
        };
        options_length
    }
}
