use huginn_net_tcp::ip_options::IpOptions;
use pnet::packet::ipv4::Ipv4Packet;

#[test]
fn test_ipv4_options_length() {
    let mut data = vec![0u8; 24];
    data[0] = 0x46; // Version 4, IHL 6
    let packet_opt = Ipv4Packet::new(&data);
    assert!(packet_opt.is_some(), "Failed to create IPv4 packet");
    let packet = match packet_opt {
        Some(pkt) => pkt,
        None => panic!("Should not fail after assert"),
    };

    assert_eq!(IpOptions::calculate_ipv4_length(&packet), 4);
}
