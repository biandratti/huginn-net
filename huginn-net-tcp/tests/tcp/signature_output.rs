use huginn_net_tcp::observable::TcpObservation;
use huginn_net_tcp::tcp::{IpVersion, PayloadSize, Quirk, QuirkSet, TcpOption, Ttl};

fn observation(olayout: Vec<TcpOption>, mss: Option<u16>, wscale: Option<u8>) -> TcpObservation {
    TcpObservation {
        version: IpVersion::V4,
        ittl: Ttl::Distance(64, 0),
        olen: 0,
        mss,
        wsize: 64240,
        tot_hdr: 44,
        wscale,
        timestamp: None,
        olayout,
        quirks: QuirkSet::from([Quirk::Df, Quirk::NonZeroID]),
        pclass: PayloadSize::Zero,
        peer_mss: None,
        tos: 0,
    }
}

/// A `*` is any value in a signature, and p0f writes 0 when the packet does not have the option.
#[test]
fn test_missing_options_are_written_as_zero() {
    let with_both = observation(vec![TcpOption::Mss, TcpOption::Ws], Some(1460), Some(7));
    assert_eq!(with_both.to_string(), "4:64+0:0:1460:mss*44,7:mss,ws:df,id+:0");

    let without_scale = observation(vec![TcpOption::Mss], Some(1460), None);
    assert_eq!(without_scale.to_string(), "4:64+0:0:1460:mss*44,0:mss:df,id+:0");

    let without_options = observation(vec![], None, None);
    assert_eq!(without_options.to_string(), "4:64+0:0:0:64240,0::df,id+:0");
}
