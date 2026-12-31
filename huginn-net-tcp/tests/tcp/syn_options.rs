use huginn_net_tcp::Malformed;
use huginn_net_tcp::observable::P0fTcp;
use huginn_net_tcp::syn_options::parse_options_raw;
use huginn_net_tcp::tcp::{IpVersion, PayloadSize, Quirk, QuirkSet, TcpOption};

/// Common Linux SYN options: MSS(1460), NOP, WS(6), NOP, NOP, TS, SACK-permitted
fn linux_syn_options() -> Vec<u8> {
    vec![
        2, 4, 0x05, 0xb4, // MSS = 1460
        1,    // NOP
        3, 3, 6, // WS = 6
        1, 1, // NOP NOP
        8, 10, 0, 0, 0, 1, 0, 0, 0, 0, // Timestamps
        4, 2, // SACK permitted
    ]
}

/// Everything a test SYN observation is built from.
struct ObsInput<'a> {
    version: IpVersion,
    ip_hdr_len: u16,
    raw_ttl: u8,
    window: u16,
    olen: u8,
    options: &'a [u8],
    quirks: QuirkSet,
    pclass: PayloadSize,
}

fn build_obs(input: ObsInput<'_>) -> P0fTcp {
    let parsed = parse_options_raw(input.options);
    let ittl = huginn_net_tcp::ttl::calculate_ttl(input.raw_ttl);
    let tot_hdr = input
        .ip_hdr_len
        .saturating_add(20)
        .saturating_add(u16::try_from(input.options.len()).unwrap_or(0));
    P0fTcp {
        version: input.version,
        ittl,
        olen: input.olen,
        mss: parsed.mss,
        wsize: input.window,
        tot_hdr,
        wscale: parsed.wscale,
        timestamp: parsed.timestamp,
        olayout: parsed.olayout,
        quirks: input.quirks,
        pclass: input.pclass,
        peer_mss: None,
        tos: 0,
    }
}

fn ipv4_obs(raw_ttl: u8, window: u16, options: &[u8]) -> P0fTcp {
    build_obs(ObsInput {
        version: IpVersion::V4,
        ip_hdr_len: 20,
        raw_ttl,
        window,
        olen: 0,
        options,
        quirks: QuirkSet::EMPTY,
        pclass: PayloadSize::Zero,
    })
}

#[test]
fn test_extracts_mss() {
    let obs = ipv4_obs(64, 65535, &linux_syn_options());
    assert_eq!(obs.mss, Some(1460));
}

#[test]
fn test_extracts_wscale() {
    let obs = ipv4_obs(64, 65535, &linux_syn_options());
    assert_eq!(obs.wscale, Some(6));
}

#[test]
fn test_olayout_order_and_contents() {
    let obs = ipv4_obs(64, 65535, &linux_syn_options());
    assert_eq!(
        obs.olayout,
        vec![
            TcpOption::Mss,
            TcpOption::Nop,
            TcpOption::Ws,
            TcpOption::Nop,
            TcpOption::Nop,
            TcpOption::TS,
            TcpOption::Sok,
        ]
    );
}

#[test]
fn test_empty_options() {
    let obs = ipv4_obs(64, 8192, &[]);
    assert!(obs.olayout.is_empty());
    assert!(obs.mss.is_none());
    assert!(obs.wscale.is_none());
}

#[test]
fn test_eol_stops_parsing() {
    // MSS, EOL, then a NOP that should be ignored
    let buf: &[u8] = &[2, 4, 0x05, 0xb4, 0, 1];
    let obs = ipv4_obs(64, 65535, buf);
    assert_eq!(obs.mss, Some(1460));
    assert!(obs.olayout.contains(&TcpOption::Eol(1)));
    assert!(!obs.olayout.contains(&TcpOption::Nop));
}

#[test]
fn test_unknown_option_kind() {
    let buf: &[u8] = &[254, 4, 0xde, 0xad];
    let obs = ipv4_obs(64, 65535, buf);
    assert_eq!(obs.olayout, vec![TcpOption::Unknown(254)]);
}

fn malformed(position: usize, content: &[u8]) -> Malformed {
    Malformed { position, content: content.to_vec() }
}

/// Reading goes on after a known option with a wrong length, so there can be more than one.
#[test]
fn test_every_malformed_option_is_kept() {
    let parsed = parse_options_raw(&[2, 5, 0x05, 0xb4, 1, 3, 9, 7, 4, 2, 8, 10, 0]);
    assert_eq!(
        parsed.malformed,
        [
            malformed(0, &[2, 5, 0x05, 0xb4]),
            malformed(2, &[3, 9, 7]),
            malformed(4, &[8, 10, 0]),
        ]
    );
    assert_eq!(parsed.olayout.get(4), Some(&TcpOption::TS));
    assert_eq!(parsed.quirks, QuirkSet::from_iter([Quirk::OptBad]));
}

#[test]
fn test_truncated_tlv_stops_gracefully() {
    // MSS option declares length=4, but only 3 bytes are available, truncated.
    // Parser stops at the bad entry, which is the last of the layout, as in p0f.
    let buf: &[u8] = &[1, 2, 4, 0x05]; // NOP, then truncated MSS
    let parsed = parse_options_raw(buf);
    assert_eq!(parsed.olayout, vec![TcpOption::Nop, TcpOption::Mss]);
    assert!(parsed.mss.is_none());
    assert!(parsed.wscale.is_none());
    assert_eq!(parsed.malformed, [malformed(1, &[2, 4, 0x05])]);
}

#[test]
fn test_valid_options_not_malformed() {
    let parsed = parse_options_raw(&linux_syn_options());
    assert_eq!(parsed.malformed, []);
}

#[test]
fn test_partial_data_returned_on_malformed() {
    // MSS(1460) + NOP + WS(6) parsed correctly, then a Timestamps option that
    // declares length=10 but only 4 bytes of data are present (truncated).
    let buf: &[u8] = &[
        2, 4, 0x05, 0xb4, // MSS = 1460
        1,    // NOP
        3, 3, 6, // WS = 6
        8, 10, 0, 0, 0, 1, // Timestamps declares length=10, only 4 data bytes present
    ];
    let parsed = parse_options_raw(buf);
    assert_eq!(parsed.mss, Some(1460));
    assert_eq!(parsed.wscale, Some(6));
    assert_eq!(
        parsed.olayout,
        vec![TcpOption::Mss, TcpOption::Nop, TcpOption::Ws, TcpOption::TS]
    );
    assert_eq!(parsed.timestamp, None);
    assert_eq!(parsed.malformed, [malformed(3, &[8, 10, 0, 0, 0, 1])]);
}

#[test]
fn test_timestamps_and_trailing_bytes() {
    let parsed = parse_options_raw(&[8, 10, 0, 0, 1, 2, 0, 0, 0, 3, 0, 0, 0]);
    assert_eq!(parsed.timestamp, Some(258));
    assert_eq!(parsed.quirks, QuirkSet::from_iter([Quirk::PeerTimestampNonZero]));
    assert_eq!(parsed.olayout, vec![TcpOption::TS, TcpOption::Eol(2)]);
    assert_eq!(parsed.malformed, []);

    let trailing = parse_options_raw(&[0, 0, 7]).quirks;
    assert_eq!(trailing, QuirkSet::from_iter([Quirk::TrailinigNonZero]));
}

/// The value is of the last one, the quirks of all, as in p0f.
#[test]
fn test_quirks_of_repeated_options_add_up() {
    let parsed = parse_options_raw(&[3, 3, 50, 3, 3, 7]);
    assert_eq!(parsed.wscale, Some(7));
    assert_eq!(parsed.quirks, QuirkSet::from_iter([Quirk::ExcessiveWindowScaling]));

    let zero_then_set = [[8, 10, 0, 0, 0, 0, 0, 0, 0, 5], [8, 10, 0, 0, 0, 9, 0, 0, 0, 0]].concat();
    let parsed = parse_options_raw(&zero_then_set);
    assert_eq!(parsed.timestamp, Some(9));
    assert_eq!(
        parsed.quirks,
        QuirkSet::from_iter([Quirk::OwnTimestampZero, Quirk::PeerTimestampNonZero])
    );
}

/// A known option that declares a wrong length keeps its known size: what follows is still read.
#[test]
fn test_wrong_length_of_a_known_option_is_malformed_but_read() {
    for length in [0, 3, 5, 255] {
        let parsed = parse_options_raw(&[2, length, 0x05, 0xb4, 3, 3, 7]);
        assert_eq!((parsed.mss, parsed.wscale), (Some(1460), Some(7)), "length {length}");
        assert_eq!(parsed.olayout, vec![TcpOption::Mss, TcpOption::Ws], "length {length}");
        let expected = [malformed(0, &[2, length, 0x05, 0xb4])];
        assert_eq!(parsed.malformed, expected, "length {length}");
    }
}

/// Without a usable length there is no way to know where the next option starts.
#[test]
fn test_wrong_length_of_an_unknown_option_stops() {
    for (kind, option) in [(5, TcpOption::Sack), (254, TcpOption::Unknown(254))] {
        for length in [0, 1, 41] {
            let parsed = parse_options_raw(&[kind, length, 1, 1]);
            assert_eq!(parsed.olayout, vec![option], "{kind}, length {length}");
            let expected = [malformed(0, &[kind, length, 1, 1])];
            assert_eq!(parsed.malformed, expected, "{kind}, length {length}");
        }
    }
}

/// A window scale of 14 is the highest allowed (RFC 7323, 2.3).
#[test]
fn test_window_scale_above_14_is_excessive() {
    assert_eq!(parse_options_raw(&[3, 3, 14]).quirks, QuirkSet::EMPTY);
    assert_eq!(
        parse_options_raw(&[3, 3, 15]).quirks,
        QuirkSet::from_iter([Quirk::ExcessiveWindowScaling])
    );
}

/// The lengths p0f takes: 10 to 34 for SACK, 2 to 40 for the options it does not know.
#[test]
fn test_shortest_and_longest_length_of_an_option() {
    for (kind, shortest, longest) in [(5u8, 10u8, 34u8), (254, 2, 40)] {
        for length in 0..=40u8 {
            let mut options = [0u8; 40];
            options[..2].copy_from_slice(&[kind, length]);
            let valid = (shortest..=longest).contains(&length);
            let parsed = parse_options_raw(&options);
            assert_eq!(parsed.malformed.is_empty(), valid, "kind {kind}, length {length}");
        }
    }
}

/// Every kind and declared length, cut at every byte.
#[test]
fn test_no_options_panic() {
    for kind in 0..=255u8 {
        for length in 0..=255u8 {
            let options = [kind, length, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10];
            for cut in 0..=options.len() {
                let _ = parse_options_raw(&options[..cut]);
            }
        }
    }
}

/// Another option between two timestamps, of every kind and declared length, cut at every byte.
#[cfg(feature = "uptime")]
#[test]
fn test_the_timestamp_is_the_same_without_the_other_options() {
    use huginn_net_tcp::syn_options::parse_timestamp;

    let timestamp = |value: u8| [8, 10, 0, 0, 0, value, 0, 0, 0, 0];
    let mut found = Vec::new();
    for kind in 0..=255u8 {
        for length in (0..=41u8).chain([255]) {
            let options = [&timestamp(1)[..], &[kind, length, 0], &timestamp(2)].concat();
            for cut in 0..=options.len() {
                let options = &options[..cut];
                let expected = parse_options_raw(options).timestamp;
                assert_eq!(parse_timestamp(options), expected, "{options:?}");
                if !found.contains(&expected) {
                    found.push(expected);
                }
            }
        }
    }
    assert!(
        [None, Some(1), Some(2)]
            .iter()
            .all(|value| found.contains(value)),
        "{found:?}"
    );
}

#[test]
fn test_windows_syn_options() {
    // Typical Windows SYN: MSS(1460), NOP, WS(8), NOP, NOP, SACK-permitted
    let buf: &[u8] = &[2, 4, 0x05, 0xb4, 1, 3, 3, 8, 1, 1, 4, 2];
    let obs = ipv4_obs(128, 65535, buf);
    assert_eq!(obs.mss, Some(1460));
    assert_eq!(obs.wscale, Some(8));
    assert_eq!(
        obs.olayout,
        vec![
            TcpOption::Mss,
            TcpOption::Nop,
            TcpOption::Ws,
            TcpOption::Nop,
            TcpOption::Nop,
            TcpOption::Sok
        ]
    );
}

#[test]
fn test_macos_syn_options() {
    let obs = ipv4_obs(64, 65535, &linux_syn_options());
    assert_eq!(obs.mss, Some(1460));
    assert_eq!(obs.wscale, Some(6));
    assert!(obs.olayout.contains(&TcpOption::TS));
}

#[test]
fn test_ipv4_fields_set_correctly() {
    let obs = ipv4_obs(64, 65535, &linux_syn_options());
    assert_eq!(obs.version, IpVersion::V4);
    assert_eq!(obs.olen, 0);
    assert!(obs.quirks.is_empty());
    assert_eq!(obs.pclass, PayloadSize::Zero);
}

#[test]
fn test_ipv6_observation() {
    // IPv6: ip_hdr_len=40, hop_limit=128
    let buf: &[u8] = &[2, 4, 0x05, 0xb4, 1, 3, 3, 6]; // MSS=1460, NOP, WS=6
    let obs = build_obs(ObsInput {
        version: IpVersion::V6,
        ip_hdr_len: 40,
        raw_ttl: 128,
        window: 65535,
        olen: 0,
        options: buf,
        quirks: QuirkSet::EMPTY,
        pclass: PayloadSize::Zero,
    });
    assert_eq!(obs.version, IpVersion::V6);
    assert_eq!(obs.mss, Some(1460));
    assert_eq!(obs.wscale, Some(6));
}
