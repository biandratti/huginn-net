//! `shared::filter` tests.

use crate::lib::shared::filter::{FilterConfig, FilterMode, IpFilter, PortFilter, SubnetFilter};
use crate::lib::shared::pool::InvalidConfig;
use std::net::{IpAddr, Ipv4Addr};

const CLIENT: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1));
const SERVER: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));

fn passes(filter: &FilterConfig) -> bool {
    filter.should_process(&CLIENT, &SERVER, 50_000, 80)
}

#[test]
fn test_default_filters_check_both_sides() {
    for address in ["192.168.1.1", "10.0.0.1"] {
        let filter = IpFilter::default()
            .allow(address)
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(filter.matches(&CLIENT, &SERVER), "{address}");
        let filter = SubnetFilter::default()
            .allow(&format!("{address}/32"))
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(filter.matches(&CLIENT, &SERVER), "{address}");
    }
}

/// The error has the text that is wrong, also in a list.
#[test]
fn test_what_is_not_an_address_or_a_subnet_is_an_error() {
    for text in ["", "a", "10.0.0", "10.0.0.256", "10.0.0.0/8"] {
        let expected = Some(InvalidConfig::IpAddress(text.to_string()));
        assert_eq!(IpFilter::new().allow(text).err(), expected);
        assert_eq!(IpFilter::new().allow_list(vec!["10.0.0.1", text]).err(), expected);
    }
    for text in ["", "a", "10.0.0/8", "10.0.0.0/33", "2001:db8::/129"] {
        let expected = Some(InvalidConfig::Subnet(text.to_string()));
        assert_eq!(SubnetFilter::new().allow(text).err(), expected);
        assert_eq!(
            SubnetFilter::new()
                .allow_list(vec!["10.0.0.0/8", text])
                .err(),
            expected
        );
    }
}

#[test]
fn test_empty_filters_block_nothing() {
    for mode in [FilterMode::Allow, FilterMode::Deny] {
        let empty = FilterConfig::new().mode(mode);
        for filter in [
            empty.clone().with_port_filter(PortFilter::new()),
            empty
                .clone()
                .with_port_filter(PortFilter::new().both_directions()),
            empty.clone().with_ip_filter(IpFilter::new()),
            empty.with_subnet_filter(SubnetFilter::new()),
        ] {
            assert!(passes(&filter), "{filter:?}");
        }
    }
}

#[test]
fn test_an_empty_filter_does_not_change_the_others() {
    let port = |port| {
        FilterConfig::new()
            .with_port_filter(PortFilter::new().destination(port))
            .with_ip_filter(IpFilter::new())
    };
    assert!(passes(&port(80)));
    assert!(!passes(&port(81)));
    assert!(!passes(&port(80).mode(FilterMode::Deny)));
    assert!(passes(&port(81).mode(FilterMode::Deny)));
}

#[test]
fn test_port_ranges_up_to_the_last_port() {
    let to = |filter: PortFilter, port| filter.matches(50_000, port);
    let from = |filter: PortFilter, port| filter.matches(port, 80);
    let new = PortFilter::new;

    assert!(to(new().destination_range(8000..=65_535), 65_535));
    assert!(to(new().destination_range(8000..), 65_535));
    assert!(to(new().destination_range(8000..9000), 8999));
    assert!(!to(new().destination_range(8000..9000), 9000));
    assert!(from(new().source_range(8000..=65_535), 65_535));
    assert!(!from(new().source_range(8000..), 7999));
}

#[test]
fn test_an_empty_range_matches_no_port() {
    for port in [0, 1, 65_535] {
        assert!(!PortFilter::new().destination_range(0..0).matches(1, port), "{port}");
        assert!(!PortFilter::new().source_range(0..0).matches(port, 1), "{port}");
    }
}
