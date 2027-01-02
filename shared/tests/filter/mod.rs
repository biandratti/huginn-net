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

/// A list is for its own side only, and is added to the ports that were there.
#[test]
fn test_port_lists_of_each_side() {
    let source = PortFilter::new().source(53).source_list(vec![1000, 2000]);
    let destination = PortFilter::new()
        .destination(53)
        .destination_list(vec![1000, 2000]);
    for port in [53, 1000, 2000] {
        assert!(source.matches(port, 9), "source {port}");
        assert!(!source.matches(9, port), "source {port}");
        assert!(destination.matches(9, port), "destination {port}");
        assert!(!destination.matches(port, 9), "destination {port}");
    }
    assert!(!source.matches(1500, 9));
    assert!(!destination.matches(9, 1500));
}

/// A filter taken as empty by mistake would let everything pass.
#[test]
fn test_one_entry_of_any_kind_is_enough_to_filter() {
    let new = FilterConfig::new;
    let port = PortFilter::new;
    for filter in [
        port().source(1),
        port().source_range(1..2),
        port().destination(1),
        port().destination_range(1..2),
    ] {
        assert!(!passes(&new().with_port_filter(filter.clone())), "{filter:?}");
    }
    for address in ["172.16.0.1", "2001:db8::1"] {
        let filter = IpFilter::new().allow(address);
        let filter = filter.unwrap_or_else(|e| panic!("{e}"));
        assert!(!passes(&new().with_ip_filter(filter)), "{address}");
    }
    for subnet in ["172.16.0.0/12", "2001:db8::/32"] {
        let filter = SubnetFilter::new().allow(subnet);
        let filter = filter.unwrap_or_else(|e| panic!("{e}"));
        assert!(!passes(&new().with_subnet_filter(filter)), "{subnet}");
    }
}

#[test]
fn test_a_subnet_of_one_side_only() {
    let subnet = |cidr| {
        SubnetFilter::new()
            .allow(cidr)
            .unwrap_or_else(|e| panic!("{e}"))
    };
    let passes = |filter| passes(&FilterConfig::new().with_subnet_filter(filter));
    let (client, server) = ("192.168.0.0/16", "10.0.0.0/8");

    assert!(passes(subnet(client).source_only()));
    assert!(!passes(subnet(server).source_only()));
    assert!(passes(subnet(server).destination_only()));
    assert!(!passes(subnet(client).destination_only()));
    // The last one counts.
    assert!(passes(subnet(client).destination_only().source_only()));
    assert!(passes(subnet(server).source_only().destination_only()));
}
