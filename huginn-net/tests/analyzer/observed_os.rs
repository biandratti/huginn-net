use huginn_net::analyzer::observed_os::ObservedOsCache;
use std::net::{IpAddr, Ipv4Addr};
use std::thread::sleep;
use std::time::Duration;

fn ip(a: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(10, 0, 0, a))
}

#[test]
fn exact_port_is_found() {
    let mut cache = ObservedOsCache::new(8);
    cache.remember(ip(1), 40000, Some("Linux".to_owned()));
    let found = match cache.lookup(ip(1), 40000) {
        Some(os) => os,
        None => panic!("connection hit"),
    };
    assert_eq!(found.name, "Linux");
}

#[test]
fn same_ip_other_port_is_missing() {
    let mut cache = ObservedOsCache::new(8);
    cache.remember(ip(1), 40000, Some("Windows".to_owned()));
    assert!(
        cache.lookup(ip(1), 50000).is_none(),
        "another port on the same IP is a different connection"
    );
}

#[test]
fn unknown_ip_is_missing() {
    let mut cache = ObservedOsCache::new(8);
    cache.remember(ip(1), 40000, Some("Linux".to_owned()));
    assert!(cache.lookup(ip(2), 40000).is_none());
}

#[test]
fn later_syn_does_not_overwrite_other_ports() {
    let mut cache = ObservedOsCache::new(8);
    cache.remember(ip(1), 40000, Some("Linux".to_owned()));
    cache.remember(ip(1), 40001, Some("Windows".to_owned()));
    assert_eq!(cache.lookup(ip(1), 40000).map(|o| o.name), Some("Linux".to_owned()));
    assert_eq!(cache.lookup(ip(1), 40001).map(|o| o.name), Some("Windows".to_owned()));
    assert!(cache.lookup(ip(1), 9).is_none());
}

#[test]
fn a_syn_without_a_match_forgets_the_earlier_connection() {
    let mut cache = ObservedOsCache::new(8);
    cache.remember(ip(1), 40000, Some("Linux".to_owned()));
    cache.remember(ip(1), 40000, None);
    assert!(cache.lookup(ip(1), 40000).is_none());
}

#[test]
fn renewed_while_the_connection_is_in_use() {
    let mut cache = ObservedOsCache::with_max_age(8, Duration::from_secs(1));
    cache.remember(ip(1), 40000, Some("Linux".to_owned()));
    cache.remember(ip(1), 40001, Some("Linux".to_owned()));
    sleep(Duration::from_millis(600));
    cache.renew(ip(1), 40000);
    sleep(Duration::from_millis(600));
    assert!(cache.lookup(ip(1), 40000).is_some());
    assert!(cache.lookup(ip(1), 40001).is_none());
}

#[test]
fn the_oldest_is_forgotten_to_make_room() {
    let mut cache = ObservedOsCache::new(2);
    for port in 40000..40003 {
        cache.remember(ip(1), port, Some("Linux".to_owned()));
    }
    assert!(cache.lookup(ip(1), 40000).is_none());
    assert!(cache.lookup(ip(1), 40001).is_some());
    assert!(cache.lookup(ip(1), 40002).is_some());
}
