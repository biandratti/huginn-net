//! `shared::connections` tests.

use crate::lib::shared::connections::Connections;
use std::thread;
use std::time::Duration;

const LONG: Duration = Duration::from_secs(60);

#[test]
fn test_the_oldest_is_forgotten_to_make_room() {
    let mut connections = Connections::new(2, LONG);
    assert_eq!(connections.insert(1, 'a', drop), None);
    assert_eq!(connections.insert(2, 'b', drop), None);
    assert_eq!(connections.insert(3, 'c', drop), Some('a'));
    assert_eq!(connections.insert(4, 'd', drop), Some('b'));
    assert_eq!(connections.count(), 2);
    assert!(connections.get_mut(&1).is_none());
    assert_eq!(connections.get_mut(&3), Some(&mut 'c'));
}

#[test]
fn test_the_same_key_forgets_no_other() {
    let mut connections = Connections::new(2, LONG);
    let _ = connections.insert(1, 'a', drop);
    let _ = connections.insert(2, 'b', drop);
    assert_eq!(connections.insert(1, 'c', drop), None);
    assert_eq!(connections.count(), 2);
    assert_eq!(connections.insert(3, 'd', drop), Some('b'));
    assert_eq!(connections.get_mut(&1), Some(&mut 'c'));
}

#[test]
fn test_a_removed_connection_leaves_room() {
    let mut connections = Connections::new(2, LONG);
    let _ = connections.insert(1, 'a', drop);
    let _ = connections.insert(2, 'b', drop);
    assert_eq!(connections.remove(&2), Some('b'));
    assert_eq!(connections.insert(3, 'c', drop), None);
}

#[test]
fn test_a_connection_that_is_too_old_is_not_forgotten_for_another() {
    let mut connections = Connections::new(1, Duration::from_millis(1));
    let _ = connections.insert(1, 'a', drop);
    thread::sleep(Duration::from_millis(5));
    assert_eq!(connections.count(), 0);
    let _ = connections.insert(2, 'b', drop);
    thread::sleep(Duration::from_millis(5));
    assert_eq!(connections.insert(3, 'c', drop), None);
}

#[test]
fn test_every_connection_dropped_is_returned() {
    let mut connections = Connections::new(3, Duration::from_millis(250));
    let _ = connections.insert(1, 'a', drop);
    let _ = connections.insert(2, 'b', drop);
    thread::sleep(Duration::from_millis(300));
    assert!(connections.get_mut(&1).is_none());
    let mut old = Vec::new();
    assert_eq!(connections.insert(3, 'c', |connection| old.push(connection)), None);
    assert_eq!(old, ['a', 'b']);
    let _ = connections.insert(4, 'd', drop);
    assert_eq!(connections.drain().collect::<Vec<_>>(), ['c', 'd']);
    assert_eq!(connections.drain().count(), 0);
}

#[test]
fn test_a_connection_too_old_can_be_removed_but_not_renewed() {
    let mut connections = Connections::new(2, Duration::from_millis(1));
    let _ = connections.insert(1, 'a', drop);
    thread::sleep(Duration::from_millis(5));
    connections.renew(&1);
    assert_eq!(connections.count(), 0);
    assert_eq!(connections.remove(&1), Some('a'));

    let _ = connections.insert(1, 'a', drop);
    thread::sleep(Duration::from_millis(5));
    assert_eq!(connections.take(&1), None);
    assert_eq!(connections.drain().count(), 0, "removed");
    let mut connections = Connections::new(2, LONG);
    let _ = connections.insert(1, 'a', drop);
    assert_eq!(connections.take(&1), Some('a'));
}

#[test]
fn test_a_renewed_connection_is_the_last_to_be_forgotten() {
    let mut connections = Connections::new(2, LONG);
    let _ = connections.insert(1, 'a', drop);
    let _ = connections.insert(2, 'b', drop);
    connections.renew(&1);
    assert_eq!(connections.insert(3, 'c', drop), Some('b'));
}
