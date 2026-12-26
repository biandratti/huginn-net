//! `shared::connections` tests.

use crate::lib::shared::connections::Connections;
use std::thread;
use std::time::Duration;

const LONG: Duration = Duration::from_secs(60);

#[test]
fn test_the_oldest_is_forgotten_to_make_room() {
    let mut connections = Connections::new(2, LONG);
    assert_eq!(connections.insert(1, 'a'), None);
    assert_eq!(connections.insert(2, 'b'), None);
    assert_eq!(connections.insert(3, 'c'), Some('a'));
    assert_eq!(connections.insert(4, 'd'), Some('b'));
    assert_eq!(connections.count(), 2);
    assert!(connections.get_mut(&1).is_none());
    assert_eq!(connections.get_mut(&3), Some(&mut 'c'));
}

#[test]
fn test_the_same_key_forgets_no_other() {
    let mut connections = Connections::new(2, LONG);
    let _ = connections.insert(1, 'a');
    let _ = connections.insert(2, 'b');
    assert_eq!(connections.insert(1, 'c'), None);
    assert_eq!(connections.count(), 2);
    assert_eq!(connections.insert(3, 'd'), Some('b'));
    assert_eq!(connections.get_mut(&1), Some(&mut 'c'));
}

#[test]
fn test_a_removed_connection_leaves_room() {
    let mut connections = Connections::new(2, LONG);
    let _ = connections.insert(1, 'a');
    let _ = connections.insert(2, 'b');
    assert_eq!(connections.remove(&2), Some('b'));
    assert_eq!(connections.insert(3, 'c'), None);
}

#[test]
fn test_a_connection_that_is_too_old_is_not_forgotten_for_another() {
    let mut connections = Connections::new(1, Duration::from_millis(1));
    let _ = connections.insert(1, 'a');
    thread::sleep(Duration::from_millis(5));
    assert_eq!(connections.count(), 0);
    let _ = connections.insert(2, 'b');
    thread::sleep(Duration::from_millis(5));
    assert_eq!(connections.insert(3, 'c'), None);
}
