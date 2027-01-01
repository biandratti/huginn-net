use linked_hash_map::LinkedHashMap;
use std::hash::Hash;
use std::time::{Duration, Instant};

/// Connections by key, the oldest first. Returns every one that it drops.
pub struct Connections<K: Eq + Hash, C> {
    entries: LinkedHashMap<K, Entry<C>>,
    max_connections: usize,
    max_age: Duration,
}

struct Entry<C> {
    connection: C,
    since: Instant,
}

impl<K: Eq + Hash, C> Connections<K, C> {
    /// At most `max_connections`, each for `max_age`.
    pub fn new(max_connections: usize, max_age: Duration) -> Self {
        Self { entries: LinkedHashMap::new(), max_connections, max_age }
    }

    /// Connections not too old.
    pub fn count(&self) -> usize {
        self.entries
            .values()
            .filter(|entry| entry.since.elapsed() <= self.max_age)
            .count()
    }

    /// The connection, if not too old.
    pub fn get_mut(&mut self, key: &K) -> Option<&mut C> {
        let max_age = self.max_age;
        self.entries
            .get_mut(key)
            .filter(|entry| entry.since.elapsed() <= max_age)
            .map(|entry| &mut entry.connection)
    }

    /// Adds or replaces a connection. Calls `expired` with each one dropped because it is too old, and
    /// returns the oldest of the others if there was no room for it.
    #[must_use]
    pub fn insert(&mut self, key: K, connection: C, mut expired: impl FnMut(C)) -> Option<C> {
        let now = Instant::now();
        // All have the same maximum age, so the first is the first to be too old.
        while self
            .entries
            .front()
            .is_some_and(|(_, entry)| now.duration_since(entry.since) > self.max_age)
        {
            if let Some((_, entry)) = self.entries.pop_front() {
                expired(entry.connection);
            }
        }
        self.entries.insert(key, Entry { connection, since: now });
        if self.entries.len() <= self.max_connections {
            return None;
        }
        self.entries.pop_front().map(|(_, entry)| entry.connection)
    }

    /// Counts the age of a connection from now, unless it is too old.
    pub fn renew(&mut self, key: &K) {
        if self.get_mut(key).is_some() {
            if let Some(entry) = self.entries.get_refresh(key) {
                entry.since = Instant::now();
            }
        }
    }

    /// Removes a connection, also if it is too old.
    pub fn remove(&mut self, key: &K) -> Option<C> {
        self.entries.remove(key).map(|entry| entry.connection)
    }

    /// Removes a connection. `None` if it is too old.
    pub fn take(&mut self, key: &K) -> Option<C> {
        let entry = self.entries.remove(key)?;
        (entry.since.elapsed() <= self.max_age).then_some(entry.connection)
    }

    /// Removes every connection, also the ones that are too old.
    pub fn drain(&mut self) -> impl Iterator<Item = C> {
        std::mem::take(&mut self.entries)
            .into_iter()
            .map(|(_, entry)| entry.connection)
    }
}
