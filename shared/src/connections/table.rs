use std::hash::Hash;
use std::time::Duration;
use ttl_cache::TtlCache;

/// A `TtlCache` that returns the connection it evicts.
pub struct Connections<K: Eq + Hash, C> {
    cache: TtlCache<K, C>,
    max_age: Duration,
}

impl<K: Eq + Hash + Clone, C> Connections<K, C> {
    /// At most `max_connections`, each for `max_age`.
    pub fn new(max_connections: usize, max_age: Duration) -> Self {
        Self { cache: TtlCache::new(max_connections), max_age }
    }

    /// Connections not too old.
    pub fn count(&mut self) -> usize {
        // `iter` drops the old ones first, and its size is exact.
        self.cache.iter().size_hint().0
    }

    /// The connection, if not too old.
    pub fn get_mut(&mut self, key: &K) -> Option<&mut C> {
        self.cache.get_mut(key)
    }

    /// Adds or replaces a connection. Returns the oldest if it was evicted.
    #[must_use]
    pub fn insert(&mut self, key: K, connection: C) -> Option<C> {
        let is_full = self.count() >= self.cache.capacity();
        let evicted = if is_full && !self.cache.contains_key(&key) {
            self.remove_oldest()
        } else {
            None
        };
        self.cache.insert(key, connection, self.max_age);
        evicted
    }

    /// Counts the age of a connection from now.
    pub fn renew(&mut self, key: &K) {
        if let Some(connection) = self.cache.remove(key) {
            self.cache.insert(key.clone(), connection, self.max_age);
        }
    }

    /// Removes a connection.
    pub fn remove(&mut self, key: &K) -> Option<C> {
        self.cache.remove(key)
    }

    fn remove_oldest(&mut self) -> Option<C> {
        let oldest = self.cache.iter().next().map(|(key, _)| key.clone())?;
        self.cache.remove(&oldest)
    }
}
