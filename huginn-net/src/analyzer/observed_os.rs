//! SYN OS remembered for later HTTP `NAT_APP_UA` checks.
//!
//! Key is `(ip, port)`, this connection. No IP-only index. Not the TCP
//! `ConnectionTracker` (30 s per connection). Lives in the umbrella.

use huginn_net_http::ObservedOs;
use std::net::IpAddr;
use std::time::Duration;
use ttl_cache::TtlCache;

/// As long as an HTTP connection is followed: a SYN that is useful for this request is still in the
/// HTTP cache.
const OBSERVED_OS_TTL: Duration = Duration::from_secs(60);

pub struct ObservedOsCache {
    by_connection: TtlCache<(IpAddr, u16), String>,
    max_age: Duration,
}

impl ObservedOsCache {
    pub fn new(capacity: usize) -> Self {
        Self::with_max_age(capacity, OBSERVED_OS_TTL)
    }

    /// Each OS is kept for `max_age`.
    pub fn with_max_age(capacity: usize, max_age: Duration) -> Self {
        Self { by_connection: TtlCache::new(capacity), max_age }
    }

    /// The OS of a SYN. `None` forgets the one of an earlier connection from the same port.
    pub fn remember(&mut self, ip: IpAddr, port: u16, name: Option<String>) {
        match name {
            Some(name) => {
                self.by_connection.insert((ip, port), name, self.max_age);
            }
            None => {
                self.by_connection.remove(&(ip, port));
            }
        }
    }

    /// Counts the age from now: the connection is still in use.
    pub fn renew(&mut self, ip: IpAddr, port: u16) {
        if let Some(name) = self.by_connection.remove(&(ip, port)) {
            self.by_connection.insert((ip, port), name, self.max_age);
        }
    }

    pub fn lookup(&mut self, ip: IpAddr, port: u16) -> Option<ObservedOs> {
        self.by_connection
            .get(&(ip, port))
            .cloned()
            .map(|name| ObservedOs { name })
    }
}
