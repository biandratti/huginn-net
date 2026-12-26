//! Filter by TCP port.

use std::ops::{Bound, RangeBounds};

/// Port filter configuration
///
/// Filters packets based on TCP source and/or destination ports.
/// Supports individual ports, ranges, and lists.
///
/// # Examples
///
/// ```text
/// // Single port
/// let filter = PortFilter::new().destination(443);
///
/// // Multiple ports
/// let filter = PortFilter::new().destination_list(vec![80, 443, 8080]);
///
/// // Port range
/// let filter = PortFilter::new().destination_range(8000..9000);
/// ```
#[derive(Debug, Clone, Default)]
pub struct PortFilter {
    /// Source ports to match
    pub source_ports: Vec<u16>,
    /// Destination ports to match
    pub destination_ports: Vec<u16>,
    /// Source port ranges (inclusive)
    pub source_ranges: Vec<(u16, u16)>,
    /// Destination port ranges (inclusive)
    pub destination_ranges: Vec<(u16, u16)>,
    /// Match the ports on either side of the packet? See [`Self::both_directions()`]
    pub both_directions: bool,
}

impl PortFilter {
    /// Create a new empty port filter
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a destination port
    ///
    /// # Examples
    ///
    /// ```text
    /// let filter = PortFilter::new().destination(443);
    /// ```
    pub fn destination(mut self, port: u16) -> Self {
        self.destination_ports.push(port);
        self
    }

    /// Add a source port
    ///
    /// # Examples
    ///
    /// ```text
    /// let filter = PortFilter::new().source(12345);
    /// ```
    pub fn source(mut self, port: u16) -> Self {
        self.source_ports.push(port);
        self
    }

    /// Add a destination port range: `8000..9000`, `8000..=9000`, `8000..`
    ///
    /// # Examples
    ///
    /// ```text
    /// let filter = PortFilter::new().destination_range(8000..9000);
    /// // Matches ports 8000 through 8999
    /// ```
    pub fn destination_range(mut self, range: impl RangeBounds<u16>) -> Self {
        self.destination_ranges.push(ends(&range));
        self
    }

    /// Add a source port range: `10000..20000`, `10000..=20000`, `10000..`
    ///
    /// # Examples
    ///
    /// ```text
    /// let filter = PortFilter::new().source_range(10000..20000);
    /// // Matches ports 10000 through 19999
    /// ```
    pub fn source_range(mut self, range: impl RangeBounds<u16>) -> Self {
        self.source_ranges.push(ends(&range));
        self
    }

    /// Add multiple destination ports
    ///
    /// # Examples
    ///
    /// ```text
    /// let filter = PortFilter::new().destination_list(vec![80, 443, 8080, 8443]);
    /// ```
    pub fn destination_list(mut self, ports: Vec<u16>) -> Self {
        self.destination_ports.extend(ports);
        self
    }

    /// Add multiple source ports
    ///
    /// # Examples
    ///
    /// ```text
    /// let filter = PortFilter::new().source_list(vec![12345, 54321, 9999]);
    /// ```
    pub fn source_list(mut self, ports: Vec<u16>) -> Self {
        self.source_ports.extend(ports);
        self
    }

    /// Match the packets of both directions of a connection
    ///
    /// Without it, `destination(80)` leaves out what the server sends: its responses, SYN+ACK, MTU
    /// and uptime.
    pub fn both_directions(mut self) -> Self {
        self.both_directions = true;
        self
    }

    /// Whether it has no ports
    pub fn is_empty(&self) -> bool {
        self.source_ports.is_empty()
            && self.source_ranges.is_empty()
            && self.destination_ports.is_empty()
            && self.destination_ranges.is_empty()
    }

    /// Check if packet matches port filter
    ///
    /// # Returns
    ///
    /// `true` if the packet matches the filter criteria
    pub fn matches(&self, src_port: u16, dst_port: u16) -> bool {
        let source = |port| contains(&self.source_ports, &self.source_ranges, port);
        let destination = |port| contains(&self.destination_ports, &self.destination_ranges, port);

        if self.both_directions {
            [src_port, dst_port]
                .into_iter()
                .any(|port| source(port) || destination(port))
        } else {
            let any_source = self.source_ports.is_empty() && self.source_ranges.is_empty();
            let any_destination =
                self.destination_ports.is_empty() && self.destination_ranges.is_empty();
            (any_source || source(src_port)) && (any_destination || destination(dst_port))
        }
    }
}

/// Whether `port` is one of `ports` or in one of `ranges`, both ends included.
fn contains(ports: &[u16], ranges: &[(u16, u16)], port: u16) -> bool {
    ports.contains(&port)
        || ranges
            .iter()
            .any(|(start, end)| (*start..=*end).contains(&port))
}

/// The first and last port of `range`. The first is after the last if it is empty.
fn ends(range: &impl RangeBounds<u16>) -> (u16, u16) {
    const EMPTY: (u16, u16) = (1, 0);
    let start = match range.start_bound() {
        Bound::Included(&port) => Some(port),
        Bound::Excluded(&port) => port.checked_add(1),
        Bound::Unbounded => Some(u16::MIN),
    };
    let end = match range.end_bound() {
        Bound::Included(&port) => Some(port),
        Bound::Excluded(&port) => port.checked_sub(1),
        Bound::Unbounded => Some(u16::MAX),
    };
    start.zip(end).unwrap_or(EMPTY)
}
