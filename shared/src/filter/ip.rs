//! Filter by IP address.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// IP address filter configuration
///
/// Filters packets based on specific IPv4 or IPv6 addresses.
///
/// # Examples
///
/// ```text
/// let filter = IpFilter::new()
///     .allow("8.8.8.8")
///     .unwrap()
///     .allow("2001:4860:4860::8888")
///     .unwrap();
/// ```
#[derive(Debug, Clone, Default)]
pub struct IpFilter {
    /// IPv4 addresses to match
    pub ipv4_addresses: Vec<Ipv4Addr>,
    /// IPv6 addresses to match
    pub ipv6_addresses: Vec<Ipv6Addr>,
    /// Match the source address
    pub check_source: bool,
    /// Match the destination address
    pub check_destination: bool,
}

impl IpFilter {
    /// Create a new IP filter that checks both source and destination by default
    pub fn new() -> Self {
        Self { check_source: true, check_destination: true, ..Default::default() }
    }

    /// Add an IP address (auto-detects IPv4/IPv6)
    ///
    /// # Errors
    ///
    /// Returns an error if the IP address string is invalid
    ///
    /// # Examples
    ///
    /// ```text
    /// let filter = IpFilter::new()
    ///     .allow("192.168.1.1").unwrap()
    ///     .allow("2001:db8::1").unwrap();
    /// ```
    pub fn allow(mut self, ip: &str) -> Result<Self, String> {
        let addr: IpAddr = ip.parse().map_err(|e| format!("Invalid IP: {e}"))?;
        match addr {
            IpAddr::V4(v4) => self.ipv4_addresses.push(v4),
            IpAddr::V6(v6) => self.ipv6_addresses.push(v6),
        }
        Ok(self)
    }

    /// Add multiple IP addresses
    ///
    /// # Errors
    ///
    /// Returns an error if any IP address string is invalid
    ///
    /// # Examples
    ///
    /// ```text
    /// let filter = IpFilter::new()
    ///     .allow_list(vec!["8.8.8.8", "1.1.1.1", "2001:4860:4860::8888"])
    ///     .unwrap();
    /// ```
    pub fn allow_list(mut self, ips: Vec<&str>) -> Result<Self, String> {
        for ip in ips {
            self = self.allow(ip)?;
        }
        Ok(self)
    }

    /// Only check source addresses
    ///
    /// By default, both source and destination are checked.
    pub fn source_only(mut self) -> Self {
        self.check_source = true;
        self.check_destination = false;
        self
    }

    /// Only check destination addresses
    ///
    /// By default, both source and destination are checked.
    pub fn destination_only(mut self) -> Self {
        self.check_source = false;
        self.check_destination = true;
        self
    }

    /// Check if packet matches IP filter
    ///
    /// # Returns
    ///
    /// `true` if either source or destination IP matches (if enabled)
    pub fn matches(&self, src_ip: &IpAddr, dst_ip: &IpAddr) -> bool {
        (self.check_source && self.contains(src_ip))
            || (self.check_destination && self.contains(dst_ip))
    }

    fn contains(&self, ip: &IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => self.ipv4_addresses.contains(v4),
            IpAddr::V6(v6) => self.ipv6_addresses.contains(v6),
        }
    }
}
