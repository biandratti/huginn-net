//! Filter by IP address.

use crate::shared::pool::InvalidConfig;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// IP address filter configuration
///
/// Filters packets based on specific IPv4 or IPv6 addresses.
///
/// # Examples
///
/// ```text
/// let filter = IpFilter::new()
///     .allow("8.8.8.8")?
///     .allow("2001:4860:4860::8888")?;
/// ```
#[derive(Debug, Clone)]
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

impl Default for IpFilter {
    fn default() -> Self {
        Self {
            ipv4_addresses: Vec::new(),
            ipv6_addresses: Vec::new(),
            check_source: true,
            check_destination: true,
        }
    }
}

impl IpFilter {
    /// Create a new IP filter that checks both source and destination by default
    pub fn new() -> Self {
        Self::default()
    }

    /// Add an IP address (auto-detects IPv4/IPv6)
    ///
    /// # Errors
    ///
    /// [`InvalidConfig::IpAddress`] if the text is not an IP address
    ///
    /// # Examples
    ///
    /// ```text
    /// let filter = IpFilter::new()
    ///     .allow("192.168.1.1")?
    ///     .allow("2001:db8::1")?;
    /// ```
    pub fn allow(mut self, ip: &str) -> Result<Self, InvalidConfig> {
        match ip.parse() {
            Ok(IpAddr::V4(v4)) => self.ipv4_addresses.push(v4),
            Ok(IpAddr::V6(v6)) => self.ipv6_addresses.push(v6),
            Err(_) => return Err(InvalidConfig::IpAddress(ip.to_string())),
        }
        Ok(self)
    }

    /// Add multiple IP addresses
    ///
    /// # Errors
    ///
    /// [`InvalidConfig::IpAddress`] with the first text that is not an IP address
    ///
    /// # Examples
    ///
    /// ```text
    /// let filter = IpFilter::new()
    ///     .allow_list(vec!["8.8.8.8", "1.1.1.1", "2001:4860:4860::8888"])?;
    /// ```
    pub fn allow_list(mut self, ips: Vec<&str>) -> Result<Self, InvalidConfig> {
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

    /// Whether it has no addresses
    pub fn is_empty(&self) -> bool {
        self.ipv4_addresses.is_empty() && self.ipv6_addresses.is_empty()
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
