//! Filter by subnet.

use pnet::ipnetwork::{IpNetwork, Ipv4Network, Ipv6Network};
use std::net::IpAddr;

/// Subnet filter configuration (CIDR notation)
///
/// Filters packets based on subnet membership using CIDR notation.
/// Supports both IPv4 and IPv6 subnets.
///
/// # Examples
///
/// ```text
/// // Allow only private networks
/// let filter = SubnetFilter::new()
///     .allow("192.168.0.0/16").unwrap()
///     .allow("10.0.0.0/8").unwrap();
///
/// // IPv6 subnet
/// let filter = SubnetFilter::new()
///     .allow("2001:db8::/32").unwrap();
/// ```
#[derive(Debug, Clone, Default)]
pub struct SubnetFilter {
    /// IPv4 subnets to match
    pub ipv4_subnets: Vec<Ipv4Network>,
    /// IPv6 subnets to match
    pub ipv6_subnets: Vec<Ipv6Network>,
    /// Match the source address
    pub check_source: bool,
    /// Match the destination address
    pub check_destination: bool,
}

impl SubnetFilter {
    /// Create a new subnet filter that checks both source and destination by default
    pub fn new() -> Self {
        Self { check_source: true, check_destination: true, ..Default::default() }
    }

    /// Add a subnet in CIDR notation
    ///
    /// # Errors
    ///
    /// Returns an error if the CIDR notation is invalid
    ///
    /// # Examples
    ///
    /// ```text
    /// let filter = SubnetFilter::new()
    ///     .allow("192.168.1.0/24").unwrap();
    /// ```
    pub fn allow(mut self, cidr: &str) -> Result<Self, String> {
        let network: IpNetwork = cidr.parse().map_err(|e| format!("Invalid CIDR: {e}"))?;
        match network {
            IpNetwork::V4(v4) => self.ipv4_subnets.push(v4),
            IpNetwork::V6(v6) => self.ipv6_subnets.push(v6),
        }
        Ok(self)
    }

    /// Add multiple subnets
    ///
    /// # Errors
    ///
    /// Returns an error if any CIDR notation is invalid
    ///
    /// # Examples
    ///
    /// ```text
    /// let filter = SubnetFilter::new()
    ///     .allow_list(vec!["192.168.0.0/16", "10.0.0.0/8", "172.16.0.0/12"])
    ///     .unwrap();
    /// ```
    pub fn allow_list(mut self, cidrs: Vec<&str>) -> Result<Self, String> {
        for cidr in cidrs {
            self = self.allow(cidr)?;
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

    /// Check if packet matches subnet filter
    ///
    /// # Returns
    ///
    /// `true` if either source or destination IP is in any of the subnets (if enabled)
    pub fn matches(&self, src_ip: &IpAddr, dst_ip: &IpAddr) -> bool {
        (self.check_source && self.contains(src_ip))
            || (self.check_destination && self.contains(dst_ip))
    }

    fn contains(&self, ip: &IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => self.ipv4_subnets.iter().any(|net| net.contains(*v4)),
            IpAddr::V6(v6) => self.ipv6_subnets.iter().any(|net| net.contains(*v6)),
        }
    }
}
