//! The port, IP and subnet filters together, and what to do with the packets that match.

use super::{IpFilter, PortFilter, SubnetFilter};
use std::net::IpAddr;

/// Filter mode: Allow (allowlist) or Deny (denylist)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FilterMode {
    /// Allow only matching packets (allowlist mode)
    #[default]
    Allow,
    /// Deny matching packets (denylist mode)
    Deny,
}

/// Combined filter configuration
///
/// Combines port, IP, and subnet filters with a filter mode (Allow/Deny).
/// All enabled filters must pass for a packet to be processed.
///
/// # Examples
///
/// ```text
/// let filter = FilterConfig::new()
///     .mode(FilterMode::Allow)
///     .with_port_filter(PortFilter::new().destination(443))
///     .with_subnet_filter(
///         SubnetFilter::new()
///             .allow("192.168.0.0/16")
///             .unwrap()
///     );
/// ```
#[derive(Debug, Clone, Default)]
pub struct FilterConfig {
    /// Ports to match, if any
    pub port_filter: Option<PortFilter>,
    /// IP addresses to match, if any
    pub ip_filter: Option<IpFilter>,
    /// Subnets to match, if any
    pub subnet_filter: Option<SubnetFilter>,
    /// What to do with the packets that match
    pub mode: FilterMode,
}

impl FilterConfig {
    /// Create a new empty filter configuration
    pub fn new() -> Self {
        Self::default()
    }

    /// Set filter mode (Allow/Deny)
    ///
    /// # Examples
    ///
    /// ```text
    /// // Allowlist mode (default) - only matching packets pass
    /// let filter = FilterConfig::new().mode(FilterMode::Allow);
    ///
    /// // Denylist mode - matching packets are blocked
    /// let filter = FilterConfig::new().mode(FilterMode::Deny);
    /// ```
    pub fn mode(mut self, mode: FilterMode) -> Self {
        self.mode = mode;
        self
    }

    /// Add port filter
    ///
    /// # Examples
    ///
    /// ```text
    /// let filter = FilterConfig::new()
    ///     .with_port_filter(PortFilter::new().destination(443));
    /// ```
    pub fn with_port_filter(mut self, filter: PortFilter) -> Self {
        self.port_filter = Some(filter);
        self
    }

    /// Add IP filter
    ///
    /// # Examples
    ///
    /// ```text
    /// let filter = FilterConfig::new()
    ///     .with_ip_filter(
    ///         IpFilter::new()
    ///             .allow("8.8.8.8")
    ///             .unwrap()
    ///     );
    /// ```
    pub fn with_ip_filter(mut self, filter: IpFilter) -> Self {
        self.ip_filter = Some(filter);
        self
    }

    /// Add subnet filter
    ///
    /// # Examples
    ///
    /// ```text
    /// let filter = FilterConfig::new()
    ///     .with_subnet_filter(
    ///         SubnetFilter::new()
    ///             .allow("192.168.0.0/16")
    ///             .unwrap()
    ///     );
    /// ```
    pub fn with_subnet_filter(mut self, filter: SubnetFilter) -> Self {
        self.subnet_filter = Some(filter);
        self
    }

    /// Check if packet should be processed based on filters (userspace filtering)
    ///
    /// This method performs filtering in userspace after packets reach the application.
    /// It extracts IP addresses and ports from packet headers and applies the configured
    /// filters (port, IP, subnet) according to the filter mode (Allow/Deny).
    ///
    /// # Returns
    ///
    /// - `true`: Packet passes all filters (should be processed)
    /// - `false`: Packet blocked by filters (should be dropped)
    ///
    /// # Logic
    ///
    /// - If no filters are configured, all packets pass
    /// - In Allow mode: packet must match ALL configured filters
    /// - In Deny mode: packet must NOT match ALL configured filters
    pub fn should_process(
        &self,
        src_ip: &IpAddr,
        dst_ip: &IpAddr,
        src_port: u16,
        dst_port: u16,
    ) -> bool {
        if self.port_filter.is_none() && self.ip_filter.is_none() && self.subnet_filter.is_none() {
            return true;
        }

        let ports = |filter: &PortFilter| filter.matches(src_port, dst_port);
        let ips = |filter: &IpFilter| filter.matches(src_ip, dst_ip);
        let subnets = |filter: &SubnetFilter| filter.matches(src_ip, dst_ip);
        let all_match = self.port_filter.as_ref().is_none_or(ports)
            && self.ip_filter.as_ref().is_none_or(ips)
            && self.subnet_filter.as_ref().is_none_or(subnets);

        match self.mode {
            FilterMode::Allow => all_match,
            FilterMode::Deny => !all_match,
        }
    }
}
