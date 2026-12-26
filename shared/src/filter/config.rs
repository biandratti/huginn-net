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
///     .with_port_filter(PortFilter::new().destination(443).both_directions())
///     .with_subnet_filter(
///         SubnetFilter::new()
///             .allow("192.168.0.0/16")?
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
    ///     .with_port_filter(PortFilter::new().destination(443).both_directions());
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
    ///             .allow("8.8.8.8")?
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
    ///             .allow("192.168.0.0/16")?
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
    /// - An empty filter counts as not configured. Without filters, all packets pass
    /// - In Allow mode: packet must match ALL configured filters
    /// - In Deny mode: packet must NOT match ALL configured filters
    pub fn should_process(
        &self,
        src_ip: &IpAddr,
        dst_ip: &IpAddr,
        src_port: u16,
        dst_port: u16,
    ) -> bool {
        let port_filter = self.port_filter.as_ref().filter(|f| !f.is_empty());
        let ip_filter = self.ip_filter.as_ref().filter(|f| !f.is_empty());
        let subnet_filter = self.subnet_filter.as_ref().filter(|f| !f.is_empty());
        if port_filter.is_none() && ip_filter.is_none() && subnet_filter.is_none() {
            return true;
        }

        let all_match = port_filter.is_none_or(|f| f.matches(src_port, dst_port))
            && ip_filter.is_none_or(|f| f.matches(src_ip, dst_ip))
            && subnet_filter.is_none_or(|f| f.matches(src_ip, dst_ip));

        match self.mode {
            FilterMode::Allow => all_match,
            FilterMode::Deny => !all_match,
        }
    }
}
