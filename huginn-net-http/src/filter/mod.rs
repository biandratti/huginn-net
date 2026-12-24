//! Packet filters by port, IP and subnet, applied to raw bytes before full parsing.
//!
//! # Examples
//!
//! ```rust
//! use huginn_net_http::{FilterConfig, FilterMode, IpFilter, PortFilter, SubnetFilter};
//!
//! # fn main() -> Result<(), String> {
//! let filter = FilterConfig::new()
//!     .mode(FilterMode::Allow)
//!     .with_port_filter(PortFilter::new().destination_list(vec![443, 8443]))
//!     .with_ip_filter(IpFilter::new().allow("8.8.8.8")?.destination_only())
//!     .with_subnet_filter(SubnetFilter::new().allow("192.168.0.0/16")?.source_only());
//!
//! let (client, server) = ([192, 168, 1, 10].into(), [8, 8, 8, 8].into());
//! assert!(filter.should_process(&client, &server, 50000, 443));
//! assert!(!filter.should_process(&client, &server, 50000, 80));
//! # Ok(())
//! # }
//! ```

pub use crate::shared::filter::*;
