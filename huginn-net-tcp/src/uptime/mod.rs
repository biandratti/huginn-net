//! Uptime of a host from its TCP timestamps, as p0f estimates it (`check_ts_tcp` in `fp_tcp.c`).
//!
//! The clock of a host is measured between its SYN, or SYN+ACK, and a later packet of the same
//! connection. The uptime is the value of the timestamp divided by that clock.
//!
//! It is real only if the timestamps start at zero when the host does. RFC 7323 (sections 5.4 and
//! 7.1) recommends to add a random offset to them in each connection, and current systems do: their
//! uptime is a random number. For the same reason packets of different connections are not compared.

pub mod calculator;
pub(crate) mod clock;
/// What is observed: [`ObservableUptime`].
pub mod observable;

pub(crate) use clock::Clock;
pub use clock::TcpTimestamp;
pub use observable::ObservableUptime;
