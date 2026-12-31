/// From an MSS to an MTU.
pub mod extractor;
/// What is observed: [`ObservableMtu`].
pub mod observable;

pub use extractor::mtu_from_mss;
pub use observable::ObservableMtu;
