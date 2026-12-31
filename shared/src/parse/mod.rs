//! What every parser gives back, besides the data of its protocol.

mod malformed;
mod parsed;

pub use malformed::Malformed;
pub use parsed::Parsed;
