//! [`Parsed`]: the answer of every parser to data that may not have arrived whole.

/// What a parser found at the start of the data. Data that is broken, or of another protocol, is an
/// error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Parsed<T> {
    /// All of it has arrived.
    Complete(T),
    /// Its end has not arrived: call again with more data.
    Incomplete,
}

impl<T> Parsed<T> {
    /// Applies `convert` to a complete one.
    pub fn map<O>(self, convert: impl FnOnce(T) -> O) -> Parsed<O> {
        match self {
            Self::Complete(value) => Parsed::Complete(convert(value)),
            Self::Incomplete => Parsed::Incomplete,
        }
    }
}
