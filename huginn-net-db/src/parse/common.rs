//! Parsers and macros shared by the TCP and HTTP branches of [`super`].

use crate::database::{Label, Type};
use nom::branch::alt;
#[cfg(any(feature = "tcp", feature = "http"))]
use nom::bytes::complete::take_while1;
use nom::bytes::complete::{tag, take_until};
#[cfg(any(feature = "tcp", feature = "http"))]
use nom::character::complete::{alphanumeric1, space0};
#[cfg(any(feature = "tcp", feature = "http"))]
use nom::combinator::all_consuming;
use nom::combinator::{map, opt, rest, verify};
#[cfg(any(feature = "tcp", feature = "http"))]
use nom::multi::separated_list0;
use nom::sequence::preceded;
#[cfg(any(feature = "tcp", feature = "http"))]
use nom::sequence::separated_pair;
use nom::{IResult, Parser};

macro_rules! impl_from_str {
    ($ty:ty, $parse:ident) => {
        impl ::std::str::FromStr for $ty {
            type Err = $crate::error::DatabaseError;

            fn from_str(s: &str) -> ::std::result::Result<Self, Self::Err> {
                let (remaining, res) = $parse(s).map_err(|err| {
                    $crate::error::DatabaseError::Parse(format!(
                        "parse {} failed: {}, {}",
                        stringify!($ty),
                        s,
                        err
                    ))
                })?;

                if !remaining.is_empty() {
                    Err($crate::error::DatabaseError::Parse(format!(
                        "parse {} failed, remaining: {}",
                        stringify!($ty),
                        remaining
                    )))
                } else {
                    Ok(res)
                }
            }
        }
    };
}

#[cfg(any(feature = "tcp", feature = "http"))]
pub(crate) use impl_from_str;

#[cfg(any(feature = "tcp", feature = "http"))]
macro_rules! str_parser {
    ($name:ident, $ty:ty, $parse:ident) => {
        #[doc = concat!("Reads a [`", stringify!($ty), "`] as the database writes it.")]
        ///
        /// # Errors
        /// If it cannot be read, or there is something after it.
        pub fn $name(s: &str) -> ::std::result::Result<$ty, $crate::error::DatabaseError> {
            let (remaining, value) = $parse(s).map_err(|err| {
                $crate::error::DatabaseError::Parse(format!(
                    "parse {} failed: {}, {}",
                    stringify!($ty),
                    s,
                    err
                ))
            })?;
            if !remaining.is_empty() {
                Err($crate::error::DatabaseError::Parse(format!(
                    "parse {} failed, remaining: {}",
                    stringify!($ty),
                    remaining
                )))
            } else {
                Ok(value)
            }
        }
    };
}
#[cfg(any(feature = "tcp", feature = "http"))]
pub(crate) use str_parser;

impl_from_str!(Label, parse_label);
impl_from_str!(Type, parse_type);

/// A `name = value` line.
#[cfg(any(feature = "tcp", feature = "http"))]
pub(super) fn parse_named_value(input: &str) -> IResult<&str, (&str, &str)> {
    separated_pair(
        take_while1(|c: char| c.is_ascii_alphabetic() || c == '_'),
        (space0, tag("="), space0),
        rest,
    )
    .parse(input)
}

/// The value of `classes`.
#[cfg(any(feature = "tcp", feature = "http"))]
pub(super) fn parse_classes(input: &str) -> IResult<&str, Vec<String>> {
    all_consuming(separated_list0(
        tag(","),
        preceded(space0, alphanumeric1).map(|class: &str| class.to_string()),
    ))
    .parse(input)
}

pub(super) fn parse_label(input: &str) -> IResult<&str, Label> {
    let (input, (ty, _, class, _, name, flavor)) = (
        parse_type,
        tag(":"),
        alt((map(tag("!"), |_| None), map(take_until(":"), |s: &str| Some(s.to_string())))),
        tag(":"),
        verify(take_until(":"), |name: &str| !name.is_empty()),
        opt(preceded(tag(":"), rest)),
    )
        .parse(input)?;

    Ok((
        input,
        Label {
            ty,
            class,
            name: name.to_string(),
            flavor: flavor.filter(|f| !f.is_empty()).map(String::from),
        },
    ))
}

pub(super) fn parse_type(input: &str) -> IResult<&str, Type> {
    alt((tag("s").map(|_| Type::Specified), tag("g").map(|_| Type::Generic))).parse(input)
}
