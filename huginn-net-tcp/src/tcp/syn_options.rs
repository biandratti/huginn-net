//! Raw TCP options parser.
//!
//! Provides [`parse_options_raw`] for decoding TCP options from raw bytes (TLV encoding, RFC 9293, 3.2).
//! Pair it with [`crate::ttl::calculate_ttl`] and [`crate::window_size::detect_win_multi`]
//! to assemble a complete [`crate::observable::P0fTcp`].

use crate::shared::parse::Malformed;
use crate::tcp::{Quirk, QuirkSet, TcpOption};
use pnet::packet::tcp::{
    TcpOptionNumber,
    TcpOptionNumbers::{EOL, MSS, NOP, SACK, SACK_PERMITTED, TIMESTAMPS, WSCALE},
    TcpOptionPacket,
};

/// The options of a TCP header, of any packet.
#[derive(Debug, Clone, PartialEq)]
pub struct TcpOptions {
    /// The options in order. The last one can be cut off, or have a length that makes no sense.
    pub olayout: Vec<TcpOption>,
    /// Maximum Segment Size, if the MSS option was present.
    pub mss: Option<u16>,
    /// Window Scale factor, if the WS option was present.
    pub wscale: Option<u8>,
    /// The sender's timestamp, if the Timestamps option was present.
    pub timestamp: Option<u32>,
    /// The p0f quirks of the options, those of a repeated option added up: `ts1-`, `ts2+`,
    /// `opt+`, `exws` and `bad`. p0f only counts `ts2+` in a SYN.
    pub quirks: QuirkSet,
    /// The options that are cut off or declare a wrong length (p0f quirk `bad`), with their
    /// position in `olayout`. If the end of one is not known, its content is all that follows.
    pub malformed: Vec<Malformed>,
}

/// The option at the start of some options.
struct RawOption<'a> {
    kind: TcpOptionNumber,
    /// Its bytes and the ones after it. `None` if it is cut off, or its size cannot be known.
    split: Option<(&'a [u8], &'a [u8])>,
    /// Whether it declares another size than the one it has.
    has_wrong_size: bool,
}

impl<'a> RawOption<'a> {
    /// `None` if there are no more options.
    fn first(options: &'a [u8]) -> Option<Self> {
        let option = TcpOptionPacket::new(options)?;
        let kind = option.get_number();
        let declared = option.get_length_raw().first().copied();
        let size = match kind {
            EOL | NOP => Some(1),
            SACK_PERMITTED => Some(2),
            WSCALE => Some(3),
            MSS => Some(4),
            TIMESTAMPS => Some(10),
            SACK => declared.filter(|size| (10..=34).contains(size)),
            _ => declared.filter(|size| (2..=40).contains(size)),
        };
        Some(Self {
            kind,
            split: size.and_then(|size| options.split_at_checked(usize::from(size))),
            has_wrong_size: !matches!(kind, EOL | NOP) && declared != size,
        })
    }
}

/// The sender's timestamp, the same as [`parse_options_raw`] gives, without the other options.
#[cfg(feature = "uptime")]
#[doc(hidden)]
pub fn parse_timestamp(mut options: &[u8]) -> Option<u32> {
    let mut timestamp = None;
    while let Some(RawOption { kind, split: Some((bytes, rest)), .. }) = RawOption::first(options) {
        match (kind, bytes) {
            (EOL, _) => break,
            (TIMESTAMPS, &[_, _, own0, own1, own2, own3, ..]) => {
                timestamp = Some(u32::from_be_bytes([own0, own1, own2, own3]));
            }
            _ => {}
        }
        options = rest;
    }
    timestamp
}

/// Parses raw TCP options bytes (TLV encoding, RFC 9293, 3.2), as p0f does.
///
/// Two differences: every option is read, while p0f stops after 24 and reports `bad`; and `opt+`
/// also counts the very last byte, which p0f skips.
///
/// `buf` must be pre-trimmed to the valid option bytes length (i.e. `tcp_data_offset * 4 - 20`).
///
/// An option of a known size that declares another one is read with its known size. Reading stops
/// at an option that is cut off, or whose size cannot be known.
///
/// # Example
///
/// ```rust
/// use huginn_net_tcp::syn_options::parse_options_raw;
/// use huginn_net_tcp::tcp::TcpOption;
///
/// let options: &[u8] = &[
///     2, 4, 0x05, 0xb4,               // MSS = 1460
///     1,                              // NOP
///     3, 3, 6,                        // WS = 6
///     1, 1,                           // NOP NOP
///     8, 10, 0, 0, 0, 1, 0, 0, 0, 0,  // Timestamps
///     4, 2,                           // SACK permitted
/// ];
/// let parsed = parse_options_raw(options);
/// assert_eq!(parsed.mss, Some(1460));
/// assert_eq!(parsed.wscale, Some(6));
/// assert!(parsed.olayout.contains(&TcpOption::TS));
/// ```
pub fn parse_options_raw(buf: &[u8]) -> TcpOptions {
    let mut parsed = TcpOptions {
        olayout: Vec::with_capacity(8),
        mss: None,
        wscale: None,
        timestamp: None,
        quirks: QuirkSet::EMPTY,
        malformed: Vec::new(),
    };
    let mut remaining = buf;

    while let Some(RawOption { kind, split, has_wrong_size }) = RawOption::first(remaining) {
        let layout = match kind {
            EOL => {
                let Some((_, padding)) = split else {
                    break;
                };
                parsed.olayout.push(TcpOption::Eol(padding.len() as u8));
                if padding.iter().any(|&byte| byte != 0) {
                    parsed.quirks.insert(Quirk::TrailinigNonZero);
                }
                break;
            }
            NOP => TcpOption::Nop,
            MSS => TcpOption::Mss,
            WSCALE => TcpOption::Ws,
            SACK_PERMITTED => TcpOption::Sok,
            SACK => TcpOption::Sack,
            TIMESTAMPS => TcpOption::TS,
            other => TcpOption::Unknown(other.0),
        };
        let position = parsed.olayout.len();
        parsed.olayout.push(layout);

        let Some((bytes, rest)) = split else {
            parsed
                .malformed
                .push(Malformed { position, content: remaining.to_vec() });
            break;
        };
        if has_wrong_size {
            parsed
                .malformed
                .push(Malformed { position, content: bytes.to_vec() });
        }
        match (kind, bytes) {
            (MSS, &[_, _, high, low]) => parsed.mss = Some(u16::from_be_bytes([high, low])),
            (WSCALE, &[_, _, scale]) => {
                parsed.wscale = Some(scale);
                if scale > 14 {
                    parsed.quirks.insert(Quirk::ExcessiveWindowScaling);
                }
            }
            (TIMESTAMPS, &[_, _, own0, own1, own2, own3, ref echo @ ..]) => {
                let timestamp = u32::from_be_bytes([own0, own1, own2, own3]);
                parsed.timestamp = Some(timestamp);
                if timestamp == 0 {
                    parsed.quirks.insert(Quirk::OwnTimestampZero);
                }
                if echo.iter().any(|&byte| byte != 0) {
                    parsed.quirks.insert(Quirk::PeerTimestampNonZero);
                }
            }
            _ => {}
        }
        remaining = rest;
    }

    if !parsed.malformed.is_empty() {
        parsed.quirks.insert(Quirk::OptBad);
    }
    parsed
}
