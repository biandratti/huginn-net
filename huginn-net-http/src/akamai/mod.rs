/// From the frames or bytes of a connection to the fingerprint.
pub mod extractor;
pub use extractor::{extract_akamai_fingerprint, extract_akamai_fingerprint_from_bytes};
/// The fingerprint, as the bytes of a client arrive.
pub mod reader;
pub use reader::AkamaiReader;

use crate::http::names::pseudo;
use crate::shared::malformed::Malformed;
use std::fmt;

/// HTTP/2 SETTINGS parameter id: ids 1-6 from RFC 9113 section 6.5.2, 9 from RFC 9218 (its
/// registered name is `SETTINGS_NO_RFC7540_PRIORITIES`, hence the variant name).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SettingId {
    /// `SETTINGS_HEADER_TABLE_SIZE` (1).
    HeaderTableSize,
    /// `SETTINGS_ENABLE_PUSH` (2).
    EnablePush,
    /// `SETTINGS_MAX_CONCURRENT_STREAMS` (3).
    MaxConcurrentStreams,
    /// `SETTINGS_INITIAL_WINDOW_SIZE` (4).
    InitialWindowSize,
    /// `SETTINGS_MAX_FRAME_SIZE` (5).
    MaxFrameSize,
    /// `SETTINGS_MAX_HEADER_LIST_SIZE` (6).
    MaxHeaderListSize,
    /// `SETTINGS_NO_RFC7540_PRIORITIES` (9, RFC 9218).
    NoRfc7540Priorities,
    /// Any other one.
    Unknown(u16),
}

impl From<u16> for SettingId {
    fn from(id: u16) -> Self {
        match id {
            1 => Self::HeaderTableSize,
            2 => Self::EnablePush,
            3 => Self::MaxConcurrentStreams,
            4 => Self::InitialWindowSize,
            5 => Self::MaxFrameSize,
            6 => Self::MaxHeaderListSize,
            9 => Self::NoRfc7540Priorities,
            other => Self::Unknown(other),
        }
    }
}

impl fmt::Display for SettingId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HeaderTableSize => write!(f, "HEADER_TABLE_SIZE"),
            Self::EnablePush => write!(f, "ENABLE_PUSH"),
            Self::MaxConcurrentStreams => write!(f, "MAX_CONCURRENT_STREAMS"),
            Self::InitialWindowSize => write!(f, "INITIAL_WINDOW_SIZE"),
            Self::MaxFrameSize => write!(f, "MAX_FRAME_SIZE"),
            Self::MaxHeaderListSize => write!(f, "MAX_HEADER_LIST_SIZE"),
            Self::NoRfc7540Priorities => write!(f, "NO_RFC7540_PRIORITIES"),
            Self::Unknown(id) => write!(f, "UNKNOWN_{id}"),
        }
    }
}

impl SettingId {
    /// Convert to numeric ID for fingerprint generation
    #[must_use]
    pub const fn as_u16(self) -> u16 {
        match self {
            Self::HeaderTableSize => 1,
            Self::EnablePush => 2,
            Self::MaxConcurrentStreams => 3,
            Self::InitialWindowSize => 4,
            Self::MaxFrameSize => 5,
            Self::MaxHeaderListSize => 6,
            Self::NoRfc7540Priorities => 9,
            Self::Unknown(id) => id,
        }
    }
}

/// HTTP/2 Setting parameter (ID and value)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettingParameter {
    /// Which setting.
    pub id: SettingId,
    /// Its value.
    pub value: u32,
}

impl fmt::Display for SettingParameter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.id, self.value)
    }
}

/// HTTP/2 Priority information
///
/// Weight in HTTP/2 spec is 0-255, but represents 1-256 (add 1 to value)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Http2Priority {
    /// Stream that the priority is for.
    pub stream_id: u32,
    /// Whether it is the only stream that depends on `depends_on`.
    pub exclusive: bool,
    /// Stream it depends on. 0 is the root.
    pub depends_on: u32,
    /// Its weight as sent: 0 to 255, for 1 to 256.
    pub weight: u8,
}

impl fmt::Display for Http2Priority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "stream={}, exclusive={}, depends_on={}, weight={}",
            self.stream_id,
            self.exclusive,
            self.depends_on,
            u16::from(self.weight).saturating_add(1) // the byte + 1, so 1-256
        )
    }
}

/// Pseudo-header order in HTTP/2 HEADERS frame
///
/// Common orders observed in practice:
/// - Chrome/Edge: `:method`, `:authority`, `:scheme`, `:path`  → `m,a,s,p`
/// - Firefox:     `:method`, `:path`, `:authority`, `:scheme`  → `m,p,a,s`
/// - curl (no PRIORITY flag): `:method`, `:scheme`, `:authority`, `:path` → `m,s,a,p`
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PseudoHeader {
    /// `:method`.
    Method,
    /// `:path`.
    Path,
    /// `:authority`.
    Authority,
    /// `:scheme`.
    Scheme,
    /// `:status`, of a response.
    Status,
    /// Any other one, with its colon.
    Unknown(String),
}

impl From<&str> for PseudoHeader {
    fn from(s: &str) -> Self {
        match s {
            pseudo::METHOD => Self::Method,
            pseudo::PATH => Self::Path,
            pseudo::AUTHORITY => Self::Authority,
            pseudo::SCHEME => Self::Scheme,
            pseudo::STATUS => Self::Status,
            other => Self::Unknown(other.to_string()),
        }
    }
}

impl fmt::Display for PseudoHeader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Method => write!(f, "m"),
            Self::Path => write!(f, "p"),
            Self::Authority => write!(f, "a"),
            Self::Scheme => write!(f, "s"),
            Self::Status => write!(f, "st"),
            Self::Unknown(name) => write!(f, "?{name}"),
        }
    }
}

/// Akamai HTTP/2 Fingerprint
///
/// Based on: <https://www.blackhat.com/docs/eu-17/materials/eu-17-Shuster-Passive-Fingerprinting-Of-HTTP2-Clients-wp.pdf>
///
/// Format: `S[;]|WU|P[,]|PS[,]`
/// - S: Settings parameters (id:value;...)
/// - WU: Window Update value (`00` when the client sent none)
/// - P: Priority frames (stream:exclusive:depends_on:weight,...)
/// - PS: Pseudo-header order (m,p,a,s)
///
/// Example: `1:65536;2:0;3:1000;4:6291456;5:16384;6:262144|15663105|0|m,p,a,s`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Akamai {
    /// SETTINGS frame parameters (order matters)
    pub settings: Vec<SettingParameter>,
    /// Increment of the first connection WINDOW_UPDATE frame, `None` when the client sent none
    /// before its first request (written `00` in the fingerprint)
    pub window_update: Option<u32>,
    /// PRIORITY frames
    pub priority_frames: Vec<Http2Priority>,
    /// Pseudo-header order from HEADERS frame
    pub pseudo_header_order: Vec<PseudoHeader>,
}

impl Akamai {
    /// Create a new Akamai fingerprint directly from its components.
    ///
    /// For production use, prefer
    /// [`extract_akamai_fingerprint`] or
    /// [`extract_akamai_fingerprint_from_bytes`],
    /// which parse and validate HTTP/2 frames and return a typed error on failure.
    ///
    /// # Parameters
    /// - `settings`: SETTINGS frame parameters (order matters)
    /// - `window_update`: WINDOW_UPDATE value
    /// - `priority_frames`: PRIORITY frames
    /// - `pseudo_header_order`: pseudo-header order decoded from the HEADERS frame
    #[must_use]
    pub fn new(
        settings: Vec<SettingParameter>,
        window_update: Option<u32>,
        priority_frames: Vec<Http2Priority>,
        pseudo_header_order: Vec<PseudoHeader>,
    ) -> Self {
        Self { settings, window_update, priority_frames, pseudo_header_order }
    }
}

/// The fingerprint, in the format of [`Akamai`].
impl fmt::Display for Akamai {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let settings = join(&self.settings, ";", |s| format!("{}:{}", s.id.as_u16(), s.value));
        let window_update = match self.window_update {
            Some(increment) => increment.to_string(),
            None => "00".to_string(),
        };
        let priorities = if self.priority_frames.is_empty() {
            "0".to_string()
        } else {
            join(&self.priority_frames, ",", |p| {
                // The weight is the byte + 1 (1-256), RFC 9113 section 6.3.
                let weight = u16::from(p.weight).saturating_add(1);
                format!("{}:{}:{}:{weight}", p.stream_id, u8::from(p.exclusive), p.depends_on)
            })
        };
        let pseudo_headers = join(&self.pseudo_header_order, ",", ToString::to_string);
        write!(f, "{settings}|{window_update}|{priorities}|{pseudo_headers}")
    }
}

fn join<T>(items: &[T], separator: &str, text: impl Fn(&T) -> String) -> String {
    items.iter().map(text).collect::<Vec<_>>().join(separator)
}

/// What the parser gives for the bytes of an HTTP/2 client: its Akamai fingerprint, with the broken
/// frames that it does not use.
///
/// From a file or an interface, the analyzer gives `ObservableHttpRequest`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedAkamai {
    /// The Akamai fingerprint.
    pub akamai: Akamai,
    /// The payloads of the SETTINGS, WINDOW_UPDATE and PRIORITY frames of a size that their type does
    /// not allow, and that the fingerprint does not use. The position is the number of the frame in the
    /// connection, from 0.
    pub malformed: Vec<Malformed>,
}
