use crate::error::HuginnNetTlsError;
use crate::fingerprint::{
    ClientHello, ObservableTlsPackage, ParsedTls, TLS_GREASE_VALUES, TlsVersion,
};
use crate::parser::packet::IpPayload;
use crate::shared::malformed::Malformed;
use crate::shared::parsed::Parsed;
use pnet::packet::Packet;
use pnet::packet::ipv4::Ipv4Packet;
use pnet::packet::ipv6::Ipv6Packet;
use pnet::packet::tcp::TcpPacket;
use std::borrow::Cow;
use tls_parser::nom::{
    self,
    combinator::all_consuming,
    multi::{length_data, length_value, many0},
    number::complete::{be_u8, be_u16, be_u24},
    sequence::pair,
};
use tls_parser::{
    SNIType, TlsClientHelloContents, TlsExtensionType, TlsHandshakeType, TlsRecordHeader,
    TlsRecordType, TlsVersion as TlsVersionId, parse_tls_extension_sni_hostname,
    parse_tls_handshake_client_hello, parse_tls_record_header,
};
use tracing::debug;

/// Max length of a plaintext record, without its header: "The length MUST NOT exceed 2^14 bytes"
/// (RFC 9846, 5.1).
pub(super) const MAX_PLAINTEXT: u16 = 1 << 14;

/// Most bytes read of one ClientHello, with the headers of its records: the longest record, with
/// its 5-byte header.
///
/// For a ClientHello split over several records the RFC has no such limit, and the number is our
/// choice, to bound the memory of a connection.
pub(crate) const MAX_CLIENT_HELLO: usize = MAX_PLAINTEXT as usize + 5;

/// Reads the ClientHello of one IPv4 packet, if it starts one.
///
/// # Errors
/// If the TCP header or the ClientHello is broken.
pub fn process_tls_ipv4(
    packet: &Ipv4Packet<'_>,
) -> Result<ObservableTlsPackage, HuginnNetTlsError> {
    let payload = IpPayload::from(packet);
    if !payload.is_tcp() {
        debug!("IPv4 packet with non-TCP protocol: {:?}", payload.protocol);
        return Ok(ObservableTlsPackage { tls_client: None });
    }
    if payload.is_later_fragment {
        debug!("IPv4 fragment without a TCP header");
        return Ok(ObservableTlsPackage { tls_client: None });
    }

    let tcp = payload
        .tcp()
        .ok_or_else(|| HuginnNetTlsError::Parse("Invalid TCP packet".to_string()))?;
    process_tls_tcp(&tcp)
}

/// Reads the ClientHello of one IPv6 packet, if it starts one.
///
/// # Errors
/// If the TCP header or the ClientHello is broken.
pub fn process_tls_ipv6(
    packet: &Ipv6Packet<'_>,
) -> Result<ObservableTlsPackage, HuginnNetTlsError> {
    let payload = IpPayload::from(packet);
    if !payload.is_tcp() {
        debug!("IPv6 packet with non-TCP protocol: {:?}", payload.protocol);
        return Ok(ObservableTlsPackage { tls_client: None });
    }
    if payload.is_later_fragment {
        debug!("IPv6 fragment without a TCP header");
        return Ok(ObservableTlsPackage { tls_client: None });
    }

    let tcp = payload
        .tcp()
        .ok_or_else(|| HuginnNetTlsError::Parse("Invalid TCP packet".to_string()))?;
    process_tls_tcp(&tcp)
}

/// Reads the ClientHello of one packet, if it starts one.
///
/// # Errors
/// If the ClientHello is broken, or does not end in this packet.
pub fn process_tls_tcp(tcp: &TcpPacket<'_>) -> Result<ObservableTlsPackage, HuginnNetTlsError> {
    let payload = tcp.payload();
    if !is_tls_traffic(payload) {
        return Ok(ObservableTlsPackage { tls_client: None });
    }
    match read_client_hello(payload) {
        Ok(Parsed::Complete(client_hello)) => {
            Ok(ObservableTlsPackage { tls_client: Some(super::observe(client_hello, &[])) })
        }
        Ok(Parsed::Incomplete) => Err(HuginnNetTlsError::Parse(
            "the ClientHello does not end in the packet".to_string(),
        )),
        Err(HuginnNetTlsError::NotClientHello) => Ok(ObservableTlsPackage { tls_client: None }),
        Err(e) => Err(e),
    }
}

/// Whether `payload` starts with the header of a TLS handshake record.
#[inline(always)]
pub fn is_tls_traffic(payload: &[u8]) -> bool {
    parse_tls_record_header(payload).is_ok_and(|(_, header)| is_handshake_record(&header))
}

/// Whether `header` is of a handshake record.
#[inline]
pub(super) fn is_handshake_record(header: &TlsRecordHeader) -> bool {
    header.record_type == TlsRecordType::Handshake && has_tls_version(header)
}

/// Whether the version of `header` is one of TLS.
///
/// Any version `03xx` is TLS: a server must accept all of them in a ClientHello (RFC 5246, E.1), and
/// TLS 1.3 ignores the field (RFC 9846, 5.1). The `03` tells TLS from other protocols.
#[inline]
pub(super) fn has_tls_version(header: &TlsRecordHeader) -> bool {
    header.version.0 >> 8 == 3
}

/// Parse TLS ClientHello from raw bytes, in one TLS record or split over several
///
/// # Returns
/// - `Ok(Parsed::Complete(ParsedTls))` if ClientHello was found and parsed successfully:
///   what it says, with its JA4
/// - `Ok(Parsed::Incomplete)` if its end has not arrived
/// - `Err(HuginnNetTlsError::NotClientHello)` if the data is not a ClientHello
/// - `Err(HuginnNetTlsError)` if something that the fingerprint needs cannot be read
pub fn parse_tls_client_hello(data: &[u8]) -> Result<Parsed<ParsedTls>, HuginnNetTlsError> {
    Ok(read_client_hello(data)?.map(ParsedTls::from))
}

/// As [`parse_tls_client_hello`], without the JA4.
pub(super) fn read_client_hello(data: &[u8]) -> Result<Parsed<ClientHello>, HuginnNetTlsError> {
    // Usually it is one record, but it can be split over several, with no other record in between
    // (RFC 9846, 5.1).
    let error = |reason: &str| Err(HuginnNetTlsError::Parse(reason.to_string()));
    let mut message: Cow<'_, [u8]> = Cow::Borrowed(&[]);
    let mut remaining = data;
    loop {
        let Ok((body, header)) = parse_tls_record_header(remaining) else {
            return Ok(Parsed::Incomplete);
        };
        if header.record_type != TlsRecordType::Handshake {
            return if message.is_empty() {
                Err(HuginnNetTlsError::NotClientHello)
            } else {
                error("another TLS record inside the ClientHello")
            };
        }
        if header.len > MAX_PLAINTEXT {
            return error("TLS record too large");
        }
        let Some((fragment, next)) = body.split_at_checked(usize::from(header.len)) else {
            return Ok(Parsed::Incomplete);
        };
        if fragment.is_empty() {
            return error("empty TLS record");
        }
        remaining = next;
        if message.is_empty() {
            message = Cow::Borrowed(fragment);
        } else {
            message.to_mut().extend_from_slice(fragment);
        }

        let [kind, len @ ..] = &*message else {
            continue;
        };
        if *kind != TlsHandshakeType::ClientHello.0 {
            return Err(HuginnNetTlsError::NotClientHello);
        }
        let len: nom::IResult<&[u8], u32> = be_u24(len);
        let Ok((content, len)) = len else {
            continue;
        };
        if len > u32::from(MAX_PLAINTEXT) {
            return error("ClientHello too large");
        }
        if let Some(content) = content.get(..len as usize) {
            return parse_client_hello_message(content).map(Parsed::Complete);
        }
    }
}

/// Reads a whole ClientHello message, without its type and length.
fn parse_client_hello_message(message: &[u8]) -> Result<ClientHello, HuginnNetTlsError> {
    let (rest, client_hello) =
        parse_tls_handshake_client_hello(message).map_err(|e| broken("ClientHello", e))?;
    // The parser takes extensions that are cut off as no extensions.
    if client_hello.ext.is_none() && !rest.is_empty() {
        return Err(HuginnNetTlsError::Parse("incomplete extensions".to_string()));
    }
    parse_tls_client_hello_contents(&client_hello)
}

/// The error for `what`, without the bytes that could not be read.
fn broken(what: &str, error: nom::Err<nom::error::Error<&[u8]>>) -> HuginnNetTlsError {
    HuginnNetTlsError::Parse(format!("broken {what}: {:?}", error.map(|e| e.code)))
}

/// Parse TLS ClientHello and extract JA4 fingerprint string directly
///
/// # Errors
/// The ones of [`parse_tls_client_hello`].
///
/// # Example
/// ```no_run
/// use huginn_net_tls::{Parsed, parse_tls_client_hello_ja4};
///
/// let client_hello_bytes = b"\x16\x03\x01\x00\x4a...";
/// match parse_tls_client_hello_ja4(client_hello_bytes) {
///     Ok(Parsed::Complete(ja4)) => println!("JA4 fingerprint: {ja4}"),
///     Ok(Parsed::Incomplete) => println!("Read more and call again"),
///     Err(e) => eprintln!("No fingerprint: {e}"),
/// }
/// ```
pub fn parse_tls_client_hello_ja4(data: &[u8]) -> Result<Parsed<String>, HuginnNetTlsError> {
    let client_hello = read_client_hello(data)?;
    Ok(client_hello.map(|client_hello| client_hello.generate_ja4().full.value().to_string()))
}

/// Reads what the fingerprint needs from a ClientHello.
///
/// # Errors
/// If the list of extensions, or one that JA4 uses (`application_layer_protocol_negotiation`,
/// `signature_algorithms`, `supported_versions`), cannot be read or is repeated, which RFC 9846 (4.3)
/// forbids. The content of the others does not change the fingerprint: what cannot be read is in
/// `malformed`.
pub fn parse_tls_client_hello_contents(
    client_hello: &TlsClientHelloContents<'_>,
) -> Result<ClientHello, HuginnNetTlsError> {
    let mut extensions = Vec::new();
    let mut sni = None;
    let mut alpn = None;
    let mut signature_algorithms = Vec::new();
    let mut elliptic_curves = Vec::new();
    let mut elliptic_curve_point_formats = Vec::new();
    let mut malformed = Vec::new();
    let mut supported_versions = None;

    // Old clients send none.
    let mut remaining = client_hello.ext;
    while let Some(bytes) = remaining.filter(|bytes| !bytes.is_empty()) {
        // Only the type and the length: `parse_tls_extensions` stops without an error at the first
        // extension whose content it cannot read.
        let (next, (kind, content)) =
            pair(be_u16, length_data(be_u16))(bytes).map_err(|e| broken("extensions", e))?;
        remaining = Some(next);
        if TLS_GREASE_VALUES.contains(&kind) {
            continue;
        }
        let kind_id = TlsExtensionType(kind);
        // Two of these are two different JA4, and nothing says which one is right.
        if matches!(
            kind_id,
            TlsExtensionType::ApplicationLayerProtocolNegotiation
                | TlsExtensionType::SignatureAlgorithms
                | TlsExtensionType::SupportedVersions
        ) && extensions.contains(&kind)
        {
            return Err(HuginnNetTlsError::Parse(format!("repeated extension {kind_id}")));
        }
        let position = extensions.len();
        extensions.push(kind);
        let mut keep = || malformed.push(Malformed { position, content: content.to_vec() });
        match kind_id {
            TlsExtensionType::ServerName => match host_name(content) {
                Ok((_, name)) => sni = name.map(readable),
                Err(_) => keep(),
            },
            TlsExtensionType::ApplicationLayerProtocolNegotiation => {
                let (_, names) =
                    length_value(be_u16, all_consuming(many0(length_data(be_u8))))(content)
                        .map_err(|e| broken("ALPN", e))?;
                alpn = names.first().map(|name: &&[u8]| name.to_vec());
            }
            TlsExtensionType::SignatureAlgorithms => {
                let (_, algorithms) = length_value(be_u16, u16_list)(content)
                    .map_err(|e| broken("signature_algorithms", e))?;
                signature_algorithms = without_grease(algorithms);
            }
            TlsExtensionType::SupportedVersions => {
                let (_, versions) = length_value(be_u8, u16_list)(content)
                    .map_err(|e| broken("supported_versions", e))?;
                supported_versions =
                    Some(versions.into_iter().map(TlsVersionId).collect::<Vec<_>>());
            }
            TlsExtensionType::SupportedGroups => match length_value(be_u16, u16_list)(content) {
                Ok((_, groups)) => elliptic_curves = without_grease(groups),
                Err(_) => keep(),
            },
            TlsExtensionType::EcPointFormats => match point_formats(content) {
                Ok((_, formats)) => elliptic_curve_point_formats = formats.to_vec(),
                Err(_) => keep(),
            },
            _ => {}
        }
    }

    Ok(ClientHello {
        version: determine_tls_version(&client_hello.version, supported_versions.as_deref()),
        cipher_suites: without_grease(client_hello.ciphers.iter().map(|c| c.0)),
        extensions,
        elliptic_curves,
        elliptic_curve_point_formats,
        signature_algorithms,
        sni,
        alpn,
        malformed,
    })
}

/// A list of 16-bit values, to the end.
fn u16_list(bytes: &[u8]) -> nom::IResult<&[u8], Vec<u16>> {
    all_consuming(many0(be_u16))(bytes)
}

/// The list of an `ec_point_formats` extension.
fn point_formats(content: &[u8]) -> nom::IResult<&[u8], &[u8]> {
    length_data(be_u8)(content)
}

/// The host name of a `server_name` extension. `None` if it only has names of other types, in the
/// same format (RFC 6066, 3).
fn host_name(content: &[u8]) -> nom::IResult<&[u8], Option<&[u8]>> {
    let (rest, mut names) = length_data(be_u16)(content)?;
    while !names.is_empty() {
        let (next, (kind, name)) = parse_tls_extension_sni_hostname(names)?;
        if kind == SNIType::HostName {
            return Ok((rest, Some(name)));
        }
        names = next;
    }
    Ok((rest, None))
}

/// `bytes` as text. If it is not UTF-8, what is not printable ASCII is escaped, as `\xff`.
pub(crate) fn readable(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(text) => text.to_owned(),
        Err(_) => bytes.escape_ascii().to_string(),
    }
}

fn without_grease(values: impl IntoIterator<Item = u16>) -> Vec<u16> {
    values
        .into_iter()
        .filter(|v| !TLS_GREASE_VALUES.contains(v))
        .collect()
}

/// JA4 version (FoxIO): if `supported_versions` (0x002b) is present, take the
/// highest value ignoring GREASE. If that extension is absent or empty, use
/// ClientHello protocol version (`legacy_version` / `client_hello.version`).
/// The TLS record / handshake version at the top of the packet is ignored.
pub fn determine_tls_version(
    legacy_version: &tls_parser::TlsVersion,
    supported_versions: Option<&[tls_parser::TlsVersion]>,
) -> TlsVersion {
    if let Some(versions) = supported_versions {
        if let Some(code) = versions
            .iter()
            .map(|v| v.0)
            .filter(|v| !TLS_GREASE_VALUES.contains(v))
            .max()
        {
            return TlsVersion::from_wire(code);
        }
    }

    TlsVersion::from_wire(legacy_version.0)
}
