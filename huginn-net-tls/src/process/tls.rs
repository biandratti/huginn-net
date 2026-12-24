use crate::error::HuginnNetTlsError;
use crate::fingerprint::{
    ObservableTlsClient, ObservableTlsPackage, Signature, TLS_GREASE_VALUES, TlsVersion,
};
use pnet::packet::Packet;
use pnet::packet::ip::IpNextHeaderProtocols;
use pnet::packet::ipv4::Ipv4Packet;
use pnet::packet::ipv6::Ipv6Packet;
use pnet::packet::tcp::TcpPacket;
use tls_parser::{
    TlsClientHelloContents, TlsExtension, TlsExtensionType, TlsMessage, TlsMessageHandshake,
    parse_tls_extensions, parse_tls_plaintext,
};
use tracing::{debug, error};

pub fn process_tls_ipv4(
    packet: &Ipv4Packet<'_>,
) -> Result<ObservableTlsPackage, HuginnNetTlsError> {
    if packet.get_next_level_protocol() != IpNextHeaderProtocols::Tcp {
        debug!("IPv4 packet with non-TCP protocol: {:?}", packet.get_next_level_protocol());
        return Ok(ObservableTlsPackage { tls_client: None });
    }
    if packet.get_fragment_offset() > 0 {
        debug!("IPv4 fragment without a TCP header");
        return Ok(ObservableTlsPackage { tls_client: None });
    }

    if let Some(tcp) = TcpPacket::new(packet.payload()) {
        process_tls_tcp(&tcp)
    } else {
        debug!("IPv4 packet: Could not parse TCP from payload (len={})", packet.payload().len());
        Ok(ObservableTlsPackage { tls_client: None })
    }
}

pub fn process_tls_ipv6(
    packet: &Ipv6Packet<'_>,
) -> Result<ObservableTlsPackage, HuginnNetTlsError> {
    if packet.get_next_header() != IpNextHeaderProtocols::Tcp {
        debug!("IPv6 packet with non-TCP protocol: {:?}", packet.get_next_header());
        return Ok(ObservableTlsPackage { tls_client: None });
    }

    if let Some(tcp) = TcpPacket::new(packet.payload()) {
        process_tls_tcp(&tcp)
    } else {
        debug!("IPv6 packet: Could not parse TCP from payload (len={})", packet.payload().len());
        Ok(ObservableTlsPackage { tls_client: None })
    }
}

pub fn process_tls_tcp(tcp: &TcpPacket<'_>) -> Result<ObservableTlsPackage, HuginnNetTlsError> {
    let payload = tcp.payload();
    let src_port = tcp.get_source();
    let dst_port = tcp.get_destination();

    if payload.is_empty() {
        debug!("TCP packet {src_port}->{dst_port}: Empty payload, skipping");
        return Ok(ObservableTlsPackage { tls_client: None });
    }

    let first_byte = payload[0];
    let is_tls = is_tls_traffic(payload);

    debug!(
        "TCP packet {src_port}->{dst_port}: payload_len={}, first_byte=0x{:02x}, is_tls={}",
        payload.len(),
        first_byte,
        is_tls
    );

    if !is_tls {
        if !payload.is_empty() && (payload[0] == 0x17 || payload[0] == 0x15 || payload[0] == 0x14) {
            debug!(
                "Not TLS Handshake but TLS-like: first_byte=0x{:02x}, payload_len={}, first_bytes={:02x?}",
                first_byte,
                payload.len(),
                payload
                    .get(0..10.min(payload.len()))
                    .map(|s| s.to_vec())
                    .unwrap_or_default()
            );
        }
        return Ok(ObservableTlsPackage { tls_client: None });
    }

    debug!("Attempting to parse TLS ClientHello...");
    match parse_tls_client_hello(payload) {
        Ok(signature) => {
            debug!(
                "Successfully parsed TLS ClientHello! Version={:?}, SNI={:?}, ALPN={:?}",
                signature.version, signature.sni, signature.alpn
            );
            let ja4 = signature.generate_ja4();
            let ja4_original = signature.generate_ja4_original();
            #[cfg(feature = "stable-v1")]
            let ja4_stable_v1 = signature.generate_ja4_stable_v1();
            Ok(ObservableTlsPackage {
                tls_client: Some(ObservableTlsClient {
                    version: signature.version,
                    sni: signature.sni,
                    alpn: signature.alpn,
                    cipher_suites: signature.cipher_suites,
                    extensions: signature.extensions,
                    signature_algorithms: signature.signature_algorithms,
                    elliptic_curves: signature.elliptic_curves,
                    ja4,
                    ja4_original,
                    #[cfg(feature = "stable-v1")]
                    ja4_stable_v1,
                }),
            })
        }
        Err(HuginnNetTlsError::NotClientHello) => {
            debug!("No ClientHello found in TLS record, ignoring");
            Ok(ObservableTlsPackage { tls_client: None })
        }
        Err(e) => {
            debug!("Could not parse TLS ClientHello from {src_port}->{dst_port}: {:?}", e);
            debug!(
                "Payload (first 30 bytes): {:02x?}",
                payload
                    .get(0..30.min(payload.len()))
                    .map(|s| s.to_vec())
                    .unwrap_or_default()
            );
            Ok(ObservableTlsPackage { tls_client: None })
        }
    }
}

/// Detect TLS traffic based on packet content only
#[inline(always)]
pub fn is_tls_traffic(payload: &[u8]) -> bool {
    if payload.len() < 5 {
        return false;
    }

    let content_type = payload[0];
    let is_handshake = content_type == 0x16;

    if is_handshake {
        let version = u16::from_be_bytes([payload[1], payload[2]]);
        let is_valid_version = (0x0300..=0x0304).contains(&version);
        if is_valid_version {
            debug!(
                "TLS detected: content_type=0x{:02x} (Handshake), version=0x{:04x}",
                content_type, version
            );
        } else {
            debug!(
                "Looks like TLS but invalid version: content_type=0x{:02x}, version=0x{:04x}",
                content_type, version
            );
        }
        return is_valid_version;
    }

    false
}

/// Parse TLS ClientHello from raw bytes
///
/// # Returns
/// - `Ok(Signature)` if ClientHello was found and parsed successfully
/// - `Err(HuginnNetTlsError::NotClientHello)` if TLS record is valid but not a ClientHello
/// - `Err(HuginnNetTlsError)` if parsing failed
pub fn parse_tls_client_hello(data: &[u8]) -> Result<Signature, HuginnNetTlsError> {
    debug!("Parsing TLS ClientHello, data_len={}", data.len());

    let data_to_parse = if data.len() >= 5 {
        let record_len = u16::from_be_bytes([data[3], data[4]]) as usize;
        let needed = record_len.saturating_add(5);

        if data.len() >= needed {
            debug!(
                "Complete TLS record detected: record_len={}, total_available={}",
                record_len,
                data.len()
            );
            &data[..needed]
        } else {
            debug!("Incomplete TLS record: need {} bytes, have {} bytes", needed, data.len());
            data
        }
    } else {
        return Err(HuginnNetTlsError::Parse("Not enough data for TLS record header".to_string()));
    };

    match parse_tls_plaintext(data_to_parse) {
        Ok((remaining, tls_record)) => {
            debug!(
                "TLS record parsed successfully! {} messages, {} bytes remaining",
                tls_record.msg.len(),
                remaining.len()
            );
            for (i, message) in tls_record.msg.iter().enumerate() {
                let msg_type = format!("{:?}", std::mem::discriminant(message));
                debug!("Message {}: {}", i, msg_type);
                if let TlsMessage::Handshake(TlsMessageHandshake::ClientHello(client_hello)) =
                    message
                {
                    debug!("Found ClientHello message! Extracting signature...");
                    match extract_tls_signature_from_client_hello(client_hello) {
                        Ok(sig) => {
                            debug!("  Signature extracted successfully!");
                            return Ok(sig);
                        }
                        Err(e) => {
                            error!("Failed to extract signature from ClientHello: {:?}", e);
                            return Err(e);
                        }
                    }
                }
            }
            debug!(
                "No ClientHello found in TLS record ({} messages, types: {:?})",
                tls_record.msg.len(),
                tls_record
                    .msg
                    .iter()
                    .map(|m| format!("{:?}", std::mem::discriminant(m)))
                    .collect::<Vec<_>>()
            );
            Err(HuginnNetTlsError::NotClientHello)
        }
        Err(e) => {
            error!("TLS plaintext parsing failed: {:?}", e);
            debug!(
                "Data length: {}, first 50 bytes: {:02x?}",
                data_to_parse.len(),
                data_to_parse
                    .get(0..50.min(data_to_parse.len()))
                    .map(|s| s.to_vec())
                    .unwrap_or_default()
            );
            Err(HuginnNetTlsError::Parse(format!("TLS parsing failed: {e:?}")))
        }
    }
}

/// Parse TLS ClientHello and extract JA4 fingerprint string directly
///
/// # Example
/// ```no_run
/// use huginn_net_tls::parse_tls_client_hello_ja4;
///
/// let client_hello_bytes = b"\x16\x03\x01\x00\x4a...";
/// if let Some(ja4) = parse_tls_client_hello_ja4(client_hello_bytes) {
///     println!("JA4 fingerprint: {}", ja4);
/// }
/// ```
#[must_use]
pub fn parse_tls_client_hello_ja4(data: &[u8]) -> Option<String> {
    parse_tls_client_hello(data)
        .ok()
        .map(|sig| sig.generate_ja4().full.value().to_string())
}

pub fn extract_tls_signature_from_client_hello(
    client_hello: &TlsClientHelloContents<'_>,
) -> Result<Signature, HuginnNetTlsError> {
    let cipher_suites = without_grease(client_hello.ciphers.iter().map(|c| c.0));

    let mut extensions = Vec::new();
    let mut sni = None;
    let mut alpn = None;
    let mut signature_algorithms = Vec::new();
    let mut elliptic_curves = Vec::new();
    let mut elliptic_curve_point_formats = Vec::new();
    let mut supported_versions = None;

    if let Some(ext_data) = &client_hello.ext {
        match parse_tls_extensions(ext_data) {
            Ok((_remaining, parsed_extensions)) => {
                for extension in &parsed_extensions {
                    let ext_type: u16 = TlsExtensionType::from(extension).into();
                    if !TLS_GREASE_VALUES.contains(&ext_type) {
                        extensions.push(ext_type);
                    }
                    match extension {
                        TlsExtension::SNI(sni_list) => {
                            if let Some((_, hostname)) = sni_list.first() {
                                sni = std::str::from_utf8(hostname).ok().map(str::to_owned);
                            }
                        }
                        TlsExtension::ALPN(alpn_list) => {
                            if let Some(protocol) = alpn_list.first() {
                                alpn = std::str::from_utf8(protocol).ok().map(str::to_owned);
                            }
                        }
                        TlsExtension::SignatureAlgorithms(sig_algs) => {
                            signature_algorithms = without_grease(sig_algs.iter().copied());
                        }
                        TlsExtension::EllipticCurves(curves) => {
                            elliptic_curves = without_grease(curves.iter().map(|c| c.0));
                        }
                        TlsExtension::SupportedVersions(versions) => {
                            supported_versions = Some(versions.clone());
                        }
                        TlsExtension::EcPointFormats(formats) => {
                            elliptic_curve_point_formats = formats.to_vec();
                        }
                        _ => {}
                    }
                }
            }
            Err(e) => {
                debug!("Failed to parse TLS extensions: {:?}", e);
            }
        }
    }

    let version = determine_tls_version(&client_hello.version, supported_versions.as_deref());

    Ok(Signature {
        version,
        cipher_suites,
        extensions,
        elliptic_curves,
        elliptic_curve_point_formats,
        signature_algorithms,
        sni,
        alpn,
    })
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
