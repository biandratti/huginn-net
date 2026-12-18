//! Real HTTP/2 client streams from `pcap/http2-*.pcap`, and hand-made requests.
//!
//! The HTTP/2 bytes are real (curl, Chrome, Chromium, Firefox, decrypted by a local TLS
//! server); the cleartext TCP/IP framing around them is synthetic.

use pcap_file::pcap::PcapReader;

const SERVER_PORT: u16 = 80;

/// Client to server TCP payload of `pcap/<name>`.
pub(crate) fn client_stream(name: &str) -> Vec<u8> {
    let path = format!("../pcap/{name}");
    let file = std::fs::File::open(&path).unwrap_or_else(|e| panic!("open {path}: {e}"));
    let mut reader = PcapReader::new(file).unwrap_or_else(|e| panic!("read {path}: {e}"));
    let mut stream = Vec::new();
    while let Some(packet) = reader.next_packet() {
        let packet = packet.unwrap_or_else(|e| panic!("packet in {path}: {e}"));
        if let Some(payload) = tcp_payload_to_server(packet.data()) {
            stream.extend_from_slice(payload);
        }
    }
    stream
}

/// TCP payload of an Ethernet / IPv4 frame sent to `SERVER_PORT`.
fn tcp_payload_to_server(frame: &[u8]) -> Option<&[u8]> {
    let ip = frame.get(14..)?;
    let ip_header_len = usize::from(ip.first()? & 0x0f).checked_mul(4)?;
    let tcp = ip.get(ip_header_len..)?;
    let dst_port = u16::from_be_bytes([*tcp.get(2)?, *tcp.get(3)?]);
    if dst_port != SERVER_PORT {
        return None;
    }
    let tcp_header_len = usize::from(tcp.get(12)? >> 4).checked_mul(4)?;
    tcp.get(tcp_header_len..)
}

/// Preface, empty SETTINGS and one HEADERS frame on stream 1 carrying `block`.
pub(crate) fn connection_with_headers(block: &[u8]) -> Vec<u8> {
    let mut bytes = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    bytes.extend_from_slice(&[0, 0, 0, 0x04, 0, 0, 0, 0, 0]);
    let len = u8::try_from(block.len())
        .unwrap_or_else(|_| panic!("block of {} bytes does not fit this helper", block.len()));
    bytes.extend_from_slice(&[0, 0, len, 0x01, 0x05, 0, 0, 0, 1]);
    bytes.extend_from_slice(block);
    bytes
}

/// `GET /` to `localhost`, without touching the dynamic table.
pub(crate) fn request_pseudo_headers() -> Vec<u8> {
    let mut block = vec![0x82, 0x84, 0x87, 0x01, 0x09];
    block.extend_from_slice(b"localhost");
    block
}
