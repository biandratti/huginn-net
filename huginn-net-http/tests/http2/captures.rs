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

/// The stream with its first request HEADERS split in two: a HEADERS without END_HEADERS that
/// carries the first `cut` bytes of the header block, then a CONTINUATION with the rest.
/// `None` when that HEADERS is padded or `cut` is not inside the block.
#[cfg(feature = "akamai")]
pub(crate) fn split_first_headers(stream: &[u8], cut: usize) -> Option<Vec<u8>> {
    let mut offset = huginn_net_http::HTTP2_CONNECTION_PREFACE.len();
    loop {
        let payload_start = offset.checked_add(9)?;
        let [l0, l1, l2, frame_type, flags, s0, s1, s2, s3] = *stream.get(offset..payload_start)?
        else {
            return None;
        };
        let len = usize::try_from(u32::from_be_bytes([0, l0, l1, l2])).ok()?;
        let next = payload_start.checked_add(len)?;
        let stream_id = u32::from_be_bytes([s0, s1, s2, s3]) & 0x7fff_ffff;
        if frame_type == 0x01 && stream_id > 0 {
            if flags & 0x08 != 0 || cut == 0 {
                return None;
            }
            let priority_len: usize = if flags & 0x20 != 0 { 5 } else { 0 };
            let payload = stream.get(payload_start..next)?;
            let (first, rest) = payload.split_at_checked(priority_len.checked_add(cut)?)?;
            if rest.is_empty() {
                return None;
            }
            let mut split = stream.get(..offset)?.to_vec();
            split.extend(frame_header(first.len(), 0x01, flags & !0x04, stream_id)?);
            split.extend_from_slice(first);
            split.extend(frame_header(rest.len(), 0x09, 0x04, stream_id)?);
            split.extend_from_slice(rest);
            split.extend_from_slice(stream.get(next..)?);
            return Some(split);
        }
        offset = next;
    }
}

#[cfg(feature = "akamai")]
fn frame_header(len: usize, frame_type: u8, flags: u8, stream_id: u32) -> Option<Vec<u8>> {
    let [_, l0, l1, l2] = u32::try_from(len).ok()?.to_be_bytes();
    let mut header = vec![l0, l1, l2, frame_type, flags];
    header.extend_from_slice(&stream_id.to_be_bytes());
    Some(header)
}
