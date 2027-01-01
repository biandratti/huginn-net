//! A TCP connection.

const SYN: u8 = 0b10;
pub(crate) const ACK: u8 = 0b1_0000;

#[derive(Clone, Copy)]
pub(crate) enum Side {
    Client,
    Server,
}

/// Checks that what `read` gets from the IP packets of a connection does not depend on the TCP
/// segments of `data`, sent by one side. Returns it.
pub(crate) fn check_segments(
    side: Side,
    data: &[u8],
    read: impl Fn(Vec<Vec<u8>>) -> Option<String>,
) -> Option<String> {
    let read_segments = |segments: &[(u32, &[u8])]| {
        let mut packets =
            vec![packet(Side::Client, 0, SYN, &[]), packet(Side::Server, 0, SYN | ACK, &[])];
        packets.extend(
            segments
                .iter()
                .map(|&(sequence, data)| packet(side, sequence, ACK, data)),
        );
        read(packets)
    };
    let whole = read_segments(&[(1, data)]);
    let mut segments: Vec<(u32, &[u8])> = (1..).step_by(7).zip(data.chunks(7)).collect();
    assert_eq!(read_segments(&segments), whole);
    segments.reverse();
    assert_eq!(read_segments(&segments), whole);
    whole
}

pub(crate) fn packet(from: Side, sequence: u32, flags: u8, data: &[u8]) -> Vec<u8> {
    let client = ([10, 0, 0, 1], 40_000_u16.to_be_bytes());
    let server = ([10, 0, 0, 2], 80_u16.to_be_bytes());
    let (source, destination) = match from {
        Side::Client => (client, server),
        Side::Server => (server, client),
    };
    [
        // IPv4 without a length: up to the end.
        &[0x45, 0, 0, 0, 0, 0, 0, 0, 64, 6, 0, 0],
        source.0.as_slice(),
        &destination.0,
        // TCP.
        &source.1,
        &destination.1,
        &sequence.to_be_bytes(),
        &[0, 0, 0, 0, 0x50, flags, 0, 0, 0, 0, 0, 0],
        data,
    ]
    .concat()
}
