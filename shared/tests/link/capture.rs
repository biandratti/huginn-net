//! Opening captures, and reading files whole.

use crate::cases::support::{read, read_opened};
use crate::lib::shared::link::{Capture, LinkType};
use std::io;

/// The packets are the ones that `capinfos`, of Wireshark, counts.
#[test]
fn test_the_captures_of_the_repository_are_read_to_their_end() {
    let (ethernet, null) = (LinkType::Ethernet, LinkType::Null);
    for (name, is_pcapng, link, packets) in [
        ("http-simple-get.pcap", false, ethernet, 16),
        ("http2-chrome-157.pcap", false, ethernet, 8),
        ("http2-chromium-156.pcap", false, ethernet, 8),
        ("http2-curl-8.5.pcap", false, ethernet, 8),
        ("http2-firefox-159.pcap", false, ethernet, 8),
        ("macos_safari_tls_extensions.pcap", false, ethernet, 2439),
        ("macos_tcp_flags.pcap", false, ethernet, 43),
        ("mysql-tls.pcap", false, ethernet, 10),
        ("openssl-ssl3.pcap", false, ethernet, 20),
        ("sigalg-grease.pcap", false, ethernet, 37),
        ("sigalg-grease.pcapng", true, ethernet, 37),
        ("socks5-http-302-frag.pcap", false, ethernet, 72),
        ("tls-alpn-h2.pcap", false, null, 9),
        ("tls-non-ascii-alpn.pcap", false, ethernet, 2),
        ("tls-non-ascii-alpn.pcapng", true, ethernet, 2),
        ("tls-rare-client-hellos.pcap", false, ethernet, 40),
        ("tls-split-client-hello.pcap", false, ethernet, 35),
        ("tls12.pcap", false, ethernet, 1),
        ("tls13.pcap", false, ethernet, 6),
        ("twovlan.pcap", false, ethernet, 6),
        ("ua-os-consistent-linux-syn-linux-ua.pcap", false, ethernet, 10),
        ("ua-os-divergent-linux-syn-windows-ua.pcap", false, ethernet, 12),
        ("v6-http.pcap", false, ethernet, 55),
    ] {
        let opened = Capture::file(&format!("../pcap/{name}"));
        match &opened {
            Ok(Capture::Pcap(_)) => assert!(!is_pcapng, "{name}"),
            Ok(Capture::PcapNg(_)) => assert!(is_pcapng, "{name}"),
            Ok(Capture::Live(_)) => panic!("{name} is not an interface"),
            Err(e) => panic!("{name}: {e}"),
        }
        let (frames, error) = read_opened(opened);
        assert!(error.is_none(), "{name}: {error:?}");
        assert_eq!(frames.len(), packets, "{name}");
        assert!(frames.iter().all(|frame| frame.link == link), "{name}");
    }
}

#[test]
fn test_other_files_are_an_error() {
    let pcapng = std::fs::read("../pcap/two-interfaces.pcapng").unwrap_or_else(|e| panic!("{e}"));
    for (name, bytes) in [
        ("empty", &[][..]),
        ("text", b"not a capture file, but long enough"),
        ("magic", &pcapng[..4]),
        ("section", &pcapng[..20]),
    ] {
        let (frames, error) = read(bytes);
        assert!(frames.is_empty() && error.is_some(), "{name}");
    }
    assert!(Capture::file("no-such-file").is_err());
}

#[test]
fn test_a_file_shorter_than_its_type_says_so() {
    for bytes in [&[][..], &[0x0A, 0x0D]] {
        let error = read(bytes).1.map(|e| e.to_string());
        assert_eq!(error.as_deref(), Some("too short for a pcap or pcapng file"));
    }
}

/// Gives one byte in each read, as a pipe can do.
struct OneByte(io::Cursor<Vec<u8>>);

impl io::Read for OneByte {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let end = buffer.len().min(1);
        self.0.read(&mut buffer[..end])
    }
}

#[test]
fn test_a_file_received_byte_by_byte() {
    for name in ["tls-non-ascii-alpn.pcap", "tls-non-ascii-alpn.pcapng"] {
        let bytes = std::fs::read(format!("../pcap/{name}")).unwrap_or_else(|e| panic!("{e}"));
        let (received, error) = read_opened(Capture::read(OneByte(io::Cursor::new(bytes))));
        assert!(error.is_none(), "{name}: {error:?}");
        assert_eq!(received, read_opened(Capture::file(&format!("../pcap/{name}"))).0, "{name}");
    }
}
