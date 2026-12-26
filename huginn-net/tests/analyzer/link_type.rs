//! The same traffic gives the same results in every link type a pcap can have.

use huginn_net::{AnalysisConfig, FilterConfig, HuginnNet, PortFilter};
use pcap_file::DataLink;
use pcap_file::pcap::{PcapPacket, PcapReader, PcapWriter};
use std::fs::File;
use std::path::PathBuf;
use std::sync::mpsc;

const SOURCE_PCAP: &str = "../pcap/http-simple-get.pcap";
const ETHERNET_HEADER: usize = 14;

/// Writes the IPv4 packets of `SOURCE_PCAP`, an Ethernet capture, after `header`.
fn converted_pcap(datalink: DataLink, header: &[u8]) -> PathBuf {
    let source = File::open(SOURCE_PCAP).unwrap_or_else(|e| panic!("open failed: {e}"));
    let mut reader = PcapReader::new(source).unwrap_or_else(|e| panic!("read failed: {e}"));
    let mut pcap_header = reader.header();
    assert_eq!(pcap_header.datalink, DataLink::ETHERNET);
    pcap_header.datalink = datalink;

    let number = u32::from(datalink);
    let path =
        std::env::temp_dir().join(format!("huginn_net-link-{number}-{}.pcap", std::process::id()));
    let file = File::create(&path).unwrap_or_else(|e| panic!("create failed: {e}"));
    let mut writer =
        PcapWriter::with_header(file, pcap_header).unwrap_or_else(|e| panic!("header: {e}"));
    while let Some(packet) = reader.next_packet() {
        let packet = packet.unwrap_or_else(|e| panic!("bad packet: {e}"));
        let data = [header, &packet.data()[ETHERNET_HEADER..]].concat();
        let len = u32::try_from(data.len()).unwrap_or_else(|e| panic!("too large: {e}"));
        let packet = PcapPacket::new(packet.timestamp(), len, data.as_slice())
            .unwrap_or_else(|e| panic!("invalid packet: {e}"));
        writer
            .write_packet(&packet)
            .unwrap_or_else(|e| panic!("write failed: {e}"));
    }
    path
}

/// Printed results of `path`.
fn analyze(path: &str, filter: FilterConfig) -> Result<Vec<String>, String> {
    let config = AnalysisConfig { matcher_enabled: false, ..Default::default() };
    let (sender, receiver) = mpsc::channel();
    HuginnNet::new(None, 100, Some(config))
        .map_err(|e| e.to_string())?
        .with_filter(filter)
        .analyze_pcap(path, sender, None)
        .map_err(|e| e.to_string())?;
    Ok(receiver
        .try_iter()
        .filter_map(|r| {
            let tcp = r.tcp_syn.map(|r| r.to_string());
            tcp.or(r.http_request.map(|r| r.to_string()))
        })
        .collect())
}

#[test]
fn test_every_link_type_gives_the_same_results() {
    let mut sll = [0u8; 16];
    sll[14] = 0x08;
    let mut sll2 = [0u8; 20];
    sll2[0] = 0x08;
    let captures: [(DataLink, &[u8]); 6] = [
        (DataLink::RAW, &[]),
        (DataLink::IPV4, &[]),
        (DataLink::NULL, &[2, 0, 0, 0]),
        (DataLink::LOOP, &[0, 0, 0, 2]),
        (DataLink::LINUX_SLL, &sll),
        (DataLink::LINUX_SLL2, &sll2),
    ];
    // Only port 80 passes: the filter reads the same packets.
    let filter = || {
        FilterConfig::new().with_port_filter(
            PortFilter::new()
                .destination(80)
                .source(80)
                .both_directions(),
        )
    };
    let expected = analyze(SOURCE_PCAP, filter());
    assert!(matches!(&expected, Ok(results) if !results.is_empty()), "{expected:?}");
    let nothing = || {
        FilterConfig::new()
            .with_port_filter(PortFilter::new().destination(1).source(1).both_directions())
    };
    for (datalink, header) in captures {
        let path = converted_pcap(datalink, header);
        let path_str = path.to_string_lossy();
        let (found, filtered) = (analyze(&path_str, filter()), analyze(&path_str, nothing()));
        let _ = std::fs::remove_file(&path);
        assert_eq!(found, expected, "{datalink:?}");
        assert_eq!(filtered, Ok(Vec::new()), "{datalink:?}, filtered");
    }
}

/// An error, not an analysis without results.
#[test]
fn test_unsupported_link_type_is_an_error() {
    let path = converted_pcap(DataLink::IEEE802_11_RADIOTAP, &[]);
    let result = analyze(&path.to_string_lossy(), FilterConfig::new());
    let _ = std::fs::remove_file(&path);
    match result {
        Err(e) => assert!(e.contains("unsupported pcap link type 127"), "{e}"),
        Ok(results) => panic!("analyzed: {results:?}"),
    }
}
