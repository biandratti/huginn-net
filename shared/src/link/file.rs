//! Capture files, pcap and pcapng.

use super::frame::Frame;
use super::link_type::LinkType;
use pcap_file::pcap::PcapReader;
use pcap_file::pcapng::blocks::SECTION_HEADER_BLOCK;
use pcap_file::pcapng::{Block, PcapNgReader};
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read};

type Source = BufReader<Box<dyn Read + Send>>;

/// An open capture file.
pub struct CaptureFile(Format);

enum Format {
    /// One link type for the whole file.
    Pcap(LinkType, PcapReader<Source>),
    /// One link type per interface.
    PcapNg(PcapNgReader<Source>),
}

impl CaptureFile {
    /// Opens the pcap or pcapng file at `path`.
    ///
    /// # Errors
    ///
    /// If it cannot be opened, or as [`Self::new`].
    pub fn open(path: &str) -> io::Result<Self> {
        Self::new(File::open(path)?)
    }

    /// Reads a pcap or pcapng file. Its first bytes tell which one it is.
    ///
    /// # Errors
    ///
    /// If it is neither of them, or is a pcap of an unsupported link type.
    pub fn new(file: impl Read + Send + 'static) -> io::Result<Self> {
        let file: Box<dyn Read + Send> = Box::new(file);
        let mut file = BufReader::new(file);
        // A pcapng file starts with this block. Its type is the same in both byte orders.
        let pcapng = SECTION_HEADER_BLOCK.to_be_bytes();
        if file.fill_buf()?.starts_with(&pcapng) {
            return Ok(Self(Format::PcapNg(PcapNgReader::new(file).map_err(invalid)?)));
        }
        let reader = PcapReader::new(file).map_err(invalid)?;
        let link = LinkType::from_pcap(reader.header().datalink).map_err(invalid)?;
        Ok(Self(Format::Pcap(link, reader)))
    }

    /// The next frame. `None` at the end of the file.
    ///
    /// # Errors
    ///
    /// If it cannot be read, for example in a truncated file, or it comes from a pcapng interface
    /// of an unsupported link type. The capture cannot go on.
    pub fn next_frame(&mut self) -> io::Result<Option<Frame>> {
        match &mut self.0 {
            Format::Pcap(link, reader) => reader
                .next_packet()
                .map(|packet| {
                    let packet = packet.map_err(invalid)?;
                    Frame::captured(*link, packet.timestamp(), packet.data())
                })
                .transpose(),
            Format::PcapNg(reader) => next_pcapng_frame(reader),
        }
    }
}

fn next_pcapng_frame(reader: &mut PcapNgReader<Source>) -> io::Result<Option<Frame>> {
    while let Some(block) = reader.next_block() {
        let (block, state) = block.map_err(invalid)?;
        let (interface, time, data) = match &block {
            Block::EnhancedPacket(packet) => (packet.interface_id, packet.timestamp, &packet.data),
            Block::Packet(packet) => (packet.interface_id.into(), packet.timestamp, &packet.data),
            Block::SimplePacket(_) => return Err(invalid("a packet without capture time")),
            _ => continue,
        };
        let interface = usize::try_from(interface)
            .ok()
            .and_then(|interface| state.interfaces().get(interface))
            .ok_or_else(|| invalid("a packet of an unknown interface"))?;
        let link = LinkType::from_pcap(interface.linktype).map_err(invalid)?;
        return Frame::captured(link, time, data).map(Some);
    }
    Ok(None)
}

fn invalid(error: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}
