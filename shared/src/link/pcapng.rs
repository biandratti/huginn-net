//! Pcapng files.

use super::capture::{FileReader, Next, invalid};
use super::frame::Frame;
use super::link_type::LinkType;
use pcap_file::pcapng::{Block, PcapNgReader};
use std::io;

/// An open pcapng file. Each of its interfaces has its own link type.
pub struct PcapNgCapture(PcapNgReader<FileReader>);

impl PcapNgCapture {
    /// Reads the header of the file.
    ///
    /// # Errors
    ///
    /// If it is not a pcapng.
    pub fn new(file: FileReader) -> io::Result<Self> {
        PcapNgReader::new(file).map(Self).map_err(invalid)
    }

    /// The next frame.
    ///
    /// # Errors
    ///
    /// If it cannot be read, for example in a truncated file, or comes from an interface of an
    /// unsupported link type.
    pub fn next_frame(&mut self) -> io::Result<Next> {
        while let Some(block) = self.0.next_block() {
            let (block, state) = block.map_err(invalid)?;
            let (interface, time, data) = match &block {
                Block::EnhancedPacket(packet) => {
                    (packet.interface_id, packet.timestamp, &packet.data)
                }
                Block::Packet(packet) => {
                    (packet.interface_id.into(), packet.timestamp, &packet.data)
                }
                Block::SimplePacket(_) => return Err(invalid("a packet without capture time")),
                _ => continue,
            };
            let interface = usize::try_from(interface)
                .ok()
                .and_then(|interface| state.interfaces().get(interface))
                .ok_or_else(|| invalid("a packet of an unknown interface"))?;
            let link = LinkType::from_datalink(interface.linktype).map_err(invalid)?;
            return Frame::captured(link, time, data).map(Next::Packet);
        }
        Ok(Next::End)
    }
}
