//! Pcap files.

use super::capture::{FileReader, Next, invalid};
use super::frame::Frame;
use super::link_type::LinkType;
use pcap_file::pcap::PcapReader;
use std::io;

/// An open pcap file.
pub struct PcapCapture {
    /// The one of the whole file.
    link: LinkType,
    reader: PcapReader<FileReader>,
}

impl PcapCapture {
    /// Reads the header of the file.
    ///
    /// # Errors
    ///
    /// If it is not a pcap, or its link type is not supported.
    pub fn new(file: FileReader) -> io::Result<Self> {
        let reader = PcapReader::new(file).map_err(invalid)?;
        let link = LinkType::from_datalink(reader.header().datalink).map_err(invalid)?;
        Ok(Self { link, reader })
    }

    /// The next frame.
    ///
    /// # Errors
    ///
    /// If it cannot be read, for example in a truncated file.
    pub fn next_frame(&mut self) -> io::Result<Next> {
        let Some(packet) = self.reader.next_packet() else {
            return Ok(Next::End);
        };
        let packet = packet.map_err(invalid)?;
        Frame::captured(self.link, packet.timestamp(), packet.data()).map(Next::Packet)
    }
}
