//! A capture file, from its first byte to the printed results of every protocol.
#![no_main]

use huginn_net_http::HttpPacketProcessor;
use huginn_net_tcp::TcpPacketProcessor;
use huginn_net_tls::TlsPacketProcessor;
use libfuzzer_sys::fuzz_target;
use std::io::Cursor;
use std::sync::Arc;

/// The three crates have the same code in `shared`, but each one its own types.
macro_rules! analyze {
    ($krate:ident, $data:expr, $processor:expr) => {
        use $krate::shared::link::{Capture, Next};
        use $krate::shared::pool::{Outcome, Processor};

        fn run<P: Processor<Output: std::fmt::Debug>>(data: &[u8], mut processor: P) {
            let Ok(mut file) = Capture::read(Cursor::new(data.to_vec())) else {
                return;
            };
            while let Ok(Next::Packet(frame)) = file.next_frame() {
                assert_eq!(P::accepts(&frame), P::route(&frame).is_some());
                if let Ok(Outcome::Result(result)) = processor.process(&frame) {
                    let _ = format!("{result:?}");
                }
            }
        }
        run($data, $processor);
    };
}

fuzz_target!(|data: &[u8]| {
    {
        analyze!(huginn_net_tcp, data, TcpPacketProcessor::new(10, None, None));
    }
    {
        analyze!(huginn_net_http, data, HttpPacketProcessor::new(10, None, None, None));
    }
    {
        analyze!(huginn_net_tls, data, TlsPacketProcessor::new(10, None, Arc::from([])));
    }
});
