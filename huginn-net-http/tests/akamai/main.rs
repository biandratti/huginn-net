#![cfg(feature = "akamai")]

mod extractor;
mod fingerprint;
mod paper_golden;
mod synthetic_frames;

use huginn_net_http::{Akamai, Http2Frame, Parsed, extract_akamai_fingerprint};

fn complete(frames: &[Http2Frame]) -> Akamai {
    match extract_akamai_fingerprint(frames) {
        Ok(Parsed::Complete(fingerprint)) => fingerprint,
        other => panic!("expected a fingerprint, got: {other:?}"),
    }
}
