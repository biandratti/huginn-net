#[path = "../shared/cases/captures.rs"]
mod captures;
mod link_type;
mod parallel;
#[cfg(any(
    feature = "syn",
    feature = "syn-ack",
    feature = "mtu",
    feature = "uptime"
))]
mod pcap_golden;
mod stats;
mod truncated_pcap;
