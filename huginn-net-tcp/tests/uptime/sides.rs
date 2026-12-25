//! Which side an uptime belongs to.

use crate::support::Flow;

/// The handshake tells the client, whatever the ports are.
#[test]
fn test_uptime_goes_to_the_side_that_sent_the_packet() {
    for ports in [(50_000, 443), (50_000, 8443), (1000, 80), (80, 50_000)] {
        // `Flow` checks that the uptime is the one of the sender.
        let mut flow = Flow::with_ports(ports);
        flow.syn((1_000_000, 0));
        flow.syn_ack((5_000_000, 0));
        assert!(flow.client((1_000_100, 100)).is_some(), "{ports:?}");
        assert!(flow.server((5_000_100, 100)).is_some(), "{ports:?}");

        let mut flow = Flow::with_ports(ports);
        assert!(flow.client((1_000_000, 0)).is_none(), "{ports:?}");
        assert!(flow.client((1_000_100, 100)).is_none(), "{ports:?}: no handshake");
    }
}
