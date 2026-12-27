# Captures for the tests

The files that come from other projects:

| From | Files |
|---|---|
| [Arkime](https://github.com/arkime/arkime/tree/main/tests/pcap), Apache-2.0 | `http-simple-get.pcap`, `mysql-tls.pcap`, `openssl-ssl3.pcap`, `socks5-http-302-frag.pcap`, `tls-alpn-h2.pcap`, `tls-split-client-hello.pcap`, `tls13.pcap`, `twovlan.pcap`, `v6-http.pcap` |
| [JA4](https://github.com/FoxIO-LLC/ja4/tree/main/pcap) | `macos_tcp_flags.pcap`, `sigalg-grease.*`, `tls12.pcap`, `tls-non-ascii-alpn.*` |
| `mergecap` of `twovlan.pcap` and `tls-alpn-h2.pcap` | `two-interfaces.pcapng` |

Several requests in one connection, sent by a real client to a local server. The IP and TCP headers were
added later:

| From | Files |
|---|---|
| curl 8.5: GET, POST, POST in chunks, GET | `http-keep-alive.pcap` |
| Node 24, 10 requests, 2 of them with trailers | `http2-requests.pcap` |

The expected values in the snapshots of a new capture come from other tools, not from our output:
p0f 3.09b for TCP and HTTP (without the VLAN tags, which it cannot read) and tshark for JA4.
