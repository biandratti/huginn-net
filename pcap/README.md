# Captures for the tests

The files that come from other projects:

| From | Files |
|---|---|
| [Arkime](https://github.com/arkime/arkime/tree/main/tests/pcap), Apache-2.0 | `http-simple-get.pcap`, `mysql-tls.pcap`, `openssl-ssl3.pcap`, `socks5-http-302-frag.pcap`, `tls-alpn-h2.pcap`, `tls-split-client-hello.pcap`, `tls13.pcap`, `twovlan.pcap`, `v6-http.pcap` |
| [JA4](https://github.com/FoxIO-LLC/ja4/tree/main/pcap) | `macos_tcp_flags.pcap`, `sigalg-grease.*`, `tls12.pcap`, `tls-non-ascii-alpn.*` |
| [nDPI](https://github.com/ntop/nDPI/tree/dev/tests/cfgs/default/pcap), LGPL-3.0, each one of a known system | `fp_tcp_*` |
| `mergecap` of `twovlan.pcap` and `tls-alpn-h2.pcap` | `two-interfaces.pcapng` |

Several requests in one connection, sent by a real client to a local server. The IP and TCP headers were
added later:

| From | Files |
|---|---|
| curl 8.5: GET, POST, POST in chunks, GET | `http-keep-alive.pcap` |
| Node 24, 10 requests, 2 of them with trailers | `http2-requests.pcap` |

Two connections through a Linux 6.14 router, whose next network has an MTU of 600. The same ones before the router and
after it, where the request and the ClientHello are in three fragments each:

| From | Files |
|---|---|
| curl 8.5 with a long cookie, and `openssl s_client` 3.0.13 with long ALPN names | `ip-fragments-before.pcap`, `ip-fragments.pcap` |

HTTPS with the secrets of each client, in `keylog/`: the `.keys` file next to each `.pcap`. Real clients and a
local server, in a network without other traffic, with a test certificate. The secrets open nothing else:

| From | Files |
|---|---|
| curl 8.5 (OpenSSL 3.0.13), one capture for each cipher | `tls12-aes128`, `tls12-aes256`, `tls12-chacha`, `tls12-cbc` (not supported), `tls13-aes128`, `tls13-chacha` |
| curl 8.5: two requests in HTTP/2 and in HTTP/1.1, a HelloRetryRequest, a client certificate of 31 KB | `tls13-curl-two`, `tls13-http11`, `tls13-retry`, `tls13-client-cert` |
| Chrome 159 and Firefox 159.0.1 | `tls12-chrome`, `tls13-chrome`, `tls12-firefox`, `tls13-firefox` |
| `openssl s_client`: early data that the server accepts, and that it rejects (the data is the one of `http2-chrome-157.pcap`), and two KeyUpdate | `tls13-early-data`, `tls13-early-data-rejected`, `tls13-key-update` |

Their requests in `huginn-net-http/tests/snapshots/keylog/`, one file for each capture, are what the server (Node 24) logged.

The expected values in the snapshots of a new capture come from other tools, not from our output:
p0f 3.09b for TCP and HTTP (without the VLAN tags, which it cannot read) and tshark for JA4.
For `fp_tcp_*` the signatures come from the bytes of the packets. The system is what our database says today,
which is not always the real one: no match for some, and FreeBSD 15 is a fuzzy match of 9.x.
