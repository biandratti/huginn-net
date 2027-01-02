# Technical reference

For each fingerprint: what it is based on, what is read, and what happens when the data is not valid.

- [The rule for data that is not valid](#the-rule-for-data-that-is-not-valid)
- [Summary](#summary)
- [Matching with the p0f database](#matching-with-the-p0f-database)
- [TCP](#tcp), [MTU and uptime](#mtu-and-uptime), [Differences from p0f](#differences-from-p0f)
- [HTTP/1](#http1), [HTTP/2](#http2), [Akamai HTTP/2](#akamai-http2)
- [TLS (JA4)](#tls-ja4)
- [Parallel mode](#parallel-mode), [Lost packets](#lost-packets)
- [Where the errors are seen](#where-the-errors-are-seen)
- [Specifications](#specifications)

## The rule for data that is not valid

It is the same in every protocol:

| The data | Result |
|---|---|
| has not fully arrived | `Ok(Parsed::Incomplete)`: read more and call again |
| is of another protocol | `Err(NotHttp)`, `Err(NotClientHello)` |
| is broken, and the fingerprint **cannot be known** | `Err`: a wrong fingerprint is worse than none |
| is broken, but the fingerprint **is still right** | `Ok`, with the broken part in `malformed` |

`malformed` is a list of `Malformed { position, content }`: where it was, and its bytes as sent.

A TCP header arrives whole, in one packet, so `Parsed` is not used there.

## Summary

| | Read from | What you get | The fingerprint | Field | Based on |
|---|---|---|---|---|---|
| **TCP** | SYN, SYN+ACK | `ObservableTcp` | `P0fTcp` | `p0f` | p0f v3 |
| **HTTP** request | HTTP/1 and HTTP/2 | `ObservableHttpRequest` | `P0fHttpRequest` | `p0f` | p0f v3 |
| **HTTP** request | HTTP/2, the first of a connection | `ObservableHttpRequest` | `Akamai` | `akamai` | Akamai, Black Hat EU 2017 |
| **HTTP** response | HTTP/1 and HTTP/2 | `ObservableHttpResponse` | `P0fHttpResponse` | `p0f` | p0f v3 |
| **TLS** | ClientHello | `ObservableTlsClient` | `Ja4` | `ja4`, `ja4_original`, `ja4_stable_v1` | FoxIO JA4, and a variant of it (`ja4_stable_v1`) |

Each protocol has two types. The first one is what the data says, never a fingerprint. The second one, which the
analyzer gives, adds the fingerprints:

| | What was read, with `malformed` | What you get | Adds |
|---|---|---|---|
| **TCP** | `TcpOptions` | `ObservableTcp` | `p0f` |
| **HTTP/1** | `Http1Request`, `Http1Response` | `ObservableHttpRequest`, `ObservableHttpResponse` | `p0f` |
| **HTTP/2** | `Http2Request`, `Http2Response` | `ObservableHttpRequest`, `ObservableHttpResponse` | `p0f`, `akamai` (request) |
| **TLS** | `ClientHello` | `ObservableTlsClient` | `ja4`, `ja4_original`, `ja4_stable_v1` |

- In an HTTP request each fingerprint has its own feature: `p0f` needs `p0f-request`, and `akamai` needs `akamai`. With one of them, or both, the rest is the same.
- `malformed` is in what you get too. In TLS it is in `client_hello`. HTTP/2 only has it in requests.
- The fingerprint has the name of its method, and so does its field. `to_string()` gives its text.
- Only p0f has a database, so only `p0f` is [compared with one](#matching-with-the-p0f-database).
- An analyzer only reads HTTP without TLS, or [with a key log](#https-with-a-key-log). For the Akamai fingerprint of HTTPS in a proxy, give the decrypted bytes to `extract_akamai_fingerprint_from_bytes` or `AkamaiReader`.

### Only the parser

If you have the bytes yourself, without an analyzer:

| | Function | What you get |
|---|---|---|
| **Akamai** | `AkamaiReader`, `extract_akamai_fingerprint_from_bytes` | `ParsedAkamai` |
| **TLS** | `TlsClientHelloReader`, `parse_tls_client_hello` | `ParsedTls` |

## Matching with the p0f database

The `p0f` field is compared with the signatures. `malformed`, `akamai` and JA4 are never compared.

| | Compared | Matcher | Database | Section of `p0f.fp` | Match | In the result |
|---|---|---|---|---|---|---|
| **TCP** SYN | `P0fTcp` | `TcpMatcher::match_tcp_request` | `TcpDatabase` | `[tcp:request]` | `TcpMatch` | `os_matched` |
| **TCP** SYN+ACK | `P0fTcp` | `TcpMatcher::match_tcp_response` | `TcpDatabase` | `[tcp:response]` | `TcpMatch` | `os_matched` |
| **TCP** MTU | the MTU, a `u16` | `TcpMatcher::match_mtu` | `TcpDatabase` | `[mtu]` | `MtuMatch` | `link` |
| **HTTP** request | `P0fHttpRequest` | `HttpMatcher::match_http_request` | `HttpDatabase` | `[http:request]` | `HttpRequestMatch` | `browser_matched` |
| **HTTP** User-Agent | its text | `HttpMatcher::match_user_agent` | `HttpDatabase` | `ua_os` of `[http:request]` | `UaOsMatch` | `ua_os` |
| **HTTP** response | `P0fHttpResponse` | `HttpMatcher::match_http_response` | `HttpDatabase` | `[http:response]` | `HttpResponseMatch` | `web_server_matched` |

- `TcpMatcher` and `HttpMatcher` are traits of `huginn-net-tcp` and `huginn-net-http`, which do not know the database. You can write your own.
- `huginn-net-db` implements them: `TcpSignatureMatcher` and `HttpSignatureMatcher` borrow the database; `SharedTcpSignatureMatcher` and `SharedHttpSignatureMatcher` own it, for `with_matcher`.
- A signature of the database is a `Signature` (`tcp::Signature`, `http::Signature`): the same fields as `P0f...`, but it can have wildcards.

| Quality | Meaning |
|---|---|
| `Matched(Specific)` | every field fits a signature of a concrete system or program |
| `Matched(Generic)` | every field fits a generic signature |
| `Matched(Fuzzy(reason))` | only TCP: it fits with a tolerance of p0f, and `reason` says which |
| `NotMatched` | no signature fits |
| `Disabled` | there is no matcher |

The software (`expsw`) does not reject an HTTP signature, as in p0f: if it does not fit, the match is `dishonest`.

## TCP

- **Fingerprint:** `version:ittl:olen:mss:wsize,scale:olayout:quirks:pclass`, as p0f
- **Based on:** p0f v3. The [differences](#differences-from-p0f) are on purpose
- **RFCs:** 9293 (TCP), 791 (IPv4), 8200 (IPv6), 3168 (ECN), 7323 (timestamps)

| What is wrong | Result |
|---|---|
| An option is cut off, or declares a wrong length | `malformed`, and the quirk `bad`. Position: its place in `olayout` |
| Odd but valid, such as a sequence number of 0 | a p0f quirk, such as `seq-`. Not in `malformed` |
| Flags that cannot be together: SYN+FIN, SYN+RST, FIN+RST; or none of SYN, ACK, FIN, RST | `Err(InvalidTcpFlags)` |
| The TCP header is cut off, or a length is wrong | `Err(Parse)` |
| An IP fragment that is not [joined](#ip-fragments) | `Err(Parse)` |

`bad` is in both places because it is part of the p0f signature: `malformed` says which option it was.

### MTU and uptime

- **MTU:** the MSS plus the IP and TCP headers without options (RFC 9293, 3.7.1). No result if there is no MSS, or it is 0.
- **Uptime:** from two timestamps of the same connection (RFC 7323), with the limits of p0f. It is only real if the system starts its timestamps at 0: current ones start at a random number.
- Neither gives errors of its own: if it cannot be calculated, there is no result.

### Differences from p0f

Signatures, MTU, uptime and the way connections are followed are the ones of
p0f 3.09b, and were compared with it on the same captures. These differences are
on purpose:

| | p0f | huginn-net-tcp |
|---|---|---|
| Uptime: a packet is compared with | the last SYN or SYN+ACK of the host, also from another connection | the SYN or SYN+ACK of its own connection, because current systems can start each connection at a random number (RFC 7323, sections 5.4 and 7.1) |
| Connections that are not HTTP, such as TLS, or whose HTTP was already read | no longer followed, so mostly without uptime | followed, with uptime |
| SYN+ACK without its SYN | ignored | signature and MTU, without uptime: the capture may only have one direction |
| SYN of NMap | no MTU | MTU |
| IPv6 packet with extension headers (RFC 8200) | ignored | read, with their length in `olen` |
| Packet without a length, captured before the network card splits it | ignored | read |
| MTU above 65535 | reported | not reported |
| TCP options | stops after 24 and reports the quirk `bad`; `opt+` skips the last byte | all are read; `opt+` counts the last byte too |
| Signature for IPv4 only (`4:...`) | also matched with IPv6 packets | only with IPv4 packets, as the format says |
| Distance of a packet close to the signature of a tool, such as NMap, that is not reported | 0 | guessed from the TTL, as for any unknown packet |
| Signature with a TTL such as `64-` | its length of IP options is read wrong if it is not 0 | read as it is written |
| Quirk `ack+` | checks one bit of the number, so some are missed | any number that is not 0 |
| Connections older than 30 seconds | looked for every 50 packets | no longer followed after exactly 30 seconds |

The uptime of a connection that ends right after its handshake is sometimes
reported by p0f only, from an earlier connection of the same host.

## HTTP/1

- **Fingerprint:** `version:horder:habsent:expsw`, as p0f
- **Based on:** p0f v3
- **RFCs:** 9110 (HTTP), 9112 (HTTP/1.1), 10025 (cookies)

| What is wrong | Result |
|---|---|
| A line is not a header: `Host : a`, or no colon | `malformed`, and not in the signature. Position: the one of the header that follows |
| A control character in a value | the same |
| A NUL, or a CR without its LF, in a header line | `Err(Parse)`: it is not safe to say where the line ends |
| A value is not UTF-8 | valid (RFC 9110). Those bytes are replaced in the text |
| The first line is broken | `Err(Parse)`, or `Err(NotHttp)` if it does not look like HTTP |
| The headers are larger than 32 KB (analyzer) | `Err(Parse)` |

**Difference from p0f:** if a line is not a header, p0f gives no signature. Here you get the one of the valid headers, and
it can match the database: look at `malformed` too, because a real browser does not send such a line.

## HTTP/2

- **Fingerprint:** the one of HTTP/1, with version `2`. The p0f database has no signatures for it
- **RFCs:** 9113 (HTTP/2), 7541 (HPACK), 9110 (HTTP)

| What is wrong | Result |
|---|---|
| A SETTINGS, WINDOW_UPDATE or PRIORITY frame of the client has a size that its type does not allow | `malformed`. Position: the number of the frame, from 0 |
| The headers cannot be decoded (HPACK) | `Err(Parse)` |
| No `:method` or `:path` in a request, or no `:status` of three digits in a response | `Err(Parse)`, only for that one. A `CONNECT` has no `:path`, and is valid |
| A frame is larger than 16 KB, or the decoded headers than 64 KB | `Err(Parse)` |
| The headers, with the frames kept for them, are larger than 32 KB as sent (analyzer) | `Err(Parse)` |

The SETTINGS of the server are not read, so `malformed` of an HTTP/2 response is always empty.

## Akamai HTTP/2

- **Fingerprint:** `SETTINGS|WINDOW_UPDATE|PRIORITY|pseudo-header order`, such as `1:65536;2:0|15663105|0|m,a,s,p`
- **Based on:** the Akamai paper of Black Hat EU 2017
- **RFCs:** 9113 (HTTP/2), 7541 (HPACK), 9218 (priorities)

The fingerprint uses the first SETTINGS, the first WINDOW_UPDATE of the connection, every PRIORITY and the
pseudo-headers of the first request. If one of them is broken, the parser gives an error. Other broken frames, such as
a second SETTINGS or the WINDOW_UPDATE of a stream, do not change the fingerprint: they are in `malformed`.

In `ObservableHttpRequest` every broken frame is in `malformed`, and the request is still valid. `akamai` is `None` if the
fingerprint needed the frame.

| What is wrong | Result of the parser |
|---|---|
| No SETTINGS before the first request | `Err(NoSettingsFrame)` |
| A SETTINGS, WINDOW_UPDATE or PRIORITY that the fingerprint uses has a wrong size, or any frame is larger than 16 KB | `Err(MalformedFrame)` |
| The headers cannot be decoded, or have no pseudo-header | `Err(MalformedPseudoHeaders)` |
| The first request does not end in 64 KB (`AkamaiReader`) | `Err(NoRequestHeaders)` |
| One of those frames that the fingerprint does not use has a wrong size | `malformed`. Position: the number of the frame, from 0 |
| No WINDOW_UPDATE, or no PRIORITY | valid: `00` and `0` |

If a connection changes from HTTP/1 to HTTP/2 (`Upgrade: h2c`), the HTTP/2 part is only read with
`with_all_requests()`, and only its frames, not the header `HTTP2-Settings`.

## HTTPS with a key log

- **What it gives:** the requests, as if they were sent without TLS: the same types, fingerprints and errors. `transport` in `HttpRequestOutput` has the TLS version and the cipher suite. Responses are not read
- **Where:** locally, with a client that you control, because it has to write its secrets. To get the Akamai fingerprint of your users on a server, use [huginn-proxy](https://github.com/biandratti/huginn-proxy): it terminates TLS, so it needs no key log. TCP and JA4 fingerprints need neither: what they read is not encrypted
- **Read:** TLS 1.3 and 1.2, with the cipher suites below. The feature is `keylog` in `huginn-net-http`, and `http-keylog` in `huginn-net`. It is experimental: its API can change in a minor release
- **RFCs:** 9850 (key log), 9846 (TLS 1.3), 5246 (TLS 1.2), 5288 and 5289 (AES-GCM), 7905 (ChaCha20-Poly1305)

| Version | Cipher suites that are read |
|---|---|
| TLS 1.3 | `TLS_AES_128_GCM_SHA256` (`0x1301`), `TLS_AES_256_GCM_SHA384` (`0x1302`), `TLS_CHACHA20_POLY1305_SHA256` (`0x1303`) |
| TLS 1.2, AES-128-GCM | RSA (`0x009C`), DHE_RSA (`0x009E`), ECDHE_ECDSA (`0xC02B`), ECDHE_RSA (`0xC02F`) |
| TLS 1.2, AES-256-GCM | RSA (`0x009D`), DHE_RSA (`0x009F`), ECDHE_ECDSA (`0xC02C`), ECDHE_RSA (`0xC030`) |
| TLS 1.2, ChaCha20-Poly1305 | ECDHE_RSA (`0xCCA8`), ECDHE_ECDSA (`0xCCA9`), DHE_RSA (`0xCCAA`) |

Any other is `UnsupportedCipherSuite`, with its number: CBC, CCM, RC4, 3DES, ARIA, Camellia, and the ones with PSK.
The server chooses the suite, so this happens mostly with old servers. TLS 1.1 and older, and QUIC, are not read.

| What is wrong | Result |
|---|---|
| A line of the key log is not valid, such as the last one of a file that is being written | not read, and counted in `KeyLog::invalid_lines()`. Other labels are not an error |
| The key log does not have the secrets of the connection | nothing, and no error. The metric `undecrypted` counts it |
| The client offers early data, and its secret is not in the key log | the same: a request could be lost, and the next one taken for the first |
| The client offers early data, and no secret opens its records | skipped, up to 32 KB: the server may have chosen another cipher. If none opens later, nothing, and `undecrypted` counts it |
| The file is followed (`KeyLog::follow`), and the secrets come later | up to 32 KB of the connection wait for them, for up to 60 s since its SYN. They are read with the next packet of the client |
| The file cannot be read | `Err(Io)`. With `KeyLog::follow`, a file that does not exist yet is not an error, and a directory or a device is |
| The capture does not have the SYN | nothing, and no error |
| Another TLS version, or a cipher suite that is not in the table above | `Err(Decrypt(UnsupportedVersion))` or `Err(Decrypt(UnsupportedCipherSuite))` |
| A record does not open with the secret | `Err(Decrypt(WrongSecret))` |
| A record or a message is not valid TLS | `Err(Decrypt(Malformed))` |
| The early data, or the ServerHello, is larger than 32 KB | `Err(Decrypt(TooLarge))` |
| A segment was not captured, and more than 32 KB came after it | `Err(Decrypt(Missing))` |
| A second handshake in TLS 1.2 | `Err(Decrypt(Renegotiation))`. The requests before it are read |

After one of these errors, nothing else of that connection is read: each record needs the number of the ones
before. A request that is broken, in records that are not, does not hide the next one (`with_all_requests()`).

Early data (0-RTT) is read if the server accepted it. If not, the client sends the request again, and it is read
once. With Encrypted Client Hello, a client logs its secrets with a random that the capture does not show, so
there is nothing.

## TLS (JA4)

- **Fingerprint:** JA4, in four forms: `ja4`, `ja4_r`, `ja4_o`, `ja4_ro`. With the feature `stable-v1`, also `ja4_s1` and `ja4_rs1`
- **Based on:** FoxIO JA4
- **Stable variant:** `ja4_s1` and `ja4_rs1` are not part of FoxIO JA4. They are JA4 without the extensions that change when a session is resumed: see [JA4S1.md](huginn-net-tls/JA4S1.md)
- **RFCs:** 9846 (TLS 1.3), 5246 (TLS 1.2), 8701 (GREASE), 6066 (SNI), 7301 (ALPN), 8422 (point formats)

| What is wrong | Result |
|---|---|
| The content of `server_name`, `supported_groups` or `ec_point_formats` | `malformed`. Position: its place in `extensions`. JA4 only uses their type |
| The content of ALPN, `signature_algorithms` or `supported_versions` | `Err(Parse)`: JA4 uses it |
| One of those three is repeated | `Err(Parse)`: it would give two different JA4 |
| The list of extensions, or another part of the ClientHello | `Err(Parse)` |
| A TLS record that is empty or too large, or another one in the middle | `Err(Parse)` |
| The ClientHello is larger than 16 KB | `Err(Parse)` |
| A name is not UTF-8 | valid. `sni` has those bytes escaped, as `\xff`; `alpn` has the bytes as sent |

## Parallel mode

With `with_parallel(workers)`, in every analyzer. In `HuginnNet`, each worker reads the three protocols of its
connections.

| | Live capture on Linux | Live capture on macOS and Windows, and files |
|---|---|---|
| Who reads the packets | each worker, its own | one thread, for all the workers |
| Who chooses the worker | the kernel (`PACKET_FANOUT`) | that thread, with a hash of the addresses and ports |
| If a worker is late | its buffer in the kernel fills, and the kernel drops packets | the thread that reads waits for it |

Speed with 8 workers:

| | One thread (sequential mode) | Live capture on Linux | The others |
|---|---|---|---|
| TCP, packets/s | 1.94M | 6.13M | 752K |
| HTTP/1, packets/s | 894K | 2.47M | 732K |
| TLS, ClientHellos/s | 74.7K | 248K | 231K |

- A connection is never split: both directions go to the same worker. With IPv6 on Linux, from version 6.6.
- The speeds were measured from memory, without a network, and all of them on Linux: see the [benches](benches/README.md).

### IP fragments

A router can split an IPv4 packet, and only its first part has the ports. So the parts are joined before the worker is
chosen:

| | Who joins them |
|---|---|
| Files, sequential mode, and macOS and Windows | the library, IPv4 and IPv6 |
| Parallel live capture on Linux | the kernel, only IPv4 |

- A joined packet counts once in `packets`, and one that cannot be joined is one of the `errors`. The ones of the kernel
  are not counted.
- The kernel gives the joined packet to one program only. If two read the same interface in parallel mode, or two
  analyzers do, only one of them has it. `HuginnNet` reads the three protocols with one.
- The functions that take one packet, such as `HuginnNet::analyze_tcp`, do not join them.

When the library cannot join a packet (RFC 791, 3.2, and RFC 8200, 4.5):

| What is wrong | Result |
|---|---|
| A part comes again | skipped |
| Two parts overlap, one is after the last one, or has a wrong length | the packet is an error. The same in IPv4 |
| The capture does not have all of a part | the packet is an error |
| The packet is larger than 65,535 bytes | an error |
| A part is missing 30 seconds after the first one that came, or at the end | an error |
| More than 4 MB are waiting | the oldest packet is an error |

### Lost packets

In live capture, packets wait in a buffer of the system. If they come faster than they are read, it fills and
the system drops the new ones. A connection with a lost packet can be left without its fingerprint.
[What to do](huginn-net-tcp/README.md#lost-packets).

- `dropped` counts them, only on Linux. In parallel mode, `workers` has the ones of each worker.
- If only one worker loses packets, it has a very large connection. More workers do not help, as a connection is never split: a larger buffer does.
- Not counted: what the network card loses (see `ip -s link`), what is still in the buffer when the capture
  stops, and the first 10 ms of parallel mode on Linux, while the workers open the interface.
- `net.core.rmem_default` is the size of the buffer of each worker. It changes the one of every program, and only
  of those started after. To keep it after a reboot, set it in a file of `/etc/sysctl.d/`.

## Where the errors are seen

| You use | An error is | `malformed` is |
|---|---|---|
| **A parser**, such as `parse_tls_client_hello` | the `Err` that it returns | in what it returns |
| **An analyzer** (`HuginnNetTcp`, `HuginnNetHttp`, `HuginnNetTls`, `HuginnNet`) | counted in `stats()`, and logged with `debug` | in the result |

- An error never stops an analyzer: it goes on with the next packet.
- In `HuginnNet`, a protocol that fails does not stop the others.
- For an analyzer, a connection of another protocol is not an error: it gives no result.

## Specifications

| | |
|---|---|
| p0f v3 | <https://lcamtuf.coredump.cx/p0f3/README> |
| JA4 | <https://github.com/FoxIO-LLC/ja4> |
| Akamai HTTP/2 | [Black Hat EU 2017](https://www.blackhat.com/docs/eu-17/materials/eu-17-Shuster-Passive-Fingerprinting-Of-HTTP2-Clients-wp.pdf) |
| IP | [RFC 791](https://www.rfc-editor.org/rfc/rfc791), [RFC 8200](https://www.rfc-editor.org/rfc/rfc8200) |
| TCP | [RFC 9293](https://www.rfc-editor.org/rfc/rfc9293), [RFC 3168](https://www.rfc-editor.org/rfc/rfc3168), [RFC 7323](https://www.rfc-editor.org/rfc/rfc7323) |
| HTTP | [RFC 9110](https://www.rfc-editor.org/rfc/rfc9110), [RFC 9112](https://www.rfc-editor.org/rfc/rfc9112), [RFC 10025](https://www.rfc-editor.org/rfc/rfc10025) |
| HTTP/2 | [RFC 9113](https://www.rfc-editor.org/rfc/rfc9113), [RFC 7541](https://www.rfc-editor.org/rfc/rfc7541), [RFC 9218](https://www.rfc-editor.org/rfc/rfc9218) |
| Key log | [RFC 9850](https://www.rfc-editor.org/rfc/rfc9850), [RFC 5288](https://www.rfc-editor.org/rfc/rfc5288), [RFC 5289](https://www.rfc-editor.org/rfc/rfc5289), [RFC 7905](https://www.rfc-editor.org/rfc/rfc7905) |
| TLS | [RFC 9846](https://www.rfc-editor.org/rfc/rfc9846), [RFC 5246](https://www.rfc-editor.org/rfc/rfc5246), [RFC 8701](https://www.rfc-editor.org/rfc/rfc8701), [RFC 6066](https://www.rfc-editor.org/rfc/rfc6066), [RFC 7301](https://www.rfc-editor.org/rfc/rfc7301), [RFC 8422](https://www.rfc-editor.org/rfc/rfc8422) |
