---
title: Differences from p0f
description: What Huginn Net keeps from p0f v3, what it does differently on purpose for current networks, and the RFCs that were replaced since 2012.
---

Huginn Net is based on [p0f v3](https://lcamtuf.coredump.cx/p0f3/README), by Michal Zalewski, and brings it up to date for current networks. It is an independent project, written in Rust.

**The same:** the format of the signatures and of `p0f.fp`, how they are matched, the MTU, the uptime, and how connections are followed. TCP was compared with p0f 3.09b on the same captures.

**Different on purpose:** what is on this page.

## Uptime and connections

| | p0f | Huginn Net |
|---|---|---|
| A packet is compared with | the last SYN or SYN+ACK of the host, also from another connection | the SYN or SYN+ACK of its own connection. Current systems can start each connection at a random number (RFC 7323, sections 5.4 and 7.1) |
| Connections that are not HTTP, such as TLS, or whose HTTP was already read | no longer followed, so mostly without uptime | followed, with uptime |
| SYN+ACK without its SYN | ignored | signature and MTU, without uptime: the capture may only have one direction |
| Connections older than 30 seconds | looked for every 50 packets | no longer followed after exactly 30 seconds |

The uptime of a connection that ends right after its handshake is sometimes reported by p0f only, from an earlier connection of the same host.

## Packets

| | p0f | Huginn Net |
|---|---|---|
| IPv6 packet with extension headers (RFC 8200) | ignored | read, with their length in `olen` |
| Packet without a length, captured before the network card splits it | ignored | read |
| TCP options | stops after 24 and reports the quirk `bad`. `opt+` skips the last byte | all are read. `opt+` counts the last byte too |
| Quirk `ack+` | checks one bit of the number, so some are missed | any number that is not 0 |
| SYN of NMap | no MTU | MTU |
| MTU above 65535 | reported | not reported |

## Signatures

| | p0f | Huginn Net |
|---|---|---|
| Signature for IPv4 only (`4:...`) | also matched with IPv6 packets | only with IPv4 packets, as the format says |
| Signature with a TTL such as `64-` | its length of IP options is read wrong if it is not 0 | read as it is written |
| Distance of a packet close to the signature of a tool, such as NMap, that is not reported | 0 | guessed from the TTL, as for any unknown packet |

The bundled `p0f.fp` is the one of p0f, with changes from 2025 and 2026. See [Matching](../matching/).

## HTTP

| | p0f | Huginn Net |
|---|---|---|
| A line is not a header | no signature | the signature of the valid headers, and the line in `malformed` |
| HTTP/2 | not read | read, with the [Akamai fingerprint](../http/#akamai-http2) |
| HTTPS | not read | [JA4](../tls/) from the ClientHello. The requests too, [with a key log](../https-key-log/) |

## The RFCs

p0f v3 is from 2012. Most of the RFCs of that time were replaced since then. Huginn Net follows the current ones:

| | In 2012 | Now |
|---|---|---|
| TCP | RFC 793 | [RFC 9293](https://www.rfc-editor.org/rfc/rfc9293) |
| TCP timestamps and window scale | RFC 1323 | [RFC 7323](https://www.rfc-editor.org/rfc/rfc7323) |
| IPv6 | RFC 2460 | [RFC 8200](https://www.rfc-editor.org/rfc/rfc8200) |
| HTTP/1.1 | RFC 2616 | [RFC 9110](https://www.rfc-editor.org/rfc/rfc9110) and [RFC 9112](https://www.rfc-editor.org/rfc/rfc9112) |
| Cookies | RFC 6265 | [RFC 10025](https://www.rfc-editor.org/rfc/rfc10025) |
| HTTP/2 | - | [RFC 9113](https://www.rfc-editor.org/rfc/rfc9113) |

What is read for each fingerprint, and what happens with broken data, is in [TECHNICAL.md](https://github.com/biandratti/huginn-net/blob/master/TECHNICAL.md).
