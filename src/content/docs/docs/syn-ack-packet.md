---
title: "TCP fingerprinting: SYN and SYN+ACK"
description: "Identify the operating system of clients and servers from their TCP SYN and SYN+ACK packets, with p0f signatures: TTL, MSS, window, options and quirks."
---

SYN (client) and SYN+ACK (server) share one p0f signature layout. A match names the OS. `Dist` is the hop count guessed from TTL. It is not a location.

## TCP Signature

For TCP traffic, **SYN** (client) and **SYN+ACK** (server) fingerprints share the same p0f-style **Sig** string: colon-separated fields, identical layout; only the observed values differ.

### TCP fingerprint Layout

<div class="tcp-sig-wrap">

<p style="margin:0 0 0.5rem 0; opacity:0.92;">TCP SYN/SYN+ACK fingerprint string (p0f family). Field definitions are in the <strong>Key</strong> table after this diagram.</p>

<div class="tcp-sig-formula">sig = ver : ittl : olen : mss : wsize , scale : olayout : quirks : pclass</div>

<div class="tcp-sig-example">
<div class="tcp-sig-part butter"><code>4</code><span class="tcp-sig-k">ver</span></div>
<span class="tcp-sig-sep">:</span>
<div class="tcp-sig-part peach"><code>120+8</code><span class="tcp-sig-k">ittl</span></div>
<span class="tcp-sig-sep">:</span>
<div class="tcp-sig-part butter"><code>0</code><span class="tcp-sig-k">olen</span></div>
<span class="tcp-sig-sep">:</span>
<div class="tcp-sig-part pink"><code>1452</code><span class="tcp-sig-k">mss</span></div>
<span class="tcp-sig-sep">:</span>
<div class="tcp-sig-part lilac"><code>65535,0</code><span class="tcp-sig-k">wsize, scale</span></div>
<span class="tcp-sig-sep">:</span>
<div class="tcp-sig-part wide sage"><code>mss,nop,nop,sok</code><span class="tcp-sig-k">olayout</span></div>
<span class="tcp-sig-sep">:</span>
<div class="tcp-sig-part blue"><code>df,id+</code><span class="tcp-sig-k">quirks</span></div>
<span class="tcp-sig-sep">:</span>
<div class="tcp-sig-part sand"><code>0</code><span class="tcp-sig-k">pclass</span></div>
</div>

<p class="tcp-sig-note"><strong>Example</strong> (Windows XP): <code style="word-break:break-all;">4:120+8:0:1452:65535,0:mss,nop,nop,sok:df,id+:0</code></p>

<p class="tcp-sig-note">Raw SYN string for integrations: HTTP header <code>x-huginn-net-tcp</code> (same layout as this page).</p>

</div>

| Key       | Description                                                                                                                                                                                                                                                                                                                                 |
| --------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `ver`     | Signature for IPv4 ('4'), IPv6 ('6').                                                                                                                                                                                                                                                                                        |
| `ittl`    | Initial TTL used by the OS. Almost all operating systems use 64, 128, or 255; ancient versions of Windows sometimes used 32, and several obscure systems sometimes resort to odd values such as 60.                                                                                                                                           |
| `olen`    | Length of IPv4 options or IPv6 extension headers.                                                                                                                                                                                                                                                                                           |
| `mss`     | Maximum segment size, if specified in TCP options. In a signature of the database, `*` says that the MSS varies depending on the parameters of sender's network link, and should not be a part of the signature. In this case, MSS will be used to guess the type of network hookup according to the [mtu] rules.                              |
| `wsize`   | Window size. Can be expressed as a fixed value, but many operating systems set it to a multiple of MSS or MTU, or a multiple of some random integer. P0f automatically detects these cases, and allows notation such as 'mss\*4', 'mtu\*4', or '%8192' to be used. In a signature of the database it can be `*`.                                             |
| `scale`   | Window scaling factor. `0` if the packet does not have that option. In a signature of the database it can be `*`.                                                                                                                                                                                                                                                                    |
| `olayout` | Comma-delimited layout and ordering of TCP options, if any. This is one of the most valuable TCP fingerprinting signals. See supported values below.                                                                                                                                                                                       |
| `quirks`  | Comma-delimited properties and quirks observed in IP or TCP headers. See supported values below.                                                                                                                                                                                                                                           |
| `pclass`  | Payload size classification: '0' for zero, '+' for non-zero, '\*' for any. The packets we fingerprint right now normally have no payloads, but some corner cases exist.                                                                                                                                                                    |

#### TCP Options (olayout)

Supported values for the `olayout` field:

| Value     | Description                                          |
| --------- | ---------------------------------------------------- |
| `eol+n`   | Explicit end of options, followed by n bytes of padding |
| `nop`     | No-op option                                         |
| `mss`     | Maximum segment size                                 |
| `ws`      | Window scaling                                       |
| `sok`     | Selective ACK permitted                              |
| `sack`    | Selective ACK (should not be seen)                   |
| `ts`      | Timestamp                                            |
| `?n`      | Unknown option ID n                                  |

#### Quirks

Supported values for the `quirks` field:

| Value     | Description                                                |
| --------- | ---------------------------------------------------------- |
| `df`      | "Don't fragment" set (probably PMTUD); ignored for IPv6      |
| `id+`     | DF set but IPID non-zero; ignored for IPv6                 |
| `id-`     | DF not set but IPID is zero; ignored for IPv6             |
| `ecn`     | Explicit congestion notification support                   |
| `0+`      | "Must be zero" field not zero; ignored for IPv6            |
| `flow`    | Non-zero IPv6 flow ID; ignored for IPv4                    |
| `seq-`    | Sequence number is zero                                    |
| `ack+`    | ACK number is non-zero, but ACK flag not set              |
| `ack-`    | ACK number is zero, but ACK flag set                       |
| `uptr+`   | URG pointer is non-zero, but URG flag not set             |
| `urgf+`   | URG flag used                                              |
| `pushf+`  | PUSH flag used                                             |
| `ts1-`    | Own timestamp specified as zero                            |
| `ts2+`    | Non-zero peer timestamp on initial SYN                     |
| `opt+`    | Trailing non-zero data in options segment                  |
| `exws`    | Excessive window scaling factor (> 14)                     |
| `bad`     | Malformed TCP options                                      |

## SYN Packet

Initiate a TCP connection. Sent by the client to a server.

### SYN Packet Analyzed

```bash
[TCP SYN] 1.2.3.4:1524 → 4.3.2.1:80
  OS:     Windows/win/XP
  Dist:   8
  Params: none
  Sig:    4:120+8:0:1452:65535,0:mss,nop,nop,sok:df,id+:0
```

### SYN Key Fields

- **OS**: `name/family/variant` from the label (`s:win:Windows:XP` prints `Windows/win/XP`). Empty flavor is `??`. No match, or no matcher, prints `???`.
- **Dist**: Hop count inferred from TTL. Not a match score. The sample SYN is TTL 120 against an initial 128, so `Dist` is 8 and `ittl` prints `120+8`.
- **Params**: Match annotations (`none`, `generic`, `fuzzy (…)`, `random_ttl`, …). See [Matching](../matching/).
- **Sig**: Observed signature (`ver:ittl:olen:mss:wsize,scale:olayout:quirks:pclass`). The `65535,0:mss,nop,nop,sok:df,id+` tail is the Windows XP signature in `p0f.fp`.

## SYN+ACK Packet

Sent by the server in response to a SYN, signaling acknowledgment and readiness to establish the connection.

### SYN+ACK Packet Analyzed

```bash
[TCP SYN+ACK] 4.3.2.1:80 → 1.2.3.4:1524
  OS:     Linux/unix/3.x
  Dist:   0
  Params: none
  Sig:    4:64+0:0:1460:mss*10,0:mss,nop,nop,sok:df:0
```

### SYN+ACK Key Fields

- **OS**: Same `name/family/variant` form. This sample is `s:unix:Linux:3.x` (`*:64:0:*:mss*10,0:mss,nop,nop,sok:df:0`).
- **Dist**: Hop count inferred from TTL. Not a match score. `0` when the capture sits on the responder (`64+0`).
- **Params**: Match annotations (`none`, `generic`, `fuzzy (…)`, `random_ttl`, …). See [Matching](../matching/).
- **Sig**: The TCP signature showing packet structure (ver:ittl:olen:mss:wsize,scale:olayout:quirks:pclass).
