---
title: "HTTP fingerprinting: p0f and Akamai"
description: Fingerprint browsers and web servers from the order of their HTTP headers with p0f signatures, and HTTP/2 clients with the Akamai fingerprint.
---

HTTP fingerprints follow the p0f request and response layout. The matcher compares header order and a few header values to `p0f.fp`. The `User-Agent` or `Server` substring in `expsw` is not part of the match. It only flags a header that disagrees with the signature.

## HTTP signature

For HTTP traffic, signature layout is as follows:

<div class="tcp-sig-formula">sig = ver : horder : habsent : expsw</div>

| Key       | Description                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| --------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `ver`     | `0` HTTP/1.0, `1` HTTP/1.1, `2` HTTP/2, `3` HTTP/3, or `*` for any. The analyzer reads HTTP/1 and HTTP/2.                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| `horder`  | Comma-separated, ordered list of headers that should appear in matching traffic. Substrings to match within each of these headers may be specified using a name=[value] notation. The signature will be matched even if other headers appear in between, as long as the list itself is matched in the specified sequence. Headers that usually do appear in the traffic, but may go away (e.g. Accept-Language if the user has no languages defined, or Referer if no referring site exists) should be prefixed with '?', e.g. "?Referer". P0f will accept their disappearance, but will not allow them to appear at any other location. |
| `habsent` | Comma-separated list of headers that must not appear in matching traffic. This is particularly useful for noting the absence of standard headers (e.g. 'Host'), or for differentiating between otherwise very similar signatures.                                                                                                                                                                                                                                                                                                       |
| `expsw`   | Expected substring in 'User-Agent' or 'Server'. This is not used to match traffic, and merely serves to detect dishonest software. If you want to explicitly match User-Agent, you need to do this in the 'horder' section.                                                                                                                                                                                                                                                                                                               |

## HTTP Request

A request fingerprint is the client's header order. The label, when the database has one, is a browser.

### HTTP Request Analyzed

```bash
[HTTP Request] 1.2.3.4:1524 → 4.3.2.1:80
  Browser: Firefox
  Lang:    English
  Params:  none
  UA/OS:   consistent (Windows)
  Sig:     1:Host,User-Agent,Accept=[,*/*;q=],?Accept-Language=[;q=],Accept-Encoding=[gzip, deflate],?DNT=[1],Connection=[keep-alive],?Referer:Accept-Charset,Keep-Alive:Firefox/
```

### HTTP Request Key Fields

- **Browser**: `label.name` when it is set. This sample matches `s:!:Firefox:10.x or newer`; the line prints `Firefox`, and `10.x or newer` is `browser.variant`. HTTP matching is exact only (`Specific` / `Generic`); there is no fuzzy tier. No match prints `???`.
- **Lang**: The detected language from Accept-Language header.
- **Params**: Match notes (`none`, `dishonest`, `anonymous`, `generic`). `expsw` never rejects; a contradicting User-Agent sets `dishonest`.
- **UA/OS**: Printed `consistent (Windows)`, `divergent (ua=…, net=…)`, or `not checked (…)`. The enum is `Consistent` / `Divergent` / `NotChecked`. See [Matching](../matching/).
- **Sig**: The HTTP request signature showing header order and values.

## HTTP Response

A response fingerprint is the server's header order. The label, when the database has one, is a web server.

### HTTP Response Analyzed

```bash
[HTTP Response] 91.189.91.21:80 → 192.168.1.22:58494
  Server:  nginx
  Params:  none
  Sig:     1:Server,Date,Content-Type,?Content-Length,?Last-Modified,Connection=[close]:Keep-Alive,Accept-Ranges:nginx/
```

The arrow is the host that sent the response, then the client. `Server` is `label.name` (`s:!:nginx:1.x` → `nginx`; flavor `1.x` is `web_server.variant`). The `Server` header text is the `expsw` field (`nginx/`), not the `Server:` line. `anonymous` is a different case: the response had no `Server` header at all.

### HTTP Response Key Fields

- **Server**: The identified web server, when a matcher is attached.
- **Params**: Match notes (`none`, `dishonest`, `anonymous`, `generic`), same rules as requests.
- **Sig**: The HTTP response signature showing header order and values.

## What is read

- **The first request and the first response of each connection.** To read every request, for example behind a proxy, use `with_all_requests()` (`with_all_http_requests()` in `HuginnNet`). Of the responses, only the first is read.
- **Only if the capture has the SYN of the client.** Connections that were already open are not read.

| Traffic | TCP (p0f) | HTTP (p0f) | Akamai HTTP/2 | TLS (JA4) |
|---------|-----------|------------|---------------|-----------|
| Plain HTTP | yes | yes | yes, with HTTP/2 | - |
| HTTPS | yes | with a [key log](../https-key-log/) | with a key log, or [in a proxy](#akamai-without-an-analyzer) | yes |

## Akamai HTTP/2

The fingerprint of an HTTP/2 client ([Black Hat EU 2017](https://www.blackhat.com/docs/eu-17/materials/eu-17-Shuster-Passive-Fingerprinting-Of-HTTP2-Clients-wp.pdf)). It needs the feature `akamai`, or `http-akamai` in `huginn-net`. Both are in `full`.

p0f HTTP signatures are for HTTP/1. An HTTP/2 request gets one too, but the bundled database has none to compare it with.

### Akamai fingerprint layout

<div class="tcp-sig-wrap">

<div class="tcp-sig-formula"><strong>SETTINGS</strong> | <strong>WINDOW_UPDATE</strong> | <strong>PRIORITY</strong> | <strong>pseudo-headers</strong></div>

<div class="tcp-sig-example akamai-sig-flow">
<div class="tcp-sig-part wide sage"><code>1:65536;2:0;4:6291456;6:262144</code><span class="tcp-sig-k">SETTINGS (id:value;…)</span></div>
<span class="tcp-sig-sep">|</span>
<div class="tcp-sig-part peach"><code>15663105</code><span class="tcp-sig-k">WINDOW_UPDATE</span></div>
<span class="tcp-sig-sep">|</span>
<div class="tcp-sig-part butter"><code>0</code><span class="tcp-sig-k">PRIORITY</span></div>
<span class="tcp-sig-sep">|</span>
<div class="tcp-sig-part lilac"><code>m,a,s,p</code><span class="tcp-sig-k">:method :authority …</span></div>
</div>

<p class="tcp-sig-note"><strong>Example</strong> (Chrome 157): <code style="word-break:break-all;">1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p</code></p>

</div>

| Segment | What it is |
| ------- | ---- |
| SETTINGS | The first SETTINGS of the client, as `id:value`, in the order sent. |
| WINDOW_UPDATE | The first one of the connection. `00` if there is none. |
| PRIORITY | `stream:exclusive:depends_on:weight` of each frame, such as `1:0:0:221,3:0:0:201`. `0` if there is none. |
| Pseudo-headers | Order of `:method`, `:path`, `:authority` and `:scheme` in the first request, as `m`, `p`, `a`, `s`. |

### In the results

The first HTTP/2 request of a connection has it, in `sig.akamai`:

```bash
[HTTP Request] 192.0.2.1:40002 → 198.51.100.1:80
  Browser: ???
  Lang:    English
  Params:  none
  UA/OS:   not checked (no match)
  Sig:     2:…
  Akamai:  1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p
```

```rust
if let Some(akamai) = &request.sig.akamai {
    println!("{akamai}");
}
```

### Akamai without an analyzer

In a proxy that terminates TLS, pass the decrypted bytes of the client as they arrive, from the start of the connection:

```rust
use huginn_net_http::Parsed;
use huginn_net_http::akamai_reader::AkamaiReader;

let mut reader = AkamaiReader::new();

if let Parsed::Complete(parsed) = reader.add_bytes(&http2_data)? {
    println!("{}", parsed.akamai);
}
```

It is `Parsed::Incomplete` until the first request has arrived.

The bytes must be the ones that the client sent. Behind a hop that opens its own HTTP/2 connection, the fingerprint is the one of that hop.

[huginn-proxy](https://github.com/biandratti/huginn-proxy) does this, and passes the fingerprint to the backend in the header `x-huginn-net-akamai`.

## Broken messages

A header line that is not valid, such as `Host : a`, is not in the signature: it is in `malformed`, with its position. So are the broken HTTP/2 frames of a request. Each case is in [TECHNICAL.md](https://github.com/biandratti/huginn-net/blob/master/TECHNICAL.md#http1).
