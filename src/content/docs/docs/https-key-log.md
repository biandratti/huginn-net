---
title: HTTPS requests with a key log
description: Read and fingerprint the HTTP requests inside TLS 1.2 and 1.3 connections with an SSLKEYLOGFILE, in live traffic or a capture file. For test data only.
---

Browsers, curl and others write the secrets of their TLS connections to the file that the variable `SSLKEYLOGFILE` names. With that file, the analyzer reads the HTTP requests of those connections, in TLS 1.2 and 1.3, next to their TCP and TLS fingerprints.

:::danger[Only for test data]
Who has this file can read those connections, and [RFC 9850](https://www.rfc-editor.org/rfc/rfc9850#section-1.1) forbids its use in production. The results have what HTTPS hides, such as cookies and URLs.
:::

For the clients of your own server, use a proxy that terminates TLS, such as [huginn-proxy](https://github.com/biandratti/huginn-proxy). It needs no key log.

## Feature

It is **experimental**: its API can change in a minor release. It is not in `full`.

```toml
[dependencies]
huginn-net = { version = "{{huginn-net}}", features = ["full", "http-keylog"] }
```

In `huginn-net-http` the feature is `keylog`.

## A capture file

Capture while the client writes its secrets:

```bash
SSLKEYLOGFILE=/tmp/curl.keys curl https://example.com
```

```rust
use huginn_net::{FingerprintResult, HuginnNet, KeyLog};
use std::sync::mpsc;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let keylog = KeyLog::from_file("/tmp/curl.keys")?;
    let mut analyzer = HuginnNet::new(1000)?.with_keylog(keylog);

    let (sender, receiver) = mpsc::channel::<FingerprintResult>();
    analyzer.analyze_file("curl.pcap", sender, None)?;

    for result in receiver {
        for request in result.http_requests {
            println!("{request}");
        }
    }
    Ok(())
}
```

## Live capture

`KeyLog::follow` also reads what is added to the file later. The file may not exist yet.

```rust
let keylog = KeyLog::follow("/tmp/firefox.keys")?;
let mut analyzer = HuginnNet::new(1000)?.with_keylog(keylog);
```

Use an absolute path in `SSLKEYLOGFILE`.

## Limits

- The capture needs the SYN of the connection.
- Only requests are read, not responses.
- Only AES-GCM and ChaCha20-Poly1305. The [list of cipher suites](https://github.com/biandratti/huginn-net/blob/master/TECHNICAL.md#https-with-a-key-log) is in TECHNICAL.md.
- A connection without secrets gives nothing. The [metric](../capture/#metrics) `undecrypted` counts them.
