---
title: Matching p0f signatures
description: How TCP and HTTP fingerprints are matched with the p0f database to name the operating system, the browser or the web server, and how good each match is.
---

When a matcher is attached (`huginn-net-db`, or the umbrella crate with `db`), each TCP SYN / SYN+ACK and each HTTP request / response is compared to the bundled `p0f.fp` signatures.

Matching follows p0f: **a field that does not fit rejects the signature**. There is no error budget and no penalty sum. The outcome is a **tier** (`MatchRank`), not a continuous score.

| Tier | Score | Meaning |
|------|-------|---------|
| `Specific` | `1.0` | Exact fit against a named product |
| `Generic` | `0.8` | Exact fit against a catch-all |
| `Fuzzy(…)` | `0.5` | TCP only: held with a documented TTL or quirk tolerance |
| No match | - | No signature passed the gates |
| Disabled | - | No matcher was attached |

The matcher only names what the signature file contains. The bundled `p0f.fp` header is:

- 2012: upstream p0f database. The HTTP sections are still that set, with later label edits.
- 2025-06-01: Windows 10, Android, Mac OS X, and browser label updates.
- 2026-10-09: extra TCP SYN signatures (iOS/macOS, Windows, Android, Linux, and Other).

A stack with no fitting signature still lands on a generic, a fuzzy TCP hit, or no label. To use a file of your own, in the same format, parse its text: `text.parse::<Database>()?`, or `TcpDatabase` and `HttpDatabase` for one protocol. A line that cannot be read is an error with its number. Improving the algorithm cannot invent products that are not in the file.

## TCP

TCP can still land on `Fuzzy` when p0f would: hop count that is hard to trust, or a few header quirks that are allowed to disagree. Everything else must fit exactly.

`Dist` is hop count from TTL (or a post-match guess). It is **not** a quality score.

`Params` annotates the claim (`none` when there is nothing to say):

| Flag | Meaning |
|------|---------|
| `generic` | Hit a catch-all signature |
| `fuzzy (…)` | The match needed a tolerance (`N hops`, `missing …`, `extra …`) |
| `random_ttl` | Signature used a randomised TTL |
| `excess_dist` | Hop count above p0f's `MAX_DIST` (35) |
| `tos:0xNN` | Non-zero DSCP / traffic class |

Only SYN and SYN+ACK emit a TCP OS label (not every ACK).

## HTTP

HTTP has **no fuzzy tier**. A hit is always exact (`Specific` or `Generic`). Only HTTP/1 can match: the bundled file has no HTTP/2 signatures. For HTTP/2 clients, use the [Akamai fingerprint](../http/#akamai-http2) and [JA4](../tls/). `Params` may add `dishonest`, `anonymous`, or `generic`.

`UA/OS` on requests compares the User-Agent to the OS seen on this connection's TCP SYN. The enum is `NotChecked` / `Consistent` / `Divergent`. The printed line is `not checked (…)`, `consistent (os)`, or `divergent (ua=…, net=…)`. Reasons inside `not checked` are `no match`, `not userland app`, `no user-agent`, `dishonest`, `ua not in table`, `no source`, and `no observed os`. That comparison needs the umbrella crate (`huginn-net` with `db` and `tcp-syn`); without the SYN it stays `not checked`. `Divergent` is a NAT/proxy hint, not the same as `dishonest`.

## Without a matcher

You still get the TCP and HTTP signatures, Akamai and JA4, but no OS, browser or server labels. See [Quick example](../quick-example/).
