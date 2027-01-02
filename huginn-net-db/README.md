<div align="center">
  <img src="https://raw.githubusercontent.com/biandratti/huginn-net/master/huginn-net.png" alt="Huginn Net Logo" width="150"/>
  
  # huginn-net-db

  [![docs](https://docs.rs/huginn-net-db/badge.svg)](https://docs.rs/huginn-net-db)
  [![crates.io](https://img.shields.io/crates/v/huginn-net-db.svg)](https://crates.io/crates/huginn-net-db)
  [![Downloads](https://img.shields.io/crates/d/huginn-net-db.svg)](https://crates.io/crates/huginn-net-db)
  [![License](https://img.shields.io/badge/license-MIT%2FApache--2.0-blue.svg)](https://github.com/biandratti/huginn-net#license)
  [![CI](https://github.com/biandratti/huginn-net/actions/workflows/ci.yml/badge.svg?branch=master)](https://github.com/biandratti/huginn-net/actions/workflows/ci.yml)
  [![Security](https://github.com/biandratti/huginn-net/actions/workflows/audit.yml/badge.svg?branch=master)](https://github.com/biandratti/huginn-net/actions/workflows/audit.yml)
  [![Pure Rust](https://img.shields.io/badge/pure-Rust-brightgreen.svg)](https://deps.rs/repo/github/biandratti/huginn-net)
  [![MSRV](https://img.shields.io/crates/msrv/huginn-net-db.svg)](https://crates.io/crates/huginn-net-db)

  **P0f database parser and matching engine for Huginn Net.**
</div>

## Overview

This crate provides p0f database parsing and signature matching capabilities. It handles parsing of p0f signature databases and provides efficient matching algorithms for TCP and HTTP fingerprinting.

**Note**: `huginn-net-db` depends on `huginn-net-tcp` and `huginn-net-http`
(via Cargo features) and provides the bridge between them and a p0f-style
signature database. When using the umbrella `huginn-net` crate, this is
pulled in automatically through its `db` feature (included in the
umbrella's `full` alias). You only need to depend on `huginn-net-db`
directly if you use `huginn-net-tcp` / `huginn-net-http` standalone and
want database-backed matching.

## Features

- **P0f Database Parsing** - Complete parser for p0f signature format
- **TCP & HTTP Matching** - Efficient signature matching algorithms  
- **Tiered Match Quality** - Specific / generic / fuzzy (not a continuous score)
- **Extensible Design** - Easy to add new signature types

## Cargo Features

All features are **opt-in** (default = `[]`). Pick the protocol(s) you
actually consume, or use `full` to opt into everything this version offers.

| Feature | Default | Description |
|---------|---------|-------------|
| `full`  | No      | Convenience alias for "everything this version offers" (currently `tcp` + `http`). Stable across version upgrades. |
| `tcp`   | No      | Pulls in `huginn-net-tcp` and exposes `TcpDatabase`, `TcpSignatureMatcher`, `SharedTcpSignatureMatcher`, the `[tcp:*]` p0f parser branch, and TCP signal matching impls. |
| `http`  | No      | Pulls in `huginn-net-http` and exposes `HttpDatabase`, `HttpSignatureMatcher`, `SharedHttpSignatureMatcher`, the `[http:*]` p0f parser branch, and HTTP signal matching impls. |

The composite `Database` type and the `from_database(&db)` helpers on
`SharedTcpSignatureMatcher` / `SharedHttpSignatureMatcher` are only
available when **both** features are enabled. Partial builds (e.g.
`features = ["tcp"]`) expose only the single-protocol `TcpDatabase` /
`HttpDatabase` and the matching `new(Arc<...>)` constructors.

Both protocols (composite `Database` available):

```toml
[dependencies]
huginn-net-db = { version = "3.0.0-rc.1", features = ["full"] }
```

TCP-only build:

```toml
[dependencies]
huginn-net-db = { version = "3.0.0-rc.1", features = ["tcp"] }
```

## Usage

Typical use is to build a `SharedTcpSignatureMatcher` /
`SharedHttpSignatureMatcher` from the bundled p0f database and plug it
into a standalone analyzer via `.with_matcher(...)`:

```rust
use huginn_net_db::{SharedTcpSignatureMatcher, TcpDatabase};
use huginn_net_tcp::{HuginnNetTcp, SharedTcpMatcher};
use std::sync::Arc;

let db = TcpDatabase::load_default()?;
let matcher: SharedTcpMatcher = Arc::new(SharedTcpSignatureMatcher::new(Arc::new(db)));
let analyzer = HuginnNetTcp::new(1000)?.with_matcher(matcher);
# Ok::<_, Box<dyn std::error::Error>>(())
```

To use a `p0f.fp` of your own, parse its text: `text.parse::<TcpDatabase>()?`. A line that cannot be
read is an error with its number, as in p0f.

## Reading match results

The matcher either returns a label or nothing. When it returns one,
`DatabaseMatch.rank` names one of three fixed tiers:

| `MatchRank` | Score | Meaning |
|-------------|-------|---------|
| `Specific` | `1.0` | Named product, every field fit |
| `Generic` | `0.8` | Family catch-all, still exact |
| `Fuzzy(FuzzyReason)` | `0.5` | Held only with a documented tolerance |
| No match | - | No signature passed the gates |
| Disabled | - | No matcher was attached |

The tolerance is carried by the `Fuzzy` variant, so there is no such thing as
an exact match with a tolerance attached. `as_quality()` renders the score for
display and JSON.

Prefer `Specific`. Treat `Fuzzy` as a hint and inspect its `FuzzyReason` plus
TCP `params` (`dist`, `random_ttl`, `excess_dist`, `tos`). HTTP has no fuzzy
tier: its `Fuzziness` type is uninhabited, so a hit is always exact, and
`HttpParams` flags annotate the claim.

Match quality is also bounded by the bundled `p0f.fp` (last updated 2012):
a correct algorithm cannot name a product the database does not list.

## Documentation

For complete documentation and usage examples, see the main [huginn-net README](https://github.com/biandratti/huginn-net#readme).

## License

Dual-licensed under [MIT](https://github.com/biandratti/huginn-net/blob/master/LICENSE-MIT) or [Apache 2.0](https://github.com/biandratti/huginn-net/blob/master/LICENSE-APACHE).