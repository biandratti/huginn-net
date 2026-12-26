//! Parser for the p0f `*.fp` database format.
//!
//! The entry points are the `FromStr` impls on [`crate::database::Database`],
//! [`crate::database::TcpDatabase`] and [`crate::database::HttpDatabase`].
//!
//! Internals are split by responsibility (all submodules are private):
//! - `common`: parsers and macros shared by both branches (label/type,
//!   classes, named values, the `impl_from_str!` / `str_parser!` macros).
//! - `tcp`: TCP-specific leaf parsers and `parse_*_str` helpers
//!   (gated by `feature = "tcp"`).
//! - `http`: HTTP-specific leaf parsers, the `ua_os` table, and
//!   `parse_*_str` helpers (gated by `feature = "http"`).
//!
//! This module ties everything together by walking the line-oriented input,
//! tracking the current `[module:direction]` section, and dispatching to the
//! protocol-specific parsers. As in p0f, a line that cannot be read is an error.

mod common;

#[cfg(feature = "http")]
mod http;
#[cfg(feature = "tcp")]
mod tcp;

#[cfg(feature = "tcp")]
pub use tcp::{
    parse_ip_version_str, parse_payload_size_str, parse_quirk_str, parse_tcp_option_str,
    parse_ttl_str, parse_window_size_str,
};

#[cfg(feature = "http")]
pub use http::{parse_http_header_str, parse_http_version_str};

#[cfg(all(feature = "tcp", feature = "http"))]
use crate::database::Database;
#[cfg(any(feature = "tcp", feature = "http"))]
use crate::database::FingerprintCollection;
#[cfg(feature = "http")]
use crate::database::HttpDatabase;
#[cfg(any(feature = "tcp", feature = "http"))]
use crate::database::Label;
#[cfg(feature = "tcp")]
use crate::database::TcpDatabase;
#[cfg(any(feature = "tcp", feature = "http"))]
use crate::error::DatabaseError;
#[cfg(feature = "http")]
use crate::http::Signature as HttpSignature;
#[cfg(feature = "tcp")]
use crate::tcp::Signature as TcpSignature;
#[cfg(any(feature = "tcp", feature = "http"))]
use std::str::FromStr;
#[cfg(any(feature = "tcp", feature = "http"))]
use tracing::{info, trace};

/// Intermediate output of [`parse_sections`]: raw section content extracted
/// from a `p0f.fp`-formatted input. Per-protocol fields are gated by their
/// crate feature.
#[cfg(any(feature = "tcp", feature = "http"))]
#[derive(Default)]
struct ParsedSections {
    classes: Vec<String>,
    #[cfg(feature = "tcp")]
    mtu: Vec<(String, Vec<u16>)>,
    #[cfg(feature = "http")]
    ua_os: Vec<(String, Option<String>)>,
    #[cfg(feature = "tcp")]
    tcp_request: Vec<(Label, Vec<TcpSignature>)>,
    #[cfg(feature = "tcp")]
    tcp_response: Vec<(Label, Vec<TcpSignature>)>,
    #[cfg(feature = "http")]
    http_request: Vec<(Label, Vec<HttpSignature>)>,
    #[cfg(feature = "http")]
    http_response: Vec<(Label, Vec<HttpSignature>)>,
}

/// A section of the file.
#[cfg(any(feature = "tcp", feature = "http"))]
#[derive(Clone, Copy, Debug)]
enum Section {
    Mtu,
    TcpRequest,
    TcpResponse,
    HttpRequest,
    HttpResponse,
}

/// Where in the file the reading is, which says what the next line can be. Same rules as p0f (`state`
/// in its `readfp.c`). A new section can start at any point.
#[cfg(any(feature = "tcp", feature = "http"))]
#[derive(Clone, Copy)]
enum State {
    /// Before the first section. Next: `classes`.
    Start,
    /// At the start of a section. Next: `label`, or `ua_os` in `[http:request]`.
    InSection(Section),
    /// After the label of an application (class `!`). Next: the `sys` where it runs.
    AfterApp(Section),
    /// After a label. Next: its `sig` lines, or another `label`.
    AfterLabel(Section),
}

/// Parses a `p0f.fp`-formatted string into [`ParsedSections`].
///
/// The signatures of a protocol whose crate feature is disabled are skipped.
///
/// # Errors
/// If a line cannot be read, or is not where p0f expects it. The error has the number of the line.
#[cfg(any(feature = "tcp", feature = "http"))]
fn parse_sections(s: &str) -> Result<ParsedSections, DatabaseError> {
    let mut out = ParsedSections::default();
    let mut state = State::Start;
    for (number, line) in (1_usize..).zip(s.lines()) {
        let line = line.trim();
        if line.is_empty() || line.starts_with(';') {
            continue;
        }
        state = parse_line(&mut out, state, line).map_err(|err| match err {
            DatabaseError::Parse(reason) => {
                DatabaseError::Parse(format!("line {number}: {reason}"))
            }
            other => other,
        })?;
    }
    Ok(out)
}

/// Adds one line to `out`, and gives the state for the next one.
#[cfg(any(feature = "tcp", feature = "http"))]
fn parse_line(out: &mut ParsedSections, state: State, line: &str) -> Result<State, DatabaseError> {
    let error = |reason: String| DatabaseError::Parse(reason);
    if line.starts_with('[') {
        return match line {
            "[mtu]" => Ok(State::InSection(Section::Mtu)),
            "[tcp:request]" => Ok(State::InSection(Section::TcpRequest)),
            "[tcp:response]" => Ok(State::InSection(Section::TcpResponse)),
            "[http:request]" => Ok(State::InSection(Section::HttpRequest)),
            "[http:response]" => Ok(State::InSection(Section::HttpResponse)),
            _ => Err(error(format!("unknown section `{line}`"))),
        };
    }

    let (_, (name, value)) = common::parse_named_value(line)
        .map_err(|err| error(format!("fail to parse named value: {line}, {err}")))?;
    match (name, state) {
        ("classes", State::Start) => {
            let (_, classes) = common::parse_classes(value)
                .map_err(|err| error(format!("fail to parse `classes`: {value}, {err}")))?;
            out.classes.extend(classes);
            Ok(state)
        }
        ("ua_os", State::InSection(Section::HttpRequest)) => {
            #[cfg(feature = "http")]
            {
                let (_, ua_os) = http::parse_ua_os(value)
                    .map_err(|err| error(format!("fail to parse `ua_os`: {value}, {err}")))?;
                out.ua_os.extend(ua_os);
            }
            Ok(state)
        }
        ("label", State::InSection(Section::Mtu) | State::AfterLabel(Section::Mtu)) => {
            if value.is_empty() {
                return Err(error("empty `label`".to_string()));
            }
            #[cfg(feature = "tcp")]
            out.mtu.push((value.to_string(), vec![]));
            Ok(State::AfterLabel(Section::Mtu))
        }
        ("label", State::InSection(section) | State::AfterLabel(section)) => {
            let label: Label = value.parse()?;
            let next = match &label.class {
                Some(class) => {
                    check_class(&out.classes, class)?;
                    State::AfterLabel(section)
                }
                None => State::AfterApp(section),
            };
            add_label(out, section, label);
            Ok(next)
        }
        ("sys", State::AfterApp(section)) => {
            // p0f uses it to find a false User-Agent, which this crate does not do.
            for system in value.split(',') {
                if let Some(class) = system.trim_start().strip_prefix('@') {
                    check_class(&out.classes, class)?;
                }
            }
            Ok(State::AfterLabel(section))
        }
        ("sig", State::AfterLabel(section)) => {
            trace!("{section:?} sig: {value}");
            add_signature(out, section, value)?;
            Ok(state)
        }
        ("classes" | "ua_os" | "label" | "sys" | "sig", _) => {
            Err(error(format!("misplaced `{name}`")))
        }
        _ => Err(error(format!("unknown field `{name}`"))),
    }
}

/// Fails if `class` is not in the `classes` of the file.
#[cfg(any(feature = "tcp", feature = "http"))]
fn check_class(classes: &[String], class: &str) -> Result<(), DatabaseError> {
    if classes
        .iter()
        .any(|known| known.eq_ignore_ascii_case(class))
    {
        Ok(())
    } else {
        Err(DatabaseError::Parse(format!("unknown class `{class}`")))
    }
}

/// Starts the signatures of `label`.
#[cfg(any(feature = "tcp", feature = "http"))]
fn add_label(out: &mut ParsedSections, section: Section, label: Label) {
    match section {
        #[cfg(feature = "tcp")]
        Section::TcpRequest => out.tcp_request.push((label, vec![])),
        #[cfg(feature = "tcp")]
        Section::TcpResponse => out.tcp_response.push((label, vec![])),
        #[cfg(not(feature = "tcp"))]
        Section::TcpRequest | Section::TcpResponse => {}
        #[cfg(feature = "http")]
        Section::HttpRequest => out.http_request.push((label, vec![])),
        #[cfg(feature = "http")]
        Section::HttpResponse => out.http_response.push((label, vec![])),
        #[cfg(not(feature = "http"))]
        Section::HttpRequest | Section::HttpResponse => {}
        // Its labels are plain names.
        Section::Mtu => {}
    }
}

/// Adds a `sig` line to the last label of `section`.
#[cfg(any(feature = "tcp", feature = "http"))]
fn add_signature(
    out: &mut ParsedSections,
    section: Section,
    value: &str,
) -> Result<(), DatabaseError> {
    match section {
        #[cfg(feature = "tcp")]
        Section::Mtu => push_last(&mut out.mtu, tcp::parse_mtu(value)?),
        #[cfg(feature = "tcp")]
        Section::TcpRequest => push_last(&mut out.tcp_request, tcp::parse_database_sig(value)?),
        #[cfg(feature = "tcp")]
        Section::TcpResponse => push_last(&mut out.tcp_response, tcp::parse_database_sig(value)?),
        #[cfg(not(feature = "tcp"))]
        Section::Mtu | Section::TcpRequest | Section::TcpResponse => Ok(()),
        #[cfg(feature = "http")]
        Section::HttpRequest => push_last(&mut out.http_request, http::parse_database_sig(value)?),
        #[cfg(feature = "http")]
        Section::HttpResponse => {
            push_last(&mut out.http_response, http::parse_database_sig(value)?)
        }
        #[cfg(not(feature = "http"))]
        Section::HttpRequest | Section::HttpResponse => Ok(()),
    }
}

/// Adds `sig` to the last label.
#[cfg(any(feature = "tcp", feature = "http"))]
fn push_last<L, S>(labels: &mut [(L, Vec<S>)], sig: S) -> Result<(), DatabaseError> {
    let (_, sigs) = labels
        .last_mut()
        .ok_or_else(|| DatabaseError::Parse("`sig` without `label`".to_string()))?;
    sigs.push(sig);
    Ok(())
}

#[cfg(all(feature = "tcp", feature = "http"))]
impl FromStr for Database {
    type Err = DatabaseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let out = parse_sections(s)?;
        let tcp = finish_tcp_database(TcpDatabase {
            classes: out.classes.clone(),
            mtu: out.mtu,
            tcp_request: FingerprintCollection::new(out.tcp_request),
            tcp_response: FingerprintCollection::new(out.tcp_response),
        });
        let http = finish_http_database(HttpDatabase {
            classes: out.classes,
            ua_os: out.ua_os,
            http_request: FingerprintCollection::new(out.http_request),
            http_response: FingerprintCollection::new(out.http_response),
        });
        Ok(Database { tcp, http })
    }
}

#[cfg(feature = "tcp")]
impl FromStr for TcpDatabase {
    type Err = DatabaseError;

    /// Parse a `p0f.fp`-formatted string and keep only the TCP-relevant
    /// sections (`classes`, `[mtu]`, `[tcp:request]`, `[tcp:response]`).
    /// HTTP-related sections present in the input are not in the result.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let out = parse_sections(s)?;
        Ok(finish_tcp_database(TcpDatabase {
            classes: out.classes,
            mtu: out.mtu,
            tcp_request: FingerprintCollection::new(out.tcp_request),
            tcp_response: FingerprintCollection::new(out.tcp_response),
        }))
    }
}

#[cfg(feature = "tcp")]
fn finish_tcp_database(db: TcpDatabase) -> TcpDatabase {
    let mtu_values: usize = db.mtu.iter().map(|(_, values)| values.len()).sum();
    info!(
        target: "huginn_net_db",
        "[mtu] loaded {} values across {} labels",
        mtu_values,
        db.mtu.len()
    );
    info!(
        target: "huginn_net_db",
        "[tcp:request] loaded {} signatures across {} labels",
        db.tcp_request.signature_count(),
        db.tcp_request.label_count()
    );
    info!(
        target: "huginn_net_db",
        "[tcp:response] loaded {} signatures across {} labels",
        db.tcp_response.signature_count(),
        db.tcp_response.label_count()
    );
    crate::tcp::warn_ambiguous_coverage("tcp:request", &db.tcp_request);
    crate::tcp::warn_ambiguous_coverage("tcp:response", &db.tcp_response);
    db
}

#[cfg(feature = "http")]
fn finish_http_database(db: HttpDatabase) -> HttpDatabase {
    info!(
        target: "huginn_net_db",
        "[http:request] loaded {} signatures across {} labels",
        db.http_request.signature_count(),
        db.http_request.label_count()
    );
    info!(
        target: "huginn_net_db",
        "[http:response] loaded {} signatures across {} labels",
        db.http_response.signature_count(),
        db.http_response.label_count()
    );
    db
}

#[cfg(feature = "http")]
impl FromStr for HttpDatabase {
    type Err = DatabaseError;

    /// Parse a `p0f.fp`-formatted string keeping only the HTTP-relevant
    /// sections (`classes`, `ua_os`, `[http:request]`, `[http:response]`).
    /// TCP-related sections present in the input are not in the result.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let out = parse_sections(s)?;
        Ok(finish_http_database(HttpDatabase {
            classes: out.classes,
            ua_os: out.ua_os,
            http_request: FingerprintCollection::new(out.http_request),
            http_response: FingerprintCollection::new(out.http_response),
        }))
    }
}
