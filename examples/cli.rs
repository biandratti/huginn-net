#![forbid(unsafe_code)]

use huginn_net_examples_support as support;
use support::{FilterOptions, StatsOptions, initialize_logging};

use clap::{Parser, Subcommand};
#[cfg(feature = "db")]
use huginn_net::Database;
use huginn_net::output::FingerprintResult;
use huginn_net::{FilterConfig, HuginnNet, IpFilter, PortFilter, ShutdownConfig};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::mpsc::{Receiver, Sender};
use std::thread;
use std::time::Duration;
use tracing::{error, info};

#[derive(Parser, Debug)]
#[command(version, about, long_about = None)]
struct Args {
    #[command(subcommand)]
    command: Commands,

    #[command(flatten)]
    filter: FilterOptions,

    #[command(flatten)]
    stats: StatsOptions,

    /// Read every HTTP request of a connection, not only the first
    #[cfg(any(feature = "http-p0f-request", feature = "http-akamai"))]
    #[arg(long = "all-requests")]
    all_requests: bool,

    /// TLS secrets of the client (`SSLKEYLOGFILE`), to read its HTTPS requests. In live capture the file is
    /// followed, and may not exist yet
    #[cfg(feature = "http-keylog")]
    #[arg(long = "keylog", value_name = "FILE")]
    keylog: Option<String>,

    /// Log file path
    #[arg(short = 'l', long = "log-file")]
    log_file: Option<String>,

    /// Seconds to keep capturing after Ctrl-C
    #[arg(long = "drain-delay", value_name = "SECS", default_value_t = 0)]
    drain_delay: u64,
}

#[derive(Subcommand, Debug)]
enum Commands {
    Live {
        /// Network interface name
        #[arg(short = 'i', long)]
        interface: String,
    },
    File {
        /// Path to a pcap or pcapng file
        #[arg(short = 'f', long)]
        file: String,
    },
}

fn build_filter(filter_options: &FilterOptions) -> Option<FilterConfig> {
    let has_port = filter_options.port.is_some();
    let has_ip = filter_options.ip.is_some();

    if !has_port && !has_ip {
        return None;
    }

    let mut filter = FilterConfig::new();

    if let Some(port) = filter_options.port {
        filter = filter.with_port_filter(PortFilter::new().destination(port).both_directions());
        info!("Filter: port {port}");
    }

    if let Some(ip_str) = &filter_options.ip {
        match IpFilter::new().allow(ip_str) {
            Ok(ip_filter) => {
                filter = filter.with_ip_filter(ip_filter);
                info!("Filter: IP address {}", ip_str);
            }
            Err(e) => {
                error!("Invalid filter: {e}");
                std::process::exit(1);
            }
        }
    }
    Some(filter)
}

fn main() {
    let args = Args::parse();

    initialize_logging(args.log_file);

    let (sender, receiver): (Sender<FingerprintResult>, Receiver<FingerprintResult>) =
        mpsc::channel();

    let cancel_signal = Arc::new(AtomicBool::new(false));
    let ctrl_c_signal = cancel_signal.clone();
    let thread_cancel_signal = cancel_signal;

    if let Err(e) = ctrlc::set_handler(move || {
        info!("Received signal, initiating graceful shutdown...");
        ctrl_c_signal.store(true, Ordering::Relaxed);
    }) {
        error!("Error setting signal handler: {e}");
        return;
    }

    #[cfg(feature = "db")]
    let db = match Database::load_default() {
        Ok(db) => db,
        Err(e) => {
            error!("Failed to load default p0f database: {e}");
            return;
        }
    };
    #[cfg(feature = "db")]
    tracing::debug!("Loaded p0f TCP+HTTP database successfully");

    let filter_config = build_filter(&args.filter);

    #[cfg(feature = "db")]
    let built = HuginnNet::new(Some(&db), support::MAX_CONNECTIONS, None);
    #[cfg(not(feature = "db"))]
    let built = HuginnNet::new_observable(support::MAX_CONNECTIONS, None);

    let mut analyzer = match built {
        Ok(analyzer) => analyzer,
        Err(e) => {
            error!("Failed to create HuginnNet analyzer: {e}");
            return;
        }
    };

    if let Some(filter_cfg) = filter_config {
        analyzer = analyzer.with_filter(filter_cfg);
    }

    #[cfg(any(feature = "http-p0f-request", feature = "http-akamai"))]
    if args.all_requests {
        analyzer = analyzer.with_all_http_requests();
    }

    #[cfg(feature = "http-keylog")]
    if let Some(path) = &args.keylog {
        let keylog = match &args.command {
            Commands::Live { .. } => huginn_net::KeyLog::follow(path),
            Commands::File { .. } => huginn_net::KeyLog::from_file(path),
        };
        let keylog = match keylog {
            Ok(keylog) => keylog,
            Err(e) => {
                error!("Failed to read the key log {path}: {e}");
                return;
            }
        };
        let (connections, invalid) = (keylog.len(), keylog.invalid_lines());
        info!("Key log: {connections} connections, {invalid} invalid lines");
        analyzer = analyzer.with_keylog(keylog);
    }

    // Sequential: only the drain delay applies.
    analyzer = analyzer.with_shutdown(ShutdownConfig {
        drain_delay: Duration::from_secs(args.drain_delay),
        ..ShutdownConfig::default()
    });

    let stats = analyzer.stats();
    let stats_monitor = support::StatsMonitor::start(args.stats.interval(), move || {
        // Text for the logs, metrics for the table.
        let snapshot = stats.snapshot();
        let samples = snapshot
            .metrics()
            .map(|m| support::Sample {
                protocol: m.protocol,
                name: m.name,
                worker: m.worker,
                result: m.result,
                value: m.value,
            })
            .collect();
        support::Snapshot { text: snapshot.to_string(), samples }
    });

    // A scoped thread, because the analyzer borrows the database.
    thread::scope(|scope| {
        scope.spawn(move || {
            let result = match args.command {
                Commands::Live { interface } => {
                    info!("Starting live capture on interface: {interface}");
                    analyzer.analyze_network(&interface, sender, Some(thread_cancel_signal))
                }
                Commands::File { file } => {
                    info!("Analyzing capture file: {file}");
                    analyzer.analyze_file(&file, sender, Some(thread_cancel_signal))
                }
            };

            if let Err(e) = result {
                error!("Analysis failed: {e}");
            }
        });

        // Ends when the analyzer stops, after draining.
        for output in receiver {
            print_human(&output);
        }
    });

    stats_monitor.finish();
    info!("Analysis shutdown completed");
}

fn print_human(output: &FingerprintResult) {
    #[cfg(feature = "tcp-syn")]
    if let Some(syn) = &output.tcp_syn {
        support::Event::new(support::Kind::Syn)
            .between(&syn.source.ip, syn.source.port, &syn.destination.ip, syn.destination.port)
            .signature(syn.sig.to_string())
            .matched(support::os_match(
                syn.os_matched
                    .os
                    .as_ref()
                    .map(|os| (os.name.as_str(), os.variant.as_deref())),
            ))
            .details(
                syn.os_matched
                    .os
                    .as_ref()
                    .and_then(|os| os.family.as_deref()),
                matches!(
                    syn.os_matched.quality,
                    huginn_net::TcpMatchQuality::Matched(huginn_net::TcpMatchRank::Specific)
                ),
                syn.os_matched.params(),
            )
            .emit();
    }
    #[cfg(feature = "tcp-syn-ack")]
    if let Some(syn_ack) = &output.tcp_syn_ack {
        support::Event::new(support::Kind::SynAck)
            .between(
                &syn_ack.source.ip,
                syn_ack.source.port,
                &syn_ack.destination.ip,
                syn_ack.destination.port,
            )
            .signature(syn_ack.sig.to_string())
            .matched(support::os_match(
                syn_ack
                    .os_matched
                    .os
                    .as_ref()
                    .map(|os| (os.name.as_str(), os.variant.as_deref())),
            ))
            .details(
                syn_ack
                    .os_matched
                    .os
                    .as_ref()
                    .and_then(|os| os.family.as_deref()),
                matches!(
                    syn_ack.os_matched.quality,
                    huginn_net::TcpMatchQuality::Matched(huginn_net::TcpMatchRank::Specific)
                ),
                syn_ack.os_matched.params(),
            )
            .emit();
    }
    #[cfg(feature = "tcp-mtu")]
    {
        if let Some(mtu) = &output.tcp_client_mtu {
            emit_mtu(mtu);
        }
        if let Some(mtu) = &output.tcp_server_mtu {
            emit_mtu(mtu);
        }
    }
    #[cfg(feature = "tcp-uptime")]
    {
        if let Some(uptime) = &output.tcp_client_uptime {
            emit_uptime(uptime);
        }
        if let Some(uptime) = &output.tcp_server_uptime {
            emit_uptime(uptime);
        }
    }
    #[cfg(any(feature = "http-p0f-request", feature = "http-akamai"))]
    for request in &output.http_requests {
        #[cfg(feature = "http-p0f-request")]
        support::Event::new(support::Kind::HttpRequest)
            .between(
                &request.source.ip,
                request.source.port,
                &request.destination.ip,
                request.destination.port,
            )
            .signature(request.sig.to_string())
            .matched(support::product(request.browser_matched.browser.as_ref().map(|browser| {
                (browser.name.as_str(), browser.family.as_deref(), browser.variant.as_deref())
            })))
            .details(
                request
                    .browser_matched
                    .browser
                    .as_ref()
                    .and_then(|found| found.family.as_deref()),
                matches!(
                    request.browser_matched.quality,
                    huginn_net::HttpMatchQuality::Matched(huginn_net::HttpMatchRank::Specific)
                ),
                &request.params,
            )
            .note_opt(request.lang.as_deref())
            .emit();
        #[cfg(feature = "http-akamai")]
        if let Some(akamai) = &request.sig.akamai {
            support::Event::new(support::Kind::HttpAkamai)
                .between(
                    &request.source.ip,
                    request.source.port,
                    &request.destination.ip,
                    request.destination.port,
                )
                .signature(akamai.to_string())
                .emit();
        }
    }
    #[cfg(feature = "http-p0f-response")]
    if let Some(response) = &output.http_response {
        support::Event::new(support::Kind::HttpResponse)
            .between(
                &response.source.ip,
                response.source.port,
                &response.destination.ip,
                response.destination.port,
            )
            .signature(response.sig.to_string())
            .matched(support::product(response.web_server_matched.web_server.as_ref().map(
                |server| {
                    (server.name.as_str(), server.family.as_deref(), server.variant.as_deref())
                },
            )))
            .details(
                response
                    .web_server_matched
                    .web_server
                    .as_ref()
                    .and_then(|found| found.family.as_deref()),
                matches!(
                    response.web_server_matched.quality,
                    huginn_net::HttpMatchQuality::Matched(huginn_net::HttpMatchRank::Specific)
                ),
                &response.params,
            )
            .emit();
    }
    if let Some(tls) = &output.tls_client {
        let from = support::endpoint(&tls.source.ip, tls.source.port);
        let to = match &tls.sig.client_hello.sni {
            Some(name) => name.clone(),
            None => support::endpoint(&tls.destination.ip, tls.destination.port),
        };
        support::Event::new(support::Kind::Tls)
            .flow(&from, &to)
            .signature(tls.sig.ja4.full.value())
            .matched(support::Match::hit(tls.sig.client_hello.version.label()))
            .emit();
        #[cfg(feature = "tls-stable-v1")]
        support::Event::new(support::Kind::TlsS1)
            .flow(&from, &to)
            .signature(tls.sig.ja4_stable_v1.full.value())
            .matched(support::Match::hit(tls.sig.client_hello.version.label()))
            .emit();
    }
}

#[cfg(feature = "tcp-mtu")]
fn emit_mtu(mtu: &huginn_net::MTUOutput) {
    let kind = match mtu.role {
        huginn_net::HostRole::Client => support::Kind::MtuClient,
        huginn_net::HostRole::Server => support::Kind::MtuServer,
    };
    support::Event::new(kind)
        .between(&mtu.source.ip, mtu.source.port, &mtu.destination.ip, mtu.destination.port)
        .signature(mtu.mtu.to_string())
        .matched(support::link(mtu.link.link.as_deref()))
        .emit();
}

#[cfg(feature = "tcp-uptime")]
fn emit_uptime(uptime: &huginn_net::UptimeOutput) {
    let kind = match uptime.role {
        huginn_net::HostRole::Client => support::Kind::UptimeClient,
        huginn_net::HostRole::Server => support::Kind::UptimeServer,
    };
    support::Event::new(kind)
        .between(
            &uptime.source.ip,
            uptime.source.port,
            &uptime.destination.ip,
            uptime.destination.port,
        )
        .signature(format!(
            "{}d {}h {}m (modulo {}d), {:.2} Hz",
            uptime.days, uptime.hours, uptime.min, uptime.up_mod_days, uptime.freq
        ))
        .emit();
}
