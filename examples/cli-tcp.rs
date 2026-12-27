#![forbid(unsafe_code)]

use huginn_net_examples_support as support;
use support::{
    Commands, FilterOptions, LiveMode, ShutdownOptions, StatsOptions, initialize_logging,
};

use clap::Parser;
use huginn_net_db::{SharedTcpSignatureMatcher, TcpDatabase};
use huginn_net_tcp::matcher_api::TcpMatcher;
use huginn_net_tcp::{
    FilterConfig, HuginnNetTcp, IpFilter, ParallelConfig, PortFilter, ShutdownConfig,
    TcpAnalysisResult,
};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::mpsc::{Receiver, Sender};
use std::thread;
use tracing::{debug, error, info};

#[derive(Parser, Debug)]
#[command(version, about, long_about = None)]
struct Args {
    #[command(subcommand)]
    command: Commands,

    #[command(flatten)]
    filter: FilterOptions,

    #[command(flatten)]
    stats: StatsOptions,

    #[command(flatten)]
    shutdown: ShutdownOptions,

    #[arg(short = 'l', long = "log-file")]
    log_file: Option<String>,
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
                error!("Invalid IP address '{}': {}", ip_str, e);
                std::process::exit(1);
            }
        }
    }

    Some(filter)
}

fn main() {
    let args = Args::parse();

    initialize_logging(args.log_file);

    let (sender, receiver): (Sender<TcpAnalysisResult>, Receiver<TcpAnalysisResult>) =
        mpsc::channel();

    let db = match TcpDatabase::load_default() {
        Ok(db) => Arc::new(db),
        Err(e) => {
            error!("Failed to load default TCP database: {e}");
            return;
        }
    };
    debug!("Loaded p0f TCP database successfully");
    let matcher: Arc<dyn TcpMatcher + Send + Sync> = Arc::new(SharedTcpSignatureMatcher::new(db));

    let filter_config = build_filter(&args.filter);

    let analyzer = match HuginnNetTcp::new(support::MAX_CONNECTIONS) {
        Ok(analyzer) => analyzer.with_matcher(matcher),
        Err(e) => {
            error!("Failed to create the analyzer: {e}");
            return;
        }
    };
    let mut analyzer = match &args.command {
        Commands::Live { mode: LiveMode::Single { .. } } => {
            info!("Using sequential mode");
            let mut analyzer = analyzer;
            if let Some(ref filter_cfg) = filter_config {
                analyzer = analyzer.with_filter(filter_cfg.clone());
                info!("Packet filtering enabled");
            }
            analyzer
        }
        Commands::Live { mode: LiveMode::Parallel { workers, queue_size, .. } } => {
            info!("Using parallel mode with {workers} workers, queue_size={queue_size}");
            let config = match ParallelConfig::new(*workers)
                .and_then(|config| config.with_queue_size(*queue_size))
            {
                Ok(config) => config,
                Err(e) => {
                    error!("Invalid parallel configuration: {e}");
                    return;
                }
            };
            let mut analyzer = analyzer.with_parallel(config);
            if let Some(ref filter_cfg) = filter_config {
                analyzer = analyzer.with_filter(filter_cfg.clone());
                info!("Packet filtering enabled");
            }
            analyzer
        }
        Commands::File { .. } => {
            info!("Using sequential mode for capture files");
            let mut analyzer = analyzer;
            if let Some(ref filter_cfg) = filter_config {
                analyzer = analyzer.with_filter(filter_cfg.clone());
                info!("Packet filtering enabled");
            }
            analyzer
        }
    };

    analyzer = analyzer.with_shutdown(ShutdownConfig {
        drain_delay: args.shutdown.drain_delay(),
        shutdown_timeout: args.shutdown.shutdown_timeout(),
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

    let cancel_signal = Arc::new(AtomicBool::new(false));
    let ctrl_c_signal = cancel_signal.clone();
    let thread_cancel_signal = cancel_signal;

    // The analyzer drains and stops the pool on cancel.
    if let Err(e) = ctrlc::set_handler(move || {
        info!("Received signal, initiating graceful shutdown...");
        ctrl_c_signal.store(true, Ordering::Relaxed);
    }) {
        error!("Error setting signal handler: {e}");
        return;
    }

    let analysis = thread::spawn(move || {
        let result = {
            match &args.command {
                Commands::Live { mode: LiveMode::Single { interface } } => {
                    info!("Starting live capture on interface: {interface}");
                    analyzer.analyze_network(interface, sender, Some(thread_cancel_signal))
                }
                Commands::Live { mode: LiveMode::Parallel { interface, .. } } => {
                    info!("Starting live capture on interface: {interface}");
                    analyzer.analyze_network(interface, sender, Some(thread_cancel_signal))
                }
                Commands::File { file } => {
                    info!("Analyzing capture file: {file}");
                    analyzer.analyze_file(file, sender, Some(thread_cancel_signal))
                }
            }
        };

        if let Err(e) = result {
            error!("TCP analysis failed: {e}");
        }
    });

    // Ends when the analyzer stops, after draining.
    for output in receiver {
        print_tcp(&output);
    }
    if analysis.join().is_err() {
        error!("TCP analysis panicked");
    }

    stats_monitor.finish();
    info!("Analysis shutdown completed");
}

fn print_tcp(output: &TcpAnalysisResult) {
    #[cfg(not(any(
        feature = "syn",
        feature = "syn-ack",
        feature = "mtu",
        feature = "uptime"
    )))]
    let _ = output;
    #[cfg(feature = "syn")]
    if let Some(syn) = &output.syn {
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
                    huginn_net_tcp::output::MatchQuality::Matched(
                        huginn_net_tcp::output::MatchRank::Specific
                    )
                ),
                syn.os_matched.params(),
            )
            .emit();
    }
    #[cfg(feature = "syn-ack")]
    if let Some(syn_ack) = &output.syn_ack {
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
                    huginn_net_tcp::output::MatchQuality::Matched(
                        huginn_net_tcp::output::MatchRank::Specific
                    )
                ),
                syn_ack.os_matched.params(),
            )
            .emit();
    }
    #[cfg(feature = "mtu")]
    {
        if let Some(mtu) = &output.client_mtu {
            emit_mtu(mtu);
        }
        if let Some(mtu) = &output.server_mtu {
            emit_mtu(mtu);
        }
    }
    #[cfg(feature = "uptime")]
    {
        if let Some(uptime) = &output.client_uptime {
            emit_uptime(uptime);
        }
        if let Some(uptime) = &output.server_uptime {
            emit_uptime(uptime);
        }
    }
}

#[cfg(feature = "mtu")]
fn emit_mtu(mtu: &huginn_net_tcp::MTUOutput) {
    let kind = match mtu.role {
        huginn_net_tcp::HostRole::Client => support::Kind::MtuClient,
        huginn_net_tcp::HostRole::Server => support::Kind::MtuServer,
    };
    support::Event::new(kind)
        .between(&mtu.source.ip, mtu.source.port, &mtu.destination.ip, mtu.destination.port)
        .signature(mtu.mtu.to_string())
        .matched(support::link(mtu.link.link.as_deref()))
        .emit();
}

#[cfg(feature = "uptime")]
fn emit_uptime(uptime: &huginn_net_tcp::UptimeOutput) {
    let kind = match uptime.role {
        huginn_net_tcp::HostRole::Client => support::Kind::UptimeClient,
        huginn_net_tcp::HostRole::Server => support::Kind::UptimeServer,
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
