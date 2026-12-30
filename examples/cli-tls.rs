#![forbid(unsafe_code)]

use huginn_net_examples_support as support;
use support::{
    Commands, FilterOptions, LiveMode, ShutdownOptions, StatsOptions, initialize_logging,
};

use clap::Parser;
use huginn_net_tls::{
    FilterConfig, HuginnNetTls, IpFilter, ParallelConfig, PortFilter, ShutdownConfig,
    TlsClientOutput,
};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::mpsc::{Receiver, Sender};
use std::thread;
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

    #[command(flatten)]
    shutdown: ShutdownOptions,

    #[arg(short = 'l', long = "log-file")]
    log_file: Option<String>,
}

fn build_filter(port: Option<u16>, ip: Option<String>) -> Option<FilterConfig> {
    let has_port = port.is_some();
    let has_ip = ip.is_some();

    if !has_port && !has_ip {
        return None;
    }

    let mut filter = FilterConfig::new();

    if let Some(port) = port {
        filter = filter.with_port_filter(PortFilter::new().destination(port).both_directions());
        info!("Filter: port {port}");
    }

    if let Some(ip_str) = ip {
        match IpFilter::new().allow(&ip_str) {
            Ok(ip_filter) => {
                filter = filter.with_ip_filter(ip_filter);
                info!("Filter: IP address {}", ip_str);
            }
            Err(e) => {
                error!("Invalid IP address '{}': {}", ip_str, e);
                return None;
            }
        }
    }

    Some(filter)
}

fn main() {
    let args = Args::parse();

    initialize_logging(args.log_file);

    info!("Starting TLS-only capture example");

    let (sender, receiver): (Sender<TlsClientOutput>, Receiver<TlsClientOutput>) = mpsc::channel();

    let cancel_signal = Arc::new(AtomicBool::new(false));
    let ctrl_c_signal = cancel_signal.clone();
    let thread_cancel_signal = cancel_signal;

    let mut analyzer = match HuginnNetTls::new(support::MAX_CONNECTIONS) {
        Ok(analyzer) => analyzer,
        Err(e) => {
            error!("Failed to create the analyzer: {e}");
            return;
        }
    };
    analyzer = analyzer.with_shutdown(ShutdownConfig {
        drain_delay: args.shutdown.drain_delay(),
        shutdown_timeout: args.shutdown.shutdown_timeout(),
    });
    match &args.command {
        Commands::Live { mode: LiveMode::Parallel { workers, queue_size, .. } } => {
            info!("Using parallel mode: workers={workers}, queue_size={queue_size}");
            match ParallelConfig::new(*workers).and_then(|c| c.with_queue_size(*queue_size)) {
                Ok(config) => analyzer = analyzer.with_parallel(config),
                Err(e) => {
                    error!("Invalid parallel configuration: {e}");
                    return;
                }
            }
        }
        Commands::Live { mode: LiveMode::Single { .. } } | Commands::File { .. } => {
            info!("Using sequential mode");
        }
    }
    if let Some(filter_config) = build_filter(args.filter.port, args.filter.ip.clone()) {
        analyzer = analyzer.with_filter(filter_config);
        info!("Packet filtering enabled");
    }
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

    if let Err(e) = ctrlc::set_handler(move || {
        info!("Received signal, initiating graceful shutdown...");
        ctrl_c_signal.store(true, Ordering::Relaxed);
    }) {
        error!("Error setting signal handler: {e}");
        return;
    }

    let analysis = thread::spawn(move || {
        let result = match &args.command {
            Commands::Live { mode: LiveMode::Single { interface } }
            | Commands::Live { mode: LiveMode::Parallel { interface, .. } } => {
                info!("Starting TLS live capture on interface: {interface}");
                analyzer.analyze_network(interface, sender, Some(thread_cancel_signal))
            }
            Commands::File { file } => {
                info!("Analyzing capture file: {file}");
                analyzer.analyze_file(file, sender, Some(thread_cancel_signal))
            }
        };
        if let Err(e) = result {
            error!("TLS analysis failed: {e}");
        }
    });

    // Ends when the analyzer stops, after draining.
    for output in receiver {
        print_tls(&output);
    }
    if analysis.join().is_err() {
        error!("TLS analysis panicked");
    }

    stats_monitor.finish();
    info!("Analysis shutdown completed");
}

fn print_tls(output: &TlsClientOutput) {
    let from = support::endpoint(&output.source.ip, output.source.port);
    let to = match &output.sig.client_hello.sni {
        Some(name) => name.clone(),
        None => support::endpoint(&output.destination.ip, output.destination.port),
    };
    support::Event::new(support::Kind::Tls)
        .flow(&from, &to)
        .signature(output.sig.ja4.full.value())
        .matched(support::Match::hit(output.sig.client_hello.version.label()))
        .emit();
    #[cfg(feature = "stable-v1")]
    support::Event::new(support::Kind::TlsS1)
        .flow(&from, &to)
        .signature(output.sig.ja4_stable_v1.full.value())
        .matched(support::Match::hit(output.sig.client_hello.version.label()))
        .emit();
}
