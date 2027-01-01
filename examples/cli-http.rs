#![forbid(unsafe_code)]

use huginn_net_examples_support as support;
use support::{
    Commands, FilterOptions, LiveMode, ShutdownOptions, StatsOptions, initialize_logging,
};

use clap::Parser;
use huginn_net_db::{HttpDatabase, SharedHttpSignatureMatcher};
use huginn_net_http::matcher_api::HttpMatcher;
use huginn_net_http::{
    FilterConfig, HttpAnalysisResult, HuginnNetHttp, IpFilter, ParallelConfig, PortFilter,
    ShutdownConfig,
};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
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

    /// Read every HTTP request of a connection, not only the first
    #[cfg(any(feature = "p0f-request", feature = "akamai"))]
    #[arg(long = "all-requests")]
    all_requests: bool,

    /// TLS secrets of the client (`SSLKEYLOGFILE`), to read its HTTPS requests. In live capture the file is
    /// followed, and may not exist yet
    #[cfg(feature = "keylog")]
    #[arg(long = "keylog", value_name = "FILE")]
    keylog: Option<String>,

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

    info!("Starting HTTP-only capture example");

    let (sender, receiver): (Sender<HttpAnalysisResult>, Receiver<HttpAnalysisResult>) = channel();

    let db = match HttpDatabase::load_default() {
        Ok(db) => Arc::new(db),
        Err(e) => {
            error!("Failed to load default HTTP database: {e}");
            return;
        }
    };
    debug!("Loaded p0f HTTP database successfully");
    let matcher: Arc<dyn HttpMatcher + Send + Sync> = Arc::new(SharedHttpSignatureMatcher::new(db));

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

    let shutdown = ShutdownConfig {
        drain_delay: args.shutdown.drain_delay(),
        shutdown_timeout: args.shutdown.shutdown_timeout(),
    };

    let mut analyzer = match HuginnNetHttp::new(support::MAX_CONNECTIONS) {
        Ok(analyzer) => analyzer.with_matcher(matcher).with_shutdown(shutdown),
        Err(e) => {
            error!("Failed to create the analyzer: {e}");
            return;
        }
    };
    match &args.command {
        Commands::Live { mode: LiveMode::Parallel { workers, queue_size, .. } } => {
            info!("Initializing HTTP analyzer with {workers} worker threads (flow-based routing)");
            match ParallelConfig::new(*workers).and_then(|c| c.with_queue_size(*queue_size)) {
                Ok(config) => analyzer = analyzer.with_parallel(config),
                Err(e) => {
                    error!("Invalid parallel configuration: {e}");
                    return;
                }
            }
        }
        Commands::Live { mode: LiveMode::Single { .. } } | Commands::File { .. } => {
            info!("Initializing HTTP analyzer in sequential mode");
        }
    }
    #[cfg(any(feature = "p0f-request", feature = "akamai"))]
    if args.all_requests {
        analyzer = analyzer.with_all_requests();
    }
    #[cfg(feature = "keylog")]
    if let Some(path) = &args.keylog {
        let keylog = match &args.command {
            Commands::Live { .. } => huginn_net_http::KeyLog::follow(path),
            Commands::File { .. } => huginn_net_http::KeyLog::from_file(path),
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
    if let Some(filter_config) = build_filter(&args.filter) {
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

    let analysis = thread::spawn(move || {
        let result = match &args.command {
            Commands::Live { mode: LiveMode::Single { interface } }
            | Commands::Live { mode: LiveMode::Parallel { interface, .. } } => {
                info!("Starting HTTP live capture on interface: {interface}");
                analyzer.analyze_network(interface, sender, Some(thread_cancel_signal))
            }
            Commands::File { file } => {
                info!("Analyzing capture file: {file}");
                analyzer.analyze_file(file, sender, Some(thread_cancel_signal))
            }
        };
        if let Err(e) = result {
            error!("HTTP analysis failed: {e}");
        }
    });

    // Ends when the analyzer stops, after draining.
    for output in receiver {
        print_http(&output);
    }
    if analysis.join().is_err() {
        error!("HTTP analysis panicked");
    }

    stats_monitor.finish();
    info!("Analysis shutdown completed");
}

fn print_http(output: &HttpAnalysisResult) {
    #[cfg(not(any(feature = "p0f-request", feature = "p0f-response", feature = "akamai")))]
    let _ = output;
    #[cfg(any(feature = "p0f-request", feature = "akamai"))]
    for request in &output.http_requests {
        #[cfg(feature = "p0f-request")]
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
                    huginn_net_http::output::MatchQuality::Matched(
                        huginn_net_http::output::MatchRank::Specific
                    )
                ),
                &request.params,
            )
            .note_opt(request.lang.as_deref())
            .emit();
        #[cfg(feature = "akamai")]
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
    #[cfg(feature = "p0f-response")]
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
                    huginn_net_http::output::MatchQuality::Matched(
                        huginn_net_http::output::MatchRank::Specific
                    )
                ),
                &response.params,
            )
            .emit();
    }
}
