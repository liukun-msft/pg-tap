use clap::{Args, Parser, Subcommand, ValueEnum};

use crate::analyzer::{GateOptions, SortBy};
use crate::diagnostics::DiagnosticConfig;
use crate::fault::{DelaySpec, FaultConfig};
use crate::proxy::ProxyConfig;
use crate::tls::TlsOptions;

#[derive(Debug, Parser)]
#[command(
    name = "pg-tap",
    version,
    about = "Zero-intrusion PostgreSQL wire-protocol debugging proxy"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Command>,

    #[command(flatten)]
    pub proxy_args: ProxyArgs,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Start the PostgreSQL debugging proxy (default command).
    Proxy(ProxyArgs),
    /// Analyze a recorded JSONL traffic file and optionally enforce CI gates.
    Analyze(AnalyzeArgs),
}

#[derive(Debug, Clone, Args)]
pub struct ProxyArgs {
    /// Local address to listen for PostgreSQL clients.
    #[arg(long, default_value = "127.0.0.1:5433")]
    pub listen: String,

    /// Upstream PostgreSQL server address.
    #[arg(long, default_value = "127.0.0.1:5432")]
    pub upstream: String,

    /// Slow query alert threshold in milliseconds.
    #[arg(long, default_value_t = 100)]
    pub slow_ms: u64,

    /// Minimum repeated queries of the same fingerprint on one connection to flag N+1.
    #[arg(long, default_value_t = 5)]
    pub n_plus_one_threshold: usize,

    /// Sliding time window (ms) for N+1 query detection.
    #[arg(long, default_value_t = 2000)]
    pub n_plus_one_window_ms: u64,

    /// Launch the interactive real-time Ratatui TUI dashboard.
    #[arg(long, default_value_t = false)]
    pub tui: bool,

    /// Redact literal values and bind parameters in rendered SQL, logs, and recordings.
    #[arg(long, default_value_t = false)]
    pub redact: bool,

    /// Record all captured query and diagnostic events to a JSONL file.
    #[arg(long)]
    pub record: Option<String>,

    /// Inject artificial latency (ms) before queries: fixed (e.g. "50") or range (e.g. "20..120").
    #[arg(long)]
    pub inject_delay_ms: Option<DelaySpec>,

    /// Inject PostgreSQL ErrorResponse with probability in 0.0..=1.0.
    #[arg(long, default_value_t = 0.0, value_parser = parse_error_rate)]
    pub inject_error_rate: f64,

    /// PostgreSQL SQLSTATE code for injected errors (default: 40001 serialization_failure).
    #[arg(long, default_value = "40001")]
    pub inject_error_code: String,

    /// PEM certificate path to terminate client TLS connections (SSLRequest -> 'S').
    #[arg(long)]
    pub tls_cert: Option<String>,

    /// PEM private key path to terminate client TLS connections.
    #[arg(long)]
    pub tls_key: Option<String>,

    /// Upgrade upstream PostgreSQL connection to TLS (SSLRequest -> 'S').
    #[arg(long, default_value_t = false)]
    pub upstream_tls: bool,

    /// Optional custom PEM CA bundle for verifying the upstream TLS certificate.
    #[arg(long)]
    pub upstream_ca: Option<String>,

    /// Skip certificate verification on upstream TLS connections (dev/self-signed only).
    #[arg(long, default_value_t = false)]
    pub upstream_tls_insecure: bool,

    /// Override SNI hostname for upstream TLS connections.
    #[arg(long)]
    pub upstream_server_name: Option<String>,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum AnalyzeSort {
    Total,
    P99,
    Count,
    Max,
}

impl From<AnalyzeSort> for SortBy {
    fn from(s: AnalyzeSort) -> Self {
        match s {
            AnalyzeSort::Total => SortBy::Total,
            AnalyzeSort::P99 => SortBy::P99,
            AnalyzeSort::Count => SortBy::Count,
            AnalyzeSort::Max => SortBy::Max,
        }
    }
}

#[derive(Debug, Clone, Args)]
pub struct AnalyzeArgs {
    /// Path to the recorded JSONL file.
    pub path: String,

    /// Maximum number of top fingerprints and transactions to display.
    #[arg(long, default_value_t = 20)]
    pub top: usize,

    /// Sort key for top SQL fingerprints.
    #[arg(long, value_enum, default_value_t = AnalyzeSort::Total)]
    pub sort: AnalyzeSort,

    /// Output the analysis report as structured JSON.
    #[arg(long, default_value_t = false)]
    pub json: bool,

    /// CI gate: exit with non-zero code if any N+1 alert was recorded.
    #[arg(long, default_value_t = false)]
    pub fail_on_n_plus_one: bool,

    /// CI gate: exit with non-zero code if global P99 latency exceeds this value (ms).
    #[arg(long)]
    pub max_p99_ms: Option<f64>,

    /// CI gate: exit with non-zero code if error count exceeds this value.
    #[arg(long)]
    pub max_errors: Option<u64>,
}

impl AnalyzeArgs {
    pub fn gate_options(&self) -> GateOptions {
        GateOptions {
            fail_on_n_plus_one: self.fail_on_n_plus_one,
            max_p99_ms: self.max_p99_ms,
            max_errors: self.max_errors,
        }
    }
}

impl ProxyArgs {
    pub fn into_proxy_config(self) -> ProxyConfig {
        ProxyConfig {
            listen: self.listen,
            upstream: self.upstream,
            diagnostics: DiagnosticConfig {
                slow_ms: self.slow_ms,
                n_plus_one_threshold: self.n_plus_one_threshold,
                n_plus_one_window_ms: self.n_plus_one_window_ms,
                redact: self.redact,
            },
            fault: FaultConfig {
                delay: self.inject_delay_ms,
                error_rate: self.inject_error_rate,
                error_code: self.inject_error_code,
                ..FaultConfig::default()
            },
            tls: TlsOptions {
                client_cert: self.tls_cert,
                client_key: self.tls_key,
                upstream_tls: self.upstream_tls,
                upstream_ca: self.upstream_ca,
                upstream_tls_insecure: self.upstream_tls_insecure,
                upstream_server_name: self.upstream_server_name,
            },
        }
    }
}

fn parse_error_rate(s: &str) -> Result<f64, String> {
    let v = s
        .parse::<f64>()
        .map_err(|_| format!("invalid float '{s}'"))?;
    if !(0.0..=1.0).contains(&v) {
        return Err(format!("error rate must be within 0.0..=1.0, got {v}"));
    }
    Ok(v)
}
