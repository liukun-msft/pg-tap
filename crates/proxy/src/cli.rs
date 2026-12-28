use clap::{Args, Parser, Subcommand, ValueEnum};

use crate::analyzer::{GateOptions, SortBy};
use crate::config::FileConfig;
use crate::fault::DelaySpec;
use crate::proxy::ProxyConfig;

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
    Proxy(Box<ProxyArgs>),
    /// Analyze a recorded JSONL traffic file and optionally enforce CI gates.
    Analyze(AnalyzeArgs),
    /// Compare two JSONL recordings (baseline vs candidate) for latency and N+1 regressions.
    Diff(DiffArgs),
    /// Generate a documented starter pg-tap.toml configuration file.
    InitConfig(InitConfigArgs),
}

#[derive(Debug, Clone, Args)]
pub struct ProxyArgs {
    /// Path to a TOML configuration file (CLI flags override file values).
    #[arg(long)]
    pub config: Option<String>,

    /// Local address to listen for PostgreSQL clients [default: 127.0.0.1:5433].
    #[arg(long)]
    pub listen: Option<String>,

    /// Upstream PostgreSQL server address [default: 127.0.0.1:5432].
    #[arg(long)]
    pub upstream: Option<String>,

    /// Maximum concurrent proxied client connections [default: 1024].
    #[arg(long)]
    pub max_connections: Option<usize>,

    /// Slow query alert threshold in milliseconds [default: 100].
    #[arg(long)]
    pub slow_ms: Option<u64>,

    /// Minimum repeated queries of the same fingerprint on one connection to flag N+1 [default: 5].
    #[arg(long)]
    pub n_plus_one_threshold: Option<usize>,

    /// Sliding time window (ms) for N+1 query detection [default: 2000].
    #[arg(long)]
    pub n_plus_one_window_ms: Option<u64>,

    /// Watchdog threshold (ms) to flag idle-in-transaction connections (0 disables) [default: 5000].
    #[arg(long)]
    pub idle_in_tx_ms: Option<u64>,

    /// Row-count threshold to flag large unpaginated result sets (0 disables) [default: 1000].
    #[arg(long)]
    pub large_rows: Option<u64>,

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
    #[arg(long, value_parser = parse_error_rate)]
    pub inject_error_rate: Option<f64>,

    /// PostgreSQL SQLSTATE code for injected errors [default: 40001].
    #[arg(long)]
    pub inject_error_code: Option<String>,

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

/// Resolved runtime settings after merging defaults, optional TOML config, and CLI overrides.
#[derive(Debug, Clone)]
pub struct ResolvedProxySettings {
    pub config: ProxyConfig,
    pub record: Option<String>,
    pub tui: bool,
}

impl ProxyArgs {
    /// Merge defaults -> optional `--config` TOML file -> explicit CLI flags.
    pub fn resolve(self) -> Result<ResolvedProxySettings, String> {
        let mut record = None;
        let mut tui = false;
        let mut cfg = if let Some(path) = &self.config {
            let file_cfg =
                FileConfig::load(path).map_err(|e| format!("failed to load '{path}': {e}"))?;
            record = file_cfg.proxy.record.clone();
            tui = file_cfg.proxy.tui.unwrap_or(false);
            file_cfg.into_proxy_config()?
        } else {
            ProxyConfig::default()
        };

        if let Some(listen) = self.listen {
            cfg.listen = listen;
        }
        if let Some(upstream) = self.upstream {
            cfg.upstream = upstream;
        }
        if let Some(max_c) = self.max_connections {
            cfg.max_connections = max_c;
        }
        if let Some(slow_ms) = self.slow_ms {
            cfg.diagnostics.slow_ms = slow_ms;
        }
        if let Some(n1_t) = self.n_plus_one_threshold {
            cfg.diagnostics.n_plus_one_threshold = n1_t;
        }
        if let Some(n1_w) = self.n_plus_one_window_ms {
            cfg.diagnostics.n_plus_one_window_ms = n1_w;
        }
        if let Some(idle) = self.idle_in_tx_ms {
            cfg.diagnostics.idle_in_tx_ms = idle;
        }
        if let Some(large) = self.large_rows {
            cfg.diagnostics.large_result_rows = large;
        }
        if self.redact {
            cfg.diagnostics.redact = true;
        }
        if let Some(delay) = self.inject_delay_ms {
            cfg.fault.delay = Some(delay);
        }
        if let Some(rate) = self.inject_error_rate {
            cfg.fault.error_rate = rate;
        }
        if let Some(code) = self.inject_error_code {
            cfg.fault.error_code = code;
        }
        if let Some(cert) = self.tls_cert {
            cfg.tls.client_cert = Some(cert);
        }
        if let Some(key) = self.tls_key {
            cfg.tls.client_key = Some(key);
        }
        if self.upstream_tls {
            cfg.tls.upstream_tls = true;
        }
        if let Some(ca) = self.upstream_ca {
            cfg.tls.upstream_ca = Some(ca);
        }
        if self.upstream_tls_insecure {
            cfg.tls.upstream_tls_insecure = true;
        }
        if let Some(sni) = self.upstream_server_name {
            cfg.tls.upstream_server_name = Some(sni);
        }
        if self.record.is_some() {
            record = self.record;
        }
        if self.tui {
            tui = true;
        }

        Ok(ResolvedProxySettings {
            config: cfg,
            record,
            tui,
        })
    }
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

#[derive(Debug, Clone, Args)]
pub struct DiffArgs {
    /// Path to the baseline JSONL recording (e.g. from main branch).
    pub baseline: String,

    /// Path to the candidate JSONL recording (e.g. from PR branch).
    pub candidate: String,

    /// Percentage P99 increase required to flag a regression [default: 20.0].
    #[arg(long, default_value_t = 20.0)]
    pub regression_pct: f64,

    /// Minimum absolute P99 increase in ms required to flag a regression [default: 5.0].
    #[arg(long, default_value_t = 5.0)]
    pub min_delta_ms: f64,

    /// Output the diff report as structured JSON.
    #[arg(long, default_value_t = false)]
    pub json: bool,

    /// CI gate: exit with code 2 if any P99 regression or new N+1 pattern is detected.
    #[arg(long, default_value_t = false)]
    pub fail_on_regression: bool,
}

#[derive(Debug, Clone, Args)]
pub struct InitConfigArgs {
    /// Destination path for the generated pg-tap.toml file.
    #[arg(long, short = 'o', default_value = "pg-tap.toml")]
    pub output: String,

    /// Overwrite the file if it already exists.
    #[arg(long, default_value_t = false)]
    pub force: bool,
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
