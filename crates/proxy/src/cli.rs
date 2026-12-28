use clap::{Args, Parser, Subcommand};

use crate::diagnostics::DiagnosticConfig;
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
    Proxy(ProxyArgs),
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

    /// Redact literal values and bind parameters in rendered SQL and logs.
    #[arg(long, default_value_t = false)]
    pub redact: bool,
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
        }
    }
}
