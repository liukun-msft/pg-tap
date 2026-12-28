use clap::Parser;
use tokio::sync::watch;
use tracing_subscriber::EnvFilter;

use pg_tap::cli::{Cli, Command};
use pg_tap::event::EventBus;
use pg_tap::logger::run_console_logger;
use pg_tap::proxy::ProxyServer;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn")),
        )
        .with_target(false)
        .init();

    let cli = Cli::parse();
    let args = match cli.command {
        Some(Command::Proxy(a)) => a,
        None => cli.proxy_args,
    };

    let config = args.into_proxy_config();
    let bus = EventBus::default();
    let server = ProxyServer::bind(config.clone(), bus.clone()).await?;

    println!(
        "pg-tap listening on {} -> upstream {} (slow >= {}ms, N+1 >= {} in {}ms{})",
        server.local_addr(),
        config.upstream,
        config.diagnostics.slow_ms,
        config.diagnostics.n_plus_one_threshold,
        config.diagnostics.n_plus_one_window_ms,
        if config.diagnostics.redact {
            ", redact=ON"
        } else {
            ""
        }
    );

    let logger_handle = tokio::spawn(run_console_logger(bus.subscribe()));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            let _ = shutdown_tx.send(true);
        }
    });

    server.run(shutdown_rx).await?;
    drop(bus);
    let _ = logger_handle.await;

    Ok(())
}
