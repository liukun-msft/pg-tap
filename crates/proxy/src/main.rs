use std::path::Path;
use std::process::ExitCode;

use clap::Parser;
use tokio::sync::watch;
use tracing_subscriber::EnvFilter;

use pg_tap::analyzer::{analyze_jsonl_file, evaluate_gates, format_report_text};
use pg_tap::cli::{Cli, Command};
use pg_tap::config::SAMPLE_CONFIG_TOML;
use pg_tap::diff::{diff_jsonl_files, format_diff_text};
use pg_tap::event::EventBus;
use pg_tap::logger::run_console_logger;
use pg_tap::proxy::ProxyServer;
use pg_tap::recorder::{run_jsonl_recorder, JsonlRecorder};
use pg_tap::tui::{run_tui, TuiApp};

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn")),
        )
        .with_target(false)
        .init();

    let cli = Cli::parse();
    match cli.command {
        Some(Command::Analyze(args)) => run_analyze(args),
        Some(Command::Diff(args)) => run_diff(args),
        Some(Command::InitConfig(args)) => run_init_config(args),
        Some(Command::Proxy(args)) => run_proxy(*args).await,
        None => run_proxy(cli.proxy_args).await,
    }
}

fn run_init_config(args: pg_tap::cli::InitConfigArgs) -> ExitCode {
    let path = Path::new(&args.output);
    if path.exists() && !args.force {
        eprintln!(
            "error: '{}' already exists (pass --force to overwrite)",
            args.output
        );
        return ExitCode::from(1);
    }
    if let Err(err) = std::fs::write(path, SAMPLE_CONFIG_TOML) {
        eprintln!("error: failed to write '{}': {err}", args.output);
        return ExitCode::from(1);
    }
    println!("Wrote starter configuration to {}", args.output);
    ExitCode::SUCCESS
}

fn run_diff(args: pg_tap::cli::DiffArgs) -> ExitCode {
    let report = match diff_jsonl_files(
        &args.baseline,
        &args.candidate,
        args.regression_pct,
        args.min_delta_ms,
    ) {
        Ok(r) => r,
        Err(err) => {
            eprintln!("error: failed to diff recordings: {err}");
            return ExitCode::from(1);
        }
    };

    if args.json {
        match serde_json::to_string_pretty(&report) {
            Ok(s) => println!("{s}"),
            Err(err) => {
                eprintln!("error: failed to serialize diff report: {err}");
                return ExitCode::from(1);
            }
        }
    } else {
        print!("{}", format_diff_text(&report));
    }

    if args.fail_on_regression && report.has_regression {
        eprintln!("CI gate failed: performance or N+1 regression detected (--fail-on-regression)");
        return ExitCode::from(2);
    }

    ExitCode::SUCCESS
}

fn run_analyze(args: pg_tap::cli::AnalyzeArgs) -> ExitCode {
    let report = match analyze_jsonl_file(&args.path, args.top, args.sort.into()) {
        Ok(r) => r,
        Err(err) => {
            eprintln!("error: failed to analyze '{}': {err}", args.path);
            return ExitCode::from(1);
        }
    };

    if args.json {
        match serde_json::to_string_pretty(&report) {
            Ok(s) => println!("{s}"),
            Err(err) => {
                eprintln!("error: failed to serialize report: {err}");
                return ExitCode::from(1);
            }
        }
    } else {
        print!("{}", format_report_text(&report));
    }

    let gates = evaluate_gates(&report, &args.gate_options());
    if !gates.passed() {
        for failure in &gates.failures {
            eprintln!("{failure}");
        }
        return ExitCode::from(2);
    }

    ExitCode::SUCCESS
}

async fn run_proxy(args: pg_tap::cli::ProxyArgs) -> ExitCode {
    let resolved = match args.resolve() {
        Ok(r) => r,
        Err(err) => {
            eprintln!("error: invalid configuration: {err}");
            return ExitCode::from(1);
        }
    };

    let use_tui = resolved.tui;
    let record_path = resolved.record;
    let config = resolved.config;
    let bus = EventBus::default();

    let recorder_handle = match &record_path {
        Some(path) => match JsonlRecorder::create(path) {
            Ok(rec) => Some(tokio::spawn(run_jsonl_recorder(rec, bus.subscribe()))),
            Err(err) => {
                eprintln!("error: failed to create recording file '{path}': {err}");
                return ExitCode::from(1);
            }
        },
        None => None,
    };

    let server = match ProxyServer::bind(config.clone(), bus.clone()).await {
        Ok(s) => s,
        Err(err) => {
            eprintln!("error: failed to start proxy: {err}");
            return ExitCode::from(1);
        }
    };

    let listen_addr = server.local_addr().to_string();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    if use_tui {
        let app = TuiApp::new(
            listen_addr,
            config.upstream.clone(),
            config.diagnostics.slow_ms,
        );
        let tui_rx = bus.subscribe();
        let tui_shutdown = shutdown_tx.clone();
        let server_handle = tokio::spawn(server.run(shutdown_rx));

        if let Err(err) = run_tui(app, tui_rx, tui_shutdown).await {
            eprintln!("error: TUI exited with error: {err}");
            let _ = shutdown_tx.send(true);
            let _ = server_handle.await;
            return ExitCode::from(1);
        }

        let _ = shutdown_tx.send(true);
        let _ = server_handle.await;
    } else {
        println!(
            "pg-tap listening on {listen_addr} -> upstream {} (slow >= {}ms, N+1 >= {} in {}ms{}{}{}{})",
            config.upstream,
            config.diagnostics.slow_ms,
            config.diagnostics.n_plus_one_threshold,
            config.diagnostics.n_plus_one_window_ms,
            if config.diagnostics.redact {
                ", redact=ON"
            } else {
                ""
            },
            if let Some(p) = &record_path {
                format!(", record={p}")
            } else {
                String::new()
            },
            if config.fault.is_enabled() {
                format!(
                    ", fault(delay={:?}, err_rate={:.0}%)",
                    config.fault.delay,
                    config.fault.error_rate * 100.0
                )
            } else {
                String::new()
            },
            if config.tls.client_cert.is_some() || config.tls.upstream_tls {
                ", tls=ON"
            } else {
                ""
            }
        );

        let logger_handle = tokio::spawn(run_console_logger(bus.subscribe()));
        tokio::spawn(async move {
            if tokio::signal::ctrl_c().await.is_ok() {
                let _ = shutdown_tx.send(true);
            }
        });

        if let Err(err) = server.run(shutdown_rx).await {
            eprintln!("error: proxy stopped with error: {err}");
            return ExitCode::from(1);
        }

        drop(bus);
        let _ = logger_handle.await;
        if let Some(h) = recorder_handle {
            let _ = h.await;
        }
        return ExitCode::SUCCESS;
    }

    drop(bus);
    if let Some(h) = recorder_handle {
        let _ = h.await;
    }

    ExitCode::SUCCESS
}
