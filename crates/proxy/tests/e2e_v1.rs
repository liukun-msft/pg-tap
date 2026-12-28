mod common;

use std::time::Duration;

use bytes::BytesMut;
use clap::Parser;
use pg_tap::cli::{Cli, Command};
use pg_tap::config::SAMPLE_CONFIG_TOML;
use pg_tap::diagnostics::DiagnosticConfig;
use pg_tap::diff::{diff_jsonl_files, format_diff_text};
use pg_tap::event::{EventBus, TapEvent};
use pg_tap::fault::{DelaySpec, FaultConfig};
use pg_tap::proxy::{ProxyConfig, ProxyServer};
use pg_tap::recorder::{run_jsonl_recorder, JsonlRecorder};
use pgwire_codec::{encode_startup_frame, StartupFrame};
use tempfile::tempdir;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio_postgres::NoTls;

#[tokio::test]
async fn e2e_idle_in_transaction_watchdog_and_sql_hints() {
    let mock = common::MockPgServer::start().await.unwrap();
    let bus = EventBus::new(1024);
    let mut rx = bus.subscribe();

    let server = ProxyServer::bind(
        ProxyConfig {
            listen: "127.0.0.1:0".into(),
            upstream: mock.addr().to_string(),
            diagnostics: DiagnosticConfig {
                idle_in_tx_ms: 80,
                large_result_rows: 1, // flag any >=1 row query for test verification
                ..DiagnosticConfig::default()
            },
            ..ProxyConfig::default()
        },
        bus.clone(),
    )
    .await
    .unwrap();
    let addr = server.local_addr();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let proxy_handle = tokio::spawn(async move {
        let _ = server.run(shutdown_rx).await;
    });

    let cs = format!("host=127.0.0.1 port={} user=dev dbname=app", addr.port());
    let (mut client, conn) = tokio_postgres::connect(&cs, NoTls).await.unwrap();
    let ct = tokio::spawn(async move {
        let _ = conn.await;
    });

    // 1. Trigger SQL anti-pattern hints: SELECT * + LARGE_RESULT_SET and UNBOUNDED_DML
    let _ = client
        .simple_query("SELECT * FROM users WHERE id = 1")
        .await
        .unwrap();
    let _ = client
        .simple_query("DELETE FROM temp_sessions")
        .await
        .unwrap();

    // 2. Open a transaction and intentionally sit idle past idle_in_tx_ms (80ms)
    {
        let tx = client.transaction().await.unwrap();
        let _ = tx
            .simple_query("SELECT id FROM orders WHERE id = 1")
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(160)).await;
        tx.commit().await.unwrap();
    }

    // 3. Send a CancelRequest directly to proxy and ensure it is observed cleanly
    {
        let mut cancel_conn = TcpStream::connect(addr).await.unwrap();
        let mut buf = BytesMut::new();
        encode_startup_frame(
            &StartupFrame::CancelRequest {
                pid: 1001,
                secret_key: 4242,
            },
            &mut buf,
        );
        cancel_conn.write_all(&buf).await.unwrap();
        cancel_conn.flush().await.unwrap();
    }

    drop(client);
    let _ = ct.await;
    tokio::time::sleep(Duration::from_millis(120)).await;

    let mut events = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        events.push(ev);
    }

    // Verify proactive IdleInTransactionAlert fired while transaction was open
    assert!(events.iter().any(|e| matches!(
        e,
        TapEvent::IdleInTransactionAlert { idle_ms, .. } if *idle_ms >= 80.0
    )));

    // Verify SELECT_STAR and LARGE_RESULT_SET hints
    assert!(events.iter().any(|e| matches!(
        e,
        TapEvent::QueryCompleted(q)
            if q.raw_sql.contains("SELECT *")
                && q.hints.iter().any(|h| h == "SELECT_STAR")
                && q.hints.iter().any(|h| h.starts_with("LARGE_RESULT_SET"))
    )));

    // Verify UNBOUNDED_DML hint on DELETE without WHERE
    assert!(events.iter().any(|e| matches!(
        e,
        TapEvent::QueryCompleted(q)
            if q.raw_sql.contains("DELETE FROM temp_sessions")
                && q.hints.iter().any(|h| h == "UNBOUNDED_DML")
    )));

    // Verify CancelRequest telemetry
    assert!(events.iter().any(|e| matches!(
        e,
        TapEvent::CancelRequested {
            target_pid: 1001,
            ..
        }
    )));

    let _ = shutdown_tx.send(true);
    let _ = proxy_handle.await;
}

#[tokio::test]
async fn e2e_diff_detects_latency_and_n_plus_one_regression() {
    let dir = tempdir().unwrap();
    let baseline_path = dir.path().join("baseline.jsonl");
    let candidate_path = dir.path().join("candidate.jsonl");

    let mock = common::MockPgServer::start().await.unwrap();

    // Record baseline (fast, no N+1)
    {
        let bus = EventBus::new(512);
        let rec = JsonlRecorder::create(&baseline_path).unwrap();
        let rec_h = tokio::spawn(run_jsonl_recorder(rec, bus.subscribe()));
        let server = ProxyServer::bind(
            ProxyConfig {
                listen: "127.0.0.1:0".into(),
                upstream: mock.addr().to_string(),
                diagnostics: DiagnosticConfig {
                    n_plus_one_threshold: 5,
                    ..DiagnosticConfig::default()
                },
                ..ProxyConfig::default()
            },
            bus.clone(),
        )
        .await
        .unwrap();
        let addr = server.local_addr();
        let (tx, rx) = watch::channel(false);
        let ph = tokio::spawn(async move {
            let _ = server.run(rx).await;
        });

        let cs = format!("host=127.0.0.1 port={} user=ci dbname=app", addr.port());
        let (client, conn) = tokio_postgres::connect(&cs, NoTls).await.unwrap();
        let ct = tokio::spawn(async move {
            let _ = conn.await;
        });
        for i in 1..=3 {
            let _ = client
                .simple_query(&format!("SELECT id, name FROM products WHERE id = {i}"))
                .await
                .unwrap();
        }
        drop(client);
        let _ = ct.await;
        tokio::time::sleep(Duration::from_millis(80)).await;
        let _ = tx.send(true);
        let _ = ph.await;
        drop(bus);
        let _ = rec_h.await;
    }

    // Record candidate (injected 45ms delay + N+1 burst)
    {
        let bus = EventBus::new(512);
        let rec = JsonlRecorder::create(&candidate_path).unwrap();
        let rec_h = tokio::spawn(run_jsonl_recorder(rec, bus.subscribe()));
        let server = ProxyServer::bind(
            ProxyConfig {
                listen: "127.0.0.1:0".into(),
                upstream: mock.addr().to_string(),
                diagnostics: DiagnosticConfig {
                    n_plus_one_threshold: 4,
                    ..DiagnosticConfig::default()
                },
                fault: FaultConfig {
                    delay: Some(DelaySpec::fixed(45)),
                    ..FaultConfig::default()
                },
                ..ProxyConfig::default()
            },
            bus.clone(),
        )
        .await
        .unwrap();
        let addr = server.local_addr();
        let (tx, rx) = watch::channel(false);
        let ph = tokio::spawn(async move {
            let _ = server.run(rx).await;
        });

        let cs = format!("host=127.0.0.1 port={} user=ci dbname=app", addr.port());
        let (client, conn) = tokio_postgres::connect(&cs, NoTls).await.unwrap();
        let ct = tokio::spawn(async move {
            let _ = conn.await;
        });
        for i in 1..=5 {
            let _ = client
                .simple_query(&format!("SELECT id, name FROM products WHERE id = {i}"))
                .await
                .unwrap();
        }
        drop(client);
        let _ = ct.await;
        tokio::time::sleep(Duration::from_millis(80)).await;
        let _ = tx.send(true);
        let _ = ph.await;
        drop(bus);
        let _ = rec_h.await;
    }

    let diff = diff_jsonl_files(&baseline_path, &candidate_path, 20.0, 5.0).unwrap();
    assert!(diff.has_regression);
    assert!(!diff.regressions.is_empty());
    assert!(!diff.new_n_plus_one_fingerprints.is_empty());

    let text = format_diff_text(&diff);
    assert!(text.contains("REGRESSION DETECTED"));
    assert!(text.contains("NEW N+1"));
}

#[test]
fn config_file_and_cli_override_precedence() {
    let dir = tempdir().unwrap();
    let cfg_path = dir.path().join("pg-tap.toml");
    std::fs::write(&cfg_path, SAMPLE_CONFIG_TOML).unwrap();

    let cli = Cli::parse_from([
        "pg-tap",
        "proxy",
        "--config",
        cfg_path.to_str().unwrap(),
        "--listen",
        "127.0.0.1:6543",
        "--slow-ms",
        "250",
        "--redact",
    ]);

    let args = match cli.command {
        Some(Command::Proxy(a)) => *a,
        _ => panic!("expected Proxy command"),
    };
    let resolved = args.resolve().expect("resolve config + cli");
    // CLI flags override TOML file values
    assert_eq!(resolved.config.listen, "127.0.0.1:6543");
    assert_eq!(resolved.config.diagnostics.slow_ms, 250);
    assert!(resolved.config.diagnostics.redact);
    // Unspecified CLI flags inherit TOML file values
    assert_eq!(resolved.config.upstream, "127.0.0.1:5432");
    assert_eq!(resolved.config.max_connections, 1024);
    assert_eq!(resolved.config.diagnostics.idle_in_tx_ms, 5000);
}
