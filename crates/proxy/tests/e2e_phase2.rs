mod common;

use std::time::{Duration, Instant};

use bytes::BytesMut;
use pg_tap::analyzer::{
    analyze_jsonl_file, evaluate_gates, format_report_text, GateOptions, SortBy,
};
use pg_tap::diagnostics::DiagnosticConfig;
use pg_tap::event::{EventBus, TapEvent};
use pg_tap::fault::{DelaySpec, FaultConfig};
use pg_tap::proxy::{ProxyConfig, ProxyServer};
use pg_tap::recorder::{run_jsonl_recorder, JsonlRecorder};
use pg_tap::tls::{
    build_tls_acceptor, build_tls_connector, ensure_crypto_provider, server_name_for_upstream,
    TlsOptions,
};
use pgwire_codec::{
    encode_frontend_message, encode_startup_frame, BackendDecoder, BackendMessage, FrontendMessage,
    StartupFrame, PROTOCOL_VERSION_3_0,
};
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio_postgres::NoTls;

#[tokio::test]
async fn e2e_record_jsonl_and_offline_analyze_with_ci_gates() {
    let dir = tempdir().unwrap();
    let jsonl_path = dir.path().join("traffic.jsonl");

    let mock = common::MockPgServer::start().await.unwrap();
    let bus = EventBus::new(1024);
    let recorder = JsonlRecorder::create(&jsonl_path).unwrap();
    let rec_handle = tokio::spawn(run_jsonl_recorder(recorder, bus.subscribe()));

    let server = ProxyServer::bind(
        ProxyConfig {
            listen: "127.0.0.1:0".into(),
            upstream: mock.addr().to_string(),
            diagnostics: DiagnosticConfig {
                slow_ms: 40,
                n_plus_one_threshold: 4,
                n_plus_one_window_ms: 2000,
                redact: false,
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

    let cs = format!("host=127.0.0.1 port={} user=ci dbname=shop", addr.port());
    let (mut client, conn) = tokio_postgres::connect(&cs, NoTls).await.unwrap();
    let ct = tokio::spawn(async move {
        let _ = conn.await;
    });

    // Trigger slow query, error, and N+1 inside a transaction
    let _ = client
        .simple_query("SELECT id, name FROM SLOW_QUERY WHERE id = 1")
        .await
        .unwrap();
    let _ = client.simple_query("SELECT * FROM FAIL_SQL").await;
    {
        let tx = client.transaction().await.unwrap();
        let stmt = tx
            .prepare("SELECT id, name FROM line_items WHERE cart_id = $1")
            .await
            .unwrap();
        for i in 1..=5i32 {
            let _ = tx.query_one(&stmt, &[&i]).await.unwrap();
        }
        tx.commit().await.unwrap();
    }

    drop(client);
    let _ = ct.await;
    tokio::time::sleep(Duration::from_millis(120)).await;
    let _ = shutdown_tx.send(true);
    let _ = proxy_handle.await;
    drop(bus);
    let written = rec_handle.await.unwrap().unwrap();
    assert!(written >= 8);

    let report = analyze_jsonl_file(&jsonl_path, 10, SortBy::Total).unwrap();
    assert!(report.total_queries >= 7);
    assert_eq!(report.total_errors, 1);
    assert!(report.total_slow_queries >= 1);
    assert!(report.total_n_plus_one_alerts >= 1);
    assert!(report.total_transactions >= 1);

    let rendered = format_report_text(&report);
    assert!(rendered.contains("Top SQL Fingerprints"));
    assert!(rendered.contains("N+1 Diagnostic Alerts"));
    assert!(rendered.contains("Slowest Transactions"));

    // CI gate should fail on N+1 and strict P99
    let fail_eval = evaluate_gates(
        &report,
        &GateOptions {
            fail_on_n_plus_one: true,
            max_p99_ms: Some(10.0),
            max_errors: Some(0),
        },
    );
    assert!(!fail_eval.passed());
    assert_eq!(fail_eval.failures.len(), 3);

    // Relaxed gate passes
    let pass_eval = evaluate_gates(
        &report,
        &GateOptions {
            fail_on_n_plus_one: false,
            max_p99_ms: Some(10_000.0),
            max_errors: Some(10),
        },
    );
    assert!(pass_eval.passed());
}

#[tokio::test]
async fn e2e_fault_injection_delay_and_pg_error_response() {
    let mock = common::MockPgServer::start().await.unwrap();
    let bus = EventBus::new(1024);
    let mut rx = bus.subscribe();

    let server = ProxyServer::bind(
        ProxyConfig {
            listen: "127.0.0.1:0".into(),
            upstream: mock.addr().to_string(),
            diagnostics: DiagnosticConfig {
                slow_ms: 30,
                ..DiagnosticConfig::default()
            },
            fault: FaultConfig {
                delay: Some(DelaySpec::fixed(45)),
                error_rate: 1.0,
                error_code: "40001".into(),
                error_message: "injected serialization failure".into(),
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

    let cs = format!("host=127.0.0.1 port={} user=fault dbname=app", addr.port());
    let (client, conn) = tokio_postgres::connect(&cs, NoTls).await.unwrap();
    let ct = tokio::spawn(async move {
        let _ = conn.await;
    });

    // Simple Query should be delayed >= 40ms and receive SQLSTATE 40001
    let t0 = Instant::now();
    let simple_err = client
        .simple_query("SELECT id, name FROM users WHERE id = 1")
        .await
        .expect_err("expected injected fault on simple query");
    assert!(t0.elapsed() >= Duration::from_millis(40));
    assert_eq!(simple_err.code().map(|c| c.code()), Some("40001"));

    // Extended Query: prepare succeeds, Execute receives SQLSTATE 40001 and connection stays usable!
    let stmt = client
        .prepare("SELECT id, name FROM users WHERE id = $1")
        .await
        .expect("prepare should pass through");
    let t1 = Instant::now();
    let ext_err = client
        .query_one(&stmt, &[&99i32])
        .await
        .expect_err("expected injected fault on extended execute");
    assert!(t1.elapsed() >= Duration::from_millis(40));
    assert_eq!(ext_err.code().map(|c| c.code()), Some("40001"));

    drop(client);
    let _ = ct.await;
    tokio::time::sleep(Duration::from_millis(100)).await;

    let mut events = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        events.push(ev);
    }

    let injected_count = events
        .iter()
        .filter(|e| {
            matches!(
                e,
                TapEvent::QueryCompleted(q) if q.injected_fault.as_deref() == Some("error:40001")
            )
        })
        .count();
    assert_eq!(injected_count, 2);

    let _ = shutdown_tx.send(true);
    let _ = proxy_handle.await;
}

#[tokio::test]
async fn e2e_client_tls_termination_and_upstream_tls_upgrade() {
    ensure_crypto_provider();

    // Generate self-signed certs for proxy and upstream using rcgen.
    let dir = tempdir().unwrap();
    let cert_key = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert_path = dir.path().join("cert.pem");
    let key_path = dir.path().join("key.pem");
    std::fs::write(&cert_path, cert_key.cert.pem()).unwrap();
    std::fs::write(&key_path, cert_key.key_pair.serialize_pem()).unwrap();

    let upstream_acceptor = build_tls_acceptor(&cert_path, &key_path).unwrap();
    let mock_tls = common::MockPgServer::start_with_tls(upstream_acceptor)
        .await
        .unwrap();

    let bus = EventBus::new(1024);
    let mut rx = bus.subscribe();

    let server = ProxyServer::bind(
        ProxyConfig {
            listen: "127.0.0.1:0".into(),
            upstream: mock_tls.addr().to_string(),
            diagnostics: DiagnosticConfig::default(),
            fault: FaultConfig::default(),
            tls: TlsOptions {
                client_cert: Some(cert_path.to_string_lossy().into_owned()),
                client_key: Some(key_path.to_string_lossy().into_owned()),
                upstream_tls: true,
                upstream_ca: Some(cert_path.to_string_lossy().into_owned()),
                upstream_tls_insecure: false,
                upstream_server_name: Some("localhost".into()),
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

    // Connect as a TLS PG client: send SSLRequest -> expect 'S' -> TLS handshake -> StartupMessage -> Query!
    let mut raw = TcpStream::connect(addr).await.unwrap();
    let mut ssl_req = BytesMut::new();
    encode_startup_frame(&StartupFrame::SslRequest, &mut ssl_req);
    raw.write_all(&ssl_req).await.unwrap();
    let mut reply = [0u8; 1];
    raw.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[0], b'S');

    let connector = build_tls_connector(Some(&cert_path.to_string_lossy()), false).unwrap();
    let sni = server_name_for_upstream(&addr.to_string(), Some("localhost")).unwrap();
    let mut tls_client = connector.connect(sni, raw).await.unwrap();

    let mut startup = BytesMut::new();
    encode_startup_frame(
        &StartupFrame::StartupMessage {
            protocol_version: PROTOCOL_VERSION_3_0,
            params: vec![
                ("user".into(), "tlsuser".into()),
                ("database".into(), "secure_db".into()),
            ],
        },
        &mut startup,
    );
    tls_client.write_all(&startup).await.unwrap();

    let mut be_dec = BackendDecoder::default();
    let mut rx_buf = BytesMut::with_capacity(1024);
    let mut tmp = [0u8; 1024];

    // Wait for ReadyForQuery
    loop {
        let n = tls_client.read(&mut tmp).await.unwrap();
        assert!(n > 0);
        rx_buf.extend_from_slice(&tmp[..n]);
        let mut ready = false;
        while let Some(m) = be_dec.decode(&mut rx_buf).unwrap() {
            if matches!(m, BackendMessage::ReadyForQuery(_)) {
                ready = true;
            }
        }
        if ready {
            break;
        }
    }

    // Send an encrypted SQL query through pg-tap to encrypted upstream!
    let mut qbuf = BytesMut::new();
    encode_frontend_message(
        &FrontendMessage::Query("SELECT id, name FROM encrypted_orders WHERE id = 777".into()),
        &mut qbuf,
    );
    tls_client.write_all(&qbuf).await.unwrap();

    let mut saw_complete = false;
    loop {
        let n = tls_client.read(&mut tmp).await.unwrap();
        assert!(n > 0);
        rx_buf.extend_from_slice(&tmp[..n]);
        while let Some(m) = be_dec.decode(&mut rx_buf).unwrap() {
            if matches!(m, BackendMessage::CommandComplete(_)) {
                saw_complete = true;
            }
            if matches!(m, BackendMessage::ReadyForQuery(_)) && saw_complete {
                break;
            }
        }
        if saw_complete {
            break;
        }
    }

    let mut term = BytesMut::new();
    encode_frontend_message(&FrontendMessage::Terminate, &mut term);
    let _ = tls_client.write_all(&term).await;
    drop(tls_client);

    tokio::time::sleep(Duration::from_millis(120)).await;
    let mut events = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        events.push(ev);
    }

    // Verify pg-tap decrypted, observed, and fingerprinted the TLS SQL query!
    assert!(events.iter().any(|e| matches!(
        e,
        TapEvent::QueryCompleted(q)
            if q.user.as_deref() == Some("tlsuser")
                && q.database.as_deref() == Some("secure_db")
                && q.rendered_sql.contains("encrypted_orders")
                && q.fingerprint == "SELECT id, name FROM encrypted_orders WHERE id = ?"
    )));

    let _ = shutdown_tx.send(true);
    let _ = proxy_handle.await;
}
