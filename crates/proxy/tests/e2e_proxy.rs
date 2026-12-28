mod common;

use std::time::Duration;

use pg_tap::diagnostics::DiagnosticConfig;
use pg_tap::event::{EventBus, QueryProtocol, TapEvent};
use pg_tap::proxy::{ProxyConfig, ProxyServer};
use tokio::sync::{broadcast, watch};
use tokio_postgres::NoTls;

async fn start_proxy(
    upstream: String,
    diagnostics: DiagnosticConfig,
) -> (
    std::net::SocketAddr,
    EventBus,
    watch::Sender<bool>,
    tokio::task::JoinHandle<()>,
) {
    let bus = EventBus::new(1024);
    let server = ProxyServer::bind(
        ProxyConfig {
            listen: "127.0.0.1:0".into(),
            upstream,
            diagnostics,
            ..ProxyConfig::default()
        },
        bus.clone(),
    )
    .await
    .expect("bind proxy");
    let addr = server.local_addr();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let handle = tokio::spawn(async move {
        let _ = server.run(shutdown_rx).await;
    });
    (addr, bus, shutdown_tx, handle)
}

async fn drain_events(rx: &mut broadcast::Receiver<TapEvent>, wait_ms: u64) -> Vec<TapEvent> {
    tokio::time::sleep(Duration::from_millis(wait_ms)).await;
    let mut events = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        events.push(ev);
    }
    events
}

#[tokio::test]
async fn e2e_startup_simple_extended_params_tx_error_slow_and_n_plus_one() {
    let mock = common::MockPgServer::start().await.expect("start mock pg");
    let (proxy_addr, bus, shutdown_tx, proxy_handle) = start_proxy(
        mock.addr().to_string(),
        DiagnosticConfig {
            slow_ms: 40,
            n_plus_one_threshold: 5,
            n_plus_one_window_ms: 2000,
            redact: false,
            ..DiagnosticConfig::default()
        },
    )
    .await;
    let mut rx = bus.subscribe();

    let conn_str = format!(
        "host=127.0.0.1 port={} user=devuser dbname=orders_db application_name=e2e-suite",
        proxy_addr.port()
    );
    let (mut client, connection) = tokio_postgres::connect(&conn_str, NoTls)
        .await
        .expect("tokio-postgres connect via pg-tap");
    let conn_task = tokio::spawn(async move {
        let _ = connection.await;
    });

    // 1. Simple Query
    let simple_msgs = client
        .simple_query("SELECT id, name FROM users WHERE id = 1")
        .await
        .expect("simple query");
    assert!(!simple_msgs.is_empty());

    // 2. Extended Query (Prepared Statement + $1/$2 bind parameter reconstruction)
    let stmt = client
        .prepare("SELECT id, name FROM users WHERE id = $1 AND name = $2")
        .await
        .expect("prepare");
    let row = client
        .query_one(&stmt, &[&42i32, &"alice"])
        .await
        .expect("extended query");
    assert_eq!(row.get::<_, i32>(0), 42);
    assert_eq!(row.get::<_, String>(1), "alice");

    // 3. Slow Query detection
    let _ = client
        .simple_query("SELECT id, name FROM SLOW_QUERY WHERE id = 7")
        .await
        .expect("slow query");

    // 4. Error SQL capture
    let err = client
        .simple_query("SELECT * FROM FAIL_SQL")
        .await
        .expect_err("expected mock sql error");
    assert_eq!(err.code().map(|c| c.code()), Some("42P01"));

    // 5. Transaction tracking + N+1 automatic detection inside transaction
    {
        let tx = client.transaction().await.expect("begin tx");
        let item_stmt = tx
            .prepare("SELECT id, name FROM order_items WHERE order_id = $1")
            .await
            .expect("prepare item stmt");
        for order_id in 1..=6i32 {
            let _ = tx
                .query_one(&item_stmt, &[&order_id])
                .await
                .expect("item query");
        }
        tx.commit().await.expect("commit tx");
    }

    // 6. Rolled-back transaction with error
    {
        let tx = client.transaction().await.expect("begin failed tx");
        let _ = tx.simple_query("SELECT * FROM FAIL_SQL").await;
        tx.rollback().await.expect("rollback tx");
    }

    drop(client);
    let _ = conn_task.await;

    let events = drain_events(&mut rx, 120).await;

    // Verify ConnectionReady metadata
    assert!(events.iter().any(|e| matches!(
        e,
        TapEvent::ConnectionReady {
            user: Some(u),
            database: Some(d),
            application_name: Some(a),
            ..
        } if u == "devuser" && d == "orders_db" && a == "e2e-suite"
    )));

    // Verify Extended Query parameter reconstruction ($1 = 42, $2 = 'alice')
    assert!(events.iter().any(|e| matches!(
        e,
        TapEvent::QueryCompleted(q)
            if q.protocol == QueryProtocol::Extended
                && q.rendered_sql == "SELECT id, name FROM users WHERE id = 42 AND name = 'alice'"
                && q.fingerprint == "SELECT id, name FROM users WHERE id = ? AND name = ?"
                && q.rows == 1
    )));

    // Verify SlowQueryAlert emitted
    assert!(events.iter().any(|e| matches!(
        e,
        TapEvent::SlowQueryAlert(a) if a.rendered_sql.contains("SLOW_QUERY") && a.duration_ms >= 40.0
    )));

    // Verify Error SQL captured with SQLSTATE 42P01
    assert!(events.iter().any(|e| matches!(
        e,
        TapEvent::QueryCompleted(q)
            if q.error.as_ref().map(|er| er.code.as_str()) == Some("42P01")
    )));

    // Verify N+1 alert triggered for order_items query
    assert!(events.iter().any(|e| matches!(
        e,
        TapEvent::NPlusOneAlert(a)
            if a.fingerprint == "SELECT id, name FROM order_items WHERE order_id = ?"
                && a.count >= 5
                && a.in_transaction
    )));

    // Verify committed & rolled-back transactions captured
    assert!(events.iter().any(|e| matches!(
        e,
        TapEvent::TransactionCompleted(tx) if tx.committed && tx.query_count >= 6
    )));
    assert!(events.iter().any(|e| matches!(
        e,
        TapEvent::TransactionCompleted(tx) if !tx.committed && tx.had_error
    )));

    // Verify ConnectionClosed cleanup emitted
    assert!(events
        .iter()
        .any(|e| matches!(e, TapEvent::ConnectionClosed { .. })));

    let _ = shutdown_tx.send(true);
    let _ = proxy_handle.await;
}

#[tokio::test]
async fn e2e_concurrent_connections_and_redaction() {
    let mock = common::MockPgServer::start().await.expect("start mock pg");
    let (proxy_addr, bus, shutdown_tx, proxy_handle) = start_proxy(
        mock.addr().to_string(),
        DiagnosticConfig {
            slow_ms: 1000,
            n_plus_one_threshold: 10,
            n_plus_one_window_ms: 2000,
            redact: true,
            ..DiagnosticConfig::default()
        },
    )
    .await;
    let mut rx = bus.subscribe();

    let mut handles = Vec::new();
    for worker in 0..4 {
        let port = proxy_addr.port();
        handles.push(tokio::spawn(async move {
            let cs = format!("host=127.0.0.1 port={port} user=worker{worker} dbname=testdb");
            let (client, connection) = tokio_postgres::connect(&cs, NoTls).await.unwrap();
            let ct = tokio::spawn(async move {
                let _ = connection.await;
            });
            let stmt = client
                .prepare("SELECT id, name FROM secrets WHERE id = $1 AND token = $2")
                .await
                .unwrap();
            let _ = client
                .query_one(&stmt, &[&worker, &"super-secret-token"])
                .await
                .unwrap();
            drop(client);
            let _ = ct.await;
        }));
    }

    for h in handles {
        h.await.unwrap();
    }

    let events = drain_events(&mut rx, 150).await;

    let closed_count = events
        .iter()
        .filter(|e| matches!(e, TapEvent::ConnectionClosed { .. }))
        .count();
    assert_eq!(closed_count, 4);

    let secret_queries: Vec<_> = events
        .iter()
        .filter_map(|e| match e {
            TapEvent::QueryCompleted(q) if q.raw_sql.contains("secrets") => Some(q),
            _ => None,
        })
        .collect();
    assert_eq!(secret_queries.len(), 4);
    for q in secret_queries {
        assert!(!q.rendered_sql.contains("super-secret-token"));
        assert!(q.rendered_sql.contains("<REDACTED>"));
    }

    let _ = shutdown_tx.send(true);
    let _ = proxy_handle.await;
}
