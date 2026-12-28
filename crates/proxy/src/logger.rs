use tokio::sync::broadcast;

use crate::event::TapEvent;

/// Subscribe to `EventBus` and print structured real-time SQL & diagnostic output to stdout.
pub async fn run_console_logger(mut rx: broadcast::Receiver<TapEvent>) {
    loop {
        match rx.recv().await {
            Ok(event) => print_event(&event),
            Err(broadcast::error::RecvError::Lagged(n)) => {
                eprintln!("[pg-tap] warning: console logger lagged by {n} events");
            }
            Err(broadcast::error::RecvError::Closed) => break,
        }
    }
}

fn print_event(event: &TapEvent) {
    match event {
        TapEvent::ConnectionReady {
            conn_id,
            user,
            database,
            application_name,
            ..
        } => {
            println!(
                "[conn#{conn_id}] CONNECTED user={} db={} app={}",
                user.as_deref().unwrap_or("-"),
                database.as_deref().unwrap_or("-"),
                application_name.as_deref().unwrap_or("-"),
            );
        }
        TapEvent::ConnectionClosed {
            conn_id,
            duration_ms,
            query_count,
            ..
        } => {
            println!("[conn#{conn_id}] CLOSED queries={query_count} lifetime={duration_ms:.1}ms");
        }
        TapEvent::QueryCompleted(q) => {
            let tx_tag = if q.in_transaction { " TX" } else { "" };
            let slow_tag = if q.is_slow { " [SLOW]" } else { "" };
            let status = if let Some(err) = &q.error {
                format!("ERR[{}]: {}", err.code, err.message)
            } else {
                format!("OK rows={} bytes={}", q.rows, q.result_bytes)
            };
            let hints_tag = if q.hints.is_empty() {
                String::new()
            } else {
                format!(" [HINTS: {}]", q.hints.join(", "))
            };
            println!(
                "[conn#{} #{}{tx_tag}]{slow_tag}{hints_tag} {:>7.2}ms | {status} | {}",
                q.conn_id, q.seq, q.duration_ms, q.rendered_sql
            );
        }
        TapEvent::SlowQueryAlert(a) => {
            println!(
                "  ! SLOW QUERY [conn#{} #{}] {:.2}ms >= {}ms | {}",
                a.conn_id, a.seq, a.duration_ms, a.threshold_ms, a.fingerprint
            );
        }
        TapEvent::NPlusOneAlert(a) => {
            println!(
                "  ! N+1 DETECTED [conn#{}] x{} in {}ms (total {:.2}ms){} | {}",
                a.conn_id,
                a.count,
                a.window_ms,
                a.total_duration_ms,
                if a.in_transaction { " [TX]" } else { "" },
                a.fingerprint
            );
        }
        TapEvent::TransactionCompleted(tx) => {
            let outcome = if tx.committed { "COMMIT" } else { "ROLLBACK" };
            println!(
                "[conn#{}] TX#{} {outcome} queries={} duration={:.2}ms max_idle={:.2}ms{}",
                tx.conn_id,
                tx.tx_id,
                tx.query_count,
                tx.duration_ms,
                tx.idle_in_tx_ms,
                if tx.had_error { " [HAD_ERROR]" } else { "" }
            );
        }
        TapEvent::IdleInTransactionAlert {
            conn_id,
            tx_id,
            idle_ms,
            query_count,
            ..
        } => {
            println!(
                "  ! IDLE IN TRANSACTION [conn#{conn_id} TX#{tx_id}] idle={idle_ms:.0}ms queries={query_count}"
            );
        }
        TapEvent::Notice {
            conn_id, summary, ..
        } => {
            println!("[conn#{conn_id}] NOTICE: {summary}");
        }
        TapEvent::Notification {
            conn_id,
            pid,
            channel,
            payload,
            ..
        } => {
            println!("[conn#{conn_id}] NOTIFY[{channel}] (pid={pid}): {payload}");
        }
        TapEvent::CancelRequested {
            conn_id,
            target_pid,
            ..
        } => {
            println!("[conn#{conn_id}] CANCEL_REQUEST target_pid={target_pid}");
        }
        TapEvent::ProtocolWarning {
            conn_id,
            direction,
            message,
            ..
        } => {
            eprintln!("[conn#{conn_id}] WARN ({direction}): {message}");
        }
        TapEvent::ConnectionOpened { .. } | TapEvent::TransactionStateChanged { .. } => {}
    }
}
