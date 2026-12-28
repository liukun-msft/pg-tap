use std::collections::HashMap;
use std::fs::File;
use std::io::{self, BufRead, BufReader};
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::diagnostics::{FingerprintStats, FingerprintSummary};
use crate::event::{NPlusOneAlert, TapEvent, TransactionRecord};

/// Sort key for Top SQL fingerprints in offline analysis.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SortBy {
    #[default]
    Total,
    P99,
    Count,
    Max,
}

/// Aggregated error summary entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ErrorSummary {
    pub code: String,
    pub message: String,
    pub count: u64,
    pub sample_fingerprint: String,
}

/// Full offline diagnostic report generated from a JSONL recording.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalysisReport {
    pub total_events: u64,
    pub parse_errors: u64,
    pub total_queries: u64,
    pub total_errors: u64,
    pub total_slow_queries: u64,
    pub total_n_plus_one_alerts: usize,
    pub total_transactions: usize,
    pub global_p50_ms: f64,
    pub global_p95_ms: f64,
    pub global_p99_ms: f64,
    pub top_fingerprints: Vec<FingerprintSummary>,
    pub n_plus_one_alerts: Vec<NPlusOneAlert>,
    pub error_summaries: Vec<ErrorSummary>,
    pub slowest_transactions: Vec<TransactionRecord>,
}

/// CI gate options for `pg-tap analyze`.
#[derive(Debug, Clone, Default)]
pub struct GateOptions {
    pub fail_on_n_plus_one: bool,
    pub max_p99_ms: Option<f64>,
    pub max_errors: Option<u64>,
}

/// Result of evaluating CI gates against an `AnalysisReport`.
#[derive(Debug, Clone, Default)]
pub struct GateEvaluation {
    pub failures: Vec<String>,
}

impl GateEvaluation {
    pub fn passed(&self) -> bool {
        self.failures.is_empty()
    }
}

/// Analyze a JSONL recording file and produce a structured `AnalysisReport`.
pub fn analyze_jsonl_file(
    path: impl AsRef<Path>,
    top_n: usize,
    sort_by: SortBy,
) -> io::Result<AnalysisReport> {
    let file = File::open(path)?;
    let reader = BufReader::new(file);
    analyze_reader(reader, top_n, sort_by)
}

pub fn analyze_reader<R: BufRead>(
    reader: R,
    top_n: usize,
    sort_by: SortBy,
) -> io::Result<AnalysisReport> {
    let mut stats = FingerprintStats::default();
    let mut n_plus_one_alerts = Vec::new();
    let mut transactions = Vec::new();
    let mut error_map: HashMap<(String, String), (u64, String)> = HashMap::new();
    let mut total_events = 0u64;
    let mut parse_errors = 0u64;

    for line_res in reader.lines() {
        let line = line_res?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        match serde_json::from_str::<TapEvent>(trimmed) {
            Ok(ev) => {
                total_events += 1;
                match ev {
                    TapEvent::QueryCompleted(q) => {
                        if let Some(err) = &q.error {
                            let key = (err.code.clone(), err.message.clone());
                            let entry = error_map
                                .entry(key)
                                .or_insert_with(|| (0, q.fingerprint.clone()));
                            entry.0 += 1;
                        }
                        stats.record(&q);
                    }
                    TapEvent::NPlusOneAlert(a) => {
                        n_plus_one_alerts.push(a);
                    }
                    TapEvent::TransactionCompleted(tx) => {
                        transactions.push(tx);
                    }
                    _ => {}
                }
            }
            Err(_) => {
                parse_errors += 1;
            }
        }
    }

    let mut top_fingerprints = stats.summaries();
    match sort_by {
        SortBy::Total => {
            top_fingerprints.sort_by(|a, b| b.total_duration_ms.total_cmp(&a.total_duration_ms))
        }
        SortBy::P99 => top_fingerprints.sort_by(|a, b| b.p99_ms.total_cmp(&a.p99_ms)),
        SortBy::Count => top_fingerprints.sort_by_key(|a| std::cmp::Reverse(a.count)),
        SortBy::Max => {
            top_fingerprints.sort_by(|a, b| b.max_duration_ms.total_cmp(&a.max_duration_ms))
        }
    }
    top_fingerprints.truncate(top_n.max(1));

    let mut error_summaries: Vec<ErrorSummary> = error_map
        .into_iter()
        .map(
            |((code, message), (count, sample_fingerprint))| ErrorSummary {
                code,
                message,
                count,
                sample_fingerprint,
            },
        )
        .collect();
    error_summaries.sort_by_key(|a| std::cmp::Reverse(a.count));

    let total_transactions = transactions.len();
    transactions.sort_by(|a, b| b.duration_ms.total_cmp(&a.duration_ms));
    transactions.truncate(top_n.max(1));

    let (p50, p95, p99) = stats.global_percentiles();

    Ok(AnalysisReport {
        total_events,
        parse_errors,
        total_queries: stats.total_queries(),
        total_errors: stats.total_errors(),
        total_slow_queries: stats.total_slow(),
        total_n_plus_one_alerts: n_plus_one_alerts.len(),
        total_transactions,
        global_p50_ms: p50,
        global_p95_ms: p95,
        global_p99_ms: p99,
        top_fingerprints,
        n_plus_one_alerts,
        error_summaries,
        slowest_transactions: transactions,
    })
}

/// Evaluate configured CI quality gates against an `AnalysisReport`.
pub fn evaluate_gates(report: &AnalysisReport, gates: &GateOptions) -> GateEvaluation {
    let mut failures = Vec::new();
    if gates.fail_on_n_plus_one && report.total_n_plus_one_alerts > 0 {
        failures.push(format!(
            "CI gate failed: detected {} N+1 alert(s) (--fail-on-n-plus-one)",
            report.total_n_plus_one_alerts
        ));
    }
    if let Some(limit) = gates.max_p99_ms {
        if report.global_p99_ms > limit {
            failures.push(format!(
                "CI gate failed: global P99 latency {:.2}ms exceeds --max-p99-ms {:.2}ms",
                report.global_p99_ms, limit
            ));
        }
    }
    if let Some(max_err) = gates.max_errors {
        if report.total_errors > max_err {
            failures.push(format!(
                "CI gate failed: {} error(s) exceed --max-errors {}",
                report.total_errors, max_err
            ));
        }
    }
    GateEvaluation { failures }
}

/// Format an `AnalysisReport` into a human-readable terminal table report.
pub fn format_report_text(report: &AnalysisReport) -> String {
    let mut out = String::new();
    out.push_str("=== pg-tap Offline Analysis Report ===\n");
    out.push_str(&format!(
        "Queries: {} | Errors: {} | Slow: {} | N+1 Alerts: {} | Transactions: {}\n",
        report.total_queries,
        report.total_errors,
        report.total_slow_queries,
        report.total_n_plus_one_alerts,
        report.total_transactions
    ));
    out.push_str(&format!(
        "Global Latency: P50={:.2}ms  P95={:.2}ms  P99={:.2}ms\n",
        report.global_p50_ms, report.global_p95_ms, report.global_p99_ms
    ));
    if report.parse_errors > 0 {
        out.push_str(&format!(
            "Warning: skipped {} malformed JSONL line(s)\n",
            report.parse_errors
        ));
    }

    out.push_str("\n--- Top SQL Fingerprints ---\n");
    if report.top_fingerprints.is_empty() {
        out.push_str("  (no queries recorded)\n");
    } else {
        out.push_str(&format!(
            "{:<6} {:>7} {:>9} {:>8} {:>8} {:>8}  {}\n",
            "COUNT", "ERR", "TOTAL_MS", "P50_MS", "P95_MS", "P99_MS", "FINGERPRINT"
        ));
        for fp in &report.top_fingerprints {
            out.push_str(&format!(
                "{:<6} {:>7} {:>9.2} {:>8.2} {:>8.2} {:>8.2}  {}\n",
                fp.count,
                fp.error_count,
                fp.total_duration_ms,
                fp.p50_ms,
                fp.p95_ms,
                fp.p99_ms,
                truncate_str(&fp.fingerprint, 72)
            ));
        }
    }

    out.push_str("\n--- N+1 Diagnostic Alerts ---\n");
    if report.n_plus_one_alerts.is_empty() {
        out.push_str("  (none detected)\n");
    } else {
        for a in &report.n_plus_one_alerts {
            out.push_str(&format!(
                "  [conn#{}] x{} in {}ms (total {:.2}ms){} | {}\n",
                a.conn_id,
                a.count,
                a.window_ms,
                a.total_duration_ms,
                if a.in_transaction { " [TX]" } else { "" },
                truncate_str(&a.fingerprint, 72)
            ));
        }
    }

    out.push_str("\n--- Error Summary ---\n");
    if report.error_summaries.is_empty() {
        out.push_str("  (no errors)\n");
    } else {
        for e in &report.error_summaries {
            out.push_str(&format!(
                "  x{} [{}] {} | {}\n",
                e.count,
                e.code,
                e.message,
                truncate_str(&e.sample_fingerprint, 60)
            ));
        }
    }

    out.push_str("\n--- Slowest Transactions ---\n");
    if report.slowest_transactions.is_empty() {
        out.push_str("  (no transactions)\n");
    } else {
        out.push_str(&format!(
            "{:<10} {:<10} {:>10} {:>8} {:>10}\n",
            "CONN/TX", "OUTCOME", "DUR_MS", "QUERIES", "IDLE_MS"
        ));
        for tx in &report.slowest_transactions {
            let outcome = if tx.committed { "COMMIT" } else { "ROLLBACK" };
            out.push_str(&format!(
                "{:<10} {:<10} {:>10.2} {:>8} {:>10.2}\n",
                format!("#{}/T{}", tx.conn_id, tx.tx_id),
                outcome,
                tx.duration_ms,
                tx.query_count,
                tx.idle_in_tx_ms
            ));
        }
    }

    out
}

fn truncate_str(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_owned()
    } else {
        let mut out: String = s.chars().take(max_chars.saturating_sub(3)).collect();
        out.push_str("...");
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{QueryError, QueryProtocol, QueryRecord};
    use chrono::Utc;
    use std::io::Cursor;

    #[test]
    fn analyzes_jsonl_and_evaluates_ci_gates() {
        let events = vec![
            TapEvent::QueryCompleted(Box::new(QueryRecord {
                conn_id: 1,
                seq: 1,
                timestamp: Utc::now(),
                user: Some("u".into()),
                database: Some("d".into()),
                application_name: None,
                protocol: QueryProtocol::Simple,
                statement_name: None,
                raw_sql: "SELECT 1".into(),
                rendered_sql: "SELECT 1".into(),
                fingerprint: "SELECT ?".into(),
                params: vec![],
                duration_ms: 120.0,
                rows: 1,
                result_bytes: 16,
                command_tag: Some("SELECT 1".into()),
                error: None,
                in_transaction: false,
                tx_id: None,
                is_slow: true,
                injected_fault: None,
                hints: vec![],
            })),
            TapEvent::QueryCompleted(Box::new(QueryRecord {
                conn_id: 1,
                seq: 2,
                timestamp: Utc::now(),
                user: Some("u".into()),
                database: Some("d".into()),
                application_name: None,
                protocol: QueryProtocol::Simple,
                statement_name: None,
                raw_sql: "SELECT * FROM missing".into(),
                rendered_sql: "SELECT * FROM missing".into(),
                fingerprint: "SELECT * FROM missing".into(),
                params: vec![],
                duration_ms: 5.0,
                rows: 0,
                result_bytes: 0,
                command_tag: None,
                error: Some(QueryError {
                    severity: "ERROR".into(),
                    code: "42P01".into(),
                    message: "missing".into(),
                    detail: None,
                }),
                in_transaction: false,
                tx_id: None,
                is_slow: false,
                injected_fault: None,
                hints: vec![],
            })),
            TapEvent::NPlusOneAlert(NPlusOneAlert {
                conn_id: 1,
                timestamp: Utc::now(),
                fingerprint: "SELECT * FROM items WHERE id = ?".into(),
                sample_sql: "SELECT * FROM items WHERE id = 1".into(),
                count: 6,
                total_duration_ms: 18.0,
                window_ms: 2000,
                in_transaction: true,
                tx_id: Some(1),
            }),
        ];

        let mut jsonl = String::new();
        for ev in &events {
            jsonl.push_str(&serde_json::to_string(ev).unwrap());
            jsonl.push('\n');
        }

        let report = analyze_reader(Cursor::new(jsonl), 10, SortBy::Total).unwrap();
        assert_eq!(report.total_queries, 2);
        assert_eq!(report.total_errors, 1);
        assert_eq!(report.total_n_plus_one_alerts, 1);
        assert_eq!(report.top_fingerprints.len(), 2);

        let eval = evaluate_gates(
            &report,
            &GateOptions {
                fail_on_n_plus_one: true,
                max_p99_ms: Some(100.0),
                max_errors: Some(0),
            },
        );
        assert!(!eval.passed());
        assert_eq!(eval.failures.len(), 3);
    }
}
