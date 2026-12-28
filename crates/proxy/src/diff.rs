use std::collections::{HashMap, HashSet};
use std::io;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::analyzer::{analyze_jsonl_file, AnalysisReport, SortBy};

/// Per-fingerprint latency and call-count delta between baseline and candidate recordings.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FingerprintDiff {
    pub fingerprint: String,
    pub baseline_count: u64,
    pub candidate_count: u64,
    pub baseline_p99_ms: f64,
    pub candidate_p99_ms: f64,
    pub p99_delta_ms: f64,
    pub p99_delta_pct: Option<f64>,
    pub regressed: bool,
}

/// Complete regression comparison report between two JSONL traffic captures.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiffReport {
    pub baseline_queries: u64,
    pub candidate_queries: u64,
    pub baseline_errors: u64,
    pub candidate_errors: u64,
    pub baseline_p50_ms: f64,
    pub candidate_p50_ms: f64,
    pub baseline_p95_ms: f64,
    pub candidate_p95_ms: f64,
    pub baseline_p99_ms: f64,
    pub candidate_p99_ms: f64,
    pub global_p99_delta_pct: Option<f64>,
    pub baseline_n_plus_one: usize,
    pub candidate_n_plus_one: usize,
    pub new_n_plus_one_fingerprints: Vec<String>,
    pub regressions: Vec<FingerprintDiff>,
    pub improvements: Vec<FingerprintDiff>,
    pub has_regression: bool,
}

/// Compare two JSONL recordings (`baseline` vs `candidate`) for latency and N+1 regressions.
pub fn diff_jsonl_files(
    baseline_path: impl AsRef<Path>,
    candidate_path: impl AsRef<Path>,
    regression_pct: f64,
    min_delta_ms: f64,
) -> io::Result<DiffReport> {
    let baseline = analyze_jsonl_file(baseline_path, usize::MAX / 2, SortBy::Total)?;
    let candidate = analyze_jsonl_file(candidate_path, usize::MAX / 2, SortBy::Total)?;
    Ok(diff_reports(
        &baseline,
        &candidate,
        regression_pct,
        min_delta_ms,
    ))
}

pub fn diff_reports(
    baseline: &AnalysisReport,
    candidate: &AnalysisReport,
    regression_pct: f64,
    min_delta_ms: f64,
) -> DiffReport {
    let base_map: HashMap<&str, _> = baseline
        .top_fingerprints
        .iter()
        .map(|f| (f.fingerprint.as_str(), f))
        .collect();
    let cand_map: HashMap<&str, _> = candidate
        .top_fingerprints
        .iter()
        .map(|f| (f.fingerprint.as_str(), f))
        .collect();

    let mut regressions = Vec::new();
    let mut improvements = Vec::new();

    for (fp, cand) in &cand_map {
        if let Some(base) = base_map.get(fp) {
            let delta_ms = cand.p99_ms - base.p99_ms;
            let delta_pct = if base.p99_ms > 0.0 {
                Some((delta_ms / base.p99_ms) * 100.0)
            } else {
                None
            };
            let is_regressed = delta_ms >= min_delta_ms
                && delta_pct
                    .map(|p| p >= regression_pct)
                    .unwrap_or(delta_ms >= min_delta_ms);

            let entry = FingerprintDiff {
                fingerprint: (*fp).to_owned(),
                baseline_count: base.count,
                candidate_count: cand.count,
                baseline_p99_ms: base.p99_ms,
                candidate_p99_ms: cand.p99_ms,
                p99_delta_ms: delta_ms,
                p99_delta_pct: delta_pct,
                regressed: is_regressed,
            };

            if is_regressed {
                regressions.push(entry);
            } else if delta_ms <= -min_delta_ms
                && delta_pct.map(|p| p <= -regression_pct).unwrap_or(false)
            {
                improvements.push(entry);
            }
        }
    }

    regressions.sort_by(|a, b| b.p99_delta_ms.total_cmp(&a.p99_delta_ms));
    improvements.sort_by(|a, b| a.p99_delta_ms.total_cmp(&b.p99_delta_ms));

    let base_n1: HashSet<&str> = baseline
        .n_plus_one_alerts
        .iter()
        .map(|a| a.fingerprint.as_str())
        .collect();
    let mut new_n1: Vec<String> = candidate
        .n_plus_one_alerts
        .iter()
        .map(|a| a.fingerprint.as_str())
        .filter(|fp| !base_n1.contains(fp))
        .collect::<HashSet<_>>()
        .into_iter()
        .map(str::to_owned)
        .collect();
    new_n1.sort();

    let global_p99_delta_pct = if baseline.global_p99_ms > 0.0 {
        Some(((candidate.global_p99_ms - baseline.global_p99_ms) / baseline.global_p99_ms) * 100.0)
    } else {
        None
    };

    let global_regressed = (candidate.global_p99_ms - baseline.global_p99_ms) >= min_delta_ms
        && global_p99_delta_pct
            .map(|p| p >= regression_pct)
            .unwrap_or(false);

    let has_regression = global_regressed || !regressions.is_empty() || !new_n1.is_empty();

    DiffReport {
        baseline_queries: baseline.total_queries,
        candidate_queries: candidate.total_queries,
        baseline_errors: baseline.total_errors,
        candidate_errors: candidate.total_errors,
        baseline_p50_ms: baseline.global_p50_ms,
        candidate_p50_ms: candidate.global_p50_ms,
        baseline_p95_ms: baseline.global_p95_ms,
        candidate_p95_ms: candidate.global_p95_ms,
        baseline_p99_ms: baseline.global_p99_ms,
        candidate_p99_ms: candidate.global_p99_ms,
        global_p99_delta_pct,
        baseline_n_plus_one: baseline.total_n_plus_one_alerts,
        candidate_n_plus_one: candidate.total_n_plus_one_alerts,
        new_n_plus_one_fingerprints: new_n1,
        regressions,
        improvements,
        has_regression,
    }
}

/// Format a `DiffReport` for human-readable terminal/CI display.
pub fn format_diff_text(report: &DiffReport) -> String {
    let mut out = String::new();
    out.push_str("=== pg-tap Performance Regression Diff ===\n");
    out.push_str(&format!(
        "Queries: {} -> {} | Errors: {} -> {} | N+1 Alerts: {} -> {}\n",
        report.baseline_queries,
        report.candidate_queries,
        report.baseline_errors,
        report.candidate_errors,
        report.baseline_n_plus_one,
        report.candidate_n_plus_one
    ));
    let pct_str = report
        .global_p99_delta_pct
        .map(|p| format!(" ({p:+.1}%)"))
        .unwrap_or_default();
    out.push_str(&format!(
        "Global P50: {:.2}ms -> {:.2}ms | P95: {:.2}ms -> {:.2}ms | P99: {:.2}ms -> {:.2}ms{pct_str}\n",
        report.baseline_p50_ms,
        report.candidate_p50_ms,
        report.baseline_p95_ms,
        report.candidate_p95_ms,
        report.baseline_p99_ms,
        report.candidate_p99_ms
    ));

    out.push_str("\n--- New N+1 Patterns ---\n");
    if report.new_n_plus_one_fingerprints.is_empty() {
        out.push_str("  (none)\n");
    } else {
        for fp in &report.new_n_plus_one_fingerprints {
            out.push_str(&format!("  ! NEW N+1: {fp}\n"));
        }
    }

    out.push_str("\n--- Regressed SQL Fingerprints (P99) ---\n");
    if report.regressions.is_empty() {
        out.push_str("  (none)\n");
    } else {
        for r in &report.regressions {
            let pct = r
                .p99_delta_pct
                .map(|p| format!("{p:+.1}%"))
                .unwrap_or_else(|| "n/a".into());
            out.push_str(&format!(
                "  ! {:.2}ms -> {:.2}ms ({:+.2}ms / {pct}) [count {} -> {}] | {}\n",
                r.baseline_p99_ms,
                r.candidate_p99_ms,
                r.p99_delta_ms,
                r.baseline_count,
                r.candidate_count,
                r.fingerprint
            ));
        }
    }

    if !report.improvements.is_empty() {
        out.push_str("\n--- Improved SQL Fingerprints (P99) ---\n");
        for imp in &report.improvements {
            let pct = imp
                .p99_delta_pct
                .map(|p| format!("{p:+.1}%"))
                .unwrap_or_else(|| "n/a".into());
            out.push_str(&format!(
                "  + {:.2}ms -> {:.2}ms ({:+.2}ms / {pct}) | {}\n",
                imp.baseline_p99_ms, imp.candidate_p99_ms, imp.p99_delta_ms, imp.fingerprint
            ));
        }
    }

    out.push_str(&format!(
        "\nVerdict: {}\n",
        if report.has_regression {
            "REGRESSION DETECTED"
        } else {
            "PASS (no regressions)"
        }
    ));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diagnostics::FingerprintSummary;
    use crate::event::NPlusOneAlert;
    use chrono::Utc;

    fn report_with(p99: f64, with_n1: bool) -> AnalysisReport {
        AnalysisReport {
            total_events: 10,
            parse_errors: 0,
            total_queries: 10,
            total_errors: 0,
            total_slow_queries: 0,
            total_n_plus_one_alerts: usize::from(with_n1),
            total_transactions: 1,
            global_p50_ms: p99 * 0.5,
            global_p95_ms: p99 * 0.9,
            global_p99_ms: p99,
            top_fingerprints: vec![FingerprintSummary {
                fingerprint: "SELECT * FROM orders WHERE id = ?".into(),
                sample_sql: "SELECT * FROM orders WHERE id = 1".into(),
                count: 10,
                error_count: 0,
                slow_count: 0,
                total_duration_ms: p99 * 10.0,
                avg_duration_ms: p99,
                min_duration_ms: p99 * 0.5,
                max_duration_ms: p99,
                p50_ms: p99 * 0.5,
                p95_ms: p99 * 0.9,
                p99_ms: p99,
                total_rows: 10,
            }],
            n_plus_one_alerts: if with_n1 {
                vec![NPlusOneAlert {
                    conn_id: 1,
                    timestamp: Utc::now(),
                    fingerprint: "SELECT * FROM items WHERE order_id = ?".into(),
                    sample_sql: "SELECT * FROM items WHERE order_id = 1".into(),
                    count: 6,
                    total_duration_ms: 30.0,
                    window_ms: 2000,
                    in_transaction: true,
                    tx_id: Some(1),
                }]
            } else {
                vec![]
            },
            error_summaries: vec![],
            slowest_transactions: vec![],
        }
    }

    #[test]
    fn detects_latency_and_n_plus_one_regressions() {
        let base = report_with(20.0, false);
        let cand = report_with(60.0, true);
        let diff = diff_reports(&base, &cand, 20.0, 5.0);
        assert!(diff.has_regression);
        assert_eq!(diff.regressions.len(), 1);
        assert_eq!(diff.new_n_plus_one_fingerprints.len(), 1);

        let same = diff_reports(&base, &base, 20.0, 5.0);
        assert!(!same.has_regression);
    }
}
