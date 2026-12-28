use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use chrono::Utc;
use serde::{Deserialize, Serialize};

use crate::event::{NPlusOneAlert, QueryRecord, SlowQueryAlert};

/// Thresholds controlling real-time SQL diagnostics.
#[derive(Debug, Clone)]
pub struct DiagnosticConfig {
    /// Queries slower than or equal to this threshold (ms) trigger a `SlowQueryAlert`.
    pub slow_ms: u64,
    /// Minimum repeated executions of the same fingerprint on one connection to trigger N+1.
    pub n_plus_one_threshold: usize,
    /// Sliding window (ms) for N+1 detection on non-transactional bursts.
    pub n_plus_one_window_ms: u64,
    /// Active watchdog threshold (ms) for open idle transactions (`0` disables).
    pub idle_in_tx_ms: u64,
    /// Row-count threshold for flagging large unpaginated result sets (`0` disables).
    pub large_result_rows: u64,
    /// Whether to redact sensitive literal/bound parameter values.
    pub redact: bool,
}

impl Default for DiagnosticConfig {
    fn default() -> Self {
        Self {
            slow_ms: 100,
            n_plus_one_threshold: 5,
            n_plus_one_window_ms: 2_000,
            idle_in_tx_ms: 5_000,
            large_result_rows: 1_000,
            redact: false,
        }
    }
}

/// Evaluate lightweight SQL anti-pattern & result-size hints for a completed query.
pub fn evaluate_query_hints(fingerprint: &str, rows: u64, large_result_rows: u64) -> Vec<String> {
    let mut hints = Vec::new();
    let upper = fingerprint.trim().to_ascii_uppercase();

    if upper.starts_with("SELECT *")
        || upper.starts_with("SELECT DISTINCT *")
        || upper.contains("SELECT *,")
    {
        hints.push("SELECT_STAR".into());
    }

    if (upper.starts_with("UPDATE ") || upper.starts_with("DELETE ")) && !upper.contains(" WHERE ")
    {
        hints.push("UNBOUNDED_DML".into());
    }

    if large_result_rows > 0 && rows >= large_result_rows {
        hints.push(format!("LARGE_RESULT_SET({rows} rows)"));
    }

    hints
}

/// Summary statistics for a single normalized SQL fingerprint.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FingerprintSummary {
    pub fingerprint: String,
    pub sample_sql: String,
    pub count: u64,
    pub error_count: u64,
    pub slow_count: u64,
    pub total_duration_ms: f64,
    pub avg_duration_ms: f64,
    pub min_duration_ms: f64,
    pub max_duration_ms: f64,
    pub p50_ms: f64,
    pub p95_ms: f64,
    pub p99_ms: f64,
    pub total_rows: u64,
}

#[derive(Debug, Default)]
struct FingerprintAccumulator {
    sample_sql: String,
    count: u64,
    error_count: u64,
    slow_count: u64,
    total_duration_ms: f64,
    min_duration_ms: f64,
    max_duration_ms: f64,
    total_rows: u64,
    durations: Vec<f64>,
}

impl FingerprintAccumulator {
    const MAX_SAMPLES: usize = 4096;

    fn record(&mut self, rec: &QueryRecord) {
        if self.count == 0 {
            self.sample_sql = rec.rendered_sql.clone();
            self.min_duration_ms = rec.duration_ms;
            self.max_duration_ms = rec.duration_ms;
        } else {
            if rec.duration_ms < self.min_duration_ms {
                self.min_duration_ms = rec.duration_ms;
            }
            if rec.duration_ms > self.max_duration_ms {
                self.max_duration_ms = rec.duration_ms;
                self.sample_sql = rec.rendered_sql.clone();
            }
        }
        self.count += 1;
        if rec.error.is_some() {
            self.error_count += 1;
        }
        if rec.is_slow {
            self.slow_count += 1;
        }
        self.total_duration_ms += rec.duration_ms;
        self.total_rows += rec.rows;

        if self.durations.len() < Self::MAX_SAMPLES {
            self.durations.push(rec.duration_ms);
        } else {
            let idx = (self.count as usize) % Self::MAX_SAMPLES;
            self.durations[idx] = rec.duration_ms;
        }
    }

    fn summarize(&self, fingerprint: &str) -> FingerprintSummary {
        let mut sorted = self.durations.clone();
        sorted.sort_by(|a, b| a.total_cmp(b));
        let avg = if self.count > 0 {
            self.total_duration_ms / (self.count as f64)
        } else {
            0.0
        };
        FingerprintSummary {
            fingerprint: fingerprint.to_owned(),
            sample_sql: self.sample_sql.clone(),
            count: self.count,
            error_count: self.error_count,
            slow_count: self.slow_count,
            total_duration_ms: self.total_duration_ms,
            avg_duration_ms: avg,
            min_duration_ms: self.min_duration_ms,
            max_duration_ms: self.max_duration_ms,
            p50_ms: percentile(&sorted, 0.50),
            p95_ms: percentile(&sorted, 0.95),
            p99_ms: percentile(&sorted, 0.99),
            total_rows: self.total_rows,
        }
    }
}

/// Computes percentile `p` in `[0.0, 1.0]` on an already-sorted slice of values.
pub fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let clamped = p.clamp(0.0, 1.0);
    let idx = ((sorted.len() - 1) as f64 * clamped).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

/// Aggregates query metrics across fingerprints for real-time TUI and offline analysis.
#[derive(Debug, Default)]
pub struct FingerprintStats {
    entries: HashMap<String, FingerprintAccumulator>,
    all_durations: Vec<f64>,
    total_queries: u64,
    total_errors: u64,
    total_slow: u64,
}

impl FingerprintStats {
    const MAX_GLOBAL_SAMPLES: usize = 8192;

    pub fn record(&mut self, rec: &QueryRecord) {
        self.total_queries += 1;
        if rec.error.is_some() {
            self.total_errors += 1;
        }
        if rec.is_slow {
            self.total_slow += 1;
        }
        if self.all_durations.len() < Self::MAX_GLOBAL_SAMPLES {
            self.all_durations.push(rec.duration_ms);
        } else {
            let idx = (self.total_queries as usize) % Self::MAX_GLOBAL_SAMPLES;
            self.all_durations[idx] = rec.duration_ms;
        }

        self.entries
            .entry(rec.fingerprint.clone())
            .or_default()
            .record(rec);
    }

    pub fn summaries(&self) -> Vec<FingerprintSummary> {
        self.entries
            .iter()
            .map(|(fp, acc)| acc.summarize(fp))
            .collect()
    }

    pub fn global_percentiles(&self) -> (f64, f64, f64) {
        let mut sorted = self.all_durations.clone();
        sorted.sort_by(|a, b| a.total_cmp(b));
        (
            percentile(&sorted, 0.50),
            percentile(&sorted, 0.95),
            percentile(&sorted, 0.99),
        )
    }

    pub fn total_queries(&self) -> u64 {
        self.total_queries
    }

    pub fn total_errors(&self) -> u64 {
        self.total_errors
    }

    pub fn total_slow(&self) -> u64 {
        self.total_slow
    }

    pub fn clear(&mut self) {
        self.entries.clear();
        self.all_durations.clear();
        self.total_queries = 0;
        self.total_errors = 0;
        self.total_slow = 0;
    }
}

#[derive(Debug)]
struct WindowHit {
    at: Instant,
    duration_ms: f64,
    tx_id: Option<u64>,
}

/// Per-connection sliding-window and transaction-scoped N+1 query detector.
#[derive(Debug)]
pub struct NPlusOneDetector {
    threshold: usize,
    window: Duration,
    hits: HashMap<String, VecDeque<WindowHit>>,
    last_alerted_count: HashMap<String, (Option<u64>, Instant, usize)>,
}

impl NPlusOneDetector {
    pub fn new(threshold: usize, window_ms: u64) -> Self {
        Self {
            threshold: threshold.max(2),
            window: Duration::from_millis(window_ms.max(100)),
            hits: HashMap::new(),
            last_alerted_count: HashMap::new(),
        }
    }

    /// Observe a completed query and emit an `NPlusOneAlert` when a burst is detected.
    pub fn observe(&mut self, rec: &QueryRecord, now: Instant) -> Option<NPlusOneAlert> {
        // Ignore trivial transaction control statements (`BEGIN`, `COMMIT`, `ROLLBACK`, `SAVEPOINT`, `SET`).
        if is_control_statement(&rec.fingerprint) {
            return None;
        }

        let queue = self.hits.entry(rec.fingerprint.clone()).or_default();
        queue.push_back(WindowHit {
            at: now,
            duration_ms: rec.duration_ms,
            tx_id: rec.tx_id,
        });

        // Evict entries outside both the current transaction and the sliding time window.
        while let Some(front) = queue.front() {
            let same_tx = rec.tx_id.is_some() && front.tx_id == rec.tx_id;
            let within_window = now.saturating_duration_since(front.at) <= self.window;
            if same_tx || within_window {
                break;
            }
            queue.pop_front();
        }

        let count = queue.len();
        if count < self.threshold {
            return None;
        }

        // Debounce: alert immediately on reaching `threshold`, then only again if
        // the window expired, a new transaction started, or count doubled.
        if let Some(&(prev_tx, prev_at, prev_count)) = self.last_alerted_count.get(&rec.fingerprint)
        {
            let same_scope =
                prev_tx == rec.tx_id && now.saturating_duration_since(prev_at) <= self.window;
            if same_scope && count < prev_count.saturating_mul(2) {
                return None;
            }
        }

        let total_duration_ms: f64 = queue.iter().map(|h| h.duration_ms).sum();
        self.last_alerted_count
            .insert(rec.fingerprint.clone(), (rec.tx_id, now, count));

        Some(NPlusOneAlert {
            conn_id: rec.conn_id,
            timestamp: Utc::now(),
            fingerprint: rec.fingerprint.clone(),
            sample_sql: rec.rendered_sql.clone(),
            count,
            total_duration_ms,
            window_ms: self.window.as_millis() as u64,
            in_transaction: rec.in_transaction,
            tx_id: rec.tx_id,
        })
    }
}

/// Evaluate whether a `QueryRecord` triggers a slow query alert.
pub fn check_slow_query(rec: &QueryRecord, slow_ms: u64) -> Option<SlowQueryAlert> {
    if slow_ms > 0 && rec.duration_ms >= slow_ms as f64 {
        Some(SlowQueryAlert {
            conn_id: rec.conn_id,
            seq: rec.seq,
            timestamp: rec.timestamp,
            duration_ms: rec.duration_ms,
            threshold_ms: slow_ms,
            fingerprint: rec.fingerprint.clone(),
            rendered_sql: rec.rendered_sql.clone(),
        })
    } else {
        None
    }
}

fn is_control_statement(fp: &str) -> bool {
    let first = fp.split_whitespace().next().unwrap_or("");
    first.eq_ignore_ascii_case("BEGIN")
        || first.eq_ignore_ascii_case("START")
        || first.eq_ignore_ascii_case("COMMIT")
        || first.eq_ignore_ascii_case("END")
        || first.eq_ignore_ascii_case("ROLLBACK")
        || first.eq_ignore_ascii_case("SAVEPOINT")
        || first.eq_ignore_ascii_case("RELEASE")
        || first.eq_ignore_ascii_case("DEALLOCATE")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::QueryProtocol;

    fn sample_query(fp: &str, duration_ms: f64, tx_id: Option<u64>) -> QueryRecord {
        QueryRecord {
            conn_id: 1,
            seq: 1,
            timestamp: Utc::now(),
            user: Some("app".into()),
            database: Some("db".into()),
            application_name: None,
            protocol: QueryProtocol::Extended,
            statement_name: None,
            raw_sql: fp.into(),
            rendered_sql: fp.into(),
            fingerprint: fp.into(),
            params: vec![],
            duration_ms,
            rows: 1,
            result_bytes: 32,
            command_tag: Some("SELECT 1".into()),
            error: None,
            in_transaction: tx_id.is_some(),
            tx_id,
            is_slow: duration_ms >= 100.0,
            injected_fault: None,
            hints: vec![],
        }
    }

    #[test]
    fn evaluates_sql_anti_pattern_hints() {
        let h1 = evaluate_query_hints("SELECT * FROM users WHERE id = ?", 1, 1000);
        assert!(h1.contains(&"SELECT_STAR".to_owned()));

        let h2 = evaluate_query_hints("DELETE FROM sessions", 5000, 1000);
        assert!(h2.contains(&"UNBOUNDED_DML".to_owned()));
        assert!(h2.iter().any(|h| h.starts_with("LARGE_RESULT_SET")));

        let h3 = evaluate_query_hints("UPDATE users SET active = ? WHERE id = ?", 1, 1000);
        assert!(h3.is_empty());
    }

    #[test]
    fn n_plus_one_detector_fires_at_threshold_and_debounces() {
        let mut det = NPlusOneDetector::new(5, 2000);
        let base = Instant::now();
        let mut alerts = Vec::new();
        for i in 0..10 {
            let q = sample_query("SELECT * FROM items WHERE order_id = ?", 3.0, Some(1));
            if let Some(a) = det.observe(&q, base + Duration::from_millis(i * 10)) {
                alerts.push(a);
            }
        }
        assert_eq!(alerts.len(), 2);
        assert_eq!(alerts[0].count, 5);
        assert_eq!(alerts[1].count, 10);
    }

    #[test]
    fn fingerprint_stats_computes_percentiles() {
        let mut stats = FingerprintStats::default();
        for ms in [10.0, 20.0, 30.0, 40.0, 150.0] {
            stats.record(&sample_query("SELECT ?", ms, None));
        }
        let summaries = stats.summaries();
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].count, 5);
        assert_eq!(summaries[0].slow_count, 1);
        assert_eq!(summaries[0].p50_ms, 30.0);
        assert_eq!(summaries[0].p99_ms, 150.0);
    }
}
