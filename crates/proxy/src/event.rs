use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;

/// Protocol mode used to execute a SQL statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum QueryProtocol {
    Simple,
    Extended,
}

/// Structured PostgreSQL error attached to a failed query.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueryError {
    pub severity: String,
    pub code: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Complete telemetry record for a single executed SQL query.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QueryRecord {
    pub conn_id: u64,
    pub seq: u64,
    pub timestamp: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub database: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub application_name: Option<String>,
    pub protocol: QueryProtocol,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub statement_name: Option<String>,
    pub raw_sql: String,
    pub rendered_sql: String,
    pub fingerprint: String,
    pub params: Vec<String>,
    pub duration_ms: f64,
    pub rows: u64,
    pub result_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command_tag: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<QueryError>,
    pub in_transaction: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tx_id: Option<u64>,
    pub is_slow: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub injected_fault: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hints: Vec<String>,
}

/// Alert emitted when a query exceeds the configured slow threshold.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SlowQueryAlert {
    pub conn_id: u64,
    pub seq: u64,
    pub timestamp: DateTime<Utc>,
    pub duration_ms: f64,
    pub threshold_ms: u64,
    pub fingerprint: String,
    pub rendered_sql: String,
}

/// Alert emitted when a connection executes the same normalized query fingerprint repeatedly in a short window or transaction.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NPlusOneAlert {
    pub conn_id: u64,
    pub timestamp: DateTime<Utc>,
    pub fingerprint: String,
    pub sample_sql: String,
    pub count: usize,
    pub total_duration_ms: f64,
    pub window_ms: u64,
    pub in_transaction: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tx_id: Option<u64>,
}

/// Completed transaction summary tracked via `ReadyForQuery` state transitions.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TransactionRecord {
    pub conn_id: u64,
    pub tx_id: u64,
    pub timestamp: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub database: Option<String>,
    pub duration_ms: f64,
    pub query_count: u64,
    pub committed: bool,
    pub had_error: bool,
    pub idle_in_tx_ms: f64,
}

/// All events published over the decoupled `EventBus`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum TapEvent {
    ConnectionOpened {
        conn_id: u64,
        peer_addr: String,
        timestamp: DateTime<Utc>,
    },
    ConnectionReady {
        conn_id: u64,
        user: Option<String>,
        database: Option<String>,
        application_name: Option<String>,
        timestamp: DateTime<Utc>,
    },
    ConnectionClosed {
        conn_id: u64,
        duration_ms: f64,
        query_count: u64,
        timestamp: DateTime<Utc>,
    },
    QueryCompleted(Box<QueryRecord>),
    SlowQueryAlert(SlowQueryAlert),
    NPlusOneAlert(NPlusOneAlert),
    TransactionCompleted(TransactionRecord),
    TransactionStateChanged {
        conn_id: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        tx_id: Option<u64>,
        status: char,
        timestamp: DateTime<Utc>,
    },
    IdleInTransactionAlert {
        conn_id: u64,
        tx_id: u64,
        user: Option<String>,
        database: Option<String>,
        idle_ms: f64,
        query_count: u64,
        timestamp: DateTime<Utc>,
    },
    Notice {
        conn_id: u64,
        summary: String,
        timestamp: DateTime<Utc>,
    },
    Notification {
        conn_id: u64,
        pid: i32,
        channel: String,
        payload: String,
        timestamp: DateTime<Utc>,
    },
    CancelRequested {
        conn_id: u64,
        target_pid: i32,
        timestamp: DateTime<Utc>,
    },
    ProtocolWarning {
        conn_id: u64,
        direction: String,
        message: String,
        timestamp: DateTime<Utc>,
    },
}

/// Decoupled non-blocking broadcast event bus connecting the proxy tap layer to loggers, recorders, and TUI.
#[derive(Clone, Debug)]
pub struct EventBus {
    tx: broadcast::Sender<TapEvent>,
}

impl EventBus {
    pub fn new(capacity: usize) -> Self {
        let (tx, _) = broadcast::channel(capacity.max(64));
        Self { tx }
    }

    /// Publish an event without blocking; drops if there are no active subscribers.
    pub fn publish(&self, event: TapEvent) {
        let _ = self.tx.send(event);
    }

    pub fn subscribe(&self) -> broadcast::Receiver<TapEvent> {
        self.tx.subscribe()
    }
}

impl Default for EventBus {
    fn default() -> Self {
        Self::new(4096)
    }
}
