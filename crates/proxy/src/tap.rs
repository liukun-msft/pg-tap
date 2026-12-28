use std::collections::{HashMap, VecDeque};
use std::time::Instant;

use bytes::{Bytes, BytesMut};
use chrono::Utc;
use pgwire_codec::{
    BackendDecoder, BackendMessage, DescribeTarget, FormatCode, FrontendDecoder, FrontendFrame,
    FrontendMessage, StartupFrame, TransactionStatus, DEFAULT_MAX_MESSAGE_SIZE,
};

use crate::diagnostics::{
    check_slow_query, evaluate_query_hints, DiagnosticConfig, NPlusOneDetector,
};
use crate::event::{EventBus, QueryError, QueryProtocol, QueryRecord, TapEvent, TransactionRecord};
use crate::sql_utils::{
    fingerprint_sql, parse_command_tag_rows, render_sql_with_params, BoundParam,
};

/// Direction of a tapped TCP chunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    FrontendToBackend,
    BackendToFrontend,
}

/// Timestamped wire chunk forwarded from the proxy hot path to the asynchronous tap observer.
#[derive(Debug, Clone)]
pub struct TapChunk {
    pub direction: Direction,
    pub bytes: Bytes,
    pub at: Instant,
    pub injected_fault: Option<String>,
}

#[derive(Debug, Clone)]
struct PreparedStatement {
    sql: String,
    param_types: Vec<u32>,
}

#[derive(Debug, Clone)]
struct BoundPortal {
    statement_name: String,
    sql: String,
    params: Vec<BoundParam>,
}

#[derive(Debug)]
struct InFlightQuery {
    protocol: QueryProtocol,
    statement_name: Option<String>,
    raw_sql: String,
    rendered_sql: String,
    fingerprint: String,
    params: Vec<String>,
    started_at: Instant,
    rows: u64,
    result_bytes: u64,
}

#[derive(Debug)]
struct ActiveTransaction {
    tx_id: u64,
    started_at: Instant,
    last_activity_at: Instant,
    query_count: u64,
    had_error: bool,
    rolled_back: bool,
    max_idle_ms: f64,
    idle_alerted_for_activity: bool,
}

/// Per-connection Sans-IO PostgreSQL protocol observer & diagnostic state machine.
pub struct ConnectionTap {
    conn_id: u64,
    opened_at: Instant,
    config: DiagnosticConfig,
    bus: EventBus,

    fe_buf: BytesMut,
    be_buf: BytesMut,
    fe_decoder: FrontendDecoder,
    be_decoder: BackendDecoder,

    user: Option<String>,
    database: Option<String>,
    application_name: Option<String>,
    startup_emitted: bool,

    statements: HashMap<String, PreparedStatement>,
    last_parsed_statement: Option<String>,
    portals: HashMap<String, BoundPortal>,
    in_flight: VecDeque<InFlightQuery>,

    tx_status: TransactionStatus,
    active_tx: Option<ActiveTransaction>,
    next_tx_id: u64,
    query_seq: u64,
    n_plus_one: NPlusOneDetector,
    pending_injected_fault: Option<String>,
}

impl ConnectionTap {
    pub fn new(conn_id: u64, config: DiagnosticConfig, bus: EventBus) -> Self {
        let n_plus_one =
            NPlusOneDetector::new(config.n_plus_one_threshold, config.n_plus_one_window_ms);
        Self {
            conn_id,
            opened_at: Instant::now(),
            config,
            bus,
            fe_buf: BytesMut::with_capacity(8192),
            be_buf: BytesMut::with_capacity(8192),
            fe_decoder: FrontendDecoder::new(DEFAULT_MAX_MESSAGE_SIZE),
            be_decoder: BackendDecoder::new(DEFAULT_MAX_MESSAGE_SIZE),
            user: None,
            database: None,
            application_name: None,
            startup_emitted: false,
            statements: HashMap::new(),
            last_parsed_statement: None,
            portals: HashMap::new(),
            in_flight: VecDeque::new(),
            tx_status: TransactionStatus::Idle,
            active_tx: None,
            next_tx_id: 1,
            query_seq: 0,
            n_plus_one,
            pending_injected_fault: None,
        }
    }

    pub fn feed(&mut self, chunk: TapChunk) {
        if chunk.injected_fault.is_some() {
            self.pending_injected_fault = chunk.injected_fault;
        }
        match chunk.direction {
            Direction::FrontendToBackend => self.feed_frontend(&chunk.bytes, chunk.at),
            Direction::BackendToFrontend => self.feed_backend(&chunk.bytes, chunk.at),
        }
    }

    /// Periodically invoked by the observer task to catch open transactions sitting idle.
    pub fn check_idle_transaction(&mut self, now: Instant) {
        let threshold_ms = self.config.idle_in_tx_ms;
        if threshold_ms == 0 || !self.in_flight.is_empty() {
            return;
        }
        if let Some(tx) = &mut self.active_tx {
            let idle_ms = now
                .saturating_duration_since(tx.last_activity_at)
                .as_secs_f64()
                * 1000.0;
            if idle_ms > tx.max_idle_ms {
                tx.max_idle_ms = idle_ms;
            }
            if !tx.idle_alerted_for_activity && idle_ms >= threshold_ms as f64 {
                tx.idle_alerted_for_activity = true;
                self.bus.publish(TapEvent::IdleInTransactionAlert {
                    conn_id: self.conn_id,
                    tx_id: tx.tx_id,
                    user: self.user.clone(),
                    database: self.database.clone(),
                    idle_ms,
                    query_count: tx.query_count,
                    timestamp: Utc::now(),
                });
            }
        }
    }

    pub fn finish(&mut self, at: Instant) {
        // Close any dangling transaction on abrupt disconnect.
        if let Some(tx) = self.active_tx.take() {
            let duration_ms = at.saturating_duration_since(tx.started_at).as_secs_f64() * 1000.0;
            self.bus
                .publish(TapEvent::TransactionCompleted(TransactionRecord {
                    conn_id: self.conn_id,
                    tx_id: tx.tx_id,
                    timestamp: Utc::now(),
                    user: self.user.clone(),
                    database: self.database.clone(),
                    duration_ms,
                    query_count: tx.query_count,
                    committed: false,
                    had_error: tx.had_error,
                    idle_in_tx_ms: tx.max_idle_ms,
                }));
        }

        let duration_ms = at.saturating_duration_since(self.opened_at).as_secs_f64() * 1000.0;
        self.bus.publish(TapEvent::ConnectionClosed {
            conn_id: self.conn_id,
            duration_ms,
            query_count: self.query_seq,
            timestamp: Utc::now(),
        });
    }

    fn feed_frontend(&mut self, data: &[u8], at: Instant) {
        self.fe_buf.extend_from_slice(data);
        loop {
            match self.fe_decoder.decode(&mut self.fe_buf) {
                Ok(Some(frame)) => self.on_frontend_frame(frame, at),
                Ok(None) => break,
                Err(err) => {
                    self.bus.publish(TapEvent::ProtocolWarning {
                        conn_id: self.conn_id,
                        direction: "frontend".into(),
                        message: err.to_string(),
                        timestamp: Utc::now(),
                    });
                    self.fe_buf.clear();
                    break;
                }
            }
        }
    }

    fn feed_backend(&mut self, data: &[u8], at: Instant) {
        self.be_buf.extend_from_slice(data);
        loop {
            match self.be_decoder.decode(&mut self.be_buf) {
                Ok(Some(msg)) => self.on_backend_message(msg, at),
                Ok(None) => break,
                Err(err) => {
                    self.bus.publish(TapEvent::ProtocolWarning {
                        conn_id: self.conn_id,
                        direction: "backend".into(),
                        message: err.to_string(),
                        timestamp: Utc::now(),
                    });
                    self.be_buf.clear();
                    break;
                }
            }
        }
    }

    fn on_frontend_frame(&mut self, frame: FrontendFrame, at: Instant) {
        match frame {
            FrontendFrame::Startup(sf) => match sf {
                StartupFrame::StartupMessage { .. } => {
                    self.user = sf.user().map(str::to_owned);
                    self.database = sf.database().map(str::to_owned);
                    self.application_name = sf.application_name().map(str::to_owned);
                    if !self.startup_emitted {
                        self.startup_emitted = true;
                        self.bus.publish(TapEvent::ConnectionReady {
                            conn_id: self.conn_id,
                            user: self.user.clone(),
                            database: self.database.clone(),
                            application_name: self.application_name.clone(),
                            timestamp: Utc::now(),
                        });
                    }
                }
                StartupFrame::SslRequest | StartupFrame::GssEncRequest => {
                    self.be_decoder.expect_ssl_response();
                }
                StartupFrame::CancelRequest { pid, .. } => {
                    self.bus.publish(TapEvent::CancelRequested {
                        conn_id: self.conn_id,
                        target_pid: pid,
                        timestamp: Utc::now(),
                    });
                }
            },
            FrontendFrame::Message(msg) => self.on_frontend_message(msg, at),
        }
    }

    fn on_frontend_message(&mut self, msg: FrontendMessage, at: Instant) {
        if let Some(tx) = &mut self.active_tx {
            let gap_ms = at
                .saturating_duration_since(tx.last_activity_at)
                .as_secs_f64()
                * 1000.0;
            if gap_ms > tx.max_idle_ms {
                tx.max_idle_ms = gap_ms;
            }
            tx.last_activity_at = at;
            tx.idle_alerted_for_activity = false;
        }

        match msg {
            FrontendMessage::Query(sql) => {
                let rendered_sql = render_sql_with_params(&sql, &[], self.config.redact);
                let fingerprint = fingerprint_sql(&sql);
                self.in_flight.push_back(InFlightQuery {
                    protocol: QueryProtocol::Simple,
                    statement_name: None,
                    raw_sql: sql,
                    rendered_sql,
                    fingerprint,
                    params: Vec::new(),
                    started_at: at,
                    rows: 0,
                    result_bytes: 0,
                });
            }
            FrontendMessage::Parse {
                name,
                query,
                param_types,
            } => {
                self.last_parsed_statement = Some(name.clone());
                self.statements.insert(
                    name,
                    PreparedStatement {
                        sql: query,
                        param_types,
                    },
                );
            }
            FrontendMessage::Bind {
                portal,
                statement,
                param_formats,
                params,
                ..
            } => {
                let stmt = self.statements.get(&statement);
                let sql = stmt
                    .map(|s| s.sql.clone())
                    .unwrap_or_else(|| format!("<unknown statement '{statement}'>"));
                let param_types = stmt.map(|s| s.param_types.as_slice()).unwrap_or(&[]);

                let bound_params: Vec<BoundParam> = params
                    .into_iter()
                    .enumerate()
                    .map(|(idx, raw)| {
                        let format = if param_formats.len() == 1 {
                            param_formats[0]
                        } else {
                            param_formats.get(idx).copied().unwrap_or(FormatCode::Text)
                        };
                        let oid = param_types.get(idx).copied().filter(|&o| o != 0);
                        BoundParam { format, raw, oid }
                    })
                    .collect();

                self.portals.insert(
                    portal,
                    BoundPortal {
                        statement_name: statement,
                        sql,
                        params: bound_params,
                    },
                );
            }
            FrontendMessage::Execute { portal, .. } => {
                let (statement_name, raw_sql, rendered_sql, params) = if let Some(p) =
                    self.portals.get(&portal)
                {
                    let rendered = render_sql_with_params(&p.sql, &p.params, self.config.redact);
                    let display_params = p
                        .params
                        .iter()
                        .map(|bp| bp.display_value(self.config.redact))
                        .collect();
                    let stmt_name = if p.statement_name.is_empty() {
                        None
                    } else {
                        Some(p.statement_name.clone())
                    };
                    (stmt_name, p.sql.clone(), rendered, display_params)
                } else {
                    let fallback = format!("<unknown portal '{portal}'>");
                    (None, fallback.clone(), fallback, Vec::new())
                };
                let fingerprint = fingerprint_sql(&raw_sql);

                self.in_flight.push_back(InFlightQuery {
                    protocol: QueryProtocol::Extended,
                    statement_name,
                    raw_sql,
                    rendered_sql,
                    fingerprint,
                    params,
                    started_at: at,
                    rows: 0,
                    result_bytes: 0,
                });
            }
            FrontendMessage::Close { target, name } => match target {
                DescribeTarget::Statement => {
                    self.statements.remove(&name);
                }
                DescribeTarget::Portal => {
                    self.portals.remove(&name);
                }
            },
            FrontendMessage::Describe { .. }
            | FrontendMessage::Sync
            | FrontendMessage::Flush
            | FrontendMessage::Terminate
            | FrontendMessage::PasswordMessage(_)
            | FrontendMessage::CopyData(_)
            | FrontendMessage::CopyDone
            | FrontendMessage::CopyFail(_)
            | FrontendMessage::Unknown { .. } => {}
        }
    }

    fn on_backend_message(&mut self, msg: BackendMessage, at: Instant) {
        match msg {
            BackendMessage::ParameterStatus { name, value } => {
                if name == "application_name" && !value.is_empty() {
                    self.application_name = Some(value);
                }
            }
            BackendMessage::ParameterDescription(oids) => {
                if let Some(stmt_name) = &self.last_parsed_statement {
                    if let Some(stmt) = self.statements.get_mut(stmt_name) {
                        if stmt.param_types.is_empty() || stmt.param_types.iter().all(|&o| o == 0) {
                            stmt.param_types = oids;
                        }
                    }
                }
            }
            BackendMessage::DataRow { wire_bytes, .. } => {
                if let Some(q) = self.in_flight.front_mut() {
                    q.rows += 1;
                    q.result_bytes += wire_bytes as u64;
                }
            }
            BackendMessage::CommandComplete(tag) => {
                if let Some(tx) = &mut self.active_tx {
                    if tag.eq_ignore_ascii_case("ROLLBACK") {
                        tx.rolled_back = true;
                    }
                    tx.last_activity_at = at;
                }
                self.complete_front_query(Some(tag), None, at);
            }
            BackendMessage::EmptyQueryResponse => {
                self.complete_front_query(Some("EMPTY".into()), None, at);
            }
            BackendMessage::PortalSuspended => {
                self.complete_front_query(Some("SUSPENDED".into()), None, at);
            }
            BackendMessage::ErrorResponse(fields) => {
                if let Some(tx) = &mut self.active_tx {
                    tx.had_error = true;
                    tx.last_activity_at = at;
                }
                let qerr = QueryError {
                    severity: fields
                        .severity_non_localized
                        .or(fields.severity)
                        .unwrap_or_else(|| "ERROR".into()),
                    code: fields.code.unwrap_or_else(|| "00000".into()),
                    message: fields.message.unwrap_or_else(|| "unknown error".into()),
                    detail: fields.detail,
                };
                self.complete_front_query(None, Some(qerr), at);
            }
            BackendMessage::NoticeResponse(fields) => {
                self.bus.publish(TapEvent::Notice {
                    conn_id: self.conn_id,
                    summary: fields.summary(),
                    timestamp: Utc::now(),
                });
            }
            BackendMessage::ReadyForQuery(new_status) => {
                self.handle_transaction_transition(new_status, at);
                // Clear any leftover queries that never received CommandComplete (e.g. skipped after pipeline error).
                self.in_flight.clear();
            }
            BackendMessage::NotificationResponse {
                pid,
                channel,
                payload,
            } => {
                self.bus.publish(TapEvent::Notification {
                    conn_id: self.conn_id,
                    pid,
                    channel,
                    payload,
                    timestamp: Utc::now(),
                });
            }
            BackendMessage::Authentication(_)
            | BackendMessage::BackendKeyData { .. }
            | BackendMessage::RowDescription(_)
            | BackendMessage::ParseComplete
            | BackendMessage::BindComplete
            | BackendMessage::CloseComplete
            | BackendMessage::NoData
            | BackendMessage::CopyInResponse { .. }
            | BackendMessage::CopyOutResponse { .. }
            | BackendMessage::CopyData(_)
            | BackendMessage::CopyDone
            | BackendMessage::SslNegotiation(_)
            | BackendMessage::Unknown { .. } => {}
        }
    }

    fn complete_front_query(
        &mut self,
        command_tag: Option<String>,
        error: Option<QueryError>,
        at: Instant,
    ) {
        let Some(q) = self.in_flight.pop_front() else {
            return;
        };
        self.query_seq += 1;

        let duration_ms = at.saturating_duration_since(q.started_at).as_secs_f64() * 1000.0;
        let rows = if q.rows > 0 {
            q.rows
        } else {
            command_tag
                .as_deref()
                .and_then(parse_command_tag_rows)
                .unwrap_or(0)
        };

        let is_slow = self.config.slow_ms > 0 && duration_ms >= self.config.slow_ms as f64;

        let (in_transaction, tx_id) = match &mut self.active_tx {
            Some(tx) => {
                tx.query_count += 1;
                (true, Some(tx.tx_id))
            }
            None => (self.tx_status != TransactionStatus::Idle, None),
        };

        let hints = evaluate_query_hints(&q.fingerprint, rows, self.config.large_result_rows);

        let record = QueryRecord {
            conn_id: self.conn_id,
            seq: self.query_seq,
            timestamp: Utc::now(),
            user: self.user.clone(),
            database: self.database.clone(),
            application_name: self.application_name.clone(),
            protocol: q.protocol,
            statement_name: q.statement_name,
            raw_sql: q.raw_sql,
            rendered_sql: q.rendered_sql,
            fingerprint: q.fingerprint,
            params: q.params,
            duration_ms,
            rows,
            result_bytes: q.result_bytes,
            command_tag,
            error,
            in_transaction,
            tx_id,
            is_slow,
            injected_fault: self.pending_injected_fault.take(),
            hints,
        };

        let slow_alert = check_slow_query(&record, self.config.slow_ms);
        let n_plus_one_alert = self.n_plus_one.observe(&record, at);

        self.bus.publish(TapEvent::QueryCompleted(Box::new(record)));
        if let Some(alert) = slow_alert {
            self.bus.publish(TapEvent::SlowQueryAlert(alert));
        }
        if let Some(alert) = n_plus_one_alert {
            self.bus.publish(TapEvent::NPlusOneAlert(alert));
        }
    }

    fn handle_transaction_transition(&mut self, new_status: TransactionStatus, at: Instant) {
        let prev = self.tx_status;
        self.tx_status = new_status;

        match (prev, new_status) {
            (TransactionStatus::Idle, TransactionStatus::InTransaction) => {
                let tx_id = self.next_tx_id;
                self.next_tx_id += 1;
                self.active_tx = Some(ActiveTransaction {
                    tx_id,
                    started_at: at,
                    last_activity_at: at,
                    query_count: 0,
                    had_error: false,
                    rolled_back: false,
                    max_idle_ms: 0.0,
                    idle_alerted_for_activity: false,
                });
                self.bus.publish(TapEvent::TransactionStateChanged {
                    conn_id: self.conn_id,
                    tx_id: Some(tx_id),
                    status: new_status.as_char(),
                    timestamp: Utc::now(),
                });
            }
            (TransactionStatus::InTransaction, TransactionStatus::FailedTransaction) => {
                let tx_id = self.active_tx.as_ref().map(|t| t.tx_id);
                if let Some(tx) = &mut self.active_tx {
                    tx.had_error = true;
                    tx.last_activity_at = at;
                }
                self.bus.publish(TapEvent::TransactionStateChanged {
                    conn_id: self.conn_id,
                    tx_id,
                    status: new_status.as_char(),
                    timestamp: Utc::now(),
                });
            }
            (
                TransactionStatus::InTransaction | TransactionStatus::FailedTransaction,
                TransactionStatus::Idle,
            ) => {
                self.bus.publish(TapEvent::TransactionStateChanged {
                    conn_id: self.conn_id,
                    tx_id: None,
                    status: new_status.as_char(),
                    timestamp: Utc::now(),
                });
                if let Some(tx) = self.active_tx.take() {
                    let duration_ms =
                        at.saturating_duration_since(tx.started_at).as_secs_f64() * 1000.0;
                    let committed = !tx.rolled_back && prev != TransactionStatus::FailedTransaction;
                    self.bus
                        .publish(TapEvent::TransactionCompleted(TransactionRecord {
                            conn_id: self.conn_id,
                            tx_id: tx.tx_id,
                            timestamp: Utc::now(),
                            user: self.user.clone(),
                            database: self.database.clone(),
                            duration_ms,
                            query_count: tx.query_count,
                            committed,
                            had_error: tx.had_error,
                            idle_in_tx_ms: tx.max_idle_ms,
                        }));
                }
            }
            _ => {}
        }
    }
}
