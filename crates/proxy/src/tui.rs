use std::collections::{HashMap, VecDeque};
use std::io;
use std::panic;
use std::time::{Duration, Instant};

use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::{Backend, CrosstermBackend};
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, Borders, Cell, Clear, Paragraph, Row, Sparkline, Table, TableState, Tabs, Wrap,
};
use ratatui::{Frame, Terminal};
use tokio::sync::{broadcast, watch};

use crate::analyzer::SortBy;
use crate::diagnostics::FingerprintStats;
use crate::event::{QueryRecord, TapEvent, TransactionRecord};

const MAX_LIVE_QUERIES: usize = 2000;
const MAX_ALERTS: usize = 500;
const MAX_COMPLETED_TX: usize = 200;
const SPARKLINE_POINTS: usize = 60;

/// Active TUI tab.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TuiTab {
    LiveQueries,
    TopFingerprints,
    Alerts,
    Connections,
}

impl TuiTab {
    pub fn index(self) -> usize {
        match self {
            Self::LiveQueries => 0,
            Self::TopFingerprints => 1,
            Self::Alerts => 2,
            Self::Connections => 3,
        }
    }

    pub fn next(self) -> Self {
        match self {
            Self::LiveQueries => Self::TopFingerprints,
            Self::TopFingerprints => Self::Alerts,
            Self::Alerts => Self::Connections,
            Self::Connections => Self::LiveQueries,
        }
    }

    pub fn prev(self) -> Self {
        match self {
            Self::LiveQueries => Self::Connections,
            Self::TopFingerprints => Self::LiveQueries,
            Self::Alerts => Self::TopFingerprints,
            Self::Connections => Self::Alerts,
        }
    }
}

#[derive(Debug, Clone)]
pub enum AlertEntry {
    NPlusOne {
        conn_id: u64,
        tx_id: Option<u64>,
        count: usize,
        total_ms: f64,
        fingerprint: String,
        sample_sql: String,
        timestamp: String,
    },
    SlowQuery {
        conn_id: u64,
        seq: u64,
        duration_ms: f64,
        threshold_ms: u64,
        sql: String,
        timestamp: String,
    },
    Error {
        conn_id: u64,
        seq: u64,
        code: String,
        message: String,
        sql: String,
        timestamp: String,
    },
    IdleInTx {
        conn_id: u64,
        tx_id: u64,
        idle_ms: f64,
        query_count: u64,
        timestamp: String,
    },
}

#[derive(Debug, Clone)]
pub struct ConnectionInfo {
    pub conn_id: u64,
    pub peer_addr: String,
    pub user: Option<String>,
    pub database: Option<String>,
    pub application_name: Option<String>,
    pub tx_status: char,
    pub tx_id: Option<u64>,
    pub tx_started_at: Option<Instant>,
    pub query_count: u64,
    pub opened_at: Instant,
}

/// Complete decoupled state for the Ratatui real-time observability dashboard.
pub struct TuiApp {
    pub listen: String,
    pub upstream: String,
    pub slow_ms: u64,

    pub active_tab: TuiTab,
    pub paused: bool,
    pub show_help: bool,
    pub filter_mode: bool,
    pub filter_text: String,
    pub fingerprint_sort: SortBy,

    pub queries: VecDeque<QueryRecord>,
    pub alerts: VecDeque<AlertEntry>,
    pub stats: FingerprintStats,
    pub connections: HashMap<u64, ConnectionInfo>,
    pub completed_txs: VecDeque<TransactionRecord>,

    pub selected_query: usize,
    pub selected_fp: usize,
    pub selected_alert: usize,
    pub selected_conn: usize,

    pub n_plus_one_count: u64,
    qps_bucket: u64,
    lat_sum_bucket: f64,
    lat_cnt_bucket: u64,
    pub qps_history: VecDeque<u64>,
    pub latency_history: VecDeque<u64>,
    last_tick: Instant,
}

impl TuiApp {
    pub fn new(listen: String, upstream: String, slow_ms: u64) -> Self {
        let mut qps_history = VecDeque::with_capacity(SPARKLINE_POINTS);
        let mut latency_history = VecDeque::with_capacity(SPARKLINE_POINTS);
        for _ in 0..SPARKLINE_POINTS {
            qps_history.push_back(0);
            latency_history.push_back(0);
        }
        Self {
            listen,
            upstream,
            slow_ms,
            active_tab: TuiTab::LiveQueries,
            paused: false,
            show_help: false,
            filter_mode: false,
            filter_text: String::new(),
            fingerprint_sort: SortBy::Total,
            queries: VecDeque::with_capacity(MAX_LIVE_QUERIES),
            alerts: VecDeque::with_capacity(MAX_ALERTS),
            stats: FingerprintStats::default(),
            connections: HashMap::new(),
            completed_txs: VecDeque::with_capacity(MAX_COMPLETED_TX),
            selected_query: 0,
            selected_fp: 0,
            selected_alert: 0,
            selected_conn: 0,
            n_plus_one_count: 0,
            qps_bucket: 0,
            lat_sum_bucket: 0.0,
            lat_cnt_bucket: 0,
            qps_history,
            latency_history,
            last_tick: Instant::now(),
        }
    }

    pub fn apply_event(&mut self, ev: TapEvent) {
        match ev {
            TapEvent::ConnectionOpened {
                conn_id, peer_addr, ..
            } => {
                self.connections.insert(
                    conn_id,
                    ConnectionInfo {
                        conn_id,
                        peer_addr,
                        user: None,
                        database: None,
                        application_name: None,
                        tx_status: 'I',
                        tx_id: None,
                        tx_started_at: None,
                        query_count: 0,
                        opened_at: Instant::now(),
                    },
                );
            }
            TapEvent::ConnectionReady {
                conn_id,
                user,
                database,
                application_name,
                ..
            } => {
                let entry = self
                    .connections
                    .entry(conn_id)
                    .or_insert_with(|| ConnectionInfo {
                        conn_id,
                        peer_addr: "-".into(),
                        user: None,
                        database: None,
                        application_name: None,
                        tx_status: 'I',
                        tx_id: None,
                        tx_started_at: None,
                        query_count: 0,
                        opened_at: Instant::now(),
                    });
                entry.user = user;
                entry.database = database;
                entry.application_name = application_name;
            }
            TapEvent::ConnectionClosed { conn_id, .. } => {
                self.connections.remove(&conn_id);
            }
            TapEvent::TransactionStateChanged {
                conn_id,
                tx_id,
                status,
                ..
            } => {
                if let Some(c) = self.connections.get_mut(&conn_id) {
                    let was_idle = c.tx_status == 'I';
                    c.tx_status = status;
                    c.tx_id = tx_id;
                    if status == 'I' {
                        c.tx_started_at = None;
                    } else if was_idle {
                        c.tx_started_at = Some(Instant::now());
                    }
                }
            }
            TapEvent::QueryCompleted(q) => {
                if let Some(c) = self.connections.get_mut(&q.conn_id) {
                    c.query_count += 1;
                }
                self.qps_bucket += 1;
                self.lat_sum_bucket += q.duration_ms;
                self.lat_cnt_bucket += 1;

                self.stats.record(&q);

                if let Some(err) = &q.error {
                    self.push_alert(AlertEntry::Error {
                        conn_id: q.conn_id,
                        seq: q.seq,
                        code: err.code.clone(),
                        message: err.message.clone(),
                        sql: q.rendered_sql.clone(),
                        timestamp: q.timestamp.format("%H:%M:%S").to_string(),
                    });
                }

                if !self.paused {
                    if self.queries.len() >= MAX_LIVE_QUERIES {
                        self.queries.pop_front();
                    }
                    self.queries.push_back(*q);
                    let visible_len = self.filtered_queries().len();
                    if visible_len > 0 && self.selected_query + 2 >= visible_len {
                        self.selected_query = visible_len - 1;
                    }
                }
            }
            TapEvent::SlowQueryAlert(a) => {
                self.push_alert(AlertEntry::SlowQuery {
                    conn_id: a.conn_id,
                    seq: a.seq,
                    duration_ms: a.duration_ms,
                    threshold_ms: a.threshold_ms,
                    sql: a.rendered_sql,
                    timestamp: a.timestamp.format("%H:%M:%S").to_string(),
                });
            }
            TapEvent::NPlusOneAlert(a) => {
                self.n_plus_one_count += 1;
                self.push_alert(AlertEntry::NPlusOne {
                    conn_id: a.conn_id,
                    tx_id: a.tx_id,
                    count: a.count,
                    total_ms: a.total_duration_ms,
                    fingerprint: a.fingerprint,
                    sample_sql: a.sample_sql,
                    timestamp: a.timestamp.format("%H:%M:%S").to_string(),
                });
            }
            TapEvent::TransactionCompleted(tx) => {
                if self.completed_txs.len() >= MAX_COMPLETED_TX {
                    self.completed_txs.pop_front();
                }
                self.completed_txs.push_back(tx);
            }
            TapEvent::IdleInTransactionAlert {
                conn_id,
                tx_id,
                idle_ms,
                query_count,
                timestamp,
                ..
            } => {
                self.push_alert(AlertEntry::IdleInTx {
                    conn_id,
                    tx_id,
                    idle_ms,
                    query_count,
                    timestamp: timestamp.format("%H:%M:%S").to_string(),
                });
            }
            TapEvent::Notice { .. }
            | TapEvent::Notification { .. }
            | TapEvent::CancelRequested { .. }
            | TapEvent::ProtocolWarning { .. } => {}
        }
    }

    fn push_alert(&mut self, entry: AlertEntry) {
        if self.alerts.len() >= MAX_ALERTS {
            self.alerts.pop_front();
        }
        self.alerts.push_back(entry);
    }

    pub fn tick(&mut self) {
        if self.last_tick.elapsed() >= Duration::from_secs(1) {
            self.last_tick = Instant::now();
            self.qps_history.pop_front();
            self.qps_history.push_back(self.qps_bucket);
            self.qps_bucket = 0;

            let avg_lat = if self.lat_cnt_bucket > 0 {
                (self.lat_sum_bucket / self.lat_cnt_bucket as f64).round() as u64
            } else {
                0
            };
            self.latency_history.pop_front();
            self.latency_history.push_back(avg_lat);
            self.lat_sum_bucket = 0.0;
            self.lat_cnt_bucket = 0;
        }
    }

    pub fn active_tx_count(&self) -> usize {
        self.connections
            .values()
            .filter(|c| c.tx_status != 'I')
            .count()
    }

    pub fn current_qps(&self) -> u64 {
        self.qps_history.back().copied().unwrap_or(0) + self.qps_bucket
    }

    pub fn filtered_queries(&self) -> Vec<&QueryRecord> {
        if self.filter_text.is_empty() {
            return self.queries.iter().collect();
        }
        let needle = self.filter_text.to_ascii_lowercase();
        self.queries
            .iter()
            .filter(|q| {
                q.rendered_sql.to_ascii_lowercase().contains(&needle)
                    || q.fingerprint.to_ascii_lowercase().contains(&needle)
                    || q.user
                        .as_deref()
                        .unwrap_or("")
                        .to_ascii_lowercase()
                        .contains(&needle)
                    || q.error
                        .as_ref()
                        .map(|e| {
                            e.code.to_ascii_lowercase().contains(&needle)
                                || e.message.to_ascii_lowercase().contains(&needle)
                        })
                        .unwrap_or(false)
            })
            .collect()
    }

    pub fn sorted_fingerprints(&self) -> Vec<crate::diagnostics::FingerprintSummary> {
        let mut list = self.stats.summaries();
        match self.fingerprint_sort {
            SortBy::Total => {
                list.sort_by(|a, b| b.total_duration_ms.total_cmp(&a.total_duration_ms))
            }
            SortBy::P99 => list.sort_by(|a, b| b.p99_ms.total_cmp(&a.p99_ms)),
            SortBy::Count => list.sort_by_key(|a| std::cmp::Reverse(a.count)),
            SortBy::Max => list.sort_by(|a, b| b.max_duration_ms.total_cmp(&a.max_duration_ms)),
        }
        list
    }

    /// Handle one keyboard event. Returns `true` when user requested quit.
    pub fn handle_key(&mut self, key: KeyEvent) -> bool {
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            return true;
        }

        if self.filter_mode {
            match key.code {
                KeyCode::Esc | KeyCode::Enter => {
                    self.filter_mode = false;
                }
                KeyCode::Backspace => {
                    self.filter_text.pop();
                    self.selected_query = 0;
                }
                KeyCode::Char(c) => {
                    self.filter_text.push(c);
                    self.selected_query = 0;
                }
                _ => {}
            }
            return false;
        }

        if self.show_help {
            if matches!(
                key.code,
                KeyCode::Esc | KeyCode::Char('?') | KeyCode::Char('q') | KeyCode::Enter
            ) {
                self.show_help = false;
            }
            return false;
        }

        match key.code {
            KeyCode::Char('q') => return true,
            KeyCode::Char('?') => self.show_help = true,
            KeyCode::Char('1') => self.active_tab = TuiTab::LiveQueries,
            KeyCode::Char('2') => self.active_tab = TuiTab::TopFingerprints,
            KeyCode::Char('3') => self.active_tab = TuiTab::Alerts,
            KeyCode::Char('4') => self.active_tab = TuiTab::Connections,
            KeyCode::Tab => self.active_tab = self.active_tab.next(),
            KeyCode::BackTab => self.active_tab = self.active_tab.prev(),
            KeyCode::Char('p') | KeyCode::Char(' ') => self.paused = !self.paused,
            KeyCode::Char('/') => {
                self.active_tab = TuiTab::LiveQueries;
                self.filter_mode = true;
            }
            KeyCode::Esc => {
                self.filter_text.clear();
            }
            KeyCode::Char('c') => {
                self.queries.clear();
                self.alerts.clear();
                self.stats.clear();
                self.completed_txs.clear();
                self.n_plus_one_count = 0;
                self.selected_query = 0;
                self.selected_fp = 0;
                self.selected_alert = 0;
            }
            KeyCode::Char('s') => {
                self.fingerprint_sort = match self.fingerprint_sort {
                    SortBy::Total => SortBy::P99,
                    SortBy::P99 => SortBy::Count,
                    SortBy::Count => SortBy::Max,
                    SortBy::Max => SortBy::Total,
                };
            }
            KeyCode::Down | KeyCode::Char('j') => self.move_selection(1),
            KeyCode::Up | KeyCode::Char('k') => self.move_selection(-1),
            KeyCode::Char('g') | KeyCode::Home => self.set_selection(0),
            KeyCode::Char('G') | KeyCode::End => self.select_last(),
            _ => {}
        }
        false
    }

    fn move_selection(&mut self, delta: isize) {
        let len = self.current_list_len();
        if len == 0 {
            return;
        }
        let sel = self.current_selection_mut();
        let next = (*sel as isize + delta).clamp(0, (len - 1) as isize) as usize;
        *sel = next;
    }

    fn set_selection(&mut self, idx: usize) {
        *self.current_selection_mut() = idx;
    }

    fn select_last(&mut self) {
        let len = self.current_list_len();
        if len > 0 {
            *self.current_selection_mut() = len - 1;
        }
    }

    fn current_list_len(&self) -> usize {
        match self.active_tab {
            TuiTab::LiveQueries => self.filtered_queries().len(),
            TuiTab::TopFingerprints => self.stats.summaries().len(),
            TuiTab::Alerts => self.alerts.len(),
            TuiTab::Connections => self.connections.len(),
        }
    }

    fn current_selection_mut(&mut self) -> &mut usize {
        match self.active_tab {
            TuiTab::LiveQueries => &mut self.selected_query,
            TuiTab::TopFingerprints => &mut self.selected_fp,
            TuiTab::Alerts => &mut self.selected_alert,
            TuiTab::Connections => &mut self.selected_conn,
        }
    }

    /// Render the complete TUI layout onto a Ratatui `Frame`.
    pub fn render(&self, f: &mut Frame<'_>) {
        let root = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(3), // Top status bar
                Constraint::Length(4), // Sparklines (QPS + Latency)
                Constraint::Length(3), // Tabs + filter indicator
                Constraint::Min(8),    // Main content view
                Constraint::Length(1), // Footer key hints
            ])
            .split(f.area());

        self.render_status_bar(f, root[0]);
        self.render_sparklines(f, root[1]);
        self.render_tabs(f, root[2]);

        match self.active_tab {
            TuiTab::LiveQueries => self.render_live_queries(f, root[3]),
            TuiTab::TopFingerprints => self.render_top_fingerprints(f, root[3]),
            TuiTab::Alerts => self.render_alerts(f, root[3]),
            TuiTab::Connections => self.render_connections(f, root[3]),
        }

        self.render_footer(f, root[4]);

        if self.show_help {
            self.render_help_overlay(f);
        }
    }

    fn render_status_bar(&self, f: &mut Frame<'_>, area: Rect) {
        let (_, p95, p99) = self.stats.global_percentiles();
        let mut spans = vec![
            Span::styled(
                format!(" pg-tap v{} ", env!("CARGO_PKG_VERSION")),
                Style::default()
                    .fg(Color::Black)
                    .bg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(format!(" {} -> {}  ", self.listen, self.upstream)),
            Span::styled(
                format!("Conns:{} ", self.connections.len()),
                Style::default().fg(Color::White),
            ),
            Span::styled(
                format!("Tx:{} ", self.active_tx_count()),
                Style::default().fg(Color::Magenta),
            ),
            Span::styled(
                format!("QPS:{} ", self.current_qps()),
                Style::default().fg(Color::Green),
            ),
            Span::styled(
                format!("P95:{p95:.1}ms P99:{p99:.1}ms "),
                Style::default().fg(Color::Cyan),
            ),
            Span::styled(
                format!("Slow:{} ", self.stats.total_slow()),
                Style::default().fg(Color::Yellow),
            ),
            Span::styled(
                format!("N+1:{} ", self.n_plus_one_count),
                Style::default()
                    .fg(if self.n_plus_one_count > 0 {
                        Color::LightRed
                    } else {
                        Color::DarkGray
                    })
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!("Err:{} ", self.stats.total_errors()),
                Style::default().fg(if self.stats.total_errors() > 0 {
                    Color::Red
                } else {
                    Color::DarkGray
                }),
            ),
        ];

        if self.paused {
            spans.push(Span::styled(
                " PAUSED ",
                Style::default()
                    .fg(Color::Black)
                    .bg(Color::Yellow)
                    .add_modifier(Modifier::BOLD),
            ));
        }

        let bar = Paragraph::new(Line::from(spans))
            .block(Block::default().borders(Borders::ALL).title("Status"));
        f.render_widget(bar, area);
    }

    fn render_sparklines(&self, f: &mut Frame<'_>, area: Rect) {
        let cols = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
            .split(area);

        let qps_data: Vec<u64> = self.qps_history.iter().copied().collect();
        let lat_data: Vec<u64> = self.latency_history.iter().copied().collect();

        let qps_spark = Sparkline::default()
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(format!("QPS (now: {})", self.current_qps())),
            )
            .data(&qps_data)
            .style(Style::default().fg(Color::Green));
        f.render_widget(qps_spark, cols[0]);

        let lat_spark = Sparkline::default()
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title("Avg Latency ms (60s)"),
            )
            .data(&lat_data)
            .style(Style::default().fg(Color::Yellow));
        f.render_widget(lat_spark, cols[1]);
    }

    fn render_tabs(&self, f: &mut Frame<'_>, area: Rect) {
        let titles = vec![
            Line::from(format!("[1] Live Queries ({})", self.queries.len())),
            Line::from(format!(
                "[2] Top Fingerprints ({})",
                self.stats.summaries().len()
            )),
            Line::from(format!("[3] Alerts ({})", self.alerts.len())),
            Line::from(format!("[4] Connections ({})", self.connections.len())),
        ];

        let title = if self.filter_mode {
            format!("Views  |  Filter: /{}_", self.filter_text)
        } else if !self.filter_text.is_empty() {
            format!("Views  |  Filter: /{} (Esc to clear)", self.filter_text)
        } else {
            "Views".to_owned()
        };

        let tabs = Tabs::new(titles)
            .block(Block::default().borders(Borders::ALL).title(title))
            .select(self.active_tab.index())
            .style(Style::default().fg(Color::Gray))
            .highlight_style(
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            );
        f.render_widget(tabs, area);
    }

    fn render_live_queries(&self, f: &mut Frame<'_>, area: Rect) {
        let panes = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Percentage(62), Constraint::Percentage(38)])
            .split(area);

        let visible = self.filtered_queries();
        let selected_idx = if visible.is_empty() {
            None
        } else {
            Some(self.selected_query.min(visible.len() - 1))
        };

        let rows: Vec<Row<'_>> = visible
            .iter()
            .map(|q| {
                let dur_style = if q.error.is_some() || q.is_slow {
                    Style::default().fg(Color::Red).add_modifier(Modifier::BOLD)
                } else if q.duration_ms >= (self.slow_ms as f64) * 0.5 {
                    Style::default().fg(Color::Yellow)
                } else {
                    Style::default().fg(Color::Green)
                };

                let status = if let Some(err) = &q.error {
                    format!("ERR {}", err.code)
                } else if q.is_slow {
                    "SLOW".into()
                } else {
                    "OK".into()
                };

                Row::new(vec![
                    Cell::from(q.timestamp.format("%H:%M:%S").to_string()),
                    Cell::from(format!("#{}", q.conn_id)),
                    Cell::from(if q.in_transaction { "TX" } else { "-" }),
                    Cell::from(format!("{:.2}ms", q.duration_ms)).style(dur_style),
                    Cell::from(status).style(dur_style),
                    Cell::from(q.rows.to_string()),
                    Cell::from(one_line(&q.rendered_sql)),
                ])
            })
            .collect();

        let table = Table::new(
            rows,
            [
                Constraint::Length(9),
                Constraint::Length(6),
                Constraint::Length(3),
                Constraint::Length(10),
                Constraint::Length(10),
                Constraint::Length(6),
                Constraint::Min(20),
            ],
        )
        .header(
            Row::new(["Time", "Conn", "Tx", "Duration", "Status", "Rows", "SQL"])
                .style(Style::default().add_modifier(Modifier::BOLD)),
        )
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title("Live SQL Stream"),
        )
        .row_highlight_style(
            Style::default()
                .bg(Color::DarkGray)
                .add_modifier(Modifier::BOLD),
        );

        let mut state = TableState::default();
        state.select(selected_idx);
        f.render_stateful_widget(table, panes[0], &mut state);

        // Detail pane: Raw Template + Reconstructed SQL + Bind Params + Error Details
        let detail_lines = if let Some(idx) = selected_idx {
            let q = visible[idx];
            let mut lines = vec![
                Line::from(vec![
                    Span::styled(
                        "Reconstructed SQL: ",
                        Style::default()
                            .fg(Color::Cyan)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::raw(q.rendered_sql.clone()),
                ]),
                Line::from(vec![
                    Span::styled(
                        "Template SQL:      ",
                        Style::default()
                            .fg(Color::Gray)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::raw(q.raw_sql.clone()),
                ]),
                Line::from(vec![
                    Span::styled("Fingerprint:       ", Style::default().fg(Color::DarkGray)),
                    Span::raw(q.fingerprint.clone()),
                ]),
            ];
            if !q.params.is_empty() {
                let param_str = q
                    .params
                    .iter()
                    .enumerate()
                    .map(|(i, v)| format!("${}={}", i + 1, v))
                    .collect::<Vec<_>>()
                    .join(", ");
                lines.push(Line::from(vec![
                    Span::styled(
                        "Bind Params:       ",
                        Style::default()
                            .fg(Color::Yellow)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::raw(param_str),
                ]));
            }
            if !q.hints.is_empty() {
                lines.push(Line::from(vec![
                    Span::styled(
                        "Hints:             ",
                        Style::default()
                            .fg(Color::Magenta)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(q.hints.join(", "), Style::default().fg(Color::LightMagenta)),
                ]));
            }
            if let Some(err) = &q.error {
                let mut msg = format!("{} [{}]: {}", err.severity, err.code, err.message);
                if let Some(d) = &err.detail {
                    msg.push_str(&format!(" ({d})"));
                }
                lines.push(Line::from(vec![
                    Span::styled(
                        "Error:             ",
                        Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(msg, Style::default().fg(Color::LightRed)),
                ]));
            }
            lines
        } else {
            vec![Line::from("Waiting for PostgreSQL queries...")]
        };

        let detail = Paragraph::new(detail_lines)
            .wrap(Wrap { trim: false })
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title("Query Inspector"),
            );
        f.render_widget(detail, panes[1]);
    }

    fn render_top_fingerprints(&self, f: &mut Frame<'_>, area: Rect) {
        let panes = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Percentage(75), Constraint::Percentage(25)])
            .split(area);

        let list = self.sorted_fingerprints();
        let selected_idx = if list.is_empty() {
            None
        } else {
            Some(self.selected_fp.min(list.len() - 1))
        };

        let rows: Vec<Row<'_>> = list
            .iter()
            .map(|fp| {
                Row::new(vec![
                    Cell::from(fp.count.to_string()),
                    Cell::from(fp.error_count.to_string()),
                    Cell::from(format!("{:.2}", fp.total_duration_ms)),
                    Cell::from(format!("{:.2}", fp.p50_ms)),
                    Cell::from(format!("{:.2}", fp.p95_ms)),
                    Cell::from(format!("{:.2}", fp.p99_ms)),
                    Cell::from(one_line(&fp.fingerprint)),
                ])
            })
            .collect();

        let sort_label = match self.fingerprint_sort {
            SortBy::Total => "Total ms",
            SortBy::P99 => "P99 ms",
            SortBy::Count => "Count",
            SortBy::Max => "Max ms",
        };

        let table = Table::new(
            rows,
            [
                Constraint::Length(7),
                Constraint::Length(5),
                Constraint::Length(10),
                Constraint::Length(8),
                Constraint::Length(8),
                Constraint::Length(8),
                Constraint::Min(24),
            ],
        )
        .header(
            Row::new([
                "Count",
                "Err",
                "Total ms",
                "P50",
                "P95",
                "P99",
                "Fingerprint",
            ])
            .style(Style::default().add_modifier(Modifier::BOLD)),
        )
        .block(Block::default().borders(Borders::ALL).title(format!(
            "Top Fingerprints (sort: {sort_label} — press 's' to cycle)"
        )))
        .row_highlight_style(
            Style::default()
                .bg(Color::DarkGray)
                .add_modifier(Modifier::BOLD),
        );

        let mut state = TableState::default();
        state.select(selected_idx);
        f.render_stateful_widget(table, panes[0], &mut state);

        let sample = selected_idx
            .map(|i| list[i].sample_sql.clone())
            .unwrap_or_else(|| "No fingerprints recorded yet.".into());
        let sample_box = Paragraph::new(sample).wrap(Wrap { trim: false }).block(
            Block::default()
                .borders(Borders::ALL)
                .title("Slowest Sample SQL"),
        );
        f.render_widget(sample_box, panes[1]);
    }

    fn render_alerts(&self, f: &mut Frame<'_>, area: Rect) {
        let selected_idx = if self.alerts.is_empty() {
            None
        } else {
            Some(self.selected_alert.min(self.alerts.len() - 1))
        };

        let rows: Vec<Row<'_>> = self
            .alerts
            .iter()
            .map(|a| match a {
                AlertEntry::NPlusOne {
                    conn_id,
                    tx_id,
                    count,
                    total_ms,
                    fingerprint,
                    timestamp,
                    ..
                } => Row::new(vec![
                    Cell::from(timestamp.clone()),
                    Cell::from("N+1").style(
                        Style::default()
                            .fg(Color::LightRed)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Cell::from(format!(
                        "#{conn_id}{}",
                        tx_id.map(|t| format!("/T{t}")).unwrap_or_default()
                    )),
                    Cell::from(format!("x{count} ({total_ms:.1}ms)")),
                    Cell::from(one_line(fingerprint)),
                ]),
                AlertEntry::SlowQuery {
                    conn_id,
                    duration_ms,
                    threshold_ms,
                    sql,
                    timestamp,
                    ..
                } => Row::new(vec![
                    Cell::from(timestamp.clone()),
                    Cell::from("SLOW").style(
                        Style::default()
                            .fg(Color::Yellow)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Cell::from(format!("#{conn_id}")),
                    Cell::from(format!("{duration_ms:.1}ms >= {threshold_ms}ms")),
                    Cell::from(one_line(sql)),
                ]),
                AlertEntry::Error {
                    conn_id,
                    code,
                    message,
                    sql,
                    timestamp,
                    ..
                } => Row::new(vec![
                    Cell::from(timestamp.clone()),
                    Cell::from("ERROR")
                        .style(Style::default().fg(Color::Red).add_modifier(Modifier::BOLD)),
                    Cell::from(format!("#{conn_id}")),
                    Cell::from(format!("[{code}] {message}")),
                    Cell::from(one_line(sql)),
                ]),
                AlertEntry::IdleInTx {
                    conn_id,
                    tx_id,
                    idle_ms,
                    query_count,
                    timestamp,
                } => Row::new(vec![
                    Cell::from(timestamp.clone()),
                    Cell::from("IDLE-TX").style(
                        Style::default()
                            .fg(Color::Magenta)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Cell::from(format!("#{conn_id}/T{tx_id}")),
                    Cell::from(format!("idle {idle_ms:.0}ms")),
                    Cell::from(format!("{query_count} queries in open transaction")),
                ]),
            })
            .collect();

        let table = Table::new(
            rows,
            [
                Constraint::Length(9),
                Constraint::Length(8),
                Constraint::Length(10),
                Constraint::Length(24),
                Constraint::Min(24),
            ],
        )
        .header(
            Row::new(["Time", "Type", "Scope", "Details", "SQL / Fingerprint"])
                .style(Style::default().add_modifier(Modifier::BOLD)),
        )
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title("Diagnostic Alerts (N+1, Slow, Errors, Idle-in-Transaction)"),
        )
        .row_highlight_style(
            Style::default()
                .bg(Color::DarkGray)
                .add_modifier(Modifier::BOLD),
        );

        let mut state = TableState::default();
        state.select(selected_idx);
        f.render_stateful_widget(table, area, &mut state);
    }

    fn render_connections(&self, f: &mut Frame<'_>, area: Rect) {
        let panes = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
            .split(area);

        let mut conns: Vec<&ConnectionInfo> = self.connections.values().collect();
        conns.sort_by_key(|c| c.conn_id);

        let selected_idx = if conns.is_empty() {
            None
        } else {
            Some(self.selected_conn.min(conns.len() - 1))
        };

        let conn_rows: Vec<Row<'_>> = conns
            .iter()
            .map(|c| {
                let tx_style = match c.tx_status {
                    'T' => Style::default().fg(Color::Yellow),
                    'E' => Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
                    _ => Style::default().fg(Color::Green),
                };
                let tx_dur = c
                    .tx_started_at
                    .map(|t| format!("{:.0}ms", t.elapsed().as_secs_f64() * 1000.0))
                    .unwrap_or_else(|| "-".into());
                Row::new(vec![
                    Cell::from(format!("#{}", c.conn_id)),
                    Cell::from(c.user.as_deref().unwrap_or("-")),
                    Cell::from(c.database.as_deref().unwrap_or("-")),
                    Cell::from(c.application_name.as_deref().unwrap_or("-")),
                    Cell::from(c.tx_status.to_string()).style(tx_style),
                    Cell::from(tx_dur),
                    Cell::from(c.query_count.to_string()),
                    Cell::from(c.peer_addr.clone()),
                ])
            })
            .collect();

        let conn_table = Table::new(
            conn_rows,
            [
                Constraint::Length(6),
                Constraint::Length(14),
                Constraint::Length(14),
                Constraint::Length(18),
                Constraint::Length(4),
                Constraint::Length(10),
                Constraint::Length(8),
                Constraint::Min(15),
            ],
        )
        .header(
            Row::new([
                "Conn", "User", "Database", "App", "Tx", "Tx Dur", "Queries", "Peer",
            ])
            .style(Style::default().add_modifier(Modifier::BOLD)),
        )
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title("Active Connections (Tx: I=Idle, T=InTx, E=FailedTx)"),
        )
        .row_highlight_style(
            Style::default()
                .bg(Color::DarkGray)
                .add_modifier(Modifier::BOLD),
        );

        let mut state = TableState::default();
        state.select(selected_idx);
        f.render_stateful_widget(conn_table, panes[0], &mut state);

        let tx_rows: Vec<Row<'_>> = self
            .completed_txs
            .iter()
            .rev()
            .map(|tx| {
                let outcome = if tx.committed { "COMMIT" } else { "ROLLBACK" };
                let style = if tx.committed && !tx.had_error {
                    Style::default().fg(Color::Green)
                } else {
                    Style::default().fg(Color::Red)
                };
                Row::new(vec![
                    Cell::from(format!("#{}/T{}", tx.conn_id, tx.tx_id)),
                    Cell::from(tx.user.as_deref().unwrap_or("-")),
                    Cell::from(outcome).style(style),
                    Cell::from(format!("{:.2}ms", tx.duration_ms)),
                    Cell::from(tx.query_count.to_string()),
                    Cell::from(format!("{:.1}ms", tx.idle_in_tx_ms)),
                ])
            })
            .collect();

        let tx_table = Table::new(
            tx_rows,
            [
                Constraint::Length(10),
                Constraint::Length(14),
                Constraint::Length(10),
                Constraint::Length(12),
                Constraint::Length(8),
                Constraint::Min(10),
            ],
        )
        .header(
            Row::new([
                "Conn/Tx", "User", "Outcome", "Duration", "Queries", "Max Idle",
            ])
            .style(Style::default().add_modifier(Modifier::BOLD)),
        )
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title("Recent Completed Transactions"),
        );
        f.render_widget(tx_table, panes[1]);
    }

    fn render_footer(&self, f: &mut Frame<'_>, area: Rect) {
        let hints = " 1-4/Tab: Views | j/k/Arrows: Navigate | /: Filter | p/Space: Pause | s: Sort | c: Clear | ?: Help | q: Quit";
        let footer = Paragraph::new(hints).style(Style::default().fg(Color::DarkGray));
        f.render_widget(footer, area);
    }

    fn render_help_overlay(&self, f: &mut Frame<'_>) {
        let area = centered_rect(64, 60, f.area());
        f.render_widget(Clear, area);
        let text = vec![
            Line::from(Span::styled(
                "pg-tap Keyboard Shortcuts",
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            )),
            Line::from(""),
            Line::from("  1 / 2 / 3 / 4    Switch directly to view tab"),
            Line::from("  Tab / Shift+Tab  Cycle view tabs"),
            Line::from("  j / k / Up / Dn  Move selection"),
            Line::from("  g / G            Jump to top / bottom"),
            Line::from("  /                Filter live queries by keyword"),
            Line::from("  Esc              Clear active filter / close popup"),
            Line::from("  p or Space       Pause / resume live query scrolling"),
            Line::from("  s                Cycle Top Fingerprints sort key"),
            Line::from("  c                Clear captured queries, stats & alerts"),
            Line::from("  ?                Toggle this help overlay"),
            Line::from("  q or Ctrl+C      Quit pg-tap"),
        ];
        let popup = Paragraph::new(text).block(
            Block::default()
                .borders(Borders::ALL)
                .title("Help (press Esc or ? to close)")
                .style(Style::default().bg(Color::Black)),
        );
        f.render_widget(popup, area);
    }
}

fn centered_rect(percent_x: u16, percent_y: u16, r: Rect) -> Rect {
    let vert = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - percent_y) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage((100 - percent_y) / 2),
        ])
        .split(r);
    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(vert[1])[1]
}

fn one_line(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// RAII guard guaranteeing terminal raw mode and alternate screen are always restored, even on panic.
struct TerminalGuard;

impl TerminalGuard {
    fn enter() -> io::Result<Terminal<CrosstermBackend<io::Stdout>>> {
        let orig_hook = panic::take_hook();
        panic::set_hook(Box::new(move |info| {
            let _ = restore_terminal();
            orig_hook(info);
        }));

        enable_raw_mode()?;
        let mut stdout = io::stdout();
        execute!(stdout, EnterAlternateScreen)?;
        let backend = CrosstermBackend::new(stdout);
        Terminal::new(backend)
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = restore_terminal();
    }
}

fn restore_terminal() -> io::Result<()> {
    disable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, LeaveAlternateScreen)?;
    Ok(())
}

/// Run the interactive Ratatui dashboard until the user quits or `shutdown_tx` is triggered.
pub async fn run_tui(
    mut app: TuiApp,
    mut rx: broadcast::Receiver<TapEvent>,
    shutdown_tx: watch::Sender<bool>,
) -> io::Result<()> {
    let mut terminal = TerminalGuard::enter()?;
    let _guard = TerminalGuard;

    run_tui_loop(&mut terminal, &mut app, &mut rx).await?;
    let _ = shutdown_tx.send(true);
    Ok(())
}

async fn run_tui_loop<B: Backend>(
    terminal: &mut Terminal<B>,
    app: &mut TuiApp,
    rx: &mut broadcast::Receiver<TapEvent>,
) -> io::Result<()> {
    loop {
        // Drain all available EventBus events non-blockingly before rendering.
        loop {
            match rx.try_recv() {
                Ok(ev) => app.apply_event(ev),
                Err(broadcast::error::TryRecvError::Lagged(_)) => continue,
                Err(broadcast::error::TryRecvError::Empty) => break,
                Err(broadcast::error::TryRecvError::Closed) => return Ok(()),
            }
        }

        app.tick();
        terminal.draw(|f| app.render(f))?;

        // Poll keyboard input briefly without starving tokio tasks.
        if event::poll(Duration::from_millis(50))? {
            if let Event::Key(key) = event::read()? {
                if app.handle_key(key) {
                    return Ok(());
                }
            }
        } else {
            tokio::task::yield_now().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{NPlusOneAlert, QueryProtocol};
    use chrono::Utc;
    use ratatui::backend::TestBackend;

    #[test]
    fn renders_all_four_tabs_and_help_overlay_without_panic() {
        let mut app = TuiApp::new("127.0.0.1:5433".into(), "127.0.0.1:5432".into(), 100);
        app.apply_event(TapEvent::ConnectionOpened {
            conn_id: 1,
            peer_addr: "127.0.0.1:55555".into(),
            timestamp: Utc::now(),
        });
        app.apply_event(TapEvent::ConnectionReady {
            conn_id: 1,
            user: Some("postgres".into()),
            database: Some("app".into()),
            application_name: Some("api".into()),
            timestamp: Utc::now(),
        });
        app.apply_event(TapEvent::TransactionStateChanged {
            conn_id: 1,
            tx_id: Some(1),
            status: 'T',
            timestamp: Utc::now(),
        });
        app.apply_event(TapEvent::QueryCompleted(Box::new(QueryRecord {
            conn_id: 1,
            seq: 1,
            timestamp: Utc::now(),
            user: Some("postgres".into()),
            database: Some("app".into()),
            application_name: Some("api".into()),
            protocol: QueryProtocol::Extended,
            statement_name: Some("s1".into()),
            raw_sql: "SELECT * FROM orders WHERE id = $1".into(),
            rendered_sql: "SELECT * FROM orders WHERE id = 42".into(),
            fingerprint: "SELECT * FROM orders WHERE id = ?".into(),
            params: vec!["42".into()],
            duration_ms: 150.0,
            rows: 1,
            result_bytes: 64,
            command_tag: Some("SELECT 1".into()),
            error: None,
            in_transaction: true,
            tx_id: Some(1),
            is_slow: true,
            injected_fault: None,
            hints: vec!["SELECT_STAR".into()],
        })));
        app.apply_event(TapEvent::NPlusOneAlert(NPlusOneAlert {
            conn_id: 1,
            timestamp: Utc::now(),
            fingerprint: "SELECT * FROM items WHERE order_id = ?".into(),
            sample_sql: "SELECT * FROM items WHERE order_id = 42".into(),
            count: 7,
            total_duration_ms: 28.0,
            window_ms: 2000,
            in_transaction: true,
            tx_id: Some(1),
        }));

        let backend = TestBackend::new(120, 36);
        let mut terminal = Terminal::new(backend).unwrap();

        for tab in [
            TuiTab::LiveQueries,
            TuiTab::TopFingerprints,
            TuiTab::Alerts,
            TuiTab::Connections,
        ] {
            app.active_tab = tab;
            terminal.draw(|f| app.render(f)).unwrap();
        }

        // Test filter + help overlay + sort key handling
        assert!(!app.handle_key(KeyEvent::from(KeyCode::Char('/'))));
        assert!(!app.handle_key(KeyEvent::from(KeyCode::Char('o'))));
        assert!(!app.handle_key(KeyEvent::from(KeyCode::Enter)));
        assert_eq!(app.filtered_queries().len(), 1);

        assert!(!app.handle_key(KeyEvent::from(KeyCode::Char('?'))));
        assert!(app.show_help);
        terminal.draw(|f| app.render(f)).unwrap();
        assert!(!app.handle_key(KeyEvent::from(KeyCode::Esc)));
        assert!(!app.show_help);

        assert!(app.handle_key(KeyEvent::from(KeyCode::Char('q'))));
    }
}
