# Changelog

All notable changes to `pg-tap` are documented in this file.

## [1.0.0] - 2026-12-28

### Added
- **Declarative TOML Configuration**: `--config pg-tap.toml` with CLI override precedence and `pg-tap init-config` starter generator.
- **Performance Regression Diffing**: `pg-tap diff <baseline.jsonl> <candidate.jsonl>` comparing P50/P95/P99 latency deltas, per-fingerprint regressions/improvements, and newly introduced N+1 patterns with `--json` and `--fail-on-regression` CI gate.
- **Active Idle-in-Transaction Watchdog**: `--idle-in-tx-ms` real-time per-connection watchdog emitting `IdleInTransactionAlert` events while open transactions sit idle.
- **SQL Anti-Pattern & Large Result Diagnostics**: Automatic `SELECT_STAR`, `UNBOUNDED_DML` (UPDATE/DELETE without WHERE), and `LARGE_RESULT_SET` (`--large-rows`) hints surfaced in TUI Query Inspector, console logger, and JSONL recordings.
- **Production Proxy Hardening**: `--max-connections` semaphore enforcement, graceful shutdown draining, `CancelRequest` telemetry, and `NotificationResponse` (`LISTEN`/`NOTIFY`) observability.

## [0.3.0] - 2026-12-28

### Added
- **Interactive Ratatui TUI (`--tui`)**: Decoupled 4-view real-time observability dashboard (Live Queries + Query Inspector, Top Fingerprints, Alerts, Connections & Transactions), 60s QPS & latency sparklines, live `/` filtering, pause/clear/sort shortcuts, `?` help overlay, and panic-safe terminal restoration.
- **CI/Release Automation & Docs**: GitHub Actions CI & cross-platform Release workflows, `README.md` with Mermaid architecture diagram, and `docs/demo.tape` VHS demo script.

## [0.2.0] - 2026-12-28

### Added
- **JSONL Recording & Offline Analyzer**: `--record <path.jsonl>` and `pg-tap analyze <path.jsonl>` with Top slow fingerprints, N+1 report, error summary, slowest transactions, `--json`, and CI gates (`--fail-on-n-plus-one`, `--max-p99-ms`, `--max-errors`).
- **Fault Injection**: `--inject-delay-ms` (fixed or `MIN..MAX` range) and `--inject-error-rate` + `--inject-error-code` returning standard PostgreSQL `ErrorResponse` frames on Simple and Extended queries.
- **Optional TLS (`tokio-rustls`)**: Client TLS termination (`--tls-cert`/`--tls-key`) and upstream TLS upgrade (`--upstream-tls`, `--upstream-ca`, `--upstream-tls-insecure`).

## [0.1.0] - 2026-12-28

### Added
- **Sans-IO `pgwire-codec` Crate**: Pure PostgreSQL Wire Protocol v3.0 incremental decoder/encoder (`bytes` + `thiserror`, zero `tokio`) with OOM/length/NUL/UTF-8 safety checks and `proptest` fuzzing.
- **Transparent Proxy & Core Diagnostics MVP**: Full-duplex TCP proxy with `SSLRequest -> 'N'` negotiation, Simple & Extended Query correlation, `$1/$2` bind parameter reconstruction & `--redact` masking, SQL fingerprinter, Slow Query & N+1 detection, transaction lifecycle tracking, and zero-Docker `tokio-postgres` E2E tests.
