# pg-tap

[![CI](https://github.com/liukun-msft/pg-tap/actions/workflows/ci.yml/badge.svg)](https://github.com/liukun-msft/pg-tap/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/liukun-msft/pg-tap?label=release)](https://github.com/liukun-msft/pg-tap/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-1.75%2B-orange.svg)](https://www.rust-lang.org/)

**Zero-intrusion PostgreSQL wire-protocol debugging proxy in Rust** — real-time TUI for **slow queries**, **N+1 detection**, **bind parameter reconstruction**, **transaction latency**, **JSONL recording/CI gates**, **fault injection**, and **optional TLS**.

Change **one port** in your PostgreSQL connection string (`5432` → `5433`) to inspect live ORM/driver traffic with zero code changes and zero heavy database log overhead.

![pg-tap TUI demo](docs/demo.gif)

---

## Architecture

```mermaid
flowchart LR
    Client["PG Client / ORM\n(tokio-postgres / libpq / psycopg / JDBC)"]
    subgraph pg-tap ["pg-tap (Single Binary)"]
        Listener["TCP / Optional TLS\nListener (:5433)"]
        Fault["Fault Injector\n(Delay / SQLSTATE)"]
        Tap["Sans-IO Wire Tap\n(pgwire-codec v3.0)"]
        Diag["Diagnostics Engine\n(Slow / N+1 / Bind / Tx)"]
        Bus(("EventBus\n(broadcast)"))
        TUI["Ratatui TUI\n(4 Views + Sparklines)"]
        Rec["JSONL Recorder\n(--record)"]
        Log["Console Logger"]
    end
    Upstream["Upstream PostgreSQL\n(:5432 / Optional TLS)"]

    Client <--> Listener
    Listener <--> Fault
    Fault <--> Upstream
    Listener -. "non-blocking try_send" .-> Tap
    Tap --> Diag --> Bus
    Bus --> TUI
    Bus --> Rec
    Bus --> Log
```

### Workspace Layout

- `crates/pgwire-codec` — Pure **Sans-IO** PostgreSQL Wire Protocol v3.0 incremental decoder/encoder (depends only on `bytes` + `thiserror`, zero `tokio`), with strict length/OOM/NUL/UTF-8 safety checks and `proptest` fuzzing.
- `crates/proxy` (`pg-tap` binary) — Full-duplex `tokio` proxy, non-blocking tap observer, SQL fingerprinter & bind parameter reconstructor, diagnostics engine, fault injector, `tokio-rustls` TLS support, JSONL recorder/analyzer, and `ratatui` TUI.

---

## Quick Start

### Install

```bash
# Option 1: Download a prebuilt binary from GitHub Releases (Linux / macOS / Windows)
# https://github.com/liukun-msft/pg-tap/releases/latest

# Option 2: Install from Git with Cargo
cargo install --git https://github.com/liukun-msft/pg-tap.git pg-tap

# Option 3: Build from a local clone
cargo install --path crates/proxy
```

### Run

```bash
# 1. Start pg-tap with real-time interactive TUI
pg-tap proxy --listen 127.0.0.1:5433 --upstream 127.0.0.1:5432 --tui

# 2. Point your app / psql / ORM at port 5433 (zero code changes)
psql "postgres://postgres:postgres@127.0.0.1:5433/appdb"
```

---

## Core Diagnostic Capabilities

- **Simple (`Q`) & Extended Query (`Parse` + `Bind` + `Execute` + `Sync`) Correlation**: Tracks per-connection prepared statements and portals, reconstructing `$1, $2, ...` bind parameters (including binary Int/Float/Bool/UUID OIDs and non-UTF-8 hex safety) into copy-pasteable SQL. Use `--redact` to mask literals and bind values.
- **SQL Fingerprinting**: Normalizes literals, `$N` placeholders, comments, and `IN (?, ?, ...)` lists into canonical templates (`SELECT * FROM orders WHERE user_id = ?`).
- **Slow Query Detection**: Flags queries exceeding `--slow-ms` (default `100ms`) and tracks P50 / P95 / P99 latencies per fingerprint and globally.
- **Automatic N+1 Detection**: Detects bursts of repeated normalized queries on the same connection within a transaction or sliding window (`--n-plus-one-threshold`, `--n-plus-one-window-ms`).
- **Transaction Lifecycle & Idle-in-Transaction Watchdog**: Tracks `ReadyForQuery` (`I -> T -> I/E`) transitions, total duration, query count, commit vs. rollback, and runs a proactive watchdog (`--idle-in-tx-ms`, default `5000ms`) that fires real-time alerts whenever an open transaction sits idle.
- **SQL Anti-Pattern & Large Result Hints**: Automatically flags `SELECT *`, `UPDATE`/`DELETE` without a `WHERE` clause (`UNBOUNDED_DML`), and large unpaginated result sets (`--large-rows`, default `1000`).
- **Fault Injection**: Test application retry and fallback behavior locally via `--inject-delay-ms 20..120` and `--inject-error-rate 0.1 --inject-error-code 40001`.
- **Optional TLS**: Terminate client TLS (`--tls-cert`, `--tls-key`) and/or upgrade upstream connections (`--upstream-tls`, `--upstream-ca`, `--upstream-tls-insecure`) while still observing decrypted SQL traffic.
- **Declarative Config & Production Limits**: Load settings from `pg-tap.toml` (`--config`, generate via `pg-tap init-config`) with CLI flag override precedence and `--max-connections` protection.

---

## Interactive TUI Views & Shortcuts

Launch with `pg-tap proxy --tui`:

| Tab | View | What You See |
|-----|------|--------------|
| `1` | **Live Queries** | Real-time scrolling SQL stream + Query Inspector (Reconstructed SQL, Template SQL, Bind Params, Error details) |
| `2` | **Top Fingerprints** | Normalized SQL leaderboard with Count, Errors, Total ms, P50/P95/P99 + slowest sample SQL |
| `3` | **Alerts** | Consolidated N+1, Slow Query, Error, and Idle-in-Transaction alerts |
| `4` | **Connections & Transactions** | Active clients (`user`, `database`, `app`, live `I`/`T`/`E` status, tx duration) + completed transaction log |

**Keybindings**: `1`-`4` / `Tab` switch views · `j`/`k`/`↑`/`↓` navigate · `/` filter live queries · `p`/`Space` pause/resume · `s` cycle fingerprint sort · `c` clear · `?` help overlay · `q`/`Ctrl+C` quit.

---

## Recording & Offline CI Quality Gates

Record integration-test traffic to JSONL and fail CI automatically on N+1 regressions or P99 latency spikes:

```bash
# Record traffic during integration tests
pg-tap proxy --listen 127.0.0.1:5433 --upstream 127.0.0.1:5432 --record traffic.jsonl --redact

# Analyze and enforce CI gates (exit code 2 on violation)
pg-tap analyze traffic.jsonl \
  --sort p99 \
  --top 20 \
  --fail-on-n-plus-one \
  --max-p99-ms 150 \
  --max-errors 0

# Or emit machine-readable JSON
pg-tap analyze traffic.jsonl --json

# Compare baseline (main) vs candidate (PR) recordings for P99 & N+1 regressions
pg-tap diff baseline.jsonl candidate.jsonl \
  --regression-pct 20 \
  --min-delta-ms 5 \
  --fail-on-regression
```

---

## CLI Reference

```text
pg-tap proxy [OPTIONS]
  --config <PATH>                   Load TOML configuration file (CLI flags override)
  --listen <ADDR>                   Local listen address [default: 127.0.0.1:5433]
  --upstream <ADDR>                 Upstream PostgreSQL address [default: 127.0.0.1:5432]
  --max-connections <N>             Max concurrent proxied connections [default: 1024]
  --slow-ms <MS>                    Slow query threshold in ms [default: 100]
  --n-plus-one-threshold <N>        Repeated fingerprint count to trigger N+1 [default: 5]
  --n-plus-one-window-ms <MS>       Sliding window for N+1 detection [default: 2000]
  --idle-in-tx-ms <MS>              Idle-in-transaction watchdog threshold [default: 5000]
  --large-rows <N>                  Large result set warning threshold [default: 1000]
  --tui                             Launch interactive Ratatui dashboard
  --redact                          Redact literal and bind values
  --record <PATH>                   Record all events to a JSONL file
  --inject-delay-ms <MS|MIN..MAX>   Inject fixed or random latency before queries
  --inject-error-rate <0.0..1.0>    Inject PostgreSQL ErrorResponse at given probability
  --inject-error-code <SQLSTATE>    SQLSTATE for injected errors [default: 40001]
  --tls-cert <PEM>                  Client-facing TLS certificate
  --tls-key <PEM>                   Client-facing TLS private key
  --upstream-tls                    Upgrade upstream connection via SSLRequest -> 'S'
  --upstream-ca <PEM>               Custom CA bundle for upstream TLS verification
  --upstream-tls-insecure           Skip upstream TLS certificate verification

pg-tap analyze <PATH.JSONL> [OPTIONS]
  --top <N>                         Max fingerprints/transactions to show [default: 20]
  --sort <total|p99|count|max>      Sort key for top fingerprints [default: total]
  --json                            Output structured JSON report
  --fail-on-n-plus-one              Fail (exit 2) if any N+1 alert exists
  --max-p99-ms <MS>                 Fail (exit 2) if global P99 exceeds limit
  --max-errors <N>                  Fail (exit 2) if total errors exceed limit

pg-tap diff <BASELINE.JSONL> <CANDIDATE.JSONL> [OPTIONS]
  --regression-pct <PCT>            P99 % increase threshold [default: 20.0]
  --min-delta-ms <MS>               Minimum absolute P99 increase in ms [default: 5.0]
  --json                            Output structured JSON diff report
  --fail-on-regression              Fail (exit 2) on P99 regression or new N+1

pg-tap init-config [--output pg-tap.toml] [--force]
```

---

## Sister Projects

Part of a family of Sans-IO Rust protocol engines & developer tools:

- **[liukun-msft/pg-tap](https://github.com/liukun-msft/pg-tap)** — Zero-intrusion PostgreSQL wire-protocol debugging proxy & real-time TUI in Rust *(this repo)*
- **[liukun-msft/mqtt-in-rust](https://github.com/liukun-msft/mqtt-in-rust)** — High-performance MQTT broker & Sans-IO codec in Rust
- **[liukun-msft/amqp-in-rust](https://github.com/liukun-msft/amqp-in-rust)** — AMQP 0-9-1 broker & Sans-IO wire protocol codec in Rust

## License

MIT — see [LICENSE](LICENSE).
