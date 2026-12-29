#!/usr/bin/env python3
"""Real PostgreSQL traffic generator for rendering docs/demo.gif via pg-tap."""

import socket
import sys
import threading
import time

import psycopg

PROXY_HOST = "127.0.0.1"
PROXY_PORT = 5433
CONNINFO_API = (
    f"host={PROXY_HOST} port={PROXY_PORT} user=postgres password=postgres "
    "dbname=demo application_name=orders-api sslmode=prefer"
)
CONNINFO_WORKER = (
    f"host={PROXY_HOST} port={PROXY_PORT} user=postgres password=postgres "
    "dbname=demo application_name=billing-worker sslmode=prefer"
)


def wait_for_proxy(timeout: float = 30.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((PROXY_HOST, PROXY_PORT), timeout=0.5):
                return True
        except OSError:
            time.sleep(0.15)
    return False


def seed_database() -> None:
    with psycopg.connect(CONNINFO_API, autocommit=True) as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id INT PRIMARY KEY,
                    email TEXT NOT NULL,
                    active BOOLEAN NOT NULL DEFAULT true
                )
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS orders (
                    id SERIAL PRIMARY KEY,
                    user_id INT NOT NULL,
                    status TEXT NOT NULL,
                    total_cents INT NOT NULL
                )
                """
            )
            cur.execute("TRUNCATE TABLE orders RESTART IDENTITY")
            cur.execute("TRUNCATE TABLE users")
            for uid in range(1, 16):
                cur.execute(
                    "INSERT INTO users (id, email, active) VALUES (%s, %s, %s)",
                    (uid, f"user{uid}@example.com", True),
                    prepare=True,
                )
                cur.execute(
                    "INSERT INTO orders (user_id, status, total_cents) VALUES (%s, %s, %s)",
                    (uid, "paid" if uid % 2 == 0 else "pending", uid * 1250),
                    prepare=True,
                )


def run_billing_worker(stop_event: threading.Event) -> None:
    """Keep a second active connection open with periodic transactions for Tab 4."""
    try:
        with psycopg.connect(CONNINFO_WORKER, autocommit=False) as conn:
            while not stop_event.is_set():
                with conn.cursor() as cur:
                    cur.execute(
                        "SELECT id, total_cents FROM orders WHERE status = %s LIMIT 5",
                        ("pending",),
                        prepare=True,
                    )
                    cur.fetchall()
                # Hold transaction open briefly so Connections tab shows live Tx='T'
                if stop_event.wait(1.8):
                    break
                conn.commit()
                if stop_event.wait(0.4):
                    break
    except Exception:
        pass


def main() -> int:
    if not wait_for_proxy():
        return 1

    # Give the TUI a moment to initialize before bursting queries
    time.sleep(0.3)

    try:
        seed_database()
    except Exception:
        return 0

    stop_event = threading.Event()
    worker = threading.Thread(target=run_billing_worker, args=(stop_event,), daemon=True)
    worker.start()

    try:
        with psycopg.connect(CONNINFO_API, autocommit=False) as conn:
            for round_idx in range(1, 25):
                with conn.cursor() as cur:
                    # 1. Ordinary SELECT
                    cur.execute("SELECT id, email FROM users WHERE active = true LIMIT 5")
                    cur.fetchall()

                    # 2. Extended Query with $1/$2 bind parameter reconstruction
                    cur.execute(
                        "SELECT id, status, total_cents FROM orders WHERE user_id = %s AND status = %s",
                        ((round_idx % 12) + 1, "paid"),
                        prepare=True,
                    )
                    cur.fetchall()

                    # 3. Slow query (> 80ms threshold)
                    if round_idx % 2 == 1:
                        cur.execute(
                            "SELECT pg_sleep(0.12), id, email FROM users WHERE id = %s",
                            ((round_idx % 10) + 1,),
                            prepare=True,
                        )
                        cur.fetchall()

                    # 4. N+1 burst: 12 repeated identical fingerprints inside one transaction
                    for uid in range(1, 13):
                        cur.execute(
                            "SELECT * FROM orders WHERE user_id = %s",
                            (uid,),
                            prepare=True,
                        )
                        cur.fetchall()

                conn.commit()

                # 5. Occasional error SQL (42P01) so Alerts tab shows N+1 + SLOW + ERROR
                if round_idx == 1 or round_idx == 4:
                    try:
                        with conn.cursor() as cur:
                            cur.execute("SELECT * FROM missing_audit_log WHERE id = 1")
                    except psycopg.Error:
                        conn.rollback()

                time.sleep(0.45)
    except Exception:
        # Proxy closed when user quit TUI — exit cleanly
        pass
    finally:
        stop_event.set()
        worker.join(timeout=1.0)

    return 0


if __name__ == "__main__":
    sys.exit(main())
