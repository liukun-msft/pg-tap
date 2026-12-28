use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

use bytes::{Bytes, BytesMut};
use chrono::Utc;
use pgwire_codec::{GSSENC_REQUEST_CODE, SSL_REQUEST_CODE};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};
use tracing::{debug, warn};

use crate::diagnostics::DiagnosticConfig;
use crate::event::{EventBus, TapEvent};
use crate::tap::{ConnectionTap, Direction, TapChunk};

/// Configuration for the transparent PostgreSQL proxy.
#[derive(Debug, Clone)]
pub struct ProxyConfig {
    pub listen: String,
    pub upstream: String,
    pub diagnostics: DiagnosticConfig,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            listen: "127.0.0.1:5433".into(),
            upstream: "127.0.0.1:5432".into(),
            diagnostics: DiagnosticConfig::default(),
        }
    }
}

/// Running TCP proxy handle with bound local address and graceful shutdown support.
pub struct ProxyServer {
    listener: TcpListener,
    local_addr: SocketAddr,
    config: Arc<ProxyConfig>,
    bus: EventBus,
    next_conn_id: Arc<AtomicU64>,
}

impl ProxyServer {
    pub async fn bind(config: ProxyConfig, bus: EventBus) -> io::Result<Self> {
        let listener = TcpListener::bind(&config.listen).await?;
        let local_addr = listener.local_addr()?;
        Ok(Self {
            listener,
            local_addr,
            config: Arc::new(config),
            bus,
            next_conn_id: Arc::new(AtomicU64::new(1)),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Run accept loop until `shutdown` signal becomes `true`.
    pub async fn run(self, mut shutdown: watch::Receiver<bool>) -> io::Result<()> {
        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
                accept_res = self.listener.accept() => {
                    let (client, peer_addr) = accept_res?;
                    let conn_id = self.next_conn_id.fetch_add(1, Ordering::Relaxed);
                    let config = Arc::clone(&self.config);
                    let bus = self.bus.clone();
                    tokio::spawn(async move {
                        if let Err(err) = handle_connection(conn_id, client, peer_addr, config, bus).await {
                            debug!(conn_id, %peer_addr, error = %err, "connection closed with error");
                        }
                    });
                }
            }
        }
        Ok(())
    }
}

async fn handle_connection(
    conn_id: u64,
    mut client: TcpStream,
    peer_addr: SocketAddr,
    config: Arc<ProxyConfig>,
    bus: EventBus,
) -> io::Result<()> {
    let _ = client.set_nodelay(true);

    bus.publish(TapEvent::ConnectionOpened {
        conn_id,
        peer_addr: peer_addr.to_string(),
        timestamp: Utc::now(),
    });

    // Negotiate initial SSLRequest / GSSENCRequest cleanly before opening upstream.
    // Standard PG drivers (tokio-postgres, libpq, psycopg, JDBC) send an 8-byte SSLRequest;
    // replying 'N' lets them fall back smoothly to cleartext so pg-tap can observe traffic zero-intrusion.
    let mut initial_buf = BytesMut::with_capacity(512);
    loop {
        let mut tmp = [0u8; 512];
        let n = client.read(&mut tmp).await?;
        if n == 0 {
            bus.publish(TapEvent::ConnectionClosed {
                conn_id,
                duration_ms: 0.0,
                query_count: 0,
                timestamp: Utc::now(),
            });
            return Ok(());
        }
        initial_buf.extend_from_slice(&tmp[..n]);

        if initial_buf.len() >= 8 {
            let len = i32::from_be_bytes([
                initial_buf[0],
                initial_buf[1],
                initial_buf[2],
                initial_buf[3],
            ]);
            let code = u32::from_be_bytes([
                initial_buf[4],
                initial_buf[5],
                initial_buf[6],
                initial_buf[7],
            ]);
            if len == 8 && (code == SSL_REQUEST_CODE || code == GSSENC_REQUEST_CODE) {
                let _ = initial_buf.split_to(8);
                client.write_all(b"N").await?;
                client.flush().await?;
                // Continue reading the real StartupMessage (if not already coalesced).
                if initial_buf.is_empty() {
                    continue;
                }
            }
            break;
        }
    }

    let mut upstream = TcpStream::connect(&config.upstream).await?;
    let _ = upstream.set_nodelay(true);

    // Decoupled bounded channel for non-blocking protocol observation.
    let (tap_tx, mut tap_rx) = mpsc::channel::<TapChunk>(2048);
    let mut tap = ConnectionTap::new(conn_id, config.diagnostics.clone(), bus.clone());

    let observer_handle = tokio::spawn(async move {
        while let Some(chunk) = tap_rx.recv().await {
            tap.feed(chunk);
        }
        tap.finish(Instant::now());
    });

    // Forward initial startup bytes to upstream and tap them.
    if !initial_buf.is_empty() {
        let initial_bytes = initial_buf.freeze();
        let _ = tap_tx.try_send(TapChunk {
            direction: Direction::FrontendToBackend,
            bytes: initial_bytes.clone(),
            at: Instant::now(),
        });
        upstream.write_all(&initial_bytes).await?;
    }

    let (mut client_read, mut client_write) = client.into_split();
    let (mut upstream_read, mut upstream_write) = upstream.into_split();

    let tx_fe = tap_tx.clone();
    let c2s = tokio::spawn(async move {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            let n = client_read.read(&mut buf).await?;
            if n == 0 {
                let _ = upstream_write.shutdown().await;
                break;
            }
            let at = Instant::now();
            let data = Bytes::copy_from_slice(&buf[..n]);
            if tx_fe
                .try_send(TapChunk {
                    direction: Direction::FrontendToBackend,
                    bytes: data.clone(),
                    at,
                })
                .is_err()
            {
                warn!(conn_id, "tap channel full; dropping frontend tap chunk");
            }
            upstream_write.write_all(&data).await?;
        }
        Ok::<(), io::Error>(())
    });

    let tx_be = tap_tx;
    let s2c = tokio::spawn(async move {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            let n = upstream_read.read(&mut buf).await?;
            if n == 0 {
                let _ = client_write.shutdown().await;
                break;
            }
            let at = Instant::now();
            let data = Bytes::copy_from_slice(&buf[..n]);
            if tx_be
                .try_send(TapChunk {
                    direction: Direction::BackendToFrontend,
                    bytes: data.clone(),
                    at,
                })
                .is_err()
            {
                warn!(conn_id, "tap channel full; dropping backend tap chunk");
            }
            client_write.write_all(&data).await?;
        }
        Ok::<(), io::Error>(())
    });

    let _ = tokio::join!(c2s, s2c);
    // Drop senders so observer task flushes remaining chunks and emits ConnectionClosed.
    let _ = observer_handle.await;

    Ok(())
}
