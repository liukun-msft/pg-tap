use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use chrono::Utc;
use pgwire_codec::{
    encode_startup_frame, StartupFrame, TransactionStatus, CANCEL_REQUEST_CODE,
    DEFAULT_MAX_MESSAGE_SIZE, GSSENC_REQUEST_CODE, SSL_REQUEST_CODE,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch, Mutex, Semaphore};
use tracing::{debug, warn};

use crate::diagnostics::DiagnosticConfig;
use crate::event::{EventBus, TapEvent};
use crate::fault::FaultConfig;
use crate::tap::{ConnectionTap, Direction, TapChunk};
use crate::tls::{server_name_for_upstream, ProxyStream, TlsContext, TlsOptions};

/// Configuration for the transparent PostgreSQL proxy.
#[derive(Debug, Clone)]
pub struct ProxyConfig {
    pub listen: String,
    pub upstream: String,
    pub max_connections: usize,
    pub diagnostics: DiagnosticConfig,
    pub fault: FaultConfig,
    pub tls: TlsOptions,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            listen: "127.0.0.1:5433".into(),
            upstream: "127.0.0.1:5432".into(),
            max_connections: 1024,
            diagnostics: DiagnosticConfig::default(),
            fault: FaultConfig::default(),
            tls: TlsOptions::default(),
        }
    }
}

/// Running TCP proxy handle with bound local address and graceful shutdown support.
pub struct ProxyServer {
    listener: TcpListener,
    local_addr: SocketAddr,
    config: Arc<ProxyConfig>,
    tls_ctx: Arc<TlsContext>,
    bus: EventBus,
    next_conn_id: Arc<AtomicU64>,
    conn_limit: Arc<Semaphore>,
}

impl ProxyServer {
    pub async fn bind(config: ProxyConfig, bus: EventBus) -> io::Result<Self> {
        let tls_ctx = TlsContext::from_options(&config.tls)?;
        let listener = TcpListener::bind(&config.listen).await?;
        let local_addr = listener.local_addr()?;
        let limit = config.max_connections.max(1);
        Ok(Self {
            listener,
            local_addr,
            config: Arc::new(config),
            tls_ctx: Arc::new(tls_ctx),
            bus,
            next_conn_id: Arc::new(AtomicU64::new(1)),
            conn_limit: Arc::new(Semaphore::new(limit)),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Run accept loop until `shutdown` signal becomes `true`, then drain active connections gracefully.
    pub async fn run(self, mut shutdown: watch::Receiver<bool>) -> io::Result<()> {
        let mut active_tasks = tokio::task::JoinSet::new();

        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
                Some(_) = active_tasks.join_next(), if !active_tasks.is_empty() => {}
                accept_res = self.listener.accept() => {
                    let (client, peer_addr) = accept_res?;
                    let Ok(permit) = Arc::clone(&self.conn_limit).try_acquire_owned() else {
                        warn!(%peer_addr, max = self.config.max_connections, "max_connections reached; rejecting client");
                        drop(client);
                        continue;
                    };
                    let conn_id = self.next_conn_id.fetch_add(1, Ordering::Relaxed);
                    let config = Arc::clone(&self.config);
                    let tls_ctx = Arc::clone(&self.tls_ctx);
                    let bus = self.bus.clone();
                    active_tasks.spawn(async move {
                        let _permit = permit;
                        if let Err(err) =
                            handle_connection(conn_id, client, peer_addr, config, tls_ctx, bus).await
                        {
                            debug!(conn_id, %peer_addr, error = %err, "connection closed with error");
                        }
                    });
                }
            }
        }

        // Briefly wait for in-flight connections to finish flushing observer events cleanly.
        let drain_deadline = Duration::from_millis(500);
        let _ = tokio::time::timeout(drain_deadline, async {
            while active_tasks.join_next().await.is_some() {}
        })
        .await;
        active_tasks.abort_all();

        Ok(())
    }
}

async fn handle_connection(
    conn_id: u64,
    mut raw_client: TcpStream,
    peer_addr: SocketAddr,
    config: Arc<ProxyConfig>,
    tls_ctx: Arc<TlsContext>,
    bus: EventBus,
) -> io::Result<()> {
    let _ = raw_client.set_nodelay(true);

    bus.publish(TapEvent::ConnectionOpened {
        conn_id,
        peer_addr: peer_addr.to_string(),
        timestamp: Utc::now(),
    });

    // Step 1: Handle pre-startup SSLRequest / GSSENCRequest over raw TCP before optional TLS accept.
    let mut initial_buf = BytesMut::with_capacity(512);
    let mut client = loop {
        let mut tmp = [0u8; 512];
        let n = raw_client.read(&mut tmp).await?;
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

            if len == 8 && code == SSL_REQUEST_CODE {
                let _ = initial_buf.split_to(8);
                if let Some(acceptor) = &tls_ctx.acceptor {
                    raw_client.write_all(b"S").await?;
                    raw_client.flush().await?;
                    let tls = acceptor.accept(raw_client).await?;
                    break ProxyStream::ServerTls(Box::new(tls));
                } else {
                    raw_client.write_all(b"N").await?;
                    raw_client.flush().await?;
                    if initial_buf.is_empty() {
                        continue;
                    }
                }
            } else if len == 8 && code == GSSENC_REQUEST_CODE {
                let _ = initial_buf.split_to(8);
                raw_client.write_all(b"N").await?;
                raw_client.flush().await?;
                if initial_buf.is_empty() {
                    continue;
                }
            }

            break ProxyStream::Plain(raw_client);
        }
    };

    // Ensure the full StartupMessage (or CancelRequest) is buffered before post-startup forwarding.
    if initial_buf.is_empty() {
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
    }

    while initial_buf.len() < 4 {
        let mut tmp = [0u8; 64];
        let n = client.read(&mut tmp).await?;
        if n == 0 {
            break;
        }
        initial_buf.extend_from_slice(&tmp[..n]);
    }
    let mut is_cancel_request = false;
    if initial_buf.len() >= 4 {
        let frame_len = i32::from_be_bytes([
            initial_buf[0],
            initial_buf[1],
            initial_buf[2],
            initial_buf[3],
        ]);
        if frame_len >= 8 && (frame_len as usize) <= DEFAULT_MAX_MESSAGE_SIZE {
            let target = frame_len as usize;
            while initial_buf.len() < target {
                let mut tmp = [0u8; 512];
                let n = client.read(&mut tmp).await?;
                if n == 0 {
                    break;
                }
                initial_buf.extend_from_slice(&tmp[..n]);
            }
            if initial_buf.len() >= 8 {
                let code = u32::from_be_bytes([
                    initial_buf[4],
                    initial_buf[5],
                    initial_buf[6],
                    initial_buf[7],
                ]);
                is_cancel_request = code == CANCEL_REQUEST_CODE;
            }
        }
    }

    // Step 2: Connect to upstream PostgreSQL and optionally upgrade to TLS via SSLRequest -> 'S'.
    let mut raw_upstream = TcpStream::connect(&config.upstream).await?;
    let _ = raw_upstream.set_nodelay(true);

    let mut upstream = if let Some(connector) = &tls_ctx.connector {
        let mut ssl_req = BytesMut::with_capacity(8);
        encode_startup_frame(&StartupFrame::SslRequest, &mut ssl_req);
        raw_upstream.write_all(&ssl_req).await?;
        raw_upstream.flush().await?;

        let mut resp = [0u8; 1];
        raw_upstream.read_exact(&mut resp).await?;
        if resp[0] != b'S' {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                format!(
                    "upstream {} refused TLS upgrade (replied '{}')",
                    config.upstream, resp[0] as char
                ),
            ));
        }
        let sni =
            server_name_for_upstream(&config.upstream, tls_ctx.upstream_server_name.as_deref())?;
        let tls = connector.connect(sni, raw_upstream).await?;
        ProxyStream::ClientTls(Box::new(tls))
    } else {
        ProxyStream::Plain(raw_upstream)
    };

    // Step 3: Spawn decoupled non-blocking protocol observer with active Idle-in-Transaction watchdog.
    let (tap_tx, mut tap_rx) = mpsc::channel::<TapChunk>(2048);
    let idle_tx_ms = config.diagnostics.idle_in_tx_ms;
    let mut tap = ConnectionTap::new(conn_id, config.diagnostics.clone(), bus.clone());

    let observer_handle = tokio::spawn(async move {
        let tick_ms = if idle_tx_ms > 0 {
            (idle_tx_ms / 4).clamp(25, 1000)
        } else {
            1000
        };
        let mut watchdog = tokio::time::interval(Duration::from_millis(tick_ms));
        watchdog.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                maybe_chunk = tap_rx.recv() => {
                    match maybe_chunk {
                        Some(chunk) => tap.feed(chunk),
                        None => break,
                    }
                }
                _ = watchdog.tick(), if idle_tx_ms > 0 => {
                    tap.check_idle_transaction(Instant::now());
                }
            }
        }
        tap.finish(Instant::now());
    });

    let startup_len = if initial_buf.len() >= 4 {
        let fl = i32::from_be_bytes([
            initial_buf[0],
            initial_buf[1],
            initial_buf[2],
            initial_buf[3],
        ]);
        if fl >= 8 && (fl as usize) <= initial_buf.len() {
            fl as usize
        } else {
            initial_buf.len()
        }
    } else {
        initial_buf.len()
    };

    let startup_bytes = initial_buf.split_to(startup_len).freeze();
    if !startup_bytes.is_empty() {
        let _ = tap_tx.try_send(TapChunk {
            direction: Direction::FrontendToBackend,
            bytes: startup_bytes.clone(),
            at: Instant::now(),
            injected_fault: None,
        });
        upstream.write_all(&startup_bytes).await?;
        upstream.flush().await?;
    }

    if is_cancel_request {
        let _ = upstream.shutdown().await;
        drop(tap_tx);
        let _ = observer_handle.await;
        return Ok(());
    }

    let (client_read, client_write) = tokio::io::split(client);
    let (upstream_read, upstream_write) = tokio::io::split(upstream);
    let client_write = Arc::new(Mutex::new(client_write));
    let tx_status = Arc::new(AtomicU8::new(b'I'));

    let c2s = tokio::spawn(forward_client_to_upstream(
        conn_id,
        client_read,
        upstream_write,
        Arc::clone(&client_write),
        tap_tx.clone(),
        config.fault.clone(),
        Arc::clone(&tx_status),
        initial_buf,
    ));

    let s2c = tokio::spawn(forward_upstream_to_client(
        conn_id,
        upstream_read,
        client_write,
        tap_tx,
        tx_status,
    ));

    let _ = tokio::join!(c2s, s2c);
    let _ = observer_handle.await;

    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn forward_client_to_upstream(
    conn_id: u64,
    mut client_read: ReadHalf<ProxyStream>,
    mut upstream_write: WriteHalf<ProxyStream>,
    client_write: Arc<Mutex<WriteHalf<ProxyStream>>>,
    tap_tx: mpsc::Sender<TapChunk>,
    fault: FaultConfig,
    tx_status: Arc<AtomicU8>,
    mut pending: BytesMut,
) -> io::Result<()> {
    let mut buf = vec![0u8; 16 * 1024];

    if !fault.is_enabled() {
        if !pending.is_empty() {
            let data = pending.split().freeze();
            let _ = tap_tx.try_send(TapChunk {
                direction: Direction::FrontendToBackend,
                bytes: data.clone(),
                at: Instant::now(),
                injected_fault: None,
            });
            upstream_write.write_all(&data).await?;
        }
        loop {
            let n = client_read.read(&mut buf).await?;
            if n == 0 {
                let _ = upstream_write.shutdown().await;
                break;
            }
            let at = Instant::now();
            let data = Bytes::copy_from_slice(&buf[..n]);
            if tap_tx
                .try_send(TapChunk {
                    direction: Direction::FrontendToBackend,
                    bytes: data.clone(),
                    at,
                    injected_fault: None,
                })
                .is_err()
            {
                warn!(conn_id, "tap channel full; dropping frontend tap chunk");
            }
            upstream_write.write_all(&data).await?;
        }
        return Ok(());
    }

    // Fault-injection-aware framing path: cleanly applies delay and/or PG ErrorResponse injection.
    let mut extended_batch = BytesMut::new();
    let mut batch_has_execute = false;
    let mut batch_has_parse = false;

    loop {
        while let Some((tag, raw_frame)) = try_take_tagged_frame(&mut pending) {
            match tag {
                b'Q' => {
                    if !extended_batch.is_empty() {
                        flush_to_upstream(&mut extended_batch, &tap_tx, &mut upstream_write)
                            .await?;
                        batch_has_execute = false;
                        batch_has_parse = false;
                    }
                    let started = Instant::now();
                    if let Some(delay) = fault.delay {
                        tokio::time::sleep(delay.sample()).await;
                    }
                    if fault.should_inject_error() {
                        inject_pg_error(
                            &raw_frame,
                            started,
                            &fault,
                            &tx_status,
                            &tap_tx,
                            &client_write,
                        )
                        .await?;
                    } else {
                        let _ = tap_tx.try_send(TapChunk {
                            direction: Direction::FrontendToBackend,
                            bytes: raw_frame.clone(),
                            at: started,
                            injected_fault: None,
                        });
                        upstream_write.write_all(&raw_frame).await?;
                        upstream_write.flush().await?;
                    }
                }
                b'P' | b'B' | b'D' | b'E' | b'C' | b'H' => {
                    if tag == b'E' {
                        batch_has_execute = true;
                    }
                    if tag == b'P' {
                        batch_has_parse = true;
                    }
                    extended_batch.extend_from_slice(&raw_frame);
                    if tag == b'H' && !batch_has_execute {
                        flush_to_upstream(&mut extended_batch, &tap_tx, &mut upstream_write)
                            .await?;
                        batch_has_parse = false;
                    }
                }
                b'S' => {
                    extended_batch.extend_from_slice(&raw_frame);
                    let batch = extended_batch.split().freeze();
                    let can_inject = batch_has_execute && !batch_has_parse;
                    let had_execute = batch_has_execute;
                    batch_has_execute = false;
                    batch_has_parse = false;

                    let started = Instant::now();
                    if had_execute {
                        if let Some(delay) = fault.delay {
                            tokio::time::sleep(delay.sample()).await;
                        }
                    }
                    if can_inject && fault.should_inject_error() {
                        inject_pg_error(
                            &batch,
                            started,
                            &fault,
                            &tx_status,
                            &tap_tx,
                            &client_write,
                        )
                        .await?;
                    } else {
                        let _ = tap_tx.try_send(TapChunk {
                            direction: Direction::FrontendToBackend,
                            bytes: batch.clone(),
                            at: started,
                            injected_fault: None,
                        });
                        upstream_write.write_all(&batch).await?;
                        upstream_write.flush().await?;
                    }
                }
                _ => {
                    if !extended_batch.is_empty() {
                        flush_to_upstream(&mut extended_batch, &tap_tx, &mut upstream_write)
                            .await?;
                        batch_has_execute = false;
                        batch_has_parse = false;
                    }
                    let _ = tap_tx.try_send(TapChunk {
                        direction: Direction::FrontendToBackend,
                        bytes: raw_frame.clone(),
                        at: Instant::now(),
                        injected_fault: None,
                    });
                    upstream_write.write_all(&raw_frame).await?;
                }
            }
        }

        let n = client_read.read(&mut buf).await?;
        if n == 0 {
            if !extended_batch.is_empty() {
                let _ = flush_to_upstream(&mut extended_batch, &tap_tx, &mut upstream_write).await;
            }
            if !pending.is_empty() {
                let _ = upstream_write.write_all(&pending).await;
            }
            let _ = upstream_write.shutdown().await;
            break;
        }
        pending.extend_from_slice(&buf[..n]);
    }

    Ok(())
}

async fn flush_to_upstream(
    batch: &mut BytesMut,
    tap_tx: &mpsc::Sender<TapChunk>,
    upstream_write: &mut WriteHalf<ProxyStream>,
) -> io::Result<()> {
    let data = batch.split().freeze();
    let _ = tap_tx.try_send(TapChunk {
        direction: Direction::FrontendToBackend,
        bytes: data.clone(),
        at: Instant::now(),
        injected_fault: None,
    });
    upstream_write.write_all(&data).await?;
    upstream_write.flush().await?;
    Ok(())
}

async fn inject_pg_error(
    client_frame: &Bytes,
    started: Instant,
    fault: &FaultConfig,
    tx_status: &Arc<AtomicU8>,
    tap_tx: &mpsc::Sender<TapChunk>,
    client_write: &Arc<Mutex<WriteHalf<ProxyStream>>>,
) -> io::Result<()> {
    let status = TransactionStatus::from_u8(tx_status.load(Ordering::Relaxed))
        .unwrap_or(TransactionStatus::Idle);
    let err_bytes = fault.build_error_response_bytes(status).freeze();

    let _ = tap_tx.try_send(TapChunk {
        direction: Direction::FrontendToBackend,
        bytes: client_frame.clone(),
        at: started,
        injected_fault: None,
    });
    let _ = tap_tx.try_send(TapChunk {
        direction: Direction::BackendToFrontend,
        bytes: err_bytes.clone(),
        at: Instant::now(),
        injected_fault: Some(format!("error:{}", fault.error_code)),
    });

    let mut cw = client_write.lock().await;
    cw.write_all(&err_bytes).await?;
    cw.flush().await?;
    Ok(())
}

fn try_take_tagged_frame(buf: &mut BytesMut) -> Option<(u8, Bytes)> {
    if buf.len() < 5 {
        return None;
    }
    let tag = buf[0];
    let len = i32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]);
    if len < 4 || (len as usize) > DEFAULT_MAX_MESSAGE_SIZE {
        return None;
    }
    let total = 1 + len as usize;
    if buf.len() < total {
        return None;
    }
    let frame = buf.split_to(total).freeze();
    Some((tag, frame))
}

async fn forward_upstream_to_client(
    conn_id: u64,
    mut upstream_read: ReadHalf<ProxyStream>,
    client_write: Arc<Mutex<WriteHalf<ProxyStream>>>,
    tap_tx: mpsc::Sender<TapChunk>,
    tx_status: Arc<AtomicU8>,
) -> io::Result<()> {
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        let n = upstream_read.read(&mut buf).await?;
        if n == 0 {
            let mut cw = client_write.lock().await;
            let _ = cw.shutdown().await;
            break;
        }
        let at = Instant::now();
        let data = Bytes::copy_from_slice(&buf[..n]);

        if data.len() >= 6 {
            let tail = &data[data.len() - 6..];
            if tail[0] == b'Z'
                && tail[1..5] == [0, 0, 0, 5]
                && matches!(tail[5], b'I' | b'T' | b'E')
            {
                tx_status.store(tail[5], Ordering::Relaxed);
            }
        }

        if tap_tx
            .try_send(TapChunk {
                direction: Direction::BackendToFrontend,
                bytes: data.clone(),
                at,
                injected_fault: None,
            })
            .is_err()
        {
            warn!(conn_id, "tap channel full; dropping backend tap chunk");
        }
        let mut cw = client_write.lock().await;
        cw.write_all(&data).await?;
    }
    Ok(())
}
