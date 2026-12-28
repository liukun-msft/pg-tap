use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use pgwire_codec::{
    encode_backend_message, AuthMethod, BackendMessage, DescribeTarget, ErrorFields,
    FieldDescription, FormatCode, FrontendDecoder, FrontendFrame, FrontendMessage, StartupFrame,
    TransactionStatus,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio_rustls::TlsAcceptor;

/// Lightweight in-process Mock PostgreSQL v3.0 server for zero-Docker E2E testing with `tokio-postgres`.
pub struct MockPgServer {
    addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
}

impl MockPgServer {
    pub async fn start() -> io::Result<Self> {
        Self::start_inner(None).await
    }

    #[allow(dead_code)]
    pub async fn start_with_tls(acceptor: TlsAcceptor) -> io::Result<Self> {
        Self::start_inner(Some(acceptor)).await
    }

    async fn start_inner(tls_acceptor: Option<TlsAcceptor>) -> io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    res = listener.accept() => {
                        let Ok((stream, _)) = res else { break };
                        let acceptor = tls_acceptor.clone();
                        tokio::spawn(async move {
                            let _ = accept_and_serve(stream, acceptor).await;
                        });
                    }
                }
            }
        });

        Ok(Self { addr, shutdown_tx })
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }
}

impl Drop for MockPgServer {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
    }
}

#[derive(Clone)]
struct Stmt {
    query: String,
    param_oids: Vec<u32>,
}

#[derive(Clone)]
struct Portal {
    query: String,
    result_formats: Vec<FormatCode>,
}

async fn accept_and_serve(
    mut stream: TcpStream,
    tls_acceptor: Option<TlsAcceptor>,
) -> io::Result<()> {
    if let Some(acceptor) = tls_acceptor {
        let mut head = [0u8; 8];
        stream.read_exact(&mut head).await?;
        let len = i32::from_be_bytes([head[0], head[1], head[2], head[3]]);
        let code = u32::from_be_bytes([head[4], head[5], head[6], head[7]]);
        if len == 8 && code == pgwire_codec::SSL_REQUEST_CODE {
            stream.write_all(b"S").await?;
            stream.flush().await?;
            let tls_stream = acceptor.accept(stream).await?;
            return serve_pg_conn(tls_stream, BytesMut::new()).await;
        }
        let mut initial = BytesMut::with_capacity(64);
        initial.extend_from_slice(&head);
        return serve_pg_conn(stream, initial).await;
    }
    serve_pg_conn(stream, BytesMut::new()).await
}

async fn serve_pg_conn<S>(mut stream: S, mut rx: BytesMut) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut decoder = FrontendDecoder::default();
    let mut out = BytesMut::with_capacity(4096);
    let mut tx_status = TransactionStatus::Idle;
    let mut statements: HashMap<String, Stmt> = HashMap::new();
    let mut portals: HashMap<String, Portal> = HashMap::new();
    let mut tmp = [0u8; 4096];

    loop {
        if rx.is_empty() {
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                break;
            }
            rx.extend_from_slice(&tmp[..n]);
        }

        while let Ok(Some(frame)) = decoder.decode(&mut rx) {
            match frame {
                FrontendFrame::Startup(sf) => match sf {
                    StartupFrame::SslRequest | StartupFrame::GssEncRequest => {
                        stream.write_all(b"N").await?;
                    }
                    StartupFrame::CancelRequest { .. } => {
                        return Ok(());
                    }
                    StartupFrame::StartupMessage { .. } => {
                        encode_backend_message(
                            &BackendMessage::Authentication(AuthMethod::Ok),
                            &mut out,
                        );
                        for (k, v) in [
                            ("server_version", "16.4"),
                            ("client_encoding", "UTF8"),
                            ("DateStyle", "ISO, MDY"),
                            ("integer_datetimes", "on"),
                        ] {
                            encode_backend_message(
                                &BackendMessage::ParameterStatus {
                                    name: k.into(),
                                    value: v.into(),
                                },
                                &mut out,
                            );
                        }
                        encode_backend_message(
                            &BackendMessage::BackendKeyData {
                                pid: 1001,
                                secret_key: 4242,
                            },
                            &mut out,
                        );
                        encode_backend_message(&BackendMessage::ReadyForQuery(tx_status), &mut out);
                        stream.write_all(&out).await?;
                        out.clear();
                    }
                },
                FrontendFrame::Message(msg) => match msg {
                    FrontendMessage::Query(sql) => {
                        handle_simple_query(&sql, &mut tx_status, &mut out).await;
                        encode_backend_message(&BackendMessage::ReadyForQuery(tx_status), &mut out);
                        stream.write_all(&out).await?;
                        out.clear();
                    }
                    FrontendMessage::Parse {
                        name,
                        query,
                        param_types,
                    } => {
                        let inferred = infer_param_oids(&query, &param_types);
                        statements.insert(
                            name,
                            Stmt {
                                query,
                                param_oids: inferred,
                            },
                        );
                        encode_backend_message(&BackendMessage::ParseComplete, &mut out);
                    }
                    FrontendMessage::Describe { target, name } => {
                        let query_and_oids = match target {
                            DescribeTarget::Statement => statements
                                .get(&name)
                                .map(|s| (s.query.clone(), s.param_oids.clone())),
                            DescribeTarget::Portal => {
                                portals.get(&name).map(|p| (p.query.clone(), vec![]))
                            }
                        };
                        if let Some((q, oids)) = query_and_oids {
                            if target == DescribeTarget::Statement {
                                encode_backend_message(
                                    &BackendMessage::ParameterDescription(oids),
                                    &mut out,
                                );
                            }
                            if is_returning_query(&q) {
                                encode_backend_message(
                                    &BackendMessage::RowDescription(standard_fields(
                                        FormatCode::Text,
                                    )),
                                    &mut out,
                                );
                            } else {
                                encode_backend_message(&BackendMessage::NoData, &mut out);
                            }
                        } else {
                            encode_backend_message(&BackendMessage::NoData, &mut out);
                        }
                    }
                    FrontendMessage::Bind {
                        portal,
                        statement,
                        result_formats,
                        ..
                    } => {
                        let q = statements
                            .get(&statement)
                            .map(|s| s.query.clone())
                            .unwrap_or_default();
                        portals.insert(
                            portal,
                            Portal {
                                query: q,
                                result_formats,
                            },
                        );
                        encode_backend_message(&BackendMessage::BindComplete, &mut out);
                    }
                    FrontendMessage::Execute { portal, .. } => {
                        if let Some(p) = portals.get(&portal).cloned() {
                            execute_query(&p.query, &p.result_formats, &mut tx_status, &mut out)
                                .await;
                        } else {
                            encode_backend_message(
                                &BackendMessage::ErrorResponse(ErrorFields::new(
                                    "ERROR",
                                    "34000",
                                    format!("portal \"{portal}\" does not exist"),
                                )),
                                &mut out,
                            );
                        }
                    }
                    FrontendMessage::Close { target, name } => {
                        match target {
                            DescribeTarget::Statement => {
                                statements.remove(&name);
                            }
                            DescribeTarget::Portal => {
                                portals.remove(&name);
                            }
                        }
                        encode_backend_message(&BackendMessage::CloseComplete, &mut out);
                    }
                    FrontendMessage::Sync => {
                        encode_backend_message(&BackendMessage::ReadyForQuery(tx_status), &mut out);
                        stream.write_all(&out).await?;
                        out.clear();
                    }
                    FrontendMessage::Flush => {
                        if !out.is_empty() {
                            stream.write_all(&out).await?;
                            out.clear();
                        }
                    }
                    FrontendMessage::Terminate => {
                        return Ok(());
                    }
                    _ => {}
                },
            }
        }

        if !rx.is_empty() {
            // Incomplete frame; read more bytes.
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                break;
            }
            rx.extend_from_slice(&tmp[..n]);
        }
    }

    Ok(())
}

async fn handle_simple_query(sql: &str, tx_status: &mut TransactionStatus, out: &mut BytesMut) {
    for stmt in sql.split(';') {
        let trimmed = stmt.trim();
        if trimmed.is_empty() {
            continue;
        }
        execute_query(trimmed, &[FormatCode::Text], tx_status, out).await;
    }
}

async fn execute_query(
    sql: &str,
    result_formats: &[FormatCode],
    tx_status: &mut TransactionStatus,
    out: &mut BytesMut,
) {
    let upper = sql.trim().to_ascii_uppercase();

    if upper.contains("SLOW_QUERY") {
        tokio::time::sleep(Duration::from_millis(65)).await;
    }

    if upper.contains("FAIL_SQL") {
        if *tx_status == TransactionStatus::InTransaction {
            *tx_status = TransactionStatus::FailedTransaction;
        }
        encode_backend_message(
            &BackendMessage::ErrorResponse(
                ErrorFields::new(
                    "ERROR",
                    "42P01",
                    "relation \"missing_table\" does not exist",
                )
                .with_detail("mock upstream error"),
            ),
            out,
        );
        return;
    }

    if upper.starts_with("BEGIN") || upper.starts_with("START TRANSACTION") {
        *tx_status = TransactionStatus::InTransaction;
        encode_backend_message(&BackendMessage::CommandComplete("BEGIN".into()), out);
        return;
    }
    if upper.starts_with("COMMIT") {
        *tx_status = TransactionStatus::Idle;
        encode_backend_message(&BackendMessage::CommandComplete("COMMIT".into()), out);
        return;
    }
    if upper.starts_with("ROLLBACK") {
        *tx_status = TransactionStatus::Idle;
        encode_backend_message(&BackendMessage::CommandComplete("ROLLBACK".into()), out);
        return;
    }

    if is_returning_query(sql) {
        let id_fmt = col_format(result_formats, 0);
        let name_fmt = col_format(result_formats, 1);

        // Emit RowDescription for Simple queries (Extended already sent it in Describe).
        if result_formats.len() == 1
            && result_formats[0] == FormatCode::Text
            && upper.starts_with("SELECT")
        {
            encode_backend_message(
                &BackendMessage::RowDescription(standard_fields(FormatCode::Text)),
                out,
            );
        }

        let id_bytes = match id_fmt {
            FormatCode::Text => Bytes::from_static(b"42"),
            FormatCode::Binary => Bytes::copy_from_slice(&42i32.to_be_bytes()),
        };
        let name_bytes = match name_fmt {
            FormatCode::Text | FormatCode::Binary => Bytes::from_static(b"alice"),
        };

        encode_backend_message(
            &BackendMessage::DataRow {
                columns: vec![Some(id_bytes), Some(name_bytes)],
                wire_bytes: 0,
            },
            out,
        );
        encode_backend_message(&BackendMessage::CommandComplete("SELECT 1".into()), out);
    } else if upper.starts_with("INSERT") {
        encode_backend_message(&BackendMessage::CommandComplete("INSERT 0 1".into()), out);
    } else if upper.starts_with("UPDATE") {
        encode_backend_message(&BackendMessage::CommandComplete("UPDATE 1".into()), out);
    } else if upper.starts_with("DELETE") {
        encode_backend_message(&BackendMessage::CommandComplete("DELETE 1".into()), out);
    } else {
        encode_backend_message(&BackendMessage::CommandComplete("OK".into()), out);
    }
}

fn col_format(formats: &[FormatCode], idx: usize) -> FormatCode {
    if formats.is_empty() {
        FormatCode::Text
    } else if formats.len() == 1 {
        formats[0]
    } else {
        formats.get(idx).copied().unwrap_or(FormatCode::Text)
    }
}

fn is_returning_query(sql: &str) -> bool {
    let upper = sql.trim().to_ascii_uppercase();
    upper.starts_with("SELECT") || upper.contains("RETURNING")
}

fn standard_fields(fmt: FormatCode) -> Vec<FieldDescription> {
    vec![
        FieldDescription {
            name: "id".into(),
            table_oid: 0,
            column_attr: 0,
            type_oid: 23, // INT4
            type_size: 4,
            type_modifier: -1,
            format_code: fmt,
        },
        FieldDescription {
            name: "name".into(),
            table_oid: 0,
            column_attr: 0,
            type_oid: 25, // TEXT
            type_size: -1,
            type_modifier: -1,
            format_code: fmt,
        },
    ]
}

fn infer_param_oids(query: &str, supplied: &[u32]) -> Vec<u32> {
    // Count highest $N placeholder in query.
    let mut max_idx = supplied.len();
    let bytes = query.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'$' {
            let mut j = i + 1;
            while j < bytes.len() && bytes[j].is_ascii_digit() {
                j += 1;
            }
            if j > i + 1 {
                if let Ok(n) = query[i + 1..j].parse::<usize>() {
                    if n > max_idx {
                        max_idx = n;
                    }
                }
            }
            i = j;
        } else {
            i += 1;
        }
    }

    let mut oids = Vec::with_capacity(max_idx);
    for idx in 0..max_idx {
        if let Some(&o) = supplied.get(idx) {
            if o != 0 {
                oids.push(o);
                continue;
            }
        }
        // Convention for tests: $1 = INT4 (23), $2+ = TEXT (25).
        if idx == 0 {
            oids.push(23);
        } else {
            oids.push(25);
        }
    }
    oids
}
