use bytes::{Buf, BufMut, Bytes, BytesMut};

use crate::types::{
    AuthMethod, ErrorFields, FieldDescription, FormatCode, TransactionStatus,
    DEFAULT_MAX_MESSAGE_SIZE,
};
use crate::util::{put_cstring, read_tagged_frame, write_tagged_frame, SliceReader};
use crate::CodecError;

/// Server-to-client PostgreSQL Wire Protocol v3.0 message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackendMessage {
    /// Authentication request/completion (`'R'`).
    Authentication(AuthMethod),
    /// Runtime server parameter status (`'S'`).
    ParameterStatus { name: String, value: String },
    /// Cancellation key data (`'K'`).
    BackendKeyData { pid: i32, secret_key: i32 },
    /// Ready for next query cycle (`'Z'`).
    ReadyForQuery(TransactionStatus),
    /// Result column descriptions (`'T'`).
    RowDescription(Vec<FieldDescription>),
    /// One result row (`'D'`), plus total wire payload bytes for telemetry.
    DataRow {
        columns: Vec<Option<Bytes>>,
        wire_bytes: usize,
    },
    /// Command completion tag (`'C'`), e.g. `"SELECT 5"`, `"INSERT 0 1"`.
    CommandComplete(String),
    /// Server error response (`'E'`).
    ErrorResponse(ErrorFields),
    /// Server notice response (`'N'`).
    NoticeResponse(ErrorFields),
    /// Asynchronous LISTEN/NOTIFY payload (`'A'`).
    NotificationResponse {
        pid: i32,
        channel: String,
        payload: String,
    },
    /// Parse complete (`'1'`).
    ParseComplete,
    /// Bind complete (`'2'`).
    BindComplete,
    /// Close complete (`'3'`).
    CloseComplete,
    /// No data returned for query (`'n'`).
    NoData,
    /// Empty query response (`'I'`).
    EmptyQueryResponse,
    /// Portal suspended due to max_rows (`'s'`).
    PortalSuspended,
    /// Parameter OID descriptions (`'t'`).
    ParameterDescription(Vec<u32>),
    /// CopyInResponse (`'G'`).
    CopyInResponse {
        format: u8,
        column_formats: Vec<u16>,
    },
    /// CopyOutResponse (`'H'`).
    CopyOutResponse {
        format: u8,
        column_formats: Vec<u16>,
    },
    /// COPY data chunk (`'d'`).
    CopyData(Bytes),
    /// COPY done (`'c'`).
    CopyDone,
    /// Single-byte SSL/GSS negotiation response (`'S'` or `'N'`).
    SslNegotiation(u8),
    /// Any other backend message.
    Unknown { tag: u8, payload: Bytes },
}

/// Incremental Sans-IO decoder for a PostgreSQL server stream.
#[derive(Debug, Clone)]
pub struct BackendDecoder {
    max_message_size: usize,
    expecting_ssl_response: bool,
}

impl Default for BackendDecoder {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_MESSAGE_SIZE)
    }
}

impl BackendDecoder {
    pub fn new(max_message_size: usize) -> Self {
        Self {
            max_message_size,
            expecting_ssl_response: false,
        }
    }

    /// Inform the decoder that the next single byte from the server is an SSL/GSS negotiation reply (`'S'`/`'N'`).
    pub fn expect_ssl_response(&mut self) {
        self.expecting_ssl_response = true;
    }

    /// Decode the next backend message from `src`, or `Ok(None)` if incomplete.
    pub fn decode(&mut self, src: &mut BytesMut) -> Result<Option<BackendMessage>, CodecError> {
        if self.expecting_ssl_response {
            if src.is_empty() {
                return Ok(None);
            }
            let b = src[0];
            if b == b'S' || b == b'N' {
                src.advance(1);
                self.expecting_ssl_response = false;
                return Ok(Some(BackendMessage::SslNegotiation(b)));
            }
            // Fall through if server replied with an ErrorResponse instead of 'S'/'N'.
            self.expecting_ssl_response = false;
        }

        decode_backend_message(src, self.max_message_size)
    }
}

/// Decode a single tagged `BackendMessage` from `src`.
pub fn decode_backend_message(
    src: &mut BytesMut,
    max_message_size: usize,
) -> Result<Option<BackendMessage>, CodecError> {
    let Some((tag, payload)) = read_tagged_frame(src, max_message_size)? else {
        return Ok(None);
    };
    let msg = parse_backend_payload(tag, payload)?;
    Ok(Some(msg))
}

fn parse_backend_payload(tag: u8, payload: Bytes) -> Result<BackendMessage, CodecError> {
    let wire_bytes = 5 + payload.len();
    let mut r = SliceReader::new(&payload);
    match tag {
        b'R' => {
            let code = r.read_i32("Authentication code")?;
            let method = match code {
                0 => AuthMethod::Ok,
                2 => AuthMethod::KerberosV5,
                3 => AuthMethod::CleartextPassword,
                5 => {
                    let b = r.read_bytes(4, "Authentication MD5 salt")?;
                    AuthMethod::Md5Password([b[0], b[1], b[2], b[3]])
                }
                6 => AuthMethod::ScmCredential,
                7 => AuthMethod::Gss,
                8 => AuthMethod::GssContinue(r.read_rest()),
                9 => AuthMethod::Sspi,
                10 => {
                    let mut mechs = Vec::new();
                    while !r.is_empty() {
                        let m = r.read_cstring("SASL mechanism")?;
                        if m.is_empty() {
                            break;
                        }
                        mechs.push(m);
                    }
                    AuthMethod::Sasl(mechs)
                }
                11 => AuthMethod::SaslContinue(r.read_rest()),
                12 => AuthMethod::SaslFinal(r.read_rest()),
                other => AuthMethod::Unknown(other, r.read_rest()),
            };
            Ok(BackendMessage::Authentication(method))
        }
        b'S' => {
            let name = r.read_cstring("ParameterStatus name")?;
            let value = r.read_cstring("ParameterStatus value")?;
            Ok(BackendMessage::ParameterStatus { name, value })
        }
        b'K' => {
            let pid = r.read_i32("BackendKeyData pid")?;
            let secret_key = r.read_i32("BackendKeyData secret_key")?;
            Ok(BackendMessage::BackendKeyData { pid, secret_key })
        }
        b'Z' => {
            let status = TransactionStatus::from_u8(r.read_u8("ReadyForQuery status")?)?;
            Ok(BackendMessage::ReadyForQuery(status))
        }
        b'T' => {
            let count = r.read_i16("RowDescription field count")?;
            if count < 0 {
                return Err(CodecError::InvalidCount {
                    count: i32::from(count),
                    context: "RowDescription fields",
                });
            }
            let count = count as usize;
            // Each field is at least 19 bytes (1-byte NUL name + 18 bytes metadata).
            if r.remaining() < count.saturating_mul(19) {
                return Err(CodecError::UnexpectedEof {
                    context: "RowDescription fields",
                });
            }
            let mut fields = Vec::with_capacity(count);
            for _ in 0..count {
                let name = r.read_cstring("RowDescription field name")?;
                let table_oid = r.read_u32("RowDescription table_oid")?;
                let column_attr = r.read_i16("RowDescription column_attr")?;
                let type_oid = r.read_u32("RowDescription type_oid")?;
                let type_size = r.read_i16("RowDescription type_size")?;
                let type_modifier = r.read_i32("RowDescription type_modifier")?;
                let format_code = FormatCode::from_i16(r.read_i16("RowDescription format_code")?)?;
                fields.push(FieldDescription {
                    name,
                    table_oid,
                    column_attr,
                    type_oid,
                    type_size,
                    type_modifier,
                    format_code,
                });
            }
            Ok(BackendMessage::RowDescription(fields))
        }
        b'D' => {
            let count = r.read_i16("DataRow column count")?;
            if count < 0 {
                return Err(CodecError::InvalidCount {
                    count: i32::from(count),
                    context: "DataRow columns",
                });
            }
            let count = count as usize;
            if r.remaining() < count.saturating_mul(4) {
                return Err(CodecError::UnexpectedEof {
                    context: "DataRow column lengths",
                });
            }
            let mut columns = Vec::with_capacity(count);
            for _ in 0..count {
                let len = r.read_i32("DataRow column len")?;
                if len == -1 {
                    columns.push(None);
                } else if len < -1 {
                    return Err(CodecError::InvalidCount {
                        count: len,
                        context: "DataRow column value len",
                    });
                } else {
                    let data = r.read_bytes(len as usize, "DataRow column value")?;
                    columns.push(Some(data));
                }
            }
            Ok(BackendMessage::DataRow {
                columns,
                wire_bytes,
            })
        }
        b'C' => {
            let tag_str = r.read_cstring("CommandComplete tag")?;
            Ok(BackendMessage::CommandComplete(tag_str))
        }
        b'E' => Ok(BackendMessage::ErrorResponse(parse_error_fields(&mut r)?)),
        b'N' => Ok(BackendMessage::NoticeResponse(parse_error_fields(&mut r)?)),
        b'A' => {
            let pid = r.read_i32("NotificationResponse pid")?;
            let channel = r.read_cstring("NotificationResponse channel")?;
            let body = r.read_cstring("NotificationResponse payload")?;
            Ok(BackendMessage::NotificationResponse {
                pid,
                channel,
                payload: body,
            })
        }
        b'1' => Ok(BackendMessage::ParseComplete),
        b'2' => Ok(BackendMessage::BindComplete),
        b'3' => Ok(BackendMessage::CloseComplete),
        b'n' => Ok(BackendMessage::NoData),
        b'I' => Ok(BackendMessage::EmptyQueryResponse),
        b's' => Ok(BackendMessage::PortalSuspended),
        b't' => {
            let count = r.read_i16("ParameterDescription count")?;
            if count < 0 {
                return Err(CodecError::InvalidCount {
                    count: i32::from(count),
                    context: "ParameterDescription",
                });
            }
            let count = count as usize;
            if r.remaining() < count.saturating_mul(4) {
                return Err(CodecError::UnexpectedEof {
                    context: "ParameterDescription OIDs",
                });
            }
            let mut oids = Vec::with_capacity(count);
            for _ in 0..count {
                oids.push(r.read_u32("ParameterDescription OID")?);
            }
            Ok(BackendMessage::ParameterDescription(oids))
        }
        b'G' | b'H' => {
            let format = r.read_u8("CopyResponse format")?;
            let count = r.read_i16("CopyResponse column count")?;
            if count < 0 {
                return Err(CodecError::InvalidCount {
                    count: i32::from(count),
                    context: "CopyResponse columns",
                });
            }
            let count = count as usize;
            if r.remaining() < count.saturating_mul(2) {
                return Err(CodecError::UnexpectedEof {
                    context: "CopyResponse column formats",
                });
            }
            let mut column_formats = Vec::with_capacity(count);
            for _ in 0..count {
                column_formats.push(r.read_u16("CopyResponse column format")?);
            }
            if tag == b'G' {
                Ok(BackendMessage::CopyInResponse {
                    format,
                    column_formats,
                })
            } else {
                Ok(BackendMessage::CopyOutResponse {
                    format,
                    column_formats,
                })
            }
        }
        b'd' => Ok(BackendMessage::CopyData(payload)),
        b'c' => Ok(BackendMessage::CopyDone),
        other => Ok(BackendMessage::Unknown {
            tag: other,
            payload,
        }),
    }
}

fn parse_error_fields(r: &mut SliceReader<'_>) -> Result<ErrorFields, CodecError> {
    let mut raw = Vec::new();
    while !r.is_empty() {
        let code = r.read_u8("ErrorResponse field code")?;
        if code == 0 {
            break;
        }
        let value = r.read_cstring("ErrorResponse field value")?;
        raw.push((code, value));
    }
    Ok(ErrorFields::from_raw(raw))
}

/// Encode a `BackendMessage` into PostgreSQL wire format.
pub fn encode_backend_message(msg: &BackendMessage, dst: &mut BytesMut) {
    let mut payload = BytesMut::new();
    match msg {
        BackendMessage::SslNegotiation(b) => {
            dst.put_u8(*b);
        }
        BackendMessage::Authentication(method) => {
            match method {
                AuthMethod::Ok => payload.put_i32(0),
                AuthMethod::KerberosV5 => payload.put_i32(2),
                AuthMethod::CleartextPassword => payload.put_i32(3),
                AuthMethod::Md5Password(salt) => {
                    payload.put_i32(5);
                    payload.put_slice(salt);
                }
                AuthMethod::ScmCredential => payload.put_i32(6),
                AuthMethod::Gss => payload.put_i32(7),
                AuthMethod::GssContinue(data) => {
                    payload.put_i32(8);
                    payload.put_slice(data);
                }
                AuthMethod::Sspi => payload.put_i32(9),
                AuthMethod::Sasl(mechs) => {
                    payload.put_i32(10);
                    for m in mechs {
                        put_cstring(&mut payload, m);
                    }
                    payload.put_u8(0);
                }
                AuthMethod::SaslContinue(data) => {
                    payload.put_i32(11);
                    payload.put_slice(data);
                }
                AuthMethod::SaslFinal(data) => {
                    payload.put_i32(12);
                    payload.put_slice(data);
                }
                AuthMethod::Unknown(code, data) => {
                    payload.put_i32(*code);
                    payload.put_slice(data);
                }
            }
            write_tagged_frame(dst, b'R', &payload);
        }
        BackendMessage::ParameterStatus { name, value } => {
            put_cstring(&mut payload, name);
            put_cstring(&mut payload, value);
            write_tagged_frame(dst, b'S', &payload);
        }
        BackendMessage::BackendKeyData { pid, secret_key } => {
            payload.put_i32(*pid);
            payload.put_i32(*secret_key);
            write_tagged_frame(dst, b'K', &payload);
        }
        BackendMessage::ReadyForQuery(status) => {
            payload.put_u8(status.as_u8());
            write_tagged_frame(dst, b'Z', &payload);
        }
        BackendMessage::RowDescription(fields) => {
            payload.put_i16(fields.len() as i16);
            for f in fields {
                put_cstring(&mut payload, &f.name);
                payload.put_u32(f.table_oid);
                payload.put_i16(f.column_attr);
                payload.put_u32(f.type_oid);
                payload.put_i16(f.type_size);
                payload.put_i32(f.type_modifier);
                payload.put_i16(f.format_code.as_i16());
            }
            write_tagged_frame(dst, b'T', &payload);
        }
        BackendMessage::DataRow { columns, .. } => {
            payload.put_i16(columns.len() as i16);
            for col in columns {
                match col {
                    None => payload.put_i32(-1),
                    Some(b) => {
                        payload.put_i32(b.len() as i32);
                        payload.put_slice(b);
                    }
                }
            }
            write_tagged_frame(dst, b'D', &payload);
        }
        BackendMessage::CommandComplete(tag) => {
            put_cstring(&mut payload, tag);
            write_tagged_frame(dst, b'C', &payload);
        }
        BackendMessage::ErrorResponse(fields) => {
            encode_error_fields(fields, &mut payload);
            write_tagged_frame(dst, b'E', &payload);
        }
        BackendMessage::NoticeResponse(fields) => {
            encode_error_fields(fields, &mut payload);
            write_tagged_frame(dst, b'N', &payload);
        }
        BackendMessage::NotificationResponse {
            pid,
            channel,
            payload: body,
        } => {
            payload.put_i32(*pid);
            put_cstring(&mut payload, channel);
            put_cstring(&mut payload, body);
            write_tagged_frame(dst, b'A', &payload);
        }
        BackendMessage::ParseComplete => write_tagged_frame(dst, b'1', &[]),
        BackendMessage::BindComplete => write_tagged_frame(dst, b'2', &[]),
        BackendMessage::CloseComplete => write_tagged_frame(dst, b'3', &[]),
        BackendMessage::NoData => write_tagged_frame(dst, b'n', &[]),
        BackendMessage::EmptyQueryResponse => write_tagged_frame(dst, b'I', &[]),
        BackendMessage::PortalSuspended => write_tagged_frame(dst, b's', &[]),
        BackendMessage::ParameterDescription(oids) => {
            payload.put_i16(oids.len() as i16);
            for &oid in oids {
                payload.put_u32(oid);
            }
            write_tagged_frame(dst, b't', &payload);
        }
        BackendMessage::CopyInResponse {
            format,
            column_formats,
        } => {
            payload.put_u8(*format);
            payload.put_i16(column_formats.len() as i16);
            for &f in column_formats {
                payload.put_u16(f);
            }
            write_tagged_frame(dst, b'G', &payload);
        }
        BackendMessage::CopyOutResponse {
            format,
            column_formats,
        } => {
            payload.put_u8(*format);
            payload.put_i16(column_formats.len() as i16);
            for &f in column_formats {
                payload.put_u16(f);
            }
            write_tagged_frame(dst, b'H', &payload);
        }
        BackendMessage::CopyData(data) => write_tagged_frame(dst, b'd', data),
        BackendMessage::CopyDone => write_tagged_frame(dst, b'c', &[]),
        BackendMessage::Unknown { tag, payload: data } => write_tagged_frame(dst, *tag, data),
    }
}

fn encode_error_fields(fields: &ErrorFields, dst: &mut BytesMut) {
    if !fields.raw.is_empty() {
        for (code, val) in &fields.raw {
            if *code != 0 {
                dst.put_u8(*code);
                put_cstring(dst, val);
            }
        }
    } else {
        if let Some(s) = &fields.severity {
            dst.put_u8(b'S');
            put_cstring(dst, s);
        }
        if let Some(v) = &fields.severity_non_localized {
            dst.put_u8(b'V');
            put_cstring(dst, v);
        }
        if let Some(c) = &fields.code {
            dst.put_u8(b'C');
            put_cstring(dst, c);
        }
        if let Some(m) = &fields.message {
            dst.put_u8(b'M');
            put_cstring(dst, m);
        }
        if let Some(d) = &fields.detail {
            dst.put_u8(b'D');
            put_cstring(dst, d);
        }
        if let Some(h) = &fields.hint {
            dst.put_u8(b'H');
            put_cstring(dst, h);
        }
    }
    dst.put_u8(0);
}
