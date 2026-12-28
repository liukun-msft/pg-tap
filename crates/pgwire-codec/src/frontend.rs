use bytes::{BufMut, Bytes, BytesMut};

use crate::startup::{encode_startup_frame, StartupDecoder, StartupFrame};
use crate::types::{DescribeTarget, FormatCode, DEFAULT_MAX_MESSAGE_SIZE};
use crate::util::{put_cstring, read_tagged_frame, write_tagged_frame, SliceReader};
use crate::CodecError;

/// Client-to-server PostgreSQL Wire Protocol v3.0 message (post-startup).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrontendMessage {
    /// Simple Query (`'Q'`).
    Query(String),
    /// Extended Query Parse (`'P'`).
    Parse {
        name: String,
        query: String,
        param_types: Vec<u32>,
    },
    /// Extended Query Bind (`'B'`).
    Bind {
        portal: String,
        statement: String,
        param_formats: Vec<FormatCode>,
        params: Vec<Option<Bytes>>,
        result_formats: Vec<FormatCode>,
    },
    /// Extended Query Execute (`'E'`).
    Execute { portal: String, max_rows: i32 },
    /// Extended Query Describe (`'D'`).
    Describe {
        target: DescribeTarget,
        name: String,
    },
    /// Extended Query Close (`'C'`).
    Close {
        target: DescribeTarget,
        name: String,
    },
    /// Extended Query Sync (`'S'`).
    Sync,
    /// Extended Query Flush (`'H'`).
    Flush,
    /// Connection Terminate (`'X'`).
    Terminate,
    /// Password / SASL / GSS authentication response (`'p'`).
    PasswordMessage(Bytes),
    /// COPY data chunk (`'d'`).
    CopyData(Bytes),
    /// COPY done (`'c'`).
    CopyDone,
    /// COPY fail (`'f'`).
    CopyFail(String),
    /// Unrecognized or passthrough message.
    Unknown { tag: u8, payload: Bytes },
}

/// Unified client-to-server frame yielded by `FrontendDecoder`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrontendFrame {
    Startup(StartupFrame),
    Message(FrontendMessage),
}

/// Stateful incremental Sans-IO decoder for a PostgreSQL client stream.
///
/// Automatically handles `SSLRequest` / `GSSENCRequest` followed by `StartupMessage`,
/// then switches to tagged v3.0 `FrontendMessage` decoding.
#[derive(Debug, Clone)]
pub struct FrontendDecoder {
    in_startup: bool,
    startup_decoder: StartupDecoder,
    max_message_size: usize,
}

impl Default for FrontendDecoder {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_MESSAGE_SIZE)
    }
}

impl FrontendDecoder {
    pub fn new(max_message_size: usize) -> Self {
        Self {
            in_startup: true,
            startup_decoder: StartupDecoder::new(max_message_size),
            max_message_size,
        }
    }

    /// Create a decoder that immediately decodes post-startup tagged messages.
    pub fn post_startup(max_message_size: usize) -> Self {
        Self {
            in_startup: false,
            startup_decoder: StartupDecoder::new(max_message_size),
            max_message_size,
        }
    }

    pub fn is_in_startup(&self) -> bool {
        self.in_startup
    }

    /// Decode the next frame from `src`, or `Ok(None)` if incomplete.
    pub fn decode(&mut self, src: &mut BytesMut) -> Result<Option<FrontendFrame>, CodecError> {
        if self.in_startup {
            match self.startup_decoder.decode(src)? {
                None => Ok(None),
                Some(frame) => {
                    if matches!(frame, StartupFrame::StartupMessage { .. }) {
                        self.in_startup = false;
                    }
                    Ok(Some(FrontendFrame::Startup(frame)))
                }
            }
        } else {
            match decode_frontend_message(src, self.max_message_size)? {
                None => Ok(None),
                Some(msg) => Ok(Some(FrontendFrame::Message(msg))),
            }
        }
    }
}

/// Decode a single post-startup `FrontendMessage` from `src`.
pub fn decode_frontend_message(
    src: &mut BytesMut,
    max_message_size: usize,
) -> Result<Option<FrontendMessage>, CodecError> {
    let Some((tag, payload)) = read_tagged_frame(src, max_message_size)? else {
        return Ok(None);
    };
    let msg = parse_frontend_payload(tag, payload)?;
    Ok(Some(msg))
}

fn parse_frontend_payload(tag: u8, payload: Bytes) -> Result<FrontendMessage, CodecError> {
    let mut r = SliceReader::new(&payload);
    match tag {
        b'Q' => {
            let query = r.read_cstring("Query")?;
            Ok(FrontendMessage::Query(query))
        }
        b'P' => {
            let name = r.read_cstring("Parse statement name")?;
            let query = r.read_cstring("Parse query")?;
            let count = r.read_i16("Parse param type count")?;
            if count < 0 {
                return Err(CodecError::InvalidCount {
                    count: i32::from(count),
                    context: "Parse param types",
                });
            }
            let count = count as usize;
            if r.remaining() < count.saturating_mul(4) {
                return Err(CodecError::UnexpectedEof {
                    context: "Parse param types",
                });
            }
            let mut param_types = Vec::with_capacity(count);
            for _ in 0..count {
                param_types.push(r.read_u32("Parse param OID")?);
            }
            Ok(FrontendMessage::Parse {
                name,
                query,
                param_types,
            })
        }
        b'B' => {
            let portal = r.read_cstring("Bind portal")?;
            let statement = r.read_cstring("Bind statement")?;

            let fmt_count = r.read_i16("Bind param format count")?;
            if fmt_count < 0 {
                return Err(CodecError::InvalidCount {
                    count: i32::from(fmt_count),
                    context: "Bind param formats",
                });
            }
            let fmt_count = fmt_count as usize;
            if r.remaining() < fmt_count.saturating_mul(2) {
                return Err(CodecError::UnexpectedEof {
                    context: "Bind param formats",
                });
            }
            let mut param_formats = Vec::with_capacity(fmt_count);
            for _ in 0..fmt_count {
                param_formats.push(FormatCode::from_i16(r.read_i16("Bind param format")?)?);
            }

            let param_count = r.read_i16("Bind param value count")?;
            if param_count < 0 {
                return Err(CodecError::InvalidCount {
                    count: i32::from(param_count),
                    context: "Bind params",
                });
            }
            let param_count = param_count as usize;
            if r.remaining() < param_count.saturating_mul(4) {
                return Err(CodecError::UnexpectedEof {
                    context: "Bind param lengths",
                });
            }
            let mut params = Vec::with_capacity(param_count);
            for _ in 0..param_count {
                let len = r.read_i32("Bind param len")?;
                if len == -1 {
                    params.push(None);
                } else if len < -1 {
                    return Err(CodecError::InvalidCount {
                        count: len,
                        context: "Bind param value len",
                    });
                } else {
                    let data = r.read_bytes(len as usize, "Bind param value")?;
                    params.push(Some(data));
                }
            }

            let res_fmt_count = r.read_i16("Bind result format count")?;
            if res_fmt_count < 0 {
                return Err(CodecError::InvalidCount {
                    count: i32::from(res_fmt_count),
                    context: "Bind result formats",
                });
            }
            let res_fmt_count = res_fmt_count as usize;
            if r.remaining() < res_fmt_count.saturating_mul(2) {
                return Err(CodecError::UnexpectedEof {
                    context: "Bind result formats",
                });
            }
            let mut result_formats = Vec::with_capacity(res_fmt_count);
            for _ in 0..res_fmt_count {
                result_formats.push(FormatCode::from_i16(r.read_i16("Bind result format")?)?);
            }

            Ok(FrontendMessage::Bind {
                portal,
                statement,
                param_formats,
                params,
                result_formats,
            })
        }
        b'E' => {
            let portal = r.read_cstring("Execute portal")?;
            let max_rows = r.read_i32("Execute max_rows")?;
            Ok(FrontendMessage::Execute { portal, max_rows })
        }
        b'D' => {
            let target = DescribeTarget::from_u8(r.read_u8("Describe target")?)?;
            let name = r.read_cstring("Describe name")?;
            Ok(FrontendMessage::Describe { target, name })
        }
        b'C' => {
            let target = DescribeTarget::from_u8(r.read_u8("Close target")?)?;
            let name = r.read_cstring("Close name")?;
            Ok(FrontendMessage::Close { target, name })
        }
        b'S' => Ok(FrontendMessage::Sync),
        b'H' => Ok(FrontendMessage::Flush),
        b'X' => Ok(FrontendMessage::Terminate),
        b'p' => Ok(FrontendMessage::PasswordMessage(payload)),
        b'd' => Ok(FrontendMessage::CopyData(payload)),
        b'c' => Ok(FrontendMessage::CopyDone),
        b'f' => {
            let msg = r.read_cstring("CopyFail message")?;
            Ok(FrontendMessage::CopyFail(msg))
        }
        other => Ok(FrontendMessage::Unknown {
            tag: other,
            payload,
        }),
    }
}

/// Encode a `FrontendMessage` into PostgreSQL wire format.
pub fn encode_frontend_message(msg: &FrontendMessage, dst: &mut BytesMut) {
    let mut payload = BytesMut::new();
    match msg {
        FrontendMessage::Query(sql) => {
            put_cstring(&mut payload, sql);
            write_tagged_frame(dst, b'Q', &payload);
        }
        FrontendMessage::Parse {
            name,
            query,
            param_types,
        } => {
            put_cstring(&mut payload, name);
            put_cstring(&mut payload, query);
            payload.put_i16(param_types.len() as i16);
            for &oid in param_types {
                payload.put_u32(oid);
            }
            write_tagged_frame(dst, b'P', &payload);
        }
        FrontendMessage::Bind {
            portal,
            statement,
            param_formats,
            params,
            result_formats,
        } => {
            put_cstring(&mut payload, portal);
            put_cstring(&mut payload, statement);
            payload.put_i16(param_formats.len() as i16);
            for &fmt in param_formats {
                payload.put_i16(fmt.as_i16());
            }
            payload.put_i16(params.len() as i16);
            for p in params {
                match p {
                    None => payload.put_i32(-1),
                    Some(b) => {
                        payload.put_i32(b.len() as i32);
                        payload.put_slice(b);
                    }
                }
            }
            payload.put_i16(result_formats.len() as i16);
            for &fmt in result_formats {
                payload.put_i16(fmt.as_i16());
            }
            write_tagged_frame(dst, b'B', &payload);
        }
        FrontendMessage::Execute { portal, max_rows } => {
            put_cstring(&mut payload, portal);
            payload.put_i32(*max_rows);
            write_tagged_frame(dst, b'E', &payload);
        }
        FrontendMessage::Describe { target, name } => {
            payload.put_u8(target.as_u8());
            put_cstring(&mut payload, name);
            write_tagged_frame(dst, b'D', &payload);
        }
        FrontendMessage::Close { target, name } => {
            payload.put_u8(target.as_u8());
            put_cstring(&mut payload, name);
            write_tagged_frame(dst, b'C', &payload);
        }
        FrontendMessage::Sync => write_tagged_frame(dst, b'S', &[]),
        FrontendMessage::Flush => write_tagged_frame(dst, b'H', &[]),
        FrontendMessage::Terminate => write_tagged_frame(dst, b'X', &[]),
        FrontendMessage::PasswordMessage(data) => write_tagged_frame(dst, b'p', data),
        FrontendMessage::CopyData(data) => write_tagged_frame(dst, b'd', data),
        FrontendMessage::CopyDone => write_tagged_frame(dst, b'c', &[]),
        FrontendMessage::CopyFail(reason) => {
            put_cstring(&mut payload, reason);
            write_tagged_frame(dst, b'f', &payload);
        }
        FrontendMessage::Unknown { tag, payload: data } => write_tagged_frame(dst, *tag, data),
    }
}

/// Encode a `FrontendFrame` (startup or post-startup message).
pub fn encode_frontend_frame(frame: &FrontendFrame, dst: &mut BytesMut) {
    match frame {
        FrontendFrame::Startup(s) => encode_startup_frame(s, dst),
        FrontendFrame::Message(m) => encode_frontend_message(m, dst),
    }
}
