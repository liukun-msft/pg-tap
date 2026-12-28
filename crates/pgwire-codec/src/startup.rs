use bytes::{Buf, BufMut, BytesMut};

use crate::types::{
    CANCEL_REQUEST_CODE, DEFAULT_MAX_MESSAGE_SIZE, GSSENC_REQUEST_CODE, PROTOCOL_VERSION_3_0,
    SSL_REQUEST_CODE,
};
use crate::util::{put_cstring, SliceReader};
use crate::CodecError;

/// PostgreSQL connection startup-phase frames (untagged: `[4-byte length][4-byte code][body]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StartupFrame {
    /// Standard v3.0 connection startup message carrying key/value session parameters.
    StartupMessage {
        protocol_version: u32,
        params: Vec<(String, String)>,
    },
    /// Client request to upgrade connection to TLS (`80877103`).
    SslRequest,
    /// Out-of-band query cancellation request (`80877102`).
    CancelRequest { pid: i32, secret_key: i32 },
    /// Client request to upgrade connection to GSSAPI encryption (`80877104`).
    GssEncRequest,
}

impl StartupFrame {
    pub fn param(&self, key: &str) -> Option<&str> {
        match self {
            Self::StartupMessage { params, .. } => params
                .iter()
                .find(|(k, _)| k == key)
                .map(|(_, v)| v.as_str()),
            _ => None,
        }
    }

    pub fn user(&self) -> Option<&str> {
        self.param("user")
    }

    pub fn database(&self) -> Option<&str> {
        self.param("database")
    }

    pub fn application_name(&self) -> Option<&str> {
        self.param("application_name")
    }
}

/// Incremental Sans-IO decoder for PostgreSQL Startup-phase frames.
#[derive(Debug, Clone)]
pub struct StartupDecoder {
    max_message_size: usize,
}

impl Default for StartupDecoder {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_MESSAGE_SIZE)
    }
}

impl StartupDecoder {
    pub fn new(max_message_size: usize) -> Self {
        Self { max_message_size }
    }

    pub fn max_message_size(&self) -> usize {
        self.max_message_size
    }

    /// Decode one startup frame from `src`, returning `Ok(None)` if more bytes are needed.
    pub fn decode(&self, src: &mut BytesMut) -> Result<Option<StartupFrame>, CodecError> {
        if src.len() < 4 {
            return Ok(None);
        }

        let raw_len = i32::from_be_bytes([src[0], src[1], src[2], src[3]]);
        if raw_len < 8 {
            return Err(CodecError::InvalidLength {
                len: raw_len,
                min: 8,
            });
        }
        let len = raw_len as usize;
        if len > self.max_message_size {
            return Err(CodecError::MessageTooLarge {
                len,
                max: self.max_message_size,
            });
        }
        if src.len() < len {
            return Ok(None);
        }

        let frame = src.split_to(len);
        let mut r = SliceReader::new(&frame[4..]);
        let code = r.read_u32("startup code")?;

        match code {
            SSL_REQUEST_CODE => {
                if len != 8 {
                    return Err(CodecError::MalformedMessage(format!(
                        "SSLRequest must be 8 bytes, got {len}"
                    )));
                }
                Ok(Some(StartupFrame::SslRequest))
            }
            GSSENC_REQUEST_CODE => {
                if len != 8 {
                    return Err(CodecError::MalformedMessage(format!(
                        "GSSENCRequest must be 8 bytes, got {len}"
                    )));
                }
                Ok(Some(StartupFrame::GssEncRequest))
            }
            CANCEL_REQUEST_CODE => {
                if len != 16 {
                    return Err(CodecError::MalformedMessage(format!(
                        "CancelRequest must be 16 bytes, got {len}"
                    )));
                }
                let pid = r.read_i32("CancelRequest pid")?;
                let secret_key = r.read_i32("CancelRequest secret_key")?;
                Ok(Some(StartupFrame::CancelRequest { pid, secret_key }))
            }
            PROTOCOL_VERSION_3_0 => {
                let mut params = Vec::new();
                while !r.is_empty() {
                    let key = r.read_cstring("StartupMessage param key")?;
                    if key.is_empty() {
                        break;
                    }
                    let val = r.read_cstring("StartupMessage param value")?;
                    params.push((key, val));
                }
                Ok(Some(StartupFrame::StartupMessage {
                    protocol_version: code,
                    params,
                }))
            }
            other => Err(CodecError::InvalidProtocolVersion(other)),
        }
    }
}

/// Encode a `StartupFrame` into PostgreSQL wire format.
pub fn encode_startup_frame(frame: &StartupFrame, dst: &mut BytesMut) {
    match frame {
        StartupFrame::SslRequest => {
            dst.put_i32(8);
            dst.put_u32(SSL_REQUEST_CODE);
        }
        StartupFrame::GssEncRequest => {
            dst.put_i32(8);
            dst.put_u32(GSSENC_REQUEST_CODE);
        }
        StartupFrame::CancelRequest { pid, secret_key } => {
            dst.put_i32(16);
            dst.put_u32(CANCEL_REQUEST_CODE);
            dst.put_i32(*pid);
            dst.put_i32(*secret_key);
        }
        StartupFrame::StartupMessage {
            protocol_version,
            params,
        } => {
            let mut body = BytesMut::new();
            body.put_u32(*protocol_version);
            for (k, v) in params {
                if !k.is_empty() {
                    put_cstring(&mut body, k);
                    put_cstring(&mut body, v);
                }
            }
            body.put_u8(0); // terminating NUL
            dst.put_i32((body.len() + 4) as i32);
            dst.put_slice(&body);
        }
    }
}

/// Peek at whether `src` begins with an exact 8-byte `SSLRequest` without consuming bytes.
pub fn peek_ssl_request(src: &[u8]) -> Option<bool> {
    if src.len() < 8 {
        return None;
    }
    let len = i32::from_be_bytes([src[0], src[1], src[2], src[3]]);
    let code = u32::from_be_bytes([src[4], src[5], src[6], src[7]]);
    Some(len == 8 && code == SSL_REQUEST_CODE)
}

#[allow(dead_code)]
fn _assert_buf_used(_: &mut BytesMut) {
    let mut b = BytesMut::new();
    b.advance(0);
}
