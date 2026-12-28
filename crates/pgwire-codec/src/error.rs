use thiserror::Error;

/// Errors returned when decoding PostgreSQL Wire Protocol v3.0 frames.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CodecError {
    #[error("invalid message length {len}: must be at least {min}")]
    InvalidLength { len: i32, min: usize },

    #[error("message length {len} exceeds maximum allowed size {max}")]
    MessageTooLarge { len: usize, max: usize },

    #[error("unexpected end of payload while parsing {context}")]
    UnexpectedEof { context: &'static str },

    #[error("missing NUL terminator while reading C-string in {context}")]
    MissingNulTerminator { context: &'static str },

    #[error("invalid protocol version: {0:#010x}")]
    InvalidProtocolVersion(u32),

    #[error("invalid format code: {0}")]
    InvalidFormatCode(i16),

    #[error("invalid describe/close target byte: {0:#04x}")]
    InvalidTarget(u8),

    #[error("invalid transaction status byte: {0:#04x}")]
    InvalidTransactionStatus(u8),

    #[error("invalid negative count {count} in {context}")]
    InvalidCount { count: i32, context: &'static str },

    #[error("malformed message: {0}")]
    MalformedMessage(String),
}
