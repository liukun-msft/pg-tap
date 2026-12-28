use bytes::Bytes;

/// PostgreSQL protocol version 3.0 (`(3 << 16) | 0`).
pub const PROTOCOL_VERSION_3_0: u32 = 196_608;
/// SSLRequest magic code (`(1234 << 16) | 5679`).
pub const SSL_REQUEST_CODE: u32 = 80_877_103;
/// CancelRequest magic code (`(1234 << 16) | 5678`).
pub const CANCEL_REQUEST_CODE: u32 = 80_877_102;
/// GSSENCRequest magic code (`(1234 << 16) | 5680`).
pub const GSSENC_REQUEST_CODE: u32 = 80_877_104;

/// Default maximum allowed wire message size (64 MiB) to protect against OOM.
pub const DEFAULT_MAX_MESSAGE_SIZE: usize = 64 * 1024 * 1024;

/// PostgreSQL wire format code for parameter or result columns.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FormatCode {
    Text = 0,
    Binary = 1,
}

impl FormatCode {
    pub fn from_i16(v: i16) -> Result<Self, crate::CodecError> {
        match v {
            0 => Ok(Self::Text),
            1 => Ok(Self::Binary),
            other => Err(crate::CodecError::InvalidFormatCode(other)),
        }
    }

    pub fn as_i16(self) -> i16 {
        self as i16
    }
}

/// Target object type for `Describe` ('D') and `Close` ('C') messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DescribeTarget {
    Statement,
    Portal,
}

impl DescribeTarget {
    pub fn from_u8(b: u8) -> Result<Self, crate::CodecError> {
        match b {
            b'S' => Ok(Self::Statement),
            b'P' => Ok(Self::Portal),
            other => Err(crate::CodecError::InvalidTarget(other)),
        }
    }

    pub fn as_u8(self) -> u8 {
        match self {
            Self::Statement => b'S',
            Self::Portal => b'P',
        }
    }
}

/// Backend transaction status reported in `ReadyForQuery` ('Z').
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TransactionStatus {
    /// `'I'` — Not in a transaction block.
    Idle,
    /// `'T'` — In a transaction block.
    InTransaction,
    /// `'E'` — In a failed transaction block (queries rejected until rollback).
    FailedTransaction,
}

impl TransactionStatus {
    pub fn from_u8(b: u8) -> Result<Self, crate::CodecError> {
        match b {
            b'I' => Ok(Self::Idle),
            b'T' => Ok(Self::InTransaction),
            b'E' => Ok(Self::FailedTransaction),
            other => Err(crate::CodecError::InvalidTransactionStatus(other)),
        }
    }

    pub fn as_u8(self) -> u8 {
        match self {
            Self::Idle => b'I',
            Self::InTransaction => b'T',
            Self::FailedTransaction => b'E',
        }
    }

    pub fn as_char(self) -> char {
        self.as_u8() as char
    }
}

/// Parsed fields of a PostgreSQL `ErrorResponse` ('E') or `NoticeResponse` ('N').
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ErrorFields {
    pub severity: Option<String>,
    pub severity_non_localized: Option<String>,
    pub code: Option<String>,
    pub message: Option<String>,
    pub detail: Option<String>,
    pub hint: Option<String>,
    pub position: Option<String>,
    pub where_clause: Option<String>,
    pub schema_name: Option<String>,
    pub table_name: Option<String>,
    pub column_name: Option<String>,
    pub constraint_name: Option<String>,
    pub raw: Vec<(u8, String)>,
}

impl ErrorFields {
    /// Build a standard PostgreSQL error response (e.g., for fault injection or mock servers).
    pub fn new(
        severity: impl Into<String>,
        code: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        let sev = severity.into();
        let code = code.into();
        let msg = message.into();
        let raw = vec![
            (b'S', sev.clone()),
            (b'V', sev.clone()),
            (b'C', code.clone()),
            (b'M', msg.clone()),
        ];
        Self {
            severity: Some(sev.clone()),
            severity_non_localized: Some(sev),
            code: Some(code),
            message: Some(msg),
            raw,
            ..Default::default()
        }
    }

    pub fn with_detail(mut self, detail: impl Into<String>) -> Self {
        let d = detail.into();
        self.raw.push((b'D', d.clone()));
        self.detail = Some(d);
        self
    }

    pub fn from_raw(raw: Vec<(u8, String)>) -> Self {
        let mut fields = Self::default();
        for (code, val) in &raw {
            match code {
                b'S' => fields.severity = Some(val.clone()),
                b'V' => fields.severity_non_localized = Some(val.clone()),
                b'C' => fields.code = Some(val.clone()),
                b'M' => fields.message = Some(val.clone()),
                b'D' => fields.detail = Some(val.clone()),
                b'H' => fields.hint = Some(val.clone()),
                b'P' => fields.position = Some(val.clone()),
                b'W' => fields.where_clause = Some(val.clone()),
                b's' => fields.schema_name = Some(val.clone()),
                b't' => fields.table_name = Some(val.clone()),
                b'c' => fields.column_name = Some(val.clone()),
                b'n' => fields.constraint_name = Some(val.clone()),
                _ => {}
            }
        }
        fields.raw = raw;
        fields
    }

    /// Format a compact single-line summary like `ERROR [42P01]: relation "foo" does not exist`.
    pub fn summary(&self) -> String {
        let sev = self
            .severity_non_localized
            .as_deref()
            .or(self.severity.as_deref())
            .unwrap_or("ERROR");
        let code = self.code.as_deref().unwrap_or("00000");
        let msg = self.message.as_deref().unwrap_or("unknown error");
        match &self.detail {
            Some(detail) if !detail.is_empty() => format!("{sev} [{code}]: {msg} ({detail})"),
            _ => format!("{sev} [{code}]: {msg}"),
        }
    }
}

/// Column metadata inside a `RowDescription` ('T') message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldDescription {
    pub name: String,
    pub table_oid: u32,
    pub column_attr: i16,
    pub type_oid: u32,
    pub type_size: i16,
    pub type_modifier: i32,
    pub format_code: FormatCode,
}

/// Authentication sub-message inside `Authentication` ('R').
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthMethod {
    Ok,
    KerberosV5,
    CleartextPassword,
    Md5Password([u8; 4]),
    ScmCredential,
    Gss,
    GssContinue(Bytes),
    Sspi,
    Sasl(Vec<String>),
    SaslContinue(Bytes),
    SaslFinal(Bytes),
    Unknown(i32, Bytes),
}

/// Safely format raw wire bytes as UTF-8 text or PostgreSQL hex bytea (`\x...`) if non-UTF-8.
pub fn format_bytes_safe(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(s) if !s.bytes().any(|b| b == 0) => s.to_owned(),
        _ => format_hex(bytes),
    }
}

/// Format raw bytes as PostgreSQL hex escape string (`\xdeadbeef`).
pub fn format_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(2 + bytes.len() * 2);
    out.push_str("\\x");
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}
