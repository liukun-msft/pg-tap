use bytes::Bytes;
use pgwire_codec::{format_bytes_safe, format_hex, FormatCode};

/// Formatted representation of a single bound parameter from a PostgreSQL `Bind` message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundParam {
    pub format: FormatCode,
    pub raw: Option<Bytes>,
    pub oid: Option<u32>,
}

impl BoundParam {
    /// Render parameter value for display in parameter lists.
    pub fn display_value(&self, redact: bool) -> String {
        if self.raw.is_none() {
            return "NULL".to_owned();
        }
        if redact {
            return "<REDACTED>".to_owned();
        }
        let bytes = self.raw.as_ref().expect("checked is_some");
        match self.format {
            FormatCode::Text => format_bytes_safe(bytes),
            FormatCode::Binary => decode_binary_param(bytes, self.oid),
        }
    }

    /// Render parameter as an executable PostgreSQL SQL literal for bind reconstruction.
    pub fn to_sql_literal(&self, redact: bool) -> String {
        if self.raw.is_none() {
            return "NULL".to_owned();
        }
        if redact {
            return "'<REDACTED>'".to_owned();
        }
        let bytes = self.raw.as_ref().expect("checked is_some");
        match self.format {
            FormatCode::Text => {
                if let Ok(s) = std::str::from_utf8(bytes) {
                    if !s.bytes().any(|b| b == 0) {
                        return format_text_as_sql_literal(s, self.oid);
                    }
                }
                format!("'{}'::bytea", format_hex(bytes))
            }
            FormatCode::Binary => format_binary_as_sql_literal(bytes, self.oid),
        }
    }
}

// Common PostgreSQL built-in type OIDs.
const OID_BOOL: u32 = 16;
const OID_BYTEA: u32 = 17;
const OID_INT8: u32 = 20;
const OID_INT2: u32 = 21;
const OID_INT4: u32 = 23;
const OID_TEXT: u32 = 25;
const OID_FLOAT4: u32 = 700;
const OID_FLOAT8: u32 = 701;
const OID_VARCHAR: u32 = 1043;
const OID_UUID: u32 = 2950;

fn decode_binary_param(bytes: &[u8], oid: Option<u32>) -> String {
    match oid {
        Some(OID_BOOL) if bytes.len() == 1 => {
            if bytes[0] != 0 { "true" } else { "false" }.to_owned()
        }
        Some(OID_INT2) if bytes.len() == 2 => i16::from_be_bytes([bytes[0], bytes[1]]).to_string(),
        Some(OID_INT4) if bytes.len() == 4 => {
            i32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]).to_string()
        }
        Some(OID_INT8) if bytes.len() == 8 => i64::from_be_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ])
        .to_string(),
        Some(OID_FLOAT4) if bytes.len() == 4 => {
            f32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]).to_string()
        }
        Some(OID_FLOAT8) if bytes.len() == 8 => f64::from_be_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ])
        .to_string(),
        Some(OID_UUID) if bytes.len() == 16 => format_uuid(bytes),
        Some(OID_TEXT) | Some(OID_VARCHAR) => format_bytes_safe(bytes),
        Some(OID_BYTEA) => format_hex(bytes),
        _ => format_hex(bytes),
    }
}

fn format_binary_as_sql_literal(bytes: &[u8], oid: Option<u32>) -> String {
    match oid {
        Some(OID_BOOL | OID_INT2 | OID_INT4 | OID_INT8 | OID_FLOAT4 | OID_FLOAT8) => {
            let v = decode_binary_param(bytes, oid);
            if v.starts_with("\\x") {
                format!("'{v}'::bytea")
            } else {
                v
            }
        }
        Some(OID_UUID) if bytes.len() == 16 => format!("'{}'::uuid", format_uuid(bytes)),
        Some(OID_TEXT | OID_VARCHAR) => {
            if let Ok(s) = std::str::from_utf8(bytes) {
                if !s.bytes().any(|b| b == 0) {
                    return quote_sql_string(s);
                }
            }
            format!("'{}'::bytea", format_hex(bytes))
        }
        _ => format!("'{}'::bytea", format_hex(bytes)),
    }
}

fn format_uuid(b: &[u8]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

fn format_text_as_sql_literal(s: &str, oid: Option<u32>) -> String {
    match oid {
        Some(OID_BOOL) if s.eq_ignore_ascii_case("true") || s == "t" => return "true".to_owned(),
        Some(OID_BOOL) if s.eq_ignore_ascii_case("false") || s == "f" => return "false".to_owned(),
        Some(OID_INT2 | OID_INT4 | OID_INT8 | OID_FLOAT4 | OID_FLOAT8) if is_plain_number(s) => {
            return s.to_owned();
        }
        Some(OID_TEXT | OID_VARCHAR) => return quote_sql_string(s),
        _ => {}
    }

    if is_plain_number(s) || s.eq_ignore_ascii_case("true") || s.eq_ignore_ascii_case("false") {
        s.to_owned()
    } else {
        quote_sql_string(s)
    }
}

fn is_plain_number(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    let bytes = s.as_bytes();
    let start = if bytes[0] == b'-' { 1 } else { 0 };
    if start == bytes.len() {
        return false;
    }
    let mut seen_dot = false;
    let mut seen_digit = false;
    for &b in &bytes[start..] {
        if b.is_ascii_digit() {
            seen_digit = true;
        } else if b == b'.' && !seen_dot {
            seen_dot = true;
        } else {
            return false;
        }
    }
    seen_digit
}

fn quote_sql_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        if ch == '\'' {
            out.push_str("''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

/// Reconstruct an executable SQL string by substituting `$1, $2, ...` with bound parameters.
/// Respects single-quoted strings, double-quoted identifiers, dollar-quoted strings, and SQL comments.
pub fn render_sql_with_params(sql: &str, params: &[BoundParam], redact: bool) -> String {
    if params.is_empty() {
        return if redact {
            redact_sql_literals(sql)
        } else {
            sql.to_owned()
        };
    }

    let base_sql = if redact {
        redact_sql_literals(sql)
    } else {
        sql.to_owned()
    };

    let bytes = base_sql.as_bytes();
    let mut out = String::with_capacity(base_sql.len() + params.len() * 8);
    let mut i = 0;

    while i < bytes.len() {
        let b = bytes[i];
        // Line comment -- ...
        if b == b'-' && i + 1 < bytes.len() && bytes[i + 1] == b'-' {
            let start = i;
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            out.push_str(&base_sql[start..i]);
            continue;
        }
        // Block comment /* ... */
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            let start = i;
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            out.push_str(&base_sql[start..i]);
            continue;
        }
        // Single-quoted string literal
        if b == b'\'' {
            let start = i;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\'' {
                    i += 1;
                    if i < bytes.len() && bytes[i] == b'\'' {
                        i += 1;
                        continue;
                    }
                    break;
                }
                i += 1;
            }
            out.push_str(&base_sql[start..i]);
            continue;
        }
        // Double-quoted identifier
        if b == b'"' {
            let start = i;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'"' {
                    i += 1;
                    if i < bytes.len() && bytes[i] == b'"' {
                        i += 1;
                        continue;
                    }
                    break;
                }
                i += 1;
            }
            out.push_str(&base_sql[start..i]);
            continue;
        }
        // Positional placeholder $1, $2, ... (not dollar-quoting $$)
        if b == b'$' {
            if let Some((tag_end, tag)) = parse_dollar_quote_tag(&base_sql[i..]) {
                let start = i;
                let after_open = i + tag_end;
                if let Some(close_rel) = base_sql[after_open..].find(tag) {
                    i = after_open + close_rel + tag.len();
                } else {
                    i = bytes.len();
                }
                out.push_str(&base_sql[start..i]);
                continue;
            }

            let mut j = i + 1;
            while j < bytes.len() && bytes[j].is_ascii_digit() {
                j += 1;
            }
            let prev_is_ident = i > 0 && is_ident_char(bytes[i - 1]);
            let next_is_ident = j < bytes.len() && is_ident_char(bytes[j]);
            if j > i + 1 && !prev_is_ident && !next_is_ident {
                if let Ok(idx) = base_sql[i + 1..j].parse::<usize>() {
                    if idx >= 1 && idx <= params.len() {
                        out.push_str(&params[idx - 1].to_sql_literal(redact));
                        i = j;
                        continue;
                    }
                }
            }
        }

        // Advance one UTF-8 char
        let ch = base_sql[i..].chars().next().expect("valid utf8");
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

/// Redact string and numeric literals inside raw SQL while preserving structure and `$1` placeholders.
pub fn redact_sql_literals(sql: &str) -> String {
    let bytes = sql.as_bytes();
    let mut out = String::with_capacity(sql.len());
    let mut i = 0;

    while i < bytes.len() {
        let b = bytes[i];
        // Line comment
        if b == b'-' && i + 1 < bytes.len() && bytes[i + 1] == b'-' {
            let start = i;
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            out.push_str(&sql[start..i]);
            continue;
        }
        // Block comment
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            let start = i;
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            out.push_str(&sql[start..i]);
            continue;
        }
        // Single-quoted literal -> '<REDACTED>'
        if b == b'\'' {
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\'' {
                    i += 1;
                    if i < bytes.len() && bytes[i] == b'\'' {
                        i += 1;
                        continue;
                    }
                    break;
                }
                i += 1;
            }
            out.push_str("'<REDACTED>'");
            continue;
        }
        // Double-quoted identifier
        if b == b'"' {
            let start = i;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'"' {
                    i += 1;
                    if i < bytes.len() && bytes[i] == b'"' {
                        i += 1;
                        continue;
                    }
                    break;
                }
                i += 1;
            }
            out.push_str(&sql[start..i]);
            continue;
        }
        // Dollar-quoted literal -> '<REDACTED>'
        if b == b'$' {
            if let Some((tag_end, tag)) = parse_dollar_quote_tag(&sql[i..]) {
                let after_open = i + tag_end;
                if let Some(close_rel) = sql[after_open..].find(tag) {
                    i = after_open + close_rel + tag.len();
                } else {
                    i = bytes.len();
                }
                out.push_str("'<REDACTED>'");
                continue;
            }
            // Preserve $1, $2 placeholders for subsequent param substitution
            let mut j = i + 1;
            while j < bytes.len() && bytes[j].is_ascii_digit() {
                j += 1;
            }
            if j > i + 1 {
                out.push_str(&sql[i..j]);
                i = j;
                continue;
            }
        }
        // Numeric literal outside identifier
        if b.is_ascii_digit() && (i == 0 || !is_ident_char(bytes[i - 1])) {
            let mut j = i + 1;
            while j < bytes.len()
                && (bytes[j].is_ascii_hexdigit()
                    || bytes[j] == b'.'
                    || bytes[j] == b'x'
                    || bytes[j] == b'X')
            {
                j += 1;
            }
            out.push('?');
            i = j;
            continue;
        }

        let ch = sql[i..].chars().next().expect("valid utf8");
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

/// Normalize SQL into a canonical fingerprint for aggregation and N+1 detection.
///
/// - Strips comments
/// - Replaces string literals, dollar-quoted literals, numeric literals, and `$N` placeholders with `?`
/// - Collapses `IN (?, ?, ...)` lists to `IN (?)`
/// - Collapses whitespace to single spaces and removes trailing semicolons
pub fn fingerprint_sql(sql: &str) -> String {
    let bytes = sql.as_bytes();
    let mut raw = String::with_capacity(sql.len());
    let mut i = 0;

    while i < bytes.len() {
        let b = bytes[i];

        // Strip -- line comments
        if b == b'-' && i + 1 < bytes.len() && bytes[i + 1] == b'-' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            raw.push(' ');
            continue;
        }
        // Strip /* ... */ block comments
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            raw.push(' ');
            continue;
        }
        // Single-quoted string literal -> ?
        if b == b'\'' {
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\'' {
                    i += 1;
                    if i < bytes.len() && bytes[i] == b'\'' {
                        i += 1;
                        continue;
                    }
                    break;
                }
                i += 1;
            }
            raw.push('?');
            continue;
        }
        // Double-quoted identifier kept intact
        if b == b'"' {
            let start = i;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'"' {
                    i += 1;
                    if i < bytes.len() && bytes[i] == b'"' {
                        i += 1;
                        continue;
                    }
                    break;
                }
                i += 1;
            }
            raw.push_str(&sql[start..i]);
            continue;
        }
        // Dollar-quoted literal or $1 placeholder -> ?
        if b == b'$' {
            if let Some((tag_end, tag)) = parse_dollar_quote_tag(&sql[i..]) {
                let after_open = i + tag_end;
                if let Some(close_rel) = sql[after_open..].find(tag) {
                    i = after_open + close_rel + tag.len();
                } else {
                    i = bytes.len();
                }
                raw.push('?');
                continue;
            }
            let mut j = i + 1;
            while j < bytes.len() && bytes[j].is_ascii_digit() {
                j += 1;
            }
            if j > i + 1 && (i == 0 || !is_ident_char(bytes[i - 1])) {
                raw.push('?');
                i = j;
                continue;
            }
        }
        // Numeric literal -> ?
        if b.is_ascii_digit() && (i == 0 || !is_ident_char(bytes[i - 1])) {
            let mut j = i + 1;
            while j < bytes.len()
                && (bytes[j].is_ascii_hexdigit()
                    || bytes[j] == b'.'
                    || bytes[j] == b'x'
                    || bytes[j] == b'X'
                    || bytes[j] == b'e'
                    || bytes[j] == b'E')
            {
                j += 1;
            }
            raw.push('?');
            i = j;
            continue;
        }
        // Collapse whitespace
        if b.is_ascii_whitespace() {
            if !raw.ends_with(' ') && !raw.is_empty() {
                raw.push(' ');
            }
            i += 1;
            continue;
        }

        let ch = sql[i..].chars().next().expect("valid utf8");
        raw.push(ch);
        i += ch.len_utf8();
    }

    let trimmed = raw.trim().trim_end_matches(';').trim();
    collapse_in_lists(trimmed)
}

/// Collapse `IN (?, ?, ...)` or `in ( ?, ? )` into `IN (?)`.
fn collapse_in_lists(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        if (bytes[i] == b'(') && ends_with_in_keyword(&out) {
            // Check if parenthesized content is only `?`, `,`, and spaces.
            let mut j = i + 1;
            let mut saw_q = false;
            let mut valid = true;
            while j < bytes.len() && bytes[j] != b')' {
                match bytes[j] {
                    b'?' => saw_q = true,
                    b',' | b' ' => {}
                    _ => {
                        valid = false;
                        break;
                    }
                }
                j += 1;
            }
            if valid && saw_q && j < bytes.len() && bytes[j] == b')' {
                out.push_str("(?)");
                i = j + 1;
                continue;
            }
        }
        let ch = s[i..].chars().next().expect("valid utf8");
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn ends_with_in_keyword(prefix: &str) -> bool {
    let trimmed = prefix.trim_end();
    if trimmed.len() < 2 {
        return false;
    }
    let tail = &trimmed[trimmed.len() - 2..];
    if !tail.eq_ignore_ascii_case("in") {
        return false;
    }
    trimmed.len() == 2 || !is_ident_char(trimmed.as_bytes()[trimmed.len() - 3])
}

fn is_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn parse_dollar_quote_tag(s: &str) -> Option<(usize, &str)> {
    let bytes = s.as_bytes();
    if bytes.len() < 2 || bytes[0] != b'$' {
        return None;
    }
    if bytes[1] == b'$' {
        return Some((2, "$$"));
    }
    if !(bytes[1].is_ascii_alphabetic() || bytes[1] == b'_') {
        return None;
    }
    let mut j = 2;
    while j < bytes.len() && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
        j += 1;
    }
    if j < bytes.len() && bytes[j] == b'$' {
        Some((j + 1, &s[..=j]))
    } else {
        None
    }
}

/// Extract affected/returned row count from a PostgreSQL `CommandComplete` tag (e.g. `"SELECT 5"`, `"INSERT 0 1"`).
pub fn parse_command_tag_rows(tag: &str) -> Option<u64> {
    let last = tag.split_whitespace().last()?;
    last.parse::<u64>().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprints_literals_params_comments_and_in_lists() {
        assert_eq!(
            fingerprint_sql("SELECT * FROM orders WHERE user_id = 42 AND status = 'paid';"),
            "SELECT * FROM orders WHERE user_id = ? AND status = ?"
        );
        assert_eq!(
            fingerprint_sql(
                "/* load items */ SELECT id FROM items WHERE id IN (1, 2, 3, 4) -- tail"
            ),
            "SELECT id FROM items WHERE id IN (?)"
        );
        assert_eq!(
            fingerprint_sql("SELECT * FROM users WHERE id = $1 AND email = $2"),
            "SELECT * FROM users WHERE id = ? AND email = ?"
        );
        assert_eq!(
            fingerprint_sql("SELECT col1, col2 FROM t1 WHERE col1 = 100"),
            "SELECT col1, col2 FROM t1 WHERE col1 = ?"
        );
    }

    #[test]
    fn reconstructs_extended_query_params_and_redacts() {
        let params = vec![
            BoundParam {
                format: FormatCode::Text,
                raw: Some(Bytes::from_static(b"42")),
                oid: Some(23),
            },
            BoundParam {
                format: FormatCode::Text,
                raw: Some(Bytes::from_static(b"O'Reilly")),
                oid: Some(25),
            },
            BoundParam {
                format: FormatCode::Text,
                raw: None,
                oid: None,
            },
        ];
        let sql = "SELECT '$1' AS lit, * FROM users WHERE id = $1 AND name = $2 AND deleted_at IS DISTINCT FROM $3";
        let rendered = render_sql_with_params(sql, &params, false);
        assert_eq!(
            rendered,
            "SELECT '$1' AS lit, * FROM users WHERE id = 42 AND name = 'O''Reilly' AND deleted_at IS DISTINCT FROM NULL"
        );

        let redacted = render_sql_with_params(sql, &params, true);
        assert_eq!(
            redacted,
            "SELECT '<REDACTED>' AS lit, * FROM users WHERE id = '<REDACTED>' AND name = '<REDACTED>' AND deleted_at IS DISTINCT FROM NULL"
        );
    }

    #[test]
    fn decodes_binary_params_safely() {
        let int4 = BoundParam {
            format: FormatCode::Binary,
            raw: Some(Bytes::copy_from_slice(&1234i32.to_be_bytes())),
            oid: Some(OID_INT4),
        };
        assert_eq!(int4.to_sql_literal(false), "1234");

        let bad_utf8 = BoundParam {
            format: FormatCode::Text,
            raw: Some(Bytes::from_static(&[0xff, 0x00, 0xab])),
            oid: None,
        };
        assert_eq!(bad_utf8.to_sql_literal(false), "'\\xff00ab'::bytea");
    }

    #[test]
    fn parses_command_tags() {
        assert_eq!(parse_command_tag_rows("SELECT 12"), Some(12));
        assert_eq!(parse_command_tag_rows("INSERT 0 3"), Some(3));
        assert_eq!(parse_command_tag_rows("UPDATE 1"), Some(1));
        assert_eq!(parse_command_tag_rows("BEGIN"), None);
    }
}
