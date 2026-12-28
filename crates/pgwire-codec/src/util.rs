use bytes::{Buf, BufMut, Bytes, BytesMut};

use crate::types::format_hex;
use crate::CodecError;

/// Cursor over a slice for safe, zero-panic binary decoding.
pub(crate) struct SliceReader<'a> {
    buf: &'a [u8],
}

impl<'a> SliceReader<'a> {
    pub(crate) fn new(buf: &'a [u8]) -> Self {
        Self { buf }
    }

    pub(crate) fn remaining(&self) -> usize {
        self.buf.len()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    pub(crate) fn read_u8(&mut self, context: &'static str) -> Result<u8, CodecError> {
        if self.buf.is_empty() {
            return Err(CodecError::UnexpectedEof { context });
        }
        let v = self.buf[0];
        self.buf = &self.buf[1..];
        Ok(v)
    }

    pub(crate) fn read_i16(&mut self, context: &'static str) -> Result<i16, CodecError> {
        if self.buf.len() < 2 {
            return Err(CodecError::UnexpectedEof { context });
        }
        let v = i16::from_be_bytes([self.buf[0], self.buf[1]]);
        self.buf = &self.buf[2..];
        Ok(v)
    }

    pub(crate) fn read_u16(&mut self, context: &'static str) -> Result<u16, CodecError> {
        if self.buf.len() < 2 {
            return Err(CodecError::UnexpectedEof { context });
        }
        let v = u16::from_be_bytes([self.buf[0], self.buf[1]]);
        self.buf = &self.buf[2..];
        Ok(v)
    }

    pub(crate) fn read_i32(&mut self, context: &'static str) -> Result<i32, CodecError> {
        if self.buf.len() < 4 {
            return Err(CodecError::UnexpectedEof { context });
        }
        let v = i32::from_be_bytes([self.buf[0], self.buf[1], self.buf[2], self.buf[3]]);
        self.buf = &self.buf[4..];
        Ok(v)
    }

    pub(crate) fn read_u32(&mut self, context: &'static str) -> Result<u32, CodecError> {
        if self.buf.len() < 4 {
            return Err(CodecError::UnexpectedEof { context });
        }
        let v = u32::from_be_bytes([self.buf[0], self.buf[1], self.buf[2], self.buf[3]]);
        self.buf = &self.buf[4..];
        Ok(v)
    }

    pub(crate) fn read_bytes(
        &mut self,
        len: usize,
        context: &'static str,
    ) -> Result<Bytes, CodecError> {
        if self.buf.len() < len {
            return Err(CodecError::UnexpectedEof { context });
        }
        let out = Bytes::copy_from_slice(&self.buf[..len]);
        self.buf = &self.buf[len..];
        Ok(out)
    }

    pub(crate) fn read_rest(&mut self) -> Bytes {
        let out = Bytes::copy_from_slice(self.buf);
        self.buf = &[];
        out
    }

    /// Read a NUL-terminated C-string. Non-UTF-8 bytes are safely converted to hex so decoding never panics.
    pub(crate) fn read_cstring(&mut self, context: &'static str) -> Result<String, CodecError> {
        let pos = self
            .buf
            .iter()
            .position(|&b| b == 0)
            .ok_or(CodecError::MissingNulTerminator { context })?;
        let raw = &self.buf[..pos];
        self.buf = &self.buf[pos + 1..];
        match std::str::from_utf8(raw) {
            Ok(s) => Ok(s.to_owned()),
            Err(_) => Ok(format_hex(raw)),
        }
    }
}

/// Write a NUL-terminated string into `dst`. Any embedded NUL bytes are stripped to preserve wire framing.
pub(crate) fn put_cstring(dst: &mut BytesMut, s: &str) {
    for b in s.as_bytes() {
        if *b != 0 {
            dst.put_u8(*b);
        }
    }
    dst.put_u8(0);
}

/// Extract a tagged PG v3 frame `(tag, payload)` from `src` if complete.
/// Wire layout: `[1-byte tag][4-byte big-endian length inclusive of length field][payload]`.
pub(crate) fn read_tagged_frame(
    src: &mut BytesMut,
    max_message_size: usize,
) -> Result<Option<(u8, Bytes)>, CodecError> {
    if src.len() < 5 {
        return Ok(None);
    }

    let tag = src[0];
    let raw_len = i32::from_be_bytes([src[1], src[2], src[3], src[4]]);
    if raw_len < 4 {
        return Err(CodecError::InvalidLength {
            len: raw_len,
            min: 4,
        });
    }
    let len = raw_len as usize;
    if len > max_message_size {
        return Err(CodecError::MessageTooLarge {
            len,
            max: max_message_size,
        });
    }

    let total_frame_len = 1usize.checked_add(len).ok_or(CodecError::MessageTooLarge {
        len,
        max: max_message_size,
    })?;
    if src.len() < total_frame_len {
        return Ok(None);
    }

    src.advance(5);
    let payload = src.split_to(len - 4).freeze();
    Ok(Some((tag, payload)))
}

/// Write a tagged PG v3 frame with the given `tag` and `payload`.
pub(crate) fn write_tagged_frame(dst: &mut BytesMut, tag: u8, payload: &[u8]) {
    dst.put_u8(tag);
    dst.put_i32((payload.len() + 4) as i32);
    dst.put_slice(payload);
}
