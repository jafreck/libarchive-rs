//! Custom JSON encoder for `libarchive-probe`.
//!
//! Emits valid UTF-8 characters directly inside JSON strings (escaping only
//! JSON-required control characters, `"` and `\`) and escapes each invalid
//! UTF-8 byte as lowercase `\u00xx`.

/// Streaming string-building JSON encoder with automatic comma management.
#[derive(Debug, Default)]
pub struct JsonWriter {
    buf: String,
    /// Stack tracking whether the current container (`{` or `[`) already has at
    /// least one element emitted.
    needs_comma: Vec<bool>,
}

impl JsonWriter {
    /// Create a new empty [`JsonWriter`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            buf: String::with_capacity(256),
            needs_comma: Vec::new(),
        }
    }

    /// Consume the writer and return the encoded JSON string.
    #[must_use]
    pub fn into_string(self) -> String {
        self.buf
    }

    fn before_item(&mut self) {
        if let Some(comma) = self.needs_comma.last_mut() {
            if *comma {
                self.buf.push(',');
            } else {
                *comma = true;
            }
        }
    }

    /// Begin a JSON object (`{`).
    pub fn begin_object(&mut self) {
        self.before_item();
        self.buf.push('{');
        self.needs_comma.push(false);
    }

    /// End the current JSON object (`}`).
    pub fn end_object(&mut self) {
        self.needs_comma.pop();
        self.buf.push('}');
    }

    /// End the current JSON array (`]`).
    pub fn end_array(&mut self) {
        self.needs_comma.pop();
        self.buf.push(']');
    }

    /// Write an object field key (`"key":`). Must be followed by a value call
    /// or `begin_object_field` / `begin_array_field`.
    fn write_key(&mut self, key: &str) {
        self.before_item();
        push_str(&mut self.buf, key);
        self.buf.push(':');
    }

    /// Begin a nested array value for `key` (`"key":[`).
    pub fn begin_array_field(&mut self, key: &str) {
        self.write_key(key);
        self.buf.push('[');
        self.needs_comma.push(false);
    }

    /// Write a string field (`"key":"val"`).
    pub fn field_str(&mut self, key: &str, value: &str) {
        self.write_key(key);
        push_str(&mut self.buf, value);
    }

    /// Write a raw-byte string field (`"key":"..."`), emitting valid UTF-8
    /// directly and escaping invalid UTF-8 bytes as `\u00xx`.
    pub fn field_bytes(&mut self, key: &str, value: &[u8]) {
        self.write_key(key);
        push_bytes_str(&mut self.buf, value);
    }

    /// Write an optional UTF-8 string field (`"key":"val"` or `"key":null`).
    pub fn field_opt_str(&mut self, key: &str, value: Option<&str>) {
        self.write_key(key);
        match value {
            Some(s) => push_str(&mut self.buf, s),
            None => self.buf.push_str("null"),
        }
    }

    /// Write an optional raw-byte string field (`"key":"..."` or `"key":null`).
    pub fn field_opt_bytes(&mut self, key: &str, value: Option<&[u8]>) {
        self.write_key(key);
        match value {
            Some(b) => push_bytes_str(&mut self.buf, b),
            None => self.buf.push_str("null"),
        }
    }

    /// Write a signed 64-bit integer field.
    pub fn field_i64(&mut self, key: &str, value: i64) {
        self.write_key(key);
        push_i64(&mut self.buf, value);
    }

    /// Write an optional signed 64-bit integer field.
    pub fn field_opt_i64(&mut self, key: &str, value: Option<i64>) {
        self.write_key(key);
        match value {
            Some(v) => push_i64(&mut self.buf, v),
            None => self.buf.push_str("null"),
        }
    }

    /// Write an optional unsigned 64-bit integer field.
    pub fn field_opt_u64(&mut self, key: &str, value: Option<u64>) {
        self.write_key(key);
        match value {
            Some(v) => push_u64(&mut self.buf, v),
            None => self.buf.push_str("null"),
        }
    }

    /// Write an unsigned 32-bit integer field.
    pub fn field_u32(&mut self, key: &str, value: u32) {
        self.write_key(key);
        push_u64(&mut self.buf, u64::from(value));
    }

    /// Write a boolean field.
    pub fn field_bool(&mut self, key: &str, value: bool) {
        self.write_key(key);
        self.buf.push_str(if value { "true" } else { "false" });
    }

    /// Write a UTF-8 string element inside an array.
    pub fn elem_str(&mut self, value: &str) {
        self.before_item();
        push_str(&mut self.buf, value);
    }

    /// Write a raw-byte string element inside an array.
    pub fn elem_bytes(&mut self, value: &[u8]) {
        self.before_item();
        push_bytes_str(&mut self.buf, value);
    }
}

/// Append a JSON-encoded UTF-8 string literal (including surrounding quotes) to `out`.
pub fn push_str(out: &mut String, s: &str) {
    out.push('"');
    push_escaped_str_body(out, s);
    out.push('"');
}

/// Append a JSON-encoded raw byte string literal (including surrounding quotes)
/// to `out`, emitting valid UTF-8 directly and escaping invalid UTF-8 bytes as
/// `\u00xx`.
pub fn push_bytes_str(out: &mut String, bytes: &[u8]) {
    out.push('"');
    let mut remaining = bytes;
    while !remaining.is_empty() {
        match std::str::from_utf8(remaining) {
            Ok(valid) => {
                push_escaped_str_body(out, valid);
                break;
            }
            Err(err) => {
                let valid_len = err.valid_up_to();
                if valid_len > 0 {
                    if let Ok(valid) = std::str::from_utf8(&remaining[..valid_len]) {
                        push_escaped_str_body(out, valid);
                    }
                }
                let invalid_len = err.error_len().unwrap_or(remaining.len() - valid_len);
                for &b in &remaining[valid_len..valid_len + invalid_len] {
                    push_u00xx(out, b);
                }
                remaining = &remaining[valid_len + invalid_len..];
            }
        }
    }
    out.push('"');
}

fn push_escaped_str_body(out: &mut String, s: &str) {
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => push_u00xx(out, c as u8),
            c => out.push(c),
        }
    }
}

fn push_u00xx(out: &mut String, byte: u8) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.push_str("\\u00");
    out.push(HEX[(byte >> 4) as usize] as char);
    out.push(HEX[(byte & 0x0f) as usize] as char);
}

fn push_i64(out: &mut String, value: i64) {
    use std::fmt::Write as _;
    let _ = write!(out, "{value}");
}

fn push_u64(out: &mut String, value: u64) {
    use std::fmt::Write as _;
    let _ = write!(out, "{value}");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_ascii_escapes_and_control_chars() {
        let mut out = String::new();
        push_str(&mut out, "a\"b\\c\n\r\t\u{0008}\u{000C}\u{0000}\u{001F}");
        assert_eq!(out, r#""a\"b\\c\n\r\t\b\f\u0000\u001f""#);
    }

    #[test]
    fn emits_valid_utf8_directly() {
        let mut out = String::new();
        let text = "café 日本語 🦀";
        push_bytes_str(&mut out, text.as_bytes());
        assert_eq!(out, "\"café 日本語 🦀\"");
    }

    #[test]
    fn escapes_invalid_utf8_bytes_as_u00xx() {
        let mut out = String::new();
        push_bytes_str(&mut out, b"bad_\xff_mid_\x80\xfe_end");
        assert_eq!(out, r#""bad_\u00ff_mid_\u0080\u00fe_end""#);
    }

    #[test]
    fn handles_mixed_valid_and_invalid_utf8() {
        let mut out = String::new();
        // \xc3\xa9 is valid UTF-8 'é', lone \xc3 is invalid, \xe2\x82 is truncated 3-byte seq
        let raw = b"pre_\xc3\xa9_\xc3_mid_\xe2\x82";
        push_bytes_str(&mut out, raw);
        assert_eq!(out, "\"pre_é_\\u00c3_mid_\\u00e2\\u0082\"");
    }

    #[test]
    fn encodes_nested_objects_and_arrays() {
        let mut w = JsonWriter::new();
        w.begin_object();
        w.field_str("status", "ok");
        w.field_opt_str("error", None);
        w.field_u32("code", 42);
        w.field_i64("neg", -7);
        w.field_bool("flag", true);
        w.begin_array_field("items");
        w.elem_str("one");
        w.elem_bytes(b"two\xff");
        w.end_array();
        w.end_object();
        assert_eq!(
            w.into_string(),
            r#"{"status":"ok","error":null,"code":42,"neg":-7,"flag":true,"items":["one","two\u00ff"]}"#
        );
    }
}
