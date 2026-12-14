use std::collections::BTreeMap;

use crate::error::CoreError;

use super::{JsonValue, parse_strict_number};

/// Strictly parses UTF-8 JSON bytes according to MIP-01 rules:
/// - Rejects duplicate object member names at any depth
/// - Rejects floating-point (non-integer) numbers and integers outside IEEE 754 safe range
/// - Rejects lone UTF-16 surrogates and invalid UTF-8
/// - Enforces container nesting depth (outermost object/array is depth 1)
/// - Does NOT Unicode-normalize strings
pub fn parse_strict_json(bytes: &[u8], max_depth: usize) -> Result<JsonValue, CoreError> {
    let text = std::str::from_utf8(bytes)
        .map_err(|e| CoreError::InvalidJson(format!("invalid UTF-8: {e}")))?;
    let mut parser = StrictJsonParser::new(text.as_bytes(), max_depth);
    parser.skip_ws();
    let value = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(CoreError::InvalidJson(format!(
            "trailing characters at byte {}",
            parser.pos
        )));
    }
    Ok(value)
}

struct StrictJsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    max_depth: usize,
}

impl<'a> StrictJsonParser<'a> {
    fn new(bytes: &'a [u8], max_depth: usize) -> Self {
        Self {
            bytes,
            pos: 0,
            max_depth,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            match b {
                b' ' | b'\t' | b'\r' | b'\n' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, CoreError> {
        self.skip_ws();
        let b = self
            .peek()
            .ok_or_else(|| CoreError::InvalidJson("unexpected end of JSON input".to_string()))?;
        match b {
            b'{' => self.parse_object(depth),
            b'[' => self.parse_array(depth),
            b'"' => Ok(JsonValue::String(self.parse_string()?)),
            b't' => self.parse_literal(b"true", JsonValue::Bool(true)),
            b'f' => self.parse_literal(b"false", JsonValue::Bool(false)),
            b'n' => self.parse_literal(b"null", JsonValue::Null),
            b'-' | b'0'..=b'9' => self.parse_number(),
            other => Err(CoreError::InvalidJson(format!(
                "unexpected byte 0x{other:02x} at offset {}",
                self.pos
            ))),
        }
    }

    fn parse_literal(&mut self, expected: &[u8], val: JsonValue) -> Result<JsonValue, CoreError> {
        if self.bytes[self.pos..].starts_with(expected) {
            self.pos += expected.len();
            Ok(val)
        } else {
            Err(CoreError::InvalidJson(format!(
                "invalid literal at byte {}",
                self.pos
            )))
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, CoreError> {
        let next_depth = depth + 1;
        if next_depth > self.max_depth {
            return Err(CoreError::InvalidJson(format!(
                "JSON nesting depth exceeds limit {}",
                self.max_depth
            )));
        }
        self.pos += 1;
        self.skip_ws();
        let mut map = BTreeMap::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(map));
        }

        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(CoreError::InvalidJson(format!(
                    "expected object key string at byte {}",
                    self.pos
                )));
            }
            let key = self.parse_string()?;
            if map.contains_key(&key) {
                return Err(CoreError::InvalidJson(format!(
                    "duplicate object key: {key:?}"
                )));
            }
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(CoreError::InvalidJson(format!(
                    "expected ':' after key at byte {}",
                    self.pos
                )));
            }
            self.pos += 1;
            let value = self.parse_value(next_depth)?;
            map.insert(key, value);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    break;
                }
                _ => {
                    return Err(CoreError::InvalidJson(format!(
                        "expected ',' or '}}' in object at byte {}",
                        self.pos
                    )));
                }
            }
        }
        Ok(JsonValue::Object(map))
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, CoreError> {
        let next_depth = depth + 1;
        if next_depth > self.max_depth {
            return Err(CoreError::InvalidJson(format!(
                "JSON nesting depth exceeds limit {}",
                self.max_depth
            )));
        }
        self.pos += 1;
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }

        loop {
            let val = self.parse_value(next_depth)?;
            items.push(val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    break;
                }
                _ => {
                    return Err(CoreError::InvalidJson(format!(
                        "expected ',' or ']' in array at byte {}",
                        self.pos
                    )));
                }
            }
        }
        Ok(JsonValue::Array(items))
    }

    fn parse_string(&mut self) -> Result<String, CoreError> {
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b < 0x20 {
                return Err(CoreError::InvalidJson(format!(
                    "unescaped control character 0x{b:02x} in string at byte {}",
                    self.pos
                )));
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = *self.bytes.get(self.pos).ok_or_else(|| {
                    CoreError::InvalidJson("unterminated escape sequence".to_string())
                })?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code_unit = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&code_unit) {
                            if !self.bytes[self.pos..].starts_with(b"\\u") {
                                return Err(CoreError::InvalidJson(
                                    "lone high UTF-16 surrogate in string".to_string(),
                                ));
                            }
                            self.pos += 2;
                            let low = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err(CoreError::InvalidJson(
                                    "high surrogate not followed by valid low surrogate"
                                        .to_string(),
                                ));
                            }
                            let combined = 0x10000
                                + (((code_unit as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                            let ch = char::from_u32(combined).ok_or_else(|| {
                                CoreError::InvalidJson("invalid surrogate pair".to_string())
                            })?;
                            out.push(ch);
                        } else if (0xDC00..=0xDFFF).contains(&code_unit) {
                            return Err(CoreError::InvalidJson(
                                "lone low UTF-16 surrogate in string".to_string(),
                            ));
                        } else {
                            let ch = char::from_u32(code_unit as u32).ok_or_else(|| {
                                CoreError::InvalidJson("invalid unicode scalar".to_string())
                            })?;
                            out.push(ch);
                        }
                    }
                    other => {
                        return Err(CoreError::InvalidJson(format!(
                            "invalid escape sequence '\\{}'",
                            other as char
                        )));
                    }
                }
            } else {
                let rest = std::str::from_utf8(&self.bytes[self.pos..])
                    .map_err(|e| CoreError::InvalidJson(format!("invalid UTF-8: {e}")))?;
                let ch = rest
                    .chars()
                    .next()
                    .ok_or_else(|| CoreError::InvalidJson("unterminated string".to_string()))?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err(CoreError::InvalidJson("unterminated string".to_string()))
    }

    fn parse_hex4(&mut self) -> Result<u16, CoreError> {
        if self.pos + 4 > self.bytes.len() {
            return Err(CoreError::InvalidJson(
                "truncated \\uXXXX escape".to_string(),
            ));
        }
        let hex_slice = &self.bytes[self.pos..self.pos + 4];
        self.pos += 4;
        let mut val: u16 = 0;
        for &b in hex_slice {
            let digit = match b {
                b'0'..=b'9' => (b - b'0') as u16,
                b'a'..=b'f' => (b - b'a' + 10) as u16,
                b'A'..=b'F' => (b - b'A' + 10) as u16,
                _ => {
                    return Err(CoreError::InvalidJson(
                        "non-hex digit in \\uXXXX escape".to_string(),
                    ));
                }
            };
            val = (val << 4) | digit;
        }
        Ok(val)
    }

    fn parse_number(&mut self) -> Result<JsonValue, CoreError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => {
                return Err(CoreError::InvalidJson(format!(
                    "invalid number at byte {start}"
                )));
            }
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(CoreError::InvalidJson(format!(
                    "missing fraction digits at byte {}",
                    self.pos
                )));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(CoreError::InvalidJson(format!(
                    "missing exponent digits at byte {}",
                    self.pos
                )));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        let raw = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|e| CoreError::InvalidJson(format!("invalid number UTF-8: {e}")))?;
        parse_strict_number(raw)
    }
}
