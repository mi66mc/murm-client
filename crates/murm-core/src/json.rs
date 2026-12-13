use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::error::CoreError;

/// IEEE 754 exact safe-integer bounds required by MIP-01: -(2^53 - 1) ..= (2^53 - 1).
pub const MIN_SAFE_INT: i64 = -9_007_199_254_740_991;
pub const MAX_SAFE_INT: i64 = 9_007_199_254_740_991;

/// Default maximum JSON nesting depth (MIP-03 default is 32).
pub const DEFAULT_MAX_JSON_DEPTH: usize = 32;

/// Strict MIP-01 JSON value: numbers are strictly exact safe integers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Int(i64),
    String(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

impl JsonValue {
    pub fn as_object(&self) -> Option<&BTreeMap<String, JsonValue>> {
        match self {
            JsonValue::Object(map) => Some(map),
            _ => None,
        }
    }

    pub fn as_object_mut(&mut self) -> Option<&mut BTreeMap<String, JsonValue>> {
        match self {
            JsonValue::Object(map) => Some(map),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            JsonValue::Array(arr) => Some(arr),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            JsonValue::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            JsonValue::Int(n) => Some(*n),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            JsonValue::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn is_null(&self) -> bool {
        matches!(self, JsonValue::Null)
    }

    /// Converts to `serde_json::Value` for ergonomics/IPC.
    pub fn to_serde_value(&self) -> serde_json::Value {
        match self {
            JsonValue::Null => serde_json::Value::Null,
            JsonValue::Bool(b) => serde_json::Value::Bool(*b),
            JsonValue::Int(n) => serde_json::Value::Number((*n).into()),
            JsonValue::String(s) => serde_json::Value::String(s.clone()),
            JsonValue::Array(arr) => {
                serde_json::Value::Array(arr.iter().map(JsonValue::to_serde_value).collect())
            }
            JsonValue::Object(map) => {
                let mut out = serde_json::Map::new();
                for (k, v) in map {
                    out.insert(k.clone(), v.to_serde_value());
                }
                serde_json::Value::Object(out)
            }
        }
    }

    /// Converts from a `serde_json::Value` while strictly validating safe integers and depth.
    pub fn from_serde_value(
        value: &serde_json::Value,
        max_depth: usize,
    ) -> Result<JsonValue, CoreError> {
        from_serde_inner(value, 0, max_depth)
    }
}

fn from_serde_inner(
    value: &serde_json::Value,
    depth: usize,
    max_depth: usize,
) -> Result<JsonValue, CoreError> {
    match value {
        serde_json::Value::Null => Ok(JsonValue::Null),
        serde_json::Value::Bool(b) => Ok(JsonValue::Bool(*b)),
        serde_json::Value::Number(num) => {
            if let Some(i) = num.as_i64() {
                if (MIN_SAFE_INT..=MAX_SAFE_INT).contains(&i) {
                    Ok(JsonValue::Int(i))
                } else {
                    Err(CoreError::InvalidJson(format!(
                        "integer {i} outside safe integer range"
                    )))
                }
            } else {
                // Re-parse exact textual form to validate e.g. 1.0 or reject floats
                parse_strict_number(&num.to_string())
            }
        }
        serde_json::Value::String(s) => Ok(JsonValue::String(s.clone())),
        serde_json::Value::Array(arr) => {
            let next_depth = depth + 1;
            if next_depth > max_depth {
                return Err(CoreError::InvalidJson(format!(
                    "JSON nesting depth exceeds limit {max_depth}"
                )));
            }
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                out.push(from_serde_inner(item, next_depth, max_depth)?);
            }
            Ok(JsonValue::Array(out))
        }
        serde_json::Value::Object(map) => {
            let next_depth = depth + 1;
            if next_depth > max_depth {
                return Err(CoreError::InvalidJson(format!(
                    "JSON nesting depth exceeds limit {max_depth}"
                )));
            }
            let mut out = BTreeMap::new();
            for (k, v) in map {
                out.insert(k.clone(), from_serde_inner(v, next_depth, max_depth)?);
            }
            Ok(JsonValue::Object(out))
        }
    }
}

impl Serialize for JsonValue {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        self.to_serde_value().serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for JsonValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = serde_json::Value::deserialize(deserializer)?;
        JsonValue::from_serde_value(&raw, DEFAULT_MAX_JSON_DEPTH)
            .map_err(serde::de::Error::custom)
    }
}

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
        self.pos += 1; // consume '{'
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
                Some(b',') => {
                    self.pos += 1;
                }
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
        self.pos += 1; // consume '['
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
                Some(b',') => {
                    self.pos += 1;
                }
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
        self.pos += 1; // consume opening '"'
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
                            // High surrogate MUST be followed by \uXXXX low surrogate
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
                // Copy raw UTF-8 character without normalization.
                let rest = std::str::from_utf8(&self.bytes[self.pos..])
                    .map_err(|e| CoreError::InvalidJson(format!("invalid UTF-8: {e}")))?;
                let ch = rest.chars().next().ok_or_else(|| {
                    CoreError::InvalidJson("unterminated string".to_string())
                })?;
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
            Some(b'0') => {
                self.pos += 1;
            }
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

/// Validates and converts an RFC 8259 JSON number token into an exact safe integer
/// WITHOUT lossy floating-point conversion (MIP-01).
pub fn parse_strict_number(raw: &str) -> Result<JsonValue, CoreError> {
    let bytes = raw.as_bytes();
    let mut i = 0;
    let negative = if bytes.first() == Some(&b'-') {
        i += 1;
        true
    } else {
        false
    };

    // Split into integer digits, fractional digits, and optional exponent.
    let int_start = i;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    let int_part = &raw[int_start..i];
    if int_part.is_empty() {
        return Err(CoreError::InvalidJson(format!("invalid number: {raw}")));
    }

    let frac_part = if i < bytes.len() && bytes[i] == b'.' {
        i += 1;
        let frac_start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        let frac = &raw[frac_start..i];
        if frac.is_empty() {
            return Err(CoreError::InvalidJson(format!("invalid number: {raw}")));
        }
        frac
    } else {
        ""
    };

    let exp_val: i128 = if i < bytes.len() && (bytes[i] == b'e' || bytes[i] == b'E') {
        i += 1;
        let exp_neg = if i < bytes.len() && bytes[i] == b'-' {
            i += 1;
            true
        } else {
            if i < bytes.len() && bytes[i] == b'+' {
                i += 1;
            }
            false
        };
        let exp_digits = &raw[i..];
        if exp_digits.is_empty() || !exp_digits.bytes().all(|b| b.is_ascii_digit()) {
            return Err(CoreError::InvalidJson(format!("invalid exponent: {raw}")));
        }
        // Saturate huge exponents safely because any non-zero significand with |exp| > 100
        // is guaranteed either fractional (< 0) or out of safe-integer range (> 0).
        let mut mag: i128 = 0;
        for b in exp_digits.bytes() {
            mag = mag
                .saturating_mul(10)
                .saturating_add((b - b'0') as i128)
                .min(1_000_000_000);
        }
        if exp_neg { -mag } else { mag }
    } else {
        0
    };

    if i != raw.len() && !(raw[int_start..].contains('e') || raw[int_start..].contains('E')) {
        return Err(CoreError::InvalidJson(format!("invalid number: {raw}")));
    }

    // Build combined significand digits without leading zeros.
    let mut digits = String::with_capacity(int_part.len() + frac_part.len());
    digits.push_str(int_part);
    digits.push_str(frac_part);
    let trimmed_start = digits.trim_start_matches('0');
    if trimmed_start.is_empty() {
        // Exact zero (-0, 0.0, 0e999) canonicalizes to 0.
        return Ok(JsonValue::Int(0));
    }

    let mut eff_exp: i128 = exp_val - (frac_part.len() as i128);
    let mut sig = trimmed_start;
    while let Some(stripped) = sig.strip_suffix('0') {
        sig = stripped;
        eff_exp += 1;
    }

    if eff_exp < 0 {
        return Err(CoreError::InvalidJson(format!(
            "floating-point (non-integer) number not permitted: {raw}"
        )));
    }

    // Total decimal digits of exact integer = sig.len() + eff_exp.
    // MAX_SAFE_INT = 9007199254740991 has 16 digits.
    let total_digits = (sig.len() as i128) + eff_exp;
    if total_digits > 16 {
        return Err(CoreError::InvalidJson(format!(
            "integer outside safe range: {raw}"
        )));
    }

    let mut val: i128 = 0;
    for b in sig.bytes() {
        val = val * 10 + ((b - b'0') as i128);
    }
    for _ in 0..eff_exp {
        val *= 10;
    }
    if negative {
        val = -val;
    }
    if val < (MIN_SAFE_INT as i128) || val > (MAX_SAFE_INT as i128) {
        return Err(CoreError::InvalidJson(format!(
            "integer outside safe range: {raw}"
        )));
    }
    Ok(JsonValue::Int(val as i64))
}

/// Serializes a strict `JsonValue` to canonical RFC 8785 JCS UTF-8 JSON string.
/// Object keys are sorted strictly by UTF-16 code units as mandated by RFC 8785 & MIP-02.
pub fn to_jcs_string(value: &JsonValue) -> String {
    let mut out = String::new();
    write_jcs(value, &mut out);
    out
}

fn write_jcs(value: &JsonValue, out: &mut String) {
    match value {
        JsonValue::Null => out.push_str("null"),
        JsonValue::Bool(true) => out.push_str("true"),
        JsonValue::Bool(false) => out.push_str("false"),
        JsonValue::Int(n) => {
            if *n == 0 {
                out.push('0');
            } else {
                out.push_str(&n.to_string());
            }
        }
        JsonValue::String(s) => write_jcs_string(s, out),
        JsonValue::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_jcs(item, out);
            }
            out.push(']');
        }
        JsonValue::Object(map) => {
            out.push('{');
            let mut entries: Vec<(&String, &JsonValue)> = map.iter().collect();
            // RFC 8785 Section 3.2.3: sort property names by UTF-16 code units.
            entries.sort_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));
            for (idx, (k, v)) in entries.into_iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_jcs_string(k, out);
                out.push(':');
                write_jcs(v, out);
            }
            out.push('}');
        }
    }
}

fn write_jcs_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_duplicate_keys() {
        let err = parse_strict_json(br#"{"a":1,"a":2}"#, 32).unwrap_err();
        assert!(matches!(err, CoreError::InvalidJson(_)));
    }

    #[test]
    fn rejects_floats_and_out_of_range_ints() {
        assert!(parse_strict_json(b"1.5", 32).is_err());
        assert!(parse_strict_json(b"1e-1", 32).is_err());
        assert!(parse_strict_json(b"9007199254740992", 32).is_err());
        assert!(parse_strict_json(b"-9007199254740992", 32).is_err());
        assert!(parse_strict_json(b"1e20", 32).is_err());
    }

    #[test]
    fn accepts_integer_valued_literals_and_negative_zero() {
        assert_eq!(parse_strict_json(b"1.0", 32).unwrap(), JsonValue::Int(1));
        assert_eq!(parse_strict_json(b"1e2", 32).unwrap(), JsonValue::Int(100));
        assert_eq!(parse_strict_json(b"-0", 32).unwrap(), JsonValue::Int(0));
        assert_eq!(
            parse_strict_json(b"9007199254740991", 32).unwrap(),
            JsonValue::Int(MAX_SAFE_INT)
        );
    }

    #[test]
    fn rejects_lone_surrogates_and_accepts_valid_pair() {
        assert!(parse_strict_json(br#""\uD800""#, 32).is_err());
        assert!(parse_strict_json(br#""\uDC00""#, 32).is_err());
        assert!(parse_strict_json(br#""\uD83D\u0041""#, 32).is_err());
        // Valid surrogate pair for U+1F600 (😀)
        let v = parse_strict_json(br#""\uD83D\uDE00""#, 32).unwrap();
        assert_eq!(v, JsonValue::String("\u{1F600}".to_string()));
    }

    #[test]
    fn jcs_sorts_by_utf16_code_units() {
        // U+1F600 encodes as 0xD83D 0xDE00 in UTF-16, which sorts BEFORE U+E000 (0xE000) in UTF-16,
        // whereas in UTF-8/scalar order U+E000 < U+1F600.
        let mut obj = BTreeMap::new();
        obj.insert("\u{E000}".to_string(), JsonValue::Int(1));
        obj.insert("\u{1F600}".to_string(), JsonValue::Int(2));
        let jcs = to_jcs_string(&JsonValue::Object(obj));
        assert_eq!(jcs, "{\"😀\":2,\"\u{E000}\":1}");
    }

    #[test]
    fn enforces_depth_limit() {
        assert!(parse_strict_json(b"[[1]]", 2).is_ok());
        assert!(parse_strict_json(b"[[[1]]]", 2).is_err());
    }
}
