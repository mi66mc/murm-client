use super::JsonValue;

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
    use std::collections::BTreeMap;

    use crate::error::CoreError;
    use crate::json::{JsonValue, MAX_SAFE_INT, parse_strict_json, to_jcs_string};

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
        let v = parse_strict_json(br#""\uD83D\uDE00""#, 32).unwrap();
        assert_eq!(v, JsonValue::String("\u{1F600}".to_string()));
    }

    #[test]
    fn jcs_sorts_by_utf16_code_units() {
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
