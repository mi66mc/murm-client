mod jcs;
mod number;
mod parser;

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::error::CoreError;

pub use jcs::to_jcs_string;
pub use number::parse_strict_number;
pub use parser::parse_strict_json;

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
        JsonValue::from_serde_value(&raw, DEFAULT_MAX_JSON_DEPTH).map_err(serde::de::Error::custom)
    }
}
