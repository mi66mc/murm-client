use crate::error::CoreError;

use super::{JsonValue, MAX_SAFE_INT, MIN_SAFE_INT};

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

    let mut digits = String::with_capacity(int_part.len() + frac_part.len());
    digits.push_str(int_part);
    digits.push_str(frac_part);
    let trimmed_start = digits.trim_start_matches('0');
    if trimmed_start.is_empty() {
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
