use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

use sha2::{Digest, Sha256};

use crate::error::CoreError;
use crate::event::UnsignedEvent;
use crate::json::JsonValue;

/// MIP-02 domain separator for submission-bound PoW (`Murm-Pow` HTTP header).
pub const SUBMISSION_POW_DOMAIN: &[u8] = b"murm-pow-v1\0";

/// Counts consecutive leading zero bits from MSB of `digest[0]` through `digest[31]` (`0..=256`).
pub fn leading_zero_bits(digest: &[u8; 32]) -> u32 {
    let mut bits = 0u32;
    for &byte in digest {
        if byte == 0 {
            bits += 8;
        } else {
            bits += byte.leading_zeros();
            break;
        }
    }
    bits
}

/// Validates an ASCII token matching `[A-Za-z0-9._~-]{min_len,max_len}` (MIP-01 / MIP-02).
pub fn is_valid_pow_token(s: &str, min_len: usize, max_len: usize) -> bool {
    if s.len() < min_len || s.len() > max_len {
        return false;
    }
    s.bytes().all(|b| {
        b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'-')
    })
}

/// Computes the MIP-02 submission-bound PoW SHA-256 digest:
/// `SHA256("murm-pow-v1\0" || challenge || 0x00 || raw_id || 0x00 || nonce)`.
pub fn submission_pow_hash(challenge: &str, raw_id: &[u8; 32], nonce: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(SUBMISSION_POW_DOMAIN);
    hasher.update(challenge.as_bytes());
    hasher.update([0u8]);
    hasher.update(raw_id);
    hasher.update([0u8]);
    hasher.update(nonce.as_bytes());
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Mines an event-bound `header.pow` nonce across worker threads until `leading_zero_bits(raw_id) >= target_bits`.
/// Returns the updated `UnsignedEvent` ready to sign.
pub fn mine_event_pow(
    base: &UnsignedEvent,
    target_bits: u32,
    threads: Option<usize>,
) -> Result<UnsignedEvent, CoreError> {
    if target_bits == 0 {
        return Ok(base.clone());
    }
    if target_bits > 64 {
        return Err(CoreError::Validation(format!(
            "refusing impractical PoW target_bits {target_bits} (> 64)"
        )));
    }

    let worker_count = threads
        .unwrap_or_else(|| {
            thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(2)
        })
        .max(1);

    let found = Arc::new(AtomicBool::new(false));
    let mut handles = Vec::with_capacity(worker_count);

    for worker_id in 0..worker_count {
        let mut candidate = base.clone();
        let found_flag = Arc::clone(&found);
        handles.push(thread::spawn(move || -> Option<UnsignedEvent> {
            let mut counter: u64 = 0;
            loop {
                if counter & 0x3FF == 0 && found_flag.load(Ordering::Relaxed) {
                    return None;
                }
                let nonce = format!("w{worker_id}-{counter:x}");
                let mut pow_obj = BTreeMap::new();
                pow_obj.insert("nonce".to_string(), JsonValue::String(nonce));
                pow_obj.insert("target_bits".to_string(), JsonValue::Int(target_bits as i64));
                candidate
                    .header
                    .insert("pow".to_string(), JsonValue::Object(pow_obj));

                let raw_id = candidate.compute_raw_id();
                if leading_zero_bits(&raw_id) >= target_bits {
                    found_flag.store(true, Ordering::Relaxed);
                    return Some(candidate);
                }
                counter = counter.wrapping_add(1);
            }
        }));
    }

    let mut winner = None;
    for handle in handles {
        if let Ok(Some(ev)) = handle.join() {
            if winner.is_none() {
                winner = Some(ev);
            }
        }
    }

    winner.ok_or_else(|| CoreError::Validation("event PoW mining failed".to_string()))
}

/// Mines a submission-bound `Murm-Pow` nonce for an already-signed event (`raw_id`) and relay `challenge`
/// across worker threads. Returns `(nonce, header_value)` where `header_value = "<challenge>:<nonce>"`.
pub fn mine_submission_pow(
    challenge: &str,
    raw_id: [u8; 32],
    required_bits: u32,
    threads: Option<usize>,
) -> Result<(String, String), CoreError> {
    if !is_valid_pow_token(challenge, 16, 128) {
        return Err(CoreError::Validation(
            "invalid relay PoW challenge token".to_string(),
        ));
    }
    if required_bits == 0 {
        let nonce = "0".to_string();
        let header = format!("{challenge}:{nonce}");
        return Ok((nonce, header));
    }
    if required_bits > 40 {
        return Err(CoreError::Validation(format!(
            "refusing excessive submission PoW difficulty {required_bits} (> 40 bits)"
        )));
    }

    let worker_count = threads
        .unwrap_or_else(|| {
            thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(2)
        })
        .max(1);

    let found = Arc::new(AtomicBool::new(false));
    let mut handles = Vec::with_capacity(worker_count);

    // Pre-hash the fixed prefix ("murm-pow-v1\0" || challenge || 0x00 || raw_id || 0x00)
    // once per thread so each iteration only hashes the tiny nonce suffix.
    let mut base_hasher = Sha256::new();
    base_hasher.update(SUBMISSION_POW_DOMAIN);
    base_hasher.update(challenge.as_bytes());
    base_hasher.update([0u8]);
    base_hasher.update(raw_id);
    base_hasher.update([0u8]);

    for worker_id in 0..worker_count {
        let prefix = base_hasher.clone();
        let found_flag = Arc::clone(&found);
        handles.push(thread::spawn(move || -> Option<String> {
            let mut counter: u64 = 0;
            loop {
                if counter & 0xFFF == 0 && found_flag.load(Ordering::Relaxed) {
                    return None;
                }
                let nonce = format!("{worker_id}.{counter:x}");
                let mut h = prefix.clone();
                h.update(nonce.as_bytes());
                let digest_arr: [u8; 32] = h.finalize().into();
                if leading_zero_bits(&digest_arr) >= required_bits {
                    found_flag.store(true, Ordering::Relaxed);
                    return Some(nonce);
                }
                counter = counter.wrapping_add(1);
            }
        }));
    }

    let mut winner = None;
    for handle in handles {
        if let Ok(Some(nonce)) = handle.join() {
            if winner.is_none() {
                winner = Some(nonce);
            }
        }
    }

    let nonce =
        winner.ok_or_else(|| CoreError::Validation("submission PoW mining failed".to_string()))?;
    let header_value = format!("{challenge}:{nonce}");
    Ok((nonce, header_value))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::decode_hex_array;

    /// Exact submission PoW test vector from MIP-02.
    #[test]
    fn mip02_submission_pow_vector() {
        let raw_id = decode_hex_array::<32>(
            "945708370d265a3825922c890b2ac7f09fb0d5a68fa5e12e9b768ec0e3790791",
        )
        .unwrap();
        let digest = submission_pow_hash("example-challenge-01", &raw_id, "7082");
        assert_eq!(
            hex::encode(digest),
            "00005e940d48d31a69ea545f9b5d7d014405b279d8501255b090c56135836a87"
        );
        assert_eq!(leading_zero_bits(&digest), 17);
    }

    #[test]
    fn mines_submission_pow() {
        let raw_id = [0x42u8; 32];
        let challenge = "example-challenge-01";
        let (nonce, header) = mine_submission_pow(challenge, raw_id, 12, Some(2)).unwrap();
        assert_eq!(header, format!("{challenge}:{nonce}"));
        let hash = submission_pow_hash(challenge, &raw_id, &nonce);
        assert!(leading_zero_bits(&hash) >= 12);
    }

    #[test]
    fn mines_event_pow() {
        let mut header = BTreeMap::new();
        header.insert(
            "publication".to_string(),
            JsonValue::String("pow-test".to_string()),
        );
        header.insert("revision".to_string(), JsonValue::Int(1));
        header.insert(
            "status".to_string(),
            JsonValue::String("published".to_string()),
        );
        let unsigned = UnsignedEvent {
            version: 1,
            signer: "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a".to_string(),
            created_at: 1710000000,
            kind: 1,
            header,
            content: JsonValue::String("Testing PoW".to_string()),
        };
        let mined = mine_event_pow(&unsigned, 10, Some(2)).unwrap();
        let raw_id = mined.compute_raw_id();
        assert!(leading_zero_bits(&raw_id) >= 10);
    }
}
