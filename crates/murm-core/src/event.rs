use std::collections::BTreeMap;

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::CoreError;
use crate::json::{
    DEFAULT_MAX_JSON_DEPTH, JsonValue, MAX_SAFE_INT, parse_strict_json, to_jcs_string,
};
use crate::pow::is_valid_pow_token;

/// MIP-02 fixed 14-byte ASCII domain-separation prefix: "murm-event-v1\0".
pub const EVENT_SIGNING_DOMAIN: &[u8] = b"murm-event-v1\0";

/// Envelope version supported by this implementation.
pub const ENVELOPE_VERSION: i64 = 1;

/// Complete signed MIP-01 event envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    pub version: i64,
    pub id: String,
    pub signer: String,
    pub created_at: i64,
    pub kind: i64,
    pub header: BTreeMap<String, JsonValue>,
    pub content: JsonValue,
    pub signature: String,
}

/// Unsigned six-field payload used to compute the canonical MIP-02 ID and signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsignedEvent {
    pub version: i64,
    pub signer: String,
    pub created_at: i64,
    pub kind: i64,
    pub header: BTreeMap<String, JsonValue>,
    pub content: JsonValue,
}

/// Parsed `header.pow` metadata (MIP-01 / MIP-02).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventPow {
    pub nonce: String,
    pub target_bits: u32,
}

impl UnsignedEvent {
    /// Builds the canonical 6-field object as a strict `JsonValue`.
    pub fn to_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert("version".to_string(), JsonValue::Int(self.version));
        map.insert("signer".to_string(), JsonValue::String(self.signer.clone()));
        map.insert("created_at".to_string(), JsonValue::Int(self.created_at));
        map.insert("kind".to_string(), JsonValue::Int(self.kind));
        map.insert("header".to_string(), JsonValue::Object(self.header.clone()));
        map.insert("content".to_string(), self.content.clone());
        JsonValue::Object(map)
    }

    /// Computes RFC 8785 JCS canonical UTF-8 JSON bytes (no trailing newline).
    pub fn canonical_json(&self) -> String {
        to_jcs_string(&self.to_json_value())
    }

    /// Computes the raw 32-byte SHA-256 event digest (`raw_id`).
    pub fn compute_raw_id(&self) -> [u8; 32] {
        let canonical = self.canonical_json();
        let digest = Sha256::digest(canonical.as_bytes());
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        out
    }

    /// Signs the unsigned event with `signing_key` according to MIP-02.
    pub fn sign(mut self, signing_key: &SigningKey) -> Result<Event, CoreError> {
        let expected_signer = hex::encode(signing_key.verifying_key().to_bytes());
        if self.signer.is_empty() {
            self.signer = expected_signer;
        } else if self.signer != expected_signer {
            return Err(CoreError::InvalidEvent(
                "unsigned event signer does not match signing key".to_string(),
            ));
        }

        if self.version != ENVELOPE_VERSION {
            return Err(CoreError::UnsupportedVersion(self.version));
        }
        if self.created_at < 0 || self.created_at > MAX_SAFE_INT {
            return Err(CoreError::InvalidEvent(
                "created_at must be a non-negative safe integer".to_string(),
            ));
        }
        if self.kind < 0 || self.kind > MAX_SAFE_INT {
            return Err(CoreError::InvalidEvent(
                "kind must be a non-negative safe integer".to_string(),
            ));
        }
        validate_reserved_header_fields(&self.header)?;

        let raw_id = self.compute_raw_id();
        let id = hex::encode(raw_id);
        let signing_input = build_signing_input(&raw_id);
        let sig = signing_key.sign(&signing_input);
        let signature = hex::encode(sig.to_bytes());

        Ok(Event {
            version: self.version,
            id,
            signer: self.signer,
            created_at: self.created_at,
            kind: self.kind,
            header: self.header,
            content: self.content,
            signature,
        })
    }
}

impl Event {
    /// Parses UTF-8 JSON bytes strictly (MIP-01) and verifies envelope, ID, and signature (MIP-02).
    pub fn from_strict_json_bytes(bytes: &[u8]) -> Result<Self, CoreError> {
        Self::from_strict_json_bytes_with_depth(bytes, DEFAULT_MAX_JSON_DEPTH)
    }

    pub fn from_strict_json_bytes_with_depth(
        bytes: &[u8],
        max_depth: usize,
    ) -> Result<Self, CoreError> {
        let value = parse_strict_json(bytes, max_depth)?;
        Self::from_json_value(&value)
    }

    /// Validates an already strictly-parsed `JsonValue` as a MIP-01/MIP-02 event.
    pub fn from_json_value(value: &JsonValue) -> Result<Self, CoreError> {
        let obj = value
            .as_object()
            .ok_or_else(|| CoreError::InvalidEvent("event must be a JSON object".to_string()))?;

        // Check version first so unsupported versions fail explicitly (MIP-01).
        let version = obj
            .get("version")
            .and_then(JsonValue::as_i64)
            .ok_or_else(|| CoreError::InvalidEvent("missing or non-integer version".to_string()))?;
        if version != ENVELOPE_VERSION {
            return Err(CoreError::UnsupportedVersion(version));
        }

        // Exactly eight top-level fields allowed in version 1.
        if obj.len() != 8 {
            return Err(CoreError::InvalidEvent(format!(
                "expected exactly 8 top-level fields, found {}",
                obj.len()
            )));
        }

        let id = require_lower_hex(obj, "id", 64)?;
        let signer = require_lower_hex(obj, "signer", 64)?;
        let signature = require_lower_hex(obj, "signature", 128)?;

        let created_at = obj
            .get("created_at")
            .and_then(JsonValue::as_i64)
            .ok_or_else(|| {
                CoreError::InvalidEvent("missing or non-integer created_at".to_string())
            })?;
        if !(0..=MAX_SAFE_INT).contains(&created_at) {
            return Err(CoreError::InvalidEvent(
                "created_at must be a non-negative safe integer".to_string(),
            ));
        }

        let kind = obj
            .get("kind")
            .and_then(JsonValue::as_i64)
            .ok_or_else(|| CoreError::InvalidEvent("missing or non-integer kind".to_string()))?;
        if !(0..=MAX_SAFE_INT).contains(&kind) {
            return Err(CoreError::InvalidEvent(
                "kind must be a non-negative safe integer".to_string(),
            ));
        }

        let header = obj
            .get("header")
            .and_then(JsonValue::as_object)
            .ok_or_else(|| CoreError::InvalidEvent("missing or non-object header".to_string()))?
            .clone();

        let content = obj
            .get("content")
            .ok_or_else(|| CoreError::InvalidEvent("missing content field".to_string()))?
            .clone();

        let event = Event {
            version,
            id,
            signer,
            created_at,
            kind,
            header,
            content,
            signature,
        };
        event.verify()?;
        Ok(event)
    }

    /// Converts the complete event to a strict `JsonValue`.
    pub fn to_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert("version".to_string(), JsonValue::Int(self.version));
        map.insert("id".to_string(), JsonValue::String(self.id.clone()));
        map.insert("signer".to_string(), JsonValue::String(self.signer.clone()));
        map.insert("created_at".to_string(), JsonValue::Int(self.created_at));
        map.insert("kind".to_string(), JsonValue::Int(self.kind));
        map.insert("header".to_string(), JsonValue::Object(self.header.clone()));
        map.insert("content".to_string(), self.content.clone());
        map.insert(
            "signature".to_string(),
            JsonValue::String(self.signature.clone()),
        );
        JsonValue::Object(map)
    }

    /// Serializes the full signed event in canonical single-line JCS form (suitable for HTTP & `.murm`).
    pub fn to_canonical_json(&self) -> String {
        to_jcs_string(&self.to_json_value())
    }

    /// Returns the 6-field unsigned representation.
    pub fn unsigned(&self) -> UnsignedEvent {
        UnsignedEvent {
            version: self.version,
            signer: self.signer.clone(),
            created_at: self.created_at,
            kind: self.kind,
            header: self.header.clone(),
            content: self.content.clone(),
        }
    }

    /// Returns the decoded 32-byte `raw_id`.
    pub fn raw_id(&self) -> Result<[u8; 32], CoreError> {
        decode_hex_array::<32>(&self.id)
            .map_err(|e| CoreError::InvalidEvent(format!("invalid id hex: {e}")))
    }

    /// Extracts validated `header.pow` if present.
    pub fn event_pow(&self) -> Result<Option<EventPow>, CoreError> {
        parse_event_pow(&self.header)
    }

    /// Verifies MIP-01 envelope structure, reserved header fields, MIP-02 recomputed ID,
    /// and RFC 8032 Ed25519 signature over `"murm-event-v1\0" || raw_id`.
    pub fn verify(&self) -> Result<(), CoreError> {
        if self.version != ENVELOPE_VERSION {
            return Err(CoreError::UnsupportedVersion(self.version));
        }
        if !is_lower_hex(&self.id, 64) {
            return Err(CoreError::InvalidEvent(
                "id must be 64 lowercase hex characters".to_string(),
            ));
        }
        if !is_lower_hex(&self.signer, 64) {
            return Err(CoreError::InvalidEvent(
                "signer must be 64 lowercase hex characters".to_string(),
            ));
        }
        if !is_lower_hex(&self.signature, 128) {
            return Err(CoreError::InvalidEvent(
                "signature must be 128 lowercase hex characters".to_string(),
            ));
        }
        if !(0..=MAX_SAFE_INT).contains(&self.created_at) {
            return Err(CoreError::InvalidEvent(
                "created_at out of range".to_string(),
            ));
        }
        if !(0..=MAX_SAFE_INT).contains(&self.kind) {
            return Err(CoreError::InvalidEvent("kind out of range".to_string()));
        }

        validate_reserved_header_fields(&self.header)?;

        // Recompute canonical ID before checking signature (MIP-02).
        let raw_id = self.unsigned().compute_raw_id();
        let expected_id = hex::encode(raw_id);
        if expected_id != self.id {
            return Err(CoreError::InvalidId {
                expected: expected_id,
                actual: self.id.clone(),
            });
        }

        let pk_bytes = decode_hex_array::<32>(&self.signer)
            .map_err(|e| CoreError::InvalidSignature(format!("invalid signer key: {e}")))?;
        let verifying_key = VerifyingKey::from_bytes(&pk_bytes)
            .map_err(|e| CoreError::InvalidSignature(format!("malformed Ed25519 public key: {e}")))?;

        let sig_bytes = decode_hex_array::<64>(&self.signature)
            .map_err(|e| CoreError::InvalidSignature(format!("invalid signature hex: {e}")))?;
        // Reject non-canonical S >= L (RFC 8032) via ed25519-dalek Signature::from_bytes + verify.
        let signature = Signature::from_bytes(&sig_bytes);

        let signing_input = build_signing_input(&raw_id);
        verifying_key
            .verify(&signing_input, &signature)
            .map_err(|e| CoreError::InvalidSignature(format!("Ed25519 verify failed: {e}")))?;

        Ok(())
    }
}

/// Builds the 46-byte MIP-02 domain-separated signing input: `"murm-event-v1\0" || raw_id`.
pub fn build_signing_input(raw_id: &[u8; 32]) -> [u8; 46] {
    let mut buf = [0u8; 46];
    buf[..14].copy_from_slice(EVENT_SIGNING_DOMAIN);
    buf[14..].copy_from_slice(raw_id);
    buf
}

/// Validates MIP-01/MIP-10 reserved header fields (`header.pow` and `header.delegation`).
pub fn validate_reserved_header_fields(
    header: &BTreeMap<String, JsonValue>,
) -> Result<(), CoreError> {
    let _ = parse_event_pow(header)?;
    if let Some(del_val) = header.get("delegation") {
        let Some(del_str) = del_val.as_str() else {
            return Err(CoreError::InvalidEvent(
                "header.delegation must be a 64-char lowercase hex string".to_string(),
            ));
        };
        if !is_lower_hex(del_str, 64) {
            return Err(CoreError::InvalidEvent(
                "header.delegation must be 64 lowercase hex characters".to_string(),
            ));
        }
    }
    Ok(())
}

/// Validates any standardized Murm event kind (MIP-04, MIP-06, MIP-10, MIP-11).
/// Unknown kinds are permitted by MIP-01 envelope rules and return `Ok(())`.
pub fn validate_known_kind(event: &Event) -> Result<(), CoreError> {
    match event.kind {
        crate::social::KIND_PROFILE => {
            let _ = crate::social::parse_profile(event)?;
        }
        crate::publication::KIND_PUBLICATION => {
            let _ = crate::publication::parse_publication(event)?;
        }
        crate::social::KIND_COMMENT => {
            let _ = crate::social::parse_comment(event)?;
        }
        crate::discovery::KIND_RELAY_ANNOUNCEMENT => {
            let _ = crate::discovery::parse_relay_announcement(event)?;
        }
        crate::discovery::KIND_RELAY_LIST => {
            let _ = crate::discovery::parse_relay_list(event)?;
        }
        crate::delegation::KIND_DELEGATION => {
            let _ = crate::delegation::parse_delegation(event)?;
        }
        crate::delegation::KIND_REVOCATION => {
            let _ = crate::delegation::parse_revocation(event)?;
        }
        _ => {}
    }
    Ok(())
}

/// Validates and parses optional `header.pow` according to MIP-01/MIP-02.
pub fn parse_event_pow(header: &BTreeMap<String, JsonValue>) -> Result<Option<EventPow>, CoreError> {
    let Some(pow_val) = header.get("pow") else {
        return Ok(None);
    };
    let obj = pow_val.as_object().ok_or_else(|| {
        CoreError::InvalidEvent("header.pow must be a closed JSON object".to_string())
    })?;
    if obj.len() != 2 {
        return Err(CoreError::InvalidEvent(
            "header.pow must contain exactly 'nonce' and 'target_bits'".to_string(),
        ));
    }
    let nonce = obj
        .get("nonce")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| CoreError::InvalidEvent("header.pow.nonce must be a string".to_string()))?;
    if !is_valid_pow_token(nonce, 1, 64) {
        return Err(CoreError::InvalidEvent(
            "header.pow.nonce must be 1..=64 ASCII chars in [A-Za-z0-9._~-]".to_string(),
        ));
    }
    let target_bits = obj
        .get("target_bits")
        .and_then(JsonValue::as_i64)
        .ok_or_else(|| {
            CoreError::InvalidEvent("header.pow.target_bits must be an integer".to_string())
        })?;
    if !(1..=256).contains(&target_bits) {
        return Err(CoreError::InvalidEvent(
            "header.pow.target_bits must be in 1..=256".to_string(),
        ));
    }
    Ok(Some(EventPow {
        nonce: nonce.to_string(),
        target_bits: target_bits as u32,
    }))
}

pub fn is_lower_hex(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len
        && s.bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn require_lower_hex(
    obj: &BTreeMap<String, JsonValue>,
    field: &str,
    len: usize,
) -> Result<String, CoreError> {
    let val = obj
        .get(field)
        .and_then(JsonValue::as_str)
        .ok_or_else(|| CoreError::InvalidEvent(format!("missing or non-string {field}")))?;
    if !is_lower_hex(val, len) {
        return Err(CoreError::InvalidEvent(format!(
            "{field} must be {len} lowercase hex characters"
        )));
    }
    Ok(val.to_string())
}

pub fn decode_hex_array<const N: usize>(s: &str) -> Result<[u8; N], String> {
    let bytes = hex::decode(s).map_err(|e| e.to_string())?;
    if bytes.len() != N {
        return Err(format!("expected {N} bytes, got {}", bytes.len()));
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&bytes);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Exact canonical test vector from MIP-01 and MIP-02.
    const MIP02_SEED_HEX: &str =
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
    const MIP02_PUBKEY_HEX: &str =
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
    const MIP02_EXPECTED_ID: &str =
        "945708370d265a3825922c890b2ac7f09fb0d5a68fa5e12e9b768ec0e3790791";
    const MIP02_EXPECTED_SIG: &str = "d30f034ebad9ab92134afa4949a64620c16544c220deaf0cfdb76797629b8c87570834b45f8602cec2bf5e7629a4953489ae1177dcfb9d86b1d6c0f2181cf200";
    const MIP02_CANONICAL_UNSIGNED: &str = r#"{"content":"Hello Murm.","created_at":1710000000,"header":{"publication":"hello-murm","revision":1,"status":"published"},"kind":1,"signer":"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a","version":1}"#;

    #[test]
    fn mip02_canonical_sign_and_verify_vector() {
        let seed = decode_hex_array::<32>(MIP02_SEED_HEX).unwrap();
        let signing_key = SigningKey::from_bytes(&seed);
        assert_eq!(
            hex::encode(signing_key.verifying_key().to_bytes()),
            MIP02_PUBKEY_HEX
        );

        let mut header = BTreeMap::new();
        header.insert(
            "publication".to_string(),
            JsonValue::String("hello-murm".to_string()),
        );
        header.insert("revision".to_string(), JsonValue::Int(1));
        header.insert(
            "status".to_string(),
            JsonValue::String("published".to_string()),
        );

        let unsigned = UnsignedEvent {
            version: 1,
            signer: MIP02_PUBKEY_HEX.to_string(),
            created_at: 1710000000,
            kind: 1,
            header,
            content: JsonValue::String("Hello Murm.".to_string()),
        };

        assert_eq!(unsigned.canonical_json(), MIP02_CANONICAL_UNSIGNED);
        assert_eq!(hex::encode(unsigned.compute_raw_id()), MIP02_EXPECTED_ID);

        let signed = unsigned.sign(&signing_key).unwrap();
        assert_eq!(signed.id, MIP02_EXPECTED_ID);
        assert_eq!(signed.signature, MIP02_EXPECTED_SIG);
        signed.verify().unwrap();

        // Round-trip strict JSON parse & verify
        let wire = signed.to_canonical_json();
        let parsed = Event::from_strict_json_bytes(wire.as_bytes()).unwrap();
        assert_eq!(parsed, signed);
    }

    #[test]
    fn rejects_extra_top_level_field_and_malformed_pow() {
        let bad_extra = format!(
            r#"{{"version":1,"id":"{MIP02_EXPECTED_ID}","signer":"{MIP02_PUBKEY_HEX}","created_at":1710000000,"kind":1,"header":{{"publication":"hello-murm","revision":1,"status":"published"}},"content":"Hello Murm.","signature":"{MIP02_EXPECTED_SIG}","extra":true}}"#
        );
        assert!(matches!(
            Event::from_strict_json_bytes(bad_extra.as_bytes()),
            Err(CoreError::InvalidEvent(_))
        ));

        let mut bad_header = BTreeMap::new();
        let mut pow = BTreeMap::new();
        pow.insert("nonce".to_string(), JsonValue::String("abc".to_string()));
        pow.insert("target_bits".to_string(), JsonValue::Int(12));
        pow.insert("extra".to_string(), JsonValue::Bool(true));
        bad_header.insert("pow".to_string(), JsonValue::Object(pow));
        assert!(parse_event_pow(&bad_header).is_err());
    }
}
