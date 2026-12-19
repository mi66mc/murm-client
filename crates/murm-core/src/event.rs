use std::collections::BTreeMap;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use fips204::ml_dsa_65;
use fips204::traits::{SerDes, Signer, Verifier};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::error::CoreError;
use crate::json::{
    DEFAULT_MAX_JSON_DEPTH, JsonValue, MAX_SAFE_INT, parse_strict_json, to_jcs_string,
};
use crate::keys::IdentityKey;
use crate::pow::is_valid_pow_token;

/// MIP-02 fixed 15-byte ASCII domain-separation prefix for `signer` derivation: `"murm-signer-v1\0"`.
pub const SIGNER_DOMAIN: &[u8] = b"murm-signer-v1\0";

/// MIP-02 fixed 14-byte ASCII domain-separation prefix for event signing: `"murm-event-v1\0"`.
pub const EVENT_SIGNING_DOMAIN: &[u8] = b"murm-event-v1\0";

/// Envelope version supported by this implementation.
pub const ENVELOPE_VERSION: i64 = 1;

/// Pure NIST FIPS 204 ML-DSA-65 raw public key length in bytes.
pub const ML_DSA_65_PK_LEN: usize = 1952;

/// Canonical unpadded base64url length for a 1,952-byte ML-DSA-65 public key.
pub const ML_DSA_65_PK_B64_LEN: usize = 2603;

/// Pure NIST FIPS 204 ML-DSA-65 raw signature length in bytes.
pub const ML_DSA_65_SIG_LEN: usize = 3309;

/// Canonical unpadded base64url length for a 3,309-byte ML-DSA-65 signature.
pub const ML_DSA_65_SIG_B64_LEN: usize = 4412;

/// Complete signed 9-field MIP-01 event envelope (NIST FIPS 204 ML-DSA-65).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    pub version: i64,
    pub id: String,
    pub signer: String,
    pub public_key: String,
    pub created_at: i64,
    pub kind: i64,
    pub header: BTreeMap<String, JsonValue>,
    pub content: JsonValue,
    pub signature: String,
}

/// Unsigned six-field payload used to compute the canonical MIP-02 ID and signature
/// (excludes `id`, `public_key`, and `signature`).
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

    /// Signs the unsigned event with `key` using hedged (randomized) pure FIPS 204 ML-DSA-65 (`ctx = ""`).
    pub fn sign(self, key: &IdentityKey) -> Result<Event, CoreError> {
        self.sign_internal(key, false)
    }

    /// Signs the unsigned event with `key` using deterministic pure FIPS 204 ML-DSA-65 (`rnd = 0^32`, `ctx = ""`).
    /// Intended for reproducible MIP-02 canonical test vectors.
    pub fn sign_deterministic(self, key: &IdentityKey) -> Result<Event, CoreError> {
        self.sign_internal(key, true)
    }

    fn sign_internal(mut self, key: &IdentityKey, deterministic: bool) -> Result<Event, CoreError> {
        let (pk, sk) = key.keypair();
        let raw_pk = pk.into_bytes();
        let expected_signer = derive_signer_hex(&raw_pk);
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
        let raw_sig = if deterministic {
            sk.try_sign_with_seed(&[0u8; 32], &signing_input, &[])
        } else {
            sk.try_sign(&signing_input, &[])
        }
        .map_err(|e| CoreError::InvalidSignature(format!("ML-DSA-65 sign failed: {e}")))?;
        let public_key = encode_base64url_nopad(&raw_pk);
        let signature = encode_base64url_nopad(&raw_sig);

        Ok(Event {
            version: self.version,
            id,
            signer: self.signer,
            public_key,
            created_at: self.created_at,
            kind: self.kind,
            header: self.header,
            content: self.content,
            signature,
        })
    }
}

impl Event {
    /// Deserializes a previously verified event stored locally in SQLite without re-running
    /// JCS canonicalization, SHA-256, or ML-DSA-65 signature verification.
    ///
    /// # Safety / Trust Boundary
    /// MUST ONLY be used for rows already verified via `from_strict_json_bytes` / `from_json_value`
    /// prior to local insertion. NEVER use on untrusted network or `.murm` bundle input.
    pub fn from_stored_json(raw: &str) -> Result<Self, CoreError> {
        serde_json::from_str::<Self>(raw)
            .map_err(|e| CoreError::Storage(format!("corrupt stored event JSON: {e}")))
    }

    /// Parses UTF-8 JSON bytes strictly (MIP-01) and verifies envelope, signer binding, ID,
    /// and ML-DSA-65 signature (MIP-02).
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

    /// Validates an already strictly-parsed `JsonValue` as a 9-field MIP-01/MIP-02 event.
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

        // Exactly nine top-level fields allowed in version 1.
        if obj.len() != 9 {
            return Err(CoreError::InvalidEvent(format!(
                "expected exactly 9 top-level fields, found {}",
                obj.len()
            )));
        }

        let id = require_lower_hex(obj, "id", 64)?;
        let signer = require_lower_hex(obj, "signer", 64)?;
        let public_key = require_base64url(obj, "public_key", ML_DSA_65_PK_B64_LEN)?;
        let signature = require_base64url(obj, "signature", ML_DSA_65_SIG_B64_LEN)?;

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
            public_key,
            created_at,
            kind,
            header,
            content,
            signature,
        };
        event.verify()?;
        Ok(event)
    }

    /// Converts the complete 9-field event to a strict `JsonValue`.
    pub fn to_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert("version".to_string(), JsonValue::Int(self.version));
        map.insert("id".to_string(), JsonValue::String(self.id.clone()));
        map.insert("signer".to_string(), JsonValue::String(self.signer.clone()));
        map.insert(
            "public_key".to_string(),
            JsonValue::String(self.public_key.clone()),
        );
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

    /// Returns the 6-field unsigned representation (excludes `id`, `public_key`, and `signature`).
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

    /// Verifies MIP-01 9-field envelope structure, reserved header fields, strict canonical unpadded
    /// base64url `public_key` & `signature`, constant-time `signer` fingerprint binding, MIP-02
    /// recomputed ID, and pure NIST FIPS 204 ML-DSA-65 signature over `"murm-event-v1\0" || raw_id`.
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
        if !(0..=MAX_SAFE_INT).contains(&self.created_at) {
            return Err(CoreError::InvalidEvent(
                "created_at out of range".to_string(),
            ));
        }
        if !(0..=MAX_SAFE_INT).contains(&self.kind) {
            return Err(CoreError::InvalidEvent("kind out of range".to_string()));
        }

        validate_reserved_header_fields(&self.header)?;

        // Step 2: Strictly decode public_key (1,952 bytes) and signature (3,309 bytes) from canonical unpadded base64url.
        let raw_pk =
            decode_base64url_array::<ML_DSA_65_PK_LEN>(&self.public_key, ML_DSA_65_PK_B64_LEN)
                .map_err(|e| CoreError::InvalidEvent(format!("invalid public_key base64url: {e}")))?;
        let raw_sig =
            decode_base64url_array::<ML_DSA_65_SIG_LEN>(&self.signature, ML_DSA_65_SIG_B64_LEN)
                .map_err(|e| CoreError::InvalidEvent(format!("invalid signature base64url: {e}")))?;

        // Step 3: Verify SHA256("murm-signer-v1\0" || raw_public_key) == signer in constant time.
        let declared_signer = decode_hex_array::<32>(&self.signer)
            .map_err(|e| CoreError::InvalidEvent(format!("invalid signer hex: {e}")))?;
        let expected_signer = derive_signer_raw(&raw_pk);
        if !bool::from(expected_signer.ct_eq(&declared_signer)) {
            return Err(CoreError::InvalidSignature(
                "signer fingerprint does not match public_key".to_string(),
            ));
        }

        // Step 4: Recompute canonical ID and compare in constant time before verifying signature.
        let raw_id = self.unsigned().compute_raw_id();
        let declared_id = decode_hex_array::<32>(&self.id)
            .map_err(|e| CoreError::InvalidEvent(format!("invalid id hex: {e}")))?;
        if !bool::from(raw_id.ct_eq(&declared_id)) {
            return Err(CoreError::InvalidId {
                expected: hex::encode(raw_id),
                actual: self.id.clone(),
            });
        }

        // Step 5: Verify pure NIST FIPS 204 ML-DSA-65 signature over `"murm-event-v1\0" || raw_id` with ctx = "".
        let verifying_key = ml_dsa_65::PublicKey::try_from_bytes(raw_pk)
            .map_err(|e| CoreError::InvalidSignature(format!("malformed ML-DSA-65 public key: {e}")))?;
        let signing_input = build_signing_input(&raw_id);
        if !verifying_key.verify(&signing_input, &raw_sig, &[]) {
            return Err(CoreError::InvalidSignature(
                "ML-DSA-65 verify failed".to_string(),
            ));
        }

        Ok(())
    }
}

/// Computes the 32-byte raw signer fingerprint: `SHA256("murm-signer-v1\0" || raw_public_key)`.
pub fn derive_signer_raw(raw_public_key: &[u8; ML_DSA_65_PK_LEN]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(SIGNER_DOMAIN);
    hasher.update(raw_public_key);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Computes the 64-character lowercase hex `signer` fingerprint.
pub fn derive_signer_hex(raw_public_key: &[u8; ML_DSA_65_PK_LEN]) -> String {
    hex::encode(derive_signer_raw(raw_public_key))
}

/// Builds the 46-byte MIP-02 domain-separated signing input: `"murm-event-v1\0" || raw_id`.
pub fn build_signing_input(raw_id: &[u8; 32]) -> [u8; 46] {
    let mut buf = [0u8; 46];
    buf[..14].copy_from_slice(EVENT_SIGNING_DOMAIN);
    buf[14..].copy_from_slice(raw_id);
    buf
}

/// Encodes raw bytes as canonical unpadded base64url (RFC 4648 §5).
pub fn encode_base64url_nopad(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Strictly decodes canonical unpadded base64url (RFC 4648 §5, `[A-Za-z0-9_-]`, no `=` padding,
/// zero unused trailing bits) into an exact-length byte array.
pub fn decode_base64url_array<const N: usize>(
    s: &str,
    expected_chars: usize,
) -> Result<[u8; N], String> {
    if s.len() != expected_chars {
        return Err(format!(
            "expected {expected_chars} base64url characters, got {}",
            s.len()
        ));
    }
    if !s
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err("non-base64url character detected".to_string());
    }
    let decoded = URL_SAFE_NO_PAD
        .decode(s.as_bytes())
        .map_err(|e| e.to_string())?;
    if decoded.len() != N {
        return Err(format!("expected {N} decoded bytes, got {}", decoded.len()));
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&decoded);
    Ok(out)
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

fn require_base64url(
    obj: &BTreeMap<String, JsonValue>,
    field: &str,
    expected_len: usize,
) -> Result<String, CoreError> {
    let val = obj
        .get(field)
        .and_then(JsonValue::as_str)
        .ok_or_else(|| CoreError::InvalidEvent(format!("missing or non-string {field}")))?;
    if val.len() != expected_len
        || !val
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(CoreError::InvalidEvent(format!(
            "{field} must be {expected_len} canonical unpadded base64url characters"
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

    /// Exact official NIST FIPS 204 ML-DSA-65 canonical test vector from MIP-01 & MIP-02.
    const MIP02_SEED_HEX: &str =
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
    const MIP02_PK_PREFIX: &str = "KEFSipXlzaNdmbyNeXd0tXeyVMoGgN5aB7D9t1hptaalufbg";
    const MIP02_PK_SUFFIX: &str = "7R_2YzDVkVUXoJ8SUrYTO0XcBZn4vve8bIgNseYHar5h32yI";
    const MIP02_SIGNER_HEX: &str =
        "f0c4a8bd7a2ce8bd826bc0a0e511ef7f1587728a5309ca38b9c902a87ed89709";
    const MIP02_EXPECTED_ID: &str =
        "347b26530c6c4e776f0f33c9dee99f9e06690125dd6fb829964c5304cb94ed23";
    const MIP02_SIG_PREFIX: &str = "76uuPhNQNO8IOLPoq8nrKzI3PXLRuY6-hQUjMcJjtNOJD2l4";
    const MIP02_SIG_SUFFIX: &str = "HVFwkq7R1gAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACBAWFxkg";
    const MIP02_SIG_SHA256: &str =
        "fcc084259f6083d8052367cfd772190205fab9546b64f2b6318808c50995beb2";
    const MIP02_SIGNING_INPUT_HEX: &str =
        "6d75726d2d6576656e742d763100347b26530c6c4e776f0f33c9dee99f9e06690125dd6fb829964c5304cb94ed23";
    const MIP02_CANONICAL_UNSIGNED: &str = r#"{"content":"Hello Murm.","created_at":1710000000,"header":{"publication":"hello-murm","revision":1,"status":"published"},"kind":1,"signer":"f0c4a8bd7a2ce8bd826bc0a0e511ef7f1587728a5309ca38b9c902a87ed89709","version":1}"#;

    fn mip02_sample_unsigned() -> UnsignedEvent {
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
        UnsignedEvent {
            version: 1,
            signer: MIP02_SIGNER_HEX.to_string(),
            created_at: 1710000000,
            kind: 1,
            header,
            content: JsonValue::String("Hello Murm.".to_string()),
        }
    }

    #[test]
    fn mip02_canonical_ml_dsa_65_sign_and_verify_vector() {
        let key = IdentityKey::from_seed_hex(MIP02_SEED_HEX).unwrap();
        let pk_b64 = key.public_key_b64();
        assert_eq!(pk_b64.len(), ML_DSA_65_PK_B64_LEN);
        assert!(pk_b64.starts_with(MIP02_PK_PREFIX));
        assert!(pk_b64.ends_with(MIP02_PK_SUFFIX));
        assert_eq!(key.signer_hex(), MIP02_SIGNER_HEX);

        let unsigned = mip02_sample_unsigned();
        assert_eq!(unsigned.canonical_json(), MIP02_CANONICAL_UNSIGNED);

        let raw_id = unsigned.compute_raw_id();
        assert_eq!(hex::encode(raw_id), MIP02_EXPECTED_ID);
        assert_eq!(hex::encode(build_signing_input(&raw_id)), MIP02_SIGNING_INPUT_HEX);

        let signed = unsigned.sign_deterministic(&key).unwrap();
        assert_eq!(signed.id, MIP02_EXPECTED_ID);
        assert_eq!(signed.signer, MIP02_SIGNER_HEX);
        assert_eq!(signed.public_key, pk_b64);
        assert_eq!(signed.signature.len(), ML_DSA_65_SIG_B64_LEN);
        assert!(signed.signature.starts_with(MIP02_SIG_PREFIX));
        assert!(signed.signature.ends_with(MIP02_SIG_SUFFIX));

        let raw_sig =
            decode_base64url_array::<ML_DSA_65_SIG_LEN>(&signed.signature, ML_DSA_65_SIG_B64_LEN)
                .unwrap();
        assert_eq!(hex::encode(Sha256::digest(raw_sig)), MIP02_SIG_SHA256);

        signed.verify().unwrap();

        // Round-trip strict JSON parse & verify (9-field envelope)
        let wire = signed.to_canonical_json();
        let parsed = Event::from_strict_json_bytes(wire.as_bytes()).unwrap();
        assert_eq!(parsed, signed);

        // Hedged production mode also signs cleanly with the same ID and verifies
        let hedged = mip02_sample_unsigned().sign(&key).unwrap();
        assert_eq!(hedged.id, MIP02_EXPECTED_ID);
        assert_eq!(hedged.public_key, pk_b64);
        assert_eq!(hedged.signature.len(), ML_DSA_65_SIG_B64_LEN);
        hedged.verify().unwrap();
    }

    #[test]
    fn rejects_legacy_8_field_extra_fields_noncanonical_b64_and_signer_mismatch() {
        let key = IdentityKey::from_seed_hex(MIP02_SEED_HEX).unwrap();
        let signed = mip02_sample_unsigned().sign_deterministic(&key).unwrap();

        // Extra top-level field (10 fields) rejected
        let mut extra_json = signed.to_canonical_json();
        extra_json.pop(); // remove trailing '}'
        extra_json.push_str(r#","extra":true}"#);
        assert!(matches!(
            Event::from_strict_json_bytes(extra_json.as_bytes()),
            Err(CoreError::InvalidEvent(_))
        ));

        // Legacy 8-field event without public_key rejected
        let legacy_8 = format!(
            r#"{{"version":1,"id":"{MIP02_EXPECTED_ID}","signer":"{MIP02_SIGNER_HEX}","created_at":1710000000,"kind":1,"header":{{"publication":"hello-murm","revision":1,"status":"published"}},"content":"Hello Murm.","signature":"{}"}}"#,
            signed.signature
        );
        assert!(matches!(
            Event::from_strict_json_bytes(legacy_8.as_bytes()),
            Err(CoreError::InvalidEvent(_))
        ));

        // Non-canonical base64url trailing bits on 2603-char public_key MUST be rejected
        // Last char 'I' (index 8 = 0b001000, trailing 2 bits 00) -> 'J' (index 9 = 0b001001, trailing bit 1)
        let mut bad_pk = signed.clone();
        assert!(bad_pk.public_key.ends_with('I'));
        bad_pk.public_key.pop();
        bad_pk.public_key.push('J');
        assert!(matches!(bad_pk.verify(), Err(CoreError::InvalidEvent(_))));

        // Standard base64 '+'/'/' and '=' padding MUST be rejected on public_key & signature
        let mut padded_pk = signed.clone();
        padded_pk.public_key.push('=');
        assert!(matches!(padded_pk.verify(), Err(CoreError::InvalidEvent(_))));

        let mut std_b64_sig = signed.clone();
        std_b64_sig.signature = std_b64_sig.signature.replacen('-', "+", 1);
        assert!(matches!(std_b64_sig.verify(), Err(CoreError::InvalidEvent(_))));

        // Tampered signature with valid ID MUST return InvalidSignature (distinct from InvalidId)
        let mut bad_sig = signed.clone();
        bad_sig.signature.replace_range(0..1, if bad_sig.signature.starts_with('A') { "B" } else { "A" });
        assert!(matches!(bad_sig.verify(), Err(CoreError::InvalidSignature(_))));

        // Signer/public_key binding mismatch MUST fail verification
        let other = IdentityKey::generate();
        let mut mismatched = signed.clone();
        mismatched.public_key = other.public_key_b64();
        assert!(matches!(
            mismatched.verify(),
            Err(CoreError::InvalidSignature(_))
        ));

        // Malformed header.pow rejected
        let mut bad_header = BTreeMap::new();
        let mut pow = BTreeMap::new();
        pow.insert("nonce".to_string(), JsonValue::String("abc".to_string()));
        pow.insert("target_bits".to_string(), JsonValue::Int(12));
        pow.insert("extra".to_string(), JsonValue::Bool(true));
        bad_header.insert("pow".to_string(), JsonValue::Object(pow));
        assert!(parse_event_pow(&bad_header).is_err());
    }
}
