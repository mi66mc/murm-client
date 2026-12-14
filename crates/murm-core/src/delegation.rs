use std::collections::{BTreeMap, HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::error::CoreError;
use crate::event::{ENVELOPE_VERSION, Event, UnsignedEvent, is_lower_hex};
use crate::json::{JsonValue, MAX_SAFE_INT};

/// MIP-10 master-signed device key delegation grant kind.
pub const KIND_DELEGATION: i64 = 6;

/// MIP-10 master-signed delegation/device revocation kind.
pub const KIND_REVOCATION: i64 = 7;

/// Parsed MIP-10 `kind: 6` delegation grant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DelegationGrant {
    pub delegation_id: String,
    pub master: String,
    pub delegate: String,
    pub created_at: i64,
    pub allowed_kinds: Vec<i64>,
    pub can_withdraw: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_before: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_after: Option<i64>,
}

/// Authoring input for a `kind: 6` delegation event (signed by `master`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DelegationDraft {
    pub delegate: String,
    pub allowed_kinds: Vec<i64>,
    #[serde(default = "default_true")]
    pub can_withdraw: bool,
    #[serde(default)]
    pub not_before: Option<i64>,
    #[serde(default)]
    pub not_after: Option<i64>,
}

fn default_true() -> bool {
    true
}

/// Parsed MIP-10 `kind: 7` revocation event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Revocation {
    pub event_id: String,
    pub master: String,
    pub created_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_delegation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_delegate: Option<String>,
}

/// Authoring input for a `kind: 7` revocation event (signed by `master`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevocationDraft {
    #[serde(default)]
    pub revoked_delegation: Option<String>,
    #[serde(default)]
    pub revoked_delegate: Option<String>,
}

/// Resolved MIP-10 authorship for any verified event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogicalAuthorship {
    /// Effective logical author (`master` when validly delegated, otherwise `event.signer`).
    pub logical_author: String,
    /// Delegation event ID if attributed to a `master` key via `kind: 6`.
    pub delegation_id: Option<String>,
    /// True if the event carries `header.delegation` pointing to a revoked or unauthorized grant.
    pub is_revoked_or_invalid_delegate: bool,
}

impl DelegationDraft {
    pub fn into_unsigned_event(
        self,
        master_signer: String,
        created_at: i64,
    ) -> Result<UnsignedEvent, CoreError> {
        if !is_lower_hex(&self.delegate, 64) {
            return Err(CoreError::Validation(
                "delegate must be a 64-char lowercase hex Ed25519 public key".to_string(),
            ));
        }
        if self.delegate == master_signer {
            return Err(CoreError::Validation(
                "delegate MUST NOT equal master signer (MIP-10)".to_string(),
            ));
        }
        validate_allowed_kinds(&self.allowed_kinds)?;
        if let (Some(nb), Some(na)) = (self.not_before, self.not_after) {
            if nb > na {
                return Err(CoreError::Validation(
                    "not_before must be <= not_after".to_string(),
                ));
            }
        }

        let mut header = BTreeMap::new();
        header.insert("delegate".to_string(), JsonValue::String(self.delegate));
        header.insert(
            "allowed_kinds".to_string(),
            JsonValue::Array(self.allowed_kinds.into_iter().map(JsonValue::Int).collect()),
        );
        header.insert("can_withdraw".to_string(), JsonValue::Bool(self.can_withdraw));
        if let Some(nb) = self.not_before {
            if !(0..=MAX_SAFE_INT).contains(&nb) {
                return Err(CoreError::Validation("invalid not_before".to_string()));
            }
            header.insert("not_before".to_string(), JsonValue::Int(nb));
        }
        if let Some(na) = self.not_after {
            if !(0..=MAX_SAFE_INT).contains(&na) {
                return Err(CoreError::Validation("invalid not_after".to_string()));
            }
            header.insert("not_after".to_string(), JsonValue::Int(na));
        }

        Ok(UnsignedEvent {
            version: ENVELOPE_VERSION,
            signer: master_signer,
            created_at,
            kind: KIND_DELEGATION,
            header,
            content: JsonValue::Null,
        })
    }
}

impl RevocationDraft {
    pub fn into_unsigned_event(
        self,
        master_signer: String,
        created_at: i64,
    ) -> Result<UnsignedEvent, CoreError> {
        let del = self.revoked_delegation.filter(|s| !s.is_empty());
        let dev = self.revoked_delegate.filter(|s| !s.is_empty());
        if del.is_none() && dev.is_none() {
            return Err(CoreError::Validation(
                "revocation requires at least revoked_delegation or revoked_delegate".to_string(),
            ));
        }
        let mut header = BTreeMap::new();
        if let Some(d) = del {
            if !is_lower_hex(&d, 64) {
                return Err(CoreError::Validation(
                    "revoked_delegation must be 64 lowercase hex chars".to_string(),
                ));
            }
            header.insert("revoked_delegation".to_string(), JsonValue::String(d));
        }
        if let Some(d) = dev {
            if !is_lower_hex(&d, 64) {
                return Err(CoreError::Validation(
                    "revoked_delegate must be 64 lowercase hex chars".to_string(),
                ));
            }
            header.insert("revoked_delegate".to_string(), JsonValue::String(d));
        }

        Ok(UnsignedEvent {
            version: ENVELOPE_VERSION,
            signer: master_signer,
            created_at,
            kind: KIND_REVOCATION,
            header,
            content: JsonValue::Null,
        })
    }
}

/// Validates and parses a verified MIP-10 `kind: 6` delegation event.
pub fn parse_delegation(event: &Event) -> Result<DelegationGrant, CoreError> {
    if event.kind != KIND_DELEGATION {
        return Err(CoreError::InvalidEvent(format!(
            "expected kind {KIND_DELEGATION}, got {}",
            event.kind
        )));
    }
    if event.header.contains_key("delegation") {
        return Err(CoreError::InvalidEvent(
            "kind 6 delegation MUST NOT carry header.delegation (no transitive chains)".to_string(),
        ));
    }
    if !event.content.is_null() {
        return Err(CoreError::InvalidEvent(
            "kind 6 delegation must have null content".to_string(),
        ));
    }

    let delegate = event
        .header
        .get("delegate")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| {
            CoreError::InvalidEvent("missing or non-string header.delegate".to_string())
        })?;
    if !is_lower_hex(delegate, 64) {
        return Err(CoreError::InvalidEvent(
            "header.delegate must be 64 lowercase hex chars".to_string(),
        ));
    }
    if delegate == event.signer {
        return Err(CoreError::InvalidEvent(
            "header.delegate MUST NOT equal event.signer".to_string(),
        ));
    }

    let kinds_arr = event
        .header
        .get("allowed_kinds")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| {
            CoreError::InvalidEvent("missing or non-array header.allowed_kinds".to_string())
        })?;
    let mut allowed_kinds = Vec::with_capacity(kinds_arr.len());
    for item in kinds_arr {
        let k = item.as_i64().ok_or_else(|| {
            CoreError::InvalidEvent("allowed_kinds entries must be integers".to_string())
        })?;
        allowed_kinds.push(k);
    }
    validate_allowed_kinds(&allowed_kinds)?;

    let can_withdraw = match event.header.get("can_withdraw") {
        None => true,
        Some(JsonValue::Bool(b)) => *b,
        Some(_) => {
            return Err(CoreError::InvalidEvent(
                "header.can_withdraw must be a boolean".to_string(),
            ));
        }
    };

    let not_before = opt_nonneg_int(&event.header, "not_before")?;
    let not_after = opt_nonneg_int(&event.header, "not_after")?;
    if let (Some(nb), Some(na)) = (not_before, not_after) {
        if nb > na {
            return Err(CoreError::InvalidEvent(
                "header.not_before must be <= header.not_after".to_string(),
            ));
        }
    }

    Ok(DelegationGrant {
        delegation_id: event.id.clone(),
        master: event.signer.clone(),
        delegate: delegate.to_string(),
        created_at: event.created_at,
        allowed_kinds,
        can_withdraw,
        not_before,
        not_after,
    })
}

/// Validates and parses a verified MIP-10 `kind: 7` revocation event.
pub fn parse_revocation(event: &Event) -> Result<Revocation, CoreError> {
    if event.kind != KIND_REVOCATION {
        return Err(CoreError::InvalidEvent(format!(
            "expected kind {KIND_REVOCATION}, got {}",
            event.kind
        )));
    }
    if event.header.contains_key("delegation") {
        return Err(CoreError::InvalidEvent(
            "kind 7 revocation MUST NOT carry header.delegation".to_string(),
        ));
    }
    if !event.content.is_null() {
        return Err(CoreError::InvalidEvent(
            "kind 7 revocation must have null content".to_string(),
        ));
    }

    let revoked_delegation = opt_hex64(&event.header, "revoked_delegation")?;
    let revoked_delegate = opt_hex64(&event.header, "revoked_delegate")?;
    if revoked_delegation.is_none() && revoked_delegate.is_none() {
        return Err(CoreError::InvalidEvent(
            "kind 7 revocation must specify revoked_delegation and/or revoked_delegate".to_string(),
        ));
    }

    Ok(Revocation {
        event_id: event.id.clone(),
        master: event.signer.clone(),
        created_at: event.created_at,
        revoked_delegation,
        revoked_delegate,
    })
}

/// Order-independent MIP-10 delegation and revocation verifier.
#[derive(Debug, Default, Clone)]
pub struct DelegationResolver {
    grants_by_id: HashMap<String, DelegationGrant>,
    /// Revoked `(master, delegation_id)` pairs.
    revoked_grants: HashSet<(String, String)>,
    /// Permanently revoked `(master, delegate_pubkey)` pairs.
    revoked_delegates: HashSet<(String, String)>,
}

impl DelegationResolver {
    pub fn from_records(grants: Vec<DelegationGrant>, revocations: Vec<Revocation>) -> Self {
        let mut resolver = Self::default();
        for g in grants {
            resolver.grants_by_id.insert(g.delegation_id.clone(), g);
        }
        for r in revocations {
            if let Some(del_id) = r.revoked_delegation {
                resolver.revoked_grants.insert((r.master.clone(), del_id));
            }
            if let Some(dev_pk) = r.revoked_delegate {
                resolver.revoked_delegates.insert((r.master, dev_pk));
            }
        }
        resolver
    }

    /// Returns true if a grant is revoked (either directly or via permanent device key revocation).
    pub fn is_grant_revoked(&self, grant: &DelegationGrant) -> bool {
        self.revoked_grants
            .contains(&(grant.master.clone(), grant.delegation_id.clone()))
            || self
                .revoked_delegates
                .contains(&(grant.master.clone(), grant.delegate.clone()))
    }

    /// Resolves logical authorship for a verified event under MIP-10 rules.
    pub fn resolve(&self, event: &Event) -> LogicalAuthorship {
        let Some(del_id) = event.header.get("delegation").and_then(JsonValue::as_str) else {
            return LogicalAuthorship {
                logical_author: event.signer.clone(),
                delegation_id: None,
                is_revoked_or_invalid_delegate: false,
            };
        };

        let Some(grant) = self.grants_by_id.get(del_id) else {
            // Delegation grant not yet known: MUST NOT attribute to master (MIP-10).
            return LogicalAuthorship {
                logical_author: event.signer.clone(),
                delegation_id: None,
                is_revoked_or_invalid_delegate: false,
            };
        };

        let is_withdrawn = event
            .header
            .get("status")
            .and_then(JsonValue::as_str)
            == Some("withdrawn");

        let authorized = grant.delegate == event.signer
            && grant.allowed_kinds.contains(&event.kind)
            && !(is_withdrawn && !grant.can_withdraw)
            && !self.is_grant_revoked(grant);

        if authorized {
            LogicalAuthorship {
                logical_author: grant.master.clone(),
                delegation_id: Some(grant.delegation_id.clone()),
                is_revoked_or_invalid_delegate: false,
            }
        } else {
            LogicalAuthorship {
                logical_author: grant.master.clone(),
                delegation_id: Some(grant.delegation_id.clone()),
                is_revoked_or_invalid_delegate: true,
            }
        }
    }
}

fn validate_allowed_kinds(kinds: &[i64]) -> Result<(), CoreError> {
    if kinds.is_empty() || kinds.len() > 32 {
        return Err(CoreError::InvalidEvent(
            "allowed_kinds must contain 1..=32 unique kinds".to_string(),
        ));
    }
    let mut seen = HashSet::with_capacity(kinds.len());
    for &k in kinds {
        if !(0..=MAX_SAFE_INT).contains(&k) {
            return Err(CoreError::InvalidEvent(
                "allowed_kinds entries must be non-negative safe integers".to_string(),
            ));
        }
        if matches!(k, 4 | 6 | 7) {
            return Err(CoreError::InvalidEvent(format!(
                "kind {k} MUST NOT appear in delegation allowed_kinds (MIP-10)"
            )));
        }
        if !seen.insert(k) {
            return Err(CoreError::InvalidEvent(format!(
                "duplicate kind {k} in allowed_kinds"
            )));
        }
    }
    Ok(())
}

fn opt_nonneg_int(
    header: &BTreeMap<String, JsonValue>,
    key: &str,
) -> Result<Option<i64>, CoreError> {
    match header.get(key) {
        None => Ok(None),
        Some(JsonValue::Int(n)) if (0..=MAX_SAFE_INT).contains(n) => Ok(Some(*n)),
        _ => Err(CoreError::InvalidEvent(format!(
            "header.{key} must be a non-negative safe integer"
        ))),
    }
}

fn opt_hex64(
    header: &BTreeMap<String, JsonValue>,
    key: &str,
) -> Result<Option<String>, CoreError> {
    match header.get(key) {
        None => Ok(None),
        Some(JsonValue::String(s)) if is_lower_hex(s, 64) => Ok(Some(s.clone())),
        _ => Err(CoreError::InvalidEvent(format!(
            "header.{key} must be 64 lowercase hex characters"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::IdentityKey;
    use crate::publication::{PublicationDraft, PublicationStatus};

    #[test]
    fn enforces_can_withdraw_and_revocation_resolution() {
        let master = IdentityKey::generate();
        let device = IdentityKey::generate();
        let master_pk = master.public_key_hex();
        let device_pk = device.public_key_hex();

        let grant_ev = DelegationDraft {
            delegate: device_pk.clone(),
            allowed_kinds: vec![0, 1, 2, 5],
            can_withdraw: false,
            not_before: None,
            not_after: None,
        }
        .into_unsigned_event(master_pk.clone(), 1710000000)
        .unwrap()
        .sign(&master.signing_key())
        .unwrap();
        let grant = parse_delegation(&grant_ev).unwrap();

        // Delegated published event is attributed to master
        let pub_ev = PublicationDraft {
            publication: "delegated-post".to_string(),
            revision: 1,
            status: PublicationStatus::Published,
            title: Some("From phone".to_string()),
            summary: None,
            topics: vec![],
            language: None,
            references: vec![],
            content: Some("Hello".to_string()),
            delegation: Some(grant.delegation_id.clone()),
        }
        .into_unsigned_event(device_pk.clone(), 1710000010)
        .unwrap()
        .sign(&device.signing_key())
        .unwrap();

        // Delegated withdrawal is unauthorized because can_withdraw == false
        let wd_ev = PublicationDraft {
            publication: "delegated-post".to_string(),
            revision: 2,
            status: PublicationStatus::Withdrawn,
            title: None,
            summary: None,
            topics: vec![],
            language: None,
            references: vec![],
            content: None,
            delegation: Some(grant.delegation_id.clone()),
        }
        .into_unsigned_event(device_pk.clone(), 1710000020)
        .unwrap()
        .sign(&device.signing_key())
        .unwrap();

        let resolver_active = DelegationResolver::from_records(vec![grant.clone()], vec![]);
        let auth_pub = resolver_active.resolve(&pub_ev);
        assert_eq!(auth_pub.logical_author, master_pk);
        assert!(!auth_pub.is_revoked_or_invalid_delegate);

        let auth_wd = resolver_active.resolve(&wd_ev);
        assert!(auth_wd.is_revoked_or_invalid_delegate);

        // Revoking the device invalidates even the published delegated event
        let rev_ev = RevocationDraft {
            revoked_delegation: None,
            revoked_delegate: Some(device_pk),
        }
        .into_unsigned_event(master_pk, 1710000030)
        .unwrap()
        .sign(&master.signing_key())
        .unwrap();
        let rev = parse_revocation(&rev_ev).unwrap();

        let resolver_revoked = DelegationResolver::from_records(vec![grant], vec![rev]);
        assert!(resolver_revoked.resolve(&pub_ev).is_revoked_or_invalid_delegate);
    }
}
