use std::collections::BTreeMap;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::error::CoreError;
use crate::event::{ENVELOPE_VERSION, Event, UnsignedEvent, is_lower_hex};
use crate::json::{JsonValue, MAX_SAFE_INT};
use crate::publication::PublicationStatus;

/// MIP-06 public signed relay announcement kind (`GET /relays`).
pub const KIND_RELAY_ANNOUNCEMENT: i64 = 4;

/// MIP-06 signed user outbox/inbox relay list kind.
pub const KIND_RELAY_LIST: i64 = 5;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AnnouncedTransportType {
    Https,
    Onion,
}

impl AnnouncedTransportType {
    pub fn as_str(&self) -> &'static str {
        match self {
            AnnouncedTransportType::Https => "https",
            AnnouncedTransportType::Onion => "onion",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnnouncedTransport {
    #[serde(rename = "type")]
    pub transport_type: AnnouncedTransportType,
    pub url: String,
}

/// Parsed MIP-06 `kind: 4` public relay announcement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayAnnouncement {
    pub event_id: String,
    pub relay_pubkey: String,
    pub created_at: i64,
    pub revision: i64,
    pub status: PublicationStatus,
    pub expires_at: i64,
    pub transports: Vec<AnnouncedTransport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default)]
    pub profiles: Vec<String>,
    #[serde(default)]
    pub accepted_kinds: Vec<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RelayRole {
    Both,
    Read,
    Write,
}

impl RelayRole {
    pub fn as_str(&self) -> &'static str {
        match self {
            RelayRole::Both => "both",
            RelayRole::Read => "read",
            RelayRole::Write => "write",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayListEntry {
    pub url: String,
    pub transport: AnnouncedTransportType,
    pub role: RelayRole,
}

/// Parsed MIP-06 `kind: 5` user outbox/inbox relay list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserRelayList {
    pub event_id: String,
    pub signer: String,
    pub logical_author: String,
    pub created_at: i64,
    pub revision: i64,
    pub status: PublicationStatus,
    pub relays: Vec<RelayListEntry>,
}

/// Authoring input for `kind: 5` user relay list events.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayListDraft {
    pub revision: i64,
    pub status: PublicationStatus,
    pub relays: Vec<RelayListEntry>,
    #[serde(default)]
    pub delegation: Option<String>,
}

impl RelayListDraft {
    pub fn into_unsigned_event(
        self,
        signer: String,
        created_at: i64,
    ) -> Result<UnsignedEvent, CoreError> {
        if !(1..=MAX_SAFE_INT).contains(&self.revision) {
            return Err(CoreError::Validation(
                "relay_list revision must be a positive safe integer".to_string(),
            ));
        }
        let mut header = BTreeMap::new();
        header.insert("revision".to_string(), JsonValue::Int(self.revision));
        header.insert(
            "status".to_string(),
            JsonValue::String(self.status.as_str().to_string()),
        );
        if let Some(del) = self.delegation.filter(|d| !d.is_empty()) {
            if !is_lower_hex(&del, 64) {
                return Err(CoreError::Validation(
                    "header.delegation must be 64 lowercase hex chars".to_string(),
                ));
            }
            header.insert("delegation".to_string(), JsonValue::String(del));
        }

        let content = match self.status {
            PublicationStatus::Withdrawn => JsonValue::Null,
            PublicationStatus::Published => {
                if self.relays.len() > 50 {
                    return Err(CoreError::Validation(
                        "kind 5 relay_list may contain at most 50 entries".to_string(),
                    ));
                }
                let mut arr = Vec::with_capacity(self.relays.len());
                for entry in self.relays {
                    validate_public_transport_url(&entry.transport, &entry.url, true)?;
                    let mut m = BTreeMap::new();
                    m.insert("url".to_string(), JsonValue::String(entry.url));
                    m.insert(
                        "transport".to_string(),
                        JsonValue::String(entry.transport.as_str().to_string()),
                    );
                    m.insert(
                        "role".to_string(),
                        JsonValue::String(entry.role.as_str().to_string()),
                    );
                    arr.push(JsonValue::Object(m));
                }
                let mut root = BTreeMap::new();
                root.insert("relays".to_string(), JsonValue::Array(arr));
                JsonValue::Object(root)
            }
        };

        Ok(UnsignedEvent {
            version: ENVELOPE_VERSION,
            signer,
            created_at,
            kind: KIND_RELAY_LIST,
            header,
            content,
        })
    }
}

/// Validates and parses a verified MIP-06 `kind: 4` relay announcement event.
pub fn parse_relay_announcement(event: &Event) -> Result<RelayAnnouncement, CoreError> {
    if event.kind != KIND_RELAY_ANNOUNCEMENT {
        return Err(CoreError::InvalidEvent(format!(
            "expected kind {KIND_RELAY_ANNOUNCEMENT}, got {}",
            event.kind
        )));
    }
    if event.header.contains_key("delegation") {
        return Err(CoreError::InvalidEvent(
            "kind 4 relay_announcement MUST NOT carry header.delegation (MIP-06)".to_string(),
        ));
    }

    let revision = require_positive_int(&event.header, "revision")?;
    let status = require_status(&event.header)?;
    let expires_at = event
        .header
        .get("expires_at")
        .and_then(JsonValue::as_i64)
        .ok_or_else(|| {
            CoreError::InvalidEvent("missing or non-integer header.expires_at".to_string())
        })?;
    if !(0..=MAX_SAFE_INT).contains(&expires_at) {
        return Err(CoreError::InvalidEvent(
            "header.expires_at must be a non-negative safe integer".to_string(),
        ));
    }

    let transports = match event.header.get("transports") {
        None => Vec::new(),
        Some(JsonValue::Array(arr)) => {
            if arr.len() > 10 {
                return Err(CoreError::InvalidEvent(
                    "header.transports may contain at most 10 entries".to_string(),
                ));
            }
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let obj = item.as_object().ok_or_else(|| {
                    CoreError::InvalidEvent("transport entry must be an object".to_string())
                })?;
                let t_type = match obj.get("type").and_then(JsonValue::as_str) {
                    Some("https") => AnnouncedTransportType::Https,
                    Some("onion") => AnnouncedTransportType::Onion,
                    Some("stealth-https") => {
                        return Err(CoreError::InvalidEvent(
                            "stealth-https MUST NOT appear in kind 4 public announcements"
                                .to_string(),
                        ));
                    }
                    _ => {
                        return Err(CoreError::InvalidEvent(
                            "transport.type must be 'https' or 'onion'".to_string(),
                        ));
                    }
                };
                let url = obj
                    .get("url")
                    .and_then(JsonValue::as_str)
                    .ok_or_else(|| {
                        CoreError::InvalidEvent("transport entry missing string 'url'".to_string())
                    })?;
                validate_public_transport_url(&t_type, url, false)?;
                out.push(AnnouncedTransport {
                    transport_type: t_type,
                    url: url.to_string(),
                });
            }
            out
        }
        Some(_) => {
            return Err(CoreError::InvalidEvent(
                "header.transports must be an array".to_string(),
            ));
        }
    };

    if status == PublicationStatus::Published && transports.is_empty() {
        return Err(CoreError::InvalidEvent(
            "published kind 4 announcement requires 1..=10 transports".to_string(),
        ));
    }

    let (name, description, profiles, accepted_kinds) = match (&status, &event.content) {
        (PublicationStatus::Withdrawn, JsonValue::Null) => (None, None, vec![], vec![]),
        (PublicationStatus::Withdrawn, _) => {
            return Err(CoreError::InvalidEvent(
                "withdrawn kind 4 announcement must have null content".to_string(),
            ));
        }
        (PublicationStatus::Published, JsonValue::Null) => (None, None, vec![], vec![]),
        (PublicationStatus::Published, JsonValue::Object(obj)) => {
            let name = obj
                .get("name")
                .and_then(JsonValue::as_str)
                .map(ToString::to_string);
            let description = obj
                .get("description")
                .and_then(JsonValue::as_str)
                .map(ToString::to_string);
            let profiles = obj
                .get("profiles")
                .and_then(JsonValue::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(JsonValue::as_str)
                        .map(ToString::to_string)
                        .collect()
                })
                .unwrap_or_default();
            let accepted_kinds = obj
                .get("accepted_kinds")
                .and_then(JsonValue::as_array)
                .map(|a| a.iter().filter_map(JsonValue::as_i64).collect())
                .unwrap_or_default();
            (name, description, profiles, accepted_kinds)
        }
        (PublicationStatus::Published, _) => {
            return Err(CoreError::InvalidEvent(
                "published kind 4 content must be object or null".to_string(),
            ));
        }
    };

    Ok(RelayAnnouncement {
        event_id: event.id.clone(),
        relay_pubkey: event.signer.clone(),
        created_at: event.created_at,
        revision,
        status,
        expires_at,
        transports,
        name,
        description,
        profiles,
        accepted_kinds,
    })
}

/// Validates and parses a verified MIP-06 `kind: 5` user relay list event.
pub fn parse_relay_list(event: &Event) -> Result<UserRelayList, CoreError> {
    if event.kind != KIND_RELAY_LIST {
        return Err(CoreError::InvalidEvent(format!(
            "expected kind {KIND_RELAY_LIST}, got {}",
            event.kind
        )));
    }
    let revision = require_positive_int(&event.header, "revision")?;
    let status = require_status(&event.header)?;

    let relays = match (&status, &event.content) {
        (PublicationStatus::Withdrawn, JsonValue::Null) => Vec::new(),
        (PublicationStatus::Withdrawn, _) => {
            return Err(CoreError::InvalidEvent(
                "withdrawn kind 5 relay_list must have null content".to_string(),
            ));
        }
        (PublicationStatus::Published, JsonValue::Object(obj)) => {
            let arr = obj
                .get("relays")
                .and_then(JsonValue::as_array)
                .ok_or_else(|| {
                    CoreError::InvalidEvent("kind 5 content missing 'relays' array".to_string())
                })?;
            if arr.len() > 50 {
                return Err(CoreError::InvalidEvent(
                    "kind 5 relay_list exceeds 50 entries".to_string(),
                ));
            }
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let m = item.as_object().ok_or_else(|| {
                    CoreError::InvalidEvent("relay_list entry must be an object".to_string())
                })?;
                let url = m.get("url").and_then(JsonValue::as_str).ok_or_else(|| {
                    CoreError::InvalidEvent("relay_list entry missing string 'url'".to_string())
                })?;
                let transport = match m.get("transport").and_then(JsonValue::as_str) {
                    Some("https") => AnnouncedTransportType::Https,
                    Some("onion") => AnnouncedTransportType::Onion,
                    _ => {
                        return Err(CoreError::InvalidEvent(
                            "relay_list transport must be 'https' or 'onion'".to_string(),
                        ));
                    }
                };
                let role = match m.get("role").and_then(JsonValue::as_str) {
                    Some("both") => RelayRole::Both,
                    Some("read") => RelayRole::Read,
                    Some("write") => RelayRole::Write,
                    _ => {
                        return Err(CoreError::InvalidEvent(
                            "relay_list role must be 'both', 'read', or 'write'".to_string(),
                        ));
                    }
                };
                validate_public_transport_url(&transport, url, false)?;
                out.push(RelayListEntry {
                    url: url.to_string(),
                    transport,
                    role,
                });
            }
            out
        }
        (PublicationStatus::Published, _) => {
            return Err(CoreError::InvalidEvent(
                "published kind 5 relay_list must have JSON object content".to_string(),
            ));
        }
    };

    Ok(UserRelayList {
        event_id: event.id.clone(),
        signer: event.signer.clone(),
        logical_author: event.signer.clone(),
        created_at: event.created_at,
        revision,
        status,
        relays,
    })
}

/// Validates a public relay transport URL according to MIP-06 rules.
/// Rejects credentials, queries, fragments, private RFC 1918 / link-local / multicast / unspecified IPs,
/// and (when `forbid_stealth_path` is true) warns/rejects stealth capability paths in `kind: 5` authoring.
pub fn validate_public_transport_url(
    transport: &AnnouncedTransportType,
    raw_url: &str,
    forbid_stealth_path: bool,
) -> Result<(), CoreError> {
    if raw_url.is_empty() || raw_url.len() > 512 {
        return Err(CoreError::InvalidEvent(
            "transport URL must be 1..=512 characters".to_string(),
        ));
    }
    let parsed = url::Url::parse(raw_url)
        .map_err(|e| CoreError::InvalidEvent(format!("invalid transport URL: {e}")))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(CoreError::InvalidEvent(
            "transport URL must not contain credentials/userinfo".to_string(),
        ));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(CoreError::InvalidEvent(
            "transport URL must not contain query or fragment".to_string(),
        ));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| CoreError::InvalidEvent("transport URL missing host".to_string()))?;

    if let Ok(ip) = host.trim_matches(['[', ']']).parse::<IpAddr>() {
        if is_forbidden_public_ip(ip) {
            return Err(CoreError::InvalidEvent(format!(
                "transport URL targets forbidden private/reserved IP {ip}"
            )));
        }
    }

    match transport {
        AnnouncedTransportType::Https => {
            let is_loopback = host == "127.0.0.1" || host == "localhost" || host == "[::1]";
            if parsed.scheme() != "https" && !(parsed.scheme() == "http" && is_loopback) {
                return Err(CoreError::InvalidEvent(
                    "https transport must use https:// (or loopback http:// for local tests)"
                        .to_string(),
                ));
            }
            if forbid_stealth_path && parsed.path().trim_matches('/').len() >= 16 {
                return Err(CoreError::Validation(
                    "refusing to publish a stealth-https secret bridge path in public kind 5 relay_list (MIP-06)".to_string(),
                ));
            }
        }
        AnnouncedTransportType::Onion => {
            if parsed.scheme() != "http" {
                return Err(CoreError::InvalidEvent(
                    "onion transport must use http://<56-char-v3>.onion".to_string(),
                ));
            }
            let Some(prefix) = host.strip_suffix(".onion") else {
                return Err(CoreError::InvalidEvent(
                    "onion transport host must end with .onion".to_string(),
                ));
            };
            if prefix.len() != 56 || !prefix.bytes().all(|b| matches!(b, b'a'..=b'z' | b'2'..=b'7')) {
                return Err(CoreError::InvalidEvent(
                    "onion transport must be a valid 56-char base32 Tor v3 .onion address"
                        .to_string(),
                ));
            }
        }
    }
    Ok(())
}

fn is_forbidden_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_unspecified()
                || v4.is_broadcast()
        }
        IpAddr::V6(v6) => {
            v6.is_multicast()
                || v6.is_unspecified()
                || ((v6.segments()[0] & 0xfe00) == 0xfc00)
                || ((v6.segments()[0] & 0xffc0) == 0xfe80)
        }
    }
}

fn require_positive_int(
    header: &BTreeMap<String, JsonValue>,
    key: &str,
) -> Result<i64, CoreError> {
    let val = header
        .get(key)
        .and_then(JsonValue::as_i64)
        .ok_or_else(|| CoreError::InvalidEvent(format!("missing or non-integer header.{key}")))?;
    if !(1..=MAX_SAFE_INT).contains(&val) {
        return Err(CoreError::InvalidEvent(format!(
            "header.{key} must be a positive safe integer"
        )));
    }
    Ok(val)
}

fn require_status(header: &BTreeMap<String, JsonValue>) -> Result<PublicationStatus, CoreError> {
    match header.get("status").and_then(JsonValue::as_str) {
        Some("published") => Ok(PublicationStatus::Published),
        Some("withdrawn") => Ok(PublicationStatus::Withdrawn),
        Some(other) => Err(CoreError::InvalidEvent(format!(
            "invalid header.status '{other}'"
        ))),
        None => Err(CoreError::InvalidEvent(
            "missing or non-string header.status".to_string(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::IdentityKey;

    #[test]
    fn validates_relay_announcement_and_blocks_stealth_in_relay_list() {
        let key = IdentityKey::generate();
        let pk = key.public_key_hex();

        let mut header = BTreeMap::new();
        header.insert("revision".to_string(), JsonValue::Int(1));
        header.insert("status".to_string(), JsonValue::String("published".to_string()));
        header.insert("expires_at".to_string(), JsonValue::Int(1_900_000_000));
        let mut t = BTreeMap::new();
        t.insert("type".to_string(), JsonValue::String("https".to_string()));
        t.insert("url".to_string(), JsonValue::String("https://relay.example".to_string()));
        header.insert("transports".to_string(), JsonValue::Array(vec![JsonValue::Object(t)]));

        let ev = UnsignedEvent {
            version: ENVELOPE_VERSION,
            signer: pk.clone(),
            created_at: 1710000000,
            kind: KIND_RELAY_ANNOUNCEMENT,
            header,
            content: JsonValue::Null,
        }
        .sign(&key.signing_key())
        .unwrap();
        let parsed = parse_relay_announcement(&ev).unwrap();
        assert_eq!(parsed.transports.len(), 1);

        // Authoring a kind:5 relay list with a stealth bridge secret path MUST be rejected
        let stealth_err = RelayListDraft {
            revision: 1,
            status: PublicationStatus::Published,
            relays: vec![RelayListEntry {
                url: "https://bridge.example/secret-capability-path-123456".to_string(),
                transport: AnnouncedTransportType::Https,
                role: RelayRole::Both,
            }],
            delegation: None,
        }
        .into_unsigned_event(pk, 1710000000);
        assert!(stealth_err.is_err());
    }
}
