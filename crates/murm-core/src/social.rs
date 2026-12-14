use std::cmp::Ordering;
use std::collections::BTreeMap;

use rand::RngCore;
use serde::{Deserialize, Serialize};

use crate::error::CoreError;
use crate::event::{ENVELOPE_VERSION, Event, UnsignedEvent, is_lower_hex};
use crate::json::{JsonValue, MAX_SAFE_INT};
use crate::publication::{PublicationStatus, validate_publication_slug};

/// MIP-11 author profile event kind.
pub const KIND_PROFILE: i64 = 0;

/// MIP-11 threaded comment event kind.
pub const KIND_COMMENT: i64 = 2;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileLink {
    pub label: String,
    pub url: String,
}

/// Parsed MIP-11 `kind: 0` author profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorProfile {
    pub event_id: String,
    pub signer: String,
    pub logical_author: String,
    pub created_at: i64,
    pub revision: i64,
    pub status: PublicationStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub about: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub website: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub avatar: Option<String>,
    #[serde(default)]
    pub links: Vec<ProfileLink>,
}

/// Authoring input for `kind: 0` profile events.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileDraft {
    pub revision: i64,
    pub status: PublicationStatus,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub about: Option<String>,
    #[serde(default)]
    pub website: Option<String>,
    #[serde(default)]
    pub avatar: Option<String>,
    #[serde(default)]
    pub links: Vec<ProfileLink>,
    #[serde(default)]
    pub delegation: Option<String>,
}

/// Parsed MIP-11 `kind: 2` comment/reply.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Comment {
    pub event_id: String,
    pub signer: String,
    pub logical_author: String,
    pub created_at: i64,
    pub comment: String,
    pub revision: i64,
    pub status: PublicationStatus,
    pub reply_to: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub language: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
}

/// Authoring input for `kind: 2` comment events.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommentDraft {
    pub comment: String,
    pub revision: i64,
    pub status: PublicationStatus,
    pub reply_to: String,
    #[serde(default)]
    pub root: Option<String>,
    #[serde(default)]
    pub language: Option<String>,
    #[serde(default)]
    pub content: Option<String>,
    #[serde(default)]
    pub delegation: Option<String>,
}

impl ProfileDraft {
    pub fn into_unsigned_event(
        self,
        signer: String,
        created_at: i64,
    ) -> Result<UnsignedEvent, CoreError> {
        if !(1..=MAX_SAFE_INT).contains(&self.revision) {
            return Err(CoreError::Validation(
                "profile revision must be a positive safe integer".to_string(),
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
                let mut obj = BTreeMap::new();
                if let Some(v) = self.name.filter(|s| !s.is_empty()) {
                    check_len(&v, 1, 64, "profile.name")?;
                    obj.insert("name".to_string(), JsonValue::String(v));
                }
                if let Some(v) = self.display_name.filter(|s| !s.is_empty()) {
                    check_len(&v, 1, 100, "profile.display_name")?;
                    obj.insert("display_name".to_string(), JsonValue::String(v));
                }
                if let Some(v) = self.about {
                    if !v.is_empty() {
                        check_len(&v, 0, 1000, "profile.about")?;
                        obj.insert("about".to_string(), JsonValue::String(v));
                    }
                }
                if let Some(v) = self.website.filter(|s| !s.is_empty()) {
                    check_len(&v, 1, 512, "profile.website")?;
                    obj.insert("website".to_string(), JsonValue::String(v));
                }
                if let Some(v) = self.avatar.filter(|s| !s.is_empty()) {
                    check_len(&v, 1, 512, "profile.avatar")?;
                    obj.insert("avatar".to_string(), JsonValue::String(v));
                }
                if !self.links.is_empty() {
                    if self.links.len() > 20 {
                        return Err(CoreError::Validation(
                            "profile.links may contain at most 20 items".to_string(),
                        ));
                    }
                    let mut arr = Vec::with_capacity(self.links.len());
                    for link in self.links {
                        check_len(&link.label, 1, 64, "profile.links[].label")?;
                        check_len(&link.url, 1, 512, "profile.links[].url")?;
                        let mut m = BTreeMap::new();
                        m.insert("label".to_string(), JsonValue::String(link.label));
                        m.insert("url".to_string(), JsonValue::String(link.url));
                        arr.push(JsonValue::Object(m));
                    }
                    obj.insert("links".to_string(), JsonValue::Array(arr));
                }
                JsonValue::Object(obj)
            }
        };

        Ok(UnsignedEvent {
            version: ENVELOPE_VERSION,
            signer,
            created_at,
            kind: KIND_PROFILE,
            header,
            content,
        })
    }
}

impl CommentDraft {
    pub fn into_unsigned_event(
        self,
        signer: String,
        created_at: i64,
    ) -> Result<UnsignedEvent, CoreError> {
        validate_publication_slug(&self.comment)?;
        if !(1..=MAX_SAFE_INT).contains(&self.revision) {
            return Err(CoreError::Validation(
                "comment revision must be a positive safe integer".to_string(),
            ));
        }
        if !is_lower_hex(&self.reply_to, 64) {
            return Err(CoreError::Validation(
                "comment reply_to must be a 64-char lowercase hex event ID".to_string(),
            ));
        }
        let mut header = BTreeMap::new();
        header.insert("comment".to_string(), JsonValue::String(self.comment));
        header.insert("revision".to_string(), JsonValue::Int(self.revision));
        header.insert(
            "status".to_string(),
            JsonValue::String(self.status.as_str().to_string()),
        );
        header.insert("reply_to".to_string(), JsonValue::String(self.reply_to));

        if let Some(root) = self.root.filter(|r| !r.is_empty()) {
            if !is_lower_hex(&root, 64) {
                return Err(CoreError::Validation(
                    "comment root must be a 64-char lowercase hex event ID".to_string(),
                ));
            }
            header.insert("root".to_string(), JsonValue::String(root));
        }
        if let Some(lang) = self.language.filter(|l| !l.is_empty()) {
            check_len(&lang, 1, 64, "comment.language")?;
            header.insert("language".to_string(), JsonValue::String(lang));
        }
        if let Some(del) = self.delegation.filter(|d| !d.is_empty()) {
            if !is_lower_hex(&del, 64) {
                return Err(CoreError::Validation(
                    "header.delegation must be 64 lowercase hex chars".to_string(),
                ));
            }
            header.insert("delegation".to_string(), JsonValue::String(del));
        }

        let content = match self.status {
            PublicationStatus::Published => {
                let text = self.content.ok_or_else(|| {
                    CoreError::Validation("published comment requires string content".to_string())
                })?;
                JsonValue::String(text)
            }
            PublicationStatus::Withdrawn => JsonValue::Null,
        };

        Ok(UnsignedEvent {
            version: ENVELOPE_VERSION,
            signer,
            created_at,
            kind: KIND_COMMENT,
            header,
            content,
        })
    }
}

/// Validates and parses a verified MIP-11 `kind: 0` author profile event.
pub fn parse_profile(event: &Event) -> Result<AuthorProfile, CoreError> {
    if event.kind != KIND_PROFILE {
        return Err(CoreError::InvalidEvent(format!(
            "expected kind {KIND_PROFILE}, got {}",
            event.kind
        )));
    }
    let revision = require_positive_revision(&event.header)?;
    let status = require_status(&event.header)?;

    let (name, display_name, about, website, avatar, links) = match (&status, &event.content) {
        (PublicationStatus::Withdrawn, JsonValue::Null) => (None, None, None, None, None, vec![]),
        (PublicationStatus::Withdrawn, _) => {
            return Err(CoreError::InvalidEvent(
                "withdrawn profile must have null content".to_string(),
            ));
        }
        (PublicationStatus::Published, JsonValue::Object(obj)) => {
            let name = opt_str(obj, "name", 1, 64)?;
            let display_name = opt_str(obj, "display_name", 1, 100)?;
            let about = opt_str(obj, "about", 0, 1000)?;
            let website = opt_str(obj, "website", 1, 512)?;
            let avatar = opt_str(obj, "avatar", 1, 512)?;
            let links = match obj.get("links") {
                None => Vec::new(),
                Some(JsonValue::Array(arr)) => {
                    if arr.len() > 20 {
                        return Err(CoreError::InvalidEvent(
                            "profile.links exceeds 20 entries".to_string(),
                        ));
                    }
                    let mut out = Vec::with_capacity(arr.len());
                    for item in arr {
                        let m = item.as_object().ok_or_else(|| {
                            CoreError::InvalidEvent("profile link must be an object".to_string())
                        })?;
                        let label = m
                            .get("label")
                            .and_then(JsonValue::as_str)
                            .ok_or_else(|| {
                                CoreError::InvalidEvent("profile link missing label".to_string())
                            })?;
                        check_len(label, 1, 64, "profile.links[].label")?;
                        let url = m.get("url").and_then(JsonValue::as_str).ok_or_else(|| {
                            CoreError::InvalidEvent("profile link missing url".to_string())
                        })?;
                        check_len(url, 1, 512, "profile.links[].url")?;
                        out.push(ProfileLink {
                            label: label.to_string(),
                            url: url.to_string(),
                        });
                    }
                    out
                }
                Some(_) => {
                    return Err(CoreError::InvalidEvent(
                        "profile.links must be an array".to_string(),
                    ));
                }
            };
            (name, display_name, about, website, avatar, links)
        }
        (PublicationStatus::Published, _) => {
            return Err(CoreError::InvalidEvent(
                "published profile must have JSON object content".to_string(),
            ));
        }
    };

    Ok(AuthorProfile {
        event_id: event.id.clone(),
        signer: event.signer.clone(),
        logical_author: event.signer.clone(),
        created_at: event.created_at,
        revision,
        status,
        name,
        display_name,
        about,
        website,
        avatar,
        links,
    })
}

/// Validates and parses a verified MIP-11 `kind: 2` comment event.
pub fn parse_comment(event: &Event) -> Result<Comment, CoreError> {
    if event.kind != KIND_COMMENT {
        return Err(CoreError::InvalidEvent(format!(
            "expected kind {KIND_COMMENT}, got {}",
            event.kind
        )));
    }
    let comment = event
        .header
        .get("comment")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| {
            CoreError::InvalidEvent("missing or non-string header.comment".to_string())
        })?;
    validate_publication_slug(comment)?;
    let revision = require_positive_revision(&event.header)?;
    let status = require_status(&event.header)?;

    let reply_to = event
        .header
        .get("reply_to")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| {
            CoreError::InvalidEvent("missing or non-string header.reply_to".to_string())
        })?;
    if !is_lower_hex(reply_to, 64) {
        return Err(CoreError::InvalidEvent(
            "header.reply_to must be 64 lowercase hex characters".to_string(),
        ));
    }

    let root = match event.header.get("root") {
        None => None,
        Some(JsonValue::String(s)) => {
            if !is_lower_hex(s, 64) {
                return Err(CoreError::InvalidEvent(
                    "header.root must be 64 lowercase hex characters".to_string(),
                ));
            }
            Some(s.clone())
        }
        Some(_) => {
            return Err(CoreError::InvalidEvent(
                "header.root must be a string".to_string(),
            ));
        }
    };

    let language = opt_str(&event.header, "language", 1, 64)?;

    let content = match (&status, &event.content) {
        (PublicationStatus::Published, JsonValue::String(s)) => Some(s.clone()),
        (PublicationStatus::Withdrawn, JsonValue::Null) => None,
        (PublicationStatus::Published, _) => {
            return Err(CoreError::InvalidEvent(
                "published comment must have string content".to_string(),
            ));
        }
        (PublicationStatus::Withdrawn, _) => {
            return Err(CoreError::InvalidEvent(
                "withdrawn comment must have null content".to_string(),
            ));
        }
    };

    Ok(Comment {
        event_id: event.id.clone(),
        signer: event.signer.clone(),
        logical_author: event.signer.clone(),
        created_at: event.created_at,
        comment: comment.to_string(),
        revision,
        status,
        reply_to: reply_to.to_string(),
        root,
        language,
        content,
    })
}

pub fn compare_revision_id(rev_a: i64, id_a: &str, rev_b: i64, id_b: &str) -> Ordering {
    rev_a.cmp(&rev_b).then_with(|| id_a.cmp(id_b))
}

/// Generates a valid MIP-11 `header.comment` slug (e.g. `c-<hex-ts>-<hex-rand>`).
pub fn generate_comment_slug() -> String {
    let mut bytes = [0u8; 4];
    rand::thread_rng().fill_bytes(&mut bytes);
    format!("c-{:x}-{}", crate::store::unix_now(), hex::encode(bytes))
}

fn require_positive_revision(header: &BTreeMap<String, JsonValue>) -> Result<i64, CoreError> {
    let rev = header
        .get("revision")
        .and_then(JsonValue::as_i64)
        .ok_or_else(|| {
            CoreError::InvalidEvent("missing or non-integer header.revision".to_string())
        })?;
    if !(1..=MAX_SAFE_INT).contains(&rev) {
        return Err(CoreError::InvalidEvent(
            "header.revision must be a positive safe integer".to_string(),
        ));
    }
    Ok(rev)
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

fn opt_str(
    map: &BTreeMap<String, JsonValue>,
    key: &str,
    min: usize,
    max: usize,
) -> Result<Option<String>, CoreError> {
    match map.get(key) {
        None => Ok(None),
        Some(JsonValue::String(s)) => {
            check_len(s, min, max, key)?;
            Ok(Some(s.clone()))
        }
        Some(_) => Err(CoreError::InvalidEvent(format!("{key} must be a string"))),
    }
}

fn check_len(s: &str, min: usize, max: usize, field: &str) -> Result<(), CoreError> {
    let count = s.chars().count();
    if count < min || count > max {
        return Err(CoreError::InvalidEvent(format!(
            "{field} must be {min}..={max} Unicode scalar values"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::IdentityKey;

    #[test]
    fn profile_and_comment_round_trip() {
        let key = IdentityKey::generate();
        let signer = key.public_key_hex();

        let prof_ev = ProfileDraft {
            revision: 1,
            status: PublicationStatus::Published,
            name: Some("ana".to_string()),
            display_name: Some("Ana Silva".to_string()),
            about: Some("Researcher".to_string()),
            website: Some("https://ana.example".to_string()),
            avatar: None,
            links: vec![ProfileLink {
                label: "Archive".to_string(),
                url: "https://archive.example/ana".to_string(),
            }],
            delegation: None,
        }
        .into_unsigned_event(signer.clone(), 1710000000)
        .unwrap()
        .sign(&key.signing_key())
        .unwrap();

        let parsed_prof = parse_profile(&prof_ev).unwrap();
        assert_eq!(parsed_prof.name.as_deref(), Some("ana"));
        assert_eq!(parsed_prof.links.len(), 1);

        let root_id = "945708370d265a3825922c890b2ac7f09fb0d5a68fa5e12e9b768ec0e3790791".to_string();
        let comment_ev = CommentDraft {
            comment: "c-01j9x4k2".to_string(),
            revision: 1,
            status: PublicationStatus::Published,
            reply_to: root_id.clone(),
            root: Some(root_id.clone()),
            language: Some("en".to_string()),
            content: Some("Great summary.".to_string()),
            delegation: None,
        }
        .into_unsigned_event(signer, 1710000010)
        .unwrap()
        .sign(&key.signing_key())
        .unwrap();

        let parsed_c = parse_comment(&comment_ev).unwrap();
        assert_eq!(parsed_c.comment, "c-01j9x4k2");
        assert_eq!(parsed_c.root.as_deref(), Some(root_id.as_str()));
    }
}
