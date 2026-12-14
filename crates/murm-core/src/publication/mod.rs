mod validate;

use std::cmp::Ordering;
use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::error::CoreError;
use crate::event::{ENVELOPE_VERSION, Event, UnsignedEvent, is_lower_hex};
use crate::json::{JsonValue, MAX_SAFE_INT};

pub use validate::validate_publication_slug;
use validate::{encode_references, parse_references, validate_topics};

/// MIP-04 publication event kind.
pub const KIND_PUBLICATION: i64 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PublicationStatus {
    Published,
    Withdrawn,
}

impl PublicationStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            PublicationStatus::Published => "published",
            PublicationStatus::Withdrawn => "withdrawn",
        }
    }
}

/// Structured bibliographic entry in `header.references` (MIP-04).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicationReference {
    pub id: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra: BTreeMap<String, JsonValue>,
}

/// Parsed MIP-04 publication view derived from a verified `kind: 1` event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Publication {
    pub event_id: String,
    pub signer: String,
    #[serde(default)]
    pub logical_author: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegation_id: Option<String>,
    pub created_at: i64,
    pub publication: String,
    pub revision: i64,
    pub status: PublicationStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    #[serde(default)]
    pub topics: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub language: Option<String>,
    #[serde(default)]
    pub references: Vec<PublicationReference>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
}

/// Authoring input used to construct a new `kind: 1` publication revision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicationDraft {
    pub publication: String,
    pub revision: i64,
    pub status: PublicationStatus,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub summary: Option<String>,
    #[serde(default)]
    pub topics: Vec<String>,
    #[serde(default)]
    pub language: Option<String>,
    #[serde(default)]
    pub references: Vec<PublicationReference>,
    #[serde(default)]
    pub content: Option<String>,
    #[serde(default)]
    pub delegation: Option<String>,
}

/// Summary of the preferred (`view: current`) publication revision plus conflict / history info.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CurrentPublication {
    pub current: Publication,
    pub revision_count: usize,
    pub has_conflict: bool,
    pub conflicting_event_ids: Vec<String>,
}

/// Logical publication key `(signer, kind, publication)`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LogicalPublicationKey {
    pub signer: String,
    pub kind: i64,
    pub publication: String,
}

impl PublicationDraft {
    /// Builds an unsigned MIP-01/MIP-04 event after validating all constraints.
    pub fn into_unsigned_event(
        self,
        signer: String,
        created_at: i64,
    ) -> Result<UnsignedEvent, CoreError> {
        validate_publication_slug(&self.publication)?;
        if !(1..=MAX_SAFE_INT).contains(&self.revision) {
            return Err(CoreError::Validation(
                "revision must be a positive safe integer".to_string(),
            ));
        }

        let mut header = BTreeMap::new();
        header.insert("publication".to_string(), JsonValue::String(self.publication));
        header.insert("revision".to_string(), JsonValue::Int(self.revision));
        header.insert(
            "status".to_string(),
            JsonValue::String(self.status.as_str().to_string()),
        );

        if let Some(title) = self.title.filter(|t| !t.is_empty()) {
            if title.chars().count() > 200 {
                return Err(CoreError::Validation(
                    "title exceeds 200 Unicode scalar values".to_string(),
                ));
            }
            header.insert("title".to_string(), JsonValue::String(title));
        }

        if let Some(summary) = self.summary.filter(|s| !s.is_empty()) {
            if summary.chars().count() > 1000 {
                return Err(CoreError::Validation(
                    "summary exceeds 1000 Unicode scalar values".to_string(),
                ));
            }
            header.insert("summary".to_string(), JsonValue::String(summary));
        }

        if !self.topics.is_empty() {
            validate_topics(&self.topics)?;
            header.insert(
                "topics".to_string(),
                JsonValue::Array(self.topics.into_iter().map(JsonValue::String).collect()),
            );
        }

        if let Some(lang) = self.language.filter(|l| !l.is_empty()) {
            if lang.chars().count() > 64 {
                return Err(CoreError::Validation(
                    "language exceeds 64 Unicode scalar values".to_string(),
                ));
            }
            header.insert("language".to_string(), JsonValue::String(lang));
        }

        if !self.references.is_empty() {
            let refs_json = encode_references(&self.references)?;
            header.insert("references".to_string(), JsonValue::Array(refs_json));
        }

        if let Some(del) = self.delegation.filter(|d| !d.is_empty()) {
            if !is_lower_hex(&del, 64) {
                return Err(CoreError::Validation(
                    "header.delegation must be 64 lowercase hex characters".to_string(),
                ));
            }
            header.insert("delegation".to_string(), JsonValue::String(del));
        }

        let content = match self.status {
            PublicationStatus::Published => {
                let text = self.content.ok_or_else(|| {
                    CoreError::Validation("published revision requires string content".to_string())
                })?;
                JsonValue::String(text)
            }
            PublicationStatus::Withdrawn => JsonValue::Null,
        };

        Ok(UnsignedEvent {
            version: ENVELOPE_VERSION,
            signer,
            created_at,
            kind: KIND_PUBLICATION,
            header,
            content,
        })
    }
}

/// Validates and parses a verified MIP-01 event as a MIP-04 `kind: 1` publication.
pub fn parse_publication(event: &Event) -> Result<Publication, CoreError> {
    if event.kind != KIND_PUBLICATION {
        return Err(CoreError::Validation(format!(
            "expected kind {KIND_PUBLICATION}, got {}",
            event.kind
        )));
    }

    let publication = event
        .header
        .get("publication")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| {
            CoreError::InvalidEvent("missing or non-string header.publication".to_string())
        })?;
    validate_publication_slug(publication)?;

    let revision = event
        .header
        .get("revision")
        .and_then(JsonValue::as_i64)
        .ok_or_else(|| {
            CoreError::InvalidEvent("missing or non-integer header.revision".to_string())
        })?;
    if !(1..=MAX_SAFE_INT).contains(&revision) {
        return Err(CoreError::InvalidEvent(
            "header.revision must be a positive safe integer".to_string(),
        ));
    }

    let status_str = event
        .header
        .get("status")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| {
            CoreError::InvalidEvent("missing or non-string header.status".to_string())
        })?;
    let status = match status_str {
        "published" => PublicationStatus::Published,
        "withdrawn" => PublicationStatus::Withdrawn,
        other => {
            return Err(CoreError::InvalidEvent(format!(
                "invalid header.status '{other}'"
            )));
        }
    };

    let content = match (&status, &event.content) {
        (PublicationStatus::Published, JsonValue::String(s)) => Some(s.clone()),
        (PublicationStatus::Withdrawn, JsonValue::Null) => None,
        (PublicationStatus::Published, _) => {
            return Err(CoreError::InvalidEvent(
                "published revision must have string content".to_string(),
            ));
        }
        (PublicationStatus::Withdrawn, _) => {
            return Err(CoreError::InvalidEvent(
                "withdrawn revision must have null content".to_string(),
            ));
        }
    };

    let title = match event.header.get("title") {
        None => None,
        Some(JsonValue::String(s)) => {
            if s.chars().count() > 200 {
                return Err(CoreError::InvalidEvent(
                    "header.title exceeds 200 Unicode scalar values".to_string(),
                ));
            }
            Some(s.clone())
        }
        Some(_) => {
            return Err(CoreError::InvalidEvent(
                "header.title must be a string".to_string(),
            ));
        }
    };

    let summary = match event.header.get("summary") {
        None => None,
        Some(JsonValue::String(s)) => {
            if s.chars().count() > 1000 {
                return Err(CoreError::InvalidEvent(
                    "header.summary exceeds 1000 Unicode scalar values".to_string(),
                ));
            }
            Some(s.clone())
        }
        Some(_) => {
            return Err(CoreError::InvalidEvent(
                "header.summary must be a string".to_string(),
            ));
        }
    };

    let topics = match event.header.get("topics") {
        None => Vec::new(),
        Some(JsonValue::Array(arr)) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let s = item.as_str().ok_or_else(|| {
                    CoreError::InvalidEvent("header.topics items must be strings".to_string())
                })?;
                out.push(s.to_string());
            }
            validate_topics(&out)?;
            out
        }
        Some(_) => {
            return Err(CoreError::InvalidEvent(
                "header.topics must be an array".to_string(),
            ));
        }
    };

    let language = match event.header.get("language") {
        None => None,
        Some(JsonValue::String(s)) => {
            let len = s.chars().count();
            if len == 0 || len > 64 {
                return Err(CoreError::InvalidEvent(
                    "header.language must be 1..=64 Unicode scalar values".to_string(),
                ));
            }
            Some(s.clone())
        }
        Some(_) => {
            return Err(CoreError::InvalidEvent(
                "header.language must be a string".to_string(),
            ));
        }
    };

    let references = match event.header.get("references") {
        None => Vec::new(),
        Some(JsonValue::Array(arr)) => parse_references(arr)?,
        Some(_) => {
            return Err(CoreError::InvalidEvent(
                "header.references must be an array".to_string(),
            ));
        }
    };

    let delegation_id = event
        .header
        .get("delegation")
        .and_then(JsonValue::as_str)
        .map(ToString::to_string);

    Ok(Publication {
        event_id: event.id.clone(),
        signer: event.signer.clone(),
        logical_author: event.signer.clone(),
        delegation_id,
        created_at: event.created_at,
        publication: publication.to_string(),
        revision,
        status,
        title,
        summary,
        topics,
        language,
        references,
        content,
    })
}

/// MIP-04 preference comparator: greatest `revision`, then greatest hexadecimal `event_id`.
pub fn compare_publication_preference(a: &Publication, b: &Publication) -> Ordering {
    a.revision
        .cmp(&b.revision)
        .then_with(|| a.event_id.cmp(&b.event_id))
}

/// Resolves a list of verified publications into their deterministic `view: current` winners,
/// grouping by `(logical_author, kind, publication)` and sorted by `created_at` descending then `event_id` descending (MIP-03/MIP-04/MIP-10).
pub fn resolve_current_publications(publications: Vec<Publication>) -> Vec<CurrentPublication> {
    let mut grouped: BTreeMap<LogicalPublicationKey, Vec<Publication>> = BTreeMap::new();
    for mut pub_item in publications {
        if pub_item.logical_author.is_empty() {
            pub_item.logical_author = pub_item.signer.clone();
        }
        let key = LogicalPublicationKey {
            signer: pub_item.logical_author.clone(),
            kind: KIND_PUBLICATION,
            publication: pub_item.publication.clone(),
        };
        grouped.entry(key).or_default().push(pub_item);
    }

    let mut out = Vec::with_capacity(grouped.len());
    for (_, mut revs) in grouped {
        revs.sort_by(|a, b| compare_publication_preference(b, a));
        let winner = revs[0].clone();
        let conflicting: Vec<String> = revs
            .iter()
            .filter(|r| r.revision == winner.revision)
            .map(|r| r.event_id.clone())
            .collect();
        let has_conflict = conflicting.len() > 1;
        out.push(CurrentPublication {
            current: winner,
            revision_count: revs.len(),
            has_conflict,
            conflicting_event_ids: conflicting,
        });
    }

    out.sort_by(|a, b| {
        b.current
            .created_at
            .cmp(&a.current.created_at)
            .then_with(|| b.current.event_id.cmp(&a.current.event_id))
    });
    out
}
