use std::cmp::Ordering;
use std::collections::{BTreeMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::error::CoreError;
use crate::event::{ENVELOPE_VERSION, Event, UnsignedEvent};
use crate::json::{JsonValue, MAX_SAFE_INT};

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
    /// Extra unknown fields preserved for forward compatibility.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra: BTreeMap<String, JsonValue>,
}

/// Parsed MIP-04 publication view derived from a verified `kind: 1` event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Publication {
    pub event_id: String,
    pub signer: String,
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
    /// CommonMark markdown source when `status == Published`, `None` when `Withdrawn`.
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
}

/// Summary of the preferred (`view: current`) publication revision plus conflict / history info.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CurrentPublication {
    pub current: Publication,
    pub revision_count: usize,
    /// True if more than one distinct verified event exists at the winning `revision` number.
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
        header.insert(
            "publication".to_string(),
            JsonValue::String(self.publication),
        );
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

        let content = match self.status {
            PublicationStatus::Published => {
                let text = self.content.ok_or_else(|| {
                    CoreError::Validation(
                        "published revision requires string content".to_string(),
                    )
                })?;
                JsonValue::String(text)
            }
            PublicationStatus::Withdrawn => JsonValue::Null,
        };

        let unsigned = UnsignedEvent {
            version: ENVELOPE_VERSION,
            signer,
            created_at,
            kind: KIND_PUBLICATION,
            header,
            content,
        };
        Ok(unsigned)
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

    Ok(Publication {
        event_id: event.id.clone(),
        signer: event.signer.clone(),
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
/// sorted by `created_at` descending then `event_id` descending (MIP-03).
pub fn resolve_current_publications(publications: Vec<Publication>) -> Vec<CurrentPublication> {
    let mut grouped: BTreeMap<LogicalPublicationKey, Vec<Publication>> = BTreeMap::new();
    for pub_item in publications {
        let key = LogicalPublicationKey {
            signer: pub_item.signer.clone(),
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

pub fn validate_publication_slug(slug: &str) -> Result<(), CoreError> {
    if slug.is_empty() || slug.len() > 128 {
        return Err(CoreError::InvalidEvent(
            "header.publication must be 1..=128 ASCII characters".to_string(),
        ));
    }
    let mut bytes = slug.bytes();
    let first = bytes.next().unwrap();
    if !first.is_ascii_alphanumeric() {
        return Err(CoreError::InvalidEvent(
            "header.publication must start with an ASCII alphanumeric character".to_string(),
        ));
    }
    if !bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'-')) {
        return Err(CoreError::InvalidEvent(
            "header.publication contains invalid characters".to_string(),
        ));
    }
    Ok(())
}

fn validate_topics(topics: &[String]) -> Result<(), CoreError> {
    if topics.len() > 20 {
        return Err(CoreError::InvalidEvent(
            "header.topics may contain at most 20 items".to_string(),
        ));
    }
    let mut seen = HashSet::with_capacity(topics.len());
    for t in topics {
        let len = t.chars().count();
        if len == 0 || len > 64 {
            return Err(CoreError::InvalidEvent(
                "each topic must be 1..=64 Unicode scalar values".to_string(),
            ));
        }
        if !seen.insert(t.as_str()) {
            return Err(CoreError::InvalidEvent(format!(
                "duplicate topic in header.topics: {t:?}"
            )));
        }
    }
    Ok(())
}

fn validate_ref_id(id: &str) -> Result<(), CoreError> {
    if id.is_empty() || id.len() > 64 {
        return Err(CoreError::InvalidEvent(
            "reference id must be 1..=64 ASCII characters".to_string(),
        ));
    }
    let mut bytes = id.bytes();
    let first = bytes.next().unwrap();
    if !first.is_ascii_alphanumeric() {
        return Err(CoreError::InvalidEvent(
            "reference id must start with an ASCII alphanumeric character".to_string(),
        ));
    }
    if !bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-')) {
        return Err(CoreError::InvalidEvent(
            "reference id contains invalid characters".to_string(),
        ));
    }
    Ok(())
}

fn parse_references(arr: &[JsonValue]) -> Result<Vec<PublicationReference>, CoreError> {
    if arr.len() > 200 {
        return Err(CoreError::InvalidEvent(
            "header.references may contain at most 200 entries".to_string(),
        ));
    }
    let mut seen_ids = HashSet::with_capacity(arr.len());
    let mut refs = Vec::with_capacity(arr.len());

    for item in arr {
        let obj = item.as_object().ok_or_else(|| {
            CoreError::InvalidEvent("header.references entry must be an object".to_string())
        })?;
        let id = obj
            .get("id")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| {
                CoreError::InvalidEvent("reference missing string 'id'".to_string())
            })?;
        validate_ref_id(id)?;
        if !seen_ids.insert(id.to_string()) {
            return Err(CoreError::InvalidEvent(format!(
                "duplicate reference id '{id}'"
            )));
        }

        let title = obj
            .get("title")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| {
                CoreError::InvalidEvent("reference missing string 'title'".to_string())
            })?;
        let title_len = title.chars().count();
        if title_len == 0 || title_len > 300 {
            return Err(CoreError::InvalidEvent(
                "reference title must be 1..=300 Unicode scalar values".to_string(),
            ));
        }

        let authors = match obj.get("authors") {
            None => None,
            Some(JsonValue::Array(a)) => {
                if a.len() > 50 {
                    return Err(CoreError::InvalidEvent(
                        "reference authors may contain at most 50 strings".to_string(),
                    ));
                }
                let mut out = Vec::with_capacity(a.len());
                for author in a {
                    let s = author.as_str().ok_or_else(|| {
                        CoreError::InvalidEvent("reference author must be a string".to_string())
                    })?;
                    let len = s.chars().count();
                    if len == 0 || len > 128 {
                        return Err(CoreError::InvalidEvent(
                            "reference author must be 1..=128 Unicode scalar values".to_string(),
                        ));
                    }
                    out.push(s.to_string());
                }
                Some(out)
            }
            Some(_) => {
                return Err(CoreError::InvalidEvent(
                    "reference authors must be an array".to_string(),
                ));
            }
        };

        let published = optional_bounded_string(obj, "published", 1, 64)?;
        let url = optional_bounded_string(obj, "url", 1, 2048)?;
        let note = optional_bounded_string(obj, "note", 1, 500)?;

        let mut extra = BTreeMap::new();
        for (k, v) in obj {
            if !matches!(
                k.as_str(),
                "id" | "title" | "authors" | "published" | "url" | "note"
            ) {
                extra.insert(k.clone(), v.clone());
            }
        }

        refs.push(PublicationReference {
            id: id.to_string(),
            title: title.to_string(),
            authors,
            published,
            url,
            note,
            extra,
        });
    }
    Ok(refs)
}

fn encode_references(refs: &[PublicationReference]) -> Result<Vec<JsonValue>, CoreError> {
    if refs.len() > 200 {
        return Err(CoreError::Validation(
            "references may contain at most 200 entries".to_string(),
        ));
    }
    let mut seen = HashSet::with_capacity(refs.len());
    let mut out = Vec::with_capacity(refs.len());
    for r in refs {
        validate_ref_id(&r.id)?;
        if !seen.insert(r.id.as_str()) {
            return Err(CoreError::Validation(format!(
                "duplicate reference id '{}'",
                r.id
            )));
        }
        let title_len = r.title.chars().count();
        if title_len == 0 || title_len > 300 {
            return Err(CoreError::Validation(
                "reference title must be 1..=300 Unicode scalar values".to_string(),
            ));
        }

        let mut map = r.extra.clone();
        map.insert("id".to_string(), JsonValue::String(r.id.clone()));
        map.insert("title".to_string(), JsonValue::String(r.title.clone()));

        if let Some(authors) = &r.authors {
            if authors.len() > 50 {
                return Err(CoreError::Validation(
                    "reference authors exceeds 50 items".to_string(),
                ));
            }
            let mut arr = Vec::with_capacity(authors.len());
            for a in authors {
                let len = a.chars().count();
                if len == 0 || len > 128 {
                    return Err(CoreError::Validation(
                        "reference author must be 1..=128 Unicode scalar values".to_string(),
                    ));
                }
                arr.push(JsonValue::String(a.clone()));
            }
            map.insert("authors".to_string(), JsonValue::Array(arr));
        }

        if let Some(published) = &r.published {
            let len = published.chars().count();
            if len == 0 || len > 64 {
                return Err(CoreError::Validation(
                    "reference published must be 1..=64 Unicode scalar values".to_string(),
                ));
            }
            map.insert("published".to_string(), JsonValue::String(published.clone()));
        }

        if let Some(url) = &r.url {
            let len = url.chars().count();
            if len == 0 || len > 2048 {
                return Err(CoreError::Validation(
                    "reference url must be 1..=2048 Unicode scalar values".to_string(),
                ));
            }
            map.insert("url".to_string(), JsonValue::String(url.clone()));
        }

        if let Some(note) = &r.note {
            let len = note.chars().count();
            if len == 0 || len > 500 {
                return Err(CoreError::Validation(
                    "reference note must be 1..=500 Unicode scalar values".to_string(),
                ));
            }
            map.insert("note".to_string(), JsonValue::String(note.clone()));
        }

        out.push(JsonValue::Object(map));
    }
    Ok(out)
}

fn optional_bounded_string(
    obj: &BTreeMap<String, JsonValue>,
    key: &str,
    min_chars: usize,
    max_chars: usize,
) -> Result<Option<String>, CoreError> {
    match obj.get(key) {
        None => Ok(None),
        Some(JsonValue::String(s)) => {
            let len = s.chars().count();
            if len < min_chars || len > max_chars {
                return Err(CoreError::InvalidEvent(format!(
                    "reference.{key} must be {min_chars}..={max_chars} Unicode scalar values"
                )));
            }
            Ok(Some(s.clone()))
        }
        Some(_) => Err(CoreError::InvalidEvent(format!(
            "reference.{key} must be a string"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    #[test]
    fn resolves_conflicts_and_withdrawals_deterministically() {
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let signer = hex::encode(key.verifying_key().to_bytes());

        let ev1 = PublicationDraft {
            publication: "doc-1".to_string(),
            revision: 1,
            status: PublicationStatus::Published,
            title: Some("First".to_string()),
            summary: None,
            topics: vec!["tech".to_string()],
            language: Some("en".to_string()),
            references: vec![],
            content: Some("Rev 1".to_string()),
        }
        .into_unsigned_event(signer.clone(), 100)
        .unwrap()
        .sign(&key)
        .unwrap();

        let ev2a = PublicationDraft {
            publication: "doc-1".to_string(),
            revision: 2,
            status: PublicationStatus::Published,
            title: Some("Second A".to_string()),
            summary: None,
            topics: vec![],
            language: None,
            references: vec![],
            content: Some("Rev 2A".to_string()),
        }
        .into_unsigned_event(signer.clone(), 200)
        .unwrap()
        .sign(&key)
        .unwrap();

        let ev2b = PublicationDraft {
            publication: "doc-1".to_string(),
            revision: 2,
            status: PublicationStatus::Published,
            title: Some("Second B".to_string()),
            summary: None,
            topics: vec![],
            language: None,
            references: vec![],
            content: Some("Rev 2B".to_string()),
        }
        .into_unsigned_event(signer, 190)
        .unwrap()
        .sign(&key)
        .unwrap();

        let pubs = vec![
            parse_publication(&ev1).unwrap(),
            parse_publication(&ev2a).unwrap(),
            parse_publication(&ev2b).unwrap(),
        ];
        let resolved = resolve_current_publications(pubs);
        assert_eq!(resolved.len(), 1);
        assert!(resolved[0].has_conflict);
        assert_eq!(resolved[0].revision_count, 3);
        let expected_winner = std::cmp::max(ev2a.id.clone(), ev2b.id.clone());
        assert_eq!(resolved[0].current.event_id, expected_winner);
    }
}
