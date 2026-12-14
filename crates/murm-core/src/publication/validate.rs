use std::collections::{BTreeMap, HashSet};

use crate::error::CoreError;
use crate::json::JsonValue;

use super::PublicationReference;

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

pub(super) fn validate_topics(topics: &[String]) -> Result<(), CoreError> {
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

pub(super) fn parse_references(arr: &[JsonValue]) -> Result<Vec<PublicationReference>, CoreError> {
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
            .ok_or_else(|| CoreError::InvalidEvent("reference missing string 'id'".to_string()))?;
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

pub(super) fn encode_references(
    refs: &[PublicationReference],
) -> Result<Vec<JsonValue>, CoreError> {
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
    use ed25519_dalek::SigningKey;

    use crate::publication::{
        PublicationDraft, PublicationStatus, parse_publication, resolve_current_publications,
    };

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
            delegation: None,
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
            delegation: None,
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
            delegation: None,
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
