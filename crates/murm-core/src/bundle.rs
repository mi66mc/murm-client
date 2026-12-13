use std::collections::HashSet;
use std::io::{BufRead, BufReader, Read, Write};

use serde::{Deserialize, Serialize};

use crate::error::CoreError;
use crate::event::Event;
use crate::publication::{KIND_PUBLICATION, parse_publication};

/// Default safety bounds for streaming `.murm` offline NDJSON bundles (MIP-06).
pub const DEFAULT_MAX_LINE_BYTES: usize = 1_048_576; // 1 MiB per event line
pub const DEFAULT_MAX_BUNDLE_BYTES: usize = 64 * 1_048_576; // 64 MiB total
pub const DEFAULT_MAX_BUNDLE_LINES: usize = 50_000;

/// Options controlling streaming `.murm` bundle import limits.
#[derive(Debug, Clone, Copy)]
pub struct BundleImportLimits {
    pub max_line_bytes: usize,
    pub max_total_bytes: usize,
    pub max_lines: usize,
}

impl Default for BundleImportLimits {
    fn default() -> Self {
        Self {
            max_line_bytes: DEFAULT_MAX_LINE_BYTES,
            max_total_bytes: DEFAULT_MAX_BUNDLE_BYTES,
            max_lines: DEFAULT_MAX_BUNDLE_LINES,
        }
    }
}

/// Per-line error recorded during `.murm` import without discarding valid events.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleLineError {
    pub line_number: usize,
    pub reason: String,
}

/// Result of importing a `.murm` bundle (MIP-06).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleImportReport {
    pub total_lines: usize,
    pub valid_events: Vec<Event>,
    pub duplicate_count: usize,
    pub errors: Vec<BundleLineError>,
}

/// Exports verified events into canonical LF-delimited UTF-8 `.murm` NDJSON (no BOM).
pub fn export_bundle_ndjson<W: Write>(events: &[Event], writer: &mut W) -> Result<usize, CoreError> {
    let mut written = 0usize;
    let mut seen = HashSet::with_capacity(events.len());
    for ev in events {
        if !seen.insert(ev.id.as_str()) {
            continue;
        }
        let line = ev.to_canonical_json();
        writer.write_all(line.as_bytes())?;
        writer.write_all(b"\n")?;
        written += 1;
    }
    writer.flush()?;
    Ok(written)
}

/// Streams a `.murm` bundle line-by-line with strict byte and line bounds (MIP-06).
/// Accepts both LF and CRLF line endings; verifies each event independently and deduplicates by ID.
pub fn import_bundle_ndjson<R: Read>(
    reader: R,
    limits: BundleImportLimits,
) -> Result<BundleImportReport, CoreError> {
    let mut buf_reader = BufReader::new(reader);
    let mut seen_ids = HashSet::new();
    let mut valid_events = Vec::new();
    let mut errors = Vec::new();
    let mut duplicate_count = 0usize;
    let mut total_bytes = 0usize;
    let mut line_number = 0usize;
    let mut line_buf = Vec::new();

    loop {
        line_buf.clear();
        let bytes_read = read_bounded_line(&mut buf_reader, &mut line_buf, limits.max_line_bytes)?;
        if bytes_read == 0 {
            break;
        }
        line_number += 1;
        total_bytes = total_bytes.saturating_add(bytes_read);

        if line_number > limits.max_lines {
            return Err(CoreError::Bundle(format!(
                "bundle exceeds maximum line count ({})",
                limits.max_lines
            )));
        }
        if total_bytes > limits.max_total_bytes {
            return Err(CoreError::Bundle(format!(
                "bundle exceeds maximum total size ({} bytes)",
                limits.max_total_bytes
            )));
        }

        // Strip trailing LF / CRLF.
        if line_buf.ends_with(b"\n") {
            line_buf.pop();
            if line_buf.ends_with(b"\r") {
                line_buf.pop();
            }
        }

        // Reject UTF-8 BOM on line 1 explicitly or empty lines cleanly.
        if line_number == 1 && line_buf.starts_with(&[0xEF, 0xBB, 0xBF]) {
            errors.push(BundleLineError {
                line_number,
                reason: "UTF-8 BOM is not permitted in .murm bundles".to_string(),
            });
            continue;
        }

        if line_buf.iter().all(|b| b.is_ascii_whitespace()) {
            continue;
        }

        if line_buf.len() > limits.max_line_bytes {
            errors.push(BundleLineError {
                line_number,
                reason: format!("line exceeds maximum byte limit ({})", limits.max_line_bytes),
            });
            continue;
        }

        match Event::from_strict_json_bytes(&line_buf) {
            Ok(ev) => {
                if ev.kind == KIND_PUBLICATION {
                    if let Err(err) = parse_publication(&ev) {
                        errors.push(BundleLineError {
                            line_number,
                            reason: format!("invalid kind 1 publication: {err}"),
                        });
                        continue;
                    }
                }
                if !seen_ids.insert(ev.id.clone()) {
                    duplicate_count += 1;
                } else {
                    valid_events.push(ev);
                }
            }
            Err(err) => {
                errors.push(BundleLineError {
                    line_number,
                    reason: err.to_string(),
                });
            }
        }
    }

    Ok(BundleImportReport {
        total_lines: line_number,
        valid_events,
        duplicate_count,
        errors,
    })
}

/// Reads at most `max_line_bytes + 2` bytes up to `\n`, draining any oversized line safely
/// without unbounded allocation.
fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    out: &mut Vec<u8>,
    max_line_bytes: usize,
) -> Result<usize, CoreError> {
    let cap = max_line_bytes.saturating_add(2);
    let mut total = 0usize;
    let mut exceeded = false;

    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            return Ok(total);
        }
        let newline_pos = available.iter().position(|&b| b == b'\n');
        let consume = match newline_pos {
            Some(pos) => pos + 1,
            None => available.len(),
        };

        if !exceeded {
            if out.len() + consume <= cap {
                out.extend_from_slice(&available[..consume]);
            } else {
                exceeded = true;
                out.resize(max_line_bytes + 1, b' ');
            }
        }

        total = total.saturating_add(consume);
        reader.consume(consume);

        if newline_pos.is_some() {
            return Ok(total);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::IdentityKey;
    use crate::publication::{PublicationDraft, PublicationStatus};

    #[test]
    fn exports_and_imports_bundle_with_dedup_and_corrupt_line_isolation() {
        let key = IdentityKey::generate();
        let signer = key.public_key_hex();
        let ev = PublicationDraft {
            publication: "bundle-test".to_string(),
            revision: 1,
            status: PublicationStatus::Published,
            title: Some("Offline Note".to_string()),
            summary: None,
            topics: vec!["offline".to_string()],
            language: Some("en".to_string()),
            references: vec![],
            content: Some("Carried over USB.".to_string()),
        }
        .into_unsigned_event(signer, 1710000100)
        .unwrap()
        .sign(&key.signing_key())
        .unwrap();

        let mut raw = Vec::new();
        let count = export_bundle_ndjson(&[ev.clone()], &mut raw).unwrap();
        assert_eq!(count, 1);

        // Append a corrupt line and a duplicate line (with CRLF).
        raw.extend_from_slice(b"{not valid json}\r\n");
        raw.extend_from_slice(ev.to_canonical_json().as_bytes());
        raw.extend_from_slice(b"\r\n");

        let report = import_bundle_ndjson(&raw[..], BundleImportLimits::default()).unwrap();
        assert_eq!(report.valid_events.len(), 1);
        assert_eq!(report.valid_events[0].id, ev.id);
        assert_eq!(report.duplicate_count, 1);
        assert_eq!(report.errors.len(), 1);
        assert_eq!(report.errors[0].line_number, 2);
    }
}
