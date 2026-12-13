use std::collections::BTreeMap;

use murm_core::bundle::{BundleImportLimits, export_bundle_ndjson, import_bundle_ndjson};
use murm_core::error::CoreError;
use murm_core::event::{Event, UnsignedEvent};
use murm_core::json::{JsonValue, parse_strict_json, to_jcs_string};
use murm_core::keys::IdentityKey;
use murm_core::pow::{leading_zero_bits, mine_event_pow, mine_submission_pow, submission_pow_hash};
use murm_core::publication::{
    PublicationDraft, PublicationReference, PublicationStatus, parse_publication,
};
use murm_core::store::{ClientSettings, LocalStore};
use murm_core::transport::RelayClient;

#[test]
fn mip01_mip02_strict_rejection_vectors() {
    // Nested duplicate key inside header must be rejected
    let dup = br#"{"version":1,"id":"0000000000000000000000000000000000000000000000000000000000000000","signer":"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a","created_at":1710000000,"kind":1,"header":{"a":1,"a":2},"content":"x","signature":"00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"}"#;
    assert!(matches!(
        Event::from_strict_json_bytes(dup),
        Err(CoreError::InvalidJson(_))
    ));

    // Float in nested content must be rejected
    let flt = br#"{"version":1,"id":"0000000000000000000000000000000000000000000000000000000000000000","signer":"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a","created_at":1710000000,"kind":1,"header":{},"content":{"price":12.5},"signature":"00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"}"#;
    assert!(matches!(
        Event::from_strict_json_bytes(flt),
        Err(CoreError::InvalidJson(_))
    ));

    // Unsupported version must return UnsupportedVersion explicitly
    let bad_ver = br#"{"version":2,"id":"0000000000000000000000000000000000000000000000000000000000000000","signer":"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a","created_at":1710000000,"kind":1,"header":{},"content":"hi","signature":"00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"}"#;
    assert!(matches!(
        Event::from_strict_json_bytes(bad_ver),
        Err(CoreError::UnsupportedVersion(2))
    ));

    // Tampered content after signing triggers InvalidId
    let key = IdentityKey::generate();
    let signer = key.public_key_hex();
    let ev = PublicationDraft {
        publication: "tamper-check".to_string(),
        revision: 1,
        status: PublicationStatus::Published,
        title: Some("Original".to_string()),
        summary: None,
        topics: vec![],
        language: None,
        references: vec![],
        content: Some("Original body".to_string()),
    }
    .into_unsigned_event(signer, 1710000000)
    .unwrap()
    .sign(&key.signing_key())
    .unwrap();

    let mut tampered = ev.clone();
    tampered.content = JsonValue::String("Modified body".to_string());
    assert!(matches!(tampered.verify(), Err(CoreError::InvalidId { .. })));

    // Recomputed ID with old signature triggers InvalidSignature
    tampered.id = hex::encode(tampered.unsigned().compute_raw_id());
    assert!(matches!(
        tampered.verify(),
        Err(CoreError::InvalidSignature(_))
    ));

    // JCS preserves non-normalized Unicode without normalizing NFC/NFD
    let nfd = "e\u{0301}";
    let parsed = parse_strict_json(format!("\"{nfd}\"").as_bytes(), 32).unwrap();
    assert_eq!(to_jcs_string(&parsed), format!("\"{nfd}\""));
}

#[test]
fn mip04_withdrawal_does_not_resurrect_older_published_revision() {
    let store = LocalStore::open_in_memory().unwrap();
    let key = IdentityKey::generate();
    let signer = key.public_key_hex();

    let r1 = PublicationDraft {
        publication: "censored-report".to_string(),
        revision: 1,
        status: PublicationStatus::Published,
        title: Some("Initial Report".to_string()),
        summary: Some("Summary".to_string()),
        topics: vec!["investigation".to_string()],
        language: Some("en".to_string()),
        references: vec![PublicationReference {
            id: "rfc9505".to_string(),
            title: "Censorship Survey".to_string(),
            authors: Some(vec!["IETF".to_string()]),
            published: Some("2024".to_string()),
            url: Some("https://www.rfc-editor.org/rfc/rfc9505.html".to_string()),
            note: Some("RFC 9505".to_string()),
            extra: BTreeMap::new(),
        }],
        content: Some("See [@rfc9505].".to_string()),
    }
    .into_unsigned_event(signer.clone(), 1710000000)
    .unwrap()
    .sign(&key.signing_key())
    .unwrap();

    let r2_withdrawn = PublicationDraft {
        publication: "censored-report".to_string(),
        revision: 2,
        status: PublicationStatus::Withdrawn,
        title: None,
        summary: None,
        topics: vec![],
        language: None,
        references: vec![],
        content: None,
    }
    .into_unsigned_event(signer.clone(), 1710000100)
    .unwrap()
    .sign(&key.signing_key())
    .unwrap();

    store.put_verified_event(&r1).unwrap();
    store.put_verified_event(&r2_withdrawn).unwrap();

    // Filtering out withdrawn must return 0 publications — MUST NOT resurrect r1!
    let active_only = store
        .list_current_publications(false, None, None, None)
        .unwrap();
    assert!(active_only.is_empty());

    // Including withdrawn returns r2 as current, with 2 revisions in history.
    let with_withdrawn = store
        .list_current_publications(true, None, None, None)
        .unwrap();
    assert_eq!(with_withdrawn.len(), 1);
    assert_eq!(with_withdrawn[0].current.revision, 2);
    assert_eq!(with_withdrawn[0].current.status, PublicationStatus::Withdrawn);
    assert_eq!(with_withdrawn[0].revision_count, 2);

    // Restoring at r3 brings it back into active view.
    let r3_restored = PublicationDraft {
        publication: "censored-report".to_string(),
        revision: 3,
        status: PublicationStatus::Published,
        title: Some("Restored Report".to_string()),
        summary: None,
        topics: vec!["investigation".to_string()],
        language: Some("en".to_string()),
        references: vec![],
        content: Some("Restored body.".to_string()),
    }
    .into_unsigned_event(signer, 1710000200)
    .unwrap()
    .sign(&key.signing_key())
    .unwrap();

    store.put_verified_event(&r3_restored).unwrap();
    let restored = store
        .list_current_publications(false, Some("investigation"), None, None)
        .unwrap();
    assert_eq!(restored.len(), 1);
    assert_eq!(restored[0].current.revision, 3);
    assert_eq!(
        parse_publication(&r3_restored).unwrap().title.as_deref(),
        Some("Restored Report")
    );
}

#[test]
fn mip02_pow_and_mip06_bundle_and_mip09_fail_closed() {
    let key = IdentityKey::generate();
    let signer = key.public_key_hex();

    let mut header = BTreeMap::new();
    header.insert(
        "publication".to_string(),
        JsonValue::String("offline-dispatch".to_string()),
    );
    header.insert("revision".to_string(), JsonValue::Int(1));
    header.insert(
        "status".to_string(),
        JsonValue::String("published".to_string()),
    );

    let unsigned = UnsignedEvent {
        version: 1,
        signer,
        created_at: 1710000500,
        kind: 1,
        header,
        content: JsonValue::String("Blackout dispatch".to_string()),
    };

    let mined = mine_event_pow(&unsigned, 8, Some(2)).unwrap();
    let signed = mined.sign(&key.signing_key()).unwrap();
    let raw_id = signed.raw_id().unwrap();
    assert!(leading_zero_bits(&raw_id) >= 8);
    assert_eq!(signed.event_pow().unwrap().unwrap().target_bits, 8);

    // Submission-bound PoW works for third-party carrier without signer private key
    let challenge = "stateless-hmac-challenge-01";
    let (nonce, header_val) = mine_submission_pow(challenge, raw_id, 10, Some(2)).unwrap();
    assert!(header_val.starts_with("stateless-hmac-challenge-01:"));
    let sub_hash = submission_pow_hash(challenge, &raw_id, &nonce);
    assert!(leading_zero_bits(&sub_hash) >= 10);

    // Bundle round-trip into a fresh LocalStore
    let mut bundle_bytes = Vec::new();
    export_bundle_ndjson(&[signed.clone()], &mut bundle_bytes).unwrap();
    let report = import_bundle_ndjson(&bundle_bytes[..], BundleImportLimits::default()).unwrap();
    assert_eq!(report.valid_events.len(), 1);
    assert!(report.errors.is_empty());

    let store2 = LocalStore::open_in_memory().unwrap();
    assert!(store2.put_verified_event(&report.valid_events[0]).unwrap());

    // MIP-09 fail-closed Tor check
    let mut settings = ClientSettings::default();
    settings.tor_fail_closed = true;
    settings.socks5_proxy = "http://not-socks:8080".to_string();
    assert!(matches!(
        RelayClient::new("https://relay.example", &settings),
        Err(CoreError::FailClosed(_))
    ));
}
