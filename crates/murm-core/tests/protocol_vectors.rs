use std::collections::BTreeMap;

use murm_core::bundle::{BundleImportLimits, export_bundle_ndjson, import_bundle_ndjson};
use murm_core::delegation::{DelegationDraft, RevocationDraft};
use murm_core::discovery::{
    AnnouncedTransportType, KIND_RELAY_ANNOUNCEMENT, RelayListDraft, RelayListEntry, RelayRole,
};
use murm_core::error::CoreError;
use murm_core::event::{ENVELOPE_VERSION, Event, UnsignedEvent};
use murm_core::json::{JsonValue, MAX_SAFE_INT, parse_strict_json, to_jcs_string};
use murm_core::keys::IdentityKey;
use murm_core::pow::{leading_zero_bits, mine_event_pow, mine_submission_pow, submission_pow_hash};
use murm_core::publication::{
    PublicationDraft, PublicationReference, PublicationStatus, parse_publication,
};
use murm_core::social::{CommentDraft, ProfileDraft, ProfileLink};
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
        delegation: None,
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
        delegation: None,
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
        delegation: None,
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
        delegation: None,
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

#[test]
fn mip11_profiles_and_comments_resolution_and_withdrawal() {
    let store = LocalStore::open_in_memory().unwrap();
    let alice = IdentityKey::generate();
    let bob = IdentityKey::generate();
    let alice_pk = alice.public_key_hex();
    let bob_pk = bob.public_key_hex();

    // Alice publishes a profile (rev 1) then updates it (rev 2)
    let p1 = ProfileDraft {
        revision: 1,
        status: PublicationStatus::Published,
        name: Some("alice".to_string()),
        display_name: Some("Alice".to_string()),
        about: Some("v1 bio".to_string()),
        website: None,
        avatar: None,
        links: vec![],
        delegation: None,
    }
    .into_unsigned_event(alice_pk.clone(), 1710000000)
    .unwrap()
    .sign(&alice.signing_key())
    .unwrap();

    let p2 = ProfileDraft {
        revision: 2,
        status: PublicationStatus::Published,
        name: Some("alice".to_string()),
        display_name: Some("Alice Researcher".to_string()),
        about: Some("Updated bio".to_string()),
        website: Some("https://alice.example".to_string()),
        avatar: None,
        links: vec![ProfileLink {
            label: "Notes".to_string(),
            url: "https://notes.example".to_string(),
        }],
        delegation: None,
    }
    .into_unsigned_event(alice_pk.clone(), 1710000010)
    .unwrap()
    .sign(&alice.signing_key())
    .unwrap();

    store.put_verified_event(&p1).unwrap();
    store.put_verified_event(&p2).unwrap();

    let resolved_prof = store.get_author_profile(&alice_pk).unwrap().unwrap();
    assert_eq!(resolved_prof.revision, 2);
    assert_eq!(resolved_prof.display_name.as_deref(), Some("Alice Researcher"));
    assert_eq!(resolved_prof.links.len(), 1);

    // Bob comments on a publication root, revises, and withdraws a second comment
    let root_id = "945708370d265a3825922c890b2ac7f09fb0d5a68fa5e12e9b768ec0e3790791".to_string();
    let c1 = CommentDraft {
        comment: "c-first".to_string(),
        revision: 1,
        status: PublicationStatus::Published,
        reply_to: root_id.clone(),
        root: Some(root_id.clone()),
        language: Some("en".to_string()),
        content: Some("First comment".to_string()),
        delegation: None,
    }
    .into_unsigned_event(bob_pk.clone(), 1710000020)
    .unwrap()
    .sign(&bob.signing_key())
    .unwrap();

    let c2 = CommentDraft {
        comment: "c-deleted".to_string(),
        revision: 1,
        status: PublicationStatus::Published,
        reply_to: root_id.clone(),
        root: Some(root_id.clone()),
        language: None,
        content: Some("Mistake".to_string()),
        delegation: None,
    }
    .into_unsigned_event(bob_pk.clone(), 1710000030)
    .unwrap()
    .sign(&bob.signing_key())
    .unwrap();

    let c2_wd = CommentDraft {
        comment: "c-deleted".to_string(),
        revision: 2,
        status: PublicationStatus::Withdrawn,
        reply_to: root_id.clone(),
        root: Some(root_id.clone()),
        language: None,
        content: None,
        delegation: None,
    }
    .into_unsigned_event(bob_pk.clone(), 1710000040)
    .unwrap()
    .sign(&bob.signing_key())
    .unwrap();

    store.put_verified_event(&c1).unwrap();
    store.put_verified_event(&c2).unwrap();
    store.put_verified_event(&c2_wd).unwrap();

    // Withdrawn comment MUST NOT resurrect rev 1
    let active_comments = store.list_comments_for_root(&root_id, false).unwrap();
    assert_eq!(active_comments.len(), 1);
    assert_eq!(active_comments[0].comment, "c-first");
}

#[test]
fn mip06_relay_announcements_and_user_relay_list() {
    let store = LocalStore::open_in_memory().unwrap();
    let relay_key = IdentityKey::generate();
    let relay_pk = relay_key.public_key_hex();

    let mut header = BTreeMap::new();
    header.insert("revision".to_string(), JsonValue::Int(1));
    header.insert("status".to_string(), JsonValue::String("published".to_string()));
    header.insert("expires_at".to_string(), JsonValue::Int(4_102_444_800)); // year 2100
    let mut t = BTreeMap::new();
    t.insert("type".to_string(), JsonValue::String("https".to_string()));
    t.insert("url".to_string(), JsonValue::String("https://relay-a.example".to_string()));
    header.insert("transports".to_string(), JsonValue::Array(vec![JsonValue::Object(t)]));

    let mut content = BTreeMap::new();
    content.insert("name".to_string(), JsonValue::String("Relay A".to_string()));
    let ann_ev = UnsignedEvent {
        version: ENVELOPE_VERSION,
        signer: relay_pk,
        created_at: 1710000000,
        kind: KIND_RELAY_ANNOUNCEMENT,
        header,
        content: JsonValue::Object(content),
    }
    .sign(&relay_key.signing_key())
    .unwrap();

    store.put_verified_event(&ann_ev).unwrap();
    let discovered = store.list_relay_announcements().unwrap();
    assert_eq!(discovered.len(), 1);
    assert_eq!(discovered[0].name.as_deref(), Some("Relay A"));

    // User publishes kind: 5 relay list
    let user = IdentityKey::generate();
    let user_pk = user.public_key_hex();
    let list_ev = RelayListDraft {
        revision: 1,
        status: PublicationStatus::Published,
        relays: vec![RelayListEntry {
            url: "https://relay-a.example".to_string(),
            transport: AnnouncedTransportType::Https,
            role: RelayRole::Both,
        }],
        delegation: None,
    }
    .into_unsigned_event(user_pk.clone(), 1710000100)
    .unwrap()
    .sign(&user.signing_key())
    .unwrap();

    store.put_verified_event(&list_ev).unwrap();
    let loaded = store.get_user_relay_list(&user_pk).unwrap().unwrap();
    assert_eq!(loaded.relays.len(), 1);
    assert_eq!(loaded.relays[0].url, "https://relay-a.example");
}

#[test]
fn mip10_revocation_safe_precedence_defeats_max_safe_int_forgery() {
    let store = LocalStore::open_in_memory().unwrap();
    let master = IdentityKey::generate();
    let compromised = IdentityKey::generate();
    let master_pk = master.public_key_hex();
    let comp_pk = compromised.public_key_hex();

    // 1. Master grants delegation to compromised device
    let grant_ev = DelegationDraft {
        delegate: comp_pk.clone(),
        allowed_kinds: vec![0, 1, 2, 5],
        can_withdraw: true,
        not_before: None,
        not_after: None,
    }
    .into_unsigned_event(master_pk.clone(), 1710000000)
    .unwrap()
    .sign(&master.signing_key())
    .unwrap();

    // 2. Master publishes rev 1
    let master_r1 = PublicationDraft {
        publication: "important-doc".to_string(),
        revision: 1,
        status: PublicationStatus::Published,
        title: Some("Original".to_string()),
        summary: None,
        topics: vec![],
        language: None,
        references: vec![],
        content: Some("Legit body".to_string()),
        delegation: None,
    }
    .into_unsigned_event(master_pk.clone(), 1710000010)
    .unwrap()
    .sign(&master.signing_key())
    .unwrap();

    // 3. Compromised device tries to permanently lock the slug with MAX_SAFE_INT revision!
    let evil_max_rev = PublicationDraft {
        publication: "important-doc".to_string(),
        revision: MAX_SAFE_INT,
        status: PublicationStatus::Withdrawn,
        title: None,
        summary: None,
        topics: vec![],
        language: None,
        references: vec![],
        content: None,
        delegation: Some(grant_ev.id.clone()),
    }
    .into_unsigned_event(comp_pk.clone(), 1710000020)
    .unwrap()
    .sign(&compromised.signing_key())
    .unwrap();

    store.put_verified_event(&grant_ev).unwrap();
    store.put_verified_event(&master_r1).unwrap();
    store.put_verified_event(&evil_max_rev).unwrap();

    // Before revocation arrives, compromised device's withdrawal hides the doc
    assert!(
        store
            .list_current_publications(false, None, None, None)
            .unwrap()
            .is_empty()
    );

    // 4. Master publishes kind: 7 revocation for the compromised device
    let rev_ev = RevocationDraft {
        revoked_delegation: Some(grant_ev.id.clone()),
        revoked_delegate: Some(comp_pk),
    }
    .into_unsigned_event(master_pk.clone(), 1710000030)
    .unwrap()
    .sign(&master.signing_key())
    .unwrap();
    store.put_verified_event(&rev_ev).unwrap();

    // Immediately after revocation, master's rev 1 takes precedence over MAX_SAFE_INT
    // and next_revision_for recovers cleanly to 2!
    let recovered = store
        .list_current_publications(false, None, None, None)
        .unwrap();
    assert_eq!(recovered.len(), 1);
    assert_eq!(recovered[0].current.revision, 1);
    assert_eq!(recovered[0].current.logical_author, master_pk);
    assert_eq!(
        store.next_revision_for(&master_pk, "important-doc").unwrap(),
        2
    );
}
