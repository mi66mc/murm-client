mod helpers;
mod types;

use std::time::Duration;

use reqwest::header::{CONTENT_TYPE, IF_NONE_MATCH};
use reqwest::{Client, Proxy, StatusCode, redirect};

use crate::discovery::{KIND_RELAY_ANNOUNCEMENT, parse_relay_announcement};
use crate::error::CoreError;
use crate::event::{Event, is_lower_hex, validate_known_kind};
use crate::json::{DEFAULT_MAX_JSON_DEPTH, JsonValue, parse_strict_json};
use crate::pow::mine_submission_pow;
use crate::publication::PublicationStatus;
use crate::store::{ClientSettings, unix_now};

pub use helpers::{compute_filter_hash, normalize_socks5h_proxy, redact_url_for_display};
use helpers::{extract_int_array, extract_str_array, parse_error_response, read_bounded_body};
pub use types::{
    EventQuery, FetchEventOutcome, Filter, HeaderCondition, PublishOutcome, QueryResponse,
    RelayInfo, SyncRequest, SyncResponse,
};

/// Privacy-hardened MIP-03 HTTP client supporting HTTPS, `stealth-https`, and fail-closed Tor SOCKS5 (`.onion`).
pub struct RelayClient {
    http: Client,
    base_url: String,
    safe_label: String,
}

impl RelayClient {
    /// Builds a fail-closed `RelayClient` for `base_url` obeying `settings` (MIP-09).
    pub fn new(base_url: &str, settings: &ClientSettings) -> Result<Self, CoreError> {
        let normalized = base_url.trim().trim_end_matches('/').to_string();
        let parsed = url::Url::parse(&normalized)
            .map_err(|e| CoreError::Validation(format!("invalid relay URL: {e}")))?;

        let host = parsed
            .host_str()
            .ok_or_else(|| CoreError::Validation("relay URL missing host".to_string()))?;
        let is_onion = host.ends_with(".onion");
        let safe_label = redact_url_for_display(&parsed);
        let must_use_socks = is_onion || settings.tor_fail_closed;

        let mut builder = Client::builder()
            .redirect(redirect::Policy::none())
            .connect_timeout(Duration::from_secs(if must_use_socks { 30 } else { 15 }))
            .timeout(Duration::from_secs(if must_use_socks { 60 } else { 30 }))
            .user_agent("murm-client/0.1");

        if must_use_socks {
            let proxy_url = normalize_socks5h_proxy(&settings.socks5_proxy)?;
            let proxy = Proxy::all(&proxy_url).map_err(|e| {
                CoreError::FailClosed(format!(
                    "invalid SOCKS5 proxy configuration (refusing direct fallback): {e}"
                ))
            })?;
            builder = builder.proxy(proxy);
        } else {
            builder = builder.no_proxy();
        }

        let http = builder
            .build()
            .map_err(|e| CoreError::Transport(format!("failed to build HTTP client: {e}")))?;

        Ok(Self {
            http,
            base_url: normalized,
            safe_label,
        })
    }

    fn endpoint(&self, suffix: &str) -> String {
        format!("{}{}", self.base_url, suffix)
    }

    /// `GET /info`
    pub async fn get_info(&self) -> Result<RelayInfo, CoreError> {
        let resp = self
            .http
            .get(self.endpoint("/info"))
            .send()
            .await
            .map_err(|e| self.wrap_net_err("GET /info", e))?;

        let status = resp.status();
        let body = read_bounded_body(resp).await?;
        if !status.is_success() {
            return Err(parse_error_response(status, &body, &self.safe_label));
        }

        let strict = parse_strict_json(&body, DEFAULT_MAX_JSON_DEPTH)?;
        let obj = strict
            .as_object()
            .ok_or_else(|| CoreError::Transport("GET /info returned non-object JSON".to_string()))?;

        let protocol = obj
            .get("protocol")
            .and_then(JsonValue::as_str)
            .unwrap_or_default()
            .to_string();
        if protocol != "murm" {
            return Err(CoreError::Transport(format!(
                "endpoint {} is not a Murm relay (protocol={protocol:?})",
                self.safe_label
            )));
        }

        let relay_pubkey = obj
            .get("relay_pubkey")
            .and_then(JsonValue::as_str)
            .filter(|pk| is_lower_hex(pk, 64))
            .map(ToString::to_string);

        let features = obj.get("features").and_then(JsonValue::as_object);
        let supports_relay_announcements = features
            .and_then(|f| f.get("relay_announcements"))
            .and_then(JsonValue::as_bool)
            .unwrap_or(false);
        let supports_delegation = features
            .and_then(|f| f.get("delegation"))
            .and_then(JsonValue::as_bool)
            .unwrap_or(false);

        Ok(RelayInfo {
            protocol,
            versions: extract_int_array(obj.get("versions")),
            relay_pubkey,
            profiles: extract_str_array(obj.get("profiles")),
            accepted_kinds: extract_int_array(obj.get("accepted_kinds")),
            validated_kinds: extract_int_array(obj.get("validated_kinds")),
            accept_unknown_kinds: obj
                .get("accept_unknown_kinds")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false),
            supports_relay_announcements,
            supports_delegation,
            raw_json: String::from_utf8_lossy(&body).to_string(),
        })
    }

    /// `GET /relays` — fetches and cryptographically verifies public `kind: 4` relay announcements (MIP-06).
    /// Rejects malformed, withdrawn, or expired announcements without failing the whole list on a single bad entry.
    pub async fn get_relays(&self) -> Result<Vec<Event>, CoreError> {
        let resp = self
            .http
            .get(self.endpoint("/relays"))
            .send()
            .await
            .map_err(|e| self.wrap_net_err("GET /relays", e))?;

        let status = resp.status();
        let body = read_bounded_body(resp).await?;
        if !status.is_success() {
            return Err(parse_error_response(status, &body, &self.safe_label));
        }

        let strict = parse_strict_json(&body, DEFAULT_MAX_JSON_DEPTH)?;
        let obj = strict.as_object().ok_or_else(|| {
            CoreError::Transport("GET /relays returned non-object JSON".to_string())
        })?;
        let relays_arr = obj
            .get("relays")
            .and_then(JsonValue::as_array)
            .ok_or_else(|| {
                CoreError::Transport("GET /relays response missing 'relays' array".to_string())
            })?;

        let now = unix_now();
        let mut verified = Vec::with_capacity(relays_arr.len());
        for ev_val in relays_arr {
            let Ok(ev) = Event::from_json_value(ev_val) else {
                continue;
            };
            if ev.kind != KIND_RELAY_ANNOUNCEMENT {
                continue;
            }
            let Ok(parsed) = parse_relay_announcement(&ev) else {
                continue;
            };
            if parsed.status != PublicationStatus::Published || parsed.expires_at <= now {
                continue;
            }
            verified.push(ev);
        }
        Ok(verified)
    }

    /// `POST /events` with an optional `Murm-Pow: <challenge>:<nonce>` header.
    pub async fn publish_event(
        &self,
        event: &Event,
        murm_pow_header: Option<&str>,
    ) -> Result<PublishOutcome, CoreError> {
        let payload = event.to_canonical_json();
        let mut req = self
            .http
            .post(self.endpoint("/events"))
            .header(CONTENT_TYPE, "application/json")
            .body(payload);

        if let Some(pow_hdr) = murm_pow_header {
            req = req.header("Murm-Pow", pow_hdr);
        }

        let resp = req
            .send()
            .await
            .map_err(|e| self.wrap_net_err("POST /events", e))?;
        let status = resp.status();
        let body = read_bounded_body(resp).await?;

        if status == StatusCode::CREATED || status == StatusCode::OK {
            let strict = parse_strict_json(&body, DEFAULT_MAX_JSON_DEPTH)?;
            let obj = strict.as_object().ok_or_else(|| {
                CoreError::Transport("POST /events returned non-object JSON".to_string())
            })?;
            let id = obj
                .get("id")
                .and_then(JsonValue::as_str)
                .unwrap_or(&event.id)
                .to_string();
            let ack_status = obj
                .get("status")
                .and_then(JsonValue::as_str)
                .unwrap_or(if status == StatusCode::CREATED {
                    "stored"
                } else {
                    "already_stored"
                })
                .to_string();
            let retain_until = obj.get("retain_until").and_then(JsonValue::as_i64);
            return Ok(PublishOutcome {
                id,
                status: ack_status,
                retain_until,
                pow_solved_bits: None,
            });
        }

        Err(parse_error_response(status, &body, &self.safe_label))
    }

    /// Submits `event` via `POST /events`, automatically solving `422 pow_required` via `Murm-Pow`
    /// on background threads when within `max_pow_bits`.
    pub async fn publish_event_with_auto_pow(
        &self,
        event: &Event,
        max_pow_bits: u32,
    ) -> Result<PublishOutcome, CoreError> {
        match self.publish_event(event, None).await {
            Ok(outcome) => Ok(outcome),
            Err(CoreError::PowRequired {
                required_bits,
                challenge: Some(challenge),
                challenge_expires_at,
            }) => {
                if required_bits > max_pow_bits {
                    return Err(CoreError::PowRequired {
                        required_bits,
                        challenge: Some(challenge),
                        challenge_expires_at,
                    });
                }
                let raw_id = event.raw_id()?;
                let challenge_clone = challenge.clone();
                let (_, header_val) = tokio::task::spawn_blocking(move || {
                    mine_submission_pow(&challenge_clone, raw_id, required_bits, None)
                })
                .await
                .map_err(|e| CoreError::Transport(format!("PoW worker task panicked: {e}")))??;

                let mut outcome = self.publish_event(event, Some(&header_val)).await?;
                outcome.pow_solved_bits = Some(required_bits);
                Ok(outcome)
            }
            Err(err) => Err(err),
        }
    }

    /// `GET /events/{id}` with optional `If-None-Match` (`304 Not Modified`) and strict verification.
    pub async fn get_event(
        &self,
        id: &str,
        if_none_match: Option<&str>,
    ) -> Result<FetchEventOutcome, CoreError> {
        let mut req = self.http.get(self.endpoint(&format!("/events/{id}")));
        if let Some(etag) = if_none_match {
            req = req.header(IF_NONE_MATCH, etag);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| self.wrap_net_err("GET /events/{id}", e))?;

        let status = resp.status();
        if status == StatusCode::NOT_MODIFIED {
            return Ok(FetchEventOutcome::NotModified);
        }
        let etag = resp
            .headers()
            .get(reqwest::header::ETAG)
            .and_then(|v| v.to_str().ok())
            .map(ToString::to_string);
        let body = read_bounded_body(resp).await?;
        if !status.is_success() {
            return Err(parse_error_response(status, &body, &self.safe_label));
        }

        let event = Event::from_strict_json_bytes(&body)?;
        if event.id != id {
            return Err(CoreError::InvalidId {
                expected: id.to_string(),
                actual: event.id,
            });
        }
        Ok(FetchEventOutcome::Found { event, etag })
    }

    /// `POST /events/query` — strictly verifies every returned event before returning.
    pub async fn query_events(&self, query: &EventQuery) -> Result<QueryResponse, CoreError> {
        let body_bytes = serde_json::to_vec(query)
            .map_err(|e| CoreError::Validation(format!("serialize query failed: {e}")))?;

        let resp = self
            .http
            .post(self.endpoint("/events/query"))
            .header(CONTENT_TYPE, "application/json")
            .body(body_bytes)
            .send()
            .await
            .map_err(|e| self.wrap_net_err("POST /events/query", e))?;

        let status = resp.status();
        let body = read_bounded_body(resp).await?;
        if !status.is_success() {
            return Err(parse_error_response(status, &body, &self.safe_label));
        }

        let strict = parse_strict_json(&body, DEFAULT_MAX_JSON_DEPTH)?;
        let obj = strict.as_object().ok_or_else(|| {
            CoreError::Transport("query response is not a JSON object".to_string())
        })?;
        let verified = verify_event_array(obj, "query")?;

        let next_cursor = match obj.get("next_cursor") {
            None | Some(JsonValue::Null) => None,
            Some(JsonValue::String(s)) => Some(s.clone()),
            Some(_) => {
                return Err(CoreError::Transport(
                    "invalid next_cursor type in query response".to_string(),
                ));
            }
        };

        Ok(QueryResponse {
            events: verified,
            next_cursor,
        })
    }

    /// `POST /events/sync` — strictly verifies the ENTIRE batch before returning (MIP-03).
    pub async fn sync_events(&self, req_body: &SyncRequest) -> Result<SyncResponse, CoreError> {
        let body_bytes = serde_json::to_vec(req_body)
            .map_err(|e| CoreError::Validation(format!("serialize sync request failed: {e}")))?;

        let resp = self
            .http
            .post(self.endpoint("/events/sync"))
            .header(CONTENT_TYPE, "application/json")
            .body(body_bytes)
            .send()
            .await
            .map_err(|e| self.wrap_net_err("POST /events/sync", e))?;

        let status = resp.status();
        let body = read_bounded_body(resp).await?;
        if !status.is_success() {
            return Err(parse_error_response(status, &body, &self.safe_label));
        }

        let strict = parse_strict_json(&body, DEFAULT_MAX_JSON_DEPTH)?;
        let obj = strict.as_object().ok_or_else(|| {
            CoreError::Transport("sync response is not a JSON object".to_string())
        })?;
        let verified = verify_event_array(obj, "sync")?;

        let cursor = obj
            .get("cursor")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| CoreError::Transport("sync response missing cursor string".to_string()))?
            .to_string();
        let has_more = obj
            .get("has_more")
            .and_then(JsonValue::as_bool)
            .ok_or_else(|| {
                CoreError::Transport("sync response missing has_more boolean".to_string())
            })?;

        Ok(SyncResponse {
            events: verified,
            cursor,
            has_more,
        })
    }

    fn wrap_net_err(&self, op: &str, err: reqwest::Error) -> CoreError {
        CoreError::Transport(format!(
            "{op} to {} failed: {}",
            self.safe_label,
            err.without_url()
        ))
    }
}

fn verify_event_array(
    obj: &std::collections::BTreeMap<String, JsonValue>,
    context: &str,
) -> Result<Vec<Event>, CoreError> {
    let events_val = obj
        .get("events")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| CoreError::Transport(format!("{context} response missing events array")))?;

    let mut verified = Vec::with_capacity(events_val.len());
    for ev_val in events_val {
        let ev = Event::from_json_value(ev_val)?;
        validate_known_kind(&ev)?;
        verified.push(ev);
    }
    Ok(verified)
}
