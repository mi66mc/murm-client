use std::time::Duration;

use reqwest::header::{CONTENT_TYPE, IF_NONE_MATCH};
use reqwest::{Client, Proxy, StatusCode, redirect};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{CoreError, ProblemDetails};
use crate::event::Event;
use crate::json::{DEFAULT_MAX_JSON_DEPTH, JsonValue, parse_strict_json, to_jcs_string};
use crate::pow::mine_submission_pow;
use crate::publication::{KIND_PUBLICATION, parse_publication};
use crate::store::ClientSettings;

/// Default maximum response size decoded by the client (16 MiB safety cap).
const MAX_RESPONSE_BYTES: usize = 16 * 1_048_576;

/// MIP-03 header condition inside a filter.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeaderCondition {
    pub path: String,
    pub op: String,
    pub value: JsonValue,
}

/// MIP-03 query/sync filter object.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Filter {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kinds: Option<Vec<i64>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signers: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header: Option<Vec<HeaderCondition>>,
}

/// MIP-03 `POST /events/query` request body.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EventQuery {
    pub filters: Vec<Filter>,
    pub limit: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub view: Option<String>,
}

/// MIP-03 `POST /events/sync` request body.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncRequest {
    pub filters: Vec<Filter>,
    pub cursor: Option<String>,
    pub limit: i64,
}

/// Verified `POST /events/query` response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueryResponse {
    pub events: Vec<Event>,
    pub next_cursor: Option<String>,
}

/// Verified `POST /events/sync` response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncResponse {
    pub events: Vec<Event>,
    pub cursor: String,
    pub has_more: bool,
}

/// Result of `POST /events`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublishOutcome {
    pub id: String,
    pub status: String,
    pub retain_until: Option<i64>,
    pub pow_solved_bits: Option<u32>,
}

/// Result of `GET /events/{id}`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum FetchEventOutcome {
    NotModified,
    Found { event: Event, etag: Option<String> },
}

/// Parsed subset of `GET /info` (preserving full JSON for inspection).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelayInfo {
    pub protocol: String,
    pub versions: Vec<i64>,
    #[serde(default)]
    pub profiles: Vec<String>,
    #[serde(default)]
    pub accepted_kinds: Vec<i64>,
    #[serde(default)]
    pub validated_kinds: Vec<i64>,
    #[serde(default)]
    pub accept_unknown_kinds: bool,
    pub raw_json: String,
}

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
            // MIP-09: never follow HTTP 3xx redirects (prevents redirect leaks to clearnet).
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
            // Never silently inherit random system proxies when explicit mode is direct.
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

        let versions = extract_int_array(obj.get("versions"));
        let profiles = extract_str_array(obj.get("profiles"));
        let accepted_kinds = extract_int_array(obj.get("accepted_kinds"));
        let validated_kinds = extract_int_array(obj.get("validated_kinds"));
        let accept_unknown_kinds = obj
            .get("accept_unknown_kinds")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false);

        let raw_json = String::from_utf8_lossy(&body).to_string();
        Ok(RelayInfo {
            protocol,
            versions,
            profiles,
            accepted_kinds,
            validated_kinds,
            accept_unknown_kinds,
            raw_json,
        })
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

    /// Submits `event` via `POST /events`. If the relay responds with `422 pow_required`
    /// carrying a `challenge` within `max_pow_bits`, solves `Murm-Pow` on background threads
    /// without blocking the async runtime and retries the exact same signed event once.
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

        let events_val = obj
            .get("events")
            .and_then(JsonValue::as_array)
            .ok_or_else(|| CoreError::Transport("query response missing events array".to_string()))?;

        let mut verified = Vec::with_capacity(events_val.len());
        for ev_val in events_val {
            let ev = Event::from_json_value(ev_val)?;
            if ev.kind == KIND_PUBLICATION {
                let _ = parse_publication(&ev)?;
            }
            verified.push(ev);
        }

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

    /// `POST /events/sync` — strictly verifies the ENTIRE batch (MIP-03).
    /// If any event fails envelope, ID, signature, or kind-1 validation, returns an error
    /// so the caller never advances the saved sync cursor on an untrusted batch.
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

        let events_val = obj
            .get("events")
            .and_then(JsonValue::as_array)
            .ok_or_else(|| CoreError::Transport("sync response missing events array".to_string()))?;

        let mut verified = Vec::with_capacity(events_val.len());
        for ev_val in events_val {
            let ev = Event::from_json_value(ev_val)?;
            if ev.kind == KIND_PUBLICATION {
                let _ = parse_publication(&ev)?;
            }
            verified.push(ev);
        }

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
        // Never leak stealth-https secret capability paths in error strings (MIP-09).
        CoreError::Transport(format!("{op} to {} failed: {}", self.safe_label, err.without_url()))
    }
}

/// Computes a stable SHA-256 scope key for sync cursor persistence.
pub fn compute_filter_hash(filters: &[Filter]) -> Result<String, CoreError> {
    let val = serde_json::to_value(filters)
        .map_err(|e| CoreError::Validation(format!("serialize filters failed: {e}")))?;
    let strict = JsonValue::from_serde_value(&val, DEFAULT_MAX_JSON_DEPTH)?;
    let jcs = to_jcs_string(&strict);
    Ok(hex::encode(Sha256::digest(jcs.as_bytes())))
}

/// Normalizes a user-supplied SOCKS5 proxy address to `socks5h://` so DNS resolution
/// ALWAYS occurs remotely through the proxy/Tor circuit (never local clearnet DNS).
pub fn normalize_socks5h_proxy(raw: &str) -> Result<String, CoreError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CoreError::FailClosed(
            "SOCKS5 proxy is empty; cannot connect to .onion or Tor fail-closed relay".to_string(),
        ));
    }
    let normalized = if let Some(rest) = trimmed.strip_prefix("socks5://") {
        format!("socks5h://{rest}")
    } else if trimmed.starts_with("socks5h://") {
        trimmed.to_string()
    } else if !trimmed.contains("://") {
        format!("socks5h://{trimmed}")
    } else {
        return Err(CoreError::FailClosed(format!(
            "unsupported proxy scheme in '{trimmed}' (expected socks5h://)"
        )));
    };
    let parsed = url::Url::parse(&normalized)
        .map_err(|e| CoreError::FailClosed(format!("invalid SOCKS5 proxy URL: {e}")))?;
    if parsed.host_str().is_none() || parsed.port().is_none() {
        return Err(CoreError::FailClosed(
            "SOCKS5 proxy must specify both host and port (e.g. socks5h://127.0.0.1:9050)"
                .to_string(),
        ));
    }
    Ok(normalized)
}

/// Redacts capability path prefixes from `stealth-https` URLs for logs and errors (MIP-09).
pub fn redact_url_for_display(url: &url::Url) -> String {
    let host = url.host_str().unwrap_or("unknown");
    let port = url.port().map(|p| format!(":{p}")).unwrap_or_default();
    let has_path = !url.path().trim_matches('/').is_empty();
    if has_path {
        format!("{}://{host}{port}/<redacted>", url.scheme())
    } else {
        format!("{}://{host}{port}", url.scheme())
    }
}

async fn read_bounded_body(mut resp: reqwest::Response) -> Result<Vec<u8>, CoreError> {
    if let Some(cl) = resp.content_length() {
        if cl as usize > MAX_RESPONSE_BYTES {
            return Err(CoreError::Transport(format!(
                "response size {cl} exceeds client safety limit ({MAX_RESPONSE_BYTES} bytes)"
            )));
        }
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| CoreError::Transport(format!("failed reading response body: {}", e.without_url())))?
    {
        if buf.len() + chunk.len() > MAX_RESPONSE_BYTES {
            return Err(CoreError::Transport(format!(
                "response body exceeded client safety limit ({MAX_RESPONSE_BYTES} bytes)"
            )));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

fn parse_error_response(status: StatusCode, body: &[u8], safe_label: &str) -> CoreError {
    if let Ok(problem) = serde_json::from_slice::<ProblemDetails>(body) {
        if status == StatusCode::UNPROCESSABLE_ENTITY && problem.code == "pow_required" {
            if let Some(bits) = problem.required_bits {
                return CoreError::PowRequired {
                    required_bits: bits,
                    challenge: problem.challenge,
                    challenge_expires_at: problem.challenge_expires_at,
                };
            }
        }
        let detail = problem
            .detail
            .clone()
            .unwrap_or_else(|| problem.title.clone());
        return CoreError::RelayProblem {
            status: status.as_u16(),
            code: problem.code.clone(),
            detail,
            problem,
        };
    }

    let snippet = String::from_utf8_lossy(&body[..body.len().min(200)]).to_string();
    CoreError::Transport(format!(
        "HTTP {} from {safe_label}: {snippet}",
        status.as_u16()
    ))
}

fn extract_int_array(val: Option<&JsonValue>) -> Vec<i64> {
    val.and_then(JsonValue::as_array)
        .map(|arr| arr.iter().filter_map(JsonValue::as_i64).collect())
        .unwrap_or_default()
}

fn extract_str_array(val: Option<&JsonValue>) -> Vec<String> {
    val.and_then(JsonValue::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(JsonValue::as_str)
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_fail_closed_for_onion_and_tor_mode() {
        let mut settings = ClientSettings::default();
        settings.socks5_proxy = "".to_string();
        settings.tor_fail_closed = false;

        // .onion without SOCKS5 MUST fail closed immediately
        let err = RelayClient::new("http://example56charonionaddressaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion", &settings);
        assert!(matches!(err, Err(CoreError::FailClosed(_))));

        // Clearnet with tor_fail_closed = true and empty proxy MUST fail closed
        settings.tor_fail_closed = true;
        let err = RelayClient::new("https://relay.example", &settings);
        assert!(matches!(err, Err(CoreError::FailClosed(_))));
    }

    #[test]
    fn normalizes_socks5_to_socks5h_and_redacts_stealth_path() {
        assert_eq!(
            normalize_socks5h_proxy("socks5://127.0.0.1:9050").unwrap(),
            "socks5h://127.0.0.1:9050"
        );
        assert_eq!(
            normalize_socks5h_proxy("127.0.0.1:9150").unwrap(),
            "socks5h://127.0.0.1:9150"
        );
        let u = url::Url::parse("https://bridge.example/super-secret-capability-token-12345").unwrap();
        assert_eq!(redact_url_for_display(&u), "https://bridge.example/<redacted>");
    }
}
