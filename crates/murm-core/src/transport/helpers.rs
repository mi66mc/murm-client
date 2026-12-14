use reqwest::StatusCode;
use sha2::{Digest, Sha256};

use crate::error::{CoreError, ProblemDetails};
use crate::json::{DEFAULT_MAX_JSON_DEPTH, JsonValue, to_jcs_string};

use super::Filter;

/// Default maximum response size decoded by the client (16 MiB safety cap).
pub(super) const MAX_RESPONSE_BYTES: usize = 16 * 1_048_576;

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

pub(super) async fn read_bounded_body(mut resp: reqwest::Response) -> Result<Vec<u8>, CoreError> {
    if let Some(cl) = resp.content_length() {
        if cl as usize > MAX_RESPONSE_BYTES {
            return Err(CoreError::Transport(format!(
                "response size {cl} exceeds client safety limit ({MAX_RESPONSE_BYTES} bytes)"
            )));
        }
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| {
        CoreError::Transport(format!("failed reading response body: {}", e.without_url()))
    })? {
        if buf.len() + chunk.len() > MAX_RESPONSE_BYTES {
            return Err(CoreError::Transport(format!(
                "response body exceeded client safety limit ({MAX_RESPONSE_BYTES} bytes)"
            )));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

pub(super) fn parse_error_response(status: StatusCode, body: &[u8], safe_label: &str) -> CoreError {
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

pub(super) fn extract_int_array(val: Option<&JsonValue>) -> Vec<i64> {
    val.and_then(JsonValue::as_array)
        .map(|arr| arr.iter().filter_map(JsonValue::as_i64).collect())
        .unwrap_or_default()
}

pub(super) fn extract_str_array(val: Option<&JsonValue>) -> Vec<String> {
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
    use crate::store::ClientSettings;
    use crate::transport::RelayClient;

    #[test]
    fn enforces_fail_closed_for_onion_and_tor_mode() {
        let mut settings = ClientSettings::default();
        settings.socks5_proxy = "".to_string();
        settings.tor_fail_closed = false;

        let err = RelayClient::new(
            "http://example56charonionaddressaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion",
            &settings,
        );
        assert!(matches!(err, Err(CoreError::FailClosed(_))));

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
        let u = url::Url::parse("https://bridge.example/super-secret-capability-token-12345")
            .unwrap();
        assert_eq!(
            redact_url_for_display(&u),
            "https://bridge.example/<redacted>"
        );
    }
}
