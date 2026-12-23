use axum::{
    Json,
    extract::FromRequestParts,
    http::{StatusCode, request::Parts},
    response::{IntoResponse, Response},
};
use serde_json::json;
use subtle::{Choice, ConstantTimeEq};

use crate::state::SharedState;

const API_KEY_HEADER: &str = "x-api-key";
const LABEL_LEN: usize = 4;

/// Proof that the request carried one of the configured API keys.
#[derive(Debug, Clone)]
pub struct ApiKey {
    /// Short, non-secret prefix of the key, for logs and `/whoami`.
    pub label: String,
}

#[derive(Debug)]
pub struct Unauthorized;

impl IntoResponse for Unauthorized {
    fn into_response(self) -> Response {
        let body = Json(json!({ "error": "missing or invalid api key" }));
        (StatusCode::UNAUTHORIZED, body).into_response()
    }
}

impl FromRequestParts<SharedState> for ApiKey {
    type Rejection = Unauthorized;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &SharedState,
    ) -> Result<Self, Self::Rejection> {
        let presented = parts
            .headers
            .get(API_KEY_HEADER)
            .ok_or(Unauthorized)?
            .as_bytes();

        if !is_known_key(state.api_keys.iter(), presented) {
            return Err(Unauthorized);
        }

        let prefix = presented.get(..LABEL_LEN).unwrap_or(presented);
        Ok(Self {
            label: String::from_utf8_lossy(prefix).into_owned(),
        })
    }
}

/// Checks `presented` against every configured key without stopping at the
/// first match, so the time taken does not depend on which key matched.
fn is_known_key<'a>(keys: impl Iterator<Item = &'a String>, presented: &[u8]) -> bool {
    let mut matched = Choice::from(0);
    for key in keys {
        matched |= key.as_bytes().ct_eq(presented);
    }
    matched.into()
}

#[cfg(test)]
mod tests {
    use super::is_known_key;

    #[test]
    fn matches_only_configured_keys() {
        let keys = [
            "alpha-key-0123456789".to_owned(),
            "beta-key-0123456789".to_owned(),
        ];

        assert!(is_known_key(keys.iter(), b"beta-key-0123456789"));
        assert!(!is_known_key(keys.iter(), b"beta-key-012345678"));
        assert!(!is_known_key(keys.iter(), b"gamma-key-0123456789"));
        assert!(!is_known_key(keys.iter(), b""));
    }
}
