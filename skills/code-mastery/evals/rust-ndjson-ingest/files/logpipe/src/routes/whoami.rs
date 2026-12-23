use axum::Json;
use serde::Serialize;

use crate::auth::ApiKey;

#[derive(Serialize)]
pub struct WhoAmI {
    key: String,
}

pub async fn whoami(key: ApiKey) -> Json<WhoAmI> {
    Json(WhoAmI { key: key.label })
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::{
        Router,
        body::Body,
        http::{Request, StatusCode},
    };
    use tower::ServiceExt;

    use crate::{app, state::AppState};

    const KEY: &str = "test-key-0123456789";

    fn test_app() -> Router {
        app(Arc::new(AppState::new([KEY.to_owned()])))
    }

    #[tokio::test]
    async fn rejects_requests_without_a_key() {
        let request = Request::get("/whoami").body(Body::empty()).unwrap();
        let response = test_app().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn accepts_a_configured_key() {
        let request = Request::get("/whoami")
            .header("x-api-key", KEY)
            .body(Body::empty())
            .unwrap();
        let response = test_app().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }
}
