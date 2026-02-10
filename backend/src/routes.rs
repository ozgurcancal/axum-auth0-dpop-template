use axum::Json;
use axum_auth0_dpop::{AuthClaims, M2MAuthClaims};
use serde::Serialize;

#[derive(Serialize)]
pub(crate) struct HealthResponse {
    status: &'static str,
}

#[derive(Serialize)]
pub(crate) struct MobileCheckResponse {
    sub: String,
    iss: String,
    aud: String,
    exp: i64,
    scope: Option<String>,
    dpop_bound: bool,
}

#[derive(Serialize)]
pub(crate) struct M2MCheckResponse {
    sub: String,
    iss: String,
    aud: String,
    exp: i64,
    scope: Option<String>,
    gty: Option<String>,
    azp: Option<String>,
}

pub(crate) async fn health() -> Json<HealthResponse> {
    Json(HealthResponse { status: "ok" })
}

pub(crate) async fn mobile_check(claims: AuthClaims) -> Json<MobileCheckResponse> {
    Json(MobileCheckResponse {
        sub: claims.sub.clone(),
        iss: claims.iss.clone(),
        aud: claims.aud.clone(),
        exp: claims.exp,
        scope: claims.scope.clone(),
        dpop_bound: claims.cnf.is_some(),
    })
}

pub(crate) async fn m2m_check(claims: M2MAuthClaims) -> Json<M2MCheckResponse> {
    Json(M2MCheckResponse {
        sub: claims.sub.clone(),
        iss: claims.iss.clone(),
        aud: claims.aud.clone(),
        exp: claims.exp,
        scope: claims.scope.clone(),
        gty: claims.gty.clone(),
        azp: claims.azp.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::response::IntoResponse;

    #[tokio::test]
    async fn health_returns_ok_json() {
        let response = health().await.into_response();
        assert_eq!(response.status(), axum::http::StatusCode::OK);

        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["status"], "ok");
    }
}
