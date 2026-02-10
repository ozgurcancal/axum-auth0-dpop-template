use axum::{
    body::{to_bytes, Body},
    http::{Method, Request, StatusCode},
    routing::get,
    Router,
};
use axum_auth0_dpop::auth::{Auth0Config, AuthClaims, AuthContext, AuthContextProvider};
use base64::{
    engine::general_purpose::STANDARD, engine::general_purpose::URL_SAFE_NO_PAD, Engine as _,
};
use chrono::Utc;
use jsonwebtoken::{
    encode,
    jwk::{AlgorithmParameters, Jwk, JwkSet},
    Algorithm, EncodingKey, Header,
};
use once_cell::sync::Lazy;
use serde::Serialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{env, path::PathBuf};
use tower::ServiceExt;

static TEST_ENV: Lazy<TestEnv> = Lazy::new(load_test_env);

#[derive(Clone)]
struct TestState {
    auth: AuthContext,
}

impl AuthContextProvider for TestState {
    fn auth_context(&self) -> &AuthContext {
        &self.auth
    }
}

#[derive(Debug)]
struct TestEnv {
    auth0_domain: String,
    auth0_audience: String,
    auth0_issuer: String,
    api_base: String,
    api_port: u16,
    auth_kid: String,
    dpop_kid: String,
    token_subject: String,
    rsa_private_key_pem_b64: String,
    rsa_n: String,
    rsa_e: String,
}

#[derive(Serialize)]
struct AccessTokenClaimsFixture {
    sub: String,
    iss: String,
    aud: String,
    exp: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    cnf: Option<ConfirmationFixture>,
}

#[derive(Serialize)]
struct ConfirmationFixture {
    #[serde(skip_serializing_if = "Option::is_none")]
    jkt: Option<String>,
}

#[derive(Serialize)]
struct DpopClaimsFixture {
    htu: String,
    htm: String,
    iat: i64,
    jti: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    ath: Option<String>,
}

#[tokio::test]
async fn valid_jwt_and_dpop_are_accepted() {
    let test_env = env_config();
    let app = test_router();
    let dpop_jwk = rsa_jwk(&test_env.dpop_kid);
    let jkt = rsa_thumbprint(&dpop_jwk);
    let access = sign_access_token(Some(ConfirmationFixture { jkt: Some(jkt) }));
    let dpop = sign_dpop_proof(&dpop_jwk, "GET", &protected_htu(), &access, "jti-happy");

    let response = app
        .oneshot(authorized_request("/protected", &access, Some(&dpop)))
        .await
        .expect("request succeeds");

    assert_eq!(response.status(), StatusCode::OK);
    let body = body_string(response).await;
    assert_eq!(body, test_env.token_subject);
}

#[tokio::test]
async fn missing_dpop_is_rejected_with_generic_message() {
    let test_env = env_config();
    let app = test_router();
    let dpop_jwk = rsa_jwk(&test_env.dpop_kid);
    let jkt = rsa_thumbprint(&dpop_jwk);
    let access = sign_access_token(Some(ConfirmationFixture { jkt: Some(jkt) }));

    let response = app
        .oneshot(authorized_request("/protected", &access, None))
        .await
        .expect("request succeeds");

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let body = body_string(response).await;
    assert_eq!(body, "Unauthorized");
}

#[tokio::test]
async fn missing_cnf_jkt_is_rejected_even_with_dpop() {
    let test_env = env_config();
    let app = test_router();
    let dpop_jwk = rsa_jwk(&test_env.dpop_kid);
    let access = sign_access_token(Some(ConfirmationFixture { jkt: None }));
    let dpop = sign_dpop_proof(&dpop_jwk, "GET", &protected_htu(), &access, "jti-no-jkt");

    let response = app
        .oneshot(authorized_request("/protected", &access, Some(&dpop)))
        .await
        .expect("request succeeds");

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let body = body_string(response).await;
    assert_eq!(body, "Unauthorized");
}

#[tokio::test]
async fn replayed_dpop_jti_is_rejected() {
    let test_env = env_config();
    let app = test_router();
    let dpop_jwk = rsa_jwk(&test_env.dpop_kid);
    let jkt = rsa_thumbprint(&dpop_jwk);
    let access = sign_access_token(Some(ConfirmationFixture { jkt: Some(jkt) }));
    let dpop = sign_dpop_proof(&dpop_jwk, "GET", &protected_htu(), &access, "jti-replay");

    let first = app
        .clone()
        .oneshot(authorized_request("/protected", &access, Some(&dpop)))
        .await
        .expect("first request succeeds");
    assert_eq!(first.status(), StatusCode::OK);

    let second = app
        .oneshot(authorized_request("/protected", &access, Some(&dpop)))
        .await
        .expect("second request succeeds");
    assert_eq!(second.status(), StatusCode::UNAUTHORIZED);
    let body = body_string(second).await;
    assert_eq!(body, "Unauthorized");
}

#[tokio::test]
async fn invalid_ath_binding_is_rejected() {
    let test_env = env_config();
    let app = test_router();
    let dpop_jwk = rsa_jwk(&test_env.dpop_kid);
    let jkt = rsa_thumbprint(&dpop_jwk);
    let access = sign_access_token(Some(ConfirmationFixture { jkt: Some(jkt) }));
    let dpop = sign_dpop_proof(
        &dpop_jwk,
        "GET",
        &protected_htu(),
        "different-access-token",
        "jti-ath-mismatch",
    );

    let response = app
        .oneshot(authorized_request("/protected", &access, Some(&dpop)))
        .await
        .expect("request succeeds");

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let body = body_string(response).await;
    assert_eq!(body, "Unauthorized");
}

fn test_router() -> Router {
    let test_env = env_config();
    let config = Auth0Config::new(
        &test_env.auth0_domain,
        &test_env.auth0_issuer,
        Some(test_env.auth0_audience.clone()),
        true,
        &test_env.api_base,
        test_env.api_port,
        "write:events",
        false,
    )
    .expect("valid config");
    let jwks = JwkSet {
        keys: vec![rsa_jwk(&test_env.auth_kid)],
    };
    let auth = AuthContext::with_jwks(config, jwks).expect("auth context");
    let state = TestState { auth };

    Router::new()
        .route("/protected", get(protected_handler))
        .with_state(state)
}

async fn protected_handler(claims: AuthClaims) -> String {
    claims.sub.clone()
}

fn authorized_request(path: &str, token: &str, dpop: Option<&str>) -> Request<Body> {
    let mut request = Request::builder()
        .method(Method::GET)
        .uri(path)
        .header("Authorization", format!("Bearer {token}"));

    if let Some(proof) = dpop {
        request = request.header("DPoP", proof);
    }

    request.body(Body::empty()).expect("request body")
}

fn sign_access_token(cnf: Option<ConfirmationFixture>) -> String {
    let test_env = env_config();
    let claims = AccessTokenClaimsFixture {
        sub: test_env.token_subject.clone(),
        iss: test_env.auth0_issuer.clone(),
        aud: test_env.auth0_audience.clone(),
        exp: Utc::now().timestamp() + 300,
        cnf,
    };

    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some(test_env.auth_kid.clone());
    encode(&header, &claims, &encoding_key()).expect("access token")
}

fn sign_dpop_proof(
    dpop_jwk: &Jwk,
    method: &str,
    htu: &str,
    access_token: &str,
    jti: &str,
) -> String {
    let ath = URL_SAFE_NO_PAD.encode(Sha256::digest(access_token.as_bytes()));
    let claims = DpopClaimsFixture {
        htu: htu.to_string(),
        htm: method.to_string(),
        iat: Utc::now().timestamp(),
        jti: jti.to_string(),
        ath: Some(ath),
    };

    let mut header = Header::new(Algorithm::RS256);
    header.typ = Some("dpop+jwt".to_string());
    header.jwk = Some(dpop_jwk.clone());

    encode(&header, &claims, &encoding_key()).expect("dpop proof")
}

fn rsa_jwk(kid: &str) -> Jwk {
    let test_env = env_config();
    serde_json::from_value(json!({
        "kty": "RSA",
        "kid": kid,
        "n": test_env.rsa_n,
        "e": test_env.rsa_e
    }))
    .expect("valid jwk")
}

fn rsa_thumbprint(jwk: &Jwk) -> String {
    match &jwk.algorithm {
        AlgorithmParameters::RSA(rsa) => {
            let canonical = json!({
                "e": rsa.e,
                "kty": "RSA",
                "n": rsa.n,
            })
            .to_string();
            URL_SAFE_NO_PAD.encode(Sha256::digest(canonical.as_bytes()))
        }
        _ => panic!("expected RSA JWK"),
    }
}

fn encoding_key() -> EncodingKey {
    let private_key_bytes = STANDARD
        .decode(&env_config().rsa_private_key_pem_b64)
        .expect("valid TEST_RSA_PRIVATE_KEY_PEM_B64");
    EncodingKey::from_rsa_pem(&private_key_bytes).expect("rsa key")
}

fn env_config() -> &'static TestEnv {
    &TEST_ENV
}

fn protected_htu() -> String {
    format!("{}/protected", env_config().api_base.trim_end_matches('/'))
}

fn load_test_env() -> TestEnv {
    load_env_files();
    TestEnv {
        auth0_domain: required_env("TEST_AUTH0_DOMAIN"),
        auth0_audience: required_env("TEST_AUTH0_AUDIENCE"),
        auth0_issuer: required_env("TEST_AUTH0_ISSUER"),
        api_base: required_env("TEST_API_BASE"),
        api_port: required_env("TEST_API_PORT")
            .parse::<u16>()
            .expect("TEST_API_PORT must be a valid u16"),
        auth_kid: required_env("TEST_AUTH_KID"),
        dpop_kid: required_env("TEST_DPOP_KID"),
        token_subject: required_env("TEST_TOKEN_SUBJECT"),
        rsa_private_key_pem_b64: required_env("TEST_RSA_PRIVATE_KEY_PEM_B64"),
        rsa_n: required_env("TEST_RSA_N"),
        rsa_e: required_env("TEST_RSA_E"),
    }
}

fn load_env_files() {
    let tests_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests");
    for file_name in [".env", ".env.template", ".env.example"] {
        let _ = dotenvy::from_path(tests_dir.join(file_name));
    }
}

fn required_env(key: &str) -> String {
    env::var(key).unwrap_or_else(|_| {
        panic!("Missing {key}. Define it in backend/tests/.env or use backend/tests/.env.template.")
    })
}

async fn body_string(response: axum::response::Response) -> String {
    let body = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("response bytes");
    String::from_utf8(body.to_vec()).expect("utf8 body")
}
