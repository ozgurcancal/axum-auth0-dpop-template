//! Smoke tests for the axum-auth0-dpop library.
//!
//! These tests are fully self-contained — no external Auth0 instance required.
//! RSA keys are generated at test time and injected via `AuthContext::with_jwks`.

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode},
    routing::get,
};
use axum_auth0_dpop::auth::{
    Auth0Config, AuthClaims, AuthContext, AuthContextProvider, M2MAuthClaims,
};
use axum_auth0_dpop::config::{load_api_config, load_auth_route_config};
use axum_auth0_dpop::m2m_client::{M2MClientError, M2MTokenClient};
use axum_auth0_dpop::roles::{Role, has_role, roles_from_scopes};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use jsonwebtoken::{
    Algorithm, EncodingKey, Header, encode,
    jwk::{AlgorithmParameters, Jwk, JwkSet},
};
use serde::Serialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use tower::ServiceExt;

// ── Test fixtures ────────────────────────────────────────────────────────────

const TEST_DOMAIN: &str = "test-tenant.us.auth0.com";
const TEST_ISSUER: &str = "https://test-tenant.us.auth0.com/";
const TEST_AUDIENCE: &str = "https://api.example.com";
const TEST_API_BASE: &str = "https://api.example.com";
const TEST_API_PORT: u16 = 443;
const TEST_SUBJECT: &str = "auth0|user-abc-123";
const AUTH_KID: &str = "test-auth-kid";
const DPOP_KID: &str = "test-dpop-kid";

#[derive(Clone)]
struct TestState {
    auth: AuthContext,
}

impl AuthContextProvider for TestState {
    fn auth_context(&self) -> &AuthContext {
        &self.auth
    }
}

/// Generate a deterministic RSA key pair for tests.
/// Uses the `jsonwebtoken` crate's built-in RSA key generation.
fn test_rsa_key_pair() -> (EncodingKey, String, String) {
    use base64::engine::general_purpose::STANDARD;
    // Use a pre-generated 2048-bit RSA key for determinism and speed.
    // This key is ONLY for tests — never use in production.
    let pem = include_str!("fixtures/test_rsa_private.pem");
    let encoding_key = EncodingKey::from_rsa_pem(pem.as_bytes()).expect("valid test RSA key");

    // Extract n and e from the PEM for JWK construction
    let der = pem
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect::<String>();
    let der_bytes = STANDARD.decode(&der).expect("valid base64 PEM body");

    // Parse PKCS#8 DER to extract RSA public key components
    let (n_b64, e_b64) = extract_rsa_components(&der_bytes);

    (encoding_key, n_b64, e_b64)
}

/// Extract RSA n and e from PKCS#8 DER-encoded private key.
fn extract_rsa_components(der: &[u8]) -> (String, String) {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    // Simple ASN.1 DER parser — walks the PKCS#8 → RSAPrivateKey structure
    // to extract modulus (n) and public exponent (e).
    fn read_tag_length(data: &[u8], pos: &mut usize) -> (u8, usize) {
        let tag = data[*pos];
        *pos += 1;
        let length = if data[*pos] & 0x80 == 0 {
            let l = data[*pos] as usize;
            *pos += 1;
            l
        } else {
            let num_bytes = (data[*pos] & 0x7f) as usize;
            *pos += 1;
            let mut l = 0usize;
            for _ in 0..num_bytes {
                l = (l << 8) | data[*pos] as usize;
                *pos += 1;
            }
            l
        };
        (tag, length)
    }

    fn skip_integer(data: &[u8], pos: &mut usize) {
        let (_tag, length) = read_tag_length(data, pos);
        *pos += length;
    }

    fn read_integer_bytes<'a>(data: &'a [u8], pos: &mut usize) -> &'a [u8] {
        let (_tag, length) = read_tag_length(data, pos);
        let bytes = &data[*pos..*pos + length];
        *pos += length;
        // Strip leading zero byte used for sign
        if !bytes.is_empty() && bytes[0] == 0 {
            &bytes[1..]
        } else {
            bytes
        }
    }

    let mut pos = 0;

    // PKCS#8: SEQUENCE { version INTEGER, algorithm AlgorithmIdentifier, privateKey OCTET STRING }
    let (tag, _) = read_tag_length(der, &mut pos);
    assert_eq!(tag, 0x30, "Expected SEQUENCE");

    // version INTEGER
    skip_integer(der, &mut pos);

    // algorithm SEQUENCE
    let (tag, len) = read_tag_length(der, &mut pos);
    assert_eq!(tag, 0x30, "Expected SEQUENCE for algorithm");
    pos += len;

    // privateKey OCTET STRING
    let (tag, _len) = read_tag_length(der, &mut pos);
    assert_eq!(tag, 0x04, "Expected OCTET STRING");

    // Inside: RSAPrivateKey SEQUENCE
    let (tag, _) = read_tag_length(der, &mut pos);
    assert_eq!(tag, 0x30, "Expected RSAPrivateKey SEQUENCE");

    // version INTEGER (0)
    skip_integer(der, &mut pos);

    // modulus (n) INTEGER
    let n_bytes = read_integer_bytes(der, &mut pos);

    // publicExponent (e) INTEGER
    let e_bytes = read_integer_bytes(der, &mut pos);

    (
        URL_SAFE_NO_PAD.encode(n_bytes),
        URL_SAFE_NO_PAD.encode(e_bytes),
    )
}

fn make_jwk(kid: &str, n: &str, e: &str) -> Jwk {
    serde_json::from_value(json!({
        "kty": "RSA",
        "kid": kid,
        "n": n,
        "e": e
    }))
    .expect("valid JWK")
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

fn make_config(validate_audience: bool, m2m_enabled: bool) -> Auth0Config {
    Auth0Config::new(
        TEST_DOMAIN,
        TEST_ISSUER,
        Some(TEST_AUDIENCE.to_string()),
        validate_audience,
        TEST_API_BASE,
        TEST_API_PORT,
        "write:events",
        m2m_enabled,
    )
    .expect("valid config")
}

fn make_auth_context(m2m_enabled: bool) -> (AuthContext, EncodingKey) {
    let (encoding_key, n, e) = test_rsa_key_pair();
    let config = make_config(true, m2m_enabled);
    let jwks = JwkSet {
        keys: vec![make_jwk(AUTH_KID, &n, &e)],
    };
    let auth = AuthContext::with_jwks(config, jwks).expect("auth context");
    (auth, encoding_key)
}

fn make_test_state(m2m_enabled: bool) -> (TestState, EncodingKey) {
    let (auth, encoding_key) = make_auth_context(m2m_enabled);
    (TestState { auth }, encoding_key)
}

// ── Token builders ───────────────────────────────────────────────────────────

#[derive(Serialize)]
struct AccessTokenFixture {
    sub: String,
    iss: String,
    aud: String,
    exp: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cnf: Option<CnfFixture>,
}

#[derive(Serialize)]
struct CnfFixture {
    #[serde(skip_serializing_if = "Option::is_none")]
    jkt: Option<String>,
}

#[derive(Serialize)]
struct M2MTokenFixture {
    sub: String,
    iss: String,
    aud: String,
    exp: i64,
    gty: String,
    scope: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    azp: Option<String>,
}

#[derive(Serialize)]
struct DpopFixture {
    htu: String,
    htm: String,
    iat: i64,
    jti: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    ath: Option<String>,
}

fn sign_access_token(key: &EncodingKey, cnf: Option<CnfFixture>, scope: Option<&str>) -> String {
    let claims = AccessTokenFixture {
        sub: TEST_SUBJECT.to_string(),
        iss: TEST_ISSUER.to_string(),
        aud: TEST_AUDIENCE.to_string(),
        exp: chrono::Utc::now().timestamp() + 300,
        scope: scope.map(String::from),
        cnf,
    };
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some(AUTH_KID.to_string());
    encode(&header, &claims, key).expect("sign access token")
}

fn sign_m2m_token(key: &EncodingKey, scope: &str) -> String {
    let claims = M2MTokenFixture {
        sub: "m2m-client@clients".to_string(),
        iss: TEST_ISSUER.to_string(),
        aud: TEST_AUDIENCE.to_string(),
        exp: chrono::Utc::now().timestamp() + 300,
        gty: "client-credentials".to_string(),
        scope: scope.to_string(),
        azp: Some("m2m-client-id".to_string()),
    };
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some(AUTH_KID.to_string());
    encode(&header, &claims, key).expect("sign M2M token")
}

fn sign_dpop_proof(
    key: &EncodingKey,
    dpop_jwk: &Jwk,
    method: &str,
    htu: &str,
    access_token: &str,
    jti: &str,
) -> String {
    let ath = URL_SAFE_NO_PAD.encode(Sha256::digest(access_token.as_bytes()));
    let claims = DpopFixture {
        htu: htu.to_string(),
        htm: method.to_string(),
        iat: chrono::Utc::now().timestamp(),
        jti: jti.to_string(),
        ath: Some(ath),
    };
    let mut header = Header::new(Algorithm::RS256);
    header.typ = Some("dpop+jwt".to_string());
    header.jwk = Some(dpop_jwk.clone());
    encode(&header, &claims, key).expect("sign DPoP proof")
}

fn build_request(path: &str, token: &str, dpop: Option<&str>) -> Request<Body> {
    let mut req = Request::builder()
        .method(Method::GET)
        .uri(path)
        .header("Authorization", format!("Bearer {token}"));
    if let Some(proof) = dpop {
        req = req.header("DPoP", proof);
    }
    req.body(Body::empty()).expect("build request")
}

async fn body_string(resp: axum::response::Response) -> String {
    let bytes = to_bytes(resp.into_body(), usize::MAX).await.expect("body");
    String::from_utf8(bytes.to_vec()).expect("utf8")
}

// ── Smoke tests: Auth0Config ─────────────────────────────────────────────────

#[test]
fn config_new_rejects_empty_domain() {
    let result = Auth0Config::new("", TEST_ISSUER, None, false, TEST_API_BASE, 443, "s", false);
    assert!(result.is_err());
    assert!(result.unwrap_err().contains("AUTH0_DOMAIN"));
}

#[test]
fn config_new_rejects_empty_issuer() {
    let result = Auth0Config::new(TEST_DOMAIN, "", None, false, TEST_API_BASE, 443, "s", false);
    assert!(result.is_err());
    assert!(result.unwrap_err().contains("AUTH0_ISSUER"));
}

#[test]
fn config_new_rejects_management_api_audience() {
    let result = Auth0Config::new(
        TEST_DOMAIN,
        TEST_ISSUER,
        Some("https://tenant.auth0.com/api/v2/".to_string()),
        true,
        TEST_API_BASE,
        443,
        "scope",
        false,
    );
    assert!(result.is_err());
    assert!(result.unwrap_err().contains("Management API"));
}

#[test]
fn config_new_accepts_valid_params() {
    let config = make_config(true, false);
    assert!(!config.m2m_validation_enabled());
}

#[test]
fn config_new_allows_no_audience_with_validation_disabled() {
    let result = Auth0Config::new(
        TEST_DOMAIN,
        TEST_ISSUER,
        None,
        false,
        TEST_API_BASE,
        443,
        "scope",
        false,
    );
    assert!(result.is_ok());
}

#[test]
fn config_new_trims_domain_trailing_slash() {
    let config = Auth0Config::new(
        "example.auth0.com/",
        TEST_ISSUER,
        None,
        false,
        TEST_API_BASE,
        443,
        "scope",
        false,
    )
    .unwrap();
    // Config is opaque but construction succeeds with trimmed slash
    assert!(!config.m2m_validation_enabled());
}

// ── Smoke tests: AuthContext construction ─────────────────────────────────────

#[test]
fn auth_context_new_succeeds() {
    let config = make_config(true, false);
    let ctx = AuthContext::new(config);
    assert!(ctx.is_ok());
}

#[test]
fn auth_context_with_jwks_succeeds() {
    let (encoding_key, n, e) = test_rsa_key_pair();
    let _ = encoding_key;
    let config = make_config(true, false);
    let jwks = JwkSet {
        keys: vec![make_jwk(AUTH_KID, &n, &e)],
    };
    let ctx = AuthContext::with_jwks(config, jwks);
    assert!(ctx.is_ok());
}

#[test]
fn auth_context_config_accessor() {
    let (auth, _) = make_auth_context(false);
    let config = auth.config();
    assert!(!config.m2m_validation_enabled());
}

// ── Smoke tests: JWT validation (no DPoP) ────────────────────────────────────

#[tokio::test]
async fn valid_jwt_without_dpop_is_accepted() {
    let (state, key) = make_test_state(false);
    let app = Router::new()
        .route(
            "/protected",
            get(|c: AuthClaims| async move { c.sub.clone() }),
        )
        .with_state(state);

    let token = sign_access_token(&key, None, Some("read:data"));
    let resp = app
        .oneshot(build_request("/protected", &token, None))
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(body_string(resp).await, TEST_SUBJECT);
}

#[tokio::test]
async fn expired_jwt_is_rejected() {
    let (state, key) = make_test_state(false);
    let app = Router::new()
        .route("/protected", get(|_: AuthClaims| async { "ok" }))
        .with_state(state);

    // Create an already-expired token
    let claims = AccessTokenFixture {
        sub: TEST_SUBJECT.to_string(),
        iss: TEST_ISSUER.to_string(),
        aud: TEST_AUDIENCE.to_string(),
        exp: chrono::Utc::now().timestamp() - 600, // 10 min ago
        scope: None,
        cnf: None,
    };
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some(AUTH_KID.to_string());
    let token = encode(&header, &claims, &key).unwrap();

    let resp = app
        .oneshot(build_request("/protected", &token, None))
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(body_string(resp).await, "Unauthorized");
}

#[tokio::test]
async fn missing_authorization_header_is_rejected() {
    let (state, _) = make_test_state(false);
    let app = Router::new()
        .route("/protected", get(|_: AuthClaims| async { "ok" }))
        .with_state(state);

    let resp = app
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/protected")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn wrong_issuer_is_rejected() {
    let (encoding_key, n, e) = test_rsa_key_pair();
    let config = make_config(true, false);
    let jwks = JwkSet {
        keys: vec![make_jwk(AUTH_KID, &n, &e)],
    };
    let auth = AuthContext::with_jwks(config, jwks).unwrap();
    let state = TestState { auth };
    let app = Router::new()
        .route("/protected", get(|_: AuthClaims| async { "ok" }))
        .with_state(state);

    // Token with wrong issuer
    let claims = AccessTokenFixture {
        sub: TEST_SUBJECT.to_string(),
        iss: "https://wrong-issuer.auth0.com/".to_string(),
        aud: TEST_AUDIENCE.to_string(),
        exp: chrono::Utc::now().timestamp() + 300,
        scope: None,
        cnf: None,
    };
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some(AUTH_KID.to_string());
    let token = encode(&header, &claims, &encoding_key).unwrap();

    let resp = app
        .oneshot(build_request("/protected", &token, None))
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

// ── Smoke tests: JWT + DPoP ──────────────────────────────────────────────────

#[tokio::test]
async fn valid_jwt_with_dpop_is_accepted() {
    let (state, key) = make_test_state(false);
    let app = Router::new()
        .route(
            "/protected",
            get(|c: AuthClaims| async move { c.sub.clone() }),
        )
        .with_state(state);

    let (_, n, e) = test_rsa_key_pair();
    let dpop_jwk = make_jwk(DPOP_KID, &n, &e);
    let jkt = rsa_thumbprint(&dpop_jwk);

    let token = sign_access_token(&key, Some(CnfFixture { jkt: Some(jkt) }), None);
    let dpop = sign_dpop_proof(
        &key,
        &dpop_jwk,
        "GET",
        &format!("{TEST_API_BASE}/protected"),
        &token,
        "jti-smoke-1",
    );

    let resp = app
        .oneshot(build_request("/protected", &token, Some(&dpop)))
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(body_string(resp).await, TEST_SUBJECT);
}

#[tokio::test]
async fn missing_dpop_when_cnf_present_is_rejected() {
    let (state, key) = make_test_state(false);
    let app = Router::new()
        .route("/protected", get(|_: AuthClaims| async { "ok" }))
        .with_state(state);

    let (_, n, e) = test_rsa_key_pair();
    let dpop_jwk = make_jwk(DPOP_KID, &n, &e);
    let jkt = rsa_thumbprint(&dpop_jwk);

    // Token with cnf.jkt but NO DPoP proof header
    let token = sign_access_token(&key, Some(CnfFixture { jkt: Some(jkt) }), None);

    let resp = app
        .oneshot(build_request("/protected", &token, None))
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(body_string(resp).await, "Unauthorized");
}

#[tokio::test]
async fn cnf_without_jkt_is_rejected() {
    let (state, key) = make_test_state(false);
    let app = Router::new()
        .route("/protected", get(|_: AuthClaims| async { "ok" }))
        .with_state(state);

    let (_, n, e) = test_rsa_key_pair();
    let dpop_jwk = make_jwk(DPOP_KID, &n, &e);

    // Token with cnf but jkt is None
    let token = sign_access_token(&key, Some(CnfFixture { jkt: None }), None);
    let dpop = sign_dpop_proof(
        &key,
        &dpop_jwk,
        "GET",
        &format!("{TEST_API_BASE}/protected"),
        &token,
        "jti-smoke-cnf-no-jkt",
    );

    let resp = app
        .oneshot(build_request("/protected", &token, Some(&dpop)))
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn dpop_replay_is_rejected() {
    let (state, key) = make_test_state(false);
    let app = Router::new()
        .route(
            "/protected",
            get(|c: AuthClaims| async move { c.sub.clone() }),
        )
        .with_state(state);

    let (_, n, e) = test_rsa_key_pair();
    let dpop_jwk = make_jwk(DPOP_KID, &n, &e);
    let jkt = rsa_thumbprint(&dpop_jwk);

    let token = sign_access_token(&key, Some(CnfFixture { jkt: Some(jkt) }), None);
    let dpop = sign_dpop_proof(
        &key,
        &dpop_jwk,
        "GET",
        &format!("{TEST_API_BASE}/protected"),
        &token,
        "jti-smoke-replay",
    );

    // First request succeeds
    let first = app
        .clone()
        .oneshot(build_request("/protected", &token, Some(&dpop)))
        .await
        .unwrap();
    assert_eq!(first.status(), StatusCode::OK);

    // Replayed jti is rejected
    let second = app
        .oneshot(build_request("/protected", &token, Some(&dpop)))
        .await
        .unwrap();
    assert_eq!(second.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(body_string(second).await, "Unauthorized");
}

#[tokio::test]
async fn dpop_wrong_ath_is_rejected() {
    let (state, key) = make_test_state(false);
    let app = Router::new()
        .route("/protected", get(|_: AuthClaims| async { "ok" }))
        .with_state(state);

    let (_, n, e) = test_rsa_key_pair();
    let dpop_jwk = make_jwk(DPOP_KID, &n, &e);
    let jkt = rsa_thumbprint(&dpop_jwk);

    let token = sign_access_token(&key, Some(CnfFixture { jkt: Some(jkt) }), None);
    // Sign DPoP proof with a DIFFERENT token for ath mismatch
    let dpop = sign_dpop_proof(
        &key,
        &dpop_jwk,
        "GET",
        &format!("{TEST_API_BASE}/protected"),
        "completely-different-token",
        "jti-smoke-wrong-ath",
    );

    let resp = app
        .oneshot(build_request("/protected", &token, Some(&dpop)))
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn dpop_wrong_method_is_rejected() {
    let (state, key) = make_test_state(false);
    let app = Router::new()
        .route("/protected", get(|_: AuthClaims| async { "ok" }))
        .with_state(state);

    let (_, n, e) = test_rsa_key_pair();
    let dpop_jwk = make_jwk(DPOP_KID, &n, &e);
    let jkt = rsa_thumbprint(&dpop_jwk);

    let token = sign_access_token(&key, Some(CnfFixture { jkt: Some(jkt) }), None);
    // DPoP says POST but request is GET
    let dpop = sign_dpop_proof(
        &key,
        &dpop_jwk,
        "POST",
        &format!("{TEST_API_BASE}/protected"),
        &token,
        "jti-smoke-wrong-method",
    );

    let resp = app
        .oneshot(build_request("/protected", &token, Some(&dpop)))
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

// ── Smoke tests: M2M validation ──────────────────────────────────────────────

#[tokio::test]
async fn valid_m2m_token_is_accepted() {
    let (state, key) = make_test_state(true);
    let app = Router::new()
        .route("/m2m", get(|c: M2MAuthClaims| async move { c.sub.clone() }))
        .with_state(state);

    let token = sign_m2m_token(&key, "write:events read:events");

    let resp = app
        .oneshot(build_request("/m2m", &token, None))
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(body_string(resp).await, "m2m-client@clients");
}

#[tokio::test]
async fn m2m_token_without_required_scope_is_rejected() {
    let (state, key) = make_test_state(true);
    let app = Router::new()
        .route("/m2m", get(|_: M2MAuthClaims| async { "ok" }))
        .with_state(state);

    let token = sign_m2m_token(&key, "read:events"); // missing write:events

    let resp = app
        .oneshot(build_request("/m2m", &token, None))
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(body_string(resp).await, "Forbidden");
}

#[tokio::test]
async fn m2m_extractor_rejected_when_disabled() {
    // M2M validation disabled
    let (state, key) = make_test_state(false);
    let app = Router::new()
        .route("/m2m", get(|_: M2MAuthClaims| async { "ok" }))
        .with_state(state);

    let token = sign_m2m_token(&key, "write:events");

    let resp = app
        .oneshot(build_request("/m2m", &token, None))
        .await
        .unwrap();

    // Should return FORBIDDEN because M2M is disabled
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

// ── Smoke tests: Audience validation toggle ──────────────────────────────────

#[tokio::test]
async fn audience_validation_disabled_accepts_any_aud() {
    let (encoding_key, n, e) = test_rsa_key_pair();
    let config = Auth0Config::new(
        TEST_DOMAIN,
        TEST_ISSUER,
        Some(TEST_AUDIENCE.to_string()),
        false, // audience validation disabled
        TEST_API_BASE,
        TEST_API_PORT,
        "write:events",
        false,
    )
    .unwrap();
    let jwks = JwkSet {
        keys: vec![make_jwk(AUTH_KID, &n, &e)],
    };
    let auth = AuthContext::with_jwks(config, jwks).unwrap();
    let state = TestState { auth };

    let app = Router::new()
        .route("/test", get(|c: AuthClaims| async move { c.sub.clone() }))
        .with_state(state);

    // Token with a completely different audience
    let claims = AccessTokenFixture {
        sub: TEST_SUBJECT.to_string(),
        iss: TEST_ISSUER.to_string(),
        aud: "https://different-api.example.com".to_string(),
        exp: chrono::Utc::now().timestamp() + 300,
        scope: None,
        cnf: None,
    };
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some(AUTH_KID.to_string());
    let token = encode(&header, &claims, &encoding_key).unwrap();

    let resp = app
        .oneshot(build_request("/test", &token, None))
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn audience_validation_enabled_rejects_wrong_aud() {
    let (encoding_key, n, e) = test_rsa_key_pair();
    let config = Auth0Config::new(
        TEST_DOMAIN,
        TEST_ISSUER,
        Some(TEST_AUDIENCE.to_string()),
        true, // audience validation enabled
        TEST_API_BASE,
        TEST_API_PORT,
        "write:events",
        false,
    )
    .unwrap();
    let jwks = JwkSet {
        keys: vec![make_jwk(AUTH_KID, &n, &e)],
    };
    let auth = AuthContext::with_jwks(config, jwks).unwrap();
    let state = TestState { auth };

    let app = Router::new()
        .route("/test", get(|_: AuthClaims| async { "ok" }))
        .with_state(state);

    let claims = AccessTokenFixture {
        sub: TEST_SUBJECT.to_string(),
        iss: TEST_ISSUER.to_string(),
        aud: "https://wrong-audience.example.com".to_string(),
        exp: chrono::Utc::now().timestamp() + 300,
        scope: None,
        cnf: None,
    };
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some(AUTH_KID.to_string());
    let token = encode(&header, &claims, &encoding_key).unwrap();

    let resp = app
        .oneshot(build_request("/test", &token, None))
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

// ── Smoke tests: Error response redaction ────────────────────────────────────

#[tokio::test]
async fn error_responses_never_leak_internal_details() {
    let (state, _) = make_test_state(false);
    let app = Router::new()
        .route("/protected", get(|_: AuthClaims| async { "ok" }))
        .with_state(state);

    // Garbage token — should fail validation
    let resp = app
        .oneshot(build_request("/protected", "not.a.valid.jwt", None))
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    let body = body_string(resp).await;
    // Body must be the generic message, not internal error details
    assert_eq!(body, "Unauthorized");
    assert!(!body.contains("InvalidToken"));
    assert!(!body.contains("kid"));
}

// ── Smoke tests: Roles ───────────────────────────────────────────────────────

#[test]
fn roles_from_scopes_produces_expected_roles() {
    let roles = roles_from_scopes("read:data write:data admin:all");
    assert!(roles.contains(&Role::User));
    assert!(roles.contains(&Role::Admin));
}

#[test]
fn roles_from_empty_scopes_yields_user_only() {
    let roles = roles_from_scopes("");
    assert_eq!(roles.len(), 1);
    assert!(roles.contains(&Role::User));
}

#[test]
fn has_role_check() {
    assert!(has_role("admin:all read:data", Role::Admin));
    assert!(!has_role("read:data", Role::Admin));
    assert!(has_role("read:data", Role::User));
}

// ── Smoke tests: M2MTokenClient construction ─────────────────────────────────

#[test]
fn m2m_client_new_rejects_empty_domain() {
    let result = M2MTokenClient::new("", "client-id", "secret", "audience");
    assert!(matches!(result, Err(M2MClientError::Configuration(_))));
}

#[test]
fn m2m_client_new_rejects_empty_client_id() {
    let result = M2MTokenClient::new("domain", "", "secret", "audience");
    assert!(matches!(result, Err(M2MClientError::Configuration(_))));
}

#[test]
fn m2m_client_new_succeeds_with_valid_params() {
    let client = M2MTokenClient::new("example.auth0.com", "my-client", "my-secret", "my-audience");
    assert!(client.is_ok());
}

// ── Smoke tests: Config loaders ──────────────────────────────────────────────

#[test]
fn load_api_config_returns_defaults() {
    // Remove env vars so defaults kick in
    unsafe {
        std::env::remove_var("API_BASE_URL");
        std::env::remove_var("API_HOST");
    }
    let config = load_api_config().expect("default config");
    assert!(!config.base_url.is_empty());
    assert!(config.public_port > 0);
}

#[test]
fn load_auth_route_config_returns_defaults() {
    unsafe {
        std::env::remove_var("AUTH_MOBILE_CHECK_PATH");
        std::env::remove_var("AUTH_M2M_CHECK_PATH");
    }
    let config = load_auth_route_config().expect("default route config");
    assert!(!config.mobile_check_path.is_empty());
    assert!(!config.m2m_check_path.is_empty());
}

// ── Smoke tests: dev-bypass feature ──────────────────────────────────────────

#[cfg(feature = "dev-bypass")]
mod dev_bypass_tests {
    use super::*;

    #[tokio::test]
    async fn dev_bypass_headers_are_accepted() {
        let (state, _) = make_test_state(false);
        let app = Router::new()
            .route(
                "/protected",
                get(|c: AuthClaims| async move { c.sub.clone() }),
            )
            .with_state(state);

        let resp = app
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/protected")
                    .header("X-User-Id", "dev-user-42")
                    .header("X-User-Role", "admin")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(body_string(resp).await, "dev-user-42");
    }

    #[tokio::test]
    async fn dev_bypass_without_user_id_falls_through_to_jwt() {
        let (state, _) = make_test_state(false);
        let app = Router::new()
            .route("/protected", get(|_: AuthClaims| async { "ok" }))
            .with_state(state);

        // Only X-User-Role, no X-User-Id — should NOT bypass
        let resp = app
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/protected")
                    .header("X-User-Role", "admin")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        // Falls through to JWT validation, which rejects (no Authorization header)
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }
}
