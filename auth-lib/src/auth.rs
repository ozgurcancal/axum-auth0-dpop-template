//! Authentication module supporting:
//! - Mobile clients: PKCE + DPoP (interactive login)
//! - Server-to-server (M2M): Client credentials flow (no DPoP required)
//! - Dev bypass: Header-based auth for local development (behind `dev-bypass` feature)
//!
//! # Architecture
//!
//! Implement [`AuthContextProvider`] on your Axum application state to use the
//! [`AuthClaims`] and [`M2MAuthClaims`] extractors. This keeps the auth
//! library decoupled from your application's state type.
//!
//! ```rust,no_run
//! use axum_auth0_dpop::auth::{AuthContext, AuthContextProvider};
//!
//! #[derive(Clone)]
//! struct MyAppState {
//!     auth: AuthContext,
//! }
//!
//! impl AuthContextProvider for MyAppState {
//!     fn auth_context(&self) -> &AuthContext {
//!         &self.auth
//!     }
//! }
//! ```

use crate::config;
use axum::{
    async_trait,
    extract::FromRequestParts,
    http::{request::Parts, Method, StatusCode, Uri},
    response::IntoResponse,
};
use axum_extra::{
    extract::TypedHeader,
    headers::{
        authorization::Bearer, Authorization, Error as HeaderError, Header, HeaderName, HeaderValue,
    },
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chrono::{Duration, Utc};
use jsonwebtoken::{
    decode, decode_header,
    jwk::{AlgorithmParameters, Jwk, JwkSet},
    Algorithm, DecodingKey, TokenData, Validation,
};
use once_cell::sync::Lazy;
use reqwest::Client;
use serde::{Deserialize, Deserializer};
use serde_json::json;
use serde_with::skip_serializing_none;
use sha2::{Digest, Sha256};
use std::ops::Deref;
use std::{
    collections::{HashMap, HashSet},
    env,
    sync::{Arc, Mutex},
    time::{Duration as StdDuration, Instant},
};
use tokio::sync::RwLock;
use tracing::{debug, error, info, warn};

/// Trait that your Axum application state must implement so the auth
/// extractors can access the [`AuthContext`].
///
/// This keeps the library generic — you define the state type, the
/// library provides the extractors.
pub trait AuthContextProvider {
    /// Returns the authentication context used by request extractors.
    fn auth_context(&self) -> &AuthContext;
}

/// Core authentication context holding Auth0 config, HTTP client, JWKS
/// cache, and DPoP replay cache.
///
/// Create via [`AuthContext::new`], [`AuthContext::with_jwks`], or
/// [`AuthContext::from_env`].
#[derive(Clone)]
pub struct AuthContext {
    config: Auth0Config,
    client: Client,
    jwks: Arc<RwLock<Option<JwkSet>>>,
    replay_cache: Arc<Mutex<HashMap<String, Instant>>>,
    replay_window: StdDuration,
}

impl AuthContext {
    /// Creates an auth context with an empty JWKS cache.
    pub fn new(config: Auth0Config) -> Result<Self, AuthError> {
        Ok(Self {
            client: Client::builder()
                .build()
                .map_err(|err| AuthError::Configuration(err.to_string()))?,
            jwks: Arc::new(RwLock::new(None)),
            replay_cache: Arc::new(Mutex::new(HashMap::new())),
            replay_window: StdDuration::from_secs(300),
            config,
        })
    }

    /// Creates an auth context with a pre-seeded JWKS cache.
    pub fn with_jwks(config: Auth0Config, jwks: JwkSet) -> Result<Self, AuthError> {
        Ok(Self {
            client: Client::builder()
                .build()
                .map_err(|err| AuthError::Configuration(err.to_string()))?,
            jwks: Arc::new(RwLock::new(Some(jwks))),
            replay_cache: Arc::new(Mutex::new(HashMap::new())),
            replay_window: StdDuration::from_secs(300),
            config,
        })
    }

    /// Creates an auth context from environment-based configuration.
    pub fn from_env() -> Result<Self, AuthError> {
        let config = Auth0Config::from_env().map_err(AuthError::Configuration)?;
        Self::new(config)
    }

    /// Returns a reference to the inner [`Auth0Config`].
    pub fn config(&self) -> &Auth0Config {
        &self.config
    }

    /// Validates a request from mobile clients (PKCE + DPoP flow).
    /// Requires DPoP proof if the token contains a `cnf` claim.
    pub async fn validate_request(
        &self,
        token: &str,
        method: &Method,
        uri: &Uri,
        dpop_header: Option<&DPoP>,
    ) -> Result<AccessTokenClaims, AuthError> {
        let token_data = self.decode_token(token).await?;

        if let Some(cnf) = &token_data.claims.cnf {
            let expected_jkt = cnf
                .jkt
                .as_deref()
                .ok_or(AuthError::MissingConfirmationThumbprint)?;
            let dpop = dpop_header.ok_or(AuthError::MissingDpop)?;
            self.validate_dpop_proof(dpop, method, uri, expected_jkt, token)
                .await?;
        }

        Ok(token_data.claims)
    }

    /// Validates a request from M2M clients (client credentials flow).
    /// No DPoP required; validates `gty=client-credentials` and required scopes.
    pub async fn validate_m2m_request(&self, token: &str) -> Result<M2MTokenClaims, AuthError> {
        let token_data = self.decode_m2m_token(token).await?;
        let claims = &token_data.claims;
        let required_scope = &self.config.m2m_required_scope;

        if claims.gty.as_deref() != Some("client-credentials") {
            warn!(
                gty = ?claims.gty,
                "M2M token missing client-credentials grant type"
            );
            return Err(AuthError::InvalidM2MToken(
                "Token must use client-credentials grant type".into(),
            ));
        }

        let has_scope = claims
            .scope
            .as_ref()
            .map(|s| s.split_whitespace().any(|scope| scope == required_scope))
            .unwrap_or(false);

        if !has_scope {
            warn!(
                required = %required_scope,
                actual = ?claims.scope,
                "M2M token missing required scope"
            );
            return Err(AuthError::InsufficientScope(required_scope.to_string()));
        }

        info!(
            sub = %claims.sub,
            azp = ?claims.azp,
            "M2M request validated successfully"
        );

        Ok(token_data.claims)
    }

    /// Decodes and validates an M2M access token.
    async fn decode_m2m_token(&self, token: &str) -> Result<TokenData<M2MTokenClaims>, AuthError> {
        let header = decode_header(token).map_err(AuthError::InvalidToken)?;
        let kid = header.kid.ok_or(AuthError::MissingKid)?;

        let jwk = self.fetch_jwk(&kid).await?;
        let decoding_key = DecodingKey::from_jwk(&jwk).map_err(AuthError::InvalidJwk)?;

        let mut validation = Validation::new(Algorithm::RS256);
        validation.set_issuer(&[self.config.issuer.clone()]);
        validation.validate_aud = false; // M2M tokens: audience checked via scope
        validation.validate_exp = true;
        validation.leeway = self.config.leeway.num_seconds() as u64;

        decode::<M2MTokenClaims>(token, &decoding_key, &validation).map_err(AuthError::InvalidToken)
    }

    /// Decodes and validates an end-user access token.
    async fn decode_token(&self, token: &str) -> Result<TokenData<AccessTokenClaims>, AuthError> {
        let header = decode_header(token).map_err(AuthError::InvalidToken)?;
        let kid = header.kid.ok_or(AuthError::MissingKid)?;

        let jwk = self.fetch_jwk(&kid).await?;
        let decoding_key = DecodingKey::from_jwk(&jwk).map_err(AuthError::InvalidJwk)?;

        let mut validation = Validation::new(Algorithm::RS256);
        validation.set_issuer(&[self.config.issuer.clone()]);
        validation.validate_exp = true;
        validation.leeway = self.config.leeway.num_seconds() as u64;

        // Audience validation — configurable via Auth0Config
        if self.config.validate_audience {
            if let Some(ref aud) = self.config.audience {
                validation.set_audience(&[aud]);
            }
        } else {
            validation.validate_aud = false;
        }

        decode::<AccessTokenClaims>(token, &decoding_key, &validation)
            .map_err(AuthError::InvalidToken)
    }

    /// Resolves the JWK for a token `kid`, refreshing JWKS on cache miss.
    async fn fetch_jwk(&self, kid: &str) -> Result<Jwk, AuthError> {
        if let Some(jwk) = self.lookup_jwk(kid).await {
            return Ok(jwk);
        }

        debug!(%kid, "JWK not found in cache, refreshing JWKS");
        self.refresh_jwks().await?;
        let jwk = self.lookup_jwk(kid).await;
        if jwk.is_none() {
            error!(%kid, "JWK still missing after JWKS refresh");
        }
        jwk.ok_or(AuthError::JwkNotFound(kid.to_string()))
    }

    /// Looks up a JWK by `kid` in the in-memory JWKS cache.
    async fn lookup_jwk(&self, kid: &str) -> Option<Jwk> {
        let guard = self.jwks.read().await;
        guard
            .as_ref()
            .and_then(|set| {
                set.keys
                    .iter()
                    .find(|jwk| jwk.common.key_id.as_deref() == Some(kid))
            })
            .cloned()
    }

    /// Refreshes the in-memory JWKS cache from Auth0.
    async fn refresh_jwks(&self) -> Result<(), AuthError> {
        let url = format!(
            "https://{}/.well-known/jwks.json",
            self.config.domain.trim_end_matches('/')
        );
        debug!(%url, "Refreshing JWKS");
        let response = self.client.get(&url).send().await.map_err(|err| {
            let message = err.to_string();
            error!(%url, error = %message, "Failed to fetch JWKS");
            AuthError::JwksFetch(message)
        })?;
        let set = response.json::<JwkSet>().await.map_err(|err| {
            let message = err.to_string();
            error!(%url, error = %message, "Failed to parse JWKS response");
            AuthError::JwksFetch(message)
        })?;

        let mut guard = self.jwks.write().await;
        debug!("JWKS cache updated ({} keys)", set.keys.len());
        *guard = Some(set);
        Ok(())
    }

    /// Fully validates a DPoP proof against method, URI, token binding, and replay checks.
    async fn validate_dpop_proof(
        &self,
        dpop: &DPoP,
        method: &Method,
        uri: &Uri,
        expected_jkt: &str,
        token: &str,
    ) -> Result<(), AuthError> {
        let header = decode_header(&dpop.0).map_err(|err| {
            AuthError::InvalidDpop(format!("Failed to decode DPoP header: {err}"))
        })?;

        if header.typ.as_deref() != Some("dpop+jwt") {
            return Err(AuthError::InvalidDpop("Missing dpop+jwt typ".into()));
        }

        let jwk = header
            .jwk
            .ok_or_else(|| AuthError::InvalidDpop("Missing JWK in proof header".into()))?;

        let algorithm = header.alg;

        let decoding_key = DecodingKey::from_jwk(&jwk)
            .map_err(|err| AuthError::InvalidDpop(format!("Invalid DPoP JWK: {err}")))?;
        let mut validation = Validation::new(algorithm);
        validation.required_spec_claims = HashSet::from([
            "htu".to_string(),
            "htm".to_string(),
            "iat".to_string(),
            "jti".to_string(),
        ]);
        validation.validate_exp = false;
        validation.validate_aud = false;
        validation.iss = None;

        let proof = decode::<DpopClaims>(&dpop.0, &decoding_key, &validation)
            .map_err(|err| AuthError::InvalidDpop(format!("Invalid DPoP proof: {err}")))?;

        let expected_htus = self.expected_htu_variants(uri);
        if proof.claims.htm.to_uppercase() != method.as_str().to_uppercase() {
            warn!(
                expected = %method,
                actual = %proof.claims.htm,
                "DPoP htm mismatch"
            );
            return Err(AuthError::InvalidDpop(format!(
                "DPoP htm mismatch. expected {}, got {}",
                method, proof.claims.htm
            )));
        }

        if !expected_htus.iter().any(|htu| htu == &proof.claims.htu) {
            warn!(
                expected = ?expected_htus,
                actual = %proof.claims.htu,
                "DPoP htu mismatch"
            );
            return Err(AuthError::InvalidDpop(format!(
                "DPoP htu mismatch. expected one of {:?}, got {}",
                expected_htus, proof.claims.htu
            )));
        }

        self.ensure_iat_fresh(proof.claims.iat)?;
        self.ensure_jti_unique(&proof.claims.jti)?;
        self.ensure_thumbprint(&jwk, expected_jkt)?;
        self.ensure_ath_binding(&proof.claims.ath, token)?;

        Ok(())
    }

    /// Computes accepted `htu` variants for DPoP validation.
    fn expected_htu_variants(&self, uri: &Uri) -> Vec<String> {
        expected_htu_variants(&self.config.api_base, self.config.api_port, uri)
    }

    /// Ensures DPoP `iat` falls within the allowed freshness window.
    fn ensure_iat_fresh(&self, iat: i64) -> Result<(), AuthError> {
        let issued = chrono::DateTime::<chrono::Utc>::from_timestamp(iat, 0)
            .ok_or_else(|| AuthError::InvalidDpop("Invalid iat timestamp".into()))?;
        let delta = Utc::now() - issued;
        if delta > Duration::seconds(300) || delta < Duration::seconds(-60) {
            warn!(
                iat = iat,
                skew_seconds = delta.num_seconds(),
                "DPoP proof outside acceptable time window"
            );
            return Err(AuthError::InvalidDpop(
                "DPoP proof outside acceptable time window".into(),
            ));
        }
        Ok(())
    }

    /// Enforces DPoP replay protection using the proof `jti`.
    fn ensure_jti_unique(&self, jti: &str) -> Result<(), AuthError> {
        let mut cache = self
            .replay_cache
            .lock()
            .map_err(|_| AuthError::InvalidDpop("Replay cache poisoned".into()))?;

        cache.retain(|_, instant| instant.elapsed() < self.replay_window);

        if cache.contains_key(jti) {
            warn!(%jti, "DPoP proof replay detected");
            return Err(AuthError::InvalidDpop("DPoP proof replay detected".into()));
        }

        cache.insert(jti.to_string(), Instant::now());
        Ok(())
    }

    /// Ensures the proof JWK thumbprint matches token `cnf.jkt`.
    fn ensure_thumbprint(&self, jwk: &Jwk, expected_jkt: &str) -> Result<(), AuthError> {
        let thumbprint = jwk_thumbprint(jwk)?;
        if thumbprint != expected_jkt {
            warn!(
                expected = %expected_jkt,
                actual = %thumbprint,
                "DPoP jwk thumbprint mismatch with cnf.jkt"
            );
            return Err(AuthError::InvalidDpop(
                "DPoP jwk thumbprint mismatch with cnf.jkt".into(),
            ));
        }
        Ok(())
    }

    /// Verifies optional `ath` binding against the presented access token.
    fn ensure_ath_binding(&self, ath: &Option<String>, token: &str) -> Result<(), AuthError> {
        if let Some(expected_ath) = ath {
            let digest = Sha256::digest(token.as_bytes());
            let actual_ath = URL_SAFE_NO_PAD.encode(digest);
            if &actual_ath != expected_ath {
                warn!(
                    expected = %expected_ath,
                    actual = %actual_ath,
                    "DPoP ath mismatch with access token hash"
                );
                return Err(AuthError::InvalidDpop(
                    "DPoP ath mismatch with access token hash".into(),
                ));
            }
        }
        Ok(())
    }
}

// ── Claims ───────────────────────────────────────────────────────────────────

/// Claims from mobile/interactive client tokens (PKCE + DPoP flow).
#[derive(Debug, Deserialize)]
#[allow(dead_code)]
pub struct AccessTokenClaims {
    pub sub: String,
    pub iss: String,
    /// Audience: Auth0 may return as string or array.
    #[serde(deserialize_with = "deserialize_audience")]
    pub aud: String,
    #[serde(default)]
    pub scope: Option<String>,
    pub exp: i64,
    #[serde(default)]
    pub cnf: Option<Confirmation>,
}

/// Claims from M2M tokens (client credentials flow).
///
/// Auth0 M2M tokens include `gty=client-credentials` and `azp` (authorized party).
#[derive(Debug, Deserialize, Clone)]
#[allow(dead_code)]
pub struct M2MTokenClaims {
    /// Subject: typically the M2M application's `client_id@clients`.
    pub sub: String,
    /// Issuer: Auth0 tenant URL.
    pub iss: String,
    /// Audience: Auth0 may return as string or array.
    #[serde(deserialize_with = "deserialize_audience")]
    pub aud: String,
    /// Scopes granted to this M2M application.
    #[serde(default)]
    pub scope: Option<String>,
    /// Expiration timestamp.
    pub exp: i64,
    /// Grant type: should be `"client-credentials"` for M2M.
    #[serde(default)]
    pub gty: Option<String>,
    /// Authorized party: the client_id of the M2M application.
    #[serde(default)]
    pub azp: Option<String>,
}

/// Deserialize audience from either a string or an array of strings.
fn deserialize_audience<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum AudienceValue {
        Single(String),
        Multiple(Vec<String>),
    }

    match AudienceValue::deserialize(deserializer)? {
        AudienceValue::Single(s) => Ok(s),
        AudienceValue::Multiple(v) => v
            .into_iter()
            .next()
            .ok_or_else(|| serde::de::Error::custom("empty audience array")),
    }
}

/// Token confirmation claim containing the DPoP key thumbprint.
#[skip_serializing_none]
#[derive(Debug, Deserialize)]
pub struct Confirmation {
    #[serde(default)]
    pub jkt: Option<String>,
}

#[derive(Debug, Deserialize)]
struct DpopClaims {
    pub htu: String,
    pub htm: String,
    pub iat: i64,
    pub jti: String,
    #[serde(default)]
    pub ath: Option<String>,
}

// ── Error types ──────────────────────────────────────────────────────────────

/// Authentication errors produced during token validation.
#[derive(Debug)]
pub enum AuthError {
    /// Invalid or incomplete Auth0 configuration.
    Configuration(String),
    /// Token header missing `kid` claim.
    MissingKid,
    /// JWK with the specified `kid` not found in JWKS.
    JwkNotFound(String),
    /// Failed to fetch JWKS from Auth0.
    JwksFetch(String),
    /// Token decoding/validation failed.
    InvalidToken(jsonwebtoken::errors::Error),
    /// JWK could not be used for decoding.
    InvalidJwk(jsonwebtoken::errors::Error),
    /// Token has DPoP binding but no DPoP proof header.
    MissingDpop,
    /// Token `cnf` claim is present but `jkt` (thumbprint) is missing.
    MissingConfirmationThumbprint,
    /// DPoP proof validation failed.
    InvalidDpop(String),
    /// M2M token validation failed.
    InvalidM2MToken(String),
    /// Token lacks a required scope.
    InsufficientScope(String),
}

impl AuthError {
    /// Maps auth errors to their HTTP response status.
    pub fn status_code(&self) -> StatusCode {
        match self {
            AuthError::MissingKid
            | AuthError::JwkNotFound(_)
            | AuthError::InvalidToken(_)
            | AuthError::InvalidJwk(_)
            | AuthError::MissingDpop
            | AuthError::MissingConfirmationThumbprint
            | AuthError::InvalidDpop(_)
            | AuthError::InvalidM2MToken(_) => StatusCode::UNAUTHORIZED,
            AuthError::InsufficientScope(_) => StatusCode::FORBIDDEN,
            AuthError::JwksFetch(_) | AuthError::Configuration(_) => {
                StatusCode::INTERNAL_SERVER_ERROR
            }
        }
    }

    /// Produces a detailed internal message for logs (never sent to clients).
    fn log_detail_message(&self) -> String {
        match self {
            AuthError::Configuration(msg) => format!("Auth configuration error: {msg}"),
            AuthError::MissingKid => "No key id (kid) present in token header".into(),
            AuthError::JwkNotFound(kid) => format!("Unable to locate JWK for kid={kid}"),
            AuthError::JwksFetch(msg) => format!("Failed to fetch JWKS: {msg}"),
            AuthError::InvalidToken(err) => format!("Invalid access token: {err}"),
            AuthError::InvalidJwk(err) => format!("Invalid JWK: {err}"),
            AuthError::MissingDpop => "DPoP proof required for this token".into(),
            AuthError::MissingConfirmationThumbprint => {
                "Missing cnf.jkt for DPoP-bound access token".into()
            }
            AuthError::InvalidDpop(msg) => format!("Invalid DPoP proof: {msg}"),
            AuthError::InvalidM2MToken(msg) => format!("Invalid M2M token: {msg}"),
            AuthError::InsufficientScope(scope) => {
                format!("Token missing required scope: {scope}")
            }
        }
    }
}

impl std::fmt::Display for AuthError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.log_detail_message())
    }
}

impl std::error::Error for AuthError {}

/// Rejection type returned by auth extractors.
#[derive(Debug)]
pub enum AuthRejection {
    /// No `Authorization` header present.
    MissingAuthorization,
    /// `Authorization` header is malformed.
    InvalidAuthorization(String),
    /// `DPoP` header is malformed.
    InvalidDpopHeader(String),
    /// Auth validation failed.
    Auth(AuthError),
    /// Feature or validation is disabled for this service.
    Disabled(String),
}

impl From<AuthError> for AuthRejection {
    fn from(value: AuthError) -> Self {
        Self::Auth(value)
    }
}

impl IntoResponse for AuthRejection {
    /// Renders a **redacted** HTTP error response.
    ///
    /// Internal error details are only written to logs — the client receives
    /// a generic message like "Unauthorized" or "Forbidden".
    fn into_response(self) -> axum::response::Response {
        let (status, detail) = match self {
            AuthRejection::MissingAuthorization => (
                StatusCode::UNAUTHORIZED,
                "Missing Authorization header".to_string(),
            ),
            AuthRejection::InvalidAuthorization(message) => (
                StatusCode::UNAUTHORIZED,
                format!("Invalid Authorization header: {message}"),
            ),
            AuthRejection::InvalidDpopHeader(message) => (
                StatusCode::UNAUTHORIZED,
                format!("Invalid DPoP header: {message}"),
            ),
            AuthRejection::Disabled(message) => (StatusCode::FORBIDDEN, message),
            AuthRejection::Auth(err) => (err.status_code(), err.log_detail_message()),
        };

        let body = generic_error_message(status);
        if status.is_server_error() {
            error!(status = %status, detail = %detail, "Authentication request failed");
        } else {
            warn!(status = %status, detail = %detail, "Authentication request rejected");
        }

        (status, body).into_response()
    }
}

/// Returns a generic client-facing error body for an auth status code.
fn generic_error_message(status: StatusCode) -> &'static str {
    if status == StatusCode::FORBIDDEN {
        "Forbidden"
    } else if status.is_server_error() {
        "Authentication service unavailable"
    } else {
        "Unauthorized"
    }
}

// ── Extractors ───────────────────────────────────────────────────────────────

/// Extractor for mobile/interactive client auth (PKCE + DPoP).
///
/// In `dev-bypass` mode, falls back to `X-User-Id` / `X-User-Role` headers.
pub struct AuthClaims(pub AccessTokenClaims);

impl Deref for AuthClaims {
    type Target = AccessTokenClaims;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

#[async_trait]
impl<S> FromRequestParts<S> for AuthClaims
where
    S: AuthContextProvider + Send + Sync,
{
    type Rejection = AuthRejection;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        #[cfg(feature = "dev-bypass")]
        {
            if let Some(claims) = try_dev_bypass(parts) {
                return Ok(Self(claims));
            }
        }

        let method = parts.method.clone();
        let uri = parts.uri.clone();

        let TypedHeader(Authorization(bearer)) =
            TypedHeader::<Authorization<Bearer>>::from_request_parts(parts, state)
                .await
                .map_err(|rejection| {
                    if rejection.is_missing() {
                        AuthRejection::MissingAuthorization
                    } else {
                        AuthRejection::InvalidAuthorization(rejection.to_string())
                    }
                })?;

        let dpop = match TypedHeader::<DPoP>::from_request_parts(parts, state).await {
            Ok(TypedHeader(dpop)) => Some(dpop),
            Err(rejection) if rejection.is_missing() => None,
            Err(rejection) => {
                return Err(AuthRejection::InvalidDpopHeader(rejection.to_string()));
            }
        };

        let claims = state
            .auth_context()
            .validate_request(bearer.token(), &method, &uri, dpop.as_ref())
            .await
            .map_err(AuthRejection::from)?;

        Ok(Self(claims))
    }
}

/// Extractor for M2M (machine-to-machine) authentication.
pub struct M2MAuthClaims(pub M2MTokenClaims);

impl Deref for M2MAuthClaims {
    type Target = M2MTokenClaims;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

#[async_trait]
impl<S> FromRequestParts<S> for M2MAuthClaims
where
    S: AuthContextProvider + Send + Sync,
{
    type Rejection = AuthRejection;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let auth_ctx = state.auth_context();

        // Check if M2M validation is enabled
        if !auth_ctx.config.m2m_validation_enabled {
            return Err(AuthRejection::Disabled(
                "M2M validation is disabled for this service".into(),
            ));
        }

        let TypedHeader(Authorization(bearer)) =
            TypedHeader::<Authorization<Bearer>>::from_request_parts(parts, state)
                .await
                .map_err(|rejection| {
                    if rejection.is_missing() {
                        AuthRejection::MissingAuthorization
                    } else {
                        AuthRejection::InvalidAuthorization(rejection.to_string())
                    }
                })?;

        let claims = auth_ctx
            .validate_m2m_request(bearer.token())
            .await
            .map_err(AuthRejection::from)?;

        Ok(Self(claims))
    }
}

// ── Dev bypass helper ────────────────────────────────────────────────────────

/// When `dev-bypass` feature is active, extracts auth from `X-User-Id` / `X-User-Role` headers.
/// Returns `None` if headers are absent, causing fallback to real JWT validation.
#[cfg(feature = "dev-bypass")]
fn try_dev_bypass(parts: &Parts) -> Option<AccessTokenClaims> {
    let user_id = parts
        .headers
        .get("X-User-Id")
        .and_then(|v| v.to_str().ok())?;
    let role = parts
        .headers
        .get("X-User-Role")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("user");

    debug!(
        user_id = %user_id,
        role = %role,
        "Dev bypass: authenticated via X-User headers"
    );

    Some(AccessTokenClaims {
        sub: user_id.to_string(),
        iss: "dev-bypass".to_string(),
        aud: "dev-bypass".to_string(),
        scope: Some(crate::roles::scopes_for_role(role).to_string()),
        exp: Utc::now().timestamp() + 3600,
        cnf: None,
    })
}

// ── DPoP header ──────────────────────────────────────────────────────────────

/// DPoP proof header extractor.
pub struct DPoP(pub String);

impl Header for DPoP {
    fn name() -> &'static HeaderName {
        static NAME: Lazy<HeaderName> = Lazy::new(|| HeaderName::from_static("dpop"));
        &NAME
    }

    fn decode<'i, I>(values: &mut I) -> Result<Self, HeaderError>
    where
        I: Iterator<Item = &'i HeaderValue>,
    {
        if let Some(value) = values.next() {
            let decoded = value.to_str().map_err(|_| HeaderError::invalid())?;
            Ok(Self(decoded.to_string()))
        } else {
            Err(HeaderError::invalid())
        }
    }

    fn encode<E>(&self, values: &mut E)
    where
        E: Extend<HeaderValue>,
    {
        if let Ok(value) = HeaderValue::from_str(&self.0) {
            values.extend(std::iter::once(value));
        }
    }
}

// ── Auth0 config ─────────────────────────────────────────────────────────────

/// Auth0 configuration for token validation.
///
/// Use [`Auth0Config::new`] for explicit construction or
/// [`Auth0Config::from_env`] to load from environment variables.
#[derive(Clone, Debug)]
pub struct Auth0Config {
    domain: String,
    issuer: String,
    audience: Option<String>,
    validate_audience: bool,
    api_base: String,
    api_port: u16,
    m2m_required_scope: String,
    m2m_validation_enabled: bool,
    leeway: Duration,
}

impl Auth0Config {
    /// Builds and validates an Auth0 config from explicit values.
    ///
    /// # Arguments
    ///
    /// * `domain` — Auth0 tenant domain (e.g. `your-tenant.us.auth0.com`)
    /// * `issuer` — Token issuer URL (e.g. `https://your-tenant.us.auth0.com/`)
    /// * `audience` — Optional API identifier for audience validation
    /// * `validate_audience` — Whether to validate the `aud` claim
    /// * `api_base` — Public base URL for DPoP `htu` matching
    /// * `api_port` — Public port
    /// * `m2m_required_scope` — Required scope for M2M token validation
    /// * `m2m_validation_enabled` — Whether M2M validation endpoint is active
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        domain: impl Into<String>,
        issuer: impl Into<String>,
        audience: Option<String>,
        validate_audience: bool,
        api_base: impl Into<String>,
        api_port: u16,
        m2m_required_scope: impl Into<String>,
        m2m_validation_enabled: bool,
    ) -> Result<Self, String> {
        let domain = domain.into().trim().trim_end_matches('/').to_string();
        if domain.is_empty() {
            return Err("AUTH0_DOMAIN cannot be empty".to_string());
        }

        let issuer = issuer.into().trim().to_string();
        if issuer.is_empty() {
            return Err("AUTH0_ISSUER cannot be empty".to_string());
        }

        let api_base = api_base.into().trim().trim_end_matches('/').to_string();
        if api_base.is_empty() {
            return Err("API base URL cannot be empty".to_string());
        }

        let m2m_required_scope = m2m_required_scope.into().trim().to_string();
        if m2m_required_scope.is_empty() {
            return Err("M2M_REQUIRED_SCOPE cannot be empty".to_string());
        }

        // Validate audience if provided and validation is enabled
        if validate_audience {
            if let Some(ref aud) = audience {
                if aud.is_empty() {
                    return Err("AUTH0_AUDIENCE cannot be empty when validation is enabled".into());
                }
                if aud.contains("/api/v2/") {
                    return Err(
                        "AUTH0_AUDIENCE must be your custom API identifier, not the Management API"
                            .into(),
                    );
                }
            }
        }

        Ok(Self {
            domain,
            issuer,
            audience,
            validate_audience,
            api_base,
            api_port,
            m2m_required_scope,
            m2m_validation_enabled,
            leeway: Duration::seconds(30),
        })
    }

    /// Builds Auth0 config from environment variables and shared API config.
    ///
    /// # Environment Variables
    ///
    /// | Variable                | Required | Default              |
    /// |-------------------------|----------|----------------------|
    /// | `AUTH0_DOMAIN`          | Yes      | —                    |
    /// | `AUTH0_ISSUER`          | No       | `https://{domain}/`  |
    /// | `AUTH0_AUDIENCE`        | No       | —                    |
    /// | `VALIDATE_AUDIENCE`     | No       | `true`               |
    /// | `M2M_REQUIRED_SCOPE`   | No       | `write:events`       |
    /// | `ENABLE_M2M_VALIDATION`| No       | `false`              |
    pub fn from_env() -> Result<Self, String> {
        let domain = env::var("AUTH0_DOMAIN").map_err(|_| "AUTH0_DOMAIN not set")?;
        let issuer = env::var("AUTH0_ISSUER")
            .unwrap_or_else(|_| format!("https://{}/", domain.trim_end_matches('/')));

        let audience = env::var("AUTH0_AUDIENCE").ok().filter(|s| !s.is_empty());

        let validate_audience = env::var("VALIDATE_AUDIENCE")
            .map(|v| v.to_lowercase() != "false" && v != "0")
            .unwrap_or(true); // Default: enabled

        let m2m_required_scope = env::var("M2M_REQUIRED_SCOPE")
            .unwrap_or_else(|_| "write:events".to_string())
            .trim()
            .to_string();

        let m2m_validation_enabled = env::var("ENABLE_M2M_VALIDATION")
            .map(|v| v.to_lowercase() == "true" || v == "1")
            .unwrap_or(false);

        let api_config =
            config::load_api_config().map_err(|err| format!("API configuration error: {err}"))?;
        Self::new(
            domain,
            issuer,
            audience,
            validate_audience,
            api_config.base_url,
            api_config.public_port,
            m2m_required_scope,
            m2m_validation_enabled,
        )
    }

    /// Returns true if M2M validation is enabled.
    pub fn m2m_validation_enabled(&self) -> bool {
        self.m2m_validation_enabled
    }
}

// ── Helpers ──────────────────────────────────────────────────────────────────

/// Generates allowed canonical `htu` values for a target request URI.
pub fn expected_htu_variants(api_base: &str, api_port: u16, uri: &Uri) -> Vec<String> {
    let base = api_base.trim_end_matches('/');
    let path = uri
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| uri.path().to_string());

    let canonical = format!("{base}{path}");
    let mut variants = vec![canonical.clone()];

    let has_explicit_port = base
        .split("://")
        .nth(1)
        .and_then(|rest| rest.rsplit_once(':'))
        .and_then(|(_, port_str)| port_str.parse::<u16>().ok())
        .is_some();

    let has_default_port = (base.starts_with("https://") && api_port == 443)
        || (base.starts_with("http://") && api_port == 80);

    if !has_explicit_port && has_default_port {
        let with_port = format!("{base}:{api_port}{path}");
        if with_port != canonical {
            variants.push(with_port);
        }
    }

    variants
}

/// Computes a base64url SHA-256 thumbprint for supported JWK types.
pub fn jwk_thumbprint(jwk: &Jwk) -> Result<String, AuthError> {
    match &jwk.algorithm {
        AlgorithmParameters::EllipticCurve(ec) => {
            let canonical = json!({
                "crv": ec.curve,
                "kty": "EC",
                "x": ec.x,
                "y": ec.y,
            })
            .to_string();
            let digest = Sha256::digest(canonical.as_bytes());
            Ok(URL_SAFE_NO_PAD.encode(digest))
        }
        AlgorithmParameters::RSA(rsa) => {
            let canonical = json!({
                "e": rsa.e,
                "kty": "RSA",
                "n": rsa.n,
            })
            .to_string();
            let digest = Sha256::digest(canonical.as_bytes());
            Ok(URL_SAFE_NO_PAD.encode(digest))
        }
        AlgorithmParameters::OctetKey(_) => Err(AuthError::InvalidDpop(
            "Symmetric keys are not supported for DPoP".into(),
        )),
        _ => Err(AuthError::InvalidDpop(
            "Unsupported JWK type for DPoP".into(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::to_bytes, http::Uri, response::IntoResponse};

    #[test]
    fn expected_htu_adds_default_https_port_variant() {
        let uri: Uri = "/events?foo=bar".parse().unwrap();
        let variants = expected_htu_variants("https://api.example.com", 443, &uri);
        assert!(variants.contains(&"https://api.example.com/events?foo=bar".to_string()));
        assert!(variants.contains(&"https://api.example.com:443/events?foo=bar".to_string()));
    }

    #[test]
    fn expected_htu_keeps_explicit_port() {
        let uri: Uri = "/health".parse().unwrap();
        let variants = expected_htu_variants("https://api.example.com:8443", 8443, &uri);
        assert_eq!(
            variants,
            vec!["https://api.example.com:8443/health".to_string()]
        );
    }

    #[test]
    fn insufficient_scope_maps_to_forbidden() {
        let response =
            AuthRejection::Auth(AuthError::InsufficientScope("write:events".to_string()))
                .into_response();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[test]
    fn invalid_dpop_maps_to_unauthorized() {
        let response =
            AuthRejection::Auth(AuthError::InvalidDpop("invalid".to_string())).into_response();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn rejection_body_is_generic_for_invalid_dpop() {
        let response = AuthRejection::Auth(AuthError::InvalidDpop("internal details".to_string()))
            .into_response();
        let body = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("response body");
        let text = String::from_utf8(body.to_vec()).expect("utf8");
        assert_eq!(text, "Unauthorized");
    }
}
