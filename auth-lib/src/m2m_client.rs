//! M2M Token Client for requesting access tokens from Auth0 using client credentials flow.
//!
//! This module provides a thread-safe token client that:
//! - Requests M2M tokens from Auth0 via OAuth2 client credentials flow
//! - Caches tokens in memory with automatic refresh before expiry
//! - Handles token request errors gracefully
//!
//! # Example
//!
//! ```rust,no_run
//! use axum_auth0_dpop::m2m_client::M2MTokenClient;
//!
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! let client = M2MTokenClient::from_env()?;
//! let token = client.get_token().await?;
//! // Use token in Authorization header for outbound requests
//! # Ok(())
//! # }
//! ```

use reqwest::Client;
use serde::{Deserialize, Serialize};
use std::env;
use std::sync::Arc;
use tokio::sync::RwLock;
use tracing::{debug, error, info};

/// Errors that can occur when using the M2M token client.
#[derive(Debug)]
pub enum M2MClientError {
    /// Missing or invalid configuration (e.g. environment variable not set).
    Configuration(String),
    /// Auth0 token endpoint returned an error.
    TokenRequest(String),
    /// Auth0 response could not be deserialized.
    InvalidResponse(String),
}

impl std::fmt::Display for M2MClientError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            M2MClientError::Configuration(msg) => write!(f, "Configuration error: {}", msg),
            M2MClientError::TokenRequest(msg) => write!(f, "Token request failed: {}", msg),
            M2MClientError::InvalidResponse(msg) => write!(f, "Invalid response: {}", msg),
        }
    }
}

impl std::error::Error for M2MClientError {}

/// Request body for Auth0 token endpoint.
#[derive(Serialize)]
struct TokenRequest {
    grant_type: String,
    client_id: String,
    client_secret: String,
    audience: String,
}

/// Response from Auth0 token endpoint.
#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    expires_in: i64,
}

/// Cached token with expiration timestamp.
struct CachedToken {
    access_token: String,
    expires_at: i64,
}

/// M2M Token Client for requesting and caching Auth0 M2M tokens.
///
/// This client handles the OAuth2 client credentials flow and maintains
/// an in-memory cache of tokens with automatic refresh before expiry.
///
/// # Construction
///
/// Use [`M2MTokenClient::new`] for explicit configuration or
/// [`M2MTokenClient::from_env`] to read from environment variables.
#[derive(Clone)]
pub struct M2MTokenClient {
    client: Client,
    domain: String,
    client_id: String,
    client_secret: String,
    audience: String,
    token_cache: Arc<RwLock<Option<CachedToken>>>,
}

impl M2MTokenClient {
    /// Creates a new M2M token client with explicit parameters.
    ///
    /// # Errors
    ///
    /// Returns `M2MClientError::Configuration` if any parameter is empty.
    pub fn new(
        domain: impl Into<String>,
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
        audience: impl Into<String>,
    ) -> Result<Self, M2MClientError> {
        let domain = domain.into();
        let client_id = client_id.into();
        let client_secret = client_secret.into();
        let audience = audience.into();

        if domain.is_empty() {
            return Err(M2MClientError::Configuration(
                "domain cannot be empty".into(),
            ));
        }
        if client_id.is_empty() {
            return Err(M2MClientError::Configuration(
                "client_id cannot be empty".into(),
            ));
        }
        if client_secret.is_empty() {
            return Err(M2MClientError::Configuration(
                "client_secret cannot be empty".into(),
            ));
        }
        if audience.is_empty() {
            return Err(M2MClientError::Configuration(
                "audience cannot be empty".into(),
            ));
        }

        Ok(Self {
            client: Client::new(),
            domain,
            client_id,
            client_secret,
            audience,
            token_cache: Arc::new(RwLock::new(None)),
        })
    }

    /// Creates a new M2M token client from environment variables.
    ///
    /// Required environment variables:
    /// - `AUTH0_DOMAIN`: Auth0 tenant domain
    /// - `AUTH0_M2M_CLIENT_ID`: M2M application client ID
    /// - `AUTH0_M2M_CLIENT_SECRET`: M2M application client secret
    /// - `AUTH0_M2M_AUDIENCE`: Target API identifier
    pub fn from_env() -> Result<Self, M2MClientError> {
        let domain = env::var("AUTH0_DOMAIN")
            .map_err(|_| M2MClientError::Configuration("AUTH0_DOMAIN not set".into()))?;
        let client_id = env::var("AUTH0_M2M_CLIENT_ID")
            .map_err(|_| M2MClientError::Configuration("AUTH0_M2M_CLIENT_ID not set".into()))?;
        let client_secret = env::var("AUTH0_M2M_CLIENT_SECRET")
            .map_err(|_| M2MClientError::Configuration("AUTH0_M2M_CLIENT_SECRET not set".into()))?;
        let audience = env::var("AUTH0_M2M_AUDIENCE").map_err(|_| {
            M2MClientError::Configuration(
                "AUTH0_M2M_AUDIENCE not set (target API identifier)".into(),
            )
        })?;

        Self::new(domain, client_id, client_secret, audience)
    }

    /// Gets an access token, using the cache if available and not expired.
    ///
    /// Cached tokens are returned if they have more than 5 minutes of
    /// remaining validity. Otherwise a fresh token is requested from Auth0.
    pub async fn get_token(&self) -> Result<String, M2MClientError> {
        {
            let cache = self.token_cache.read().await;
            if let Some(cached) = cache.as_ref() {
                let now = chrono::Utc::now().timestamp();
                let buffer_secs = 300; // 5 minutes
                if cached.expires_at - buffer_secs > now {
                    debug!("Returning cached M2M token");
                    return Ok(cached.access_token.clone());
                }
            }
        }

        debug!("Requesting new M2M token from Auth0");
        let response = self.request_new_token().await?;

        let expires_at = chrono::Utc::now().timestamp() + response.expires_in;
        let token = response.access_token.clone();

        {
            let mut cache = self.token_cache.write().await;
            *cache = Some(CachedToken {
                access_token: response.access_token,
                expires_at,
            });
        }

        info!("M2M token acquired successfully");
        Ok(token)
    }

    /// Requests a new token from Auth0 using client credentials flow.
    async fn request_new_token(&self) -> Result<TokenResponse, M2MClientError> {
        let url = format!("https://{}/oauth/token", self.domain.trim_end_matches('/'));

        let request_body = TokenRequest {
            grant_type: "client_credentials".to_string(),
            client_id: self.client_id.clone(),
            client_secret: self.client_secret.clone(),
            audience: self.audience.clone(),
        };

        let response = self
            .client
            .post(&url)
            .json(&request_body)
            .send()
            .await
            .map_err(|e| M2MClientError::TokenRequest(e.to_string()))?;

        if !response.status().is_success() {
            let status = response.status();
            let body = response.text().await.unwrap_or_default();
            error!(%status, %body, "M2M token request failed");
            return Err(M2MClientError::TokenRequest(format!(
                "Auth0 returned {}: {}",
                status, body
            )));
        }

        response
            .json::<TokenResponse>()
            .await
            .map_err(|e| M2MClientError::InvalidResponse(e.to_string()))
    }
}
