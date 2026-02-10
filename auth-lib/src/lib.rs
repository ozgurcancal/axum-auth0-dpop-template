//! Reusable Auth0 + DPoP authentication library for Axum services.
//!
//! Provides:
//! - JWT validation (RS256 + JWKS auto-refresh)
//! - DPoP proof validation for mobile/interactive clients
//! - M2M client-credentials validation with configurable required scopes
//! - Outbound M2M token client with caching
//! - Example role/scope mapping (customize for your application)
//! - Optional `dev-bypass` feature for local development
//!
//! # Quick Start
//!
//! ```rust,no_run
//! use axum_auth0_dpop::auth::{AuthContext, AuthContextProvider, AuthClaims};
//!
//! #[derive(Clone)]
//! struct AppState {
//!     auth: AuthContext,
//! }
//!
//! impl AuthContextProvider for AppState {
//!     fn auth_context(&self) -> &AuthContext {
//!         &self.auth
//!     }
//! }
//! ```

pub mod auth;
pub mod config;
pub mod m2m_client;
pub mod roles;

pub use auth::{
    AccessTokenClaims, Auth0Config, AuthClaims, AuthContext, AuthContextProvider, AuthError,
    AuthRejection, DPoP, M2MAuthClaims, M2MTokenClaims,
};
pub use config::{ApiConfig, AuthRouteConfig};
pub use m2m_client::{M2MClientError, M2MTokenClient};
pub use roles::Role;
