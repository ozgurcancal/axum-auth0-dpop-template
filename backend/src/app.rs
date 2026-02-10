use axum_auth0_dpop::{AuthContext, AuthContextProvider, AuthError};

/// Example application state demonstrating `AuthContextProvider` implementation.
///
/// Your application should define its own state type and implement
/// [`AuthContextProvider`] to provide the auth context to extractors.
#[derive(Clone)]
pub(crate) struct AppState {
    auth: AuthContext,
}

impl AppState {
    pub(crate) fn new() -> Result<Self, AuthError> {
        Ok(Self {
            auth: AuthContext::from_env()?,
        })
    }
}

impl AuthContextProvider for AppState {
    fn auth_context(&self) -> &AuthContext {
        &self.auth
    }
}
