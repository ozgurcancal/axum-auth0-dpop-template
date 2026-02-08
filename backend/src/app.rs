use crate::auth::{AuthContext, AuthError};

#[derive(Clone)]
pub(crate) struct AppState {
    auth: AuthContext,
}

impl AppState {
    pub(crate) fn new() -> Result<Self, AuthError> {
        Ok(Self {
            auth: AuthContext::new()?,
        })
    }

    pub(crate) fn auth(&self) -> &AuthContext {
        &self.auth
    }
}
