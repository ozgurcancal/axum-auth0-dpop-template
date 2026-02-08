use auth_template_backend::auth::{AuthContext, AuthContextProvider, AuthError};

#[derive(Clone)]
pub struct AppState {
    auth: AuthContext,
}

impl AppState {
    pub fn new() -> Result<Self, AuthError> {
        Ok(Self {
            auth: AuthContext::from_env()?,
        })
    }

    pub fn auth(&self) -> &AuthContext {
        &self.auth
    }
}

impl AuthContextProvider for AppState {
    fn auth_context(&self) -> &AuthContext {
        self.auth()
    }
}
