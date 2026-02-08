use std::env;

#[derive(Debug, Clone)]
pub struct AuthRouteConfig {
    pub mobile_check_path: String,
    pub m2m_check_path: String,
}

pub fn load_auth_route_config() -> Result<AuthRouteConfig, String> {
    let mobile_check_path = load_route_path("AUTH_MOBILE_CHECK_PATH", "/auth/mobile-check")?;
    let m2m_check_path = load_route_path("AUTH_M2M_CHECK_PATH", "/auth/m2m-check")?;

    if mobile_check_path == m2m_check_path {
        return Err("AUTH_MOBILE_CHECK_PATH and AUTH_M2M_CHECK_PATH must differ".to_string());
    }

    Ok(AuthRouteConfig {
        mobile_check_path,
        m2m_check_path,
    })
}

fn load_route_path(key: &str, default: &str) -> Result<String, String> {
    let value = env::var(key)
        .unwrap_or_else(|_| default.to_string())
        .trim()
        .to_string();

    if value.is_empty() {
        return Err(format!("{key} cannot be empty"));
    }
    if !value.starts_with('/') {
        return Err(format!("{key} must start with '/'"));
    }

    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use once_cell::sync::Lazy;
    use std::sync::Mutex;

    static ENV_GUARD: Lazy<Mutex<()>> = Lazy::new(|| Mutex::new(()));

    fn reset_env() {
        for key in ["AUTH_MOBILE_CHECK_PATH", "AUTH_M2M_CHECK_PATH"] {
            env::remove_var(key);
        }
    }

    #[test]
    fn load_auth_route_config_uses_defaults() {
        let _guard = ENV_GUARD.lock().expect("env lock");
        reset_env();

        let config = load_auth_route_config().expect("route config loads");
        assert_eq!(config.mobile_check_path, "/auth/mobile-check");
        assert_eq!(config.m2m_check_path, "/auth/m2m-check");
    }

    #[test]
    fn load_auth_route_config_rejects_invalid_path() {
        let _guard = ENV_GUARD.lock().expect("env lock");
        reset_env();
        env::set_var("AUTH_MOBILE_CHECK_PATH", "auth/mobile-check");

        let err = load_auth_route_config().expect_err("invalid path");
        assert!(
            err.contains("must start with '/'"),
            "unexpected error: {err}"
        );
    }
}
