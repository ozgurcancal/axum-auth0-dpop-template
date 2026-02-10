use std::{env, net::SocketAddr};

/// API bind and public URL configuration.
///
/// Supports separate bind/public hosts and ports so services can
/// bind internally (e.g. `0.0.0.0:8081`) while advertising external
/// URLs used in DPoP `htu` validation.
#[derive(Debug, Clone)]
pub struct ApiConfig {
    pub bind_host: String,
    pub bind_port: u16,
    pub public_port: u16,
    pub base_url: String,
}

impl ApiConfig {
    /// Returns the socket address used by the Axum server bind operation.
    pub fn socket_addr(&self) -> SocketAddr {
        format!("{}:{}", self.bind_host, self.bind_port)
            .parse()
            .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], self.bind_port)))
    }
}

/// Configurable auth route paths for demo/example servers.
///
/// If your service defines its own routes you can ignore this and
/// wire the extractors directly.
#[derive(Debug, Clone)]
pub struct AuthRouteConfig {
    pub mobile_check_path: String,
    pub m2m_check_path: String,
}

/// Loads API bind/public URL configuration from environment variables.
///
/// | Variable       | Default      | Description                          |
/// |----------------|--------------|--------------------------------------|
/// | `API_HOST`     | `127.0.0.1`  | Public hostname                      |
/// | `API_BIND_HOST`| `0.0.0.0`   | Bind address                         |
/// | `API_BIND_PORT`| `8081`       | Bind port                            |
/// | `API_PORT`     | `443`        | Public port                          |
/// | `API_SCHEME`   | `https`      | URL scheme (`http` or `https`)       |
/// | `API_BASE_URL` | derived      | Override full base URL                |
pub fn load_api_config() -> Result<ApiConfig, String> {
    let public_host = env::var("API_HOST")
        .unwrap_or_else(|_| "127.0.0.1".into())
        .trim()
        .trim_matches('/')
        .to_string();
    let public_host = if public_host.is_empty() {
        "127.0.0.1".to_string()
    } else {
        public_host
    };

    let bind_host = env::var("API_BIND_HOST")
        .unwrap_or_else(|_| "0.0.0.0".into())
        .trim()
        .trim_matches('/')
        .to_string();
    let bind_host = if bind_host.is_empty() {
        "0.0.0.0".to_string()
    } else {
        bind_host
    };

    let bind_port = match env::var("API_BIND_PORT") {
        Ok(value) => value
            .parse::<u16>()
            .map_err(|_| format!("Invalid API_BIND_PORT '{value}'"))?,
        Err(_) => 8081,
    };

    let public_port = match env::var("API_PORT") {
        Ok(value) => value
            .parse::<u16>()
            .map_err(|_| format!("Invalid API_PORT '{value}'"))?,
        Err(_) => 443,
    };

    let scheme = env::var("API_SCHEME")
        .unwrap_or_else(|_| "https".into())
        .trim()
        .trim_end_matches("://")
        .to_ascii_lowercase();
    let scheme = if scheme.is_empty() {
        "https".to_string()
    } else {
        scheme
    };

    if scheme != "http" && scheme != "https" {
        return Err(format!(
            "Unsupported API_SCHEME '{scheme}'. Use http or https."
        ));
    }

    let base_url = env::var("API_BASE_URL")
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty() && !value.contains("${") && !value.contains("$("))
        .unwrap_or_else(|| {
            if (scheme == "http" && public_port == 80) || (scheme == "https" && public_port == 443)
            {
                format!("{scheme}://{public_host}")
            } else {
                format!("{scheme}://{public_host}:{public_port}")
            }
        });

    Ok(ApiConfig {
        bind_host,
        bind_port,
        public_port,
        base_url: base_url.trim_end_matches('/').to_string(),
    })
}

/// Loads auth route path configuration from environment variables.
///
/// | Variable                 | Default              |
/// |--------------------------|----------------------|
/// | `AUTH_MOBILE_CHECK_PATH` | `/auth/mobile-check` |
/// | `AUTH_M2M_CHECK_PATH`    | `/auth/m2m-check`    |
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
    use std::{env, sync::Mutex};

    static ENV_GUARD: Lazy<Mutex<()>> = Lazy::new(|| Mutex::new(()));

    fn reset_env() {
        for key in [
            "API_HOST",
            "API_BIND_HOST",
            "API_BIND_PORT",
            "API_PORT",
            "API_SCHEME",
            "API_BASE_URL",
            "AUTH_MOBILE_CHECK_PATH",
            "AUTH_M2M_CHECK_PATH",
        ] {
            unsafe { env::remove_var(key) };
        }
    }

    #[test]
    fn load_api_config_uses_defaults_when_env_missing() {
        let _guard = ENV_GUARD.lock().unwrap();
        reset_env();

        let config = load_api_config().expect("default config loads");
        assert_eq!(config.bind_host, "0.0.0.0");
        assert_eq!(config.bind_port, 8081);
        assert_eq!(config.public_port, 443);
        assert_eq!(config.base_url, "https://127.0.0.1");
    }

    #[test]
    fn load_api_config_rejects_invalid_scheme() {
        let _guard = ENV_GUARD.lock().unwrap();
        reset_env();
        unsafe { env::set_var("API_SCHEME", "ftp") };

        let err = load_api_config().unwrap_err();
        reset_env();

        assert!(
            err.contains("Unsupported API_SCHEME"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn load_api_config_ignores_unresolved_api_base_url() {
        let _guard = ENV_GUARD.lock().unwrap();
        reset_env();
        unsafe {
            env::set_var("API_BIND_PORT", "8081");
            env::set_var("API_PORT", "8081");
            env::set_var(
                "API_BASE_URL",
                "$(HTTPS_SCHEME):$(SLASH)$(SLASH)127.0.0.1:8081",
            );
        }

        let config = load_api_config().expect("config loads with placeholder API_BASE_URL");
        assert_eq!(config.base_url, "https://127.0.0.1:8081");
    }

    #[test]
    fn load_auth_route_config_uses_defaults() {
        let _guard = ENV_GUARD.lock().unwrap();
        reset_env();

        let config = load_auth_route_config().expect("route config loads");
        assert_eq!(config.mobile_check_path, "/auth/mobile-check");
        assert_eq!(config.m2m_check_path, "/auth/m2m-check");
    }
}
