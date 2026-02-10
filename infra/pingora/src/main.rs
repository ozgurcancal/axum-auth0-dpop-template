use std::collections::HashMap;
use std::env;
use std::fs::{self, File};
use std::net::IpAddr;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use bytes::Bytes;
use http::header::{CONTENT_LENGTH, CONTENT_TYPE, HOST, HeaderName, LOCATION};
use http::{Response, StatusCode};
use pingora::apps::http_app::{HttpServer, ServeHttp};
use pingora::http::ResponseHeader;
use pingora::prelude::*;
use pingora::services::listening::Service;
use pingora_core::listeners::tls::TlsSettings;
use pingora_core::protocols::http::ServerSession;
use pingora_core::protocols::l4::socket::SocketAddr as PingoraSocketAddr;
use pingora_proxy::{ProxyHttp, Session};

const BODY_LIMIT_BYTES: u64 = 10 * 1024 * 1024;

struct RateLimiter {
    clients: Arc<Mutex<HashMap<IpAddr, Vec<Instant>>>>,
    max_requests: usize,
    window: Duration,
}

impl RateLimiter {
    fn new(max_requests: usize, window: Duration) -> Self {
        Self {
            clients: Arc::new(Mutex::new(HashMap::new())),
            max_requests,
            window,
        }
    }

    fn check(&self, ip: IpAddr) -> bool {
        let mut clients = self.clients.lock().unwrap();
        let now = Instant::now();

        let requests = clients.entry(ip).or_default();
        requests.retain(|&t| now.duration_since(t) < self.window);

        if requests.len() >= self.max_requests {
            log::warn!("Rate limit exceeded for IP: {}", ip);
            return false;
        }

        requests.push(now);
        true
    }
}

struct EdgeProxy {
    backend_host: String,
    backend_port: u16,
    rate_limiter: Arc<RateLimiter>,
}

struct RequestContext;

#[async_trait]
impl ProxyHttp for EdgeProxy {
    type CTX = RequestContext;

    fn new_ctx(&self) -> Self::CTX {
        RequestContext
    }

    async fn upstream_peer(
        &self,
        _session: &mut Session,
        _ctx: &mut Self::CTX,
    ) -> Result<Box<HttpPeer>> {
        let mut peer = HttpPeer::new(
            (self.backend_host.as_str(), self.backend_port),
            false,
            self.backend_host.clone(),
        );

        peer.options.connection_timeout = Some(Duration::from_secs(5));
        peer.options.total_connection_timeout = Some(Duration::from_secs(5));
        peer.options.read_timeout = Some(Duration::from_secs(10));
        peer.options.write_timeout = Some(Duration::from_secs(10));
        peer.options.idle_timeout = Some(Duration::from_secs(65));
        peer.options.set_http_version(1, 1);

        Ok(Box::new(peer))
    }

    async fn request_filter(&self, session: &mut Session, _ctx: &mut Self::CTX) -> Result<bool> {
        // Check rate limit
        if let Some(client_ip_str) = session
            .as_downstream()
            .client_addr()
            .and_then(extract_client_ip)
        {
            if let Ok(ip) = client_ip_str.parse::<IpAddr>() {
                if !self.rate_limiter.check(ip) {
                    session
                        .respond_error_with_body(
                            StatusCode::TOO_MANY_REQUESTS.as_u16(),
                            Bytes::from_static(b"Too Many Requests"),
                        )
                        .await?;
                    return Ok(true);
                }
            }
        }

        // Check body size limit
        if let Some(len) = content_length(&session.req_header().headers) {
            if len > BODY_LIMIT_BYTES {
                session
                    .respond_error_with_body(
                        StatusCode::PAYLOAD_TOO_LARGE.as_u16(),
                        Bytes::from_static(b"Payload Too Large"),
                    )
                    .await?;
                return Ok(true);
            }
        }
        Ok(false)
    }

    async fn upstream_request_filter(
        &self,
        session: &mut Session,
        upstream_request: &mut RequestHeader,
        _ctx: &mut Self::CTX,
    ) -> Result<()> {
        if let Some(client_ip) = session
            .as_downstream()
            .client_addr()
            .and_then(extract_client_ip)
        {
            append_x_forwarded_for(upstream_request, &client_ip);
            upstream_request.insert_header("X-Real-IP", client_ip)?;
        }

        upstream_request.insert_header("X-Forwarded-Proto", "https")?;
        upstream_request.insert_header("X-Forwarded-Port", "443")?;

        if let Some(host) = session.req_header().headers.get(HOST) {
            upstream_request.insert_header(HOST, host.clone())?;
            if let Ok(host_str) = host.to_str() {
                upstream_request.insert_header("X-Forwarded-Host", host_str)?;
            }
        }

        Ok(())
    }

    async fn response_filter(
        &self,
        _session: &mut Session,
        upstream_response: &mut ResponseHeader,
        _ctx: &mut Self::CTX,
    ) -> Result<()> {
        upstream_response.insert_header(
            "Strict-Transport-Security",
            "max-age=31536000; includeSubDomains",
        )?;
        upstream_response.insert_header("X-Content-Type-Options", "nosniff")?;
        upstream_response.insert_header("X-Frame-Options", "DENY")?;
        upstream_response.insert_header("Referrer-Policy", "no-referrer")?;
        upstream_response.insert_header(
            "Permissions-Policy",
            "geolocation=(), camera=(), microphone=()",
        )?;
        Ok(())
    }
}

struct RedirectApp {
    acme_root: PathBuf,
}

impl RedirectApp {
    fn serve_acme_challenge(&self, path: &str) -> Response<Vec<u8>> {
        let Some(relative) = path.strip_prefix("/.well-known/acme-challenge/") else {
            return Response::builder()
                .status(StatusCode::NOT_FOUND)
                .body(Vec::new())
                .unwrap();
        };

        if relative.is_empty() || contains_parent_components(relative) {
            return Response::builder()
                .status(StatusCode::BAD_REQUEST)
                .body(Vec::new())
                .unwrap();
        }

        let file_path = self.acme_root.join(relative);

        match fs::read(&file_path) {
            Ok(body) => Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "text/plain")
                .body(body)
                .unwrap(),
            Err(_) => Response::builder()
                .status(StatusCode::NOT_FOUND)
                .body(Vec::new())
                .unwrap(),
        }
    }
}

#[async_trait]
impl ServeHttp for RedirectApp {
    async fn response(&self, session: &mut ServerSession) -> Response<Vec<u8>> {
        let path = session.req_header().uri.path();

        if path.starts_with("/.well-known/acme-challenge/") {
            return self.serve_acme_challenge(path);
        }

        let host = session
            .req_header()
            .headers
            .get(HOST)
            .and_then(|value| value.to_str().ok())
            .filter(|value| !value.is_empty())
            .unwrap_or("localhost");

        let location = format!("https://{host}{}", session.req_header().uri);
        Response::builder()
            .status(StatusCode::PERMANENT_REDIRECT)
            .header(LOCATION, location)
            .body(Vec::new())
            .unwrap()
    }
}

fn tls_settings(cert_path: &str, key_path: &str) -> TlsSettings {
    // Verify file permissions before loading
    File::open(cert_path).unwrap_or_else(|e| {
        panic!(
            "Failed to open cert file {} (check file exists and permissions): {}",
            cert_path, e
        )
    });
    File::open(key_path).unwrap_or_else(|e| {
        panic!(
            "Failed to open key file {} (check file exists and permissions): {}",
            key_path, e
        )
    });

    let mut settings = TlsSettings::intermediate(cert_path, key_path)
        .expect("Failed to load TLS certificates - check cert/key format and permissions");
    settings.enable_h2();
    settings
}

fn append_x_forwarded_for(upstream_request: &mut RequestHeader, ip: &str) {
    const HEADER: &str = "x-forwarded-for";
    let header_name = HeaderName::from_static(HEADER);
    if let Some(existing) = upstream_request.headers.get(&header_name) {
        if let Ok(existing_str) = existing.to_str() {
            let combined = format!("{existing_str}, {ip}");
            let _ = upstream_request.insert_header(&header_name, combined);
            return;
        }
    }
    let _ = upstream_request.insert_header(&header_name, ip);
}

fn content_length(headers: &http::HeaderMap) -> Option<u64> {
    headers
        .get(CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|raw| raw.parse().ok())
}

fn extract_client_ip(addr: &PingoraSocketAddr) -> Option<String> {
    match addr {
        PingoraSocketAddr::Inet(sock) => Some(sock.ip().to_string()),
        PingoraSocketAddr::Unix(_) => None,
    }
}

fn contains_parent_components(value: &str) -> bool {
    Path::new(value).components().any(|component| {
        matches!(
            component,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        )
    })
}

fn main() {
    env_logger::init();

    let backend_host = env::var("BACKEND_HOST").expect("BACKEND_HOST must be set");
    let backend_port = env::var("BACKEND_PORT")
        .expect("BACKEND_PORT must be set")
        .parse()
        .expect("BACKEND_PORT must be a valid port number");
    let cert_path = env::var("TLS_CERT_PATH").expect("TLS_CERT_PATH must be set");
    let key_path = env::var("TLS_KEY_PATH").expect("TLS_KEY_PATH must be set");
    let acme_root = env::var("ACME_CHALLENGE_ROOT").expect("ACME_CHALLENGE_ROOT must be set");

    // Configure rate limiting (200 requests per 60 seconds by default)
    let rate_limit_requests: usize = env::var("RATE_LIMIT_REQUESTS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(200);
    let rate_limit_window: u64 = env::var("RATE_LIMIT_WINDOW_SECS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(60);

    log::info!(
        "Rate limiting enabled: {} requests per {} seconds",
        rate_limit_requests,
        rate_limit_window
    );

    let rate_limiter = Arc::new(RateLimiter::new(
        rate_limit_requests,
        Duration::from_secs(rate_limit_window),
    ));

    let mut server = Server::new(None).expect("Unable to initialize Pingora server");
    server.bootstrap();

    let mut proxy = pingora_proxy::http_proxy_service(
        &server.configuration,
        EdgeProxy {
            backend_host: backend_host.clone(),
            backend_port,
            rate_limiter,
        },
    );
    proxy.add_tls_with_settings("0.0.0.0:443", None, tls_settings(&cert_path, &key_path));

    let redirect_app = RedirectApp {
        acme_root: PathBuf::from(acme_root),
    };
    let mut redirect_service = Service::new(
        "HTTP redirect".to_string(),
        HttpServer::new_app(redirect_app),
    );
    redirect_service.add_tcp("0.0.0.0:80");

    server.add_service(proxy);
    server.add_service(redirect_service);
    server.run_forever();
}
