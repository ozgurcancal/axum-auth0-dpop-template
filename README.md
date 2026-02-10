# Axum Auth0 DPoP Template

Reusable Rust **library + template** for building secure APIs with Auth0:

- **`auth-lib/`** — Standalone, configurable authentication library (`axum-auth0-dpop`)
  - Auth0 JWT validation (RS256 + JWKS auto-refresh)
  - DPoP proof validation for mobile/interactive clients (RFC 9449)
  - M2M client-credentials validation with configurable required scopes
  - Outbound M2M token client with automatic caching
  - Generic `AuthContextProvider` trait — works with any Axum state type
  - Redacted error responses (never leaks internal details to clients)
  - Optional `dev-bypass` feature for local development
  - Configurable audience validation (on by default)
  - Example role/scope mapping (easy to customize)
- **`backend/`** — Demo Axum server showing how to consume the library
- **`infra/pingora/`** — HTTPS edge proxy (TLS termination, security headers, rate limit)
- **`docker-compose.yml`** — Local stack entrypoint

This repository is a Cargo workspace — project-agnostic and uses placeholders only.

## Authentication Flows

```mermaid
sequenceDiagram
    participant Client as Mobile Client
    participant Edge as Pingora Edge Proxy
    participant API as Axum Backend
    participant Auth as auth-lib (AuthContext)
    participant Auth0 as Auth0 IdP

    Note over Client,Auth0: Flow 1 — Mobile / Interactive (PKCE + DPoP)

    Client->>Auth0: Authorization Code + PKCE
    Auth0-->>Client: Access Token (with cnf.jkt claim)

    Client->>Edge: GET /protected<br/>Authorization: Bearer {token}<br/>DPoP: {proof}
    Edge->>Edge: TLS termination, rate limit,<br/>security headers
    Edge->>API: Forward request

    API->>Auth: AuthClaims extractor
    Auth->>Auth: Extract Bearer token + DPoP header

    alt JWKS not cached
        Auth->>Auth0: GET /.well-known/jwks.json
        Auth0-->>Auth: JWKS (RSA public keys)
        Auth->>Auth: Cache JWKS
    end

    Auth->>Auth: Decode JWT (RS256)<br/>Validate issuer, expiry, audience
    Auth->>Auth: Validate DPoP proof:<br/>1. Verify dpop+jwt typ<br/>2. Decode with embedded JWK<br/>3. Match htm (method) & htu (URL)<br/>4. Check iat freshness (±5 min)<br/>5. Replay check (jti cache)<br/>6. Thumbprint: JWK → SHA-256 = cnf.jkt<br/>7. ath binding: SHA-256(token) = ath

    Auth-->>API: AccessTokenClaims { sub, email, roles, … }
    API-->>Edge: 200 OK + response body
    Edge-->>Client: 200 OK

    Note over Client,Auth0: Flow 2 — Machine-to-Machine (Client Credentials)

    participant M2M as M2M Service

    M2M->>Auth0: POST /oauth/token<br/>client_id + client_secret + audience
    Auth0-->>M2M: Access Token (gty=client-credentials)

    M2M->>Edge: GET /auth/m2m-check<br/>Authorization: Bearer {token}
    Edge->>API: Forward request

    API->>Auth: M2MAuthClaims extractor
    Auth->>Auth: Decode JWT (RS256, no DPoP)<br/>Validate issuer, expiry
    Auth->>Auth: Verify gty = client-credentials
    Auth->>Auth: Verify required scope present

    Auth-->>API: M2MTokenClaims { sub, azp, scope, … }
    API-->>Edge: 200 OK
    Edge-->>M2M: 200 OK
```

## Using the Library

Add to your `Cargo.toml`:

```toml
[dependencies]
axum-auth0-dpop = { git = "https://github.com/ozgurcancal/axum-auth0-dpop-template", path = "auth-lib" }
# Enable dev bypass for local development:
# axum-auth0-dpop = { git = "...", path = "auth-lib", features = ["dev-bypass"] }
```

Implement `AuthContextProvider` on your app state:

```rust
use axum_auth0_dpop::{AuthContext, AuthContextProvider};

#[derive(Clone)]
struct AppState {
    auth: AuthContext,
}

impl AuthContextProvider for AppState {
    fn auth_context(&self) -> &AuthContext {
        &self.auth
    }
}
```

Then use the extractors in your handlers:

```rust
use axum_auth0_dpop::{AuthClaims, M2MAuthClaims};

async fn protected(claims: AuthClaims) -> String {
    format!("Hello, {}!", claims.sub)
}

async fn m2m_endpoint(claims: M2MAuthClaims) -> String {
    format!("M2M caller: {}", claims.sub)
}
```

## Quick Start (Compose-First)

1. Copy environment examples.

```bash
cp backend/.env.example backend/.env
cp infra/pingora/.env.example infra/pingora/.env
```

2. Generate local development certificates.

```bash
./infra/pingora/certs/generate_mkcert.sh your-local-domain.test
```

3. Start the stack.

```bash
docker compose up --build
```

4. Verify health.

```bash
curl --insecure https://localhost/health
```

## Default API Endpoints

- `GET /health` — no auth
- `GET /auth/mobile-check` — mobile JWT + DPoP validation
- `GET /auth/m2m-check` — M2M client credentials + scope validation

Route paths are configurable via `AUTH_MOBILE_CHECK_PATH` and `AUTH_M2M_CHECK_PATH`.

## Core Environment Variables

### Auth Library (`auth-lib`)

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `AUTH0_DOMAIN` | Yes | — | Auth0 tenant domain |
| `AUTH0_AUDIENCE` | No | — | API identifier for audience validation |
| `AUTH0_ISSUER` | No | `https://{domain}/` | Token issuer URL |
| `VALIDATE_AUDIENCE` | No | `true` | Enable/disable audience validation |
| `M2M_REQUIRED_SCOPE` | No | `write:events` | Required scope for M2M tokens |
| `ENABLE_M2M_VALIDATION` | No | `false` | Enable M2M validation endpoint |
| `API_SCHEME` | No | `https` | URL scheme |
| `API_HOST` | No | `127.0.0.1` | Public hostname |
| `API_PORT` | No | `443` | Public port |
| `API_BIND_HOST` | No | `0.0.0.0` | Bind address |
| `API_BIND_PORT` | No | `8081` | Bind port |
| `API_BASE_URL` | No | derived | Override full base URL |

### Backend (demo)

| Variable | Default | Description |
|----------|---------|-------------|
| `AUTH_MOBILE_CHECK_PATH` | `/auth/mobile-check` | Mobile check route |
| `AUTH_M2M_CHECK_PATH` | `/auth/m2m-check` | M2M check route |

### Pingora

| Variable | Description |
|----------|-------------|
| `BACKEND_HOST` | Backend hostname |
| `BACKEND_PORT` | Backend port |
| `TLS_CERT_PATH` | TLS certificate path |
| `TLS_KEY_PATH` | TLS key path |
| `ACME_CHALLENGE_ROOT` | ACME challenge directory |
| `RATE_LIMIT_REQUESTS` | Rate limit (optional) |
| `RATE_LIMIT_WINDOW_SECS` | Rate limit window (optional) |

## Workspace Structure

```
Cargo.toml              # Workspace root
auth-lib/               # Reusable auth library (axum-auth0-dpop)
  src/
    lib.rs              # Public API exports
    auth.rs             # JWT, DPoP, extractors, AuthContextProvider trait
    config.rs           # API config, route config
    m2m_client.rs       # Outbound M2M token client with caching
    roles.rs            # Example role/scope mapping (customize this)
backend/                # Demo Axum server
  src/
    main.rs             # Server entrypoint
    app.rs              # AppState + AuthContextProvider impl
    routes.rs           # Example route handlers
infra/pingora/          # Pingora HTTPS edge proxy
docs/                   # Auth0 setup, TLS, portability guides
```

## Dev Bypass

Enable the `dev-bypass` feature to skip JWT validation during local development.
Send `X-User-Id` and `X-User-Role` headers instead:

```bash
curl -H "X-User-Id: test-user-123" -H "X-User-Role: admin" http://localhost:8081/auth/mobile-check
```

## Helper Scripts

- `backend/scripts/get_m2m_token.sh` — request an Auth0 client-credentials token
- `backend/scripts/call_auth_checks.sh` — call health and auth-check endpoints
- `scripts/precommit.sh` — fmt, clippy, tests for the entire workspace

## CI

`.github/workflows/rust-ci.yml` runs format, clippy, and tests across the entire Cargo workspace.

## License

MIT (`LICENSE`).
