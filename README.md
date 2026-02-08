# Axum Auth0 DPoP Template

Reusable Rust template for building a secure API behind Pingora with:

- Auth0 JWT validation (RS256 + JWKS)
- DPoP validation for mobile/interactive clients
- M2M client-credentials validation with required scope
- Compose-first local setup (backend + edge)

This repository is intentionally project-agnostic and uses placeholders only.

## What You Get

- `backend/`: reusable auth library crate + example Axum binary
- `infra/pingora/`: HTTPS edge proxy (TLS termination, security headers, rate limit, body limit)
- `docker-compose.yml`: local stack entrypoint
- `docs/AUTH0_SETUP.md`: Auth0 requirements for any project
- `docs/PINGORA_TLS_REQUIREMENTS.md`: certificate requirements for any project
- `docs/PORTABILITY_CHECKLIST.md`: rename and sanitization checklist when adopting this template

## Reusable Crate Usage

The backend now exposes a reusable library crate: `auth_template_backend`.

The crate is split as:

- Library (`backend/src/lib.rs`): `auth` + `config` modules for reuse
- Example binary (`backend/src/main.rs`): `app`, `routes`, route wiring, tracing/cors bootstrap

Feature flags:

- `server`: enables the example binary and server-only dependencies (`tower-http`, `dotenvy`, `tracing-subscriber`)
- `dev-bypass`: enables local dev fallback in `AuthClaims` extractor (`X-User-Id`, optional `X-User-Role`)

Key reusable APIs:

- `auth::AuthContext`
- `auth::Auth0Config`
- `auth::AuthContextProvider`
- `auth::AuthClaims`
- `auth::M2MAuthClaims`
- `auth::RoleMapper`

Use it from another Axum service by implementing `AuthContextProvider` for your app state:

```rust
use auth_template_backend::auth::{AuthClaims, AuthContext, AuthContextProvider};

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

Run example server binary:

```bash
cargo run --manifest-path backend/Cargo.toml --features server
```

Library-only check (no server deps):

```bash
cargo check --manifest-path backend/Cargo.toml
```

## Quick Start (Compose-First)

1. Copy environment examples.

```bash
cp backend/.env.template backend/.env
cp infra/pingora/.env.template infra/pingora/.env
```

`*.env.example` files are kept as distributable samples and mirror the template values.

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

- `GET /health` -> no auth
- `GET /auth/mobile-check` -> mobile JWT + DPoP validation path
- `GET /auth/m2m-check` -> M2M client credentials + scope validation path

Route paths are configurable:

- `AUTH_MOBILE_CHECK_PATH` (default `/auth/mobile-check`)
- `AUTH_M2M_CHECK_PATH` (default `/auth/m2m-check`)

These route path settings are intentionally handled in the example binary layer, not in the reusable library.

## Auth State Diagram

```mermaid
stateDiagram-v2
    [*] --> RequestReceived

    RequestReceived --> HealthRoute: GET /health
    RequestReceived --> MobileRoute: GET /auth/mobile-check
    RequestReceived --> M2MRoute: GET /auth/m2m-check

    HealthRoute --> OK: 200

    MobileRoute --> MissingAuth: no Bearer token
    MobileRoute --> JwtValidation: Bearer token present
    JwtValidation --> Unauthorized: invalid JWT/JWKS/iss/aud/exp
    JwtValidation --> DPoPRequired: cnf claim present
    JwtValidation --> OK: cnf claim absent

    DPoPRequired --> Unauthorized: missing DPoP header
    DPoPRequired --> JktRequired: DPoP header present
    JktRequired --> Unauthorized: missing cnf.jkt
    JktRequired --> DPoPValidation: cnf.jkt present
    DPoPValidation --> Unauthorized: invalid htm/htu/iat/jti/ath/jkt
    DPoPValidation --> OK: proof valid

    M2MRoute --> MissingAuth: no Bearer token
    M2MRoute --> M2MValidation: Bearer token present
    M2MValidation --> Unauthorized: invalid JWT or gty != client-credentials
    M2MValidation --> Forbidden: missing required scope
    M2MValidation --> OK: valid M2M token + scope

    MissingAuth --> Unauthorized
```

## Core Environment Variables

### Backend

- `AUTH0_DOMAIN`
- `AUTH0_AUDIENCE`
- `AUTH0_ISSUER` (optional)
- `M2M_REQUIRED_SCOPE` (default `write:events`)
- `API_SCHEME`, `API_HOST`, `API_PORT`, `API_BIND_HOST`, `API_BIND_PORT`, `API_BASE_URL`
- `AUTH_MOBILE_CHECK_PATH`, `AUTH_M2M_CHECK_PATH`

### Pingora

- `BACKEND_HOST`
- `BACKEND_PORT`
- `TLS_CERT_PATH`
- `TLS_KEY_PATH`
- `ACME_CHALLENGE_ROOT`
- `RATE_LIMIT_REQUESTS` (optional)
- `RATE_LIMIT_WINDOW_SECS` (optional)

## Auth0 and TLS Requirements

See:

- `docs/AUTH0_SETUP.md`
- `docs/PINGORA_TLS_REQUIREMENTS.md`

These docs are written for adopting this template in a different project.

## Helper Scripts

- `backend/scripts/get_m2m_token.sh`: request an Auth0 client-credentials token
- `backend/scripts/call_auth_checks.sh`: call health and auth-check endpoints
- `scripts/precommit.sh`: fmt, clippy, tests for backend and Pingora

## Integration Test Env

Backend integration tests load environment in this order:

1. `backend/tests/.env`
2. `backend/tests/.env.template`
3. `backend/tests/.env.example`

Use `backend/tests/.env.template` as the editable template for test JWT/DPoP fixtures.

## CI

`/.github/workflows/rust-ci.yml` runs Rust checks for:

- `backend/Cargo.toml`
- `infra/pingora/Cargo.toml`

## License

MIT (`LICENSE`).
