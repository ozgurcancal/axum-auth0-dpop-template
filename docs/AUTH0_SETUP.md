# Auth0 Setup Requirements (For Any Project)

This template expects Auth0-issued RS256 access tokens and validates them with JWKS.

## Required Auth0 Assets

1. API (Resource Server)
- Create one Auth0 API per environment/project.
- Use a unique API identifier for each project, for example `https://api.yourproject.example/`.
- Do not use the Auth0 Management API audience (`https://<tenant>/api/v2/`).

2. Interactive client app (mobile/web)
- Use this for user login flows (for example PKCE).
- Configure callback/logout/web-origin URLs for your project.

3. M2M application
- Use this for server-to-server calls.
- Authorize it to call your API and grant required scope(s), for example `write:events`.

## Recommended Auth0 Configuration

- Signing algorithm: `RS256`
- RBAC enabled if you enforce permissions/scopes
- "Add Permissions in Access Token" enabled when permission claims are required
- Refresh token rotation enabled if your interactive client uses refresh tokens
- DPoP enabled for flows that should be proof-of-possession bound

## Token Contract Expected By Template

### Mobile/Interactive route (`/auth/mobile-check` default)

The backend validates:

- JWT signature (kid -> JWKS)
- `iss` issuer
- `aud` audience
- `exp` expiration
- DPoP proof consistency (`htm`, `htu`, `iat`, `jti`, optional `ath`)
- mandatory `cnf.jkt` thumbprint binding for DPoP-bound access tokens

### M2M route (`/auth/m2m-check` default)

The backend validates:

- JWT signature, issuer, audience, expiry
- `gty=client-credentials`
- required scope from `M2M_REQUIRED_SCOPE` (default `write:events`)

## Placeholder URL Examples

- Callback URL: `myapp://auth/callback`
- Logout URL: `myapp://auth/logout`
- Allowed Web Origin: `https://app.yourproject.example`

Use values specific to your project and environment.
