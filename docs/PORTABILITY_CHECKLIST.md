# Portability Checklist

Use this checklist when adopting this template in a new project.

## Rename and Branding

- Replace service names in `docker-compose.yml`
- Replace container image names in `docker-compose.yml`
- Rename Rust package names in `backend/Cargo.toml` and `infra/pingora/Cargo.toml` if desired
- Update README project title and descriptions

## Environment Mapping

Map these variables to your project conventions:

- Auth0: `AUTH0_DOMAIN`, `AUTH0_AUDIENCE`, `AUTH0_ISSUER`
- M2M scope: `M2M_REQUIRED_SCOPE`
- Route paths: `AUTH_MOBILE_CHECK_PATH`, `AUTH_M2M_CHECK_PATH`
- API URL: `API_SCHEME`, `API_HOST`, `API_PORT`, `API_BIND_HOST`, `API_BIND_PORT`, `API_BASE_URL`
- Edge: `BACKEND_HOST`, `BACKEND_PORT`, `TLS_CERT_PATH`, `TLS_KEY_PATH`, `ACME_CHALLENGE_ROOT`

## Endpoint and Scope Customization

- Set `AUTH_MOBILE_CHECK_PATH` and `AUTH_M2M_CHECK_PATH` for project route conventions
- Set `M2M_REQUIRED_SCOPE` to your project-specific permission
- Update client and API docs accordingly

## Security and Sanitization Verification

Run before publishing your derived repository:

```bash
rg -n "old-project-name|old-tenant-id|old-host-or-ip" .
git ls-files | rg "\\.pem$|\\.key$|\\.env$"
```

Expected:

- no project-specific leftovers
- no tracked certificate, key, or local env files

## Final Validation

```bash
./scripts/precommit.sh
```

And validate runtime with compose:

```bash
docker compose up --build
```
