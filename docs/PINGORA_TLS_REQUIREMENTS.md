# Pingora TLS Certificate Requirements (For Any Project)

This template terminates HTTPS at Pingora (`infra/pingora`).

## Development Certificates

Use mkcert for local development:

```bash
./infra/pingora/certs/generate_mkcert.sh your-local-domain.test
```

Requirements:

- Certificates must be PEM files
- SANs must include all client-facing hosts used in development
  - `localhost`
  - custom local hostnames (for example `api.your-local-domain.test`)
  - loopback addresses when needed

Generated files:

- `infra/pingora/certs/fullchain.pem`
- `infra/pingora/certs/privkey.pem`
- `infra/pingora/certs/chain.pem`

Do not commit these files.

## Production Certificates

Use CA-issued certificates (for example Let's Encrypt or your enterprise CA).

Required files:

- `fullchain.pem` (certificate + intermediate chain)
- `privkey.pem` (matching private key)

Requirements:

- PEM format
- cert and key must match
- mounted file paths must match `TLS_CERT_PATH` and `TLS_KEY_PATH`
- private key must be readable by container user but not world-readable

## Rotation Guidance

- Renew certificates outside version control
- Replace mounted cert files and restart/reload edge container
- If clients use certificate pinning, publish updated pin(s) before or with certificate cutover

## Related Pingora Env Vars

- `TLS_CERT_PATH`
- `TLS_KEY_PATH`
- `ACME_CHALLENGE_ROOT`

Optional:

- `RATE_LIMIT_REQUESTS`
- `RATE_LIMIT_WINDOW_SECS`
