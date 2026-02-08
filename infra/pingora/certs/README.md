# TLS Material

This folder is mounted into the edge container at `/app/certs`.

Expected files:

- `fullchain.pem`
- `privkey.pem`
- `chain.pem` (optional in runtime, useful for local trust setup)

## Local Development

Generate mkcert-based files:

```bash
./infra/pingora/certs/generate_mkcert.sh your-local-domain.test
```

The script writes `fullchain.pem`, `privkey.pem`, and `chain.pem` to this folder.

## Production

Replace files with CA-issued certificates and key.

- Keep filenames aligned with `TLS_CERT_PATH` and `TLS_KEY_PATH`
- Never commit real certificates or keys
