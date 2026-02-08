#!/usr/bin/env bash
set -euo pipefail

if ! command -v mkcert >/dev/null 2>&1; then
  echo "mkcert is required" >&2
  exit 1
fi

DOMAIN="${1:-local-auth-template.test}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

CERT_PATH="${SCRIPT_DIR}/fullchain.pem"
KEY_PATH="${SCRIPT_DIR}/privkey.pem"
CHAIN_PATH="${SCRIPT_DIR}/chain.pem"

mkcert -cert-file "${CERT_PATH}" -key-file "${KEY_PATH}" \
  "${DOMAIN}" localhost 127.0.0.1 ::1

CAROOT="$(mkcert -CAROOT)"
if [[ -f "${CAROOT}/rootCA.pem" ]]; then
  cp "${CAROOT}/rootCA.pem" "${CHAIN_PATH}"
else
  echo "mkcert root CA file not found at ${CAROOT}/rootCA.pem" >&2
  exit 1
fi

chmod 640 "${CERT_PATH}" "${CHAIN_PATH}"
chmod 600 "${KEY_PATH}"

echo "Generated certificates for ${DOMAIN}:"
echo "  ${CERT_PATH}"
echo "  ${KEY_PATH}"
echo "  ${CHAIN_PATH}"
