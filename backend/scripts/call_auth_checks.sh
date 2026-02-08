#!/usr/bin/env bash
set -euo pipefail

SERVER_URL="${SERVER_URL:-https://localhost}"
CA_CERT_PATH="${CA_CERT_PATH:-}"
MOBILE_ACCESS_TOKEN="${MOBILE_ACCESS_TOKEN:-}"
DPOP_PROOF="${DPOP_PROOF:-}"
M2M_ACCESS_TOKEN="${M2M_ACCESS_TOKEN:-}"
MOBILE_CHECK_PATH="${AUTH_MOBILE_CHECK_PATH:-/auth/mobile-check}"
M2M_CHECK_PATH="${AUTH_M2M_CHECK_PATH:-/auth/m2m-check}"

curl_tls_args=()
if [[ -n "${CA_CERT_PATH}" ]]; then
  curl_tls_args+=("--cacert" "${CA_CERT_PATH}")
else
  curl_tls_args+=("--insecure")
fi

call() {
  local label="$1"
  shift
  echo "--- ${label} ---"
  curl -sS -o /tmp/auth_template_resp.txt -w "HTTP %{http_code}\n" "$@"
  cat /tmp/auth_template_resp.txt
  echo
}

call "Health" "${curl_tls_args[@]}" "${SERVER_URL}/health"

if [[ -n "${MOBILE_ACCESS_TOKEN}" && -n "${DPOP_PROOF}" ]]; then
  call "Mobile check with token + DPoP" \
    "${curl_tls_args[@]}" \
    -H "Authorization: Bearer ${MOBILE_ACCESS_TOKEN}" \
    -H "DPoP: ${DPOP_PROOF}" \
    "${SERVER_URL}${MOBILE_CHECK_PATH}"
else
  call "Mobile check without credentials (expect 401)" \
    "${curl_tls_args[@]}" \
    "${SERVER_URL}${MOBILE_CHECK_PATH}"
fi

if [[ -n "${M2M_ACCESS_TOKEN}" ]]; then
  call "M2M check with token" \
    "${curl_tls_args[@]}" \
    -H "Authorization: Bearer ${M2M_ACCESS_TOKEN}" \
    "${SERVER_URL}${M2M_CHECK_PATH}"
else
  call "M2M check without credentials (expect 401)" \
    "${curl_tls_args[@]}" \
    "${SERVER_URL}${M2M_CHECK_PATH}"
fi
