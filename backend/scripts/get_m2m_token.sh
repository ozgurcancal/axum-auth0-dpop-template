#!/usr/bin/env bash
set -euo pipefail

: "${AUTH0_DOMAIN:?Set AUTH0_DOMAIN}"
: "${AUTH0_AUDIENCE:?Set AUTH0_AUDIENCE}"
: "${M2M_CLIENT_ID:?Set M2M_CLIENT_ID}"
: "${M2M_CLIENT_SECRET:?Set M2M_CLIENT_SECRET}"

response="$(curl -sS -X POST "https://${AUTH0_DOMAIN}/oauth/token" \
  -H "Content-Type: application/json" \
  -d "{\"client_id\":\"${M2M_CLIENT_ID}\",\"client_secret\":\"${M2M_CLIENT_SECRET}\",\"audience\":\"${AUTH0_AUDIENCE}\",\"grant_type\":\"client_credentials\"}")"

python3 - <<'PY' "$response"
import json
import sys

raw = sys.argv[1]
obj = json.loads(raw)
if "access_token" not in obj:
    print(raw)
    raise SystemExit("Auth0 response did not include access_token")
print(obj["access_token"])
PY
