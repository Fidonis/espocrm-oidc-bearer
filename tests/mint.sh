#!/bin/bash
# mint.sh <keyfile> <json-payload> [alg] -> JWT on stdout
set -euo pipefail
key=$1; payload=$2; alg=${3:-RS256}
b64() { openssl base64 -A | tr '+/' '-_' | tr -d '='; }
h=$(printf '{"alg":"%s","typ":"JWT","kid":"test"}' "$alg" | b64)
p=$(printf '%s' "$payload" | b64)
s=$(printf '%s.%s' "$h" "$p" | openssl dgst -sha256 -sign "$key" | b64)
printf '%s.%s.%s' "$h" "$p" "$s"
