#!/usr/bin/env bash
# smoke-test.sh <domain> [ca-certificate.pem]
#
# Post-deployment checks against https://www.<domain> and https://api.<domain>.
# Exit code 0 means every check passed, 1 means at least one failed.
#
#   staging / local : smoke-test.sh traceit.local "$CAROOT/rootCA.pem"
#   production      : smoke-test.sh traceit.duckdns.org
#
# Optional: SMOKE_RESOLVE_IP=127.0.0.1 forces the names to that address
# (useful in WSL, which does not read the Windows hosts file).
set -uo pipefail

DOMAIN="${1:?usage: $0 <domain> [ca-certificate.pem]}"
CACERT="${2:-}"

CURL=(curl -sS --max-time 20)
if [ -n "$CACERT" ]; then
  CURL+=(--cacert "$CACERT")
fi
if [ -n "${SMOKE_RESOLVE_IP:-}" ]; then
  for h in www api admin; do
    for p in 80 443; do
      CURL+=(--resolve "$h.$DOMAIN:$p:$SMOKE_RESOLVE_IP")
    done
  done
fi

FAILED=0
pass() { echo "PASS  $1"; }
fail() { echo "FAIL  $1"; FAILED=1; }
warn() { echo "WARN  $1"; }

# 1. Plain HTTP must redirect to HTTPS.
redirect="$("${CURL[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' "http://www.$DOMAIN/" || true)"
case "$redirect" in
  30[1-8]\ https://*) pass "http://www.$DOMAIN redirects to HTTPS ($redirect)" ;;
  *) fail "http://www.$DOMAIN does not redirect to HTTPS (got: $redirect)" ;;
esac

# 2. The main site answers over HTTPS with the security headers.
headers="$("${CURL[@]}" -I "https://www.$DOMAIN/" || true)"
if echo "$headers" | head -n 1 | grep -q ' 200'; then
  pass "https://www.$DOMAIN answers 200"
else
  fail "https://www.$DOMAIN does not answer 200 (first line: $(echo "$headers" | head -n 1))"
fi
if echo "$headers" | grep -qi '^strict-transport-security:'; then
  pass "HSTS header present"
else
  fail "HSTS header missing"
fi
if echo "$headers" | grep -qi '^x-content-type-options: *nosniff'; then
  pass "X-Content-Type-Options: nosniff present"
else
  fail "X-Content-Type-Options: nosniff missing"
fi
if echo "$headers" | grep -qi '^server:'; then
  warn "Server header is exposed (planned hardening, see deploy/CHANGES.md)"
fi

# 3. TLS 1.2 must be refused (TLS 1.3 only, SEC-CONF-01).
# Only meaningful when a normal TLS 1.3 request works: if the server is down, any
# request fails and would wrongly look like a refusal.
if "${CURL[@]}" -o /dev/null "https://www.$DOMAIN/" 2>/dev/null; then
  if "${CURL[@]}" --tls-max 1.2 -o /dev/null "https://www.$DOMAIN/" 2>/dev/null; then
    fail "TLS 1.2 was accepted"
  else
    pass "TLS 1.2 is refused"
  fi
else
  fail "TLS 1.2 refusal could not be checked: no TLS 1.3 connection to https://www.$DOMAIN/"
fi

# 4. The API answers on its own virtual host.
body="$("${CURL[@]}" -f "https://api.$DOMAIN/api/v1/health" 2>/dev/null || true)"
if echo "$body" | grep -Eq '"status" *: *"up"'; then
  pass "https://api.$DOMAIN/api/v1/health returns status up"
else
  fail "https://api.$DOMAIN/api/v1/health failed (body: $body)"
fi

if [ "$FAILED" -eq 0 ]; then
  echo "All smoke tests passed."
else
  echo "Smoke tests FAILED."
fi
exit "$FAILED"