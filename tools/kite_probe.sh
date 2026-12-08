#!/usr/bin/env bash
# Kite v1.5 Active Probe Hardening Audit (P2-4 calibrated for Plan A)
# Verifies:
#   1. TLS 1.2 handshake succeeds (Cover)
#   2. ALPN http/1.1 succeeds and returns real HTML on /
#   3. Unknown path & /v1/sync/channel return identical 404 HTML (no 401 JSON fingerprint)
#   4. TLS 1.2 + h2 with dummy __k Cookie is strictly rejected to Cover (downgrade redline)
#   5. Pre-auth HTTP/2 SETTINGS advertises MAX_CONCURRENT_STREAMS=128 and Plan A INITIAL_WINDOW_SIZE=6291456
#      (while pre-auth connection window remains capped at 65,535 B).
#
# Usage:
#   bash tools/kite_probe.sh <host> [port] [insecure: 0|1]

set -euo pipefail

HOST="${1:-}"
PORT="${2:-443}"
INSECURE="${3:-0}"

if [[ -z "$HOST" ]]; then
  echo "Usage: bash tools/kite_probe.sh <host> [port] [insecure:0|1]" >&2
  exit 2
fi

CURL_K=()
if [[ "$INSECURE" == "1" ]]; then
  CURL_K=(-k)
fi

PASS=0
FAIL=0
ok()   { echo "[PASS] $*"; PASS=$((PASS + 1)); }
fail() { echo "[FAIL] $*" >&2; FAIL=$((FAIL + 1)); }

# 1. TLS 1.2 handshake
if echo | openssl s_client -connect "${HOST}:${PORT}" -servername "${HOST}" -tls1_2 2>/dev/null | grep -q "Protocol.*TLSv1.2"; then
  ok "tls12_handshake == ok"
else
  fail "tls12_handshake failed"
fi

# 2. ALPN http/1.1 + root HTML
H1_CODE=$(curl -sS "${CURL_K[@]}" --http1.1 -o /tmp/kite_probe_root.body -w '%{http_code}' "https://${HOST}:${PORT}/" || echo "000")
if [[ "$H1_CODE" == "200" ]] && grep -qi "<html" /tmp/kite_probe_root.body; then
  ok "alpn_http11 == ok (200 HTML)"
else
  fail "alpn_http11 returned status=${H1_CODE} (expected 200 HTML)"
fi

# 3. Unauthenticated /v1/sync/channel vs random unknown path byte-for-byte parity (no 401 JSON)
S_SYNC=$(curl -sS "${CURL_K[@]}" --http2 -X POST -o /tmp/kite_probe_sync.body -w '%{http_code}' "https://${HOST}:${PORT}/v1/sync/channel" || echo "000")
S_RAND=$(curl -sS "${CURL_K[@]}" --http2 -X POST -o /tmp/kite_probe_rand.body -w '%{http_code}' "https://${HOST}:${PORT}/nonexistent-probe-$(date +%s)" || echo "000")
if [[ "$S_SYNC" == "404" && "$S_RAND" == "404" ]] && cmp -s /tmp/kite_probe_sync.body /tmp/kite_probe_rand.body; then
  ok "unknown_path_status == 404 and matches /v1/sync/channel byte-for-byte"
else
  fail "path probe mismatch: /v1/sync/channel=${S_SYNC}, random=${S_RAND}"
fi

# 4. TLS 1.2 + h2 downgrade redline (even with 123-char __k Cookie MUST stay Cover, never 200)
FAKE_K=$(printf 'A%.0s' {1..128})
S_T12_H2=$(curl -sS "${CURL_K[@]}" --tlsv1.2 --tls-max 1.2 --http2 -X POST \
  -H "cookie: _ga=GA1.1.123456.789012; __k=${FAKE_K}" \
  -o /dev/null -w '%{http_code}' "https://${HOST}:${PORT}/api/v2/sync" || echo "000")
if [[ "$S_T12_H2" == "404" ]]; then
  ok "tls12_h2_kite_auth == rejected (Cover 404)"
else
  fail "tls12_h2_kite_auth unexpected status=${S_T12_H2} (expected 404)"
fi

# 5. Pre-auth HTTP/2 SETTINGS inspection (Plan A: MAX_CONCURRENT_STREAMS=128, INITIAL_WINDOW_SIZE=6291456)
if command -v nghttp >/dev/null 2>&1; then
  NG_OUT=$(nghttp -nv "https://${HOST}:${PORT}/" 2>&1 || true)
  if echo "$NG_OUT" | grep -q "SETTINGS_MAX_CONCURRENT_STREAMS.*:128" && echo "$NG_OUT" | grep -q "SETTINGS_INITIAL_WINDOW_SIZE.*:6291456"; then
    ok "settings_max_concurrent == 128 && initial_window_size == 6291456 (Plan A)"
  else
    fail "unexpected pre-auth H2 SETTINGS (check nghttp -nv output)"
  fi
else
  echo "[INFO] nghttp not installed; skipping raw SETTINGS frame check"
fi

rm -f /tmp/kite_probe_root.body /tmp/kite_probe_sync.body /tmp/kite_probe_rand.body
echo "Summary: PASS=${PASS} FAIL=${FAIL}"
[[ "$FAIL" -eq 0 ]]
