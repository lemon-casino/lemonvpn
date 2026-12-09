#!/usr/bin/env bash
# No external connectivity probe: verify this supervisor's local engine only.
set -euo pipefail
fail() {
  printf 'LemonVPN health check failed [%s]: %s\n' "$1" "$2" >&2
  exit 1
}
pid="$(cat /run/lemonvpn/engine.pid 2>/dev/null)" || fail engine "PID file unavailable"
[[ "$pid" =~ ^[0-9]+$ ]] || fail engine "invalid PID file"
kill -0 "$pid" 2>/dev/null || fail engine "process is not running"
engine="http://127.0.0.1:${LEMONVPN_ENGINE_PORT:-18080}"
body="$(curl -fsS --noproxy '*' --connect-timeout 1 --max-time 2 \
  "$engine/health")" || fail engine "identity endpoint unavailable"
[[ "$body" == *\"instance\":\"lemonvpn-$pid\"* ]] || fail engine "listener identity mismatch"

# Startup and shutdown need an engine identity check before the UI exists.
[[ "${1:-}" == "--engine-only" ]] && exit 0
if [[ -n "${LEMONVPN_UI_TLS_SERVER_NAME:-}" ]]; then
  name="$LEMONVPN_UI_TLS_SERVER_NAME"
  port="${LEMONVPN_UI_PORT:-8080}"
  curl -fsS --noproxy '*' --connect-timeout 1 --max-time 2 \
    --cacert "$LEMONVPN_UI_TLS_CA_FILE" --resolve "$name:$port:127.0.0.1" \
    "https://$name:$port/_lemonvpn/ready" >/dev/null || fail ui "HTTPS readiness request failed"
else
  curl -fsS --noproxy '*' --connect-timeout 1 --max-time 1 \
    "http://127.0.0.1:${LEMONVPN_UI_PORT:-8080}/_lemonvpn/ready" >/dev/null || fail ui "HTTP readiness request failed"
fi
for component in kernel lan dns; do
  curl -fsS --noproxy '*' --connect-timeout 1 --max-time 2 \
    "$engine/health/$component" >/dev/null || fail "$component" "engine readiness request failed"
done
if [[ -f /run/lemonvpn/gateway-required ]]; then
  timeout 2 /usr/local/bin/lemonvpn-tun-forward check /var/lib/lemonvpn/Service/runtime ||
    fail gateway "forwarding rules are unavailable"
fi
if [[ "${LEMONVPN_TUN:-0}" == 1 && "${LEMONVPN_TUN_STRICT:-1}" == 1 ]]; then
  tun="$(curl -fsS --noproxy '*' --connect-timeout 1 --max-time 2 \
    "$engine/api/v1/tun")" || fail tun "status endpoint unavailable"
  [[ "$tun" == *'"enabled":true'* ]] || fail tun "capture stopped"
  has_default_route="$(ip -4 route show table main default 2>/dev/null || true)$(ip -6 route show table main default 2>/dev/null || true)"
  if [[ "$tun" == *'"recovering":"'* ]]; then
    if [[ -n "$has_default_route" && "$tun" != *'等待网络恢复'* && "$tun" != *'出口暂不可用'* ]]; then
      fail tun "capture stopped or recovering"
    fi
  fi
  if [[ -n "$has_default_route" ]]; then
    [[ -n "$(ip -o link show up dev LemonVPN)" ]] || fail tun "interface is not up"
  fi
fi
