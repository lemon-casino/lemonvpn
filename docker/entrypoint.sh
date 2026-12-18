#!/usr/bin/env bash
# LemonVPN container entrypoint: prepares credentials, the LAN listener and the
# optional TUN broker, then runs nginx + the engine sidecar under one supervisor.
set -Eeuo pipefail

DATA_DIR="${LEMONVPN_DATA_DIR:-/data}"
ENGINE_PORT="${LEMONVPN_ENGINE_PORT:-18080}"
RESOURCE_DIR="${LEMONVPN_RESOURCE_DIR:-/usr/local/lib/lemonvpn}"
UI_PORT="${LEMONVPN_UI_PORT:-8080}"
RUN_UID=1000
RUN_GID=1000
SERVICE_BIN="$RESOURCE_DIR/lemonvpn-service"
SERVICE_DIR=/var/lib/lemonvpn/Service
TUN_SOCKET=/run/lemonvpn-tun.sock
LAN_RULE_PREF=8890
LAN_RULE_PROTOCOL=243
RUN_DIR=/run/lemonvpn
declare -a LAN_RULE_FAMILIES=()
declare -a LAN_RULE_CIDRS=()

BROKER_PID=""
ENGINE_PID=""
NGINX_PID=""
NGINX_LOG_PID=""
WATCHDOG_PID=""
GATEWAY_OWNED=0
TUN_REQUIRED=0
TUN_STOP_TOKEN=""

log() { printf '[lemonvpn] %s\n' "$*" >&2; }

json_escape() {
  local value="$1"
  value="${value//\\/\\\\}"
  value="${value//\"/\\\"}"
  printf '%s' "$value"
}

random_secret() { openssl rand -hex 16; }

as_engine() {
  setpriv --reuid="$RUN_UID" --regid="$RUN_GID" --init-groups -- "$@"
}

data_exists() {
  as_engine test -s "$1"
}

write_data() {
  # Only the engine's uid can follow names inside the user-owned profile.
  as_engine bash -e -u -c '
    umask 077
    target=$1
    tmp="$(mktemp -- "$(dirname -- "$target")/.lemonvpn-init.XXXXXXXX")"
    trap "rm -f -- \"$tmp\"" EXIT
    cat > "$tmp"
    mv -fT -- "$tmp" "$target"
  ' write-data "$1"
}

cleanup_lan_rules() {
  # Delete the exact rules this supervisor added, not every rule at a shared
  # priority. In particular proxy-only shutdown must never touch host routes.
  local i
  for i in "${!LAN_RULE_CIDRS[@]}"; do
    ip "${LAN_RULE_FAMILIES[$i]}" rule del to "${LAN_RULE_CIDRS[$i]}" \
      lookup main pref "$LAN_RULE_PREF" protocol "$LAN_RULE_PROTOCOL" >/dev/null 2>&1 || true
  done
  LAN_RULE_FAMILIES=()
  LAN_RULE_CIDRS=()
}

add_physical_route_rule() {
  local family="$1" cidr="$2" label="$3"
  local i
  for i in "${!LAN_RULE_CIDRS[@]}"; do
    if [[ "${LAN_RULE_FAMILIES[$i]}" == "$family" && "${LAN_RULE_CIDRS[$i]}" == "$cidr" ]]; then
      return 0
    fi
  done
  if ! ip "$family" rule add to "$cidr" lookup main pref "$LAN_RULE_PREF" \
      protocol "$LAN_RULE_PROTOCOL" 2>/dev/null; then
    # Reclaim exact LemonVPN rules left by a terminated supervisor.
    local existing
    existing="$(ip -N -o "$family" rule show | awk -v pref="$LAN_RULE_PREF:" \
      -v dest="$cidr" -v proto="$LAN_RULE_PROTOCOL" \
      'NF == 9 && $1 == pref && $2 == "from" && $3 == "all" && $4 == "to" &&
       $5 == dest && $6 == "lookup" && $7 == "254" && $8 == "proto" && $9 == proto')" || return 1
    if [[ -z "$existing" ]]; then
      log "Cannot preserve physical route $cidr ($label)."
      return 1
    fi
  fi
  LAN_RULE_FAMILIES+=("$family")
  LAN_RULE_CIDRS+=("$cidr")
  log "TUN: keeping $cidr on the physical route ($label)"
}

add_lan_exclusions() {
  # Keep both address families reachable on the LAN before capture at 9000.
  local family iface cidr
  for family in -4 -6; do
    while read -r iface cidr; do
      case "$iface" in
        lo|docker*|br-*|veth*|virbr*|tun*|LemonVPN) continue ;;
      esac
      [[ "$cidr" == */* ]] || continue
      [[ "$cidr" == fe80::* || "$cidr" == 169.254.* ]] && continue
      add_physical_route_rule "$family" "$cidr" "$iface" || return 1
    done < <(ip -o "$family" route show table main scope link 2>/dev/null | \
      awk '{iface=""; for (i=2; i<NF; i++) if ($i=="dev") {iface=$(i+1); break} if (iface != "" && $1 != "default") print iface, $1}')
  done
}

add_custom_exclusions() {
  local raw="${LEMONVPN_TUN_EXCLUDE_CIDRS:-}"
  [[ -n "${raw//[[:space:],]/}" ]] || return 0
  local entry family addr prefix octet
  local -a entries=() octets=()
  IFS=',' read -ra entries <<< "$raw"
  for entry in "${entries[@]}"; do
    entry="${entry#"${entry%%[![:space:]]*}"}"
    entry="${entry%"${entry##*[![:space:]]}"}"
    [[ -n "$entry" ]] || continue
    [[ "$entry" == */* ]] || { log "Invalid LEMONVPN_TUN_EXCLUDE_CIDRS entry: $entry"; return 1; }
    addr="${entry%/*}"
    prefix="${entry#*/}"
    [[ "$prefix" =~ ^[0-9]{1,3}$ ]] || { log "Invalid LEMONVPN_TUN_EXCLUDE_CIDRS prefix: $entry"; return 1; }
    if [[ "$addr" == *:* ]]; then
      [[ "$addr" =~ ^[0-9A-Fa-f:.]+$ ]] && (( 10#$prefix >= 1 && 10#$prefix <= 128 )) \
        || { log "Invalid IPv6 CIDR in LEMONVPN_TUN_EXCLUDE_CIDRS: $entry"; return 1; }
      family=-6
    else
      [[ "$addr" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] && (( 10#$prefix >= 1 && 10#$prefix <= 32 )) \
        || { log "Invalid IPv4 CIDR in LEMONVPN_TUN_EXCLUDE_CIDRS: $entry"; return 1; }
      IFS=. read -ra octets <<< "$addr"
      for octet in "${octets[@]}"; do
        (( 10#$octet <= 255 )) || { log "Invalid IPv4 CIDR in LEMONVPN_TUN_EXCLUDE_CIDRS: $entry"; return 1; }
      done
      family=-4
    fi
    add_physical_route_rule "$family" "$entry" "custom" || return 1
  done
}

maybe_read_secret() {
  # $1 = value, $2 = variable holding a file path
  local value="$1" file_var="$2" file_value=""
  if [[ -n "${!file_var:-}" ]]; then
    [[ -r "${!file_var}" ]] || { log "ERROR: cannot read ${!file_var}"; return 1; }
    file_value="$(<"${!file_var}")"
    printf '%s' "$file_value"
  else
    printf '%s' "$value"
  fi
}

stop_child() {
  local pid="$1" grace="$2" deadline=$((SECONDS + $2))
  [[ -n "$pid" ]] || return 0
  kill -TERM "$pid" 2>/dev/null || true
  while kill -0 "$pid" 2>/dev/null; do
    if (( SECONDS >= deadline )); then
      log "Process $pid did not stop in ${grace}s; terminating it."
      kill -KILL "$pid" 2>/dev/null || true
      break
    fi
    sleep 0.1
  done
  wait "$pid" 2>/dev/null || true
}

shutdown() {
  local code="${1:-0}"
  trap - EXIT TERM INT
  stop_child "$WATCHDOG_PID" 1
  stop_child "$NGINX_PID" 3
  if [[ -n "$ENGINE_PID" ]] && kill -0 "$ENGINE_PID" 2>/dev/null; then
    # Only talk to our own listener. A foreign process on this port is never
    # authorized by a successful generic /health response.
    if /usr/local/bin/lemonvpn-healthcheck --engine-only; then
      printf 'X-LemonVPN-Container-Stop: %s\n' "$TUN_STOP_TOKEN" |
        curl -fsS --noproxy '*' --max-time 6 -X POST -H 'Content-Type: application/json' -H @- \
          -d '{"enabled":false}' "http://127.0.0.1:$ENGINE_PORT/api/v1/tun/set" >/dev/null 2>&1 ||
        log "TUN shutdown request did not complete."
    fi
  fi
  stop_child "$ENGINE_PID" 3
  stop_child "$NGINX_LOG_PID" 1
  stop_child "$BROKER_PID" 18
  if (( GATEWAY_OWNED )); then
    /usr/local/bin/lemonvpn-tun-forward stop "$SERVICE_DIR/runtime" || log "Gateway rule cleanup remains pending"
    GATEWAY_OWNED=0
  fi
  cleanup_lan_rules
  rm -f "$RUN_DIR/engine.pid" "$RUN_DIR/gateway-required"
  log "Stopped (exit $code)."
  exit "$code"
}

fatal() { log "ERROR: $*"; shutdown 1; }

prepare_credentials() {
  [[ ! -L "$DATA_DIR" ]] || fatal "The data directory must be a real directory"
  mkdir -p -- "$DATA_DIR" /run/nginx-auth
  chown --no-dereference "$RUN_UID:$RUN_GID" "$DATA_DIR" 2>/dev/null || true
  as_engine test -w "$DATA_DIR" || fatal "The data directory must be writable by uid $RUN_UID"

  local user="${LEMONVPN_UI_USERNAME:-admin}"
  local password
  [[ -n "$user" && "$user" != *:* && "$user" != *$'\n'* && "$user" != *$'\r'* ]] \
    || fatal "LEMONVPN_UI_USERNAME must be one line, nonempty and without ':'"
  password="$(maybe_read_secret "${LEMONVPN_UI_PASSWORD:-}" LEMONVPN_UI_PASSWORD_FILE)"
  if [[ -z "$password" ]]; then
    if data_exists "$DATA_DIR/ui-password"; then
      password="$(as_engine cat -- "$DATA_DIR/ui-password")"
    else
      password="$(random_secret)"
      printf '%s' "$password" | write_data "$DATA_DIR/ui-password"
      log "Generated Web UI password for user '$user'. Read $DATA_DIR/ui-password."
    fi
  fi
  [[ -n "$password" && "$password" != *$'\n'* && "$password" != *$'\r'* ]] \
    || fatal "Web UI password must be one line"
  local hash
  hash="$(printf '%s\n' "$password" | openssl passwd -apr1 -stdin)"
  printf '%s:%s\n' "$user" "$hash" > /run/nginx-auth/htpasswd
  chmod 755 /run/nginx-auth
  chmod 644 /run/nginx-auth/htpasswd
}

prepare_lan() {
  local file="$DATA_DIR/lan-settings.json"
  local enabled="${LEMONVPN_LAN_ENABLED:-1}"
  local bind="${LEMONVPN_LAN_BIND:-0.0.0.0}"
  local port="${LEMONVPN_LAN_PORT:-18081}"
  local username="${LEMONVPN_LAN_USERNAME:-lemonvpn}"
  local advertised="${LEMONVPN_LAN_ADVERTISED_ADDRESS:-}"
  local password auth octet first second
  local -a octets

  if [[ "${LEMONVPN_LAN_RESEED:-0}" != 1 ]] && data_exists "$file"; then
    log "Keeping saved LAN settings; environment changes need LEMONVPN_LAN_RESEED=1."
    return 0
  fi
  [[ "$enabled" == 0 || "$enabled" == 1 ]] || fatal "LEMONVPN_LAN_ENABLED must be 0 or 1"
  if [[ "$enabled" == 0 ]] && ! data_exists "$file"; then
    return 0
  fi
  [[ "$bind" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || fatal "Invalid LEMONVPN_LAN_BIND"
  IFS=. read -ra octets <<< "$bind"
  for octet in "${octets[@]}"; do
    (( 10#$octet <= 255 )) || fatal "Invalid LEMONVPN_LAN_BIND"
  done
  printf -v bind '%d.%d.%d.%d' "$((10#${octets[0]}))" "$((10#${octets[1]}))" \
    "$((10#${octets[2]}))" "$((10#${octets[3]}))"
  first=$((10#${octets[0]})); second=$((10#${octets[1]}))
  [[ "$bind" == 0.0.0.0 ]] || (( first == 10 || (first == 172 && second >= 16 && second <= 31) || (first == 192 && second == 168) )) \
    || fatal "LEMONVPN_LAN_BIND must be 0.0.0.0 or a private IPv4 address"
  [[ "$port" =~ ^[0-9]{1,5}$ ]] || fatal "Invalid LEMONVPN_LAN_PORT"
  port=$((10#$port))
  (( port >= 1024 && port <= 65535 && port != ENGINE_PORT && port != UI_PORT )) \
    || fatal "LEMONVPN_LAN_PORT must be 1024..65535 and cannot match the engine or UI port"

  local advertised_json=null
  if [[ -n "$advertised" ]]; then
    [[ "$advertised" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || fatal "Invalid LEMONVPN_LAN_ADVERTISED_ADDRESS"
    IFS=. read -ra octets <<< "$advertised"
    for octet in "${octets[@]}"; do (( 10#$octet <= 255 )) || fatal "Invalid LEMONVPN_LAN_ADVERTISED_ADDRESS"; done
    first=$((10#${octets[0]})); second=$((10#${octets[1]}))
    (( first == 10 || (first == 172 && second >= 16 && second <= 31) || (first == 192 && second == 168) )) \
      || fatal "LEMONVPN_LAN_ADVERTISED_ADDRESS must be a private IPv4 address"
    printf -v advertised '%d.%d.%d.%d' "$first" "$second" "$((10#${octets[2]}))" "$((10#${octets[3]}))"
    advertised_json="\"$advertised\""
  fi

  [[ -n "$username" ]] || username="lemonvpn"
  password="$(maybe_read_secret "${LEMONVPN_LAN_PASSWORD:-}" LEMONVPN_LAN_PASSWORD_FILE)"
  if [[ "$enabled" == 1 && -z "$password" && "${LEMONVPN_LAN_ALLOW_ANONYMOUS:-0}" != 1 ]]; then
    password="$(random_secret)"
    log "Generated LAN proxy credentials for user '$username'. Read $file."
  fi
  # Same limits as engine-core::lan::Settings: reject bad credentials before
  # generating JSON, so a tab/control character never silently disables LAN.
  local LC_ALL=C
  [[ "$username" =~ ^[!-~]+$ && ${#username} -le 128 && "$username" != *:* ]] \
    || fatal "LAN username must be 1..128 visible ASCII characters, without ':'"
  [[ -z "$password" || ( "$password" =~ ^[!-~]+$ && ${#password} -le 128 ) ]] \
    || fatal "LAN password must be 1..128 visible ASCII characters"

  auth="null"
  if [[ -n "$password" ]]; then
    auth="{\"username\":\"$(json_escape "$username")\",\"password\":\"$(json_escape "$password")\"}"
  elif [[ "$enabled" == 1 && "${LEMONVPN_LAN_ALLOW_ANONYMOUS:-0}" != 1 ]]; then
    die_lan_credentials
  fi

  local enabled_json=false
  [[ "$enabled" == 1 ]] && enabled_json=true
  printf '{"enabled":%s,"bind_address":"%s","port":%s,"advertised_address":%s,"authentication":%s}\n' \
    "$enabled_json" "$bind" "$port" "$advertised_json" "$auth" | write_data "$file"
}

# The root broker cleans its own protocol-242 egress journal. Capture rules
# without ownership markers may belong to another VPN, even without a LemonVPN
# interface, so never delete them by priority/table here. The broker rejects
# occupied capture slots before starting its kernel.
prepare_tun_namespace() {
  ! ip link show LemonVPN >/dev/null 2>&1
}

install_tun_service() {
  local parent
  parent="$(dirname "$SERVICE_DIR")"
  mkdir -p "$SERVICE_DIR"
  # The engine runs as uid 1000 and must traverse /var/lib/lemonvpn to see the
  # service registration. prepare_lan sets umask 077 for its credential file,
  # which would otherwise leave this parent directory unreadable to the engine.
  chmod 755 "$parent" "$SERVICE_DIR"
  # A dedicated volume survives container recreation without exposing root
  # runtime configuration and its controller secret to the unprivileged UI.
  install -d -m 700 -o 0 -g 0 "$SERVICE_DIR/runtime"
  cp "$SERVICE_BIN" "$RESOURCE_DIR/lemonvpn-kernel" "$SERVICE_DIR/"
  chmod 755 "$SERVICE_DIR/lemonvpn-service" "$SERVICE_DIR/lemonvpn-kernel"
  printf '{"manager":"Standalone","owner":%s}' "$RUN_UID" > "$SERVICE_DIR/service.json"
  chmod 600 "$SERVICE_DIR/service.json"
}

start_engine() {
  # Send logs straight to Docker's configured rotating driver. A second append-
  # only /tmp log would grow forever despite json-file max-size/max-file.
  setpriv --reuid="$RUN_UID" --regid="$RUN_GID" --init-groups \
    env LEMONVPN_DATA_DIR="$DATA_DIR" \
        LEMONVPN_ENGINE_PORT="$ENGINE_PORT" \
        LEMONVPN_RESOURCE_DIR="$RESOURCE_DIR" \
        LEMONVPN_DOCKER_TUN_REQUIRED="$TUN_REQUIRED" \
        LEMONVPN_DOCKER_TUN_STOP_TOKEN="$TUN_STOP_TOKEN" \
    /usr/local/bin/lemonvpn-engine 9>&- &
  ENGINE_PID=$!
  printf '%s\n' "$ENGINE_PID" > "$RUN_DIR/engine.pid"
  chmod 644 "$RUN_DIR/engine.pid"

  local deadline=$((SECONDS + 30))
  while (( SECONDS < deadline )); do
    kill -0 "$ENGINE_PID" 2>/dev/null || fatal "engine exited before becoming healthy (see container logs)"
    if /usr/local/bin/lemonvpn-healthcheck --engine-only; then
      log "Engine $ENGINE_PID is healthy on 127.0.0.1:$ENGINE_PORT"
      return 0
    fi
    sleep 0.1
  done
  fatal "engine did not become healthy within 30s"
}

enable_tun() {
  local response wait_seconds="${LEMONVPN_TUN_WAIT_SECONDS:-45}"
  [[ "$wait_seconds" =~ ^[0-9]+$ ]] || wait_seconds=45
  local deadline=$((SECONDS + wait_seconds)) waited=0
  while true; do
    response="$(curl -sS --noproxy '*' --max-time 20 -X POST -H 'Content-Type: application/json' \
      -d '{"enabled":true}' "http://127.0.0.1:$ENGINE_PORT/api/v1/tun/set")" || response=""
    if [[ "$response" == *'"enabled":true'* ]]; then
      if (( waited )) && [[ "${LEMONVPN_TUN_EXCLUDE_LAN:-1}" == 1 ]]; then
        add_lan_exclusions || true
      fi
      log "TUN enabled."
      return 0
    fi
    if [[ "$response" == *'出口暂不可用'* ]] && (( SECONDS < deadline )); then
      if (( ! waited )); then
        waited=1
        log "Waiting up to ${wait_seconds}s for host default route before enabling TUN..."
      fi
      sleep 1
      if [[ "${LEMONVPN_TUN_EXCLUDE_LAN:-1}" == 1 ]]; then
        add_lan_exclusions || true
      fi
      continue
    fi
    break
  done
  log "TUN enable failed: ${response:-no response}"
  return 1
}

tun_unavailable() {
  if [[ "${LEMONVPN_TUN:-0}" == 1 && "${LEMONVPN_TUN_STRICT:-1}" == 1 ]]; then
    fatal "$1"
  fi
  log "$1. Continuing in proxy mode."
}

start_nginx() {
  # FIFO keeps access logs in the rotating Docker log stream. The parent is
  # root-owned; the unprivileged nginx worker can write only the FIFO itself.
  rm -f "$RUN_DIR/nginx-access.fifo"
  mkfifo -m 600 "$RUN_DIR/nginx-access.fifo"
  chown "$RUN_UID:$RUN_GID" "$RUN_DIR/nginx-access.fifo"
  cat "$RUN_DIR/nginx-access.fifo" 9>&- >&2 &
  NGINX_LOG_PID=$!
  local tls="" bind="${LEMONVPN_UI_BIND:-}" listen="$UI_PORT"
  if [[ -n "$bind" ]]; then
    [[ "$bind" == 127.0.0.1 || "$bind" == 0.0.0.0 ]] ||
      fatal "LEMONVPN_UI_BIND must be 127.0.0.1 or 0.0.0.0"
    listen="$bind:$UI_PORT"
  fi
  : > "$RUN_DIR/ui-tls.conf"
  if [[ -n "${LEMONVPN_UI_TLS_CERT_FILE:-}" || -n "${LEMONVPN_UI_TLS_KEY_FILE:-}" ||
        -n "${LEMONVPN_UI_TLS_SERVER_NAME:-}" ]]; then
    [[ -n "${LEMONVPN_UI_TLS_CERT_FILE:-}" && -n "${LEMONVPN_UI_TLS_KEY_FILE:-}" &&
       "${LEMONVPN_UI_TLS_SERVER_NAME:-}" =~ ^[a-zA-Z0-9][a-zA-Z0-9.-]*$ &&
       -r "${LEMONVPN_UI_TLS_CA_FILE:-}" ]] ||
      fatal "UI TLS requires a certificate, key, CA bundle and valid server name"
    grep -Fq '__LEMONVPN_UI_TLS__' /etc/nginx/nginx.conf &&
      grep -Fq '/run/lemonvpn/ui-tls.conf' /etc/nginx/nginx.conf ||
      fatal "UI TLS requires the current Nginx template"
    install -o "$RUN_UID" -g "$RUN_GID" -m 600 -- "$LEMONVPN_UI_TLS_KEY_FILE" "$RUN_DIR/ui-tls.key"
    install -m 644 -- "$LEMONVPN_UI_TLS_CERT_FILE" "$RUN_DIR/ui-tls.crt"
    local published_port="${LEMONVPN_UI_PUBLISHED_PORT:-$UI_PORT}"
    [[ "$published_port" =~ ^[0-9]{1,5}$ ]] && (( 10#$published_port >= 1 && 10#$published_port <= 65535 )) ||
      fatal "Invalid LEMONVPN_UI_PUBLISHED_PORT"
    published_port=$((10#$published_port))
    local redirect_port=":$published_port"
    [[ "$published_port" == 443 ]] && redirect_port=""
    cat > "$RUN_DIR/ui-tls.conf" <<TLS
ssl_certificate $RUN_DIR/ui-tls.crt;
ssl_certificate_key $RUN_DIR/ui-tls.key;
ssl_protocols TLSv1.2 TLSv1.3;
error_page 497 =308 https://$LEMONVPN_UI_TLS_SERVER_NAME$redirect_port\$request_uri;
TLS
    tls=" ssl"
  fi
  if [[ "$bind" == 0.0.0.0 || "${LEMONVPN_UI_PUBLISHED_BIND:-127.0.0.1}" != 127.0.0.1 ]]; then
    [[ -n "$tls" ]] || fatal "Configure Web UI HTTPS before binding it to the LAN"
  fi
  sed -e "s/__LEMONVPN_ENGINE_PORT__/$ENGINE_PORT/g" \
      -e "s/__LEMONVPN_UI_PORT__/$listen/g" -e "s/__LEMONVPN_UI_TLS__/$tls/g" \
      /etc/nginx/nginx.conf > "$RUN_DIR/nginx.conf"
  chmod 644 "$RUN_DIR/nginx.conf"
  setpriv --reuid="$RUN_UID" --regid="$RUN_GID" --init-groups \
    nginx -c "$RUN_DIR/nginx.conf" -g 'daemon off;' 9>&- &
  NGINX_PID=$!
}

watch_services() {
  # A live PID can still be hung. Returning from this child wakes wait -n,
  # which runs normal owned-process cleanup before the restart policy applies.
  # This background subshell must not inherit the supervisor's EXIT trap.
  trap - EXIT TERM INT
  local failures=0 max_failures=6
  while kill -0 "$ENGINE_PID" 2>/dev/null; do
    sleep 10
    if [[ "${LEMONVPN_TUN:-0}" == 1 && "${LEMONVPN_TUN_EXCLUDE_LAN:-1}" == 1 ]]; then
      add_lan_exclusions || true
    fi
    if [[ -f "$RUN_DIR/gateway-required" ]] &&
      ! timeout 2 /usr/local/bin/lemonvpn-tun-forward check "$SERVICE_DIR/runtime"; then
      log "Gateway forwarding rules need reconciliation."
      timeout 6 /usr/local/bin/lemonvpn-tun-forward start "$SERVICE_DIR/runtime" ||
        log "Gateway forwarding reconciliation failed."
    fi
    local check_output
    if check_output="$(/usr/local/bin/lemonvpn-healthcheck 2>&1)"; then
      failures=0
    else
      failures=$((failures + 1))
      log "Local service health check failed $failures/$max_failures."
      [[ -z "$check_output" ]] || printf '%s\n' "$check_output" >&2
      if (( failures >= max_failures )); then
        log "A required service is unavailable; requesting container recovery."
        return 1
      fi
    fi
  done
  return 1
}

die_lan_credentials() {
  fatal "LAN proxy needs LEMONVPN_LAN_USERNAME/PASSWORD (or LEMONVPN_LAN_ALLOW_ANONYMOUS=1)"
}

trap 'shutdown 0' TERM INT
trap 'shutdown $?' EXIT

[[ "$ENGINE_PORT" =~ ^[0-9]{1,5}$ ]] || fatal "Invalid LEMONVPN_ENGINE_PORT"
ENGINE_PORT=$((10#$ENGINE_PORT))
[[ "$UI_PORT" =~ ^[0-9]{1,5}$ ]] || fatal "Invalid LEMONVPN_UI_PORT"
UI_PORT=$((10#$UI_PORT))
(( UI_PORT >= 1024 && UI_PORT <= 65535 )) || fatal "LEMONVPN_UI_PORT must be 1024..65535"
(( ENGINE_PORT >= 1024 && ENGINE_PORT <= 65535 && ENGINE_PORT != UI_PORT )) \
  || fatal "LEMONVPN_ENGINE_PORT must be 1024..65535 and cannot match the UI port"
export LEMONVPN_ENGINE_PORT="$ENGINE_PORT" LEMONVPN_UI_PORT="$UI_PORT"
mkdir -p "$RUN_DIR"
chmod 755 "$RUN_DIR"
rm -f "$RUN_DIR/gateway-required"
if [[ "${LEMONVPN_TUN:-0}" == 1 && "${LEMONVPN_TUN_STRICT:-1}" == 1 ]]; then
  TUN_REQUIRED=1
  TUN_STOP_TOKEN="$(random_secret)"
fi

prepare_credentials
prepare_lan

if [[ "${LEMONVPN_TUN:-0}" == 1 || -c /dev/net/tun ]]; then
  if [[ -c /dev/net/tun ]] && capsh --has-p=cap_net_admin >/dev/null 2>&1; then
    if prepare_tun_namespace; then
      log "TUN capabilities found. Installing standalone broker."
      install_tun_service
      # Serialize this deployment's use of its persistent runtime. Separate
      # deployments still arbitrate capture routes in the privileged broker.
      exec 9>"$SERVICE_DIR/runtime/container.lock"
      if flock -n 9; then
        "$SERVICE_DIR/lemonvpn-service" --run --owner-uid "$RUN_UID" 9>&- &
        BROKER_PID=$!
        for _ in $(seq 1 100); do
          [[ -S "$TUN_SOCKET" ]] && break
          kill -0 "$BROKER_PID" 2>/dev/null || break
          sleep 0.1
        done
        if [[ ! -S "$TUN_SOCKET" ]]; then
          stop_child "$BROKER_PID" 2
          BROKER_PID=""
          tun_unavailable "TUN broker did not become ready"
        fi
      else
        tun_unavailable "TUN runtime is already owned by a running container"
      fi
    else
      tun_unavailable "Another LemonVPN TUN is active in this network namespace"
    fi
  else
    tun_unavailable "TUN needs /dev/net/tun and CAP_NET_ADMIN"
  fi
fi

start_engine

if [[ "${LEMONVPN_TUN:-0}" == 1 && -n "$BROKER_PID" ]]; then
  if [[ "${LEMONVPN_TUN_EXCLUDE_LAN:-1}" == 1 ]] && ! add_lan_exclusions; then
    cleanup_lan_rules
    tun_unavailable "Could not preserve LAN routes"
  elif ! add_custom_exclusions; then
    cleanup_lan_rules
    tun_unavailable "Could not apply custom TUN route exclusions"
  elif ! enable_tun; then
    cleanup_lan_rules
    tun_unavailable "TUN was requested but could not be enabled"
  elif [[ "${LEMONVPN_TUN_GATEWAY:-0}" == 1 ]]; then
    GATEWAY_OWNED=1
    if /usr/local/bin/lemonvpn-tun-forward start "$SERVICE_DIR/runtime"; then
      if (( TUN_REQUIRED )); then
        touch "$RUN_DIR/gateway-required"
      fi
    else
      /usr/local/bin/lemonvpn-tun-forward stop "$SERVICE_DIR/runtime" || log "Gateway rule cleanup remains pending"
      GATEWAY_OWNED=0
      if [[ "${LEMONVPN_TUN_STRICT:-1}" != 1 ]]; then
        curl -fsS --noproxy '*' --max-time 15 -H 'Content-Type: application/json' \
          -d '{"enabled":false}' "http://127.0.0.1:$ENGINE_PORT/api/v1/tun/set" >/dev/null || fatal "Could not stop TUN after gateway setup failed"
        cleanup_lan_rules
      fi
      tun_unavailable "Could not prepare TUN gateway forwarding"
    fi
  fi
fi

start_nginx
watch_services 9>&- &
WATCHDOG_PID=$!

log "Ready: Web UI on ${LEMONVPN_UI_BIND:-0.0.0.0}:$UI_PORT; saved LAN settings remain authoritative."
log "Generated UI password (if any): $DATA_DIR/ui-password; LAN settings: $DATA_DIR/lan-settings.json; MCP settings: $DATA_DIR/mcp.json"

if wait -n "$NGINX_PID" "$ENGINE_PID" "$NGINX_LOG_PID" "$WATCHDOG_PID" ${BROKER_PID:+"$BROKER_PID"}; then
  :
fi
log "A child process exited; shutting down."
shutdown 1
