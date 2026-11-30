#!/usr/bin/env bash
# Isolated Docker datapath test. nsenter is used only for test-container namespaces.
set -euo pipefail
image="${1:?usage: smoke.sh <image> [--tun]}"
[[ "$EUID" == 0 ]] || { echo "Run with sudo to enter the test container namespaces" >&2; exit 2; }
cd -- "$(dirname -- "$0")"
name="lemonvpn-smoke-$$"
origin_name="$name-origin"
network="$name-net"
data="$(mktemp -d)"
origin=192.0.2.42
fixture=""
keep=""
mode=()
if [[ "${2:-}" == --tun ]]; then
  mode=(--device /dev/net/tun -e LEMONVPN_TUN=1 -e LEMONVPN_TUN_STRICT=1 -e LEMONVPN_TUN_EXCLUDE_LAN=0)
fi

cleanup() {
  local code=$?
  if (( code != 0 )); then docker logs --tail 40 "$name" >&2 || true; fi
  [[ -z "$fixture" ]] || kill "$fixture" 2>/dev/null || true
  [[ -z "$keep" ]] || kill "$keep" 2>/dev/null || true
  docker rm -fv "$name" "$origin_name" >/dev/null 2>&1 || true
  docker network rm "$network" >/dev/null 2>&1 || true
  rm -rf -- "$data"
}
trap cleanup EXIT
fail() { printf 'FAIL %s\n' "$*" >&2; exit 1; }
retry() {
  local count
  for ((count=0;count<60;count++)); do
    "$@" && return
    sleep 1
  done
  return 1
}
host_port() {
  docker port "$name" "$1" | awk -F: 'NR == 1 {print $NF}'
}

docker network create "$network" >/dev/null
docker run -d --name "$origin_name" --network "$network" --cap-add NET_ADMIN \
  --entrypoint /bin/sleep "$image" 300 >/dev/null
docker exec "$origin_name" ip addr add "$origin/32" dev lo
origin_ip="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$origin_name")"
origin_pid="$(docker inspect -f '{{.State.Pid}}' "$origin_name")"
nsenter --target "$origin_pid" --net python3 -u "$PWD/smoke.py" serve > "$data/fixture.log" 2>&1 &
fixture=$!
retry grep -q '^ready$' "$data/fixture.log" || fail "origin startup"
mkdir "$data/profile"
cat > "$data/profile/config.dae" <<EOF
dns {
  upstream {
    default: 'udp://$origin:5300'
  }
}
routing {
  fallback: direct
}
EOF
port="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')"
dns_port="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')"
docker run -d --name "$name" --network "$network" --cap-add NET_ADMIN --stop-timeout 35 \
  "${mode[@]}" -p 127.0.0.1::8080 \
  -p "127.0.0.1:$port:18081/tcp" -p "127.0.0.1:$port:18081/udp" \
  -p "127.0.0.1:$dns_port:1053/tcp" -p "127.0.0.1:$dns_port:1053/udp" \
  -v "$data/profile:/data" -e LEMONVPN_UI_PASSWORD=testpass \
  -e LEMONVPN_LAN_UDP_USE_TCP_HOST=1 -e LEMONVPN_LAN_USERNAME=u -e LEMONVPN_LAN_PASSWORD=p \
  "$image" >/dev/null
retry docker exec "$name" /usr/local/bin/lemonvpn-healthcheck >/dev/null 2>&1 || fail "container health"
if (( ${#mode[@]} )); then
  # Only sockets explicitly bound to the physical interface may take the
  # synthetic origin route. An unbound request must traverse the real TUN.
  docker exec "$name" ip route add "$origin/32" via "$origin_ip" dev eth0 table 4242
  docker exec "$name" ip rule add pref 8749 oif eth0 to "$origin/32" lookup 4242
else
  docker exec "$name" ip route add "$origin/32" via "$origin_ip"
fi
ui="http://127.0.0.1:$(host_port 8080/tcp)"
url="http://$origin:8080/"
[[ "$(curl --noproxy '*' -s -o /dev/null -w '%{http_code}' "$ui/api")" == 401 ]] || fail "unauthenticated UI API"
curl --noproxy '*' -fsS -u admin:testpass "$ui/api" | grep -F '"api_major":1' >/dev/null
[[ "$(curl --noproxy '' --max-time 10 -fsS --proxytunnel -x "http://u:p@127.0.0.1:$port" "$url")" == lemonvpn-docker-fixture ]]
[[ "$(curl --noproxy '' --max-time 10 -fsS --socks5-hostname "u:p@127.0.0.1:$port" "$url")" == lemonvpn-docker-fixture ]]
if curl --noproxy '' --max-time 6 -fsS --socks5-hostname "u:wrong@127.0.0.1:$port" "$url" >/dev/null 2>&1; then
  fail "wrong SOCKS5 password accepted"
fi
dns_url="$ui/api/v1/dns/listener"
dns_settings="$(curl --noproxy '*' -fsS -u admin:testpass "$dns_url" | python3 -c '
import json,sys
current=json.load(sys.stdin)
current["settings"].update(enabled=True,port=1053)
print(json.dumps({key: current[key] for key in ("revision","settings")}))
')"
curl --noproxy '*' -fsS -u admin:testpass -X PUT -H 'Content-Type: application/json' \
  -d "$dns_settings" "$dns_url" >/dev/null
python3 smoke.py "$port" "$dns_port"
docker exec "$name" curl --noproxy '*' -fsS http://127.0.0.1:18080/health/dns >/dev/null

if (( ${#mode[@]} )); then
  status="$(docker exec "$name" curl --noproxy '*' -sS -o /dev/null -w '%{http_code}' \
    -H 'Content-Type: application/json' -d '{"enabled":false}' http://127.0.0.1:18080/api/v1/tun/set)"
  [[ "$status" == 409 ]] || fail "strict TUN allowed an interactive stop"
  docker exec "$name" ip -o link show up dev LemonVPN | grep -F LemonVPN >/dev/null
  docker exec "$name" ip rule | grep '^9000:' >/dev/null
  docker exec "$name" ip route get "$origin" | grep 'dev LemonVPN' >/dev/null || fail "origin route does not traverse TUN"
  [[ "$(docker exec "$name" curl --noproxy '*' --max-time 10 -fsS "$url")" == lemonvpn-docker-fixture ]]

  [[ "$(docker inspect -f '{{.HostConfig.NetworkMode}}' "$name")" == "$network" ]]
  old_tun_pid="$(docker exec "$name" pgrep -f '^/var/lib/lemonvpn/Service/lemonvpn-kernel ')"
  [[ "$old_tun_pid" =~ ^[0-9]+$ ]]
  docker exec "$name" /bin/kill -STOP "$old_tun_pid"
  degraded=0
  recovered=0
  for _ in $(seq 1 35); do
    if ! docker exec "$name" /usr/local/bin/lemonvpn-healthcheck >/dev/null 2>&1; then
      degraded=1
    elif (( degraded )); then
      new_pid="$(docker exec "$name" pgrep -f '^/var/lib/lemonvpn/Service/lemonvpn-kernel ' || :)"
      if [[ "$new_pid" =~ ^[0-9]+$ && "$new_pid" != "$old_tun_pid" ]]; then
        recovered=1
        break
      fi
    fi
    sleep 1
  done
  (( degraded && recovered )) || fail "suspended TUN kernel did not report failure and recover"
  [[ "$(docker exec "$name" curl --noproxy '*' --max-time 10 -fsS "$url")" == lemonvpn-docker-fixture ]]
  echo "Isolated broker replaced suspended Mihomo and resumed TUN traffic."
fi

docker restart "$name" >/dev/null
retry docker exec "$name" /usr/local/bin/lemonvpn-healthcheck >/dev/null 2>&1 || fail "restart health"
docker exec "$name" test -s /data/lan-settings.json
if (( ${#mode[@]} )); then
  pid="$(docker inspect -f '{{.State.Pid}}' "$name")"
  nsenter --target "$pid" --net /bin/sleep 90 &
  keep=$!
  for _ in $(seq 1 40); do
    [[ "$(readlink "/proc/$keep/ns/net" || :)" == "$(readlink "/proc/$pid/ns/net")" ]] && break
    sleep 0.05
  done
  [[ "$(readlink "/proc/$keep/ns/net")" == "$(readlink "/proc/$pid/ns/net")" ]]
fi
docker stop --time 35 "$name" >/dev/null
[[ "$(docker inspect -f '{{.State.ExitCode}}' "$name")" == 0 ]] || fail "unclean exit"
docker logs "$name" 2>&1 | grep -F '[lemonvpn] Stopped (exit 0).' >/dev/null
if (( ${#mode[@]} )); then
  if nsenter --target "$keep" --net ip link show LemonVPN >/dev/null 2>&1 ||
     nsenter --target "$keep" --net ip rule | grep -Eq '^(9000|8890):'; then
    fail "TUN routes or device survived stop"
  fi
fi
echo "Docker smoke passed ${2:-proxy}."
