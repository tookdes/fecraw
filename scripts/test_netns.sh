#!/bin/bash
# Privileged end-to-end smoke test for the real Linux data plane.
# Covers raw fakeTCP + AEAD + small-packet framing, TUN forwarding,
# SIGTERM delivery and automatic iptables rule cleanup.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
BIN="$ROOT_DIR/fecraw"
SERVER_NS="fecraw-s-$$"
CLIENT_NS="fecraw-c-$$"
SERVER_PIDFILE="/tmp/fecraw-server-$$.pid"
CLIENT_PIDFILE="/tmp/fecraw-client-$$.pid"
SERVER_LOG="/tmp/fecraw-server-$$.log"
CLIENT_LOG="/tmp/fecraw-client-$$.log"
SERVER_IF="fs$$"
CLIENT_IF="fc$$"
SERVER_WRAPPER=""
CLIENT_WRAPPER=""

log() { printf '[netns] %s\n' "$*"; }

dump_logs() {
    echo "----- server log -----" >&2
    [ -f "$SERVER_LOG" ] && tail -n 200 "$SERVER_LOG" >&2 || true
    echo "----- client log -----" >&2
    [ -f "$CLIENT_LOG" ] && tail -n 200 "$CLIENT_LOG" >&2 || true
}

fail() {
    echo "[netns] FAIL: $*" >&2
    dump_logs
    exit 1
}

pid_alive() {
    local pid="$1"
    sudo kill -0 "$pid" >/dev/null 2>&1
}

stop_pidfile() {
    local pidfile="$1"
    [ -f "$pidfile" ] || return 0
    local pid
    pid="$(cat "$pidfile" 2>/dev/null || true)"
    [ -n "$pid" ] || return 0
    if pid_alive "$pid"; then
        sudo kill -TERM "$pid" >/dev/null 2>&1 || true
        for _ in $(seq 1 50); do
            pid_alive "$pid" || return 0
            sleep 0.1
        done
        sudo kill -KILL "$pid" >/dev/null 2>&1 || true
    fi
}

cleanup() {
    set +e
    stop_pidfile "$CLIENT_PIDFILE"
    stop_pidfile "$SERVER_PIDFILE"
    [ -n "$CLIENT_WRAPPER" ] && wait "$CLIENT_WRAPPER" 2>/dev/null
    [ -n "$SERVER_WRAPPER" ] && wait "$SERVER_WRAPPER" 2>/dev/null
    sudo ip netns del "$CLIENT_NS" >/dev/null 2>&1
    sudo ip netns del "$SERVER_NS" >/dev/null 2>&1
    rm -f "$SERVER_PIDFILE" "$CLIENT_PIDFILE" "$SERVER_LOG" "$CLIENT_LOG"
}
trap cleanup EXIT

[ -x "$BIN" ] || fail "fecraw binary missing: $BIN"
[ -f "$ROOT_DIR/build/libudp2raw_raw.so" ] || fail "raw shared library missing"
command -v ip >/dev/null || fail "iproute2 is required"
command -v iptables >/dev/null || fail "iptables is required"
command -v ping >/dev/null || fail "ping is required"
[ -e /dev/net/tun ] || fail "/dev/net/tun is unavailable"

log "creating isolated veth topology"
sudo ip netns add "$SERVER_NS"
sudo ip netns add "$CLIENT_NS"
sudo ip link add "$SERVER_IF" type veth peer name "$CLIENT_IF"
sudo ip link set "$SERVER_IF" netns "$SERVER_NS"
sudo ip link set "$CLIENT_IF" netns "$CLIENT_NS"
sudo ip -n "$SERVER_NS" link set lo up
sudo ip -n "$CLIENT_NS" link set lo up
sudo ip -n "$SERVER_NS" addr add 10.250.0.1/24 dev "$SERVER_IF"
sudo ip -n "$CLIENT_NS" addr add 10.250.0.2/24 dev "$CLIENT_IF"
sudo ip -n "$SERVER_NS" link set "$SERVER_IF" up
sudo ip -n "$CLIENT_NS" link set "$CLIENT_IF" up

start_in_ns() {
    local ns="$1" pidfile="$2" logfile="$3"
    shift 3
    # The shell writes its real process PID and then execs fecraw, so the PID
    # remains valid even though sudo/ip-netns-exec are wrapper processes.
    sudo ip netns exec "$ns" sh -c 'echo $$ > "$1"; shift; exec "$@"' sh "$pidfile" "$@" >"$logfile" 2>&1 &
    LAST_WRAPPER=$!
}

COMMON_ARGS=(
    --key netns-e2e-key
    --raw-mode faketcp
    --cipher aes256gcm
    --auth none
    --subnet 10.22.22.0
    --tun-dev tun0
    --tun-mtu 1380
    --fec 4:1
    --fec-codec rs
    --small-pkt 256
    --auto-rule
    --disable-bpf
    --log-level 4
)

log "starting server"
start_in_ns "$SERVER_NS" "$SERVER_PIDFILE" "$SERVER_LOG"     "$BIN" -s --listen 10.250.0.1:4096 "${COMMON_ARGS[@]}"
SERVER_WRAPPER="$LAST_WRAPPER"

for _ in $(seq 1 100); do
    [ -s "$SERVER_PIDFILE" ] && break
    sleep 0.05
done
[ -s "$SERVER_PIDFILE" ] || fail "server did not publish a PID"
SERVER_PID="$(cat "$SERVER_PIDFILE")"
pid_alive "$SERVER_PID" || fail "server exited during startup"

log "starting client"
start_in_ns "$CLIENT_NS" "$CLIENT_PIDFILE" "$CLIENT_LOG"     "$BIN" -c --listen 10.250.0.2:3333 --remote 10.250.0.1:4096 "${COMMON_ARGS[@]}"
CLIENT_WRAPPER="$LAST_WRAPPER"

for _ in $(seq 1 100); do
    [ -s "$CLIENT_PIDFILE" ] && break
    sleep 0.05
done
[ -s "$CLIENT_PIDFILE" ] || fail "client did not publish a PID"
CLIENT_PID="$(cat "$CLIENT_PIDFILE")"
pid_alive "$CLIENT_PID" || fail "client exited during startup"

log "waiting for TUN devices and automatic raw rules"
for _ in $(seq 1 100); do
    if sudo ip -n "$SERVER_NS" link show tun0 >/dev/null 2>&1 &&
       sudo ip -n "$CLIENT_NS" link show tun0 >/dev/null 2>&1; then
        break
    fi
    sleep 0.1
done
sudo ip -n "$SERVER_NS" link show tun0 >/dev/null 2>&1 || fail "server tun0 was not created"
sudo ip -n "$CLIENT_NS" link show tun0 >/dev/null 2>&1 || fail "client tun0 was not created"

for _ in $(seq 1 100); do
    if sudo ip netns exec "$SERVER_NS" iptables -S 2>/dev/null | grep -q 'udp2rawDwrW' &&
       sudo ip netns exec "$CLIENT_NS" iptables -S 2>/dev/null | grep -q 'udp2rawDwrW'; then
        break
    fi
    sleep 0.1
done
sudo ip netns exec "$SERVER_NS" iptables -S | grep -q 'udp2rawDwrW' || fail "server raw iptables rule was not installed"
sudo ip netns exec "$CLIENT_NS" iptables -S | grep -q 'udp2rawDwrW' || fail "client raw iptables rule was not installed"

# Point-to-point ioctl configuration normally installs peer routes. Replace
# them explicitly to make the test independent of distro route defaults.
sudo ip -n "$CLIENT_NS" route replace 10.22.22.1 dev tun0
sudo ip -n "$SERVER_NS" route replace 10.22.22.2 dev tun0

log "probing the encrypted FEC tunnel"
PING_OK=0
for _ in $(seq 1 25); do
    if sudo ip netns exec "$CLIENT_NS" ping -n -c 1 -W 1 10.22.22.1 >/dev/null 2>&1; then
        PING_OK=1
        break
    fi
    pid_alive "$SERVER_PID" || fail "server died while waiting for tunnel"
    pid_alive "$CLIENT_PID" || fail "client died while waiting for tunnel"
    sleep 0.2
done
[ "$PING_OK" -eq 1 ] || fail "TUN ping never crossed fakeTCP/AEAD/FEC bridge"

# Exercise several small packets through the fast path.
sudo ip netns exec "$CLIENT_NS" ping -n -c 5 -W 1 10.22.22.1 >/dev/null ||
    fail "steady-state small-packet ping failed"

# 900-byte ICMP payload is well above --small-pkt 256 and therefore must use
# the normal RS encoder/decoder rather than the duplicate-small-packet path.
log "probing normal RS FEC path with a large inner packet"
sudo ip netns exec "$CLIENT_NS" ping -n -c 3 -W 1 -s 900 10.22.22.1 >/dev/null ||
    fail "large-packet RS FEC ping failed"

log "restarting client while server remains alive"
RESTART_START_S="$(date +%s)"
sudo kill -TERM "$CLIENT_PID"
for _ in $(seq 1 50); do
    pid_alive "$CLIENT_PID" || break
    sleep 0.1
done
pid_alive "$CLIENT_PID" && fail "client ignored SIGTERM during restart"

# The client cleans up its own raw rule on graceful systemctl-style restart.
for _ in $(seq 1 50); do
    if ! sudo ip netns exec "$CLIENT_NS" iptables -S 2>/dev/null | grep -q 'udp2rawDwrW'; then
        break
    fi
    sleep 0.1
done
if sudo ip netns exec "$CLIENT_NS" iptables -S 2>/dev/null | grep -q 'udp2rawDwrW'; then
    fail "old client iptables chain survived restart"
fi

rm -f "$CLIENT_PIDFILE"
start_in_ns "$CLIENT_NS" "$CLIENT_PIDFILE" "$CLIENT_LOG"     "$BIN" -c --listen 10.250.0.2:3333 --remote 10.250.0.1:4096 "${COMMON_ARGS[@]}"
CLIENT_WRAPPER="$LAST_WRAPPER"

for _ in $(seq 1 100); do
    [ -s "$CLIENT_PIDFILE" ] && break
    sleep 0.05
done
[ -s "$CLIENT_PIDFILE" ] || fail "restarted client did not publish a PID"
CLIENT_PID="$(cat "$CLIENT_PIDFILE")"
pid_alive "$CLIENT_PID" || fail "restarted client exited during startup"

for _ in $(seq 1 150); do
    if sudo ip -n "$CLIENT_NS" link show tun0 >/dev/null 2>&1; then
        sudo ip -n "$CLIENT_NS" route replace 10.22.22.1 dev tun0 >/dev/null 2>&1 || true
        if sudo ip netns exec "$CLIENT_NS" ping -n -c 1 -W 1 10.22.22.1 >/dev/null 2>&1; then
            break
        fi
    fi
    pid_alive "$SERVER_PID" || fail "server died during client restart"
    pid_alive "$CLIENT_PID" || fail "restarted client died before reconnect"
    sleep 0.1
done

sudo ip netns exec "$CLIENT_NS" ping -n -c 3 -W 1 10.22.22.1 >/dev/null ||
    fail "small-packet traffic did not recover after client restart"
sudo ip netns exec "$CLIENT_NS" ping -n -c 2 -W 1 -s 900 10.22.22.1 >/dev/null ||
    fail "RS FEC traffic did not recover after client restart"

RESTART_ELAPSED_S=$(( $(date +%s) - RESTART_START_S ))
if [ "$RESTART_ELAPSED_S" -gt 20 ]; then
    fail "client restart took ${RESTART_ELAPSED_S}s (expected <=20s)"
fi
if ! grep -q 'peer session reset, bridge generation=' "$SERVER_LOG"; then
    fail "server did not reset protocol/FEC receive epoch for restarted client"
fi

log "client restart reconnected in ${RESTART_ELAPSED_S}s without restarting server"

log "sending SIGTERM to both real fecraw PIDs"
sudo kill -TERM "$CLIENT_PID"
sudo kill -TERM "$SERVER_PID"

for _ in $(seq 1 50); do
    if ! pid_alive "$CLIENT_PID" && ! pid_alive "$SERVER_PID"; then
        break
    fi
    sleep 0.1
done
pid_alive "$CLIENT_PID" && fail "client ignored final SIGTERM"
pid_alive "$SERVER_PID" && fail "server ignored final SIGTERM"

# raw_api_cleanup() must have removed the per-process chains before exit.
if sudo ip netns exec "$SERVER_NS" iptables -S 2>/dev/null | grep -q 'udp2rawDwrW'; then
    fail "server left udp2raw iptables chains after SIGTERM"
fi
if sudo ip netns exec "$CLIENT_NS" iptables -S 2>/dev/null | grep -q 'udp2rawDwrW'; then
    fail "client left udp2raw iptables chains after SIGTERM"
fi

log "PASS: handshake + AEAD + small-packet + RS-FEC + client-restart reconnect + SIGTERM + iptables cleanup"
