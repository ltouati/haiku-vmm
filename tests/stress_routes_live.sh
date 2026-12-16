#!/bin/sh
# Live RenkuOS bare-metal stress test for RSL daemon, VM, and *.rsl.local routes.
# Rapidly creates, restarts, and stops Docker containers + VM HTTP services while
# concurrently polling `rsl --routes` and `rsl --status` with strict timeouts.
set -eu

ROUNDS="${1:-10}"
CA_CERT="/boot/home/config/settings/rsl/certs/rsl-ca.crt"
POLL_PID=""
FAIL_FLAG="/tmp/rsl-stress-poll-failed.$$"
rm -f "$FAIL_FLAG"

cleanup() {
    if [ -n "$POLL_PID" ]; then
        kill "$POLL_PID" 2>/dev/null || true
    fi
    rm -f "$FAIL_FLAG"
    rsl -- docker rm -f stress_a stress_b 2>/dev/null || true
}
trap cleanup EXIT INT TERM

echo "=== RSL Live Route & Daemon Stress Test ($ROUNDS rounds) ==="

# Background poller simulating Deskbar + CLI hammering rsld every 0.5s
(
    while true; do
        if ! timeout 5 rsl --status >/dev/null 2>&1; then
            echo "POLL FAIL: rsl --status hung or failed" > "$FAIL_FLAG"
            exit 1
        fi
        if ! timeout 5 rsl --routes >/dev/null 2>&1; then
            echo "POLL FAIL: rsl --routes hung or failed" > "$FAIL_FLAG"
            exit 1
        fi
        sleep 0.5
    done
) &
POLL_PID=$!

for i in $(seq 1 "$ROUNDS"); do
    echo "--- Round $i / $ROUNDS ---"
    if [ -f "$FAIL_FLAG" ]; then
        cat "$FAIL_FLAG"
        exit 1
    fi

    # 1. Start two concurrent nginx containers with no -p flags
    timeout 20 rsl -- docker run -d --rm --name stress_a nginx >/dev/null
    timeout 20 rsl -- docker run -d --rm --name stress_b nginx >/dev/null
    sleep 2

    # 2. Verify both appear in `rsl --routes` and serve HTTP + HTTPS 200 OK
    ROUTES_OUT="$(timeout 5 rsl --routes)"
    echo "$ROUTES_OUT" | grep -q "stress_a.rsl.local"
    echo "$ROUTES_OUT" | grep -q "stress_b.rsl.local"

    timeout 5 curl -sfI --max-time 3 "http://stress_a.rsl.local" >/dev/null
    timeout 5 curl -sfI --max-time 3 "http://stress_b.rsl.local" >/dev/null
    if [ -f "$CA_CERT" ]; then
        timeout 5 curl -sfI --max-time 3 --cacert "$CA_CERT" "https://stress_a.rsl.local" >/dev/null
        timeout 5 curl -sfI --max-time 3 --cacert "$CA_CERT" "https://stress_b.rsl.local" >/dev/null
    fi

    # 3. Restart stress_a in place and stop stress_b
    timeout 20 rsl -- docker restart stress_a >/dev/null
    timeout 20 rsl -- docker stop stress_b >/dev/null
    sleep 2

    # 4. Verify stress_a still responds and stress_b was cleaned up
    timeout 5 curl -sfI --max-time 3 "http://stress_a.rsl.local" >/dev/null
    ROUTES_AFTER="$(timeout 5 rsl --routes)"
    if echo "$ROUTES_AFTER" | grep -q "stress_b.rsl.local"; then
        echo "FAIL: stress_b route leaked after stop!"
        exit 1
    fi

    # 5. Stop stress_a before next round
    timeout 20 rsl -- docker stop stress_a >/dev/null
    sleep 1
done

if [ -f "$FAIL_FLAG" ]; then
    cat "$FAIL_FLAG"
    exit 1
fi

echo "=== Final health check ==="
timeout 5 rsl -- true
timeout 5 rsl --status
timeout 5 rsl --routes
ifconfig loop | grep "inet addr"
echo "PASS: $ROUNDS rounds completed with 0 hangs and clean route teardown!"
