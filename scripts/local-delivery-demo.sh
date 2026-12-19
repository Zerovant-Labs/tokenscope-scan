#!/usr/bin/env bash
# Local, loopback-only demonstration of monitor delivery with synthetic data.
#
#   scripts/local-delivery-demo.sh
#
# Starts tokenscope-scan-receiver on a free port chosen by the operating system, delivers the
# synthetic monitor fixture to it with tokenscope-scan-monitor, prints the delivery state, and
# stops only the receiver it started. Everything lives in a temporary directory that is removed
# on exit. No network beyond 127.0.0.1, no real secret: the shared secret is the synthetic file
# fixtures/monitoring/synthetic-secret.txt.
#
# The first line printed is `port: N`, then `url: ...`, so a caller can read the port. Every
# later line is the delivery outcome and the delivery state. The exit status is the delivery's:
# 0 complete, 6 stopped, 2 a usage or setup error.
#
# TOKENSCOPE_SCAN_BIN_DIR names the directory holding the built binaries (default target/debug);
# they are built there with `cargo build` when missing.
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
bin=${TOKENSCOPE_SCAN_BIN_DIR:-$root/target/debug}
if [ ! -x "$bin/tokenscope-scan-receiver" ] || [ ! -x "$bin/tokenscope-scan-monitor" ]; then
  (cd "$root" && cargo build --quiet --locked -p tokenscope-scan --bins)
fi

work=$(mktemp -d "${TMPDIR:-/tmp}/tokenscope-delivery-demo.XXXXXX")
receiver_pid=""
cleanup() {
  if [ -n "$receiver_pid" ]; then
    kill "$receiver_pid" 2>/dev/null || true
    wait "$receiver_pid" 2>/dev/null || true
  fi
  rm -rf "$work"
}
trap cleanup EXIT INT TERM

cp "$root/fixtures/monitoring/synthetic-secret.txt" "$work/secret"
chmod 600 "$work/secret"
cp "$root/fixtures/monitoring/state.json" "$work/monitor.json"

"$bin/tokenscope-scan-receiver" --listen 127.0.0.1:0 --secret-file "$work/secret" \
  --state "$work/receiver.json" >"$work/receiver.out" &
receiver_pid=$!

addr=""
for _ in $(seq 1 100); do
  addr=$(sed -n 's/^listening //p' "$work/receiver.out" 2>/dev/null | head -n 1)
  [ -n "$addr" ] && break
  kill -0 "$receiver_pid" 2>/dev/null || { echo "the receiver did not start" >&2; exit 2; }
  sleep 0.1
done
[ -n "$addr" ] || { echo "the receiver did not report a port" >&2; exit 2; }

echo "port: ${addr##*:}"
echo "url: http://$addr/v1/monitor/deliveries"

status=0
TOKENSCOPE_SCAN_MONITOR_URL="http://$addr/v1/monitor/deliveries" \
TOKENSCOPE_SCAN_MONITOR_SECRET_FILE="$work/secret" \
  "$bin/tokenscope-scan-monitor" deliver --state "$work/monitor.json" --consumer demo || status=$?
"$bin/tokenscope-scan-monitor" delivery-state --delivery-state "$work/monitor.json.demo.delivery.json" || true
exit "$status"
