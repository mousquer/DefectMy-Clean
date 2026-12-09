#!/bin/sh

report_status() {
    python3 /app/zenvi/host_state.py "$1" || true
}

report_status running
/wait-for-it.sh "${ZENVI_INITIALIZER_TARGET:-postgres:5432}" -- /entrypoint-initializer.sh "$@" &
initializer_pid=$!
trap 'kill -TERM "$initializer_pid" 2>/dev/null || true' TERM INT
wait "$initializer_pid"
result=$?
if kill -0 "$initializer_pid" 2>/dev/null; then
    wait "$initializer_pid"
    result=$?
fi
report_status "$result"
exit "$result"
