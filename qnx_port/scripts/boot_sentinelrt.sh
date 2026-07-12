#!/bin/sh
set -eu

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)

LOG_DIR=${2:-/home/qnxuser/logs}
mkdir -p "$LOG_DIR"

nohup "$SCRIPT_DIR/start_sentinelrtd.sh" "$@" > "$LOG_DIR/boot.out" 2>&1 &
echo $! > "$LOG_DIR/sentinelrtd.pid"
