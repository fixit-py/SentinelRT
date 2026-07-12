#!/bin/sh
set -eu

if [ $# -lt 1 ]; then
  echo "usage: $0 /path/to/X-IIoTID\\ dataset.csv [log_dir] [model_path] [replay_delay_ms]" >&2
  exit 1
fi

DATA_PATH=$1
LOG_DIR=${2:-/home/qnxuser/logs}
MODEL_PATH=${3:-/home/qnxuser/sentinelrtd.model}
REPLAY_DELAY_MS=${4:-200}
BINARY_DIR=$(cd "$(dirname "$0")" && pwd)
DAEMON_PATH=${BINARY_DIR}/sentinelrtd
VIEWER_PATH=${BINARY_DIR}/sentinelrt_qnx

if [ ! -x "$DAEMON_PATH" ]; then
  echo "error: sentinelrtd not found or not executable at $DAEMON_PATH" >&2
  exit 1
fi

if [ ! -x "$VIEWER_PATH" ]; then
  echo "error: sentinelrt_qnx not found or not executable at $VIEWER_PATH" >&2
  exit 1
fi

mkdir -p "$LOG_DIR"

export SENTINELRT_DATA_PATH="$DATA_PATH"
export SENTINELRT_LOG_PATH="$LOG_DIR/inference.jsonl"
export SENTINELRT_MODEL_PATH="$MODEL_PATH"
export SENTINELRT_REPLAY_DELAY_MS="$REPLAY_DELAY_MS"

"$DAEMON_PATH" > "$LOG_DIR/daemon.out" 2>&1 &
DAEMON_PID=$!
echo "daemon pid: $DAEMON_PID"

trap 'kill $DAEMON_PID 2>/dev/null || true' INT TERM EXIT

exec "$VIEWER_PATH"
