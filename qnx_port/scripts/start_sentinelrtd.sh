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
DAEMON_PATH=${BINARY_DIR}/../sentinelrtd

if [ ! -x "$DAEMON_PATH" ]; then
  echo "error: sentinelrtd not found or not executable at $DAEMON_PATH" >&2
  exit 1
fi

mkdir -p "$LOG_DIR"

export SENTINELRT_DATA_PATH="$DATA_PATH"
export SENTINELRT_LOG_PATH="$LOG_DIR/inference.jsonl"
export SENTINELRT_MODEL_PATH="$MODEL_PATH"
export SENTINELRT_REPLAY_DELAY_MS="$REPLAY_DELAY_MS"

exec "$DAEMON_PATH"
