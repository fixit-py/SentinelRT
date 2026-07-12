#!/bin/sh
set -eu

if [ $# -lt 2 ]; then
  echo "usage: $0 user@target_host /target/dir [build_dir]" >&2
  exit 1
fi

TARGET_HOST=$1
TARGET_DIR=$2
BUILD_DIR=${3:-/mnt/c/Users/pc/qnx/build-qnx}
LOCAL_DAEMON=${BUILD_DIR%/}/sentinelrtd.exe
LOCAL_VIEWER=${BUILD_DIR%/}/sentinelrt_qnx.exe

if [ ! -f "$LOCAL_DAEMON" ]; then
  echo "error: build artifact not found at $LOCAL_DAEMON" >&2
  exit 1
fi

if [ ! -f "$LOCAL_VIEWER" ]; then
  echo "error: build artifact not found at $LOCAL_VIEWER" >&2
  exit 1
fi

REMOTE_DAEMON=sentinelrtd
REMOTE_VIEWER=sentinelrt_qnx

ssh "$TARGET_HOST" "mkdir -p '$TARGET_DIR'"
scp "$LOCAL_DAEMON" "$TARGET_HOST:$TARGET_DIR/$REMOTE_DAEMON"
scp "$LOCAL_VIEWER" "$TARGET_HOST:$TARGET_DIR/$REMOTE_VIEWER"
scp -r "$(dirname "$0")" "$TARGET_HOST:$TARGET_DIR/"

ssh "$TARGET_HOST" "chmod +x '$TARGET_DIR/$REMOTE_DAEMON' '$TARGET_DIR/$REMOTE_VIEWER' '$TARGET_DIR/scripts/start_sentinelrt.sh' '$TARGET_DIR/scripts/import_dataset.sh'"

echo "deployed to $TARGET_HOST:$TARGET_DIR"
