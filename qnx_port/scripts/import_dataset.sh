#!/bin/sh
set -eu

if [ $# -lt 1 ]; then
  echo "usage: $0 /path/to/X-IIoTID\\ dataset.csv [dest_dir] [dest_name]" >&2
  exit 1
fi

SOURCE_PATH=$1
DEST_DIR=${2:-/home/qnxuser/data}
DEST_NAME=${3:-X-IIoTID dataset.csv}

if [ ! -f "$SOURCE_PATH" ]; then
  echo "error: dataset not found at $SOURCE_PATH" >&2
  exit 1
fi

mkdir -p "$DEST_DIR"
cp "$SOURCE_PATH" "$DEST_DIR/$DEST_NAME"
echo "$DEST_DIR/$DEST_NAME"

