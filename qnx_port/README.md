# SentinelRT QNX Port

This directory contains the QNX 8.0-oriented split runtime:

- `sentinelrtd`: headless daemon, CSV replay engine, local Gaussian baseline model, JSONL logging
- `sentinelrt_qnx`: log viewer, POSIX socket HTTP server, assistant popup, dashboard

## Build

```bash
cmake -S . -B build
cmake --build build
```

## Run

```bash
./build/sentinelrtd
```

Run the viewer:

```bash
./build/sentinelrt_qnx
```

On the QNX target, you can use the launch script:

```sh
./start_sentinelrt.sh /home/qnxuser/data/X-IIoTID\ dataset.csv
```

The viewer serves:

- `/` for the bare-bones dashboard
- `/api/state` for the live JSON state
- `/api/assistant?question=...` for operator explanations and summaries

## Notes

- The split runtime is intentionally portable and avoids Linux-only framework dependencies.
- TensorFlow is not required on the target runtime.
- If you want a prebuilt model, set `SENTINELRT_MODEL_PATH` to an existing model file.
- The replay timeline starts at `00:00:00` and advances through the CSV rows in order.
- The viewer reads the daemon JSONL log and can be restarted independently.
- For startup integration, call [`scripts/start_sentinelrtd.sh`](./scripts/start_sentinelrtd.sh) from your QNX boot hook or init sequence.

## Target Script

See [`scripts/README.md`](./scripts/README.md) for the target-side launch helper.
