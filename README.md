# SentinelRT

SentinelRT is an industrial IoT intrusion detection prototype being ported back to QNX 8.0.

The QNX-targeted implementation lives in [`qnx_port/`](./qnx_port) and now splits into two binaries:

- [`sentinelrtd`](./qnx_port) is the headless daemon that replays the dataset, runs inference, and writes JSONL logs.
- [`sentinelrt_qnx`](./qnx_port) is the log viewer that reads the daemon output and serves the dashboard.

## QNX Port

Build:

```bash
cmake -S . -B build
cmake --build build
```

Run the daemon:

```bash
./build/sentinelrtd
```

Run the viewer:

```bash
./build/sentinelrt_qnx
```

Dashboard:

- `http://127.0.0.1:10000/`

API:

- `http://127.0.0.1:10000/api/state`
- `http://127.0.0.1:10000/api/assistant?question=...`

## Data

By default the daemon reads the real X-IIoTID CSV from:

```bash
/home/fixit/.cache/sentinelrt/X-IIoTID dataset.csv
```

Override with:

```bash
export SENTINELRT_DATA_PATH=/path/to/X-IIoTID\ dataset.csv
```

The daemon rewrites the input into a replay timeline:

- `sim_time` starts at `00:00:00`
- each row gets a simulated timestamp across the day
- the original CSV timestamp is preserved as `source_timestamp`
- the viewer and assistant only answer questions about events at or before the current simulated time
- the assistant can inspect 10 events before and after a selected time
- the selected-event story explains the local prediction in plain English

## Model

The daemon uses a deployable local Gaussian baseline model format. If no model exists, it trains one from the dataset and caches it locally.

Startup is split:

- the daemon starts first and keeps running in the background
- the viewer is a separate process that can be killed and restarted independently
- the viewer shows `loading` until the log file contains events

For boot-time launch, use `qnx_port/scripts/start_sentinelrtd.sh` and call that from your QNX init or startup hook.

## Assistant

The viewer includes an operator-assistant endpoint. If `GEMINI_API_KEY` is set, the viewer can be extended to call Gemini with a compact event summary. In the current split, the default path is a local plain-English response built from the log window.

Do not hardcode API keys in the repo. Set the key in the shell environment on the host or target.

## Reference Prototype

The original Python prototype remains in `src/sentinelrt/` as a reference for the dashboard and runtime behavior.
