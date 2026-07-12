from __future__ import annotations

import html
import json
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

from .config import AppConfig
from .runtime import SentinelRuntime


INDEX_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>SentinelRT</title>
  <style>
    :root {
      color-scheme: dark;
      --bg: #07111f;
      --panel: #0d1a2c;
      --panel-2: #10213a;
      --text: #e5eefc;
      --muted: #90a4c3;
      --accent: #4bd1a0;
      --accent-2: #5aa9ff;
      --danger: #ff6b6b;
    }
    body {
      margin: 0;
      font-family: Inter, system-ui, sans-serif;
      background:
        radial-gradient(circle at top left, rgba(75, 209, 160, 0.16), transparent 35%),
        radial-gradient(circle at top right, rgba(90, 169, 255, 0.16), transparent 30%),
        var(--bg);
      color: var(--text);
    }
    header, main { max-width: 1200px; margin: 0 auto; padding: 24px; }
    header { display: flex; justify-content: space-between; gap: 16px; align-items: end; }
    h1 { margin: 0; font-size: 40px; letter-spacing: -0.04em; }
    .sub { color: var(--muted); margin-top: 6px; }
    .status { text-transform: uppercase; letter-spacing: 0.14em; color: var(--accent); font-size: 12px; }
    .grid { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 16px; }
    .card {
      background: linear-gradient(180deg, rgba(16,33,58,0.92), rgba(10,20,35,0.95));
      border: 1px solid rgba(144, 164, 195, 0.15);
      border-radius: 18px;
      padding: 18px;
      box-shadow: 0 12px 30px rgba(0,0,0,0.25);
    }
    .label { color: var(--muted); font-size: 12px; text-transform: uppercase; letter-spacing: 0.12em; }
    .value { font-size: 28px; margin-top: 10px; font-weight: 700; }
    .value small { color: var(--muted); font-size: 14px; font-weight: 500; }
    .layout { display: grid; grid-template-columns: 2fr 1fr; gap: 16px; margin-top: 16px; }
    .stack { display: grid; gap: 16px; }
    .chart { display: grid; gap: 12px; }
    .bar-row { display: grid; grid-template-columns: 100px 1fr 60px; gap: 10px; align-items: center; }
    .bar-track { height: 10px; border-radius: 999px; background: rgba(255,255,255,0.08); overflow: hidden; }
    .bar-fill { height: 100%; background: linear-gradient(90deg, var(--accent), var(--accent-2)); border-radius: inherit; }
    table { width: 100%; border-collapse: collapse; }
    th, td { text-align: left; padding: 10px 8px; border-bottom: 1px solid rgba(144, 164, 195, 0.12); }
    th { color: var(--muted); font-size: 12px; text-transform: uppercase; letter-spacing: 0.12em; }
    .events { max-height: 520px; overflow: auto; }
    .pill { display: inline-flex; padding: 4px 10px; border-radius: 999px; background: rgba(75,209,160,0.12); color: var(--accent); font-size: 12px; }
    @media (max-width: 960px) {
      .grid, .layout { grid-template-columns: 1fr; }
      header { flex-direction: column; align-items: start; }
    }
  </style>
</head>
<body>
  <header>
    <div>
      <div class="status" id="status">initializing</div>
      <h1>SentinelRT</h1>
      <div class="sub">QNX local AI intrusion detection prototype</div>
    </div>
    <div class="pill">Replay stream active</div>
  </header>
  <main>
    <section class="grid">
      <div class="card"><div class="label">Current Prediction</div><div class="value" id="prediction">-</div></div>
      <div class="card"><div class="label">Confidence</div><div class="value" id="confidence">0%</div></div>
      <div class="card"><div class="label">Processed Records</div><div class="value" id="processed">0</div></div>
      <div class="card"><div class="label">Latency</div><div class="value" id="latency">0 ms</div></div>
    </section>
    <section class="layout">
      <div class="stack">
        <div class="card">
          <div class="label">Actual Label Distribution</div>
          <div class="chart" id="actual-distribution"></div>
        </div>
        <div class="card">
          <div class="label">Predicted Distribution</div>
          <div class="chart" id="predicted-distribution"></div>
        </div>
      </div>
      <div class="card events">
        <div class="label">Recent Events</div>
        <table>
          <thead><tr><th>Time</th><th>Prediction</th><th>Confidence</th><th>Latency</th></tr></thead>
          <tbody id="events"></tbody>
        </table>
      </div>
    </section>
  </main>
  <script>
    const statusEl = document.getElementById("status");
    const predictionEl = document.getElementById("prediction");
    const confidenceEl = document.getElementById("confidence");
    const processedEl = document.getElementById("processed");
    const latencyEl = document.getElementById("latency");
    const actualDistributionEl = document.getElementById("actual-distribution");
    const predictedDistributionEl = document.getElementById("predicted-distribution");
    const eventsEl = document.getElementById("events");

    function renderBars(container, distribution) {
      const entries = Object.entries(distribution || {}).sort((a, b) => b[1] - a[1]);
      const max = Math.max(1, ...entries.map((entry) => entry[1]));
      container.innerHTML = entries.map(([label, count]) => `
        <div class="bar-row">
          <div>${label}</div>
          <div class="bar-track"><div class="bar-fill" style="width:${(count / max) * 100}%"></div></div>
          <div>${count}</div>
        </div>
      `).join("");
    }

    function renderState(state) {
      statusEl.textContent = state.status || "running";
      predictionEl.textContent = state.current_prediction || "-";
      confidenceEl.textContent = Math.round((state.current_confidence || 0) * 100) + "%";
      processedEl.textContent = state.processed_records || 0;
      latencyEl.textContent = (state.current_latency_ms || 0).toFixed(3) + " ms";
      renderBars(actualDistributionEl, state.attack_distribution || {});
      renderBars(predictedDistributionEl, state.predicted_distribution || {});

      const events = (state.recent_events || []).slice(0, 12);
      eventsEl.innerHTML = events.map((event) => `
        <tr>
          <td>${event.timestamp ? event.timestamp.split("T")[1].slice(0, 12) : ""}</td>
          <td>${event.prediction}</td>
          <td>${Math.round((event.confidence || 0) * 100)}%</td>
          <td>${(event.latency_ms || 0).toFixed(3)} ms</td>
        </tr>
      `).join("");
    }

    fetch("/api/state").then((response) => response.json()).then(renderState);
    const source = new EventSource("/events");
    source.onmessage = (event) => {
      const payload = JSON.parse(event.data);
      if (payload.state) {
        renderState(payload.state);
      }
    };
  </script>
</body>
</html>
"""


class SentinelRequestHandler(BaseHTTPRequestHandler):
    server_version = "SentinelRT/0.1"

    @property
    def runtime(self) -> SentinelRuntime:
        return self.server.runtime  # type: ignore[attr-defined]

    def log_message(self, format: str, *args) -> None:
        return

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path == "/":
            self._respond_html(INDEX_HTML)
            return
        if parsed.path == "/api/state":
            self._respond_json(self.runtime.snapshot())
            return
        if parsed.path == "/events":
            self._respond_sse()
            return
        self.send_error(HTTPStatus.NOT_FOUND)

    def _respond_html(self, content: str) -> None:
        data = content.encode("utf-8")
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _respond_json(self, payload: dict[str, object]) -> None:
        data = json.dumps(payload).encode("utf-8")
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _respond_sse(self) -> None:
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "keep-alive")
        self.end_headers()
        channel = self.runtime.subscribe()
        self.wfile.write(b": connected\n\n")
        self.wfile.flush()
        try:
            while True:
                message = channel.get()
                self.wfile.write(f"data: {message}\n\n".encode("utf-8"))
                self.wfile.flush()
        except Exception:
            return


class SentinelHTTPServer(ThreadingHTTPServer):
    def __init__(self, address: tuple[str, int], runtime: SentinelRuntime):
        super().__init__(address, SentinelRequestHandler)
        self.runtime = runtime


def serve(config: AppConfig) -> None:
    runtime = SentinelRuntime(config)
    runtime.start()
    server = SentinelHTTPServer((config.host, config.port), runtime)
    try:
        print(f"SentinelRT dashboard running at http://{config.host}:{config.port}/")
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        runtime.stop()
        server.server_close()
