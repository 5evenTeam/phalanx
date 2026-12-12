# Telemetry

## Event schema

One JSON object per line:

```json
{
  "schema": "phalanx.event/1",
  "session": "70394BFC-9C76-4CD9-A53A-C6ECC232C87B",
  "ts": "2026-12-12T18:49:10.335Z",
  "target": "game.exe",
  "target_pid": 4242,
  "player": "alice",
  "type": "finding",
  "finding": {
    "rule_id": "memory.rwx",
    "category": "memory",
    "severity": 4,
    "confidence": 90,
    "weight": 360,
    "host_scope": false,
    "subject": "private executable memory @ 0x1D9F5E80000",
    "detail": "Writable and executable private memory",
    "evidence": { "base": "0x1D9F5E80000", "protect": "0x40" }
  }
}
```

## Risk

- `weight = severity * confidence`
- Session risk = sum of distinct finding weights
- Host-scope findings count only at severity 4+
- Default enforcement threshold: `900`
- Collector defaults: review at `900`, ban at `1800` lifetime risk

The collector deduplicates by session, rule, subject, address/base, and target
PID, so replaying a batch is safe.

## Delivery

- Default: local JSONL only. No network traffic.
- `--webhook <url>` enables batching. HTTPS is supported through WinHTTP.
- Batches are capped at 5000 events and 8 MiB.
- Failed delivery keeps up to 500 queued events and retries next cycle.
- WinHTTP timeouts are 3 seconds per phase.

## Collector API

| Endpoint | Purpose |
|---|---|
| `POST /ingest` | Batch `{"events":[...]}` or single event; optional Bearer token |
| `GET /players` | Lifetime and peak-session risk per player |
| `GET /players/<name>` | Sessions and latest findings |
| `GET /sessions/<id>` | One session with evidence |
| `GET /events?limit=N` | JSONL export, newest first |
| `GET /healthz` | Liveness |
| `GET /` | HTML dashboard |

Run:

```powershell
python server\phalanx_server.py --db phalanx.sqlite3 --port 8787 --token secret
```

Enable TLS directly with `--cert` and `--key`, or terminate TLS at a reverse
proxy. Rotate the bearer token. The collector never issues commands to clients.

## What is not collected

No keystrokes, screenshots, window titles, microphone, camera, or network
payloads. Only the protected process state and host metadata needed by the
detections. The website receives none of it — collectors are operator-run.
