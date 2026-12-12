# Phalanx telemetry reference

The agent writes one JSON object per line (JSONL) and may POST batches to the
collector. The wire format is append-only; new fields are additive.

## Event envelope

```json
{
  "schema": "phalanx.event/1",
  "session": "70394BFC-9C76-4CD9-A53A-C6ECC232C87B",
  "ts": "2026-12-12T18:49:10.335Z",
  "target": "game.exe",
  "target_pid": 4242,
  "player": "alice",
  "type": "finding"
}
```

| Field | Type | Meaning |
|---|---|---|
| `schema` | string | `phalanx.event/1` |
| `session` | string | random GUID per agent run |
| `ts` | string | UTC ISO-8601 with milliseconds |
| `target` | string | protected image name |
| `target_pid` | integer | protected PID at scan time |
| `player` | string | operator-supplied identity; may be empty |
| `type` | string | `finding`, `scan`, or `action` |

## Finding

```json
{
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
    "evidence": {
      "base": "0x1D9F5E80000",
      "size": "0x2000",
      "protect": "0x40",
      "jit_runtime": "false"
    }
  }
}
```

| Field | Meaning |
|---|---|
| `rule_id` | stable rule identifier (see matrix) |
| `category` | `process`, `handle`, `memory`, `hook`, `thread`, `kernel`, `debug`, `module` |
| `severity` | 1 (informational) to 5 (critical) |
| `confidence` | 1-100 |
| `weight` | `severity * confidence` |
| `host_scope` | true when the observation is about the machine, not the protected process |
| `subject` | human-readable target (module, address, PID, thread) |
| `detail` | short explanation |
| `evidence` | string map; keys vary by rule |

The agent deduplicates findings by `category + rule_id + subject` plus the
address/owner evidence, so a persistent condition is reported once per session.
`--verbose` prints repeated findings without creating new events.

## Risk

```
finding weight = severity * confidence
session risk   = sum of distinct finding weights in the session
```

`host_scope` findings contribute only at severity >= 4. This keeps an unrelated
unsigned application in `Downloads` from terminating the protected game while
still counting a direct Cheat Engine/Frida/BYOVD signature.

The agent's local enforcement threshold (`--threshold`, default 900) is applied
to this score. The collector computes the same score per session and aggregates
lifetime/peak risk per player.

## Scan summary

Emitted once per cycle:

```json
{
  "type": "scan",
  "scan": {
    "processes": 241,
    "new_findings": 3,
    "duration_ms": 2640
  }
}
```

`new_findings` is the count of findings that were not already emitted in this
session, not the total.

## Action

Emitted when local enforcement fires:

```json
{
  "type": "action",
  "action": {
    "name": "terminate",
    "reason": "risk score 960 >= 900"
  }
}
```

The collector stores actions but never sends commands back.

## Batching and retry

- The agent appends to the report file immediately, then queues the event.
- `flush_batch()` sends up to 1000 queued events as `{"events":[...]}`.
- Failed delivery keeps the queue (capped at 500 oldest-dropped) and retries on
  the next cycle.
- WinHTTP timeouts are 3 seconds per phase; a dead collector cannot stall the
  scan loop for long.
- The server deduplicates by a SHA-256 of session, rule, subject, address/base,
  and target PID. Replaying a batch is safe.

## Collector storage

SQLite tables:

| Table | Purpose |
|---|---|
| `sessions` | session -> player, target, first/last timestamp, event count |
| `events` | append-only event rows with parsed finding fields and raw JSON |
| `idx_events_session`, `idx_events_player`, `idx_events_rule` | query indexes |

The raw event is retained in `events.raw`; parsed columns exist so risk queries
do not re-parse JSON.

## HTTP API

All responses are JSON except `/` (HTML dashboard) and `/events` (NDJSON).

### `POST /ingest`

Headers: `Authorization: Bearer <token>` when the server has `--token`.

Body: a single event object, an array of events, or `{"events":[...]}`.

Response:

```json
{
  "accepted": 3,
  "duplicates": 0,
  "sessions": [
    {
      "session": "...",
      "player": "alice",
      "target": "game.exe",
      "target_pid": 4242,
      "risk": 875,
      "findings": 5
    }
  ]
}
```

Limits: 8 MiB request body, 5000 events per batch.

### `GET /players`

```json
{
  "players": [
    {
      "player": "alice",
      "sessions": 2,
      "lifetime_risk": 1475,
      "max_session_risk": 900,
      "findings": 9,
      "max_severity": 5,
      "last_seen": "2026-12-12T19:00:00.000Z",
      "targets": ["game.exe"]
    }
  ]
}
```

### `GET /players/<name>`

Returns `{"player": "...", "sessions": [...], "findings": [...]}`. Findings are
the latest 200, newest first. A missing player returns 404.

### `GET /sessions/<id>`

Returns `{"session": "...", "summary": {...}, "findings": [...]}`.

### `GET /events?limit=N`

Returns up to 5000 raw JSONL lines, newest first. Useful for SIEM export.

### `GET /healthz`

Returns `{"ok": true, "time": "..."}` without touching the database beyond the
connection.

## Privacy and security

Telemetry contains process names, full filesystem paths, signer names, memory
addresses, and the operator's player identifier. Treat it as personal data:

- Keep the collector on a private network or behind TLS.
- Set a unique `--token` per deployment; rotate it.
- Restrict the SQLite file to the collector account.
- Do not attach the raw report to public ban appeals without redaction.
- The agent does not capture keystrokes, screenshots, window titles, or network
  payloads. It reads only the protected process and host metadata needed for
  the detections above.

The collector has no authentication on read endpoints. Do not expose it
directly to the internet; put it behind a reverse proxy and network policy.
