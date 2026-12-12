#!/usr/bin/env python3
"""phalanx_server.py — telemetry collector and risk aggregator for Phalanx.

Stdlib only. SQLite for storage, ThreadingHTTPServer for ingestion and a small
read-only dashboard.

    python phalanx_server.py --db phalanx.sqlite3 --port 8787 --token secret

Agent:
    phalanx_agent.exe --process game.exe ^
        --webhook http://127.0.0.1:8787/ingest --token secret --player alice

Endpoints:
    GET  /                 dashboard
    GET  /healthz          liveness
    GET  /players          JSON list with session/lifetime risk
    GET  /players/<name>   JSON detail, latest findings
    GET  /sessions/<id>    JSON detail for one session
    GET  /events?limit=N   JSONL-friendly event export
    POST /ingest           batch or single event

The server never issues commands. Enforcement, if enabled in the agent, is a
local decision; the collector only stores evidence and computes risk.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import html
import json
import os
import sqlite3
import ssl
import sys
from contextlib import contextmanager
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Iterable
from urllib.parse import parse_qs, unquote, urlparse

SCHEMA = """
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;

CREATE TABLE IF NOT EXISTS sessions (
    session     TEXT PRIMARY KEY,
    player      TEXT NOT NULL DEFAULT '',
    target      TEXT NOT NULL DEFAULT '',
    target_pid  INTEGER NOT NULL DEFAULT 0,
    first_ts    TEXT NOT NULL DEFAULT '',
    last_ts     TEXT NOT NULL DEFAULT '',
    event_count INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    dedupe      TEXT NOT NULL UNIQUE,
    session     TEXT NOT NULL,
    player      TEXT NOT NULL DEFAULT '',
    target      TEXT NOT NULL DEFAULT '',
    target_pid  INTEGER NOT NULL DEFAULT 0,
    ts          TEXT NOT NULL DEFAULT '',
    kind        TEXT NOT NULL DEFAULT '',
    rule_id     TEXT NOT NULL DEFAULT '',
    category    TEXT NOT NULL DEFAULT '',
    severity    INTEGER NOT NULL DEFAULT 0,
    confidence  INTEGER NOT NULL DEFAULT 0,
    weight      INTEGER NOT NULL DEFAULT 0,
    host_scope  INTEGER NOT NULL DEFAULT 0,
    subject     TEXT NOT NULL DEFAULT '',
    detail      TEXT NOT NULL DEFAULT '',
    evidence    TEXT NOT NULL DEFAULT '{}',
    raw         TEXT NOT NULL,
    received    TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_events_session ON events(session);
CREATE INDEX IF NOT EXISTS idx_events_player  ON events(player);
CREATE INDEX IF NOT EXISTS idx_events_rule    ON events(rule_id);
"""

# A finding contributes to enforcement risk when it concerns the protected
# process or is a direct host-wide tool signature. This mirrors the agent.
RISK_SQL = "CASE WHEN e.host_scope = 0 OR e.severity >= 4 THEN e.weight ELSE 0 END"


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def as_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def as_text(value: Any, limit: int = 4096) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        value = str(value)
    return value[:limit]


def finding_dedupe(event: dict[str, Any]) -> str:
    finding = event.get("finding") or {}
    evidence = finding.get("evidence") or {}
    if not isinstance(evidence, dict):
        evidence = {}
    anchor = (
        evidence.get("address")
        or evidence.get("base")
        or evidence.get("owner_pid")
        or evidence.get("path")
        or evidence.get("driver")
        or ""
    )
    parts = [
        as_text(event.get("session")),
        as_text(finding.get("rule_id")),
        as_text(finding.get("subject")),
        as_text(anchor),
        as_text(event.get("target_pid")),
    ]
    return hashlib.sha256("|".join(parts).encode("utf-8", "replace")).hexdigest()


def event_dedupe(event: dict[str, Any]) -> str:
    if event.get("type") == "finding" or "finding" in event:
        return finding_dedupe(event)
    digest = hashlib.sha256(
        json.dumps(event, sort_keys=True, ensure_ascii=False).encode("utf-8", "replace")
    ).hexdigest()
    return digest


def connect(db_path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path, timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


@contextmanager
def db(db_path: str):
    conn = connect(db_path)
    try:
        yield conn
        conn.commit()
    except BaseException:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db(db_path: str) -> None:
    conn = connect(db_path)
    try:
        conn.executescript(SCHEMA)
        conn.commit()
    finally:
        conn.close()


def store_event(conn: sqlite3.Connection, event: dict[str, Any]) -> bool:
    """Insert one event. Returns True when it was new."""
    now = utc_now()
    session = as_text(event.get("session")) or "unknown"
    player = as_text(event.get("player"))
    target = as_text(event.get("target"))
    target_pid = as_int(event.get("target_pid"))
    kind = as_text(event.get("type")) or "unknown"
    ts = as_text(event.get("ts")) or now

    finding = event.get("finding") or {}
    if not isinstance(finding, dict):
        finding = {}
    evidence = finding.get("evidence") or {}
    if not isinstance(evidence, dict):
        evidence = {}

    rule_id = as_text(finding.get("rule_id"))
    category = as_text(finding.get("category"))
    severity = as_int(finding.get("severity"))
    confidence = as_int(finding.get("confidence"))
    weight = as_int(finding.get("weight"))
    if weight == 0 and severity and confidence:
        weight = severity * confidence
    host_scope = 1 if finding.get("host_scope") else 0
    subject = as_text(finding.get("subject"), 2048)
    detail = as_text(finding.get("detail"), 2048)

    raw = json.dumps(event, ensure_ascii=False, separators=(",", ":"))
    dedupe = event_dedupe(event)

    try:
        cur = conn.execute(
            """
            INSERT INTO events
                (dedupe, session, player, target, target_pid, ts, kind, rule_id,
                 category, severity, confidence, weight, host_scope, subject,
                 detail, evidence, raw, received)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            """,
            (
                dedupe, session, player, target, target_pid, ts, kind, rule_id,
                category, severity, confidence, weight, host_scope, subject,
                detail, json.dumps(evidence, ensure_ascii=False), raw, now,
            ),
        )
    except sqlite3.IntegrityError:
        return False

    conn.execute(
        """
        INSERT INTO sessions (session, player, target, target_pid, first_ts,
                              last_ts, event_count)
        VALUES (?,?,?,?,?,?,1)
        ON CONFLICT(session) DO UPDATE SET
            player      = CASE WHEN excluded.player <> ''
                               THEN excluded.player ELSE sessions.player END,
            target      = CASE WHEN excluded.target <> ''
                               THEN excluded.target ELSE sessions.target END,
            target_pid  = CASE WHEN excluded.target_pid <> 0
                               THEN excluded.target_pid ELSE sessions.target_pid END,
            first_ts    = CASE WHEN sessions.first_ts = ''
                               THEN excluded.first_ts ELSE sessions.first_ts END,
            last_ts     = CASE WHEN excluded.last_ts > sessions.last_ts
                               THEN excluded.last_ts ELSE sessions.last_ts END,
            event_count = sessions.event_count + 1
        """,
        (session, player, target, target_pid, ts, ts),
    )
    return cur.rowcount > 0


def session_rows(conn: sqlite3.Connection, where: str = "",
                 args: Iterable[Any] = ()) -> list[dict[str, Any]]:
    sql = f"""
        SELECT s.session, s.player, s.target, s.target_pid, s.first_ts,
               s.last_ts, s.event_count,
               COALESCE(SUM({RISK_SQL}), 0) AS risk,
               COALESCE(SUM(CASE WHEN e.kind = 'finding' THEN 1 ELSE 0 END), 0)
                   AS findings,
               COALESCE(MAX(CASE WHEN e.kind = 'finding' THEN e.severity ELSE 0 END), 0)
                   AS max_severity
        FROM sessions s
        LEFT JOIN events e ON e.session = s.session
        {where}
        GROUP BY s.session
        ORDER BY s.last_ts DESC
    """
    return [dict(row) for row in conn.execute(sql, tuple(args))]


def player_rows(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    sessions = session_rows(conn)
    players: dict[str, dict[str, Any]] = {}
    for session in sessions:
        player = session["player"] or "(unlabelled)"
        entry = players.setdefault(
            player,
            {
                "player": player,
                "sessions": 0,
                "lifetime_risk": 0,
                "max_session_risk": 0,
                "findings": 0,
                "max_severity": 0,
                "last_seen": "",
                "targets": set(),
            },
        )
        entry["sessions"] += 1
        entry["lifetime_risk"] += session["risk"]
        entry["max_session_risk"] = max(entry["max_session_risk"], session["risk"])
        entry["findings"] += session["findings"]
        entry["max_severity"] = max(entry["max_severity"], session["max_severity"])
        entry["last_seen"] = max(entry["last_seen"], session["last_ts"])
        if session["target"]:
            entry["targets"].add(session["target"])
    out = []
    for entry in players.values():
        entry["targets"] = sorted(entry["targets"])
        out.append(entry)
    out.sort(key=lambda row: row["lifetime_risk"], reverse=True)
    return out


def latest_findings(conn: sqlite3.Connection, where: str = "",
                    args: Iterable[Any] = (), limit: int = 200) -> list[dict[str, Any]]:
    sql = f"""
        SELECT id, session, player, target, target_pid, ts, rule_id, category,
               severity, confidence, weight, host_scope, subject, detail, evidence
        FROM events
        WHERE kind = 'finding' {where}
        ORDER BY id DESC LIMIT ?
    """
    rows = []
    for row in conn.execute(sql, tuple(args) + (limit,)):
        item = dict(row)
        try:
            item["evidence"] = json.loads(item["evidence"])
        except json.JSONDecodeError:
            item["evidence"] = {}
        rows.append(item)
    return rows


class Handler(BaseHTTPRequestHandler):
    server_version = "PhalanxCollector/1.0"
    db_path = "phalanx.sqlite3"
    token = ""
    review_threshold = 900
    ban_threshold = 1800
    verbose = False

    # ------------------------------------------------------------------ #
    def log_message(self, fmt: str, *args: Any) -> None:
        if self.verbose:
            sys.stderr.write("[%s] %s\n" % (utc_now(), fmt % args))

    def send_json(self, status: int, payload: Any,
                  headers: dict[str, str] | None = None) -> None:
        body = json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def send_text(self, status: int, body: str,
                  content_type: str = "text/plain; charset=utf-8") -> None:
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def authorized(self) -> bool:
        if not self.token:
            return True
        header = self.headers.get("Authorization", "")
        prefix = "Bearer "
        if not header.startswith(prefix):
            return False
        supplied = header[len(prefix):].strip()
        return hmac.compare_digest(supplied, self.token)

    def read_body(self, limit: int = 8 * 1024 * 1024) -> bytes | None:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return None
        if length <= 0 or length > limit:
            return None
        data = self.rfile.read(length)
        return data if len(data) == length else None

    # ------------------------------------------------------------------ #
    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"
        query = parse_qs(parsed.query)

        if path == "/healthz":
            self.send_json(200, {"ok": True, "time": utc_now()})
            return

        if path == "/":
            self.dashboard()
            return

        if path == "/players":
            with db(self.db_path) as conn:
                self.send_json(200, {"players": player_rows(conn)})
            return

        if path.startswith("/players/"):
            name = unquote(path[len("/players/"):])
            with db(self.db_path) as conn:
                sessions = session_rows(conn, "WHERE s.player = ?", (name,))
                findings = latest_findings(conn, "AND player = ?", (name,))
            if not sessions:
                self.send_json(404, {"error": "unknown player"})
                return
            self.send_json(200, {"player": name, "sessions": sessions,
                                 "findings": findings})
            return

        if path.startswith("/sessions/"):
            session = unquote(path[len("/sessions/"):])
            with db(self.db_path) as conn:
                sessions = session_rows(conn, "WHERE s.session = ?", (session,))
                findings = latest_findings(conn, "AND session = ?", (session,))
            if not sessions:
                self.send_json(404, {"error": "unknown session"})
                return
            self.send_json(200, {"session": session, "summary": sessions[0],
                                 "findings": findings})
            return

        if path == "/events":
            try:
                limit = min(max(int(query.get("limit", ["500"])[0]), 1), 5000)
            except ValueError:
                limit = 500
            with db(self.db_path) as conn:
                rows = conn.execute(
                    "SELECT raw FROM events ORDER BY id DESC LIMIT ?", (limit,)
                ).fetchall()
            body = "\n".join(row["raw"] for row in rows) + "\n"
            self.send_text(200, body, "application/x-ndjson; charset=utf-8")
            return

        self.send_json(404, {"error": "not found"})

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"
        if path != "/ingest":
            self.send_json(404, {"error": "not found"})
            return

        if not self.authorized():
            self.send_json(401, {"error": "unauthorized"},
                           {"WWW-Authenticate": "Bearer"})
            return

        body = self.read_body()
        if body is None:
            self.send_json(400, {"error": "missing or oversized body"})
            return
        try:
            payload = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            self.send_json(400, {"error": f"invalid json: {exc}"})
            return

        if isinstance(payload, dict) and isinstance(payload.get("events"), list):
            events = payload["events"]
        elif isinstance(payload, dict):
            events = [payload]
        elif isinstance(payload, list):
            events = payload
        else:
            self.send_json(400, {"error": "expected event or events array"})
            return

        if len(events) > 5000:
            self.send_json(413, {"error": "batch too large"})
            return

        accepted = 0
        duplicates = 0
        sessions: set[str] = set()
        with db(self.db_path) as conn:
            for event in events:
                if not isinstance(event, dict):
                    continue
                if store_event(conn, event):
                    accepted += 1
                else:
                    duplicates += 1
                sessions.add(as_text(event.get("session")) or "unknown")
            conn.commit()
            summary = []
            for session in sorted(sessions):
                rows = session_rows(conn, "WHERE s.session = ?", (session,))
                if rows:
                    summary.append(rows[0])

        self.send_json(200, {"accepted": accepted, "duplicates": duplicates,
                             "sessions": summary})

    # ------------------------------------------------------------------ #
    def dashboard(self) -> None:
        with db(self.db_path) as conn:
            players = player_rows(conn)
            sessions = session_rows(conn)[:50]

        def badge(risk: int) -> str:
            if risk >= self.ban_threshold:
                return '<span class="tag ban">ban</span>'
            if risk >= self.review_threshold:
                return '<span class="tag review">review</span>'
            return '<span class="tag ok">ok</span>'

        player_html = "".join(
            f"<tr><td>{html.escape(p['player'])}</td>"
            f"<td>{p['sessions']}</td>"
            f"<td>{p['lifetime_risk']}</td>"
            f"<td>{p['max_session_risk']}</td>"
            f"<td>{p['findings']}</td>"
            f"<td>{p['max_severity']}</td>"
            f"<td>{badge(p['lifetime_risk'])}</td>"
            f"<td>{html.escape(p['last_seen'])}</td></tr>"
            for p in players
        ) or '<tr><td colspan="8" class="empty">no telemetry yet</td></tr>'

        session_html = "".join(
            f"<tr><td><code>{html.escape(s['session'][:13])}</code></td>"
            f"<td>{html.escape(s['player'] or '-')}</td>"
            f"<td>{html.escape(s['target'] or '-')}</td>"
            f"<td>{s['risk']}</td>"
            f"<td>{s['findings']}</td>"
            f"<td>{html.escape(s['last_ts'])}</td></tr>"
            for s in sessions
        ) or '<tr><td colspan="6" class="empty">no sessions</td></tr>'

        page = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Phalanx collector</title>
<style>
:root {{ color-scheme: dark; }}
body {{ margin:0; background:#0d1117; color:#c9d1d9;
        font:14px/1.5 "Segoe UI",system-ui,sans-serif; }}
header {{ padding:24px 32px; border-bottom:1px solid #21262d;
          display:flex; align-items:baseline; gap:16px; }}
h1 {{ margin:0; font-size:20px; letter-spacing:.5px; }}
h2 {{ margin:32px 32px 8px; font-size:15px; color:#8b949e;
      text-transform:uppercase; letter-spacing:.8px; }}
.sub {{ color:#8b949e; }}
table {{ width:calc(100% - 64px); margin:0 32px 24px; border-collapse:collapse;
         background:#161b22; border:1px solid #21262d; border-radius:8px;
         overflow:hidden; }}
th,td {{ padding:9px 14px; text-align:left; border-bottom:1px solid #21262d; }}
th {{ background:#1f242c; color:#8b949e; font-weight:600; font-size:12px;
      text-transform:uppercase; letter-spacing:.5px; }}
tr:last-child td {{ border-bottom:none; }}
code {{ color:#79c0ff; }}
.tag {{ display:inline-block; padding:1px 8px; border-radius:20px;
        font-size:11px; font-weight:700; text-transform:uppercase; }}
.tag.ok {{ background:#1f6f3f; color:#d2f8d2; }}
.tag.review {{ background:#7d5a00; color:#ffe9a8; }}
.tag.ban {{ background:#8b1a1a; color:#ffd7d7; }}
.empty {{ color:#8b949e; text-align:center; padding:24px; }}
footer {{ padding:8px 32px 32px; color:#484f58; font-size:12px; }}
</style></head><body>
<header><h1>PHALANX</h1>
<span class="sub">collector &middot; review {self.review_threshold} &middot;
ban {self.ban_threshold}</span></header>
<h2>Players</h2>
<table><thead><tr><th>Player</th><th>Sessions</th><th>Lifetime risk</th>
<th>Peak session</th><th>Findings</th><th>Max severity</th><th>State</th>
<th>Last seen</th></tr></thead><tbody>{player_html}</tbody></table>
<h2>Recent sessions</h2>
<table><thead><tr><th>Session</th><th>Player</th><th>Target</th><th>Risk</th>
<th>Findings</th><th>Last event</th></tr></thead>
<tbody>{session_html}</tbody></table>
<footer>Evidence is append-only. Risk is the sum of distinct weighted findings
per session; host-wide observations count only at severity 4 or higher.</footer>
</body></html>"""
        self.send_text(200, page, "text/html; charset=utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Phalanx telemetry collector")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8787)
    parser.add_argument("--db", default="phalanx.sqlite3")
    parser.add_argument("--token", default=os.environ.get("PHALANX_TOKEN", ""),
                        help="bearer token required for /ingest (env PHALANX_TOKEN)")
    parser.add_argument("--review-threshold", type=int, default=900)
    parser.add_argument("--ban-threshold", type=int, default=1800)
    parser.add_argument("--cert", default="", help="TLS certificate chain (PEM)")
    parser.add_argument("--key", default="", help="TLS private key (PEM)")
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args(argv)

    if bool(args.cert) != bool(args.key):
        parser.error("--cert and --key must be used together")
    if args.ban_threshold < args.review_threshold:
        parser.error("--ban-threshold must be >= --review-threshold")

    init_db(args.db)

    Handler.db_path = args.db
    Handler.token = args.token
    Handler.review_threshold = args.review_threshold
    Handler.ban_threshold = args.ban_threshold
    Handler.verbose = args.verbose

    server = ThreadingHTTPServer((args.host, args.port), Handler)
    server.daemon_threads = True
    if args.cert:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(args.cert, args.key)
        server.socket = context.wrap_socket(server.socket, server_side=True)

    mode = "https" if args.cert else "http"
    print(f"phalanx collector listening on {mode}://{args.host}:{args.port}")
    print(f"database: {args.db}  token: {'set' if args.token else 'disabled'}")
    try:
        server.serve_forever(poll_interval=0.25)
    except KeyboardInterrupt:
        print("\nshutting down")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
