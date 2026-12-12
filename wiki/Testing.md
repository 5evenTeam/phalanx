# Testing

## Smoke test

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File run_smoke.ps1
```

The script:

1. starts `phalanx_test_target.exe` (benign target);
2. allocates an RWX page and starts a thread outside every module;
3. starts `phalanx_test_handle.exe`, which opens a write handle to the target;
4. runs the agent once with `--verbose`;
5. validates the JSONL report;
6. asserts `memory.rwx`, `thread.unbacked_start`, and `handle.injection`.

Expected output ends with `PASS: 5 findings, 6 events`. The report is written to
`build\smoke-report.jsonl`.

The run also detects `memory.private_exec` from the target's normal runtime
behavior, which is why the smoke asserts a subset rather than an exact count.

## Verifying a change

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File build.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File run_smoke.ps1
```

Watch for:

- stage timings in `--verbose` output (handle scan should be tens of
  milliseconds, not minutes);
- new findings appearing on an idle, clean target — that is a false positive to
  tune, not a success;
- JSONL parse errors — one object per line, no trailing commas.

## Collector check

```powershell
python server\phalanx_server.py --db test.sqlite3 --port 8788 --token t
```

Then POST a batch:

```powershell
$body = '{"events":[{"schema":"phalanx.event/1","session":"test","type":"finding","target":"game.exe","target_pid":1,"finding":{"rule_id":"memory.rwx","category":"memory","severity":4,"confidence":90,"weight":360,"host_scope":false,"subject":"test","detail":"test"}}]}'
Invoke-RestMethod -Uri http://127.0.0.1:8788/ingest -Method Post `
  -Headers @{ Authorization = "Bearer t" } -ContentType "application/json" -Body $body
Invoke-RestMethod -Uri http://127.0.0.1:8788/players
```

You should see the session risk at 360 and the player listed. Re-POSTing the same
batch must not increase the score — the collector deduplicates.

## Site check

```powershell
python tools\check_site.py
```

Validates every local link, asset, and fragment across `site/`. Runs in CI on any
push that touches the site.
