# Agent CLI

```
phalanx_agent.exe [--process <name> | --pid <n>] [options]
```

## Target

| Flag | Meaning | Default |
|---|---|---|
| `--process <name>` | Image name or glob, case-insensitive | — |
| `--pid <n>` | Protect an explicit process id | — |
| `--wait <seconds>` | Wait for the target to appear | `300` |

## Detection

| Flag | Meaning | Default |
|---|---|---|
| `--rules <path>` | Detection database | `rules\detections.tsv` |
| `--interval <seconds>` | Scan period | `10` |
| `--pages <n>` | Integrity blocks per module per cycle; `0` = all | `64` |
| `--deep` | Aggressive host-wide path and unsigned sweep | off |
| `--no-handles` | Disable handle-table inspection | off |
| `--no-threads` | Disable thread and debug-register inspection | off |
| `--no-regions` | Disable executable-region inspection | off |
| `--no-hooks` | Disable inline and IAT hook inspection | off |
| `--no-kernel` | Disable driver and BYOVD inspection | off |
| `--no-driver` | User-mode only; never open `\\.\Phalanx` | off |
| `--no-strip` | Do not ask the driver to strip handle rights | off |

## Output and enforcement

| Flag | Meaning | Default |
|---|---|---|
| `--report <path>` | JSONL evidence file | `phalanx-report.jsonl` |
| `--webhook <url>` | POST batches to a collector; HTTPS supported | — |
| `--token <token>` | Bearer token for the webhook | — |
| `--player <id>` | Player or session id in every event | — |
| `--enforce` | Terminate the target at the risk threshold | off |
| `--threshold <n>` | Enforcement score | `900` |
| `--once` | Scan once and exit | off |
| `--verbose` | Print stages, timings, repeated findings | off |
| `--help` | Usage | — |

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Success |
| `1` | Target not found or runtime error |
| `2` | Bad arguments |

## Examples

Protect by image name, local log only:

```powershell
phalanx_agent.exe --process game.exe --report game.jsonl
```

Single scan of an existing PID:

```powershell
phalanx_agent.exe --pid 1234 --once --report scan.jsonl --verbose
```

Continuous with upload:

```powershell
phalanx_agent.exe --process game.exe `
  --interval 5 --pages 128 `
  --webhook https://collector.example/ingest --token $env:PHALANX_TOKEN `
  --player alice
```

Enforce at 900:

```powershell
phalanx_agent.exe --process game.exe --enforce --threshold 900
```

## Behavior notes

- A normal run prints only target-relevant findings. Host-wide observations stay
  in the report at low severity and are suppressed from the console unless
  `--verbose` is passed.
- Host-scope findings contribute to enforcement only at severity 4 or above.
- Console hosts and the agent's ancestor chain are exempt from handle findings.
- `--enforce` terminates the game; the collector never does. There is no remote
  command channel.
