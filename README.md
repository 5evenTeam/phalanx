# Phalanx

[![Site](https://img.shields.io/badge/site-5eventeam.github.io%2Fphalanx-c7ff4a?style=flat-square&labelColor=0b1015)](https://5eventeam.github.io/phalanx/)
[![Docs](https://img.shields.io/badge/docs-read-5ce1ff?style=flat-square&labelColor=0b1015)](https://5eventeam.github.io/phalanx/docs/)
[![Wiki](https://img.shields.io/badge/wiki-github-8b98a3?style=flat-square&labelColor=0b1015)](https://github.com/5evenTeam/phalanx/wiki)
[![License](https://img.shields.io/badge/license-see%20terms-8b98a3?style=flat-square&labelColor=0b1015)](https://5eventeam.github.io/phalanx/terms.html)

**Website:** <https://5eventeam.github.io/phalanx/> ·
**Docs:** <https://5eventeam.github.io/phalanx/docs/> ·
**Wiki:** <https://github.com/5evenTeam/phalanx/wiki>

Phalanx is a Windows 11 x64 client-side anti-cheat stack: a user-mode agent, an
optional read-only kernel driver, a detection database, and a telemetry
collector. It is built to run beside a protected game process, observe its
memory and execution state, and produce weighted, deduplicated evidence rather
than a single opaque ban bit.

> Authorized environments only. Use Phalanx on systems, processes, and games you
> own or have written permission to test. Findings are evidence, not proof.

```
       phalanx_agent.exe
   +--------------------------+      JSONL / HTTPS      +-------------------+
   | process + module scan    | ----------------------> | phalanx_server.py |
   | handle access scan       |                         | SQLite + risk     |
   | debugger checks          |                         | dashboard / API   |
   | memory region scan       |                         +-------------------+
   | inline + IAT hooks       |                                  |
   | thread / debug registers |                                  |
   | integrity baseline       |                                  |
   | driver / BYOVD scan      |                                  |
   +-----------+--------------+                                  |
               | DeviceIoControl (optional)                      |
   +-----------v--------------+                                  |
   | phalanx.sys (WDM)        |                                  |
   | handle stripping         |                                  |
   | image-load notify        |                                  |
   | read-only memory access  |                                  |
   | module / driver enum     |                                  |
   +--------------------------+                                  |
                                                                 |
                     operator review / ban decision <------------+
```

The agent does not write to the protected process. The driver has no write
primitive, no arbitrary process termination, and no physical-memory access.
Enforcement is an explicit, thresholded local decision (`--enforce`); the
collector only stores evidence and computes risk.

## Coverage at a glance

| Layer | What it finds |
|---|---|
| Process inventory | known cheat tools, debuggers, injectors, Frida; SHA-256 rules; host tooling signatures |
| Handle access | external processes holding `PROCESS_VM_WRITE`, `CREATE_THREAD`, `DUP_HANDLE`, etc. against the protected PID |
| Debugger | debug port/object/flags, PEB `BeingDebugged`, remote-debugger API, `DbgUiRemoteBreakin` int3 |
| Modules | unsigned modules in user-writable paths, missing files, unbacked modules, signature and path rules |
| Memory regions | RWX private pages, executable private pages, manual-mapped PE images, unlisted images, executable file mappings in temp paths |
| Hooks | inline patches of sensitive ntdll/kernel32/kernelbase/user32/dxgi/d3d11 exports; import-table entries redirected outside all modules |
| Threads | start addresses outside every module, hardware breakpoints (`Dr0`-`Dr3`, `Dr7`) |
| Integrity | 64 KiB SHA-256 baselines of executable sections, round-robin verification, runtime-vs-disk baseline comparison |
| Kernel inventory | loaded drivers, Authenticode/catalog status, known vulnerable drivers (BYOVD) |
| Kernel callbacks | image-load notifications for the protected PID, handle-right stripping on process/thread opens |

See [docs/detection-matrix.md](docs/detection-matrix.md) for the per-cheat
breakdown and the blind spots.

## Requirements

- Windows 11 x64 (Windows 10 2004+ for the driver path).
- Visual Studio 2022/2026 with the C++ workload (MSVC, Windows 10/11 SDK).
- CMake 3.20+ (the repository has been built with CMake 4.4 and VS 18).
- Optional: Windows Driver Kit for `phalanx.sys`.
- Optional: Python 3.9+ for the collector. No third-party packages.

The agent links `bcrypt`, `wintrust`, `crypt32`, `winhttp`, `psapi`, and
`advapi32`.

## Build

From the `phalanx` directory:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File build.ps1
```

Outputs:

```
build\Release\phalanx_agent.exe
build\Release\phalanx_test_target.exe
build\Release\phalanx_test_handle.exe
build\Release\rules\detections.tsv
```

The CMake project can also be used directly:

```powershell
cmake -S . -B build -G "Visual Studio 18 2026" -A x64
cmake --build build --config Release --parallel
```

The kernel component is separate because it requires the WDK:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File driver\build_driver.ps1
```

If the WDK is not installed, only the user-mode agent is built. That is a
supported deployment: the agent uses `ReadProcessMemory`/`Toolhelp` fallbacks.
Handle stripping and load-time image events are then unavailable.

## Quick start

Protect a game by image name and write a local evidence log:

```powershell
.\build\Release\phalanx_agent.exe --process game.exe --report game.jsonl
```

Protect an existing PID once, with every detection layer enabled in user mode:

```powershell
.\build\Release\phalanx_agent.exe --pid 1234 --once --report scan.jsonl --verbose
```

Run continuously with a 5 second period, 128 integrity blocks per module per
cycle, and upload to a collector:

```powershell
.\build\Release\phalanx_agent.exe --process game.exe ^
    --interval 5 --pages 128 ^
    --webhook https://collector.example/ingest --token $env:PHALANX_TOKEN ^
    --player alice
```

Enable local enforcement (terminate the game at risk 900):

```powershell
.\build\Release\phalanx_agent.exe --process game.exe --enforce --threshold 900
```

A normal run prints only target-relevant findings. Host-wide observations such
as an unsigned portable app in `Downloads` are recorded in the report at low
severity but are suppressed from the console unless `--verbose` is used, and
they do not count toward enforcement unless they are a direct tool signature.

### Command line

```
Target:
  --process <name>      image name or glob, case-insensitive
  --pid <n>             protect an explicit process id
  --wait <seconds>      wait for the target to appear (default 300)

Detection:
  --rules <path>        detection database (default rules\detections.tsv)
  --interval <seconds>  scan period (default 10)
  --pages <n>           integrity blocks per module per cycle (0 = all)
  --deep                aggressive host-wide path/unsigned sweep
  --no-handles          disable handle-table inspection
  --no-threads          disable thread/debug-register inspection
  --no-regions          disable executable-region inspection
  --no-hooks            disable inline/IAT hook inspection
  --no-kernel           disable driver/BYOVD inspection
  --no-driver           run user-mode only; do not open \\.\Phalanx
  --no-strip            do not ask the driver to strip handle rights

Output:
  --report <path>       JSONL evidence file (default phalanx-report.jsonl)
  --webhook <url>       POST batches to a collector (https supported)
  --token <token>       Bearer token for the webhook
  --player <id>         player/session identifier in every event
  --enforce             terminate the target at the risk threshold
  --threshold <n>       enforcement score (default 900)
  --once                scan once and exit
  --verbose             print stages, timings, and repeated findings
  --help                usage
```

Exit codes: `0` success, `1` target/error, `2` bad arguments.

## Kernel component

`phalanx.sys` is a WDM driver exposing `\Device\Phalanx` with an admin-only
security descriptor. It provides:

- `PHALANX_IOCTL_SET_TARGET` / `CLEAR_TARGET` — select exactly one PID.
- `PHALANX_IOCTL_READ_MEMORY` — read-only copy from that PID, 64 KiB max.
- `PHALANX_IOCTL_ENUM_MODULES` — PEB `InMemoryOrderModuleList` walk.
- `PHALANX_IOCTL_ENUM_DRIVERS` — `SystemModuleInformation` inventory.
- `PHALANX_IOCTL_IMAGE_EVENTS` — ring of 256 load-image notifications.
- `PHALANX_IOCTL_QUERY_STATE` — ABI, target, callback status.

`ObRegisterCallbacks` strips `PROCESS_VM_WRITE`, `PROCESS_VM_OPERATION`,
`PROCESS_CREATE_THREAD`, `PROCESS_SUSPEND_RESUME`, `PROCESS_DUP_HANDLE`, and
`PROCESS_SET_INFORMATION` from non-kernel opens of the protected process, plus
context/suspend rights on its threads. The agent's own PID is exempt.

Install for a lab VM:

```powershell
# Test signing must be enabled; Secure Boot off.
bcdedit /set testsigning on
# reboot
powershell -File driver\build_driver.ps1
powershell -File driver\install.ps1
```

Production loading requires an EV/WHQL-signed driver. The driver refuses PIDs
0 and 4, and every read is bounded to the configured PID. It is an inspection
component, not a general-purpose kernel read/write service.

The driver source has not been compiled in this workspace: the WDK kernel
headers and libraries are not installed. Install the WDK matching SDK
10.0.26100.0 and run `driver\build_driver.ps1` before loading it. The user-mode
agent, test targets, collector, and smoke test are built and verified here.

## Detection database

`rules/detections.tsv` is tab-separated:

```
kind<TAB>pattern<TAB>severity(1-5)<TAB>confidence(1-100)<TAB>description
```

Kinds:

| Kind | Match |
|---|---|
| `process` | image name, glob (`*`, `?`), case-insensitive |
| `module` | module base name, glob |
| `driver` | `.sys` base name, glob |
| `hash` | lowercase SHA-256 of a process image |
| `path` | lowercased full path substring |
| `allow-process` / `allow-module` | glob allowlist |
| `allow-signer` | Authenticode signer substring |
| `allow-path` | path substring allowlist |

The agent loads the built-in defaults, then merges the TSV. Missing rules file
is not fatal. Tune the file per game: every shipped signature is a false-positive
decision as much as a detection decision.

## Telemetry

Each event is one JSON object per line:

```json
{"schema":"phalanx.event/1","session":"...","ts":"2026-12-12T18:49:10.335Z",
 "target":"game.exe","target_pid":4242,"player":"alice","type":"finding",
 "finding":{"rule_id":"memory.rwx","category":"memory","severity":4,
 "confidence":90,"weight":360,"host_scope":false,
 "subject":"private executable memory @ 0x...","detail":"...",
 "evidence":{"base":"0x...","protect":"0x40"}}}
```

Risk is `severity * confidence` per distinct finding. Host-wide observations
(`host_scope: true`) count only at severity 4 or higher. This prevents an
unrelated unsigned application elsewhere on the machine from terminating the
game.

Run the collector:

```powershell
python server\phalanx_server.py --db phalanx.sqlite3 --port 8787 --token secret
```

Open `http://127.0.0.1:8787/` for the dashboard. Endpoints:

- `POST /ingest` — batch (`{"events":[...]}`) or single event, Bearer token.
- `GET /players` — lifetime and peak-session risk per player.
- `GET /players/<name>` — sessions and latest findings.
- `GET /sessions/<id>` — one session with evidence.
- `GET /events?limit=N` — JSONL export.
- `GET /healthz` — liveness.

Default flag thresholds are review at 900 and ban at 1800 lifetime risk; both
are CLI options. Put the collector behind TLS (`--cert`/`--key`) or a reverse
proxy when it leaves localhost, and rotate the bearer token. The collector does
not issue commands to clients.

## Testing

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File run_smoke.ps1
```

The smoke test starts a benign target, simulates an RWX cheat page and a thread
outside every module, starts a second process holding a write handle to the
target, scans once, validates JSONL, and asserts `memory.rwx`,
`thread.unbacked_start`, and `handle.injection` are present. It takes a few
seconds after build.

The server can be checked manually:

```powershell
python server\phalanx_server.py --db test.sqlite3 --port 8788 --token t
# then POST a batch to /ingest and read /players
```

## Operational limits

Client-side evidence is not a proof of cheating, and no client agent can detect
everything. Specifically:

- **DMA hardware** (PCIe capture cards, PCILeech) reads physical memory outside
  the CPU; a guest OS cannot see it. Server-side behavioral analysis and
  physical event security are the only defenses.
- **Hypervisor-based cheats** run below the OS; a guest agent can be blinded or
  lied to. Measured boot, TPM attestation, and server authority reduce this.
- **Kernel-mode cheats** can unlink callbacks, patch the agent, or hide memory.
  The optional driver raises the cost but does not make a compromised kernel
  trustworthy. PatchGuard-safe callbacks, code integrity, and secure boot are
  prerequisites, not guarantees.
- **Input hardware** (KMBox, Arduino HID, hardware macros) injects at the USB
  level. Process, memory, and handle checks do not see it; input timing and
  server-side statistics are required.
- **Server-authoritative cheats** (packet manipulation, remote aim assistance,
  game-state exploits) need server validation. The client cannot audit traffic
  it never sees.
- **Signed cheat loaders** with valid certificates evade signer allowlists and
  hash rules until the sample is known. Behavior, memory provenance, and
  telemetry correlation carry those cases.
- **Packed/self-modifying games** trip `memory.baseline_disk_mismatch` at
  baseline. It is emitted once at severity 2 as context, never as a kick by
  itself.
- **False positives** are inherent to path, unsigned-module, and handle rules.
  Overlays, capture tools, accessibility software, and debug builds need
  allowlist entries. Ship a tuning pass before enabling enforcement.

The honest deployment model is: client detects and reports, server correlates
and decides, and a human reviews bans. Phalanx gives the client half a strong
implementation; the server half is deliberately conservative.

## Documentation

| Resource | Link |
|---|---|
| Documentation hub | <https://5eventeam.github.io/phalanx/docs/> |
| GitHub wiki | <https://github.com/5evenTeam/phalanx/wiki> |
| Detection matrix | [docs/detection-matrix.md](docs/detection-matrix.md) |
| Telemetry reference | [docs/telemetry.md](docs/telemetry.md) |
| Security policy | [SECURITY.md](SECURITY.md) |
| Terms of service | <https://5eventeam.github.io/phalanx/terms.html> |
| Privacy and cookies | <https://5eventeam.github.io/phalanx/privacy.html> |

The site is a dependency-free static build in `site/` and deploys to GitHub Pages
through `.github/workflows/pages.yml`. Validate links and assets before pushing:

```powershell
python tools\check_site.py
```

The wiki pages are versioned in `wiki/`. After the wiki has its first page, publish
them with:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File tools\push_wiki.ps1
```

## Files

```
agent\                 user-mode agent
  main.cpp             CLI, target lifecycle, scan loop, enforcement
  process_scan.cpp     process inventory, signatures, debugger checks
  handle_scan.cpp      handle table -> owner/access aggregation
  memory_scan.cpp      modules, regions, hooks, IAT, integrity
  thread_scan.cpp      thread provenance, hardware breakpoints
  kernel_scan.cpp      driver inventory, BYOVD, image events
  telemetry.cpp        JSONL + WinHTTP batching
  rules.cpp            TSV loader and defaults
  util.cpp             paths, PE parser, SHA-256, Authenticode, NT APIs
driver\                WDM driver, project, build/install scripts
include\               shared user/kernel IOCTL ABI
rules\detections.tsv   detection database
server\                stdlib Python collector and dashboard
tests\                 benign target and handle holder
docs\                  detection matrix and telemetry reference
```


## Warning


Do Not Use This In Real Games!
