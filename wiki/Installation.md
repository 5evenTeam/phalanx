# Installation

## Requirements

| Component | Requirement |
|---|---|
| OS | Windows 11 x64. Windows 10 2004+ for the driver path. |
| Compiler | Visual Studio 2022 or 2026, Desktop C++ workload, Windows SDK |
| Build | CMake 3.20+ (built here with CMake 4.4 and VS 18) |
| Driver | Optional Windows Driver Kit matching SDK 10.0.26100.0 |
| Collector | Python 3.9+, standard library only |

The agent links `bcrypt`, `wintrust`, `crypt32`, `winhttp`, `psapi`, and
`advapi32`. There are no third-party packages.

## Clone

```powershell
git clone https://github.com/5evenTeam/phalanx.git
cd phalanx
```

## Build the agent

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

Using CMake directly:

```powershell
cmake -S . -B build -G "Visual Studio 18 2026" -A x64
cmake --build build --config Release --parallel
```

## Build the driver (optional)

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File driver\build_driver.ps1
```

This needs the WDK. Without it, the agent still runs in user mode via
`ReadProcessMemory` and Toolhelp; you lose handle stripping, target-scoped
image events, and the driver's kernel inventory path.

> The driver source has not been compiled in the authoring workspace because the
> WDK is absent. Build it against the WDK matching SDK 10.0.26100.0 before
> loading. Test-signed kernel code can bugcheck the host — use a VM snapshot.

## First run

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File run_smoke.ps1
```

Expected: `PASS: 5 findings, 6 events`, including `memory.rwx`,
`thread.unbacked_start`, and `handle.injection`.

Then protect a real process:

```powershell
.\build\Release\phalanx_agent.exe --process game.exe --report game.jsonl --verbose
```

## Run the collector

```powershell
python server\phalanx_server.py --db phalanx.sqlite3 --port 8787 --token secret
```

Open `http://127.0.0.1:8787/` for the dashboard. Point the agent at it:

```powershell
.\build\Release\phalanx_agent.exe --process game.exe `
  --webhook http://127.0.0.1:8787/ingest --token secret --player alice
```

## Uninstall

The agent is a standalone executable; delete it. For the driver:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File driver\uninstall.ps1
bcdedit /set testsigning off
```

Reboot after changing test-signing state.
