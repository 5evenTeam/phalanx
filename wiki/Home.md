# Phalanx

**Website:** https://5eventeam.github.io/phalanx/
**Documentation:** https://5eventeam.github.io/phalanx/docs/
**Source:** https://github.com/5evenTeam/phalanx

Phalanx is a Windows 11 x64 client-side anti-cheat stack. A user-mode agent
watches one protected game process, scores what it finds, and writes an evidence
trail. An optional WDM driver adds kernel visibility and handle stripping. A
stdlib Python collector stores the events and aggregates risk.

> **Authorized use only.** Run the agent and driver on systems, processes, and
> games you own or have written permission to test. A finding is evidence, not
> proof of cheating.

## What it watches

| Layer | Signal |
|---|---|
| Process inventory | known cheat tools, debuggers, injectors, Frida, SHA-256 rules, host tooling |
| Handle access | `PROCESS_VM_WRITE`, `CREATE_THREAD`, `DUP_HANDLE`, suspend rights held against the target |
| Debugger | debug port/object/flags, PEB `BeingDebugged`, remote break-in patch |
| Modules | unsigned modules in writable paths, missing files, unbacked images, signature and path rules |
| Memory | RWX private pages, unbacked executable regions, manual-mapped PEs, unlisted images, temp-file mappings |
| Hooks | inline export patches and IAT slots redirected outside every module |
| Threads | start address provenance, armed `Dr0`–`Dr3` / `Dr7` hardware breakpoints |
| Integrity | 64 KiB SHA-256 baselines of executable sections, round-robin verification |
| Kernel | loaded drivers, BYOVD signatures, target-scoped image-load events |
| Enforcement | explicit `--enforce` with a risk threshold; no remote command channel |

## Design in one paragraph

The agent resolves a target PID, captures a baseline of its executable sections,
then runs timed scan stages on an interval. Each finding carries a rule id,
severity, confidence, and weight (`severity * confidence`). Distinct findings are
summed into session risk, written to JSONL, and optionally POSTed to a collector.
The driver provides read-only memory access, module and driver inventory,
image-load notifications, and handle-right stripping for exactly one PID. It has
no write primitive and no arbitrary termination. The collector stores evidence
and computes lifetime risk; it never sends commands to clients.

## Start here

- [[Installation]] — build the agent, run the smoke test
- [[Agent CLI]] — every flag and exit code
- [[Detection Layers]] — what each stage observes
- [[Detection Rules]] — TSV format and tuning
- [[Telemetry]] — event schema, risk math, collector API
- [[Kernel Driver]] — IOCTL surface, install, unload
- [[Testing]] — smoke test and manual collector checks
- [[Limitations]] — the honest blind spots
- [[FAQ]] — short answers to the usual questions
