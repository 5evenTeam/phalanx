# Detection Layers

The agent runs ten stages per cycle. Each stage answers a different question;
together they cover the host-visible surface of a cheat.

## 1. Process inventory

Enumerates processes system-wide, matches image names and globs, computes SHA-256
for rule hits, and checks Authenticode and catalog signatures. Catches known
tools by name or hash, debuggers, injectors, and Frida.

`host_scope: true` for processes that are not the target. A host-wide hit is
context, not a kick, unless it is a direct tool signature at severity 4+.

## 2. Handle access

Walks the system handle table, filters to process objects, resolves the owning
PID and image, and inspects granted access against the protected PID.

Reported rights: `PROCESS_VM_WRITE`, `PROCESS_VM_OPERATION`,
`PROCESS_CREATE_THREAD`, `PROCESS_DUP_HANDLE`, `PROCESS_SUSPEND_RESUME`,
`PROCESS_SET_INFORMATION`.

The scan was optimized from ~138 s to ~30 ms by resolving owner images once per
unique PID and caching the token/name lookup.

## 3. Debugger state

Debug port, debug object, PEB `BeingDebugged`, and an `int3` patch at
`DbgUiRemoteBreakin` (the classic remote break-in).

## 4. Modules

Module inventory for the target: base, size, path, signature state. Flags
unsigned modules loaded from user-writable locations, modules whose file is
missing on disk, and modules with no on-disk backing.

## 5. Memory regions

Walks `VirtualQuery` for the target:

- private `PAGE_EXECUTE_READWRITE` pages;
- private executable pages with no module backing;
- manual-mapped PE images (`MZ`/`PE` at a private executable base);
- executable image regions not present in the module list;
- executable file mappings from temp or download paths.

JIT runtimes create private executable memory by design; known JIT processes are
downgraded. Do not enforce on `memory.private_exec` alone.

## 6. Hooks

Compares the first bytes of sensitive exports against their on-disk copy:
`ntdll`, `kernel32`, `kernelbase`, `user32`, `dxgi`, `d3d11`. Also validates IAT
slots: a slot pointing outside every loaded module is an import redirect.

## 7. Threads

For each thread in the target: start address provenance (outside every module =
shellcode or manually mapped code) and hardware breakpoints (`Dr0`–`Dr3` armed
with `Dr7`).

## 8. Integrity baseline

Captures a 64 KiB SHA-256 baseline per executable section and re-verifies a
round-robin slice each cycle (`--pages`). Detects runtime code patches that leave
the module list and import table intact. Baselines are per build: re-derive after
every game update.

## 9. Kernel inventory

Loaded driver list via `SystemModuleInformation`, Authenticode/catalog status,
and known vulnerable driver (BYOVD) names. Works in user mode when the driver is
absent, with reduced fidelity.

## 10. Image-load events

When the driver is loaded, a `PsSetLoadImageNotifyRoutine` callback records
target-scoped loads into a 256-entry ring. The agent drains the ring each cycle
and reports images that appear after the baseline.

## Status vocabulary

| Label | Meaning |
|---|---|
| `direct` | Concrete host artifact; low false-positive rate |
| `heuristic` | Suspicious but explainable; needs context |
| `server` | The client cannot decide; requires game-server data |
| `gap` | Not observable from inside the guest OS |

The per-technique matrix, including deliberate gaps such as EAT hooks, managed
assemblies, early-boot injection, and signed loaders, lives in
[`docs/detection-matrix.md`](https://github.com/5evenTeam/phalanx/blob/main/docs/detection-matrix.md).
