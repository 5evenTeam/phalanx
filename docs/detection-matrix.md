# Phalanx detection matrix

This is the per-cheat map behind the README claim. "Coverage" is what the
shipped rules and scanners actually do on Windows 11 x64, not what a marketing
page says. A detection is evidence plus a confidence, not an automatic ban.

Legend: **direct** = the cheat leaves an observable artifact the scanner names;
**heuristic** = suspicious but explainable by legitimate software; **server** =
requires game-state or packet authority that a client does not have; **none** =
no reliable host-side signal.

## 1. Memory editors and external readers

| Technique | Signal | Rule / module | Coverage |
|---|---|---|---|
| Cheat Engine process | image name and known modules | `process.signature`, `module.signature` | direct |
| External process calls `ReadProcessMemory`/`WriteProcessMemory` on the game | process/thread handle with `VM_READ`/`VM_WRITE`/`VM_OPERATION` | `handle.injection`, `handle.access` (`handle_scan.cpp`) | direct while the handle is open |
| External process opens the game, then closes the handle before the scan | handle scan is periodic | `handle.injection` | evadable by short-lived handles; driver `ObRegisterCallbacks` can strip rights at open time |
| Kernel driver maps physical memory | loaded driver path/name and signature | `driver.byovd`, `driver.unsigned` | direct for known/unsigned drivers; signed custom drivers need hash/telemetry |
| Process hollowing / early injection | module not backed by a file, unlisted image, thread start outside modules | `module.unbacked`, `memory.unlisted_image`, `thread.unbacked_start` | heuristic; legitimate packers/protectors can resemble this |
| Manual mapping | private executable allocation containing `MZ`/`PE` | `memory.manual_map` | direct for a classic manual map; a mapper that erases headers evades it |
| Reflective DLL injection | unbacked module plus private executable code | `module.unbacked`, `memory.private_exec` | heuristic |
| Shellcode in an RWX page | writable+executable private region | `memory.rwx` | direct; JITs are downgraded and game-specific allowlisting is required |
| Executable private page after `VirtualProtect` | private executable region | `memory.private_exec` | heuristic, severity 2-3 |
| IAT hook to a private trampoline | import slot points outside every module into executable memory | `hook.iat_private` | heuristic, severity 4 |

## 2. Injection and execution

| Technique | Signal | Rule / module | Coverage |
|---|---|---|---|
| `CreateRemoteThread`/`NtCreateThreadEx` | handle with `PROCESS_CREATE_THREAD` plus thread start outside modules | `handle.injection`, `thread.unbacked_start` | direct for a live handle; thread check catches the result |
| `QueueUserAPC` injection | thread start address, private executable memory, remote thread handle | `thread.unbacked_start`, `memory.private_exec` | heuristic |
| `SetWindowsHookEx` global hook | hook module loaded into the game, user32 export patched | `module.*`, `hook.inline` on user32 | heuristic; legitimate accessibility/hook software exists |
| AppInit_DLLs / IFEO / DLL search order | unsigned module in a user-writable path | `module.unsigned_temp`, `module.path_rule` | direct for the loaded module, not for the persistence key itself |
| DLL side-loading in the game directory | module in the game directory | path rules are suppressed there by design | **gap**; game-directory file integrity must be checked by the launcher/hash rules |
| `LdrLoadDll` / `LoadLibrary` from a cheat DLL | module path plus signature | `module.unsigned_temp`, `module.signature` | direct for path/signature; a signed loader needs a hash rule |
| Frida / instrumentation | `frida-agent*.dll`, `frida-gadget*.dll`, `frida-server.exe` | `module.signature`, `process.signature` | direct |
| .NET/Unity assembly injection | managed assemblies are not native modules | no native module signal | **gap**; server/assembly integrity or a managed profiler is required |
| Early-boot injection before the agent attaches | handle scan starts after attach | `handle.injection` misses pre-attach access | **gap**; the driver's notify callback can observe opens from boot if installed as a service |

## 3. Hooks, patches, and code caves

| Technique | Signal | Rule / module | Coverage |
|---|---|---|---|
| Inline hook on `Nt*`/`ReadProcessMemory`/`CreateRemoteThread` | first 16 bytes differ from disk and look like `jmp`/`push-ret`/`int3` | `hook.inline`, `hook.entry_mismatch` (`scan_hooks`) | direct for the listed exports |
| Trampoline in a module code cave | entry bytes differ; IAT may still be clean | `hook.inline` | heuristic if the cave changes the entry; mid-function caves can evade |
| IAT hook to another module | slot points to a different module | `hook.iat_private` skips it | **gap**; cross-module redirect requires per-export resolution |
| EAT hook | export address table changed | no EAT comparison | **gap**; inline entry check catches some EAT redirects |
| Syscall stub patch | ntdll syscall stub changed | `hook.inline` includes `Nt*` entries | direct |
| `KiFastSystemCall`/`Syscall` gadget patch | not in the scanned export list | none | **gap**; kernel-level integrity / PatchGuard territory |
| VEH/SEH-based hooking | exception handler registration | none | **gap**; requires kernel or ETW telemetry |
| GPU driver hook (DXGI/D3D11) | `Present`/`ResizeBuffers` patched | `hook.inline` scans `dxgi.dll` and `d3d11.dll` exports | direct for entry patches; overlays using supported hooks are allowlisted |
| Window overlay / external ESP | external process reads game memory | `handle.injection` | direct while it holds a read handle; a DMA overlay is invisible |

## 4. Threads and hardware breakpoints

| Technique | Signal | Rule / module | Coverage |
|---|---|---|---|
| Thread created in shellcode | start address outside every module | `thread.unbacked_start` | direct |
| Thread hijack into a code cave | start address may remain inside a module | none by start address alone | **gap** unless integrity/hook catches the code |
| Hardware breakpoints (`Dr0`-`Dr3`) | debug registers armed in a target thread | `thread.hardware_breakpoint` | direct; requires `THREAD_GET_CONTEXT` |
| `Dr7` global/local enable bits | `Dr7 & 0xFF` nonzero | `thread.hardware_breakpoint` | direct |
| Debugger attach | debug port/object, PEB flag, `DbgUiRemoteBreakin` int3 | `debug.*` (`process_scan.cpp`) | direct |
| Anti-debug checks in the cheat | not a cheat artifact | none | not applicable; the agent is the observer |

## 5. Timing, input, and gameplay

| Technique | Signal | Rule / module | Coverage |
|---|---|---|---|
| Speedhack (Cheat Engine, DLL) | known module names; time dilation is behavioral | `module.signature`, `process.signature` | direct for known modules; custom speedhacks need server timing |
| Macro / autofire / recoil scripts | host process names, input timing | process rules for known tools | heuristic for known tools; generic macros need input telemetry |
| Aimbot / triggerbot | no reliable client-side artifact by itself | none | **server**; crosshair-to-target correlation, reaction-time distributions, visibility checks |
| Wallhack | memory reads or GPU state | handle scan, module rules | **server** for a DMA/overlay wallhack; client cannot see the other player's visibility |
| Radar hack | packet/state manipulation | none | **server** |
| Packet manipulation / desync | network traffic | none | **server** |
| Loot/duplication exploits | game logic | none | **server** |
| Client-side game-state edit | executable integrity, writable code pages | `memory.integrity`, `memory.rwx` | direct if the code section is modified; data-only edits need game-specific checks |

## 6. Kernel and boot

| Technique | Signal | Rule / module | Coverage |
|---|---|---|---|
| Known vulnerable driver (BYOVD) | loaded `.sys` name | `driver.byovd` (`kernel_scan.cpp`) | direct for the shipped list |
| Unsigned/custom kernel driver | Authenticode/catalog status | `driver.unsigned` | direct for unsigned; a signed malicious driver needs hash/telemetry |
| Driver hidden from `SystemModuleInformation` | module list inconsistency | not implemented | **gap**; a kernel rootkit can unlink itself |
| `ObRegisterCallbacks` bypass | handle rights missing/restored | driver state + handle scan | partial; a kernel cheat can remove the callback |
| PatchGuard disable / SSDT hook | kernel code integrity | none from user mode | **gap**; requires a hypervisor or measured boot |
| DMA device | physical memory access | none | **none** from the guest OS |
| Hypervisor cheat | below the OS | none | **none** from the guest OS |

## 7. Persistence and delivery

| Technique | Signal | Rule / module | Coverage |
|---|---|---|---|
| Cheat tool left running | process signature | `process.signature` | direct |
| Cheat module loaded from Temp/Downloads/Public | path + signature | `module.path_rule`, `module.unsigned_temp` | direct for the loaded image |
| Cheat installed in `%APPDATA%` | path rule if configured | `path` rules | operator-tuned; not shipped as a blanket rule |
| Scheduled task/service persistence | not scanned | none | **gap**; the agent is a game-session sensor, not an endpoint AV |
| Browser-based cheat panel | no host artifact | none | **none**; server/account telemetry |

## 8. False-positive budget by layer

| Layer | Default risk | Tuning |
|---|---|---|
| `process.signature` | high (5 x 95) | remove tools your community legitimately uses |
| `module.signature` | high | keep Frida/Cheat Engine; add game-specific exceptions |
| `module.path_rule` / `module.unsigned_temp` | medium | allowlist overlays, capture tools, accessibility DLLs; the game directory is trusted for location rules |
| `handle.injection` | high | allowlist overlays and launchers; console hosts and the agent's parent chain are exempt |
| `memory.rwx` | medium-high | allowlist JIT runtimes; the scanner already downgrades known JIT processes |
| `memory.private_exec` | low-medium | expect some noise from CFG/JIT; do not enforce on this alone |
| `hook.inline` | high | verify the module is not using a supported overlay/instrumentation hook |
| `thread.unbacked_start` | medium | JIT processes are downgraded; thread pools in game engines can be noisy |
| `driver.byovd` | high | hardware vendors ship some of these; validate against the game's anti-cheat policy |
| `process.unsigned_temp` | low | host-wide context only; does not count toward enforcement below severity 4 |

## 9. What would raise coverage further

These are deliberate next steps, not shipped features:

1. **Server-side behavior**: aim/visibility correlation, input timing entropy,
   movement physics, economy invariants, packet cadence.
2. **Full IAT/EAT resolution**: compare every import slot to the expected export
   in the dependency, including forwarded exports and bound imports.
3. **Managed assembly integrity**: Unity `Assembly-CSharp.dll`, IL2CPP metadata,
   and .NET module hashes.
4. **ETW/telemetry**: `Microsoft-Windows-Kernel-Process`, image load, and
   handle events from a protected service, correlated with the agent.
5. **Hypervisor/TPM attestation**: measured boot and remote attestation for
   high-value competitive queues.
6. **Input device inventory**: raw input device paths, HID usage pages, and
   timing signatures for hardware macros (privacy-sensitive; server-assisted).
7. **Driver hash allowlist**: signer + hash + version policy for every loaded
   kernel module, not just name-based BYOVD rules.
