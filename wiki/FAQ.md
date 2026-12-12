# FAQ

### Does it detect every cheat?

No. No client-side agent can see DMA hardware, a hypervisor below the OS, or
gameplay decisions that only exist on the server. Phalanx covers the
host-visible surface broadly and states its gaps explicitly.

### Is the kernel driver required?

No. The agent uses `ReadProcessMemory`, Toolhelp, and PSAPI when the driver is
absent. You lose handle-right stripping, target-scoped image events, and the
driver's kernel inventory path; the user-mode scans still run.

### Can it protect any Windows game?

It can attach to any process you are authorized to inspect. Detection quality
depends on the engine, JIT and packing behavior, and the rules you tune. Unity,
IL2CPP, and packed titles need a game-specific allowlist pass before enforcement.

### Where does telemetry go?

Nowhere by default. The agent writes JSONL locally. If you pass `--webhook`, it
sends batches to the collector you run. There is no vendor cloud and no hidden
upload endpoint.

### Why does a scan report an unsigned app in Downloads?

Host-wide observations are recorded as context at low severity. Only
target-scoped findings, or host findings at severity 4 and above, count toward
enforcement. This prevents an unrelated portable app from terminating the game.

### Is the driver safe to load on my desktop?

Use a VM. Test-signed kernel code can bugcheck the host, and the driver ships as
source that must be built against your WDK. Production use requires an
EV/WHQL-signed build and a deliberate deployment policy.

### Why is `memory.private_exec` firing on a clean game?

JIT runtimes allocate executable private memory by design. Known JIT processes
are downgraded, but game-specific runtimes may need a rule or allowlist. Do not
enforce on `memory.private_exec` alone.

### The agent says the driver device is unavailable

The driver is not installed, the agent is not elevated, or the service is
stopped. The device grants access to `SYSTEM` and `BUILTIN\Administrators` only.
Run elevated, or pass `--no-driver` to continue in user mode.

### Why so many handle findings?

Overlays, capture tools, accessibility software, and launchers can legitimately
hold handles. Console hosts and the agent's ancestor chain are exempt. Add an
`allow-process` rule for anything else you trust.

### Is there a license?

The repository is public for review and experimentation. Commercial
redistribution or use as part of another anti-cheat service requires permission.
See the [Terms of Service](https://5eventeam.github.io/phalanx/terms.html).

### How do I report a vulnerability?

Use GitHub private vulnerability reporting:
<https://github.com/5evenTeam/phalanx/security/advisories/new>. Do not open a
public issue for a working exploit.
