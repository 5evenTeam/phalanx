# Limitations

Client-side evidence is not proof, and no client agent can detect everything.
These are the deliberate blind spots, not bugs to file.

## Below the guest OS

- **DMA hardware** — PCIe capture devices (PCILeech and similar) read physical
  memory outside the CPU. The guest OS cannot see them. Defenses are server-side
  behavior analysis and physical event security.
- **Hypervisors** — code below the OS can blind or lie to a guest agent. Measured
  boot, TPM attestation, and server authority reduce the risk; they do not
  eliminate it.

## Above the process

- **Kernel-mode cheats** — a compromised kernel can unlink callbacks, patch the
  agent, or hide memory. The optional driver raises the cost; it does not make a
  compromised kernel trustworthy.
- **Input hardware** — KMBox, Arduino HID, and hardware macros inject at the USB
  level. Process, memory, and handle checks never see them. Input timing and
  server statistics are the only signals.

## On the server

- **Server-authoritative cheats** — packet manipulation, remote aim assistance,
  and game-state exploits require server validation. The client cannot audit
  traffic it never sees.
- **Aimbot and wallhack logic** — the cheat may leave no host artifact at all.
  Behavior correlation on the game server is the detection surface.

## Evasion by legitimacy

- **Signed cheat loaders** — a valid certificate defeats signer allowlists and
  hash rules until the sample is known. Behavior, memory provenance, and
  telemetry correlation carry those cases.
- **Packed and self-modifying games** — trip `memory.baseline_disk_mismatch` at
  baseline. Emitted once at severity 2 as context, never a kick by itself.
- **Managed and JIT code** — .NET, Mono, and IL2CPP produce executable private
  memory legitimately. Game-specific allowlists are required before enforcement.

## False positives

Path, unsigned-module, and handle rules are inherently contextual. Overlays,
capture tools, accessibility software, debug builds, and launchers can hold
handles or load unsigned modules for valid reasons. Ship a tuning pass before
enabling enforcement, and keep a human in the ban loop.

## The honest model

Client detects and reports; server correlates and decides; a human reviews bans.
Phalanx implements the client half well and keeps the server half deliberately
conservative. It is evidence tooling, not a ban authority.

See the full matrix:
[`docs/detection-matrix.md`](https://github.com/5evenTeam/phalanx/blob/main/docs/detection-matrix.md)
