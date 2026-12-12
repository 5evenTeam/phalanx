# Security policy

Phalanx is defensive anti-cheat tooling. Security reports are welcome, especially
for memory-safety defects in the agent or driver, handle-stripping bypasses,
false-negative primitives, authentication issues in the collector, and
denial-of-service conditions.

## Reporting

Use GitHub's private vulnerability reporting for this repository:

https://github.com/5evenTeam/phalanx/security/advisories/new

Do not open a public issue for a working exploit. Include:

- affected component and version or commit;
- reproduction steps and required privilege level;
- expected and observed behavior;
- impact assessment;
- a minimal proof of concept, if safe to share.

Do not access other people's systems, game accounts, or data while testing. Use a
local VM and the included smoke target.

## Scope

In scope:

- `phalanx/agent` and `phalanx/include`;
- `phalanx/driver` when built with the WDK;
- `phalanx/server`;
- the static site and its consent handling;
- the GitHub Pages deployment configuration.

Out of scope:

- detections that require a DMA device, hypervisor, or server-side game state;
- findings that require a kernel-mode attacker to have already compromised the
  host;
- social engineering, physical access, or denial-of-service against GitHub;
- third-party dependencies and GitHub infrastructure.

## Response

Reports are reviewed on a best-effort basis. The maintainer will acknowledge a
valid report, coordinate a disclosure window, and credit the reporter if desired.
No response time or bounty is guaranteed.
