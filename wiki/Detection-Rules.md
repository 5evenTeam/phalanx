# Detection Rules

`rules/detections.tsv` is tab-separated. Blank lines and lines starting with `#`
are ignored.

```
kind<TAB>pattern<TAB>severity(1-5)<TAB>confidence(1-100)<TAB>description
```

## Kinds

| Kind | Match |
|---|---|
| `process` | Image name, glob `*` / `?`, case-insensitive |
| `module` | Module base name, glob |
| `driver` | `.sys` base name, glob |
| `hash` | Lowercase SHA-256 of a process image |
| `path` | Lowercased full path substring |
| `allow-process` | Process image glob allowlist |
| `allow-module` | Module base name glob allowlist |
| `allow-signer` | Authenticode signer substring allowlist |
| `allow-path` | Path substring allowlist |

## Example

```
# tab-separated, not spaces
process	cheatengine-x86_64.exe	5	95	Cheat Engine
module	frida-agent*.dll	5	95	Frida agent
driver	DBUtil_2_3.sys	5	90	Known BYOVD driver
hash	9f2c...e41b	5	100	Known cheat build
allow-process	obs64.exe	0	0	OBS Studio
allow-signer	Microsoft Windows	0	0	Microsoft binaries
```

## Weight and risk

`weight = severity * confidence`. Session risk is the sum of distinct finding
weights. The default enforcement threshold is `900`.

Host-scope findings (`host_scope: true`) contribute only at severity 4 or higher.
This keeps an unrelated unsigned portable app from terminating the game.

## Tuning

1. Run with `--verbose` on a clean install of the game.
2. Allowlist overlays, capture tools, accessibility software, anti-virus
   shims, launchers, and debug builds you trust.
3. Add game-specific allow entries for JIT, IL2CPP, and packed runtimes.
4. Re-run until the clean baseline produces no severity 4+ target findings.
5. Only then enable `--enforce`.

The game installation directory is trusted for location rules but still covered
by signature, hash, hook, and region checks — a replaced DLL in the install
folder is still visible.

Every shipped signature is a false-positive decision as much as a detection
decision. Tune per game, per build.
