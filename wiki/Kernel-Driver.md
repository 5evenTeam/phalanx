# Kernel Driver

`phalanx.sys` is an optional WDM driver. It is deliberately narrow: read-only
memory for one configured PID, inventory, image-load notifications, and handle
stripping.

## Device

| Item | Value |
|---|---|
| Device | `\Device\Phalanx` |
| Symlink | `\??\Phalanx` |
| User path | `\\.\Phalanx` |
| Security descriptor | `D:P(A;;GA;;;SY)(A;;GA;;;BA)` |

Only `SYSTEM` and `BUILTIN\Administrators` can open the device. Run the agent
elevated.

## IOCTLs

| IOCTL | Function |
|---|---|
| `PHALANX_IOCTL_SET_TARGET` | Select one PID; rejects 0 and 4 |
| `PHALANX_IOCTL_CLEAR_TARGET` | Clear the target |
| `PHALANX_IOCTL_READ_MEMORY` | Read-only copy, 64 KiB maximum |
| `PHALANX_IOCTL_ENUM_MODULES` | PEB `InMemoryOrderModuleList` walk |
| `PHALANX_IOCTL_ENUM_DRIVERS` | `SystemModuleInformation` inventory |
| `PHALANX_IOCTL_IMAGE_EVENTS` | Drain the 256-entry load-image ring |
| `PHALANX_IOCTL_QUERY_STATE` | ABI version, target, callback status |

Every read is bounded to the configured PID. There is no write primitive, no
physical-memory access, and no arbitrary process termination.

## Handle stripping

`ObRegisterCallbacks` removes these rights from non-kernel opens of the protected
process:

- `PROCESS_VM_WRITE`
- `PROCESS_VM_OPERATION`
- `PROCESS_CREATE_THREAD`
- `PROCESS_SUSPEND_RESUME`
- `PROCESS_DUP_HANDLE`
- `PROCESS_SET_INFORMATION`

Thread opens lose context and suspend rights. The agent's own PID is exempt.

## Build

Install the WDK matching SDK `10.0.26100.0`, then:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File driver\build_driver.ps1
```

## Install (lab VM)

```powershell
bcdedit /set testsigning on
# Secure Boot off; reboot
powershell -NoProfile -ExecutionPolicy Bypass -File driver\install.ps1
```

## Unload

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File driver\uninstall.ps1
```

## Status

The driver source in this repository has **not** been compiled in the authoring
workspace: the WDK is absent. Build it against the matching WDK before loading.
Production distribution requires an EV/WHQL-signed build. Test-signed kernel code
can bugcheck the host — use a VM snapshot and never load it on a production
desktop.
