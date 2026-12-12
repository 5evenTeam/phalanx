/* phalanx_driver.c — WDM anti-cheat helper for Windows 11 x64.
 *
 * Responsibilities:
 *   - strip dangerous handle rights on the protected process/threads
 *   - report image loads (DLL injection at load time)
 *   - expose read-only memory and loaded-module enumeration to the agent
 *   - enumerate loaded kernel modules for signature/BYOVD checks
 *
 * There is deliberately no write, no arbitrary process termination, and no
 * physical-memory access in this driver. Build requires the WDK; see
 * build_driver.ps1 and the note about test signing. */
#include <ntddk.h>
#include <ntstrsafe.h>
#include <wdmsec.h>
#include "../include/phalanx_protocol.h"

#define PHX_TAG 'xahP'
#define PHX_EVENT_CAPACITY 256
#define PHX_MAX_MODULES 1024
#define PHX_ALTITUDE L"321000"

/* PEB/Ldr layout is x64-specific. These offsets are stable for Windows 10
 * and 11 x64; a different architecture needs its own table. */
#define PHX_PEB_LDR_OFFSET          0x18
#define PHX_LDR_INMEMORY_LIST       0x20
#define PHX_LDR_ENTRY_INMEMORY      0x10

typedef struct _PHX_LDR_ENTRY {
    LIST_ENTRY InLoadOrderLinks;      /* +0x00 */
    LIST_ENTRY InMemoryOrderLinks;    /* +0x10 */
    LIST_ENTRY InInitializationOrderLinks; /* +0x20 */
    PVOID DllBase;                    /* +0x30 */
    PVOID EntryPoint;                 /* +0x38 */
    ULONG SizeOfImage;                /* +0x40 */
    ULONG Reserved;                   /* +0x44 */
    UNICODE_STRING FullDllName;       /* +0x48 */
    UNICODE_STRING BaseDllName;       /* +0x58 */
} PHX_LDR_ENTRY;

/* Undocumented kernel exports used by every Windows anti-cheat. */
NTSYSAPI PVOID NTAPI PsGetProcessPeb(_In_ PEPROCESS Process);
NTSYSAPI NTSTATUS NTAPI ZwQuerySystemInformation(
    _In_ ULONG SystemInformationClass, _Out_ PVOID SystemInformation,
    _In_ ULONG SystemInformationLength, _Out_opt_ PULONG ReturnLength);
NTSYSAPI NTSTATUS NTAPI MmCopyVirtualMemory(
    _In_ PEPROCESS SourceProcess, _In_ PVOID SourceAddress,
    _In_ PEPROCESS TargetProcess, _Out_ PVOID TargetAddress,
    _In_ SIZE_T BufferSize, _In_ KPROCESSOR_MODE PreviousMode,
    _Out_ PSIZE_T ReturnSize);
#define PHX_SYSTEM_MODULE_INFORMATION 11

typedef struct _PHX_GLOBALS {
    PDEVICE_OBJECT Device;
    UNICODE_STRING Symlink;
    volatile LONG TargetPid;
    volatile LONG AgentPid;
    volatile LONG StripHandles;

    PVOID ObRegistration;
    BOOLEAN ObRegistered;
    BOOLEAN ProcessNotifyRegistered;
    BOOLEAN LoadNotifyRegistered;

    KSPIN_LOCK EventLock;
    ULONG EventWrite;
    ULONG EventCount;
    PhalanxImageEvent* Events;
} PHX_GLOBALS;

static PHX_GLOBALS g_Phx;
static UNICODE_STRING g_Altitude;
static OB_OPERATION_REGISTRATION g_ObOperations[2];
static OB_CALLBACK_REGISTRATION g_ObRegistration;
static UNICODE_STRING g_DeviceName;
static UNICODE_STRING g_SymlinkName;
static UNICODE_STRING g_Sddl;

#define PHX_PROCESS_STRIP (PROCESS_VM_WRITE | PROCESS_VM_OPERATION | \
                           PROCESS_CREATE_THREAD | PROCESS_SUSPEND_RESUME | \
                           PROCESS_DUP_HANDLE | PROCESS_SET_INFORMATION)
#define PHX_THREAD_STRIP (THREAD_SET_CONTEXT | THREAD_SUSPEND_RESUME | \
                          THREAD_SET_INFORMATION | THREAD_DIRECT_IMPERSONATION)

static LONG PhxTargetPid(void) {
    return InterlockedCompareExchange(&g_Phx.TargetPid, 0, 0);
}

static LONG PhxAgentPid(void) {
    return InterlockedCompareExchange(&g_Phx.AgentPid, 0, 0);
}

static BOOLEAN PhxStripEnabled(void) {
    return InterlockedCompareExchange(&g_Phx.StripHandles, 0, 0) != 0;
}

/* ------------------------------------------------------------------ */
/* Read-only process memory                                            */
/* ------------------------------------------------------------------ */

static NTSTATUS PhxReadProcess(PEPROCESS Process, ULONG64 Address,
                               PVOID Buffer, SIZE_T Size, SIZE_T* BytesRead) {
    SIZE_T copied = 0;
    NTSTATUS status;

    if (BytesRead != NULL) {
        *BytesRead = 0;
    }
    if (Address < 0x10000 || Address > 0x00007FFFFFFEFFFFull ||
        Size == 0 || Buffer == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    __try {
        status = MmCopyVirtualMemory(Process, (PVOID)(ULONG_PTR)Address,
                                     PsGetCurrentProcess(), Buffer, Size,
                                     KernelMode, &copied);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        status = GetExceptionCode();
    }
    if (BytesRead != NULL) {
        *BytesRead = copied;
    }
    return status;
}

/* ------------------------------------------------------------------ */
/* Image-load ring                                                     */
/* ------------------------------------------------------------------ */

static VOID PhxLoadImageNotify(PUNICODE_STRING FullImageName,
                               HANDLE ProcessId, PIMAGE_INFO ImageInfo) {
    KIRQL irql;
    ULONG slot;
    PhalanxImageEvent* event;
    USHORT chars;
    NTSTATUS status;

    if (FullImageName == NULL || FullImageName->Buffer == NULL ||
        ImageInfo == NULL || g_Phx.Events == NULL) {
        return;
    }
    /* Only the protected process is interesting. Before a target is set the
     * ring would otherwise be filled with unrelated system image loads. */
    if (PhxTargetPid() == 0 ||
        (LONG)(ULONG_PTR)ProcessId != PhxTargetPid()) {
        return;
    }

    chars = FullImageName->Length / sizeof(WCHAR);
    if (chars == 0) {
        return;
    }

    KeAcquireSpinLock(&g_Phx.EventLock, &irql);
    slot = g_Phx.EventWrite % PHX_EVENT_CAPACITY;
    event = &g_Phx.Events[slot];
    RtlZeroMemory(event, sizeof(*event));
    event->pid = (ULONG)(ULONG_PTR)ProcessId;
    event->base = (ULONG64)(ULONG_PTR)ImageInfo->ImageBase;
    event->size = ImageInfo->ImageSize;
    event->index = g_Phx.EventWrite;
    event->total = 0;
    status = RtlStringCchCopyNW(event->path, PHALANX_MAX_PATH,
                                FullImageName->Buffer, chars);
    if (!NT_SUCCESS(status)) {
        event->path[PHALANX_MAX_PATH - 1] = L'\0';
    }
    g_Phx.EventWrite++;
    g_Phx.EventCount++;
    KeReleaseSpinLock(&g_Phx.EventLock, irql);
}

/* ------------------------------------------------------------------ */
/* Process notify / handle stripping                                   */
/* ------------------------------------------------------------------ */

static VOID PhxProcessNotify(PEPROCESS Process, HANDLE ProcessId,
                             PPS_CREATE_NOTIFY_INFO CreateInfo) {
    UNREFERENCED_PARAMETER(Process);
    if (CreateInfo == NULL &&
        (LONG)(ULONG_PTR)ProcessId == PhxTargetPid()) {
        InterlockedExchange(&g_Phx.TargetPid, 0);
        InterlockedExchange(&g_Phx.StripHandles, 0);
    }
}

static OB_PREOP_CALLBACK_STATUS PhxPreOperation(
    PVOID RegistrationContext, POB_PRE_OPERATION_INFORMATION Info) {
    LONG target;
    LONG agent;
    ULONG pid = 0;
    ACCESS_MASK strip = 0;

    UNREFERENCED_PARAMETER(RegistrationContext);
    if (Info == NULL || Info->KernelHandle || !PhxStripEnabled()) {
        return OB_PREOP_SUCCESS;
    }

    target = PhxTargetPid();
    agent = PhxAgentPid();
    if (target == 0) {
        return OB_PREOP_SUCCESS;
    }

    if (Info->ObjectType == *PsProcessType) {
        pid = (ULONG)(ULONG_PTR)PsGetProcessId((PEPROCESS)Info->Object);
        strip = PHX_PROCESS_STRIP;
    } else if (Info->ObjectType == *PsThreadType) {
        PEPROCESS process = IoThreadToProcess((PETHREAD)Info->Object);
        if (process != NULL) {
            pid = (ULONG)(ULONG_PTR)PsGetProcessId(process);
        }
        strip = PHX_THREAD_STRIP;
    } else {
        return OB_PREOP_SUCCESS;
    }

    if (pid != (ULONG)target || pid == (ULONG)agent) {
        return OB_PREOP_SUCCESS;
    }

    if (Info->Operation == OB_OPERATION_HANDLE_CREATE) {
        Info->Parameters->CreateHandleInformation.DesiredAccess &= ~strip;
    } else if (Info->Operation == OB_OPERATION_HANDLE_DUPLICATE) {
        Info->Parameters->DuplicateHandleInformation.DesiredAccess &= ~strip;
    }
    return OB_PREOP_SUCCESS;
}

/* ------------------------------------------------------------------ */
/* Module enumeration (PEB Ldr list)                                   */
/* ------------------------------------------------------------------ */

static NTSTATUS PhxEnumerateModules(PEPROCESS Process, ULONG Index,
                                    PhalanxModuleEntry* Out) {
    PVOID peb;
    PVOID ldr = NULL;
    LIST_ENTRY head;
    LIST_ENTRY* link;
    ULONG count = 0;
    NTSTATUS status;

    Out->index = Index;
    Out->total = 0;
    peb = PsGetProcessPeb(Process);
    if (peb == NULL) {
        return STATUS_NOT_FOUND;
    }
    status = PhxReadProcess(Process, (ULONG64)(ULONG_PTR)peb +
                            PHX_PEB_LDR_OFFSET, &ldr, sizeof(ldr), NULL);
    if (!NT_SUCCESS(status) || ldr == NULL) {
        return status;
    }
    status = PhxReadProcess(Process, (ULONG64)(ULONG_PTR)ldr +
                            PHX_LDR_INMEMORY_LIST, &head, sizeof(head), NULL);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    /* The list sentinel lives in the target address space, not on this
     * stack. Comparing against &head would never terminate on the wrap. */
    {
        const ULONG64 head_address = (ULONG64)(ULONG_PTR)ldr +
                                     PHX_LDR_INMEMORY_LIST;
        link = head.Flink;
        while ((ULONG64)(ULONG_PTR)link != head_address &&
               (ULONG64)(ULONG_PTR)link >= 0x10000 &&
               (ULONG64)(ULONG_PTR)link < 0x00007FFFFFFEFFFFull &&
               count < PHX_MAX_MODULES) {
            PHX_LDR_ENTRY entry;
            ULONG64 entry_address = (ULONG64)(ULONG_PTR)link -
                                    PHX_LDR_ENTRY_INMEMORY;
            status = PhxReadProcess(Process, entry_address, &entry,
                                    sizeof(entry), NULL);
            if (!NT_SUCCESS(status)) {
                break;
            }

            if (count == Index) {
                Out->base = (ULONG64)(ULONG_PTR)entry.DllBase;
                Out->size = entry.SizeOfImage;
                Out->index = Index;
                if (entry.FullDllName.Buffer != NULL &&
                    entry.FullDllName.Length > 0 &&
                    entry.FullDllName.Length <= 0x4000) {
                    ULONG chars = entry.FullDllName.Length / sizeof(WCHAR);
                    if (chars >= PHALANX_MAX_PATH) {
                        chars = PHALANX_MAX_PATH - 1;
                    }
                    status = PhxReadProcess(Process,
                                            (ULONG64)(ULONG_PTR)entry.FullDllName.Buffer,
                                            Out->path, chars * sizeof(WCHAR), NULL);
                    if (!NT_SUCCESS(status)) {
                        Out->path[0] = L'\0';
                    } else {
                        Out->path[chars] = L'\0';
                    }
                }
            }

            count++;
            link = entry.InMemoryOrderLinks.Flink;
        }
    }

    Out->total = count;
    return STATUS_SUCCESS;
}

/* ------------------------------------------------------------------ */
/* Kernel module enumeration                                           */
/* ------------------------------------------------------------------ */

typedef struct _PHX_RTL_PROCESS_MODULE {
    HANDLE Section;
    PVOID MappedBase;
    PVOID ImageBase;
    ULONG ImageSize;
    ULONG Flags;
    USHORT LoadOrderIndex;
    USHORT InitOrderIndex;
    USHORT LoadCount;
    USHORT OffsetToFileName;
    UCHAR FullPathName[256];
} PHX_RTL_PROCESS_MODULE;

typedef struct _PHX_RTL_PROCESS_MODULES {
    ULONG NumberOfModules;
    PHX_RTL_PROCESS_MODULE Modules[1];
} PHX_RTL_PROCESS_MODULES;

static NTSTATUS PhxEnumerateDrivers(ULONG Index, PhalanxDriverEntry* Out) {
    ULONG needed = 0;
    NTSTATUS status;
    PHX_RTL_PROCESS_MODULES* modules = NULL;
    ULONG size = 0;

    Out->index = Index;
    Out->total = 0;
    status = ZwQuerySystemInformation(PHX_SYSTEM_MODULE_INFORMATION, NULL, 0,
                                      &needed);
    if (status != STATUS_INFO_LENGTH_MISMATCH || needed == 0) {
        return status;
    }
    size = needed + 0x1000;
    modules = (PHX_RTL_PROCESS_MODULES*)ExAllocatePool2(POOL_FLAG_NON_PAGED,
                                                        size, PHX_TAG);
    if (modules == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    status = ZwQuerySystemInformation(PHX_SYSTEM_MODULE_INFORMATION, modules,
                                      size, &needed);
    if (!NT_SUCCESS(status)) {
        ExFreePoolWithTag(modules, PHX_TAG);
        return status;
    }

    Out->total = modules->NumberOfModules;
    if (Index < modules->NumberOfModules) {
        const PHX_RTL_PROCESS_MODULE* module = &modules->Modules[Index];
        Out->base = (ULONG64)(ULONG_PTR)module->ImageBase;
        Out->size = module->ImageSize;
        RtlStringCchCopyNA(Out->path, sizeof(Out->path),
                           (const char*)module->FullPathName,
                           sizeof(Out->path) - 1);
    }
    ExFreePoolWithTag(modules, PHX_TAG);
    return STATUS_SUCCESS;
}

/* ------------------------------------------------------------------ */
/* IOCTL dispatch                                                      */
/* ------------------------------------------------------------------ */

static VOID PhxResetEvents(VOID) {
    KIRQL irql;
    KeAcquireSpinLock(&g_Phx.EventLock, &irql);
    g_Phx.EventWrite = 0;
    g_Phx.EventCount = 0;
    KeReleaseSpinLock(&g_Phx.EventLock, irql);
}

static NTSTATUS PhxSetTarget(const PhalanxSetTarget* Request) {
    PEPROCESS process = NULL;
    NTSTATUS status;

    if (Request->pid == 0) {
        InterlockedExchange(&g_Phx.TargetPid, 0);
        InterlockedExchange(&g_Phx.AgentPid, 0);
        InterlockedExchange(&g_Phx.StripHandles, 0);
        return STATUS_SUCCESS;
    }
    if (Request->pid == 4) {
        return STATUS_INVALID_PARAMETER;
    }
    status = PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)Request->pid,
                                        &process);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    ObDereferenceObject(process);

    InterlockedExchange(&g_Phx.AgentPid,
                        (LONG)(ULONG_PTR)PsGetCurrentProcessId());
    InterlockedExchange(&g_Phx.StripHandles,
                        (Request->flags & PHALANX_FLAG_STRIP_HANDLES) ? 1 : 0);
    PhxResetEvents();
    InterlockedExchange(&g_Phx.TargetPid, (LONG)Request->pid);
    return STATUS_SUCCESS;
}

static NTSTATUS PhxDeviceControl(PDEVICE_OBJECT DeviceObject, PIRP Irp) {
    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(Irp);
    const ULONG code = stack->Parameters.DeviceIoControl.IoControlCode;
    const ULONG input_length = stack->Parameters.DeviceIoControl.InputBufferLength;
    const ULONG output_length = stack->Parameters.DeviceIoControl.OutputBufferLength;
    PVOID buffer = Irp->AssociatedIrp.SystemBuffer;
    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;
    ULONG information = 0;

    UNREFERENCED_PARAMETER(DeviceObject);

    switch (code) {
    case PHALANX_IOCTL_SET_TARGET: {
        PhalanxSetTarget request;
        if (buffer == NULL || input_length < sizeof(request)) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        RtlCopyMemory(&request, buffer, sizeof(request));
        request.image_name[RTL_NUMBER_OF(request.image_name) - 1] = L'\0';
        status = PhxSetTarget(&request);
        break;
    }
    case PHALANX_IOCTL_CLEAR_TARGET:
        InterlockedExchange(&g_Phx.TargetPid, 0);
        InterlockedExchange(&g_Phx.AgentPid, 0);
        InterlockedExchange(&g_Phx.StripHandles, 0);
        status = STATUS_SUCCESS;
        break;

    case PHALANX_IOCTL_QUERY_STATE: {
        PhalanxState state;
        if (buffer == NULL || output_length < sizeof(state)) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        RtlZeroMemory(&state, sizeof(state));
        state.abi_version = PHALANX_ABI_VERSION;
        state.target_pid = (ULONG)PhxTargetPid();
        state.agent_pid = (ULONG)PhxAgentPid();
        state.strip_handles = (ULONG)PhxStripEnabled();
        state.process_notify = g_Phx.ProcessNotifyRegistered ? 1 : 0;
        state.image_notify = g_Phx.LoadNotifyRegistered ? 1 : 0;
        state.ob_callback = g_Phx.ObRegistered ? 1 : 0;
        state.image_event_count = g_Phx.EventCount;
        RtlCopyMemory(buffer, &state, sizeof(state));
        information = sizeof(state);
        status = STATUS_SUCCESS;
        break;
    }

    case PHALANX_IOCTL_READ_MEMORY: {
        PhalanxReadRequest request;
        PhalanxReadResponse* response = (PhalanxReadResponse*)buffer;
        SIZE_T copied = 0;
        SIZE_T header_size = FIELD_OFFSET(PhalanxReadResponse, data);

        if (buffer == NULL || input_length < sizeof(request)) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        RtlCopyMemory(&request, buffer, sizeof(request));
        if (request.size == 0 || request.size > PHALANX_MAX_TRANSFER ||
            output_length < header_size + request.size) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        RtlZeroMemory(response, header_size);
        if ((LONG)request.pid != PhxTargetPid()) {
            response->status = (ULONG)STATUS_ACCESS_DENIED;
            information = (ULONG)header_size;
            status = STATUS_SUCCESS;
            break;
        }
        {
            PEPROCESS process = NULL;
            PVOID staging = ExAllocatePool2(POOL_FLAG_NON_PAGED, request.size,
                                            PHX_TAG);
            if (staging == NULL) {
                response->status = (ULONG)STATUS_INSUFFICIENT_RESOURCES;
                information = (ULONG)header_size;
                status = STATUS_SUCCESS;
                break;
            }
            status = PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)request.pid,
                                                &process);
            if (NT_SUCCESS(status)) {
                status = PhxReadProcess(process, request.address, staging,
                                        request.size, &copied);
                if (NT_SUCCESS(status) && copied > 0) {
                    RtlCopyMemory(response->data, staging, copied);
                }
                ObDereferenceObject(process);
            }
            ExFreePoolWithTag(staging, PHX_TAG);
        }
        response->bytes_read = (ULONG)copied;
        response->status = (ULONG)status;
        information = (ULONG)(header_size + copied);
        status = STATUS_SUCCESS;
        break;
    }

    case PHALANX_IOCTL_ENUM_MODULES: {
        PhalanxIndexRequest request;
        PhalanxModuleEntry entry;
        PEPROCESS process = NULL;

        if (buffer == NULL || input_length < sizeof(request) ||
            output_length < sizeof(entry)) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        RtlCopyMemory(&request, buffer, sizeof(request));
        RtlZeroMemory(&entry, sizeof(entry));
        if ((LONG)request.pid != PhxTargetPid()) {
            status = STATUS_ACCESS_DENIED;
            break;
        }
        status = PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)request.pid,
                                            &process);
        if (NT_SUCCESS(status)) {
            status = PhxEnumerateModules(process, request.index, &entry);
            ObDereferenceObject(process);
        }
        if (NT_SUCCESS(status)) {
            RtlCopyMemory(buffer, &entry, sizeof(entry));
            information = sizeof(entry);
        }
        break;
    }

    case PHALANX_IOCTL_ENUM_DRIVERS: {
        PhalanxIndexRequest request;
        PhalanxDriverEntry entry;
        if (buffer == NULL || input_length < sizeof(request) ||
            output_length < sizeof(entry)) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        RtlCopyMemory(&request, buffer, sizeof(request));
        RtlZeroMemory(&entry, sizeof(entry));
        status = PhxEnumerateDrivers(request.index, &entry);
        if (NT_SUCCESS(status)) {
            RtlCopyMemory(buffer, &entry, sizeof(entry));
            information = sizeof(entry);
        }
        break;
    }

    case PHALANX_IOCTL_IMAGE_EVENTS: {
        PhalanxIndexRequest request;
        PhalanxImageEvent event;
        ULONG total;
        ULONG slot;
        ULONG64 oldest;
        KIRQL irql;

        if (buffer == NULL || input_length < sizeof(request) ||
            output_length < sizeof(event)) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        RtlCopyMemory(&request, buffer, sizeof(request));
        RtlZeroMemory(&event, sizeof(event));
        if (g_Phx.Events == NULL) {
            status = STATUS_NOT_SUPPORTED;
            break;
        }

        KeAcquireSpinLock(&g_Phx.EventLock, &irql);
        total = (g_Phx.EventCount < PHX_EVENT_CAPACITY)
                    ? g_Phx.EventCount
                    : PHX_EVENT_CAPACITY;
        event.index = request.index;
        event.total = total;
        if (request.index < total) {
            oldest = (g_Phx.EventCount > PHX_EVENT_CAPACITY)
                         ? (ULONG64)g_Phx.EventCount - PHX_EVENT_CAPACITY
                         : 0;
            slot = (ULONG)((oldest + request.index) % PHX_EVENT_CAPACITY);
            RtlCopyMemory(&event, &g_Phx.Events[slot], sizeof(event));
            event.index = request.index;
            event.total = total;
        }
        KeReleaseSpinLock(&g_Phx.EventLock, irql);

        RtlCopyMemory(buffer, &event, sizeof(event));
        information = sizeof(event);
        status = STATUS_SUCCESS;
        break;
    }

    default:
        break;
    }

    Irp->IoStatus.Status = status;
    Irp->IoStatus.Information = information;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return status;
}

static NTSTATUS PhxCreateClose(PDEVICE_OBJECT DeviceObject, PIRP Irp) {
    UNREFERENCED_PARAMETER(DeviceObject);
    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

static VOID PhxUnload(PDRIVER_OBJECT DriverObject) {
    UNREFERENCED_PARAMETER(DriverObject);
    if (g_Phx.ObRegistered) {
        ObUnregisterCallbacks(g_Phx.ObRegistration);
        g_Phx.ObRegistered = FALSE;
    }
    if (g_Phx.ProcessNotifyRegistered) {
        PsSetCreateProcessNotifyRoutineEx(PhxProcessNotify, TRUE);
        g_Phx.ProcessNotifyRegistered = FALSE;
    }
    if (g_Phx.LoadNotifyRegistered) {
        PsRemoveLoadImageNotifyRoutine(PhxLoadImageNotify);
        g_Phx.LoadNotifyRegistered = FALSE;
    }
    if (g_Phx.Events != NULL) {
        ExFreePoolWithTag(g_Phx.Events, PHX_TAG);
        g_Phx.Events = NULL;
    }
    if (g_Phx.Symlink.Buffer != NULL) {
        IoDeleteSymbolicLink(&g_Phx.Symlink);
    }
    if (g_Phx.Device != NULL) {
        IoDeleteDevice(g_Phx.Device);
    }
}

NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject,
                     PUNICODE_STRING RegistryPath) {
    NTSTATUS status;

    UNREFERENCED_PARAMETER(RegistryPath);
    RtlZeroMemory(&g_Phx, sizeof(g_Phx));
    KeInitializeSpinLock(&g_Phx.EventLock);

    g_Phx.Events = (PhalanxImageEvent*)ExAllocatePool2(
        POOL_FLAG_NON_PAGED, sizeof(PhalanxImageEvent) * PHX_EVENT_CAPACITY,
        PHX_TAG);
    if (g_Phx.Events == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    RtlInitUnicodeString(&g_DeviceName, PHALANX_DEVICE_NAME);
    RtlInitUnicodeString(&g_SymlinkName, PHALANX_SYMLINK_NAME);
    RtlInitUnicodeString(&g_Sddl, L"D:P(A;;GA;;;SY)(A;;GA;;;BA)");
    RtlInitUnicodeString(&g_Altitude, PHX_ALTITUDE);

    status = IoCreateDeviceSecure(
        DriverObject, 0, &g_DeviceName, FILE_DEVICE_UNKNOWN,
        FILE_DEVICE_SECURE_OPEN, FALSE, &g_Sddl, NULL, &g_Phx.Device);
    if (!NT_SUCCESS(status)) {
        ExFreePoolWithTag(g_Phx.Events, PHX_TAG);
        g_Phx.Events = NULL;
        return status;
    }
    g_Phx.Device->Flags |= DO_BUFFERED_IO;
    g_Phx.Device->Flags &= ~DO_DEVICE_INITIALIZING;

    g_Phx.Symlink = g_SymlinkName;
    status = IoCreateSymbolicLink(&g_Phx.Symlink, &g_DeviceName);
    if (!NT_SUCCESS(status)) {
        IoDeleteDevice(g_Phx.Device);
        g_Phx.Device = NULL;
        ExFreePoolWithTag(g_Phx.Events, PHX_TAG);
        g_Phx.Events = NULL;
        return status;
    }

    DriverObject->MajorFunction[IRP_MJ_CREATE] = PhxCreateClose;
    DriverObject->MajorFunction[IRP_MJ_CLOSE] = PhxCreateClose;
    DriverObject->MajorFunction[IRP_MJ_CLEANUP] = PhxCreateClose;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = PhxDeviceControl;
    DriverObject->DriverUnload = PhxUnload;

    status = PsSetCreateProcessNotifyRoutineEx(PhxProcessNotify, FALSE);
    if (NT_SUCCESS(status)) {
        g_Phx.ProcessNotifyRegistered = TRUE;
    }

    status = PsSetLoadImageNotifyRoutine(PhxLoadImageNotify);
    if (NT_SUCCESS(status)) {
        g_Phx.LoadNotifyRegistered = TRUE;
    }

    RtlZeroMemory(g_ObOperations, sizeof(g_ObOperations));
    g_ObOperations[0].ObjectType = *PsProcessType;
    g_ObOperations[0].Operations = OB_OPERATION_HANDLE_CREATE |
                                   OB_OPERATION_HANDLE_DUPLICATE;
    g_ObOperations[0].PreOperation = PhxPreOperation;
    g_ObOperations[1].ObjectType = *PsThreadType;
    g_ObOperations[1].Operations = OB_OPERATION_HANDLE_CREATE |
                                   OB_OPERATION_HANDLE_DUPLICATE;
    g_ObOperations[1].PreOperation = PhxPreOperation;

    RtlZeroMemory(&g_ObRegistration, sizeof(g_ObRegistration));
    g_ObRegistration.Version = OB_FLT_REGISTRATION_VERSION;
    g_ObRegistration.OperationRegistrationCount = 2;
    g_ObRegistration.Altitude = g_Altitude;
    g_ObRegistration.OperationRegistration = g_ObOperations;
    status = ObRegisterCallbacks(&g_ObRegistration, &g_Phx.ObRegistration);
    if (NT_SUCCESS(status)) {
        g_Phx.ObRegistered = TRUE;
    } else {
        DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_WARNING_LEVEL,
                   "Phalanx: ObRegisterCallbacks failed 0x%08X\n", status);
    }

    // Optional callbacks may be unavailable on unsigned development builds;
    // the device and read-only inspection still function.
    return STATUS_SUCCESS;
}
