/* phalanx_protocol.h — shared ABI between phalanx_agent.exe and phalanx.sys.
 * Windows 11 x64, MSVC / WDK. All structures are packed to 8 bytes and use
 * fixed-width fields so the same layout is valid in user and kernel mode. */
#pragma once
#ifndef PHALANX_PROTOCOL_H
#define PHALANX_PROTOCOL_H

#ifdef _KERNEL_MODE
#include <ntddk.h>
#else
#include <windows.h>
#include <winioctl.h>
#endif
#include <stddef.h>
#include <stdint.h>

#define PHALANX_DEVICE_NAME   L"\\Device\\Phalanx"
#define PHALANX_SYMLINK_NAME  L"\\??\\Phalanx"
#define PHALANX_WIN32_NAME    L"\\\\.\\Phalanx"

#define PHALANX_DEVICE_TYPE   0x8A31
#define PHALANX_IOCTL(index)  CTL_CODE(PHALANX_DEVICE_TYPE, (index), METHOD_BUFFERED, \
                                       FILE_READ_DATA | FILE_WRITE_DATA)

/* Control surface. The driver only ever exposes read-only inspection of the
 * single protected PID, plus handle-stripping. There is no write primitive. */
#define PHALANX_IOCTL_SET_TARGET       PHALANX_IOCTL(0x900)
#define PHALANX_IOCTL_CLEAR_TARGET     PHALANX_IOCTL(0x901)
#define PHALANX_IOCTL_READ_MEMORY      PHALANX_IOCTL(0x902)
#define PHALANX_IOCTL_ENUM_MODULES     PHALANX_IOCTL(0x903)
#define PHALANX_IOCTL_ENUM_DRIVERS     PHALANX_IOCTL(0x904)
#define PHALANX_IOCTL_IMAGE_EVENTS     PHALANX_IOCTL(0x905)
#define PHALANX_IOCTL_QUERY_STATE      PHALANX_IOCTL(0x906)

#define PHALANX_ABI_VERSION      1u
#define PHALANX_MAX_TRANSFER     65536u
#define PHALANX_MAX_PATH         520u
#define PHALANX_MAX_IMAGE_EVENTS 256u

#pragma pack(push, 8)

typedef struct PhalanxSetTarget {
    uint32_t pid;              /* protected process id */
    uint32_t flags;            /* PHALANX_FLAG_* */
    wchar_t  image_name[260];  /* informational, not trusted for matching */
} PhalanxSetTarget;

#define PHALANX_FLAG_STRIP_HANDLES 0x00000001u

typedef struct PhalanxIndexRequest {
    uint32_t pid;
    uint32_t index;
} PhalanxIndexRequest;

typedef struct PhalanxModuleEntry {
    uint64_t base;
    uint64_t size;
    uint32_t index;
    uint32_t total;
    wchar_t  path[PHALANX_MAX_PATH];
} PhalanxModuleEntry;

typedef struct PhalanxReadRequest {
    uint32_t pid;
    uint32_t size;             /* 1 .. PHALANX_MAX_TRANSFER */
    uint64_t address;
} PhalanxReadRequest;

/* Flexible output header: DeviceIoControl output buffer must be at least
 * sizeof(PhalanxReadResponse) + requested size. */
typedef struct PhalanxReadResponse {
    uint32_t bytes_read;
    uint32_t status;
    uint8_t  data[1];
} PhalanxReadResponse;

typedef struct PhalanxDriverEntry {
    uint64_t base;
    uint64_t size;
    uint32_t index;
    uint32_t total;
    char     path[260];        /* ANSI, as reported by AuxKlib */
} PhalanxDriverEntry;

typedef struct PhalanxImageEvent {
    uint32_t pid;
    uint32_t size;
    uint64_t base;
    uint32_t index;
    uint32_t total;
    wchar_t  path[PHALANX_MAX_PATH];
} PhalanxImageEvent;

typedef struct PhalanxState {
    uint32_t abi_version;
    uint32_t target_pid;
    uint32_t agent_pid;
    uint32_t strip_handles;
    uint32_t process_notify;
    uint32_t image_notify;
    uint32_t ob_callback;
    uint32_t image_event_count;
} PhalanxState;

#pragma pack(pop)

#endif /* PHALANX_PROTOCOL_H */
