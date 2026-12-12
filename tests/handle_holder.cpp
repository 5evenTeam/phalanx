/* handle_holder.cpp — opens a process with write/inject rights and holds the
 * handle. Used by the smoke test to prove the handle scanner resolves the
 * owner and access mask. It performs no writes. */
#include <windows.h>

#include <cstdio>
#include <cstdlib>
#include <cwchar>

int wmain(int argc, wchar_t** argv) {
    if (argc < 2) {
        std::printf("usage: phalanx_test_handle <pid> [seconds]\n");
        return 2;
    }
    const DWORD pid = static_cast<DWORD>(std::wcstoul(argv[1], nullptr, 10));
    const DWORD seconds = argc >= 3
        ? static_cast<DWORD>(std::wcstoul(argv[2], nullptr, 10))
        : 30;

    HANDLE process = OpenProcess(PROCESS_VM_WRITE | PROCESS_VM_OPERATION |
                                 PROCESS_QUERY_LIMITED_INFORMATION,
                                 FALSE, pid);
    if (process == nullptr) {
        std::printf("OpenProcess failed: %lu\n", GetLastError());
        return 1;
    }
    std::printf("phalanx_test_handle pid=%lu target=%lu\n",
                GetCurrentProcessId(), pid);
    std::fflush(stdout);
    Sleep(seconds * 1000);
    CloseHandle(process);
    return 0;
}
