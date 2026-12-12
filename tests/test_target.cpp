/* test_target.cpp — benign process used to exercise the Phalanx agent.
 * --simulate-cheat allocates an RWX page and parks a thread in it, which
 * should trip memory.rwx and thread.unbacked_start. It contains no payload:
 * the thread is an infinite two-byte jump. */
#include <windows.h>

#include <cstdio>
#include <cstring>
#include <cwchar>

int wmain(int argc, wchar_t** argv) {
    bool simulate = false;
    for (int i = 1; i < argc; ++i) {
        if (std::wcscmp(argv[i], L"--simulate-cheat") == 0) {
            simulate = true;
        }
    }

    std::printf("phalanx_test_target pid=%lu simulate=%d\n",
                GetCurrentProcessId(), simulate ? 1 : 0);
    std::fflush(stdout);

    if (simulate) {
        void* page = VirtualAlloc(nullptr, 0x2000, MEM_COMMIT | MEM_RESERVE,
                                  PAGE_EXECUTE_READWRITE);
        if (page != nullptr) {
            const unsigned char loop[] = {0xEB, 0xFE}; // jmp $
            std::memcpy(page, loop, sizeof(loop));
            FlushInstructionCache(GetCurrentProcess(), page, sizeof(loop));
            CreateThread(nullptr, 0,
                         reinterpret_cast<LPTHREAD_START_ROUTINE>(page),
                         nullptr, 0, nullptr);
        }
    }

    for (;;) {
        Sleep(1000);
    }
}
