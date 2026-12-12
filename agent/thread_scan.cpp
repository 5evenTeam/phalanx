/* thread_scan.cpp — thread start-address provenance and debug-register
 * inspection. Hardware breakpoints are a common wallhack/aimbot primitive
 * because they need no code patch. */
#include "scanner.h"

namespace phx {

namespace {

const ModuleInfo* module_for(const std::vector<ModuleInfo>& modules,
                             uint64_t address) {
    for (const ModuleInfo& module : modules) {
        if (module.size != 0 && address >= module.base &&
            address < module.base + module.size) {
            return &module;
        }
    }
    return nullptr;
}

bool jit_process(const std::vector<ModuleInfo>& modules) {
    for (const ModuleInfo& module : modules) {
        const std::wstring name = lower_wide(module.name);
        if (name.find(L"coreclr") != std::wstring::npos ||
            name.find(L"mono") != std::wstring::npos ||
            name.find(L"unityplayer") != std::wstring::npos ||
            name.find(L"node.dll") != std::wstring::npos) {
            return true;
        }
    }
    return false;
}

} // namespace

void scan_threads(ScanContext& ctx, const std::vector<ModuleInfo>& modules) {
    const NtApi& api = NtApi::get();
    if (api.query_thread == nullptr) {
        return;
    }

    Handle snapshot(CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0));
    if (!snapshot) {
        return;
    }
    const bool jit = jit_process(modules);
    THREADENTRY32 entry{};
    entry.dwSize = sizeof(entry);
    int visited = 0;
    int reported = 0;

    if (!Thread32First(snapshot.get(), &entry)) {
        return;
    }
    do {
        if (entry.th32OwnerProcessID != ctx.target_pid) {
            continue;
        }
        if (++visited > 8192 || reported >= 24) {
            break;
        }

        Handle thread(OpenThread(THREAD_QUERY_INFORMATION | THREAD_GET_CONTEXT |
                                 THREAD_QUERY_LIMITED_INFORMATION,
                                 FALSE, entry.th32ThreadID));
        if (!thread) {
            continue;
        }

        ULONG returned = 0;
        uint64_t start = 0;
        const LONG status = api.query_thread(thread.get(), 9, &start,
                                             sizeof(start), &returned);
        if (nt_ok(status) && start != 0) {
            if (module_for(modules, start) == nullptr) {
                Finding finding;
                finding.rule_id = "thread.unbacked_start";
                finding.category = "thread";
                finding.severity = jit ? 2 : 4;
                finding.confidence = jit ? 45 : 80;
                finding.subject = "thread " + std::to_string(entry.th32ThreadID);
                finding.detail = jit
                    ? "Thread starts outside a module in a JIT runtime"
                    : "Thread start address is outside every known module";
                finding.evidence["tid"] = std::to_string(entry.th32ThreadID);
                finding.evidence["start"] = hex_u64(start);
                finding.evidence["jit_runtime"] = jit ? "true" : "false";
                ctx.findings.push_back(std::move(finding));
                ++reported;
            }
        }

        CONTEXT context{};
        context.ContextFlags = CONTEXT_DEBUG_REGISTERS;
        if (GetThreadContext(thread.get(), &context)) {
            const bool dr_in_use = context.Dr0 != 0 || context.Dr1 != 0 ||
                                   context.Dr2 != 0 || context.Dr3 != 0 ||
                                   (context.Dr7 & 0xFF) != 0;
            if (dr_in_use) {
                Finding finding;
                finding.rule_id = "thread.hardware_breakpoint";
                finding.category = "thread";
                finding.severity = 5;
                finding.confidence = 90;
                finding.subject = "thread " + std::to_string(entry.th32ThreadID);
                finding.detail = "Thread has hardware breakpoints armed";
                finding.evidence["tid"] = std::to_string(entry.th32ThreadID);
                finding.evidence["dr0"] = hex_u64(context.Dr0);
                finding.evidence["dr1"] = hex_u64(context.Dr1);
                finding.evidence["dr2"] = hex_u64(context.Dr2);
                finding.evidence["dr3"] = hex_u64(context.Dr3);
                finding.evidence["dr7"] = hex_u64(context.Dr7);
                ctx.findings.push_back(std::move(finding));
                ++reported;
            }
        }
    } while (Thread32Next(snapshot.get(), &entry));
}

} // namespace phx
