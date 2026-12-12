/* handle_scan.cpp — resolve every handle that names the protected process and
 * report owners that requested write / injection rights. This catches external
 * ESPs, memory editors, and injectors even when their image is packed. */
#include "scanner.h"

#include <iostream>

namespace phx {

namespace {

constexpr ULONG kSystemExtendedHandleInformation = 64;
constexpr LONG kStatusInfoLengthMismatch = static_cast<LONG>(0xC0000004);

struct SystemHandleEntryEx {
    PVOID Object;
    ULONG_PTR UniqueProcessId;
    HANDLE HandleValue;
    ULONG GrantedAccess;
    USHORT CreatorBackTraceIndex;
    USHORT ObjectTypeIndex;
    ULONG HandleAttributes;
    ULONG Reserved;
};

struct SystemHandleInfoEx {
    ULONG_PTR NumberOfHandles;
    ULONG_PTR Reserved;
    SystemHandleEntryEx Handles[1];
};

struct Aggregate {
    uint32_t count = 0;
    uint32_t mask = 0;
};

} // namespace

void scan_handles(ScanContext& ctx) {
    const NtApi& api = NtApi::get();
    if (api.query_system == nullptr) {
        return;
    }

    const uint32_t self = GetCurrentProcessId();
    // This handle must exist before the handle-table snapshot so its type
    // index can be resolved from the snapshot itself.
    Handle self_probe(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, self));

    size_t capacity = 1u << 20;
    std::vector<uint8_t> buffer;
    LONG status = kStatusInfoLengthMismatch;
    ULONG needed = 0;

    for (int attempt = 0; attempt < 6; ++attempt) {
        buffer.assign(capacity, 0);
        status = api.query_system(kSystemExtendedHandleInformation,
                                  buffer.data(),
                                  static_cast<ULONG>(buffer.size()),
                                  &needed);
        if (status == 0) {
            break;
        }
        if (status != kStatusInfoLengthMismatch) {
            return;
        }
        const size_t growth = std::max<size_t>(capacity, needed + (1u << 16));
        capacity = std::min<size_t>(growth * 2, 256ull << 20);
        if (capacity > (256ull << 20)) {
            return;
        }
    }
    if (status != 0 || buffer.size() < sizeof(SystemHandleInfoEx)) {
        return;
    }

    const auto* info = reinterpret_cast<const SystemHandleInfoEx*>(buffer.data());
    const size_t available = (buffer.size() - offsetof(SystemHandleInfoEx, Handles)) /
                             sizeof(SystemHandleEntryEx);
    const size_t count = std::min<size_t>(
        static_cast<size_t>(info->NumberOfHandles), available);

    constexpr uint32_t kDangerous =
        PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_CREATE_THREAD |
        PROCESS_SUSPEND_RESUME | PROCESS_DUP_HANDLE | PROCESS_SET_INFORMATION;

    // The orchestration chain (console host, shell, launcher) legitimately
    // owns a full-access handle to the child it started. Do not report it.
    const std::unordered_set<uint32_t> trusted = process_ancestors(self);

    // Resolve the process object type index from a handle whose value and
    // object type we control. Without this filter the scanner duplicates
    // every file/event/section handle on the system, which is both slow and
    // pointless for finding access to the protected process.
    USHORT process_type = 0;
    const auto type_index_of = [&](HANDLE handle, uint32_t owner) -> USHORT {
        if (handle == nullptr || handle == INVALID_HANDLE_VALUE) {
            return 0;
        }
        for (size_t i = 0; i < count; ++i) {
            if (info->Handles[i].UniqueProcessId == owner &&
                info->Handles[i].HandleValue == handle) {
                return info->Handles[i].ObjectTypeIndex;
            }
        }
        return 0;
    };
    // The target handle is known to reference a process object.
    process_type = type_index_of(ctx.target_handle, self);
    if (process_type == 0) {
        process_type = type_index_of(self_probe.get(), self);
    }

    std::unordered_map<uint32_t, Handle> owners;
    std::unordered_map<uint32_t, std::wstring> owner_names;
    std::map<uint32_t, Aggregate> aggregates;
    std::unordered_map<const void*, bool> object_is_target;
    object_is_target.reserve(4096);
    size_t candidates = 0;
    size_t duplicates = 0;
    size_t target_objects = 0;
    size_t open_failures = 0;

    for (size_t i = 0; i < count; ++i) {
        const SystemHandleEntryEx& entry = info->Handles[i];
        const uint32_t owner_pid = static_cast<uint32_t>(entry.UniqueProcessId);
        if (owner_pid == 0 || owner_pid == 4 || owner_pid == self ||
            owner_pid == ctx.target_pid || trusted.count(owner_pid) != 0) {
            continue;
        }
        if ((entry.GrantedAccess & kDangerous) == 0) {
            continue;
        }
        if (process_type != 0 && entry.ObjectTypeIndex != process_type) {
            continue;
        }
        ++candidates;

        auto owner = owners.find(owner_pid);
        if (owner == owners.end()) {
            Handle process(OpenProcess(PROCESS_DUP_HANDLE | PROCESS_QUERY_LIMITED_INFORMATION,
                                       FALSE, owner_pid));
            owner = owners.emplace(owner_pid, std::move(process)).first;
        }
        if (!owner->second) {
            ++open_failures;
            continue;
        }

        // Handles share objects. Check each distinct process object once and
        // reuse the answer for every handle that names it. The object pointer
        // is redacted (null) unless the caller holds SeDebugPrivilege, so the
        // cache is only usable when it is present.
        bool is_target = false;
        if (entry.Object != nullptr) {
            auto known = object_is_target.find(entry.Object);
            if (known == object_is_target.end()) {
                HANDLE duplicate = nullptr;
                ++duplicates;
                if (DuplicateHandle(owner->second.get(), entry.HandleValue,
                                    GetCurrentProcess(), &duplicate, 0, FALSE,
                                    DUPLICATE_SAME_ACCESS)) {
                    is_target = GetProcessId(duplicate) == ctx.target_pid;
                    CloseHandle(duplicate);
                }
                known = object_is_target.emplace(entry.Object, is_target).first;
                if (is_target) {
                    ++target_objects;
                }
            }
            is_target = known->second;
        } else {
            HANDLE duplicate = nullptr;
            ++duplicates;
            if (DuplicateHandle(owner->second.get(), entry.HandleValue,
                                GetCurrentProcess(), &duplicate, 0, FALSE,
                                DUPLICATE_SAME_ACCESS)) {
                is_target = GetProcessId(duplicate) == ctx.target_pid;
                CloseHandle(duplicate);
            }
            if (is_target) {
                ++target_objects;
            }
        }
        if (!is_target) {
            continue;
        }

        // Resolve the owner name only for handles that actually point at the
        // protected process. This runs once per candidate owner, not once
        // per handle, and keeps the scan in the low milliseconds.
        auto name = owner_names.find(owner_pid);
        if (name == owner_names.end()) {
            name = owner_names.emplace(owner_pid, lower_wide(query_process_name(owner_pid))).first;
        }
        // Console hosts keep a process handle for console bookkeeping. They
        // are not part of the agent's own parent chain when the terminal
        // multiplexes several shells.
        if (name->second == L"openconsole.exe" || name->second == L"conhost.exe" ||
            name->second == L"windowsterminal.exe") {
            continue;
        }

        Aggregate& aggregate = aggregates[owner_pid];
        aggregate.count += 1;
        aggregate.mask |= entry.GrantedAccess;
    }

    if (ctx.opt.verbose) {
        std::cout << "phalanx: handles type=" << process_type
                  << " candidates=" << candidates
                  << " open_failures=" << open_failures
                  << " duplicated=" << duplicates
                  << " target_objects=" << target_objects
                  << " owners=" << aggregates.size() << "\n";
    }

    for (const auto& [owner_pid, aggregate] : aggregates) {
        const std::wstring name = query_process_name(owner_pid);
        const std::wstring path = query_process_path(owner_pid);
        const bool allowed = ctx.rules.allowed(RuleKind::AllowProcess,
                                               to_utf8(name));
        const bool injection = (aggregate.mask &
            (PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_CREATE_THREAD)) != 0;

        Finding finding;
        finding.rule_id = injection ? "handle.injection" : "handle.access";
        finding.category = "handle";
        finding.severity = injection ? (allowed ? 2 : 5) : (allowed ? 1 : 4);
        finding.confidence = injection ? (allowed ? 55 : 95) : (allowed ? 40 : 85);
        finding.subject = to_utf8(name) + " (pid " + std::to_string(owner_pid) + ")";
        finding.detail = injection
            ? "Process holds a writable/injectable handle to the protected process"
            : "Process holds a control handle to the protected process";
        finding.evidence["owner_pid"] = std::to_string(owner_pid);
        finding.evidence["owner"] = to_utf8(name);
        finding.evidence["owner_path"] = to_utf8(path);
        finding.evidence["access"] = access_mask_string(aggregate.mask);
        finding.evidence["handle_count"] = std::to_string(aggregate.count);
        finding.evidence["allowlisted_overlay"] = allowed ? "true" : "false";
        ctx.findings.push_back(std::move(finding));
    }
}

} // namespace phx
