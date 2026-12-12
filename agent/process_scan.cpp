/* process_scan.cpp — process inventory, signature matching, and the
 * debugger/instrumentation checks run against the protected process. */
#include "scanner.h"

namespace phx {

namespace {

std::string process_subject(const std::wstring& name, uint32_t pid) {
    return to_utf8(name) + " (pid " + std::to_string(pid) + ")";
}

bool has_cheat_token(const std::wstring& path) {
    const std::wstring lower = lower_wide(path);
    static const wchar_t* const tokens[] = {
        L"cheat", L"inject", L"hack", L"trainer", L"aimbot", L"esp",
        L"wallhack", L"macro", L"bot", L"loader",
    };
    for (const wchar_t* token : tokens) {
        if (lower.find(token) != std::wstring::npos) {
            return true;
        }
    }
    return false;
}

void push_process_finding(std::vector<Finding>& out, const Rule& rule,
                          const std::wstring& name, uint32_t pid,
                          const std::wstring& path, const SigResult& signature) {
    Finding finding;
    finding.rule_id = "process.signature";
    finding.category = "process";
    finding.host_scope = true;
    finding.severity = rule.severity;
    finding.confidence = rule.confidence;
    finding.subject = process_subject(name, pid);
    finding.detail = rule.description;
    finding.evidence["pid"] = std::to_string(pid);
    finding.evidence["image"] = to_utf8(name);
    finding.evidence["path"] = to_utf8(path);
    if (signature.checked) {
        finding.evidence["signed"] = signature.signed_ok ? "true" : "false";
        finding.evidence["signer"] = to_utf8(signature.signer);
    }
    out.push_back(std::move(finding));
}

} // namespace

size_t scan_processes(const Options& opt, const Rules& rules,
                      SignatureCache& signatures, std::vector<Finding>& out) {
    const uint32_t self = GetCurrentProcessId();
    const bool check_hashes = rules.has_hashes();
    size_t visited = 0;

    for (const ProcessEntry& entry : list_processes()) {
        // The protected process is covered by the targeted scanners; do not
        // duplicate its own path/hash findings as host-wide observations.
        if (entry.pid == self || entry.pid == 0 || entry.pid == 4 ||
            entry.pid == opt.target_pid) {
            continue;
        }
        ++visited;

        const std::string name = lower_ascii(to_utf8(entry.name));
        const std::wstring path = query_process_path(entry.pid);
        const bool allowed = rules.allowed(RuleKind::AllowProcess, name);

        if (const std::optional<Rule> rule = rules.match(RuleKind::Process, name)) {
            const SigResult& signature = path.empty()
                ? SigResult{}
                : signatures.get(path);
            push_process_finding(out, *rule,
                                 entry.name.empty() ? to_wide(name) : entry.name,
                                 entry.pid, path, signature);
            continue;
        }

        if (path.empty()) {
            continue;
        }

        // Host-wide path scanning is deliberately conservative. Authenticode
        // verification of every portable app is both slow and noisy; the
        // default checks only names that look like cheat tooling. --deep
        // enables the full path-rule and unsigned-executable sweep.
        const bool suspicious_path = is_suspicious_module_path(path);
        const bool worth_checking = opt.deep || has_cheat_token(path);
        if (suspicious_path && !allowed && worth_checking) {
            const SigResult& signature = signatures.get(path);
            if (!signature.signed_ok) {
                Finding finding;
                finding.rule_id = "process.unsigned_temp";
                finding.category = "process";
                finding.host_scope = true;
                finding.severity = 3;
                finding.confidence = 80;
                finding.subject = process_subject(entry.name, entry.pid);
                finding.detail = "Unsigned executable running from a user-writable path";
                finding.evidence["pid"] = std::to_string(entry.pid);
                finding.evidence["path"] = to_utf8(path);
                finding.evidence["signed"] = "false";
                out.push_back(std::move(finding));
            }
        }

        if (opt.deep) {
            if (const std::optional<Rule> path_rule = rules.match(
                    RuleKind::Path, to_utf8(path))) {
                if (!allowed) {
                    Finding finding;
                    finding.rule_id = "process.path_rule";
                    finding.category = "process";
                    finding.host_scope = true;
                    finding.severity = path_rule->severity;
                    finding.confidence = path_rule->confidence;
                    finding.subject = process_subject(entry.name, entry.pid);
                    finding.detail = path_rule->description;
                    finding.evidence["pid"] = std::to_string(entry.pid);
                    finding.evidence["path"] = to_utf8(path);
                    out.push_back(std::move(finding));
                }
            }
        }

        if (check_hashes && !is_windows_path(path)) {
            const std::string hash = signatures.file_hash(path);
            if (!hash.empty()) {
                if (const std::optional<Rule> hash_rule =
                        rules.match(RuleKind::Hash, hash)) {
                    Finding finding;
                    finding.rule_id = "process.hash";
                    finding.category = "process";
                finding.host_scope = true;
                    finding.severity = hash_rule->severity;
                    finding.confidence = hash_rule->confidence;
                    finding.subject = process_subject(entry.name, entry.pid);
                    finding.detail = hash_rule->description;
                    finding.evidence["pid"] = std::to_string(entry.pid);
                    finding.evidence["path"] = to_utf8(path);
                    finding.evidence["sha256"] = hash;
                    out.push_back(std::move(finding));
                }
            }
        }
    }
    return visited;
}

void scan_debugger(ScanContext& ctx, const std::vector<ModuleInfo>& modules) {
    if (ctx.target_handle == nullptr ||
        ctx.target_handle == INVALID_HANDLE_VALUE) {
        return;
    }
    const NtApi& api = NtApi::get();
    auto add = [&](std::string id, std::string detail, int severity, int confidence) {
        Finding finding;
        finding.rule_id = std::move(id);
        finding.category = "debug";
        finding.severity = severity;
        finding.confidence = confidence;
        finding.subject = "protected process";
        finding.detail = std::move(detail);
        finding.evidence["pid"] = std::to_string(ctx.target_pid);
        ctx.findings.push_back(std::move(finding));
    };

    if (api.query_process != nullptr) {
        ULONG returned = 0;
        ULONG_PTR debug_port = 0;
        LONG status = api.query_process(ctx.target_handle, 7, &debug_port,
                                        sizeof(debug_port), &returned);
        if (nt_ok(status) && debug_port != 0) {
            add("debug.port", "Process has an active debug port", 5, 95);
        }

        ULONG debug_flags = 0;
        status = api.query_process(ctx.target_handle, 31, &debug_flags,
                                   sizeof(debug_flags), &returned);
        if (nt_ok(status) && debug_flags == 0) {
            add("debug.flags", "ProcessDebugFlags reports a debugged process", 4, 80);
        }

        HANDLE debug_object = nullptr;
        status = api.query_process(ctx.target_handle, 30, &debug_object,
                                   sizeof(debug_object), &returned);
        if (nt_ok(status) && debug_object != nullptr) {
            add("debug.object", "Process has an open debug object handle", 5, 95);
        }
    }

    BOOL remote = FALSE;
    if (CheckRemoteDebuggerPresent(ctx.target_handle, &remote) && remote) {
        add("debug.remote", "CheckRemoteDebuggerPresent returned TRUE", 5, 95);
    }

    // PEB.BeingDebugged, x64 offset 0x02.
    if (const std::optional<uint64_t> peb =
            query_peb_address(ctx.target_handle)) {
        uint8_t being_debugged = 0;
        if (ctx.mem.read_exact(*peb + 2, &being_debugged, sizeof(being_debugged)) &&
            being_debugged != 0) {
            add("debug.peb", "PEB.BeingDebugged is set", 5, 90);
        }
    }

    // A debugger attaches by writing int3 over DbgUiRemoteBreakin.
    for (const ModuleInfo& module : modules) {
        if (lower_wide(module.name) != L"ntdll.dll") {
            continue;
        }
        MappedFile file;
        PeView pe;
        if (!file.open(module.path) || !pe.parse(file.data(), file.size())) {
            break;
        }
        const uint32_t rva = pe.export_rva("DbgUiRemoteBreakin");
        if (rva == 0) {
            break;
        }
        uint8_t opcode = 0;
        if (ctx.mem.read_exact(module.base + rva, &opcode, sizeof(opcode)) &&
            opcode == 0xCC) {
            add("debug.breakin", "DbgUiRemoteBreakin is patched with int3", 5, 95);
        }
        break;
    }
}

} // namespace phx
