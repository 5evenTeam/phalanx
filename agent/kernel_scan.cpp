/* kernel_scan.cpp — loaded kernel driver inventory and signature checks.
 * This is the BYOVD / malicious-driver layer. It complements the optional
 * kernel component; it also works from user mode via the service manager. */
#include "scanner.h"

namespace phx {

namespace {

std::wstring service_binary_path(const std::wstring& command_line) {
    std::wstring value = command_line;
    while (!value.empty() && (value.front() == L' ' || value.front() == L'\t')) {
        value.erase(value.begin());
    }
    if (!value.empty() && value.front() == L'"') {
        const size_t end = value.find(L'"', 1);
        if (end != std::wstring::npos) {
            value = value.substr(1, end - 1);
        }
    } else {
        const size_t sys = lower_wide(value).find(L".sys");
        if (sys != std::wstring::npos) {
            value = value.substr(0, sys + 4);
        }
    }
    return nt_to_dos_path(value);
}

void push_driver_finding(std::vector<Finding>& out, const std::wstring& name,
                         const std::wstring& path, const std::string& rule_id,
                         const std::string& detail, int severity, int confidence) {
    Finding finding;
    finding.rule_id = rule_id;
    finding.category = "kernel";
    finding.severity = severity;
    finding.confidence = confidence;
    finding.subject = to_utf8(name);
    finding.detail = detail;
    finding.evidence["driver"] = to_utf8(name);
    finding.evidence["path"] = to_utf8(path);
    out.push_back(std::move(finding));
}

void inspect_driver(const Rules& rules, SignatureCache& signatures,
                    const std::wstring& name, const std::wstring& path,
                    std::vector<Finding>& out) {
    if (name.empty()) {
        return;
    }
    const std::string file_name = lower_ascii(to_utf8(file_name_of(name)));
    if (const std::optional<Rule> rule = rules.match(RuleKind::Driver, file_name)) {
        push_driver_finding(out, name, path, "driver.byovd", rule->description,
                            rule->severity, rule->confidence);
    }

    if (!path.empty() && GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES) {
        const SigResult& signature = signatures.get(path);
        if (!signature.signed_ok) {
            push_driver_finding(out, name, path, "driver.unsigned",
                                "Running kernel driver is not signed by a trusted chain",
                                4, 85);
        }
    }
}

} // namespace

void scan_kernel(const Options& opt, const Rules& rules,
                 SignatureCache& signatures, DriverClient* driver,
                 std::vector<Finding>& out) {
    if (!opt.scan_kernel) {
        return;
    }

    if (driver != nullptr && driver->connected()) {
        PhalanxState state{};
        uint32_t total = 0;
        for (uint32_t index = 0; index < 4096; ++index) {
            PhalanxDriverEntry entry{};
            if (!driver->driver_entry(index, entry)) {
                break;
            }
            total = entry.total;
            if (entry.index < total && entry.path[0] != '\0') {
                const std::wstring path = nt_to_dos_path(to_wide(entry.path));
                const std::wstring name = file_name_of(path);
                inspect_driver(rules, signatures, name, path, out);
            }
            if (index + 1 >= total) {
                break;
            }
        }

        if (driver->state(state) && state.image_event_count > 0) {
            const uint32_t count = std::min<uint32_t>(state.image_event_count,
                                                      PHALANX_MAX_IMAGE_EVENTS);
            for (uint32_t index = 0; index < count; ++index) {
                PhalanxImageEvent event{};
                if (!driver->image_event(index, event)) {
                    break;
                }
                if (event.pid != 0 && event.pid != state.target_pid) {
                    continue;
                }
                const std::wstring path(event.path);
                if (path.empty()) {
                    continue;
                }
                const std::wstring name = file_name_of(path);
                const std::string lower_name = lower_ascii(to_utf8(name));
                if (const std::optional<Rule> rule =
                        rules.match(RuleKind::Module, lower_name)) {
                    Finding finding;
                    finding.rule_id = "kernel.image_event_signature";
                    finding.category = "kernel";
                    finding.severity = rule->severity;
                    finding.confidence = rule->confidence;
                    finding.subject = to_utf8(name);
                    finding.detail = rule->description;
                    finding.evidence["pid"] = std::to_string(event.pid);
                    finding.evidence["path"] = to_utf8(path);
                    finding.evidence["base"] = hex_u64(event.base);
                    out.push_back(std::move(finding));
                } else if ((event.pid == 0 || event.pid == state.target_pid) &&
                           is_suspicious_module_path(path)) {
                    Finding finding;
                    finding.rule_id = "kernel.image_event_temp";
                    finding.category = "kernel";
                    finding.severity = 4;
                    finding.confidence = 80;
                    finding.subject = to_utf8(name);
                    finding.detail = "Image loaded from a user-writable path";
                    finding.evidence["pid"] = std::to_string(event.pid);
                    finding.evidence["path"] = to_utf8(path);
                    finding.evidence["base"] = hex_u64(event.base);
                    out.push_back(std::move(finding));
                }
            }
        }
        return;
    }

    // User-mode fallback: running kernel services.
    SC_HANDLE manager = OpenSCManagerW(nullptr, nullptr,
                                       SC_MANAGER_ENUMERATE_SERVICE);
    if (manager == nullptr) {
        return;
    }
    const auto close_manager = [&]() { CloseServiceHandle(manager); };

    DWORD bytes_needed = 0;
    DWORD service_count = 0;
    DWORD resume = 0;
    EnumServicesStatusExW(manager, SC_ENUM_PROCESS_INFO, SERVICE_DRIVER,
                          SERVICE_STATE_ALL, nullptr, 0, &bytes_needed,
                          &service_count, &resume, nullptr);
    if (GetLastError() != ERROR_MORE_DATA || bytes_needed == 0) {
        close_manager();
        return;
    }
    std::vector<uint8_t> buffer(bytes_needed, 0);
    service_count = 0;
    resume = 0;
    if (!EnumServicesStatusExW(manager, SC_ENUM_PROCESS_INFO, SERVICE_DRIVER,
                               SERVICE_STATE_ALL, buffer.data(), bytes_needed,
                               &bytes_needed, &service_count, &resume, nullptr)) {
        close_manager();
        return;
    }

    const auto* services = reinterpret_cast<const ENUM_SERVICE_STATUS_PROCESSW*>(
        buffer.data());
    for (DWORD i = 0; i < service_count; ++i) {
        if (services[i].ServiceStatusProcess.dwCurrentState != SERVICE_RUNNING) {
            continue;
        }
        const std::wstring service_name = services[i].lpServiceName != nullptr
            ? services[i].lpServiceName
            : L"";
        Handle service(OpenServiceW(manager, service_name.c_str(), SERVICE_QUERY_CONFIG));
        if (!service) {
            continue;
        }
        const SC_HANDLE service_handle = reinterpret_cast<SC_HANDLE>(service.get());
        DWORD config_size = 0;
        QueryServiceConfigW(service_handle, nullptr, 0, &config_size);
        if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || config_size == 0) {
            continue;
        }
        std::vector<uint8_t> config_buffer(config_size, 0);
        auto* config = reinterpret_cast<QUERY_SERVICE_CONFIGW*>(config_buffer.data());
        if (!QueryServiceConfigW(service_handle, config, config_size, &config_size)) {
            continue;
        }
        const std::wstring path = service_binary_path(config->lpBinaryPathName != nullptr
            ? config->lpBinaryPathName
            : L"");
        const std::wstring name = path.empty()
            ? service_name
            : file_name_of(path);
        inspect_driver(rules, signatures, name, path, out);
    }
    close_manager();
}

} // namespace phx
