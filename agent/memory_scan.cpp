/* memory_scan.cpp — module inventory, executable-section integrity, hook
 * detection, and unbacked executable memory discovery.
 *
 * All reads go through TargetMemory (driver first, ReadProcessMemory second).
 * The scanner never writes to the protected process. */
#include "scanner.h"

#include <optional>

namespace phx {

namespace {

bool target_pe(TargetMemory& mem, uint64_t base, std::vector<uint8_t>& storage,
               PeView& pe) {
    storage.assign(0x1000, 0);
    size_t got = 0;
    if (!mem.read(base, storage.data(), storage.size(), got) || got < 0x40) {
        return false;
    }
    if (pe.parse(storage.data(), got)) {
        return true;
    }
    storage.assign(0x10000, 0);
    if (!mem.read(base, storage.data(), storage.size(), got) || got < 0x40) {
        return false;
    }
    return pe.parse(storage.data(), got);
}

bool hash_with(Sha256& sha, const void* data, size_t size,
               std::array<uint8_t, 32>& out) {
    if (!sha.reset() || !sha.update(data, size)) {
        return false;
    }
    out = sha.finish();
    return true;
}

const ModuleInfo* find_module(const std::vector<ModuleInfo>& modules,
                              uint64_t address) {
    for (const ModuleInfo& module : modules) {
        if (module.size != 0 && address >= module.base &&
            address < module.base + module.size) {
            return &module;
        }
    }
    return nullptr;
}

bool module_contains(const std::vector<ModuleInfo>& modules, uint64_t address) {
    return find_module(modules, address) != nullptr;
}

bool module_has_path(const std::vector<ModuleInfo>& modules,
                     const std::wstring& path) {
    if (path.empty()) {
        return false;
    }
    const std::wstring wanted = lower_wide(path);
    for (const ModuleInfo& module : modules) {
        if (lower_wide(module.path) == wanted) {
            return true;
        }
    }
    return false;
}

bool path_inside(const std::wstring& path, const std::wstring& directory) {
    if (path.empty() || directory.empty()) {
        return false;
    }
    const std::wstring candidate = lower_wide(path);
    std::wstring root = lower_wide(directory);
    if (!root.empty() && root.back() != L'\\') {
        root.push_back(L'\\');
    }
    return candidate.size() > root.size() &&
           candidate.compare(0, root.size(), root) == 0;
}

bool image_base_header(TargetMemory& mem, uint64_t base) {
    std::array<uint8_t, 0x1000> header{};
    size_t got = 0;
    if (!mem.read(base, header.data(), header.size(), got) || got < 0x40) {
        return false;
    }
    if (header[0] != 'M' || header[1] != 'Z') {
        return false;
    }
    const uint32_t lfanew = *reinterpret_cast<const uint32_t*>(header.data() + 0x3C);
    return lfanew + 4 <= got &&
           std::memcmp(header.data() + lfanew, "PE\0\0", 4) == 0;
}

bool has_jit_runtime(const std::vector<ModuleInfo>& modules) {
    for (const ModuleInfo& module : modules) {
        const std::wstring name = lower_wide(module.name);
        if (name.find(L"coreclr") != std::wstring::npos ||
            name.find(L"mono") != std::wstring::npos ||
            name.find(L"unityplayer") != std::wstring::npos ||
            name.find(L"libil2cpp") != std::wstring::npos ||
            name.find(L"node.dll") != std::wstring::npos ||
            name.find(L"v8.dll") != std::wstring::npos) {
            return true;
        }
    }
    return false;
}

std::string address_subject(const ModuleInfo& module, uint64_t address) {
    return to_utf8(module.name) + " @ " + hex_u64(address);
}

std::optional<std::array<uint8_t, 32>> hash_disk_range(
    const MappedFile& file, const PeView& pe, uint64_t rva, uint32_t size,
    Sha256& sha) {
    const PeSection* section = pe.section_for_rva(static_cast<uint32_t>(rva));
    if (section == nullptr) {
        return std::nullopt;
    }
    const uint64_t delta = rva - section->virtual_address;
    if (delta + size > section->raw_size) {
        return std::nullopt;
    }
    const uint64_t offset = static_cast<uint64_t>(section->raw_offset) + delta;
    if (offset + size > file.size()) {
        return std::nullopt;
    }
    std::array<uint8_t, 32> digest{};
    if (!hash_with(sha, file.data() + offset, size, digest)) {
        return std::nullopt;
    }
    return digest;
}

bool build_module_baseline(ScanContext& ctx, const ModuleInfo& module,
                           IntegrityModule& baseline) {
    std::vector<uint8_t> headers;
    PeView pe;
    if (!target_pe(ctx.mem, module.base, headers, pe)) {
        return false;
    }

    baseline.base = module.base;
    baseline.size = module.size;
    baseline.name = module.name;
    baseline.path = module.path;
    if (!ctx.game_dir.empty() && !module.path.empty()) {
        baseline.game_module = starts_with_ci(lower_wide(module.path),
                                              lower_wide(ctx.game_dir) + L"\\");
    }

    MappedFile disk;
    PeView disk_pe;
    const bool have_disk = !module.path.empty() && disk.open(module.path) &&
                           disk_pe.parse(disk.data(), disk.size());

    Sha256 sha;
    if (!sha.ok()) {
        return false;
    }

    for (const PeSection& section : pe.sections()) {
        if ((section.characteristics & IMAGE_SCN_MEM_EXECUTE) == 0) {
            continue;
        }
        uint64_t length = section.virtual_size != 0
            ? section.virtual_size
            : section.raw_size;
        if (length == 0) {
            continue;
        }
        const uint64_t section_start = module.base + section.virtual_address;
        if (section_start < module.base) {
            continue;
        }
        const uint64_t section_end = section_start + length;
        if (section_end > module.base + module.size) {
            length = (module.base + module.size) - section_start;
        }

        for (uint64_t offset = 0; offset < length; ) {
            const uint32_t block = static_cast<uint32_t>(
                std::min<uint64_t>(kIntegrityBlock, length - offset));
            std::vector<uint8_t> bytes(block, 0);
            size_t got = 0;
            const bool readable = ctx.mem.read(section_start + offset,
                                               bytes.data(), block, got) &&
                                  got == block;
            if (readable) {
                IntegrityPage page;
                page.address = section_start + offset;
                page.size = block;
                page.readable = true;
                if (hash_with(sha, bytes.data(), bytes.size(), page.digest)) {
                    baseline.pages.push_back(page);
                }
            }
            offset += block;
            if (baseline.pages.size() > 400000) {
                break;
            }
        }
    }

    if (baseline.pages.empty()) {
        return false;
    }

    if (have_disk) {
        baseline.disk_compared = true;
        baseline.disk_match = true;
        for (const IntegrityPage& page : baseline.pages) {
            const uint64_t rva = page.address - baseline.base;
            const auto disk_digest = hash_disk_range(disk, disk_pe, rva,
                                                     page.size, sha);
            if (!disk_digest.has_value() || *disk_digest != page.digest) {
                baseline.disk_match = false;
                break;
            }
        }
        // Packed or self-modifying game binaries differ at baseline. Surface
        // it once as context, never as a hard kick by itself.
        if (baseline.game_module && !baseline.disk_match) {
            Finding finding;
            finding.rule_id = "memory.baseline_disk_mismatch";
            finding.category = "memory";
            finding.severity = 2;
            finding.confidence = 45;
            finding.subject = to_utf8(module.name);
            finding.detail = "Runtime executable sections differ from the on-disk image at baseline";
            finding.evidence["module"] = to_utf8(module.name);
            finding.evidence["path"] = to_utf8(module.path);
            ctx.findings.push_back(std::move(finding));
        }
    }
    baseline.disk_reported = true;
    return true;
}

} // namespace

std::vector<ModuleInfo> collect_modules(uint32_t pid) {
    std::vector<ModuleInfo> modules;
    Handle snapshot(CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32,
                                             pid));
    if (snapshot) {
        MODULEENTRY32W entry{};
        entry.dwSize = sizeof(entry);
        if (Module32FirstW(snapshot.get(), &entry)) {
            do {
                ModuleInfo module;
                module.base = reinterpret_cast<uint64_t>(entry.modBaseAddr);
                module.size = entry.modBaseSize;
                module.name = entry.szModule;
                module.path = entry.szExePath;
                module.suspicious_path = is_suspicious_module_path(module.path);
                modules.push_back(std::move(module));
            } while (Module32NextW(snapshot.get(), &entry));
        }
    }

    if (modules.empty()) {
        Handle process(OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ,
                                   FALSE, pid));
        if (!process) {
            return modules;
        }
        std::vector<HMODULE> handles(1024);
        DWORD needed = 0;
        if (EnumProcessModulesEx(process.get(), handles.data(),
                                 static_cast<DWORD>(handles.size() * sizeof(HMODULE)),
                                 &needed, LIST_MODULES_ALL)) {
            const size_t count = std::min<size_t>(handles.size(),
                                                  needed / sizeof(HMODULE));
            for (size_t i = 0; i < count; ++i) {
                MODULEINFO info{};
                if (!GetModuleInformation(process.get(), handles[i], &info,
                                          sizeof(info))) {
                    continue;
                }
                wchar_t path[32768]{};
                if (GetModuleFileNameExW(process.get(), handles[i], path,
                                         static_cast<DWORD>(std::size(path))) == 0) {
                    continue;
                }
                ModuleInfo module;
                module.base = reinterpret_cast<uint64_t>(info.lpBaseOfDll);
                module.size = info.SizeOfImage;
                module.path = path;
                module.name = file_name_of(module.path);
                module.suspicious_path = is_suspicious_module_path(module.path);
                modules.push_back(std::move(module));
            }
        }
    }

    std::sort(modules.begin(), modules.end(), [](const ModuleInfo& a,
                                                 const ModuleInfo& b) {
        return a.base < b.base;
    });
    modules.erase(std::unique(modules.begin(), modules.end(),
                              [](const ModuleInfo& a, const ModuleInfo& b) {
                                  return a.base == b.base;
                              }),
                  modules.end());
    return modules;
}

void scan_modules(ScanContext& ctx, std::vector<ModuleInfo>& modules) {
    for (ModuleInfo& module : modules) {
        const std::string name = lower_ascii(to_utf8(module.name));
        const std::string path = to_utf8(module.path);
        const bool allowed_module = ctx.rules.allowed(RuleKind::AllowModule, name);

        if (const std::optional<Rule> rule = ctx.rules.match(RuleKind::Module, name)) {
            Finding finding;
            finding.rule_id = "module.signature";
            finding.category = "module";
            finding.severity = rule->severity;
            finding.confidence = rule->confidence;
            finding.subject = to_utf8(module.name);
            finding.detail = rule->description;
            finding.evidence["module"] = to_utf8(module.name);
            finding.evidence["path"] = path;
            finding.evidence["base"] = hex_u64(module.base);
            ctx.findings.push_back(std::move(finding));
        }

        // The game's own installation directory is trusted for location
        // rules. Its files are covered by hash/signature rules and by the
        // launcher's own file verification. A cheat dropped into the game
        // directory is still caught by signature, hash, hook, and region
        // checks.
        const bool in_game_dir = path_inside(module.path, ctx.game_dir);

        if (!path.empty() && !in_game_dir) {
            if (const std::optional<Rule> rule =
                    ctx.rules.match(RuleKind::Path, path)) {
                if (!allowed_module) {
                    Finding finding;
                    finding.rule_id = "module.path_rule";
                    finding.category = "module";
                    finding.severity = rule->severity;
                    finding.confidence = rule->confidence;
                    finding.subject = to_utf8(module.name);
                    finding.detail = rule->description;
                    finding.evidence["module"] = to_utf8(module.name);
                    finding.evidence["path"] = path;
                    ctx.findings.push_back(std::move(finding));
                }
            }
        }

        if (module.path.empty()) {
            Finding finding;
            finding.rule_id = "module.unbacked";
            finding.category = "module";
            finding.severity = 3;
            finding.confidence = 70;
            finding.subject = to_utf8(module.name);
            finding.detail = "Loaded module has no filesystem path";
            finding.evidence["module"] = to_utf8(module.name);
            finding.evidence["base"] = hex_u64(module.base);
            ctx.findings.push_back(std::move(finding));
            continue;
        }

        if (GetFileAttributesW(module.path.c_str()) == INVALID_FILE_ATTRIBUTES) {
            Finding finding;
            finding.rule_id = "module.missing_file";
            finding.category = "module";
            finding.severity = 4;
            finding.confidence = 85;
            finding.subject = to_utf8(module.name);
            finding.detail = "Module path does not exist on disk";
            finding.evidence["module"] = to_utf8(module.name);
            finding.evidence["path"] = path;
            ctx.findings.push_back(std::move(finding));
            continue;
        }

        if (module.suspicious_path && !allowed_module && !in_game_dir) {
            const SigResult& signature = ctx.sigs.get(module.path);
            module.signature = signature;
            const bool signer_allowed = signature.signed_ok &&
                ctx.rules.allowed(RuleKind::AllowSigner,
                                  lower_ascii(to_utf8(signature.signer)));
            if (!signature.signed_ok || !signer_allowed) {
                Finding finding;
                finding.rule_id = "module.unsigned_temp";
                finding.category = "module";
                finding.severity = signature.signed_ok ? 2 : 3;
                finding.confidence = signature.signed_ok ? 45 : 85;
                finding.subject = to_utf8(module.name);
                finding.detail = signature.signed_ok
                    ? "Module loaded from a user-writable path (signed)"
                    : "Unsigned module loaded from a user-writable path";
                finding.evidence["module"] = to_utf8(module.name);
                finding.evidence["path"] = path;
                finding.evidence["base"] = hex_u64(module.base);
                finding.evidence["signed"] = signature.signed_ok ? "true" : "false";
                finding.evidence["signer"] = to_utf8(signature.signer);
                ctx.findings.push_back(std::move(finding));
            }
        }
    }
}

void scan_hooks(ScanContext& ctx, const std::vector<ModuleInfo>& modules) {
    static const char* const ntdll_functions[] = {
        "NtReadVirtualMemory", "NtWriteVirtualMemory", "NtProtectVirtualMemory",
        "NtAllocateVirtualMemory", "NtCreateThreadEx", "NtOpenProcess",
        "NtDuplicateObject", "NtQuerySystemInformation",
        "NtQueryInformationProcess", "NtSetInformationThread",
        "NtMapViewOfSection", "NtUnmapViewOfSection", "LdrLoadDll",
        "LdrGetProcedureAddress", "LdrGetDllHandle",
    };
    static const char* const kernel32_functions[] = {
        "ReadProcessMemory", "WriteProcessMemory", "VirtualProtect",
        "VirtualProtectEx", "CreateRemoteThread", "CreateRemoteThreadEx",
        "OpenProcess", "LoadLibraryExW", "GetProcAddress", "QueueUserAPC",
    };
    static const char* const kernelbase_functions[] = {
        "ReadProcessMemory", "WriteProcessMemory", "VirtualProtect",
        "CreateRemoteThreadEx", "OpenProcess", "LoadLibraryExW",
        "GetProcAddress", "QueueUserAPC",
    };
    static const char* const user32_functions[] = {
        "GetAsyncKeyState", "GetKeyState", "SetWindowsHookExW",
        "GetForegroundWindow", "GetCursorPos",
    };
    static const char* const dxgi_functions[] = {
        "CreateDXGIFactory", "CreateDXGIFactory1", "CreateDXGIFactory2",
    };
    static const char* const d3d11_functions[] = {
        "D3D11CreateDevice", "D3D11CreateDeviceAndSwapChain",
    };

    struct HookSet {
        const wchar_t* module;
        const char* const* functions;
        size_t count;
    };
    static const HookSet hook_sets[] = {
        {L"ntdll.dll", ntdll_functions, sizeof(ntdll_functions) / sizeof(ntdll_functions[0])},
        {L"kernel32.dll", kernel32_functions, sizeof(kernel32_functions) / sizeof(kernel32_functions[0])},
        {L"kernelbase.dll", kernelbase_functions, sizeof(kernelbase_functions) / sizeof(kernelbase_functions[0])},
        {L"user32.dll", user32_functions, sizeof(user32_functions) / sizeof(user32_functions[0])},
        {L"dxgi.dll", dxgi_functions, sizeof(dxgi_functions) / sizeof(dxgi_functions[0])},
        {L"d3d11.dll", d3d11_functions, sizeof(d3d11_functions) / sizeof(d3d11_functions[0])},
    };

    for (const ModuleInfo& module : modules) {
        const std::wstring lower_name = lower_wide(module.name);
        const HookSet* set = nullptr;
        for (const HookSet& candidate : hook_sets) {
            if (lower_name == candidate.module) {
                set = &candidate;
                break;
            }
        }
        if (set == nullptr || module.path.empty()) {
            continue;
        }

        MappedFile disk;
        PeView pe;
        if (!disk.open(module.path) || !pe.parse(disk.data(), disk.size())) {
            continue;
        }

        int reported = 0;
        for (size_t function_index = 0; function_index < set->count; ++function_index) {
            const char* function = set->functions[function_index];
            const uint32_t rva = pe.export_rva(function);
            if (rva == 0) {
                continue;
            }
            const uint32_t file_offset = pe.rva_to_offset(rva);
            if (file_offset == 0 || file_offset + 16 > disk.size()) {
                continue;
            }
            std::array<uint8_t, 16> runtime{};
            std::array<uint8_t, 16> original{};
            std::memcpy(original.data(), disk.data() + file_offset, original.size());
            if (!ctx.mem.read_exact(module.base + rva, runtime.data(), runtime.size())) {
                continue;
            }
            if (runtime == original) {
                continue;
            }

            const bool patched =
                runtime[0] == 0xE9 || runtime[0] == 0xEB ||
                runtime[0] == 0xCC ||
                (runtime[0] == 0xFF && runtime[1] == 0x25) ||
                (runtime[0] == 0x48 && runtime[1] == 0xB8 &&
                 runtime[10] == 0xFF && runtime[11] == 0xE0);

            Finding finding;
            finding.rule_id = patched ? "hook.inline" : "hook.entry_mismatch";
            finding.category = "hook";
            finding.severity = patched ? 5 : 4;
            finding.confidence = patched ? 95 : 75;
            finding.subject = to_utf8(module.name) + "!" + function;
            finding.detail = patched
                ? "Function entry was redirected by an inline hook"
                : "Function entry differs from the on-disk image";
            finding.evidence["module"] = to_utf8(module.name);
            finding.evidence["function"] = function;
            finding.evidence["address"] = hex_u64(module.base + rva);
            finding.evidence["runtime"] = hex_string(runtime.data(), runtime.size());
            finding.evidence["disk"] = hex_string(original.data(), original.size());
            ctx.findings.push_back(std::move(finding));

            if (++reported >= 12) {
                break;
            }
        }
    }

    scan_import_hooks(ctx, modules);
}

void scan_import_hooks(ScanContext& ctx,
                       const std::vector<ModuleInfo>& modules) {
    if (ctx.target_handle == nullptr ||
        ctx.target_handle == INVALID_HANDLE_VALUE) {
        return;
    }
    int reported = 0;

    for (const ModuleInfo& module : modules) {
        if (reported >= 24) {
            break;
        }
        if (module.base == 0 || module.size == 0) {
            continue;
        }
        std::vector<uint8_t> headers;
        PeView pe;
        if (!target_pe(ctx.mem, module.base, headers, pe)) {
            continue;
        }
        const uint32_t import_rva = pe.import_directory_rva();
        const uint32_t import_size = pe.import_directory_size();
        if (import_rva == 0 || import_size < sizeof(IMAGE_IMPORT_DESCRIPTOR)) {
            continue;
        }
        const uint32_t max_descriptors = std::min<uint32_t>(
            import_size / static_cast<uint32_t>(sizeof(IMAGE_IMPORT_DESCRIPTOR)),
            512);

        for (uint32_t index = 0; index < max_descriptors && reported < 24;
             ++index) {
            IMAGE_IMPORT_DESCRIPTOR descriptor{};
            if (!ctx.mem.read_exact(module.base + import_rva +
                                        index * sizeof(descriptor),
                                    &descriptor, sizeof(descriptor))) {
                break;
            }
            if (descriptor.Name == 0 && descriptor.FirstThunk == 0) {
                break;
            }
            if (descriptor.FirstThunk == 0) {
                continue;
            }

            // Read the thunk array in chunks. One ReadProcessMemory per
            // pointer would make this scan slower than every other module.
            std::array<uint64_t, 256> thunks{};
            uint64_t cursor = module.base + descriptor.FirstThunk;
            for (int chunk = 0; chunk < 64 && reported < 24; ++chunk) {
                size_t got = 0;
                if (!ctx.mem.read(cursor, thunks.data(), sizeof(thunks), got) ||
                    got < sizeof(uint64_t)) {
                    break;
                }
                const size_t count = got / sizeof(uint64_t);
                bool stop = false;
                for (size_t slot = 0; slot < count; ++slot) {
                    const uint64_t target = thunks[slot];
                    if (target == 0) {
                        stop = true;
                        break;
                    }
                    if ((target & 0x8000000000000000ull) != 0) {
                        continue;
                    }
                    if (find_module(modules, target) != nullptr) {
                        continue;
                    }

                    MEMORY_BASIC_INFORMATION info{};
                    if (VirtualQueryEx(ctx.target_handle,
                                       reinterpret_cast<LPCVOID>(target), &info,
                                       sizeof(info)) == 0) {
                        continue;
                    }
                    const DWORD protection = info.Protect & 0xFF;
                    const bool executable =
                        info.State == MEM_COMMIT &&
                        (protection & (PAGE_EXECUTE | PAGE_EXECUTE_READ |
                                       PAGE_EXECUTE_READWRITE |
                                       PAGE_EXECUTE_WRITECOPY)) != 0;
                    if (!executable) {
                        continue;
                    }

                    Finding finding;
                    finding.rule_id = "hook.iat_private";
                    finding.category = "hook";
                    finding.severity = 4;
                    finding.confidence = 80;
                    finding.subject = to_utf8(module.name) + " IAT @ " +
                                      hex_u64(cursor + slot * sizeof(uint64_t));
                    finding.detail =
                        "Import table entry points outside every loaded module";
                    finding.evidence["module"] = to_utf8(module.name);
                    finding.evidence["slot"] = hex_u64(
                        cursor + slot * sizeof(uint64_t));
                    finding.evidence["target"] = hex_u64(target);
                    finding.evidence["protect"] = hex_u64(info.Protect);
                    ctx.findings.push_back(std::move(finding));
                    if (++reported >= 24) {
                        stop = true;
                        break;
                    }
                }
                if (stop) {
                    break;
                }
                cursor += got;
            }
        }
    }
}

void scan_memory_regions(ScanContext& ctx, const std::vector<ModuleInfo>& modules) {
    if (ctx.target_handle == nullptr ||
        ctx.target_handle == INVALID_HANDLE_VALUE) {
        return;
    }
    const bool jit = has_jit_runtime(modules);
    uint64_t address = 0x10000;
    int reported = 0;
    int suspicious_regions = 0;
    int consecutive_failures = 0;

    MEMORY_BASIC_INFORMATION probe{};
    if (VirtualQueryEx(ctx.target_handle, reinterpret_cast<const void*>(address),
                       &probe, sizeof(probe)) == 0) {
        return; // no PROCESS_QUERY_INFORMATION; skip rather than spin
    }

    while (address < kMaxUserAddress && reported < 48) {
        MEMORY_BASIC_INFORMATION info{};
        if (VirtualQueryEx(ctx.target_handle,
                           reinterpret_cast<const void*>(address),
                           &info, sizeof(info)) == 0) {
            address += kPageSize;
            if (++consecutive_failures > 16) {
                break;
            }
            continue;
        }
        consecutive_failures = 0;
        const uint64_t base = reinterpret_cast<uint64_t>(info.BaseAddress);
        const uint64_t size = static_cast<uint64_t>(info.RegionSize);
        if (size == 0) {
            break;
        }
        const uint64_t next = base + size;
        if (next <= base) {
            break;
        }

        const DWORD protection = info.Protect & 0xFF;
        const bool executable = (protection & (PAGE_EXECUTE | PAGE_EXECUTE_READ |
                                              PAGE_EXECUTE_READWRITE |
                                              PAGE_EXECUTE_WRITECOPY)) != 0;
        if (info.State == MEM_COMMIT && executable) {
            const bool writable_exec = (protection & (PAGE_EXECUTE_READWRITE |
                                                      PAGE_EXECUTE_WRITECOPY)) != 0;

            if (info.Type == MEM_IMAGE) {
                // VirtualQueryEx splits a mapped image into several regions
                // and also reports section views that were never loaded as
                // modules. Only an actual image base (MZ/PE header) that has
                // no module-list entry is worth reporting.
                if (!module_contains(modules, base) &&
                    image_base_header(ctx.mem, base)) {
                    wchar_t mapped[32768]{};
                    const DWORD length = GetMappedFileNameW(
                        ctx.target_handle, reinterpret_cast<LPVOID>(base),
                        mapped, static_cast<DWORD>(std::size(mapped)));
                    const std::wstring mapped_path =
                        length != 0 ? std::wstring(mapped, length) : std::wstring();
                    if (!module_has_path(modules, mapped_path)) {
                        Finding finding;
                        finding.rule_id = "memory.unlisted_image";
                        finding.category = "memory";
                        finding.severity = 5;
                        finding.confidence = 90;
                        finding.subject = "executable image outside module list @ " +
                                          hex_u64(base);
                        finding.detail =
                            "Committed PE image is not present in the module list";
                        finding.evidence["base"] = hex_u64(base);
                        finding.evidence["size"] = hex_u64(size);
                        finding.evidence["protect"] = hex_u64(info.Protect);
                        if (!mapped_path.empty()) {
                            finding.evidence["path"] = to_utf8(mapped_path);
                        }
                        ctx.findings.push_back(std::move(finding));
                        ++reported;
                        ++suspicious_regions;
                    }
                }
            } else if (info.Type == MEM_PRIVATE) {
                std::array<uint8_t, 0x1000> header{};
                const size_t to_read = static_cast<size_t>(
                    std::min<uint64_t>(size, header.size()));
                size_t got = 0;
                const bool have_header = ctx.mem.read(base, header.data(),
                                                      to_read, got) && got >= 0x40;
                bool manual_map = false;
                if (have_header && header[0] == 'M' && header[1] == 'Z') {
                    const uint32_t lfanew =
                        *reinterpret_cast<const uint32_t*>(header.data() + 0x3C);
                    if (lfanew + 4 <= got &&
                        std::memcmp(header.data() + lfanew, "PE\0\0", 4) == 0) {
                        manual_map = true;
                    }
                }

                Finding finding;
                finding.category = "memory";
                finding.subject = "private executable memory @ " + hex_u64(base);
                finding.evidence["base"] = hex_u64(base);
                finding.evidence["size"] = hex_u64(size);
                finding.evidence["protect"] = hex_u64(info.Protect);
                finding.evidence["jit_runtime"] = jit ? "true" : "false";

                if (manual_map) {
                    finding.rule_id = "memory.manual_map";
                    finding.severity = 5;
                    finding.confidence = 95;
                    finding.detail = "Private executable region contains a PE image";
                } else if (writable_exec && !jit) {
                    finding.rule_id = "memory.rwx";
                    finding.severity = 4;
                    finding.confidence = 90;
                    finding.detail = "Writable and executable private memory";
                } else {
                    finding.rule_id = "memory.private_exec";
                    finding.severity = jit ? 2 : 3;
                    finding.confidence = jit ? 40 : 65;
                    finding.detail = jit
                        ? "Private executable memory in a JIT process"
                        : "Private executable memory with no module backing";
                }
                ctx.findings.push_back(std::move(finding));
                ++reported;
                ++suspicious_regions;
            } else if (info.Type == MEM_MAPPED) {
                wchar_t mapped[32768]{};
                const DWORD length = GetMappedFileNameW(ctx.target_handle,
                                                        reinterpret_cast<LPVOID>(base),
                                                        mapped,
                                                        static_cast<DWORD>(std::size(mapped)));
                if (length == 0) {
                    Finding finding;
                    finding.rule_id = "memory.unmapped_exec";
                    finding.category = "memory";
                    finding.severity = 3;
                    finding.confidence = 60;
                    finding.subject = "executable mapped region @ " + hex_u64(base);
                    finding.detail = "Executable mapped region has no resolvable file";
                    finding.evidence["base"] = hex_u64(base);
                    finding.evidence["size"] = hex_u64(size);
                    finding.evidence["protect"] = hex_u64(info.Protect);
                    ctx.findings.push_back(std::move(finding));
                    ++reported;
                    ++suspicious_regions;
                } else {
                    const std::wstring path(mapped, length);
                    if (is_suspicious_module_path(path)) {
                        Finding finding;
                        finding.rule_id = "memory.mapped_temp";
                        finding.category = "memory";
                        finding.severity = 4;
                        finding.confidence = 75;
                        finding.subject = "executable mapped file @ " + hex_u64(base);
                        finding.detail = "Executable memory is backed by a file in a user-writable path";
                        finding.evidence["base"] = hex_u64(base);
                        finding.evidence["size"] = hex_u64(size);
                        finding.evidence["path"] = to_utf8(path);
                        ctx.findings.push_back(std::move(finding));
                        ++reported;
                        ++suspicious_regions;
                    }
                }
            }
        }

        if (next > kMaxUserAddress) {
            break;
        }
        address = next;
    }
}

/* ------------------------------------------------------------------ */
/* Executable-section integrity                                        */
/* ------------------------------------------------------------------ */

bool integrity_bootstrap(ScanContext& ctx,
                         const std::vector<ModuleInfo>& modules,
                         IntegrityState& state) {
    for (const ModuleInfo& module : modules) {
        if (module.base == 0 || module.size == 0) {
            continue;
        }
        IntegrityModule baseline;
        if (build_module_baseline(ctx, module, baseline)) {
            state.modules.push_back(std::move(baseline));
        }
    }
    state.bootstrapped = !state.modules.empty();
    return state.bootstrapped;
}

void integrity_sync(ScanContext& ctx, const std::vector<ModuleInfo>& modules,
                    IntegrityState& state) {
    std::unordered_set<uint64_t> present;
    for (const ModuleInfo& module : modules) {
        present.insert(module.base);
    }
    state.modules.erase(
        std::remove_if(state.modules.begin(), state.modules.end(),
                       [&](const IntegrityModule& baseline) {
                           return present.find(baseline.base) == present.end();
                       }),
        state.modules.end());

    std::unordered_set<uint64_t> known;
    for (const IntegrityModule& baseline : state.modules) {
        known.insert(baseline.base);
    }
    for (const ModuleInfo& module : modules) {
        if (module.base == 0 || module.size == 0 || known.count(module.base) != 0) {
            continue;
        }
        IntegrityModule baseline;
        if (build_module_baseline(ctx, module, baseline)) {
            state.modules.push_back(std::move(baseline));
        }
    }
}

void integrity_verify(ScanContext& ctx, IntegrityState& state) {
    Sha256 sha;
    if (!sha.ok()) {
        return;
    }

    for (IntegrityModule& baseline : state.modules) {
        if (baseline.pages.empty()) {
            continue;
        }
        const size_t count = ctx.opt.pages_per_scan <= 0
            ? baseline.pages.size()
            : std::min<size_t>(static_cast<size_t>(ctx.opt.pages_per_scan),
                               baseline.pages.size());
        int mismatches = 0;

        for (size_t i = 0; i < count; ++i) {
            IntegrityPage& page = baseline.pages[
                (baseline.cursor + i) % baseline.pages.size()];
            if (!page.readable) {
                continue;
            }
            std::vector<uint8_t> bytes(page.size, 0);
            size_t got = 0;
            if (!ctx.mem.read(page.address, bytes.data(), page.size, got) ||
                got != page.size) {
                page.readable = false;
                Finding finding;
                finding.rule_id = "memory.page_unreadable";
                finding.category = "memory";
                finding.severity = 4;
                finding.confidence = 85;
                finding.subject = to_utf8(baseline.name) + " @ " + hex_u64(page.address);
                finding.detail = "A previously readable executable page can no longer be read";
                finding.evidence["module"] = to_utf8(baseline.name);
                finding.evidence["address"] = hex_u64(page.address);
                ctx.findings.push_back(std::move(finding));
                continue;
            }
            std::array<uint8_t, 32> digest{};
            if (!hash_with(sha, bytes.data(), bytes.size(), digest)) {
                continue;
            }
            if (digest != page.digest) {
                ++mismatches;
                if (mismatches > 8) {
                    continue;
                }
                Finding finding;
                finding.rule_id = "memory.integrity";
                finding.category = "memory";
                finding.severity = 5;
                finding.confidence = 98;
                finding.subject = to_utf8(baseline.name) + " @ " + hex_u64(page.address);
                finding.detail = "Executable block changed after the trusted baseline";
                finding.evidence["module"] = to_utf8(baseline.name);
                finding.evidence["path"] = to_utf8(baseline.path);
                finding.evidence["address"] = hex_u64(page.address);
                finding.evidence["size"] = std::to_string(page.size);
                finding.evidence["baseline_sha256"] = hex_string(page.digest.data(),
                                                                  page.digest.size());
                finding.evidence["current_sha256"] = hex_string(digest.data(),
                                                                digest.size());
                finding.evidence["bytes"] = hex_string(bytes.data(),
                                                       std::min<size_t>(32, bytes.size()));
                ctx.findings.push_back(std::move(finding));
            }
        }
        if (mismatches > 8) {
            Finding finding;
            finding.rule_id = "memory.integrity_bulk";
            finding.category = "memory";
            finding.severity = 5;
            finding.confidence = 99;
            finding.subject = to_utf8(baseline.name);
            finding.detail = "Multiple executable blocks changed after the trusted baseline";
            finding.evidence["module"] = to_utf8(baseline.name);
            finding.evidence["blocks"] = std::to_string(mismatches);
            ctx.findings.push_back(std::move(finding));
        }
        baseline.cursor = (baseline.cursor + count) % baseline.pages.size();
    }
}

} // namespace phx
