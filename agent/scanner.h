/* scanner.h — the detection modules. Every scanner is read-only with respect
 * to the protected process. Findings are appended to the ScanContext. */
#pragma once

#include "common.h"
#include "driver_client.h"

namespace phx {

std::vector<ModuleInfo> collect_modules(uint32_t pid);

size_t scan_processes(const Options& opt, const Rules& rules,
                      SignatureCache& signatures, std::vector<Finding>& out);
void scan_debugger(ScanContext& ctx, const std::vector<ModuleInfo>& modules);
void scan_handles(ScanContext& ctx);
void scan_modules(ScanContext& ctx, std::vector<ModuleInfo>& modules);
void scan_memory_regions(ScanContext& ctx, const std::vector<ModuleInfo>& modules);
void scan_hooks(ScanContext& ctx, const std::vector<ModuleInfo>& modules);
void scan_import_hooks(ScanContext& ctx, const std::vector<ModuleInfo>& modules);
void scan_threads(ScanContext& ctx, const std::vector<ModuleInfo>& modules);
void scan_kernel(const Options& opt, const Rules& rules,
                 SignatureCache& signatures, DriverClient* driver,
                 std::vector<Finding>& out);

/* Executable-section integrity: 64 KiB SHA-256 blocks, sampled on every
 * cycle in round-robin order. Bootstrap also compares runtime sections with
 * the on-disk image of the same module. */
bool integrity_bootstrap(ScanContext& ctx, const std::vector<ModuleInfo>& modules,
                         IntegrityState& state);
void integrity_sync(ScanContext& ctx, const std::vector<ModuleInfo>& modules,
                    IntegrityState& state);
void integrity_verify(ScanContext& ctx, IntegrityState& state);

} // namespace phx
