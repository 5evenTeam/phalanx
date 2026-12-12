/* common.h — shared user-mode types and helpers for the Phalanx agent. */
#pragma once

#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif

#include <windows.h>
#include <winternl.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <winsvc.h>
#include <bcrypt.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <softpub.h>
#include <mscat.h>
#include <winhttp.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iomanip>
#include <iterator>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#include "phalanx_protocol.h"

namespace phx {

constexpr size_t kMaxPath = 32768;
constexpr uint64_t kPageSize = 4096;
constexpr uint64_t kIntegrityBlock = 65536;
constexpr uint64_t kMaxUserAddress = 0x7FFFFFFEFFFFull;

/* ------------------------------------------------------------------ */
/* RAII                                                                */
/* ------------------------------------------------------------------ */

struct Handle {
    HANDLE h = nullptr;

    Handle() = default;
    explicit Handle(HANDLE value) : h(value) {}
    ~Handle() { reset(); }

    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;

    Handle(Handle&& other) noexcept : h(other.h) { other.h = nullptr; }
    Handle& operator=(Handle&& other) noexcept {
        if (this != &other) {
            reset();
            h = other.h;
            other.h = nullptr;
        }
        return *this;
    }

    void reset(HANDLE value = nullptr) {
        if (h != nullptr && h != INVALID_HANDLE_VALUE) {
            CloseHandle(h);
        }
        h = value;
    }

    explicit operator bool() const { return h != nullptr && h != INVALID_HANDLE_VALUE; }
    HANDLE get() const { return h; }
};

class MappedFile {
public:
    MappedFile() = default;
    ~MappedFile() { close(); }
    MappedFile(const MappedFile&) = delete;
    MappedFile& operator=(const MappedFile&) = delete;

    bool open(const std::wstring& path);
    void close();
    const uint8_t* data() const { return view_; }
    size_t size() const { return size_; }
    bool ok() const { return view_ != nullptr; }

private:
    Handle file_;
    Handle mapping_;
    const uint8_t* view_ = nullptr;
    size_t size_ = 0;
};

/* ------------------------------------------------------------------ */
/* Findings                                                            */
/* ------------------------------------------------------------------ */

struct Finding {
    std::string rule_id;
    std::string category;      // process | handle | memory | hook | thread | kernel | debug | agent
    int severity = 1;          // 1..5
    int confidence = 50;       // 1..100
    bool host_scope = false;   // host-wide observation, not tied to the target
    std::string subject;
    std::string detail;
    std::map<std::string, std::string> evidence;

    int weight() const { return severity * confidence; }
    std::string key() const;
};

struct SigResult {
    bool checked = false;
    bool signed_ok = false;
    std::wstring signer;
    std::wstring error;
};

struct ModuleInfo {
    uint64_t base = 0;
    uint64_t size = 0;
    std::wstring name;
    std::wstring path;
    SigResult signature;
    bool suspicious_path = false;
};

class Rules;
class SignatureCache;
class TargetMemory;

struct Options {
    std::wstring target_process;
    uint32_t target_pid = 0;
    std::wstring rules_path = L"rules\\detections.tsv";
    std::wstring report_path = L"phalanx-report.jsonl";
    std::wstring webhook;
    std::wstring player_id;
    std::wstring server_token;
    int interval_sec = 10;
    int pages_per_scan = 64;       // integrity blocks checked per module per cycle
    int wait_sec = 300;
    int threshold = 900;           // enforcement threshold (weighted, 1..5 * 1..100)
    bool use_driver = true;
    bool strip_handles = true;
    bool enforce = false;
    bool once = false;
    bool verbose = false;
    bool deep = false;
    bool scan_kernel = true;
    bool scan_handles = true;
    bool scan_threads = true;
    bool scan_regions = true;
    bool scan_hooks = true;
};

struct ScanContext {
    const Options& opt;
    const Rules& rules;
    class SignatureCache& sigs;
    uint32_t target_pid = 0;
    HANDLE target_handle = nullptr;
    class TargetMemory& mem;
    std::wstring game_dir;
    std::vector<Finding>& findings;

    ScanContext(const Options& o, const Rules& r, SignatureCache& s, uint32_t pid,
                HANDLE handle, TargetMemory& m, std::wstring dir,
                std::vector<Finding>& out)
        : opt(o), rules(r), sigs(s), target_pid(pid), target_handle(handle),
          mem(m), game_dir(std::move(dir)), findings(out) {}
};

/* ------------------------------------------------------------------ */
/* Rules                                                               */
/* ------------------------------------------------------------------ */

enum class RuleKind {
    Process,
    Module,
    Driver,
    Hash,
    Path,
    AllowProcess,
    AllowModule,
    AllowSigner,
    AllowPath,
};

struct Rule {
    RuleKind kind = RuleKind::Process;
    std::string pattern;       // lower-case
    int severity = 1;
    int confidence = 50;
    std::string description;
};

class Rules {
public:
    bool load(const std::wstring& path, std::wstring& error);
    void add_defaults();

    std::optional<Rule> match(RuleKind kind, std::string_view value) const;
    bool allowed(RuleKind kind, std::string_view value) const;
    bool has_hashes() const;

    const std::vector<Rule>& all() const { return rules_; }

private:
    std::vector<Rule> rules_;
};

/* ------------------------------------------------------------------ */
/* SHA-256                                                             */
/* ------------------------------------------------------------------ */

class Sha256 {
public:
    Sha256();
    ~Sha256();
    Sha256(const Sha256&) = delete;
    Sha256& operator=(const Sha256&) = delete;

    bool ok() const { return ok_; }
    bool reset();
    bool update(const void* data, size_t size);
    std::array<uint8_t, 32> finish();

private:
    BCRYPT_ALG_HANDLE alg_ = nullptr;
    BCRYPT_HASH_HANDLE hash_ = nullptr;
    std::vector<uint8_t> object_;
    DWORD hash_len_ = 0;
    bool ok_ = false;
};

std::string hex_string(const uint8_t* data, size_t size);
std::string sha256_hex(const void* data, size_t size);
std::string sha256_file(const std::wstring& path, uint64_t max_size = (1ull << 30));

/* ------------------------------------------------------------------ */
/* PE parsing (read-only, bounds-checked)                              */
/* ------------------------------------------------------------------ */

struct PeSection {
    std::string name;
    uint32_t virtual_address = 0;
    uint32_t virtual_size = 0;
    uint32_t raw_offset = 0;
    uint32_t raw_size = 0;
    uint32_t characteristics = 0;
};

class PeView {
public:
    bool parse(const uint8_t* data, size_t size);
    bool valid() const { return valid_; }

    uint32_t rva_to_offset(uint32_t rva) const;
    const PeSection* section_for_rva(uint32_t rva) const;
    uint32_t export_rva(const char* name) const;

    uint32_t size_of_image() const { return size_of_image_; }
    uint64_t image_base() const { return image_base_; }
    uint32_t export_directory_rva() const { return export_rva_; }
    uint32_t export_directory_size() const { return export_size_; }
    uint32_t import_directory_rva() const { return import_rva_; }
    uint32_t import_directory_size() const { return import_size_; }
    const std::vector<PeSection>& sections() const { return sections_; }

private:
    bool in_bounds(uint32_t offset, uint32_t length) const;
    const char* bounded_string(uint32_t offset) const;

    const uint8_t* data_ = nullptr;
    size_t size_ = 0;
    std::vector<PeSection> sections_;
    uint32_t size_of_image_ = 0;
    uint32_t export_rva_ = 0;
    uint32_t export_size_ = 0;
    uint32_t import_rva_ = 0;
    uint32_t import_size_ = 0;
    uint64_t image_base_ = 0;
    bool valid_ = false;
};

/* ------------------------------------------------------------------ */
/* Integrity baseline                                                  */
/* ------------------------------------------------------------------ */

struct IntegrityPage {
    uint64_t address = 0;
    uint32_t size = 0;
    std::array<uint8_t, 32> digest{};
    bool readable = true;
};

struct IntegrityModule {
    uint64_t base = 0;
    uint64_t size = 0;
    std::wstring name;
    std::wstring path;
    bool game_module = false;
    bool disk_compared = false;
    bool disk_match = true;
    bool disk_reported = false;
    std::vector<IntegrityPage> pages;
    size_t cursor = 0;
};

struct IntegrityState {
    std::vector<IntegrityModule> modules;
    bool bootstrapped = false;
};

/* ------------------------------------------------------------------ */
/* Utility functions                                                   */
/* ------------------------------------------------------------------ */

std::string to_utf8(const std::wstring& text);
std::wstring to_wide(const std::string& text);
std::wstring lower_wide(std::wstring text);
std::string lower_ascii(std::string text);
std::string trim_ascii(std::string text);
std::vector<std::string> split_tabs(const std::string& line);
std::string json_escape(std::string_view text);
bool glob_match(std::string_view pattern, std::string_view value);
std::wstring file_name_of(const std::wstring& path);
std::wstring directory_of(const std::wstring& path);
bool starts_with_ci(const std::wstring& text, const std::wstring& prefix);
bool is_windows_path(const std::wstring& path);
bool is_suspicious_module_path(const std::wstring& path);
std::wstring get_windows_dir();
std::wstring get_self_path();
std::wstring query_process_path(uint32_t pid);
std::wstring query_process_name(uint32_t pid);
std::wstring nt_to_dos_path(const std::wstring& path);
std::string iso8601_now();
std::string hex_u64(uint64_t value);
uint64_t file_time_now();
std::string access_mask_string(uint32_t mask);
std::wstring guid_string();
bool process_alive(HANDLE process);

struct ProcessEntry {
    uint32_t pid = 0;
    std::wstring name;
    uint32_t parent_pid = 0;
};

std::vector<ProcessEntry> list_processes();
std::unordered_set<uint32_t> process_ancestors(uint32_t pid);

/* Signature verification uses embedded Authenticode first, then the system
 * catalog store. Revocation is intentionally offline: an anti-cheat must not
 * block on Microsoft's CRL endpoints during a match. */
class SignatureCache {
public:
    const SigResult& get(const std::wstring& path);
    const std::string& file_hash(const std::wstring& path);
    void clear() { cache_.clear(); hashes_.clear(); }

private:
    std::unordered_map<std::wstring, SigResult> cache_;
    std::unordered_map<std::wstring, std::string> hashes_;
};

SigResult verify_signature_uncached(const std::wstring& path);

/* ------------------------------------------------------------------ */
/* Dynamic NT entry points                                             */
/* ------------------------------------------------------------------ */

struct NtApi {
    using NtQueryInformationProcessFn = LONG(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    using NtQuerySystemInformationFn = LONG(NTAPI*)(ULONG, PVOID, ULONG, PULONG);
    using NtQueryInformationThreadFn = LONG(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);

    NtQueryInformationProcessFn query_process = nullptr;
    NtQuerySystemInformationFn query_system = nullptr;
    NtQueryInformationThreadFn query_thread = nullptr;

    static const NtApi& get();
};

constexpr bool nt_ok(LONG status) { return status >= 0; }

/* PEB / thread helpers read target memory read-only. */
std::optional<uint64_t> query_peb_address(HANDLE process);

} // namespace phx
