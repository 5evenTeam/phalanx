/* util.cpp — string, path, hashing, PE, and Authenticode helpers. */
#include "common.h"

#include <cctype>
#include <cwctype>
#include <psapi.h>

namespace phx {

std::string Finding::key() const {
    std::string value = category + "|" + rule_id + "|" + subject;
    const auto address = evidence.find("address");
    if (address != evidence.end()) {
        value += "|" + address->second;
    }
    return value;
}

/* ------------------------------------------------------------------ */
/* Strings                                                             */
/* ------------------------------------------------------------------ */

std::string to_utf8(const std::wstring& text) {
    if (text.empty()) {
        return {};
    }
    const int needed = WideCharToMultiByte(CP_UTF8, 0, text.data(),
                                           static_cast<int>(text.size()),
                                           nullptr, 0, nullptr, nullptr);
    if (needed <= 0) {
        return {};
    }
    std::string out(static_cast<size_t>(needed), '\0');
    WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()),
                        out.data(), needed, nullptr, nullptr);
    return out;
}

std::wstring to_wide(const std::string& text) {
    if (text.empty()) {
        return {};
    }
    const int needed = MultiByteToWideChar(CP_UTF8, 0, text.data(),
                                           static_cast<int>(text.size()),
                                           nullptr, 0);
    if (needed <= 0) {
        return {};
    }
    std::wstring out(static_cast<size_t>(needed), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()),
                        out.data(), needed);
    return out;
}

std::wstring lower_wide(std::wstring text) {
    std::transform(text.begin(), text.end(), text.begin(),
                   [](wchar_t c) { return static_cast<wchar_t>(std::towlower(c)); });
    return text;
}

std::string lower_ascii(std::string text) {
    std::transform(text.begin(), text.end(), text.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return text;
}

std::string trim_ascii(std::string text) {
    const auto is_space = [](unsigned char c) {
        return c == ' ' || c == '\t' || c == '\r' || c == '\n';
    };
    while (!text.empty() && is_space(static_cast<unsigned char>(text.front()))) {
        text.erase(text.begin());
    }
    while (!text.empty() && is_space(static_cast<unsigned char>(text.back()))) {
        text.pop_back();
    }
    return text;
}

std::vector<std::string> split_tabs(const std::string& line) {
    std::vector<std::string> fields;
    size_t start = 0;
    for (;;) {
        const size_t pos = line.find('\t', start);
        if (pos == std::string::npos) {
            fields.push_back(line.substr(start));
            break;
        }
        fields.push_back(line.substr(start, pos - start));
        start = pos + 1;
    }
    return fields;
}

std::string json_escape(std::string_view text) {
    std::string out;
    out.reserve(text.size() + 16);
    for (const char ch : text) {
        const unsigned char c = static_cast<unsigned char>(ch);
        switch (c) {
        case '"':  out += "\\\""; break;
        case '\\': out += "\\\\"; break;
        case '\b': out += "\\b"; break;
        case '\f': out += "\\f"; break;
        case '\n': out += "\\n"; break;
        case '\r': out += "\\r"; break;
        case '\t': out += "\\t"; break;
        default:
            if (c < 0x20) {
                char buf[8];
                std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                out += buf;
            } else {
                out += ch;
            }
            break;
        }
    }
    return out;
}

bool glob_match(std::string_view pattern, std::string_view value) {
    size_t p = 0;
    size_t v = 0;
    size_t star = std::string_view::npos;
    size_t mark = 0;

    while (v < value.size()) {
        if (p < pattern.size() && (pattern[p] == '?' || pattern[p] == value[v])) {
            ++p;
            ++v;
        } else if (p < pattern.size() && pattern[p] == '*') {
            star = p++;
            mark = v;
        } else if (star != std::string_view::npos) {
            p = star + 1;
            v = ++mark;
        } else {
            return false;
        }
    }
    while (p < pattern.size() && pattern[p] == '*') {
        ++p;
    }
    return p == pattern.size();
}

/* ------------------------------------------------------------------ */
/* Paths                                                               */
/* ------------------------------------------------------------------ */

std::wstring file_name_of(const std::wstring& path) {
    const size_t pos = path.find_last_of(L"\\/");
    return pos == std::wstring::npos ? path : path.substr(pos + 1);
}

std::wstring directory_of(const std::wstring& path) {
    const size_t pos = path.find_last_of(L"\\/");
    return pos == std::wstring::npos ? std::wstring() : path.substr(0, pos);
}

bool starts_with_ci(const std::wstring& text, const std::wstring& prefix) {
    if (text.size() < prefix.size()) {
        return false;
    }
    return CompareStringOrdinal(text.c_str(), static_cast<int>(prefix.size()),
                                prefix.c_str(), static_cast<int>(prefix.size()),
                                TRUE) == CSTR_EQUAL;
}

std::wstring get_windows_dir() {
    wchar_t buffer[MAX_PATH]{};
    const UINT len = GetWindowsDirectoryW(buffer, MAX_PATH);
    if (len == 0 || len >= MAX_PATH) {
        return L"C:\\Windows";
    }
    return std::wstring(buffer, len);
}

bool is_windows_path(const std::wstring& path) {
    const std::wstring lower = lower_wide(path);
    if (starts_with_ci(lower, L"\\systemroot\\") || starts_with_ci(lower, L"\\??\\c:\\windows\\")) {
        return true;
    }
    return starts_with_ci(lower, lower_wide(get_windows_dir()) + L"\\");
}

bool is_suspicious_module_path(const std::wstring& path) {
    if (path.empty()) {
        return true;
    }
    const std::wstring lower = lower_wide(path);
    static const wchar_t* const markers[] = {
        L"\\temp\\", L"\\tmp\\", L"\\downloads\\", L"\\public\\",
        L"\\perflogs\\", L"\\$recycle.bin\\", L"\\windows\\temp\\",
    };
    for (const wchar_t* marker : markers) {
        if (lower.find(marker) != std::wstring::npos) {
            return true;
        }
    }
    return false;
}

std::wstring get_self_path() {
    std::wstring buffer(kMaxPath, L'\0');
    const DWORD len = GetModuleFileNameW(nullptr, buffer.data(),
                                         static_cast<DWORD>(buffer.size()));
    if (len == 0) {
        return {};
    }
    buffer.resize(len);
    return buffer;
}

std::wstring nt_to_dos_path(const std::wstring& path) {
    if (starts_with_ci(path, L"\\SystemRoot\\")) {
        return get_windows_dir() + path.substr(11);
    }
    if (starts_with_ci(path, L"\\??\\")) {
        return path.substr(4);
    }
    if (starts_with_ci(path, L"\\DosDevices\\")) {
        return path.substr(12);
    }
    return path;
}

/* ------------------------------------------------------------------ */
/* Process queries                                                     */
/* ------------------------------------------------------------------ */

std::wstring query_process_path(uint32_t pid) {
    Handle process(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid));
    if (!process) {
        return {};
    }
    std::wstring buffer(32768, L'\0');
    DWORD size = static_cast<DWORD>(buffer.size());
    if (!QueryFullProcessImageNameW(process.get(), 0, buffer.data(), &size)) {
        return {};
    }
    buffer.resize(size);
    return buffer;
}

std::wstring query_process_name(uint32_t pid) {
    const std::wstring path = query_process_path(pid);
    if (!path.empty()) {
        return file_name_of(path);
    }
    Handle snapshot(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
    if (!snapshot) {
        return {};
    }
    PROCESSENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    if (Process32FirstW(snapshot.get(), &entry)) {
        do {
            if (entry.th32ProcessID == pid) {
                return entry.szExeFile;
            }
        } while (Process32NextW(snapshot.get(), &entry));
    }
    return {};
}

std::vector<ProcessEntry> list_processes() {
    std::vector<ProcessEntry> out;
    Handle snapshot(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
    if (!snapshot) {
        return out;
    }
    PROCESSENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    if (Process32FirstW(snapshot.get(), &entry)) {
        do {
            if (entry.th32ProcessID == 0) {
                continue;
            }
            out.push_back({entry.th32ProcessID, entry.szExeFile,
                           entry.th32ParentProcessID});
        } while (Process32NextW(snapshot.get(), &entry));
    }
    return out;
}

std::unordered_set<uint32_t> process_ancestors(uint32_t pid) {
    std::unordered_set<uint32_t> chain;
    std::unordered_map<uint32_t, uint32_t> parents;
    for (const ProcessEntry& entry : list_processes()) {
        parents[entry.pid] = entry.parent_pid;
    }
    uint32_t current = pid;
    for (int depth = 0; depth < 16 && current != 0; ++depth) {
        if (!chain.insert(current).second) {
            break;
        }
        const auto parent = parents.find(current);
        if (parent == parents.end() || parent->second == current) {
            break;
        }
        current = parent->second;
    }
    return chain;
}

bool process_alive(HANDLE process) {
    if (process == nullptr || process == INVALID_HANDLE_VALUE) {
        return false;
    }
    if (WaitForSingleObject(process, 0) != WAIT_TIMEOUT) {
        return false;
    }
    DWORD code = 0;
    return GetExitCodeProcess(process, &code) && code == STILL_ACTIVE;
}

/* ------------------------------------------------------------------ */
/* Time / formatting                                                   */
/* ------------------------------------------------------------------ */

std::string iso8601_now() {
    SYSTEMTIME st{};
    GetSystemTime(&st);
    char buffer[40];
    std::snprintf(buffer, sizeof(buffer),
                  "%04u-%02u-%02uT%02u:%02u:%02u.%03uZ",
                  st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute,
                  st.wSecond, st.wMilliseconds);
    return buffer;
}

uint64_t file_time_now() {
    FILETIME ft{};
    GetSystemTimeAsFileTime(&ft);
    ULARGE_INTEGER value{};
    value.LowPart = ft.dwLowDateTime;
    value.HighPart = ft.dwHighDateTime;
    return value.QuadPart;
}

std::string hex_u64(uint64_t value) {
    char buffer[32];
    std::snprintf(buffer, sizeof(buffer), "0x%llX",
                  static_cast<unsigned long long>(value));
    return buffer;
}

std::string hex_string(const uint8_t* data, size_t size) {
    static const char* const digits = "0123456789abcdef";
    std::string out;
    out.resize(size * 2);
    for (size_t i = 0; i < size; ++i) {
        out[i * 2] = digits[data[i] >> 4];
        out[i * 2 + 1] = digits[data[i] & 0x0F];
    }
    return out;
}

std::string access_mask_string(uint32_t mask) {
    struct Bit {
        uint32_t value;
        const char* name;
    };
    static const Bit bits[] = {
        {0x0001, "PROCESS_TERMINATE"},
        {0x0002, "PROCESS_CREATE_THREAD"},
        {0x0004, "PROCESS_SET_SESSIONID"},
        {0x0008, "PROCESS_VM_OPERATION"},
        {0x0010, "PROCESS_VM_READ"},
        {0x0020, "PROCESS_VM_WRITE"},
        {0x0040, "PROCESS_DUP_HANDLE"},
        {0x0080, "PROCESS_CREATE_PROCESS"},
        {0x0100, "PROCESS_SET_QUOTA"},
        {0x0200, "PROCESS_SET_INFORMATION"},
        {0x0400, "PROCESS_QUERY_INFORMATION"},
        {0x0800, "PROCESS_SUSPEND_RESUME"},
        {0x1000, "PROCESS_QUERY_LIMITED_INFORMATION"},
        {0x2000, "PROCESS_SET_LIMITED_INFORMATION"},
        {0x10000, "DELETE"},
        {0x20000, "READ_CONTROL"},
        {0x40000, "WRITE_DAC"},
        {0x80000, "WRITE_OWNER"},
        {0x100000, "SYNCHRONIZE"},
    };
    std::string out;
    for (const Bit& bit : bits) {
        if (mask & bit.value) {
            if (!out.empty()) {
                out += "|";
            }
            out += bit.name;
        }
    }
    if (out.empty()) {
        out = hex_u64(mask);
    } else if (mask & ~0x1FFFFFu) {
        out += "|" + hex_u64(mask & ~0x1FFFFFu);
    }
    return out;
}

std::wstring guid_string() {
    uint8_t bytes[16]{};
    if (BCryptGenRandom(nullptr, bytes, sizeof(bytes),
                        BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
        const uint64_t now = file_time_now();
        std::memcpy(bytes, &now, sizeof(now));
    }
    bytes[6] = static_cast<uint8_t>((bytes[6] & 0x0F) | 0x40);
    bytes[8] = static_cast<uint8_t>((bytes[8] & 0x3F) | 0x80);

    wchar_t buffer[40];
    std::swprintf(buffer, 40,
                  L"%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X",
                  bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5],
                  bytes[6], bytes[7], bytes[8], bytes[9], bytes[10], bytes[11],
                  bytes[12], bytes[13], bytes[14], bytes[15]);
    return buffer;
}

/* ------------------------------------------------------------------ */
/* SHA-256                                                             */
/* ------------------------------------------------------------------ */

Sha256::Sha256() {
    if (BCryptOpenAlgorithmProvider(&alg_, BCRYPT_SHA256_ALGORITHM,
                                    nullptr, 0) != 0) {
        return;
    }
    DWORD object_len = 0;
    DWORD result_len = 0;
    if (BCryptGetProperty(alg_, BCRYPT_OBJECT_LENGTH,
                          reinterpret_cast<PUCHAR>(&object_len),
                          sizeof(object_len), &result_len, 0) != 0) {
        return;
    }
    if (BCryptGetProperty(alg_, BCRYPT_HASH_LENGTH,
                          reinterpret_cast<PUCHAR>(&hash_len_),
                          sizeof(hash_len_), &result_len, 0) != 0 ||
        hash_len_ != 32) {
        return;
    }
    object_.resize(object_len);
    ok_ = reset();
}

Sha256::~Sha256() {
    if (hash_ != nullptr) {
        BCryptDestroyHash(hash_);
    }
    if (alg_ != nullptr) {
        BCryptCloseAlgorithmProvider(alg_, 0);
    }
}

bool Sha256::reset() {
    if (hash_ != nullptr) {
        BCryptDestroyHash(hash_);
        hash_ = nullptr;
    }
    if (alg_ == nullptr || object_.empty()) {
        ok_ = false;
        return false;
    }
    const NTSTATUS status = BCryptCreateHash(alg_, &hash_, object_.data(),
                                             static_cast<ULONG>(object_.size()),
                                             nullptr, 0, 0);
    ok_ = (status == 0);
    return ok_;
}

bool Sha256::update(const void* data, size_t size) {
    if (!ok_ || hash_ == nullptr) {
        return false;
    }
    const auto* bytes = static_cast<const uint8_t*>(data);
    size_t offset = 0;
    while (offset < size) {
        const size_t chunk = std::min<size_t>(size - offset, 0x40000000);
        if (BCryptHashData(hash_, const_cast<PUCHAR>(bytes + offset),
                           static_cast<ULONG>(chunk), 0) != 0) {
            ok_ = false;
            return false;
        }
        offset += chunk;
    }
    return true;
}

std::array<uint8_t, 32> Sha256::finish() {
    std::array<uint8_t, 32> digest{};
    if (!ok_ || hash_ == nullptr) {
        return digest;
    }
    if (BCryptFinishHash(hash_, digest.data(), 32, 0) != 0) {
        ok_ = false;
        return digest;
    }
    BCryptDestroyHash(hash_);
    hash_ = nullptr;
    return digest;
}

std::string sha256_hex(const void* data, size_t size) {
    Sha256 hash;
    if (!hash.ok() || !hash.update(data, size)) {
        return {};
    }
    const std::array<uint8_t, 32> digest = hash.finish();
    return hex_string(digest.data(), digest.size());
}

bool MappedFile::open(const std::wstring& path) {
    close();
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ,
                              FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                              nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        return false;
    }
    file_.reset(file);

    LARGE_INTEGER size{};
    if (!GetFileSizeEx(file_.get(), &size) || size.QuadPart <= 0) {
        close();
        return false;
    }
    if (static_cast<uint64_t>(size.QuadPart) > static_cast<uint64_t>(SIZE_MAX)) {
        close();
        return false;
    }

    HANDLE mapping = CreateFileMappingW(file_.get(), nullptr, PAGE_READONLY,
                                        0, 0, nullptr);
    if (mapping == nullptr) {
        close();
        return false;
    }
    mapping_.reset(mapping);

    view_ = static_cast<const uint8_t*>(MapViewOfFile(mapping_.get(),
                                                      FILE_MAP_READ, 0, 0, 0));
    if (view_ == nullptr) {
        close();
        return false;
    }
    size_ = static_cast<size_t>(size.QuadPart);
    return true;
}

void MappedFile::close() {
    if (view_ != nullptr) {
        UnmapViewOfFile(view_);
        view_ = nullptr;
    }
    size_ = 0;
    mapping_.reset();
    file_.reset();
}

std::string sha256_file(const std::wstring& path, uint64_t max_size) {
    MappedFile file;
    if (!file.open(path) || file.size() > max_size) {
        return {};
    }
    return sha256_hex(file.data(), file.size());
}

/* ------------------------------------------------------------------ */
/* PE parsing                                                          */
/* ------------------------------------------------------------------ */

bool PeView::in_bounds(uint32_t offset, uint32_t length) const {
    return offset <= size_ && length <= size_ - offset;
}

const char* PeView::bounded_string(uint32_t offset) const {
    if (offset >= size_) {
        return nullptr;
    }
    const void* found = std::memchr(data_ + offset, 0, size_ - offset);
    return found == nullptr ? nullptr : reinterpret_cast<const char*>(data_ + offset);
}

bool PeView::parse(const uint8_t* data, size_t size) {
    data_ = data;
    size_ = size;
    sections_.clear();
    valid_ = false;

    if (data == nullptr || size < sizeof(IMAGE_DOS_HEADER)) {
        return false;
    }
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(data);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew < 0) {
        return false;
    }
    const size_t nt_offset = static_cast<size_t>(dos->e_lfanew);
    if (nt_offset + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER) > size) {
        return false;
    }
    const auto* signature = reinterpret_cast<const DWORD*>(data + nt_offset);
    if (*signature != IMAGE_NT_SIGNATURE) {
        return false;
    }
    const auto* file_header = reinterpret_cast<const IMAGE_FILE_HEADER*>(
        data + nt_offset + sizeof(DWORD));
    if (file_header->SizeOfOptionalHeader < sizeof(IMAGE_OPTIONAL_HEADER64)) {
        return false;
    }
    const size_t optional_offset = nt_offset + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER);
    if (optional_offset + sizeof(IMAGE_OPTIONAL_HEADER64) > size) {
        return false;
    }
    const auto* optional = reinterpret_cast<const IMAGE_OPTIONAL_HEADER64*>(
        data + optional_offset);
    if (optional->Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        return false;
    }

    size_of_image_ = optional->SizeOfImage;
    image_base_ = optional->ImageBase;
    export_rva_ = 0;
    export_size_ = 0;
    import_rva_ = 0;
    import_size_ = 0;
    if (optional->NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_EXPORT) {
        export_rva_ = optional->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
        export_size_ = optional->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size;
    }
    if (optional->NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_IMPORT) {
        import_rva_ = optional->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
        import_size_ = optional->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size;
    }

    const size_t section_offset = optional_offset + file_header->SizeOfOptionalHeader;
    const size_t section_count = file_header->NumberOfSections;
    if (section_count > 128 ||
        section_offset + section_count * sizeof(IMAGE_SECTION_HEADER) > size) {
        return false;
    }
    const auto* sections = reinterpret_cast<const IMAGE_SECTION_HEADER*>(
        data + section_offset);
    sections_.reserve(section_count);
    for (size_t i = 0; i < section_count; ++i) {
        PeSection info;
        char name[9]{};
        std::memcpy(name, sections[i].Name, 8);
        info.name = name;
        info.virtual_address = sections[i].VirtualAddress;
        info.virtual_size = sections[i].Misc.VirtualSize;
        info.raw_offset = sections[i].PointerToRawData;
        info.raw_size = sections[i].SizeOfRawData;
        info.characteristics = sections[i].Characteristics;
        sections_.push_back(std::move(info));
    }

    valid_ = true;
    return true;
}

const PeSection* PeView::section_for_rva(uint32_t rva) const {
    for (const PeSection& section : sections_) {
        const uint64_t span = std::max<uint64_t>(section.virtual_size,
                                                 section.raw_size);
        if (rva >= section.virtual_address &&
            static_cast<uint64_t>(rva) < static_cast<uint64_t>(section.virtual_address) + span) {
            return &section;
        }
    }
    return nullptr;
}

uint32_t PeView::rva_to_offset(uint32_t rva) const {
    if (rva == 0) {
        return 0;
    }
    const PeSection* section = section_for_rva(rva);
    if (section == nullptr) {
        return 0;
    }
    const uint32_t delta = rva - section->virtual_address;
    if (delta >= section->raw_size) {
        return 0;
    }
    const uint64_t offset = static_cast<uint64_t>(section->raw_offset) + delta;
    if (offset >= size_ || offset > 0xFFFFFFFFull) {
        return 0;
    }
    return static_cast<uint32_t>(offset);
}

uint32_t PeView::export_rva(const char* name) const {
    if (!valid_ || export_rva_ == 0 || export_size_ == 0 ||
        !in_bounds(export_rva_, sizeof(IMAGE_EXPORT_DIRECTORY))) {
        return 0;
    }
    const auto* directory = reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(
        data_ + export_rva_);
    if (directory->NumberOfNames > 65535 || directory->NumberOfFunctions > 65535) {
        return 0;
    }
    const uint32_t names_offset = rva_to_offset(directory->AddressOfNames);
    const uint32_t ordinals_offset = rva_to_offset(directory->AddressOfNameOrdinals);
    const uint32_t functions_offset = rva_to_offset(directory->AddressOfFunctions);
    if (names_offset == 0 || ordinals_offset == 0 || functions_offset == 0) {
        return 0;
    }

    for (uint32_t i = 0; i < directory->NumberOfNames; ++i) {
        if (!in_bounds(names_offset + i * 4, 4) ||
            !in_bounds(ordinals_offset + i * 2, 2)) {
            return 0;
        }
        const uint32_t name_rva = *reinterpret_cast<const uint32_t*>(
            data_ + names_offset + i * 4);
        const uint32_t name_offset = rva_to_offset(name_rva);
        if (name_offset == 0) {
            continue;
        }
        const char* candidate = bounded_string(name_offset);
        if (candidate == nullptr || std::strcmp(candidate, name) != 0) {
            continue;
        }
        const uint16_t ordinal = *reinterpret_cast<const uint16_t*>(
            data_ + ordinals_offset + i * 2);
        if (ordinal >= directory->NumberOfFunctions) {
            return 0;
        }
        if (!in_bounds(functions_offset + ordinal * 4, 4)) {
            return 0;
        }
        const uint32_t function_rva = *reinterpret_cast<const uint32_t*>(
            data_ + functions_offset + ordinal * 4);
        // Forwarded exports live inside the export directory; skip them.
        if (function_rva >= export_rva_ &&
            function_rva < export_rva_ + export_size_) {
            return 0;
        }
        return function_rva;
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* Authenticode                                                        */
/* ------------------------------------------------------------------ */

namespace {

std::wstring signer_from_state(WINTRUST_DATA& data) {
    if (data.hWVTStateData == nullptr) {
        return {};
    }
    CRYPT_PROVIDER_DATA* provider =
        WTHelperProvDataFromStateData(data.hWVTStateData);
    if (provider == nullptr) {
        return {};
    }
    CRYPT_PROVIDER_SGNR* signer =
        WTHelperGetProvSignerFromChain(provider, 0, FALSE, 0);
    if (signer == nullptr) {
        return {};
    }
    CRYPT_PROVIDER_CERT* cert =
        WTHelperGetProvCertFromChain(signer, 0);
    if (cert == nullptr || cert->pCert == nullptr) {
        return {};
    }
    const DWORD needed = CertGetNameStringW(cert->pCert,
                                            CERT_NAME_SIMPLE_DISPLAY_TYPE,
                                            0, nullptr, nullptr, 0);
    if (needed <= 1) {
        return {};
    }
    std::wstring name(needed, L'\0');
    const DWORD written = CertGetNameStringW(cert->pCert,
                                             CERT_NAME_SIMPLE_DISPLAY_TYPE,
                                             0, nullptr, name.data(), needed);
    if (written <= 1) {
        return {};
    }
    name.resize(written - 1);
    return name;
}

void close_trust(WINTRUST_DATA& data) {
    if (data.hWVTStateData != nullptr) {
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        GUID policy = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        WinVerifyTrust(nullptr, &policy, &data);
        data.hWVTStateData = nullptr;
    }
}

} // namespace

SigResult verify_signature_uncached(const std::wstring& path) {
    SigResult result;
    result.checked = true;

    WINTRUST_FILE_INFO file_info{};
    file_info.cbStruct = sizeof(file_info);
    file_info.pcwszFilePath = path.c_str();

    WINTRUST_DATA data{};
    data.cbStruct = sizeof(data);
    data.dwUIChoice = WTD_UI_NONE;
    data.fdwRevocationChecks = WTD_REVOKE_NONE;
    data.dwUnionChoice = WTD_CHOICE_FILE;
    data.pFile = &file_info;
    data.dwStateAction = WTD_STATEACTION_VERIFY;
    data.dwProvFlags = WTD_REVOCATION_CHECK_NONE;

    GUID policy = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    LONG status = WinVerifyTrust(nullptr, &policy, &data);
    if (status == ERROR_SUCCESS) {
        result.signed_ok = true;
        result.signer = signer_from_state(data);
        close_trust(data);
        return result;
    }
    close_trust(data);

    if (status != TRUST_E_NOSIGNATURE &&
        status != TRUST_E_SUBJECT_FORM_UNKNOWN &&
        status != TRUST_E_PROVIDER_UNKNOWN) {
        result.error = L"trust status " + std::to_wstring(status);
        return result;
    }

    // No embedded signature: try the machine catalog store.
    Handle file(CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ,
                            nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
    if (!file) {
        result.error = L"cannot open for catalog check";
        return result;
    }

    HCATADMIN admin = nullptr;
    if (!CryptCATAdminAcquireContext2(&admin, nullptr, BCRYPT_SHA256_ALGORITHM,
                                      nullptr, 0)) {
        result.error = L"catalog admin unavailable";
        return result;
    }

    DWORD hash_len = 0;
    if (!CryptCATAdminCalcHashFromFileHandle2(admin, file.get(), &hash_len,
                                              nullptr, 0) ||
        hash_len == 0) {
        CryptCATAdminReleaseContext(admin, 0);
        result.error = L"catalog hash failed";
        return result;
    }
    std::vector<uint8_t> hash(hash_len);
    if (!CryptCATAdminCalcHashFromFileHandle2(admin, file.get(), &hash_len,
                                              hash.data(), 0)) {
        CryptCATAdminReleaseContext(admin, 0);
        result.error = L"catalog hash failed";
        return result;
    }
    hash.resize(hash_len);

    HCATINFO catalog = CryptCATAdminEnumCatalogFromHash(admin, hash.data(),
                                                        hash_len, 0, nullptr);
    if (catalog == nullptr) {
        CryptCATAdminReleaseContext(admin, 0);
        result.error = L"not catalog signed";
        return result;
    }

    CATALOG_INFO catalog_info{};
    catalog_info.cbStruct = sizeof(catalog_info);
    if (!CryptCATCatalogInfoFromContext(catalog, &catalog_info, 0)) {
        CryptCATAdminReleaseCatalogContext(admin, catalog, 0);
        CryptCATAdminReleaseContext(admin, 0);
        result.error = L"catalog info failed";
        return result;
    }

    std::string tag = hex_string(hash.data(), hash.size());
    std::transform(tag.begin(), tag.end(), tag.begin(),
                   [](unsigned char c) { return static_cast<char>(std::toupper(c)); });
    const std::wstring wide_tag = to_wide(tag);

    WINTRUST_CATALOG_INFO cat_info{};
    cat_info.cbStruct = sizeof(cat_info);
    cat_info.pcwszCatalogFilePath = catalog_info.wszCatalogFile;
    cat_info.pcwszMemberTag = wide_tag.c_str();
    cat_info.pcwszMemberFilePath = path.c_str();
    cat_info.hMemberFile = file.get();
    cat_info.pbCalculatedFileHash = hash.data();
    cat_info.cbCalculatedFileHash = hash_len;

    WINTRUST_DATA cat_data{};
    cat_data.cbStruct = sizeof(cat_data);
    cat_data.dwUIChoice = WTD_UI_NONE;
    cat_data.fdwRevocationChecks = WTD_REVOKE_NONE;
    cat_data.dwUnionChoice = WTD_CHOICE_CATALOG;
    cat_data.pCatalog = &cat_info;
    cat_data.dwStateAction = WTD_STATEACTION_VERIFY;
    cat_data.dwProvFlags = WTD_REVOCATION_CHECK_NONE;

    status = WinVerifyTrust(nullptr, &policy, &cat_data);
    if (status == ERROR_SUCCESS) {
        result.signed_ok = true;
        result.signer = signer_from_state(cat_data);
    } else {
        result.error = L"catalog trust status " + std::to_wstring(status);
    }
    close_trust(cat_data);

    CryptCATAdminReleaseCatalogContext(admin, catalog, 0);
    CryptCATAdminReleaseContext(admin, 0);
    return result;
}

namespace {

std::wstring cache_key(const std::wstring& path) {
    std::wstring key = lower_wide(path);
    WIN32_FILE_ATTRIBUTE_DATA attributes{};
    if (GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &attributes)) {
        ULARGE_INTEGER size{};
        size.LowPart = attributes.nFileSizeLow;
        size.HighPart = attributes.nFileSizeHigh;
        key += L"|";
        key += std::to_wstring(size.QuadPart);
        key += L"|";
        key += std::to_wstring(attributes.ftLastWriteTime.dwLowDateTime);
        key += L":";
        key += std::to_wstring(attributes.ftLastWriteTime.dwHighDateTime);
    }
    return key;
}

} // namespace

const SigResult& SignatureCache::get(const std::wstring& path) {
    const std::wstring key = cache_key(path);
    const auto found = cache_.find(key);
    if (found != cache_.end()) {
        return found->second;
    }
    const auto inserted = cache_.emplace(key, verify_signature_uncached(path));
    return inserted.first->second;
}

const std::string& SignatureCache::file_hash(const std::wstring& path) {
    const std::wstring key = cache_key(path);
    const auto found = hashes_.find(key);
    if (found != hashes_.end()) {
        return found->second;
    }
    const auto inserted = hashes_.emplace(key, sha256_file(path, 512ull << 20));
    return inserted.first->second;
}

/* ------------------------------------------------------------------ */
/* NT entry points                                                     */
/* ------------------------------------------------------------------ */

const NtApi& NtApi::get() {
    static const NtApi api = [] {
        NtApi value;
        HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
        if (ntdll != nullptr) {
            value.query_process = reinterpret_cast<NtQueryInformationProcessFn>(
                GetProcAddress(ntdll, "NtQueryInformationProcess"));
            value.query_system = reinterpret_cast<NtQuerySystemInformationFn>(
                GetProcAddress(ntdll, "NtQuerySystemInformation"));
            value.query_thread = reinterpret_cast<NtQueryInformationThreadFn>(
                GetProcAddress(ntdll, "NtQueryInformationThread"));
        }
        return value;
    }();
    return api;
}

std::optional<uint64_t> query_peb_address(HANDLE process) {
    const NtApi& api = NtApi::get();
    if (api.query_process == nullptr || process == nullptr) {
        return std::nullopt;
    }
    PROCESS_BASIC_INFORMATION info{};
    ULONG returned = 0;
    const LONG status = api.query_process(process, 0, &info, sizeof(info), &returned);
    if (!nt_ok(status) || info.PebBaseAddress == nullptr) {
        return std::nullopt;
    }
    return reinterpret_cast<uint64_t>(info.PebBaseAddress);
}

} // namespace phx
