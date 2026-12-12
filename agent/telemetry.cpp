/* telemetry.cpp — append-only JSONL evidence plus optional HTTPS shipment. */
#include "telemetry.h"

#include <winhttp.h>

namespace phx {

namespace {

struct InternetHandle {
    HINTERNET value = nullptr;
    ~InternetHandle() {
        if (value != nullptr) {
            WinHttpCloseHandle(value);
        }
    }
    InternetHandle() = default;
    explicit InternetHandle(HINTERNET handle) : value(handle) {}
    InternetHandle(const InternetHandle&) = delete;
    InternetHandle& operator=(const InternetHandle&) = delete;
    explicit operator bool() const { return value != nullptr; }
};

std::string finding_payload(const Finding& finding) {
    std::ostringstream out;
    out << "\"finding\":{"
        << "\"rule_id\":\"" << json_escape(finding.rule_id) << "\","
        << "\"category\":\"" << json_escape(finding.category) << "\","
        << "\"severity\":" << finding.severity << ","
        << "\"confidence\":" << finding.confidence << ","
        << "\"weight\":" << finding.weight() << ","
        << "\"host_scope\":" << (finding.host_scope ? "true" : "false") << ","
        << "\"subject\":\"" << json_escape(finding.subject) << "\","
        << "\"detail\":\"" << json_escape(finding.detail) << "\","
        << "\"evidence\":{";
    bool first = true;
    for (const auto& [key, value] : finding.evidence) {
        if (!first) {
            out << ",";
        }
        first = false;
        out << "\"" << json_escape(key) << "\":\"" << json_escape(value) << "\"";
    }
    out << "}}";
    return out.str();
}

} // namespace

Telemetry::Telemetry(const Options& options, std::wstring session,
                     std::wstring target)
    : options_(options), session_(std::move(session)), target_(std::move(target)) {}

Telemetry::~Telemetry() {
    close();
}

bool Telemetry::open(std::wstring& error) {
    if (!options_.report_path.empty()) {
        report_.open(std::filesystem::path(options_.report_path),
                     std::ios::out | std::ios::app | std::ios::binary);
        if (!report_) {
            error = L"cannot open report file: " + options_.report_path;
        } else {
            report_.flush();
        }
    }
    opened_ = report_.is_open() || !options_.webhook.empty();
    return opened_;
}

std::string Telemetry::envelope(std::string_view type,
                                std::string_view payload) const {
    std::ostringstream out;
    out << "{\"schema\":\"phalanx.event/1\""
        << ",\"session\":\"" << json_escape(to_utf8(session_)) << "\""
        << ",\"ts\":\"" << iso8601_now() << "\""
        << ",\"target\":\"" << json_escape(to_utf8(target_)) << "\""
        << ",\"target_pid\":" << options_.target_pid
        << ",\"player\":\"" << json_escape(to_utf8(options_.player_id)) << "\""
        << ",\"type\":\"" << type << "\"";
    if (!payload.empty()) {
        out << "," << payload;
    }
    out << "}";
    return out.str();
}

void Telemetry::append_line(const std::string& line) {
    if (report_.is_open()) {
        report_ << line << '\n';
        report_.flush();
    }
}

bool Telemetry::emit(const Finding& finding) {
    const std::string key = finding.key();
    if (seen_.find(key) != seen_.end()) {
        return false;
    }
    seen_.insert(key);
    if (seen_.size() > 100000) {
        seen_.clear();
        seen_.insert(key);
    }

    const std::string line = envelope("finding", finding_payload(finding));
    append_line(line);
    if (pending_.size() < 1000) {
        pending_.push_back(line);
    }
    ++new_findings_;
    // Host-wide observations only influence enforcement when they are a
    // direct tool signature (Cheat Engine, Frida, a known driver, ...).
    // Unsigned portable apps elsewhere on the machine are reported for
    // context but must not terminate the protected game.
    if (!finding.host_scope || finding.severity >= 4) {
        risk_score_ += finding.weight();
    }
    return true;
}

void Telemetry::emit_scan_summary(uint64_t scanned_processes, int new_findings,
                                  double elapsed_ms) {
    std::ostringstream payload;
    payload << "\"scan\":{\"processes\":" << scanned_processes
            << ",\"new_findings\":" << new_findings
            << ",\"duration_ms\":" << static_cast<uint64_t>(elapsed_ms) << "}";
    const std::string line = envelope("scan", payload.str());
    append_line(line);
    if (pending_.size() < 1000) {
        pending_.push_back(line);
    }
}

void Telemetry::emit_action(const std::string& action,
                            const std::string& reason) {
    std::ostringstream payload;
    payload << "\"action\":{\"name\":\"" << json_escape(action)
            << "\",\"reason\":\"" << json_escape(reason) << "\"}";
    const std::string line = envelope("action", payload.str());
    append_line(line);
    pending_.push_back(line);
}

bool Telemetry::ship(const std::string& body) {
    if (options_.webhook.empty()) {
        return false;
    }

    URL_COMPONENTS components{};
    components.dwStructSize = sizeof(components);
    components.dwHostNameLength = static_cast<DWORD>(-1);
    components.dwUrlPathLength = static_cast<DWORD>(-1);
    components.dwExtraInfoLength = static_cast<DWORD>(-1);
    if (!WinHttpCrackUrl(options_.webhook.c_str(),
                         static_cast<DWORD>(options_.webhook.size()), 0,
                         &components)) {
        return false;
    }
    const std::wstring host(components.lpszHostName, components.dwHostNameLength);
    std::wstring path(components.lpszUrlPath, components.dwUrlPathLength);
    if (components.dwExtraInfoLength > 0) {
        path.append(components.lpszExtraInfo, components.dwExtraInfoLength);
    }
    const bool secure = components.nScheme == INTERNET_SCHEME_HTTPS;

    InternetHandle session(WinHttpOpen(L"Phalanx/1.0",
                                       WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                                       WINHTTP_NO_PROXY_NAME,
                                       WINHTTP_NO_PROXY_BYPASS, 0));
    if (!session) {
        return false;
    }
    WinHttpSetTimeouts(session.value, 3000, 3000, 3000, 3000);

    InternetHandle connect(WinHttpConnect(session.value, host.c_str(),
                                          components.nPort, 0));
    if (!connect) {
        return false;
    }
    InternetHandle request(WinHttpOpenRequest(
        connect.value, L"POST", path.c_str(), nullptr, WINHTTP_NO_REFERER,
        WINHTTP_DEFAULT_ACCEPT_TYPES, secure ? WINHTTP_FLAG_SECURE : 0));
    if (!request) {
        return false;
    }

    std::wstring headers = L"Content-Type: application/json\r\n";
    if (!options_.server_token.empty()) {
        headers += L"Authorization: Bearer " + options_.server_token + L"\r\n";
    }
    if (!WinHttpSendRequest(request.value, headers.c_str(),
                            static_cast<DWORD>(-1),
                            const_cast<char*>(body.data()),
                            static_cast<DWORD>(body.size()),
                            static_cast<DWORD>(body.size()), 0)) {
        return false;
    }
    if (!WinHttpReceiveResponse(request.value, nullptr)) {
        return false;
    }
    DWORD status = 0;
    DWORD status_size = sizeof(status);
    if (!WinHttpQueryHeaders(request.value,
                             WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                             WINHTTP_HEADER_NAME_BY_INDEX, &status, &status_size,
                             WINHTTP_NO_HEADER_INDEX)) {
        return false;
    }

    char discard[4096];
    DWORD read = 0;
    while (WinHttpReadData(request.value, discard, sizeof(discard), &read) && read > 0) {
        // Drain the response so the connection can be reused.
    }
    return status >= 200 && status < 300;
}

void Telemetry::flush_batch() {
    if (pending_.empty() || options_.webhook.empty()) {
        return;
    }
    std::ostringstream body;
    body << "{\"events\":[";
    for (size_t i = 0; i < pending_.size(); ++i) {
        if (i != 0) {
            body << ",";
        }
        body << pending_[i];
    }
    body << "]}";
    if (ship(body.str())) {
        pending_.clear();
    } else if (pending_.size() > 500) {
        pending_.erase(pending_.begin(), pending_.begin() +
                       static_cast<std::ptrdiff_t>(pending_.size() - 500));
    }
}

void Telemetry::close() {
    if (!opened_) {
        return;
    }
    flush_batch();
    if (report_.is_open()) {
        report_.flush();
        report_.close();
    }
    opened_ = false;
}

} // namespace phx
