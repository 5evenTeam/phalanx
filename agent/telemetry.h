/* telemetry.h — JSONL evidence log and optional WinHTTP shipment. */
#pragma once

#include "common.h"

namespace phx {

class Telemetry {
public:
    Telemetry(const Options& options, std::wstring session, std::wstring target);
    ~Telemetry();

    bool open(std::wstring& error);
    bool emit(const Finding& finding);
    void emit_scan_summary(uint64_t scanned_processes, int new_findings,
                           double elapsed_ms);
    void emit_action(const std::string& action, const std::string& reason);
    void flush_batch();
    void close();

    size_t new_findings() const { return new_findings_; }
    int risk_score() const { return risk_score_; }

private:
    std::string envelope(std::string_view type, std::string_view payload) const;
    void append_line(const std::string& line);
    bool ship(const std::string& body);

    Options options_;
    std::wstring session_;
    std::wstring target_;
    std::ofstream report_;
    std::vector<std::string> pending_;
    std::unordered_set<std::string> seen_;
    size_t new_findings_ = 0;
    int risk_score_ = 0;
    bool opened_ = false;
};

} // namespace phx
