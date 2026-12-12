/* rules.cpp — signature and allowlist database for the Phalanx agent.
 * Format: TSV, one rule per line:
 *   kind <TAB> pattern <TAB> severity(1-5) <TAB> confidence(1-100) <TAB> description
 * Kinds: process, module, driver, hash, path, allow-process, allow-module,
 *        allow-signer, allow-path. '#' starts a comment. */
#include "common.h"

#include <fstream>

namespace phx {

namespace {

std::optional<RuleKind> parse_kind(std::string kind) {
    kind = lower_ascii(std::move(kind));
    if (kind == "process") return RuleKind::Process;
    if (kind == "module") return RuleKind::Module;
    if (kind == "driver") return RuleKind::Driver;
    if (kind == "hash") return RuleKind::Hash;
    if (kind == "path") return RuleKind::Path;
    if (kind == "allow-process") return RuleKind::AllowProcess;
    if (kind == "allow-module") return RuleKind::AllowModule;
    if (kind == "allow-signer") return RuleKind::AllowSigner;
    if (kind == "allow-path") return RuleKind::AllowPath;
    return std::nullopt;
}

void add_rule(std::vector<Rule>& rules, RuleKind kind, std::string pattern,
              int severity, int confidence, std::string description) {
    Rule rule;
    rule.kind = kind;
    rule.pattern = lower_ascii(std::move(pattern));
    rule.severity = std::clamp(severity, 1, 5);
    rule.confidence = std::clamp(confidence, 1, 100);
    rule.description = std::move(description);
    rules.push_back(std::move(rule));
}

} // namespace

void Rules::add_defaults() {
    // The shipped detections.tsv extends this set. These defaults keep the
    // agent useful even when launched without its rules directory.
    const RuleKind process = RuleKind::Process;
    add_rule(rules_, process, "cheatengine-x86_64.exe", 5, 95, "Cheat Engine");
    add_rule(rules_, process, "cheatengine.exe", 5, 95, "Cheat Engine");
    add_rule(rules_, process, "cheatengine-x86_64.*", 4, 90, "Cheat Engine component");
    add_rule(rules_, process, "x64dbg.exe", 3, 80, "x64dbg debugger");
    add_rule(rules_, process, "x32dbg.exe", 3, 80, "x32dbg debugger");
    add_rule(rules_, process, "ollydbg.exe", 4, 85, "OllyDbg debugger");
    add_rule(rules_, process, "windbg.exe", 3, 70, "WinDbg debugger");
    add_rule(rules_, process, "scylla.exe", 4, 85, "Scylla import reconstructor");
    add_rule(rules_, process, "scylla_x64.exe", 4, 85, "Scylla import reconstructor");
    add_rule(rules_, process, "processhacker.exe", 3, 65, "Process Hacker");
    add_rule(rules_, process, "systeminformer.exe", 3, 65, "System Informer");
    add_rule(rules_, process, "frida-server.exe", 5, 95, "Frida instrumentation server");
    add_rule(rules_, process, "frida-helper.exe", 4, 85, "Frida helper");
    add_rule(rules_, process, "extreme injector*.exe", 4, 90, "DLL injector");
    add_rule(rules_, process, "ida64.exe", 2, 50, "IDA Pro");
    add_rule(rules_, process, "ida.exe", 2, 50, "IDA Pro");

    add_rule(rules_, RuleKind::Module, "frida-agent.dll", 5, 95, "Frida agent");
    add_rule(rules_, RuleKind::Module, "frida-gadget.dll", 5, 95, "Frida gadget");
    add_rule(rules_, RuleKind::Module, "frida-agent-64.dll", 5, 95, "Frida agent");
    add_rule(rules_, RuleKind::Module, "speedhack*.dll", 4, 90, "Speedhack module");
    add_rule(rules_, RuleKind::Module, "cheatengine*.dll", 4, 85, "Cheat Engine module");
    add_rule(rules_, RuleKind::Module, "dbk*.dll", 3, 70, "Cheat Engine support module");

    // Known vulnerable drivers abused for bring-your-own-vulnerable-driver
    // (BYOVD) attacks. Filename matching is a first pass; kernel_scan.cpp also
    // checks the authenticode chain of every loaded driver.
    const RuleKind driver = RuleKind::Driver;
    add_rule(rules_, driver, "iqvw64e.sys", 5, 95, "Intel network diagnostics (CVE-2015-2291)");
    add_rule(rules_, driver, "gdrv.sys", 5, 95, "Gigabyte driver (arbitrary physical memory)");
    add_rule(rules_, driver, "rtcore64.sys", 5, 95, "MSI Afterburner RTCore64 (CVE-2019-16098)");
    add_rule(rules_, driver, "msio64.sys", 5, 90, "MSI IO driver");
    add_rule(rules_, driver, "msio32.sys", 5, 90, "MSI IO driver");
    add_rule(rules_, driver, "kprocesshacker.sys", 5, 90, "Process Hacker kernel driver");
    add_rule(rules_, driver, "winio64.sys", 5, 90, "WinIO port I/O driver");
    add_rule(rules_, driver, "winio32.sys", 5, 90, "WinIO port I/O driver");
    add_rule(rules_, driver, "winring0.sys", 5, 90, "WinRing0 port I/O driver");
    add_rule(rules_, driver, "winring0x64.sys", 5, 90, "WinRing0 port I/O driver");
    add_rule(rules_, driver, "dbk64.sys", 5, 95, "Cheat Engine kernel driver");
    add_rule(rules_, driver, "dbk32.sys", 5, 95, "Cheat Engine kernel driver");
    add_rule(rules_, driver, "physmem.sys", 5, 90, "Physical memory driver");
    add_rule(rules_, driver, "dbutil_2_3.sys", 5, 95, "Dell BIOS utility (CVE-2021-21551)");
    add_rule(rules_, driver, "ene.sys", 4, 85, "ENE Technology driver (CVE-2018-4183)");
    add_rule(rules_, driver, "asusio.sys", 4, 85, "ASUS IO driver");
    add_rule(rules_, driver, "asusio2.sys", 4, 85, "ASUS IO driver");
    add_rule(rules_, driver, "asio.sys", 4, 85, "ASUS IO driver");
    add_rule(rules_, driver, "asio2.sys", 4, 85, "ASUS IO driver");
    add_rule(rules_, driver, "nvoclock.sys", 4, 80, "NVIDIA clock driver");
    add_rule(rules_, driver, "atszio.sys", 4, 80, "ATI/AMD IO driver");
    add_rule(rules_, driver, "gpcidrv.sys", 4, 80, "Gigabyte IO driver");
    add_rule(rules_, driver, "semav6msr64.sys", 4, 80, "MSR access driver");
    add_rule(rules_, driver, "speedfan.sys", 4, 80, "SpeedFan driver");
    add_rule(rules_, driver, "cpuz*.sys", 3, 60, "CPU-Z hardware access driver");

    // Overlay and capture software legitimately holds handles to game
    // processes. They are reported at low confidence if they ask for write
    // access; presence alone is allowed.
    add_rule(rules_, RuleKind::AllowProcess, "steam.exe", 0, 0, "Steam");
    add_rule(rules_, RuleKind::AllowProcess, "steamwebhelper.exe", 0, 0, "Steam");
    add_rule(rules_, RuleKind::AllowProcess, "gameoverlayui.exe", 0, 0, "Steam overlay");
    add_rule(rules_, RuleKind::AllowProcess, "discord.exe", 0, 0, "Discord overlay");
    add_rule(rules_, RuleKind::AllowProcess, "nvcontainer.exe", 0, 0, "NVIDIA container");
    add_rule(rules_, RuleKind::AllowProcess, "nvsphelper64.exe", 0, 0, "NVIDIA overlay");
    add_rule(rules_, RuleKind::AllowProcess, "nvidia share.exe", 0, 0, "NVIDIA Share");
    add_rule(rules_, RuleKind::AllowProcess, "obs64.exe", 0, 0, "OBS Studio");
    add_rule(rules_, RuleKind::AllowProcess, "obs32.exe", 0, 0, "OBS Studio");
    add_rule(rules_, RuleKind::AllowProcess, "rtss.exe", 0, 0, "RivaTuner");
    add_rule(rules_, RuleKind::AllowProcess, "msiafterburner.exe", 0, 0, "MSI Afterburner");
    add_rule(rules_, RuleKind::AllowProcess, "fraps.exe", 0, 0, "Fraps");
    add_rule(rules_, RuleKind::AllowProcess, "medal.exe", 0, 0, "Medal");
    add_rule(rules_, RuleKind::AllowProcess, "overwolf.exe", 0, 0, "Overwolf");
    add_rule(rules_, RuleKind::AllowProcess, "overwolfbrowser.exe", 0, 0, "Overwolf");
    add_rule(rules_, RuleKind::AllowProcess, "gamebar.exe", 0, 0, "Xbox Game Bar");

    add_rule(rules_, RuleKind::AllowModule, "gameoverlayrenderer64.dll", 0, 0, "Steam overlay");
    add_rule(rules_, RuleKind::AllowModule, "gameoverlayrenderer.dll", 0, 0, "Steam overlay");
    add_rule(rules_, RuleKind::AllowModule, "discordhook64.dll", 0, 0, "Discord hook");
    add_rule(rules_, RuleKind::AllowModule, "discordhook.dll", 0, 0, "Discord hook");
    add_rule(rules_, RuleKind::AllowModule, "nvspcap64.dll", 0, 0, "NVIDIA capture");
    add_rule(rules_, RuleKind::AllowModule, "nvspcap.dll", 0, 0, "NVIDIA capture");
    add_rule(rules_, RuleKind::AllowModule, "rtsshooks64.dll", 0, 0, "RivaTuner hooks");
    add_rule(rules_, RuleKind::AllowModule, "rtsshooks.dll", 0, 0, "RivaTuner hooks");
    add_rule(rules_, RuleKind::AllowModule, "graphics-hook64.dll", 0, 0, "OBS graphics hook");
    add_rule(rules_, RuleKind::AllowModule, "graphics-hook32.dll", 0, 0, "OBS graphics hook");

    add_rule(rules_, RuleKind::AllowSigner, "microsoft windows", 0, 0, "Microsoft");
    add_rule(rules_, RuleKind::AllowSigner, "microsoft corporation", 0, 0, "Microsoft");
}

bool Rules::load(const std::wstring& path, std::wstring& error) {
    add_defaults();

    std::ifstream file(std::filesystem::path(path), std::ios::binary);
    if (!file) {
        // Missing rules is not fatal: the defaults still work.
        error = L"rules file not found: " + path;
        return false;
    }

    std::string line;
    size_t line_no = 0;
    size_t loaded = 0;
    while (std::getline(file, line)) {
        ++line_no;
        line = trim_ascii(line);
        if (line.empty() || line[0] == '#') {
            continue;
        }
        const std::vector<std::string> fields = split_tabs(line);
        if (fields.size() < 4) {
            continue;
        }
        const std::optional<RuleKind> kind = parse_kind(trim_ascii(fields[0]));
        if (!kind.has_value()) {
            continue;
        }
        int severity = 1;
        int confidence = 50;
        try {
            severity = std::stoi(trim_ascii(fields[2]));
            confidence = std::stoi(trim_ascii(fields[3]));
        } catch (...) {
            continue;
        }
        std::string description = fields.size() >= 5 ? fields[4] : std::string();
        add_rule(rules_, *kind, trim_ascii(fields[1]), severity, confidence,
                 std::move(description));
        ++loaded;
    }
    if (loaded == 0) {
        error = L"rules file contained no valid entries: " + path;
        return false;
    }
    error.clear();
    return true;
}

std::optional<Rule> Rules::match(RuleKind kind, std::string_view value) const {
    const std::string needle = lower_ascii(std::string(value));
    std::optional<Rule> best;
    int best_weight = -1;

    for (const Rule& rule : rules_) {
        if (rule.kind != kind) {
            continue;
        }
        bool hit = false;
        switch (kind) {
        case RuleKind::Process:
        case RuleKind::Module:
        case RuleKind::Driver:
            hit = glob_match(rule.pattern, needle);
            break;
        case RuleKind::Hash:
            hit = (rule.pattern == needle);
            break;
        case RuleKind::Path:
            hit = (needle.find(rule.pattern) != std::string::npos);
            break;
        default:
            break;
        }
        if (hit && rule.severity * rule.confidence > best_weight) {
            best = rule;
            best_weight = rule.severity * rule.confidence;
        }
    }
    return best;
}

bool Rules::allowed(RuleKind kind, std::string_view value) const {
    const std::string needle = lower_ascii(std::string(value));
    for (const Rule& rule : rules_) {
        if (rule.kind != kind) {
            continue;
        }
        switch (kind) {
        case RuleKind::AllowProcess:
        case RuleKind::AllowModule:
        case RuleKind::AllowSigner:
            if (glob_match(rule.pattern, needle)) {
                return true;
            }
            break;
        case RuleKind::AllowPath:
            if (needle.find(rule.pattern) != std::string::npos) {
                return true;
            }
            break;
        default:
            break;
        }
    }
    return false;
}

bool Rules::has_hashes() const {
    return std::any_of(rules_.begin(), rules_.end(), [](const Rule& rule) {
        return rule.kind == RuleKind::Hash;
    });
}

} // namespace phx
