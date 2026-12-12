/* main.cpp — Phalanx agent entry point and scan orchestration.
 * Reads a protected process, runs every detection module, emits JSONL and
 * optionally ships evidence to a collector. Read-only by design. */
#include "common.h"
#include "driver_client.h"
#include "scanner.h"
#include "telemetry.h"

#include <chrono>
#include <iostream>
#include <thread>

namespace phx {

namespace {

std::atomic<bool> g_stop{false};

BOOL WINAPI console_control(DWORD type) {
    if (type == CTRL_C_EVENT || type == CTRL_BREAK_EVENT ||
        type == CTRL_CLOSE_EVENT || type == CTRL_SHUTDOWN_EVENT) {
        g_stop.store(true);
        return TRUE;
    }
    return FALSE;
}

void print_usage() {
    std::cout <<
        "Phalanx anti-cheat agent\n"
        "Usage: phalanx_agent.exe --process <image.exe> [options]\n"
        "       phalanx_agent.exe --pid <pid> [options]\n"
        "\n"
        "Target:\n"
        "  --process <name>      image name or glob (case-insensitive)\n"
        "  --pid <n>             protect an explicit process id\n"
        "  --wait <seconds>      wait for the target to appear (default 300)\n"
        "\n"
        "Detection:\n"
        "  --rules <path>        detection database (default rules\\detections.tsv)\n"
        "  --interval <seconds>  scan period (default 10)\n"
        "  --pages <n>           integrity blocks per module per cycle (0 = all)\n"
        "  --deep                aggressive host-wide path/unsigned sweep\n"
        "  --no-handles          disable handle-table inspection\n"
        "  --no-threads          disable thread/debug-register inspection\n"
        "  --no-regions          disable executable-region inspection\n"
        "  --no-hooks            disable inline-hook inspection\n"
        "  --no-kernel           disable driver/BYOVD inspection\n"
        "  --no-driver           run user-mode only; do not open \\\\.\\Phalanx\n"
        "  --no-strip            do not ask the driver to strip handle rights\n"
        "\n"
        "Output:\n"
        "  --report <path>       JSONL evidence file (default phalanx-report.jsonl)\n"
        "  --webhook <url>       POST batches to a collector (https supported)\n"
        "  --token <token>       Bearer token for the webhook\n"
        "  --player <id>         player/session identifier in every event\n"
        "  --enforce             terminate the target at the risk threshold\n"
        "  --threshold <n>       enforcement score (default 900)\n"
        "  --once                scan once and exit\n"
        "  --verbose             print repeated findings each cycle\n"
        "  --help                this text\n"
        "\n"
        "Exit codes: 0 success, 1 target/error, 2 bad arguments.\n";
}

bool parse_int(const std::wstring& value, int minimum, int maximum, int& out) {
    try {
        const int parsed = std::stoi(value);
        if (parsed < minimum || parsed > maximum) {
            return false;
        }
        out = parsed;
        return true;
    } catch (...) {
        return false;
    }
}

bool parse_options(int argc, wchar_t** argv, Options& opt, bool& help,
                   std::wstring& error) {
    for (int i = 1; i < argc; ++i) {
        const std::wstring arg = argv[i];
        auto value = [&](std::wstring& out) -> bool {
            const size_t eq = arg.find(L'=');
            if (eq != std::wstring::npos) {
                out = arg.substr(eq + 1);
                return true;
            }
            if (i + 1 >= argc) {
                return false;
            }
            out = argv[++i];
            return true;
        };

        if (arg == L"--help" || arg == L"-h") {
            help = true;
        } else if (arg == L"--enforce") {
            opt.enforce = true;
        } else if (arg == L"--once") {
            opt.once = true;
        } else if (arg == L"--verbose") {
            opt.verbose = true;
        } else if (arg == L"--deep") {
            opt.deep = true;
        } else if (arg == L"--no-driver") {
            opt.use_driver = false;
        } else if (arg == L"--no-strip") {
            opt.strip_handles = false;
        } else if (arg == L"--no-kernel") {
            opt.scan_kernel = false;
        } else if (arg == L"--no-handles") {
            opt.scan_handles = false;
        } else if (arg == L"--no-threads") {
            opt.scan_threads = false;
        } else if (arg == L"--no-regions") {
            opt.scan_regions = false;
        } else if (arg == L"--no-hooks") {
            opt.scan_hooks = false;
        } else if (arg.rfind(L"--process", 0) == 0 &&
                   (arg.size() == 9 || arg[9] == L'=')) {
            std::wstring text;
            if (!value(text)) {
                error = L"--process needs a value";
                return false;
            }
            opt.target_process = text;
        } else if (arg.rfind(L"--pid", 0) == 0 &&
                   (arg.size() == 5 || arg[5] == L'=')) {
            std::wstring text;
            if (!value(text)) {
                error = L"--pid needs a value";
                return false;
            }
            try {
                opt.target_pid = static_cast<uint32_t>(std::stoul(text));
            } catch (...) {
                error = L"invalid --pid";
                return false;
            }
        } else if (arg.rfind(L"--rules", 0) == 0 &&
                   (arg.size() == 7 || arg[7] == L'=')) {
            std::wstring text;
            if (!value(text)) {
                error = L"--rules needs a value";
                return false;
            }
            opt.rules_path = text;
        } else if (arg.rfind(L"--report", 0) == 0 &&
                   (arg.size() == 8 || arg[8] == L'=')) {
            std::wstring text;
            if (!value(text)) {
                error = L"--report needs a value";
                return false;
            }
            opt.report_path = text;
        } else if (arg.rfind(L"--webhook", 0) == 0 &&
                   (arg.size() == 9 || arg[9] == L'=')) {
            std::wstring text;
            if (!value(text)) {
                error = L"--webhook needs a value";
                return false;
            }
            opt.webhook = text;
        } else if (arg.rfind(L"--token", 0) == 0 &&
                   (arg.size() == 7 || arg[7] == L'=')) {
            std::wstring text;
            if (!value(text)) {
                error = L"--token needs a value";
                return false;
            }
            opt.server_token = text;
        } else if (arg.rfind(L"--player", 0) == 0 &&
                   (arg.size() == 8 || arg[8] == L'=')) {
            std::wstring text;
            if (!value(text)) {
                error = L"--player needs a value";
                return false;
            }
            opt.player_id = text;
        } else if (arg.rfind(L"--interval", 0) == 0 &&
                   (arg.size() == 10 || arg[10] == L'=')) {
            std::wstring text;
            if (!value(text) || !parse_int(text, 1, 3600, opt.interval_sec)) {
                error = L"--interval must be 1..3600";
                return false;
            }
        } else if (arg.rfind(L"--pages", 0) == 0 &&
                   (arg.size() == 7 || arg[7] == L'=')) {
            std::wstring text;
            if (!value(text) || !parse_int(text, 0, 400000, opt.pages_per_scan)) {
                error = L"--pages must be 0..400000";
                return false;
            }
        } else if (arg.rfind(L"--wait", 0) == 0 &&
                   (arg.size() == 6 || arg[6] == L'=')) {
            std::wstring text;
            if (!value(text) || !parse_int(text, 0, 86400, opt.wait_sec)) {
                error = L"--wait must be 0..86400";
                return false;
            }
        } else if (arg.rfind(L"--threshold", 0) == 0 &&
                   (arg.size() == 11 || arg[11] == L'=')) {
            std::wstring text;
            if (!value(text) || !parse_int(text, 1, 1000000, opt.threshold)) {
                error = L"--threshold must be positive";
                return false;
            }
        } else {
            error = L"unknown option: " + arg;
            return false;
        }
    }

    if (!help && opt.target_process.empty() && opt.target_pid == 0) {
        error = L"one of --process or --pid is required";
        return false;
    }
    return true;
}

struct TargetSession {
    uint32_t pid = 0;
    Handle process;
    std::wstring name;
    std::wstring path;
    std::wstring game_dir;
    uint64_t creation = 0;
    bool full_access = false;

    void reset() {
        process.reset();
        pid = 0;
        name.clear();
        path.clear();
        game_dir.clear();
        creation = 0;
        full_access = false;
    }

    bool open_pid(uint32_t id, std::wstring& error) {
        reset();
        HANDLE handle = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ |
                                    SYNCHRONIZE, FALSE, id);
        bool full = true;
        if (handle == nullptr) {
            handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE,
                                 FALSE, id);
            full = false;
        }
        if (handle == nullptr) {
            error = L"cannot open pid " + std::to_wstring(id) +
                    L" (error " + std::to_wstring(GetLastError()) + L")";
            return false;
        }
        process.reset(handle);
        pid = id;
        full_access = full;

        FILETIME creation_time{}, exit_time{}, kernel{}, user{};
        if (GetProcessTimes(process.get(), &creation_time, &exit_time,
                            &kernel, &user)) {
            ULARGE_INTEGER value{};
            value.LowPart = creation_time.dwLowDateTime;
            value.HighPart = creation_time.dwHighDateTime;
            creation = value.QuadPart;
        } else {
            creation = 0;
        }

        path = query_process_path(id);
        name = path.empty() ? query_process_name(id) : file_name_of(path);
        game_dir = directory_of(path);
        if (name.empty()) {
            name = L"pid-" + std::to_wstring(id);
        }
        return true;
    }

    bool alive() const {
        if (!process_alive(process.get())) {
            return false;
        }
        if (creation == 0) {
            return true;
        }
        FILETIME creation_time{}, exit_time{}, kernel{}, user{};
        if (!GetProcessTimes(process.get(), &creation_time, &exit_time,
                             &kernel, &user)) {
            return false;
        }
        ULARGE_INTEGER value{};
        value.LowPart = creation_time.dwLowDateTime;
        value.HighPart = creation_time.dwHighDateTime;
        return value.QuadPart == creation;
    }
};

bool resolve_target(const Options& opt, TargetSession& target,
                    std::wstring& error) {
    if (opt.target_pid != 0) {
        return target.open_pid(opt.target_pid, error);
    }

    std::wstring wanted = opt.target_process;
    if (wanted.find(L'\\') != std::wstring::npos) {
        wanted = file_name_of(wanted);
    }
    const std::string pattern = lower_ascii(to_utf8(wanted));
    for (const ProcessEntry& entry : list_processes()) {
        if (entry.pid == GetCurrentProcessId()) {
            continue;
        }
        if (glob_match(pattern, lower_ascii(to_utf8(entry.name)))) {
            if (target.open_pid(entry.pid, error)) {
                return true;
            }
        }
    }
    if (error.empty()) {
        error = L"target process is not running: " + wanted;
    }
    return false;
}

bool wait_for_target(const Options& opt, TargetSession& target,
                     std::wstring& error) {
    const auto start = std::chrono::steady_clock::now();
    bool announced = false;
    while (!g_stop.load()) {
        std::wstring attempt;
        if (resolve_target(opt, target, attempt)) {
            return true;
        }
        const auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::steady_clock::now() - start).count();
        if (elapsed >= opt.wait_sec) {
            error = attempt + L" (waited " + std::to_wstring(elapsed) + L"s)";
            return false;
        }
        if (!announced) {
            std::cout << "waiting for target";
            if (!opt.target_process.empty()) {
                std::cout << " " << to_utf8(opt.target_process);
            }
            std::cout << " (up to " << opt.wait_sec << "s)\n";
            announced = true;
        }
        for (int i = 0; i < 10 && !g_stop.load(); ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
    }
    error = L"interrupted while waiting for target";
    return false;
}

void print_finding(const Finding& finding) {
    const bool color_capable = [] {
        const HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
        DWORD mode = 0;
        return out != INVALID_HANDLE_VALUE && GetConsoleMode(out, &mode) != 0;
    }();
    HANDLE output = GetStdHandle(STD_OUTPUT_HANDLE);
    CONSOLE_SCREEN_BUFFER_INFO info{};
    const bool have_info = GetConsoleScreenBufferInfo(output, &info) != 0;
    WORD color = FOREGROUND_INTENSITY;
    if (finding.severity >= 5) {
        color = FOREGROUND_RED | FOREGROUND_INTENSITY;
    } else if (finding.severity >= 4) {
        color = FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_INTENSITY;
    } else if (finding.severity >= 3) {
        color = FOREGROUND_GREEN | FOREGROUND_BLUE | FOREGROUND_INTENSITY;
    }
    if (color_capable) {
        SetConsoleTextAttribute(output, color);
    }
    std::cout << "[" << finding.severity << "/" << finding.confidence << "] "
              << finding.category << " " << finding.rule_id << "  "
              << finding.subject << " - " << finding.detail << "\n";
    if (color_capable && have_info) {
        SetConsoleTextAttribute(output, info.wAttributes);
    }
}

template <typename Fn>
void timed_stage(const Options& opt, const char* name, Fn&& fn) {
    const auto start = std::chrono::steady_clock::now();
    fn();
    if (opt.verbose) {
        const double elapsed = std::chrono::duration<double, std::milli>(
            std::chrono::steady_clock::now() - start).count();
        std::cout << "phalanx: " << name << " "
                  << static_cast<uint64_t>(elapsed) << " ms\n";
    }
}

bool terminate_target(uint32_t pid, std::wstring& error) {
    Handle killer(OpenProcess(PROCESS_TERMINATE, FALSE, pid));
    if (!killer) {
        error = L"cannot open target for termination (error " +
                std::to_wstring(GetLastError()) + L")";
        return false;
    }
    if (!TerminateProcess(killer.get(), 0xDEADu)) {
        error = L"TerminateProcess failed (error " +
                std::to_wstring(GetLastError()) + L")";
        return false;
    }
    return true;
}

} // namespace

} // namespace phx

int wmain(int argc, wchar_t** argv) {
    using namespace phx;

    SetConsoleOutputCP(CP_UTF8);
    std::cout << std::unitbuf;
    SetConsoleCtrlHandler(console_control, TRUE);

    Options options;
    bool help = false;
    std::wstring error;
    if (!parse_options(argc, argv, options, help, error)) {
        std::cerr << "phalanx: " << to_utf8(error) << "\n";
        print_usage();
        return 2;
    }
    if (help) {
        print_usage();
        return 0;
    }

    // Resolve a rules file next to the executable when the relative path does
    // not exist in the working directory.
    if (!std::filesystem::exists(options.rules_path)) {
        const std::filesystem::path candidate =
            std::filesystem::path(get_self_path()).parent_path() /
            L"rules" / L"detections.tsv";
        if (std::filesystem::exists(candidate)) {
            options.rules_path = candidate.wstring();
        }
    }

    Rules rules;
    std::wstring rules_error;
    if (!rules.load(options.rules_path, rules_error)) {
        std::cout << "phalanx: " << to_utf8(rules_error)
                  << " (using built-in signatures)\n";
    }

    TargetSession target;
    if (!wait_for_target(options, target, error)) {
        std::cerr << "phalanx: " << to_utf8(error) << "\n";
        return 1;
    }
    options.target_pid = target.pid;

    DriverClient driver;
    if (options.use_driver) {
        std::wstring driver_error;
        if (driver.connect(driver_error)) {
            std::wstring set_error;
            if (driver.set_target(target.pid, target.name, options.strip_handles,
                                  set_error)) {
                std::cout << "phalanx: kernel component active"
                          << (options.strip_handles ? " (handle stripping on)" : "")
                          << "\n";
            } else {
                std::cout << "phalanx: driver set-target failed: "
                          << to_utf8(set_error) << "\n";
            }
        } else {
            std::cout << "phalanx: kernel component unavailable: "
                      << to_utf8(driver_error) << " (user-mode fallback)\n";
        }
    }

    Telemetry telemetry(options, guid_string(), target.name);
    std::wstring telemetry_error;
    if (!telemetry.open(telemetry_error)) {
        std::cout << "phalanx: telemetry: " << to_utf8(telemetry_error) << "\n";
    }

    const std::wstring session_label = options.player_id.empty()
        ? std::wstring(L"local")
        : options.player_id;
    std::cout << "phalanx: session " << to_utf8(session_label)
              << " protecting " << to_utf8(target.name)
              << " pid " << target.pid
              << (target.full_access ? "" : " [limited access]")
              << "\n";
    std::cout << "phalanx: rules=" << rules.all().size()
              << " interval=" << options.interval_sec << "s"
              << " integrity=" << options.pages_per_scan << " blocks/module/cycle"
              << "\n";

    SignatureCache signatures;
    IntegrityState integrity;
    bool baseline_done = false;
    bool terminated = false;

    // Self-integrity: the agent's own executable must match disk at startup.
    {
        MappedFile self_disk;
        PeView self_pe;
        const std::wstring self_path_text = get_self_path();
        if (self_disk.open(self_path_text) &&
            self_pe.parse(self_disk.data(), self_disk.size())) {
            const HMODULE self_module = GetModuleHandleW(nullptr);
            const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(self_module);
            if (dos != nullptr && dos->e_magic == IMAGE_DOS_SIGNATURE) {
                const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(
                    reinterpret_cast<const uint8_t*>(self_module) + dos->e_lfanew);
                if (nt->Signature == IMAGE_NT_SIGNATURE) {
                    for (const PeSection& section : self_pe.sections()) {
                        if ((section.characteristics & IMAGE_SCN_MEM_EXECUTE) == 0 ||
                            section.raw_size == 0) {
                            continue;
                        }
                        const std::string runtime_hash = sha256_hex(
                            reinterpret_cast<const uint8_t*>(self_module) +
                            section.virtual_address, section.raw_size);
                        const std::string disk_hash = sha256_hex(
                            self_disk.data() + section.raw_offset,
                            section.raw_size);
                        if (!runtime_hash.empty() && runtime_hash != disk_hash) {
                            std::cout << "phalanx: warning: agent .text differs "
                                         "from disk (packed or patched)\n";
                            break;
                        }
                    }
                }
            }
        }
    }

    while (!g_stop.load()) {
        const auto cycle_start = std::chrono::steady_clock::now();
        if (!target.alive()) {
            std::cout << "phalanx: target exited\n";
            break;
        }

        std::vector<Finding> findings;
        std::vector<ModuleInfo> modules = collect_modules(target.pid);
        TargetMemory memory(&driver, target.pid, target.process.get());
        ScanContext ctx(options, rules, signatures, target.pid,
                        target.process.get(), memory, target.game_dir, findings);

        if (!baseline_done) {
            if (integrity_bootstrap(ctx, modules, integrity)) {
                baseline_done = true;
                std::cout << "phalanx: integrity baseline captured for "
                          << integrity.modules.size() << " modules\n";
            }
        } else {
            integrity_sync(ctx, modules, integrity);
        }

        timed_stage(options, "debugger", [&] { scan_debugger(ctx, modules); });
        timed_stage(options, "modules", [&] { scan_modules(ctx, modules); });
        if (options.scan_regions) {
            timed_stage(options, "regions",
                        [&] { scan_memory_regions(ctx, modules); });
        }
        if (options.scan_hooks) {
            timed_stage(options, "hooks", [&] { scan_hooks(ctx, modules); });
        }
        if (options.scan_threads) {
            timed_stage(options, "threads",
                        [&] { scan_threads(ctx, modules); });
        }
        if (options.scan_handles) {
            timed_stage(options, "handles", [&] { scan_handles(ctx); });
        }
        size_t process_count = 0;
        timed_stage(options, "processes", [&] {
            process_count = scan_processes(options, rules, signatures, findings);
        });
        timed_stage(options, "kernel", [&] {
            scan_kernel(options, rules, signatures, &driver, findings);
        });
        if (baseline_done) {
            timed_stage(options, "integrity",
                        [&] { integrity_verify(ctx, integrity); });
        }

        int new_this_cycle = 0;
        for (const Finding& finding : findings) {
            const bool is_new = telemetry.emit(finding);
            if (is_new) {
                ++new_this_cycle;
                if (!finding.host_scope || finding.severity >= 4) {
                    print_finding(finding);
                }
            } else if (options.verbose) {
                print_finding(finding);
            }
        }
        if (!options.verbose) {
            std::cout << "phalanx: cycle complete, " << new_this_cycle
                      << " new finding(s), risk " << telemetry.risk_score()
                      << "\n";
        }

        const double elapsed = std::chrono::duration<double, std::milli>(
            std::chrono::steady_clock::now() - cycle_start).count();
        telemetry.emit_scan_summary(process_count, new_this_cycle, elapsed);
        telemetry.flush_batch();

        if (options.enforce && !terminated &&
            telemetry.risk_score() >= options.threshold) {
            std::wstring terminate_error;
            const std::string reason = "risk score " +
                std::to_string(telemetry.risk_score()) + " >= " +
                std::to_string(options.threshold);
            telemetry.emit_action("terminate", reason);
            if (terminate_target(target.pid, terminate_error)) {
                std::cout << "phalanx: target terminated (" << reason << ")\n";
            } else {
                std::cout << "phalanx: enforcement failed: "
                          << to_utf8(terminate_error) << "\n";
            }
            terminated = true;
            telemetry.flush_batch();
            break;
        }

        if (options.once) {
            break;
        }
        for (int tenth = 0; tenth < options.interval_sec * 10 && !g_stop.load();
             ++tenth) {
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
    }

    if (driver.connected()) {
        driver.clear_target();
    }
    telemetry.close();
    std::cout << "phalanx: stopped\n";
    return 0;
}
