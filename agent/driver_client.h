/* driver_client.h — thin, bounded wrapper around \\.\Phalanx.
 * The kernel component is optional; TargetMemory falls back to
 * ReadProcessMemory when the driver is absent or refuses a request. */
#pragma once

#include "common.h"

namespace phx {

class DriverClient {
public:
    DriverClient() = default;
    ~DriverClient() { close(); }
    DriverClient(const DriverClient&) = delete;
    DriverClient& operator=(const DriverClient&) = delete;

    bool connect(std::wstring& error);
    void close();
    bool connected() const { return static_cast<bool>(device_); }

    bool set_target(uint32_t pid, const std::wstring& image_name, bool strip,
                    std::wstring& error);
    bool clear_target();
    bool read_memory(uint32_t pid, uint64_t address, void* out, uint32_t size,
                     uint32_t& bytes_read);
    bool module_entry(uint32_t pid, uint32_t index, PhalanxModuleEntry& out);
    bool driver_entry(uint32_t index, PhalanxDriverEntry& out);
    bool image_event(uint32_t index, PhalanxImageEvent& out);
    bool state(PhalanxState& out);

private:
    bool ioctl(DWORD code, const void* input, DWORD input_size,
               void* output, DWORD output_size, DWORD& returned,
               std::wstring* error = nullptr);

    Handle device_;
};

class TargetMemory {
public:
    TargetMemory(DriverClient* driver, uint32_t pid, HANDLE process)
        : driver_(driver), pid_(pid), process_(process) {}

    bool read(uint64_t address, void* out, size_t size, size_t& bytes_read);
    bool read_exact(uint64_t address, void* out, size_t size);
    uint32_t pid() const { return pid_; }

private:
    DriverClient* driver_ = nullptr;
    uint32_t pid_ = 0;
    HANDLE process_ = nullptr;
};

} // namespace phx
