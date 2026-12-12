/* driver_client.cpp — DeviceIoControl transport and read-only target memory. */
#include "driver_client.h"

namespace phx {

bool DriverClient::connect(std::wstring& error) {
    close();
    device_.reset(CreateFileW(PHALANX_WIN32_NAME,
                              GENERIC_READ | GENERIC_WRITE,
                              0, nullptr, OPEN_EXISTING,
                              FILE_ATTRIBUTE_NORMAL, nullptr));
    if (!device_) {
        const DWORD code = GetLastError();
        error = L"driver device unavailable (error " + std::to_wstring(code) + L")";
        return false;
    }
    PhalanxState state{};
    if (!this->state(state) || state.abi_version != PHALANX_ABI_VERSION) {
        error = L"driver ABI mismatch";
        close();
        return false;
    }
    error.clear();
    return true;
}

void DriverClient::close() {
    device_.reset();
}

bool DriverClient::ioctl(DWORD code, const void* input, DWORD input_size,
                         void* output, DWORD output_size, DWORD& returned,
                         std::wstring* error) {
    returned = 0;
    if (!device_) {
        if (error != nullptr) {
            *error = L"driver not connected";
        }
        return false;
    }
    DWORD bytes = 0;
    const BOOL ok = DeviceIoControl(device_.get(), code,
                                    const_cast<void*>(input), input_size,
                                    output, output_size, &bytes, nullptr);
    returned = bytes;
    if (!ok) {
        if (error != nullptr) {
            *error = L"ioctl failed (error " + std::to_wstring(GetLastError()) + L")";
        }
        return false;
    }
    return true;
}

bool DriverClient::set_target(uint32_t pid, const std::wstring& image_name,
                              bool strip, std::wstring& error) {
    PhalanxSetTarget request{};
    request.pid = pid;
    request.flags = strip ? PHALANX_FLAG_STRIP_HANDLES : 0u;
    if (!image_name.empty()) {
        wcsncpy_s(request.image_name, image_name.c_str(), _TRUNCATE);
    }
    DWORD returned = 0;
    return ioctl(static_cast<DWORD>(PHALANX_IOCTL_SET_TARGET), &request, sizeof(request),
                 nullptr, 0u, returned, &error);
}

bool DriverClient::clear_target() {
    DWORD returned = 0;
    return ioctl(static_cast<DWORD>(PHALANX_IOCTL_CLEAR_TARGET), nullptr, 0,
                 nullptr, 0u, returned, nullptr);
}

bool DriverClient::read_memory(uint32_t pid, uint64_t address, void* out,
                               uint32_t size, uint32_t& bytes_read) {
    bytes_read = 0;
    if (size == 0 || size > PHALANX_MAX_TRANSFER) {
        return false;
    }
    PhalanxReadRequest request{};
    request.pid = pid;
    request.size = size;
    request.address = address;

    std::vector<uint8_t> response(sizeof(PhalanxReadResponse) + size, 0);
    DWORD returned = 0;
    if (!ioctl(static_cast<DWORD>(PHALANX_IOCTL_READ_MEMORY), &request, sizeof(request),
               response.data(), static_cast<DWORD>(response.size()), returned)) {
        return false;
    }
    constexpr DWORD kHeaderSize =
        static_cast<DWORD>(offsetof(PhalanxReadResponse, data));
    if (returned < kHeaderSize) {
        return false;
    }
    const auto* header = reinterpret_cast<const PhalanxReadResponse*>(response.data());
    if (header->bytes_read > size) {
        return false;
    }
    if (header->bytes_read > 0) {
        std::memcpy(out, header->data, header->bytes_read);
    }
    bytes_read = header->bytes_read;
    return header->status == 0;
}

bool DriverClient::module_entry(uint32_t pid, uint32_t index,
                                PhalanxModuleEntry& out) {
    PhalanxIndexRequest request{};
    request.pid = pid;
    request.index = index;
    DWORD returned = 0;
    if (!ioctl(static_cast<DWORD>(PHALANX_IOCTL_ENUM_MODULES), &request, sizeof(request),
               &out, sizeof(out), returned)) {
        return false;
    }
    return returned == sizeof(out);
}

bool DriverClient::driver_entry(uint32_t index, PhalanxDriverEntry& out) {
    PhalanxIndexRequest request{};
    request.pid = 0;
    request.index = index;
    DWORD returned = 0;
    if (!ioctl(static_cast<DWORD>(PHALANX_IOCTL_ENUM_DRIVERS), &request, sizeof(request),
               &out, sizeof(out), returned)) {
        return false;
    }
    return returned == sizeof(out);
}

bool DriverClient::image_event(uint32_t index, PhalanxImageEvent& out) {
    PhalanxIndexRequest request{};
    request.pid = 0;
    request.index = index;
    DWORD returned = 0;
    if (!ioctl(static_cast<DWORD>(PHALANX_IOCTL_IMAGE_EVENTS), &request, sizeof(request),
               &out, sizeof(out), returned)) {
        return false;
    }
    return returned == sizeof(out);
}

bool DriverClient::state(PhalanxState& out) {
    DWORD returned = 0;
    if (!ioctl(static_cast<DWORD>(PHALANX_IOCTL_QUERY_STATE), nullptr, 0,
               &out, sizeof(out), returned)) {
        return false;
    }
    return returned == sizeof(out);
}

/* ------------------------------------------------------------------ */
/* TargetMemory                                                        */
/* ------------------------------------------------------------------ */

bool TargetMemory::read(uint64_t address, void* out, size_t size,
                        size_t& bytes_read) {
    bytes_read = 0;
    auto* cursor = static_cast<uint8_t*>(out);
    while (bytes_read < size) {
        const size_t wanted = std::min<size_t>(size - bytes_read,
                                               PHALANX_MAX_TRANSFER);
        uint32_t obtained = 0;
        bool ok = false;

        if (driver_ != nullptr && driver_->connected()) {
            ok = driver_->read_memory(pid_, address + bytes_read,
                                      cursor + bytes_read,
                                      static_cast<uint32_t>(wanted), obtained);
            if (ok && obtained > 0) {
                bytes_read += obtained;
                if (obtained < wanted) {
                    break;
                }
                continue;
            }
            obtained = 0;
        }

        if (process_ != nullptr && process_ != INVALID_HANDLE_VALUE) {
            SIZE_T local = 0;
            if (ReadProcessMemory(process_,
                                  reinterpret_cast<const void*>(address + bytes_read),
                                  cursor + bytes_read, wanted, &local)) {
                obtained = static_cast<uint32_t>(local);
                ok = true;
            }
        }

        if (!ok || obtained == 0) {
            break;
        }
        bytes_read += obtained;
        if (obtained < wanted) {
            break;
        }
    }
    return bytes_read == size;
}

bool TargetMemory::read_exact(uint64_t address, void* out, size_t size) {
    size_t got = 0;
    return read(address, out, size, got) && got == size;
}

} // namespace phx
