#pragma once

#include "aml_asi/guest_api_dispatch.h"

#include <cstddef>
#include <cstdint>

namespace aml_asi {

constexpr const char* kWin32Kernel32LibraryName = "kernel32.dll";

// Each emulated guest thread owns its own Win32 last-error value.
class Win32ThreadContext final {
public:
    explicit Win32ThreadContext(std::uint32_t initial_last_error = 0U) noexcept;

    std::uint32_t GetLastError() const noexcept;
    void SetLastError(std::uint32_t error) noexcept;

private:
    std::uint32_t last_error_;
};

enum class Win32ApiRegistrationStatus : std::uint8_t {
    Success = 0,
    InvalidArgument,
    TablesNotEmpty,
    ThunkRegistrationFailed,
    DispatcherRegistrationFailed,
};

struct Win32ApiRegistrationResult {
    Win32ApiRegistrationStatus status = Win32ApiRegistrationStatus::InvalidArgument;
    GuestApiThunkError thunk_error = GuestApiThunkError::None;
    GuestApiDispatcherError dispatcher_error = GuestApiDispatcherError::None;
    std::size_t registered_api_count = 0U;
};

// Registers a deliberately small kernel32.dll subset:
//
// - GetLastError()       stdcall, 0 argument bytes
// - SetLastError(DWORD)  stdcall, 4 argument bytes
// - lstrlenA(LPCSTR)     stdcall, 4 argument bytes
// - lstrlenW(LPCWSTR)    stdcall, 4 argument bytes
//
// Call with fresh, empty thunk and dispatcher objects before building the
// thunk table. The supplied thread context must outlive guest execution.
// On an unexpected registration failure, discard both tables and create new
// ones rather than attempting to continue with a partially registered set.
Win32ApiRegistrationResult RegisterWin32Kernel32BaseApis(
    GuestApiThunkTable* thunk_table,
    GuestApiDispatcher* dispatcher,
    Win32ThreadContext* thread_context);

const char* Win32ApiRegistrationStatusName(
    Win32ApiRegistrationStatus status) noexcept;

}  // namespace aml_asi
