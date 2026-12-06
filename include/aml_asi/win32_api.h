#pragma once

#include "aml_asi/guest_api_dispatch.h"

#include <chrono>
#include <cstddef>
#include <cstdint>

namespace aml_asi {

constexpr const char* kWin32Kernel32LibraryName = "kernel32.dll";
constexpr std::uint32_t kWin32CurrentProcessPseudoHandle = 0xffffffffU;
constexpr std::uint32_t kWin32CurrentThreadPseudoHandle = 0xfffffffeU;

// Process-scoped identity and monotonic time source for the guest environment.
// The tick counter begins when this context is constructed, not at Android boot.
class Win32ProcessContext final {
public:
    explicit Win32ProcessContext(std::uint32_t process_id = 0x1000U,
                                 bool debugger_present = false) noexcept;

    std::uint32_t GetProcessId() const noexcept;
    std::uint32_t GetTickCount() const noexcept;
    bool IsDebuggerPresent() const noexcept;
    void SetDebuggerPresent(bool present) noexcept;

private:
    std::uint32_t process_id_;
    bool debugger_present_;
    std::chrono::steady_clock::time_point start_time_;
};

// Each emulated guest thread owns its own Win32 last-error value and thread ID.
class Win32ThreadContext final {
public:
    explicit Win32ThreadContext(std::uint32_t initial_last_error = 0U,
                                std::uint32_t thread_id = 1U) noexcept;

    std::uint32_t GetLastError() const noexcept;
    void SetLastError(std::uint32_t error) noexcept;
    std::uint32_t GetThreadId() const noexcept;

private:
    std::uint32_t last_error_;
    std::uint32_t thread_id_;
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

// Registers a small kernel32.dll subset:
//
// - GetLastError()       stdcall, 0 argument bytes
// - SetLastError(DWORD)  stdcall, 4 argument bytes
// - lstrlenA(LPCSTR)     stdcall, 4 argument bytes
// - lstrlenW(LPCWSTR)    stdcall, 4 argument bytes
// - GetCurrentProcessId() / GetCurrentThreadId()
// - GetCurrentProcess() / GetCurrentThread() pseudo-handles
// - GetTickCount()       monotonic milliseconds since guest context creation
// - IsDebuggerPresent() host-configured guest debugger flag
//
// Call with fresh, empty thunk and dispatcher objects before building the
// thunk table. Both contexts must outlive all handlers registered with them.
// On an unexpected registration failure, discard both tables and create new
// ones rather than attempting to continue with a partially registered set.
Win32ApiRegistrationResult RegisterWin32Kernel32BaseApis(
    GuestApiThunkTable* thunk_table,
    GuestApiDispatcher* dispatcher,
    Win32ThreadContext* thread_context,
    Win32ProcessContext* process_context);

const char* Win32ApiRegistrationStatusName(
    Win32ApiRegistrationStatus status) noexcept;

}  // namespace aml_asi
