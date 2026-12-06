#include "aml_asi/win32_api.h"

#include <algorithm>
#include <limits>
#include <string>

namespace aml_asi {
namespace {

constexpr std::uint16_t kNoArguments = 0U;
constexpr std::uint16_t kOneArgument = sizeof(std::uint32_t);
constexpr std::uint16_t kThreeArguments = 3U * sizeof(std::uint32_t);
constexpr std::uint16_t kFourArguments = 4U * sizeof(std::uint32_t);

bool HandleGetLastError(const GuestApiCallContext&,
                        std::uint32_t* out_return_value,
                        void* user_data) {
    if (out_return_value == nullptr || user_data == nullptr) {
        return false;
    }

    const auto* thread_context =
        static_cast<const Win32ThreadContext*>(user_data);
    *out_return_value = thread_context->GetLastError();
    return true;
}

bool HandleSetLastError(const GuestApiCallContext& context,
                        std::uint32_t* out_return_value,
                        void* user_data) {
    if (out_return_value == nullptr || user_data == nullptr) {
        return false;
    }

    std::uint32_t error = 0U;
    if (!context.ReadArgumentU32(0U, &error)) {
        return false;
    }

    auto* thread_context = static_cast<Win32ThreadContext*>(user_data);
    thread_context->SetLastError(error);
    *out_return_value = 0U;
    return true;
}

bool HandleLstrlenA(const GuestApiCallContext& context,
                    std::uint32_t* out_return_value,
                    void*) {
    if (out_return_value == nullptr) {
        return false;
    }

    std::uint32_t string_address = 0U;
    if (!context.ReadArgumentU32(0U, &string_address)) {
        return false;
    }

    std::string value;
    if (context.ReadGuestAnsiString(string_address,
                                    &value,
                                    kMaximumGuestApiStringCodeUnits) !=
        GuestApiStringReadError::None) {
        return false;
    }

    if (value.size() >
        static_cast<std::size_t>(std::numeric_limits<std::int32_t>::max())) {
        return false;
    }

    // lstrlenA returns the number of bytes before the NUL terminator.
    *out_return_value = static_cast<std::uint32_t>(value.size());
    return true;
}

bool HandleLstrlenW(const GuestApiCallContext& context,
                    std::uint32_t* out_return_value,
                    void*) {
    if (out_return_value == nullptr) {
        return false;
    }

    std::uint32_t string_address = 0U;
    if (!context.ReadArgumentU32(0U, &string_address)) {
        return false;
    }

    std::u16string value;
    if (context.ReadGuestUtf16String(string_address,
                                    &value,
                                    kMaximumGuestApiStringCodeUnits) !=
        GuestApiStringReadError::None) {
        return false;
    }

    if (value.size() >
        static_cast<std::size_t>(std::numeric_limits<std::int32_t>::max())) {
        return false;
    }

    // lstrlenW counts UTF-16 code units, not Unicode scalar values.
    *out_return_value = static_cast<std::uint32_t>(value.size());
    return true;
}

bool HandleGetCurrentProcessId(const GuestApiCallContext&,
                               std::uint32_t* out_return_value,
                               void* user_data) {
    if (out_return_value == nullptr || user_data == nullptr) {
        return false;
    }

    const auto* process_context =
        static_cast<const Win32ProcessContext*>(user_data);
    *out_return_value = process_context->GetProcessId();
    return true;
}

bool HandleGetCurrentThreadId(const GuestApiCallContext&,
                              std::uint32_t* out_return_value,
                              void* user_data) {
    if (out_return_value == nullptr || user_data == nullptr) {
        return false;
    }

    const auto* thread_context =
        static_cast<const Win32ThreadContext*>(user_data);
    *out_return_value = thread_context->GetThreadId();
    return true;
}

bool HandleGetCurrentProcess(const GuestApiCallContext&,
                             std::uint32_t* out_return_value,
                             void*) {
    if (out_return_value == nullptr) {
        return false;
    }

    *out_return_value = kWin32CurrentProcessPseudoHandle;
    return true;
}

bool HandleGetCurrentThread(const GuestApiCallContext&,
                            std::uint32_t* out_return_value,
                            void*) {
    if (out_return_value == nullptr) {
        return false;
    }

    *out_return_value = kWin32CurrentThreadPseudoHandle;
    return true;
}

bool HandleGetTickCount(const GuestApiCallContext&,
                        std::uint32_t* out_return_value,
                        void* user_data) {
    if (out_return_value == nullptr || user_data == nullptr) {
        return false;
    }

    const auto* process_context =
        static_cast<const Win32ProcessContext*>(user_data);
    *out_return_value = process_context->GetTickCount();
    return true;
}

bool HandleIsDebuggerPresent(const GuestApiCallContext&,
                             std::uint32_t* out_return_value,
                             void* user_data) {
    if (out_return_value == nullptr || user_data == nullptr) {
        return false;
    }

    const auto* process_context =
        static_cast<const Win32ProcessContext*>(user_data);
    *out_return_value = process_context->IsDebuggerPresent() ? 1U : 0U;
    return true;
}


bool HandleVirtualAlloc(const GuestApiCallContext& context,
                        std::uint32_t* out_return_value,
                        void* user_data) {
    if (out_return_value == nullptr || user_data == nullptr) {
        return false;
    }

    std::uint32_t requested_address = 0U;
    std::uint32_t size = 0U;
    std::uint32_t allocation_type = 0U;
    std::uint32_t protection = 0U;
    if (!context.ReadArgumentU32(0U, &requested_address) ||
        !context.ReadArgumentU32(1U, &size) ||
        !context.ReadArgumentU32(2U, &allocation_type) ||
        !context.ReadArgumentU32(3U, &protection)) {
        return false;
    }

    auto* virtual_memory =
        static_cast<Win32VirtualMemoryContext*>(user_data);
    *out_return_value = virtual_memory->Allocate(
        requested_address, size, allocation_type, protection);
    return true;
}

bool HandleVirtualFree(const GuestApiCallContext& context,
                       std::uint32_t* out_return_value,
                       void* user_data) {
    if (out_return_value == nullptr || user_data == nullptr) {
        return false;
    }

    std::uint32_t address = 0U;
    std::uint32_t size = 0U;
    std::uint32_t free_type = 0U;
    if (!context.ReadArgumentU32(0U, &address) ||
        !context.ReadArgumentU32(1U, &size) ||
        !context.ReadArgumentU32(2U, &free_type)) {
        return false;
    }

    auto* virtual_memory =
        static_cast<Win32VirtualMemoryContext*>(user_data);
    *out_return_value = virtual_memory->Release(address, size, free_type)
                            ? 1U : 0U;
    return true;
}

struct ApiDefinition {
    const char* function_name;
    std::uint16_t argument_bytes;
    GuestApiHandler handler;
    void* user_data;
};

}  // namespace

Win32ProcessContext::Win32ProcessContext(std::uint32_t process_id,
                                         bool debugger_present) noexcept
    : process_id_(process_id),
      debugger_present_(debugger_present),
      start_time_(std::chrono::steady_clock::now()) {}

std::uint32_t Win32ProcessContext::GetProcessId() const noexcept {
    return process_id_;
}

std::uint32_t Win32ProcessContext::GetTickCount() const noexcept {
    const auto elapsed = std::chrono::steady_clock::now() - start_time_;
    const auto milliseconds =
        std::chrono::duration_cast<std::chrono::milliseconds>(elapsed).count();
    // Win32 GetTickCount is a wrapping 32-bit millisecond counter.
    return static_cast<std::uint32_t>(static_cast<std::uint64_t>(milliseconds));
}

bool Win32ProcessContext::IsDebuggerPresent() const noexcept {
    return debugger_present_;
}

void Win32ProcessContext::SetDebuggerPresent(bool present) noexcept {
    debugger_present_ = present;
}

Win32ThreadContext::Win32ThreadContext(std::uint32_t initial_last_error,
                                       std::uint32_t thread_id) noexcept
    : last_error_(initial_last_error),
      thread_id_(thread_id) {}

std::uint32_t Win32ThreadContext::GetLastError() const noexcept {
    return last_error_;
}

void Win32ThreadContext::SetLastError(std::uint32_t error) noexcept {
    last_error_ = error;
}

std::uint32_t Win32ThreadContext::GetThreadId() const noexcept {
    return thread_id_;
}


Win32VirtualMemoryContext::Win32VirtualMemoryContext(
    X86GuestMemory* memory,
    Win32ThreadContext* thread_context,
    std::uint32_t arena_base,
    std::uint32_t arena_end) noexcept
    : memory_(memory),
      thread_context_(thread_context),
      arena_base_(arena_base),
      arena_end_(arena_end),
      next_candidate_(arena_base) {}

std::uint32_t Win32VirtualMemoryContext::Allocate(
    std::uint32_t requested_address,
    std::uint32_t size,
    std::uint32_t allocation_type,
    std::uint32_t protection) noexcept {
    if (memory_ == nullptr || thread_context_ == nullptr ||
        requested_address != 0U || size == 0U ||
        allocation_type != (kWin32MemReserve | kWin32MemCommit)) {
        if (thread_context_ != nullptr) {
            thread_context_->SetLastError(kWin32ErrorInvalidParameter);
        }
        return 0U;
    }

    GuestMemoryPermissions permissions = 0U;
    switch (protection) {
        case kWin32PageNoAccess:
            permissions = 0U;
            break;
        case kWin32PageReadOnly:
            permissions = kGuestMemoryRead;
            break;
        case kWin32PageReadWrite:
            permissions = kGuestMemoryRead | kGuestMemoryWrite;
            break;
        case kWin32PageExecuteRead:
            permissions = kGuestMemoryRead | kGuestMemoryExecute;
            break;
        case kWin32PageExecuteReadWrite:
            permissions = kGuestMemoryRead | kGuestMemoryWrite |
                          kGuestMemoryExecute;
            break;
        default:
            thread_context_->SetLastError(kWin32ErrorInvalidParameter);
            return 0U;
    }

    const std::uint64_t rounded_size =
        (static_cast<std::uint64_t>(size) + kGuestMemoryPageSize - 1U) &
        ~static_cast<std::uint64_t>(kGuestMemoryPageSize - 1U);
    if (rounded_size == 0U ||
        rounded_size > kWin32MaximumVirtualAllocationSize ||
        arena_base_ == 0U || arena_base_ >= arena_end_ ||
        (arena_base_ % 65536U) != 0U ||
        (arena_end_ % kGuestMemoryPageSize) != 0U) {
        thread_context_->SetLastError(kWin32ErrorNotEnoughMemory);
        return 0U;
    }

    constexpr std::uint32_t kAllocationGranularity = 65536U;
    const std::size_t maximum_attempts =
        static_cast<std::size_t>(
            (static_cast<std::uint64_t>(arena_end_) - arena_base_ +
             kAllocationGranularity - 1U) / kAllocationGranularity);

    std::uint32_t candidate = next_candidate_;
    if (candidate < arena_base_ || candidate >= arena_end_ ||
        (candidate % kAllocationGranularity) != 0U) {
        candidate = arena_base_;
    }

    for (std::size_t attempt = 0U; attempt < maximum_attempts; ++attempt) {
        const std::uint64_t candidate_end =
            static_cast<std::uint64_t>(candidate) + rounded_size;
        if (candidate_end <= arena_end_) {
            GuestMemoryError map_error = GuestMemoryError::None;
            try {
                map_error = memory_->MapZeroed(
                    candidate, static_cast<std::size_t>(rounded_size),
                    permissions);
            } catch (...) {
                thread_context_->SetLastError(kWin32ErrorNotEnoughMemory);
                return 0U;
            }

            if (map_error == GuestMemoryError::None) {
                try {
                    allocations_.push_back(
                        {candidate, static_cast<std::size_t>(rounded_size)});
                } catch (...) {
                    memory_->UnmapRegion(candidate);
                    thread_context_->SetLastError(kWin32ErrorNotEnoughMemory);
                    return 0U;
                }

                const std::uint64_t following =
                    candidate_end +
                    (kAllocationGranularity -
                     (candidate_end % kAllocationGranularity)) %
                        kAllocationGranularity;
                next_candidate_ = following >= arena_end_
                                      ? arena_base_
                                      : static_cast<std::uint32_t>(following);
                return candidate;
            }

            if (map_error != GuestMemoryError::Overlap) {
                thread_context_->SetLastError(kWin32ErrorNotEnoughMemory);
                return 0U;
            }
        }

        const std::uint64_t following =
            static_cast<std::uint64_t>(candidate) + kAllocationGranularity;
        candidate = following >= arena_end_
                        ? arena_base_
                        : static_cast<std::uint32_t>(following);
    }

    thread_context_->SetLastError(kWin32ErrorNotEnoughMemory);
    return 0U;
}

bool Win32VirtualMemoryContext::Release(std::uint32_t address,
                                        std::uint32_t size,
                                        std::uint32_t free_type) noexcept {
    if (memory_ == nullptr || thread_context_ == nullptr ||
        address == 0U || size != 0U || free_type != kWin32MemRelease) {
        if (thread_context_ != nullptr) {
            thread_context_->SetLastError(kWin32ErrorInvalidParameter);
        }
        return false;
    }

    const auto allocation = std::find_if(
        allocations_.begin(), allocations_.end(),
        [address](const Allocation& item) { return item.base == address; });
    if (allocation == allocations_.end()) {
        thread_context_->SetLastError(kWin32ErrorInvalidAddress);
        return false;
    }

    if (memory_->UnmapRegion(address) != GuestMemoryError::None) {
        thread_context_->SetLastError(kWin32ErrorInvalidAddress);
        return false;
    }

    allocations_.erase(allocation);
    return true;
}

std::size_t Win32VirtualMemoryContext::GetAllocationCount() const noexcept {
    return allocations_.size();
}

Win32ApiRegistrationResult RegisterWin32Kernel32BaseApis(
    GuestApiThunkTable* thunk_table,
    GuestApiDispatcher* dispatcher,
    Win32ThreadContext* thread_context,
    Win32ProcessContext* process_context,
    Win32VirtualMemoryContext* virtual_memory_context) {
    Win32ApiRegistrationResult result{};
    if (thunk_table == nullptr || dispatcher == nullptr ||
        thread_context == nullptr || process_context == nullptr ||
        virtual_memory_context == nullptr) {
        result.status = Win32ApiRegistrationStatus::InvalidArgument;
        return result;
    }

    if (thunk_table->IsBuilt() || thunk_table->GetThunkCount() != 0U ||
        dispatcher->GetHandlerCount() != 0U) {
        result.status = Win32ApiRegistrationStatus::TablesNotEmpty;
        return result;
    }

    const ApiDefinition apis[] = {
        {"GetLastError", kNoArguments, &HandleGetLastError, thread_context},
        {"SetLastError", kOneArgument, &HandleSetLastError, thread_context},
        {"lstrlenA", kOneArgument, &HandleLstrlenA, nullptr},
        {"lstrlenW", kOneArgument, &HandleLstrlenW, nullptr},
        {"GetCurrentProcessId", kNoArguments, &HandleGetCurrentProcessId, process_context},
        {"GetCurrentThreadId", kNoArguments, &HandleGetCurrentThreadId, thread_context},
        {"GetCurrentProcess", kNoArguments, &HandleGetCurrentProcess, nullptr},
        {"GetCurrentThread", kNoArguments, &HandleGetCurrentThread, nullptr},
        {"GetTickCount", kNoArguments, &HandleGetTickCount, process_context},
        {"IsDebuggerPresent", kNoArguments, &HandleIsDebuggerPresent, process_context},
        {"VirtualAlloc", kFourArguments, &HandleVirtualAlloc, virtual_memory_context},
        {"VirtualFree", kThreeArguments, &HandleVirtualFree, virtual_memory_context},
    };

    for (const ApiDefinition& api : apis) {
        result.thunk_error = thunk_table->AddByName(
            kWin32Kernel32LibraryName,
            api.function_name,
            GuestApiCallingConvention::Stdcall,
            api.argument_bytes);
        if (result.thunk_error != GuestApiThunkError::None) {
            result.status = Win32ApiRegistrationStatus::ThunkRegistrationFailed;
            return result;
        }
    }

    for (const ApiDefinition& api : apis) {
        result.dispatcher_error = dispatcher->AddHandlerByName(
            kWin32Kernel32LibraryName,
            api.function_name,
            GuestApiCallingConvention::Stdcall,
            api.argument_bytes,
            api.handler,
            api.user_data);
        if (result.dispatcher_error != GuestApiDispatcherError::None) {
            result.status =
                Win32ApiRegistrationStatus::DispatcherRegistrationFailed;
            return result;
        }
        ++result.registered_api_count;
    }

    result.status = Win32ApiRegistrationStatus::Success;
    return result;
}

const char* Win32ApiRegistrationStatusName(
    Win32ApiRegistrationStatus status) noexcept {
    switch (status) {
        case Win32ApiRegistrationStatus::Success:
            return "success";
        case Win32ApiRegistrationStatus::InvalidArgument:
            return "invalid Win32 API registration argument";
        case Win32ApiRegistrationStatus::TablesNotEmpty:
            return "Win32 API registration requires empty thunk and dispatcher tables";
        case Win32ApiRegistrationStatus::ThunkRegistrationFailed:
            return "failed to register a Win32 API thunk";
        case Win32ApiRegistrationStatus::DispatcherRegistrationFailed:
            return "failed to register a Win32 API handler";
    }
    return "unknown Win32 API registration status";
}

}  // namespace aml_asi
