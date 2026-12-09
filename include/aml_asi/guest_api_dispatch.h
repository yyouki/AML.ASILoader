#pragma once

#include "aml_asi/guest_api.h"
#include "aml_asi/guest_runtime.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace aml_asi {

// Guest API handlers may copy at most this many bytes per context operation.
constexpr std::size_t kMaximumGuestApiMemoryTransfer = 1024U * 1024U;
// Maximum guest string code units to inspect, including the NUL terminator.
constexpr std::size_t kMaximumGuestApiStringCodeUnits = 32U * 1024U;

enum class GuestApiStringReadError : std::uint8_t {
    None = 0,
    InvalidArgument,
    AddressOverflow,
    Unmapped,
    PermissionDenied,
    Unterminated,
    OutOfMemory,
};

enum class GuestApiDispatchStatus : std::uint8_t {
    Dispatched = 0,
    NotApiTrap,
    InvalidArgument,
    CpuEipMismatch,
    UnknownThunk,
    InvalidThunkInstruction,
    InvalidStack,
    StackUnreadable,
    ReturnAddressNotExecutable,
    HandlerNotFound,
    HandlerFailed,
    HandlerException,
};

struct GuestApiDispatchResult {
    GuestApiDispatchStatus status = GuestApiDispatchStatus::InvalidArgument;
    std::uint32_t thunk_address = 0;
    std::uint32_t return_value = 0;
};

// Read/write access to guest arguments and buffers without exposing native
// pointers into the emulated address space.
class GuestApiCallContext final {
public:
    // The returned reference is valid only for the duration of the handler call.
    const GuestApiThunkInfo& GetThunkInfo() const noexcept;
    std::uint32_t GetArgumentBase() const noexcept;
    std::uint16_t GetArgumentByteCount() const noexcept;

    // Reads a 32-bit x86 stack argument by zero-based slot index.
    bool ReadArgumentU32(std::size_t index,
                         std::uint32_t* out_value) const noexcept;

    // Memory transfers are bounded and use the guest memory permission checks.
    GuestMemoryError ReadGuestMemory(std::uint32_t address,
                                     std::uint8_t* destination,
                                     std::size_t size) const noexcept;
    GuestMemoryError WriteGuestMemory(std::uint32_t address,
                                      const std::uint8_t* source,
                                      std::size_t size) const noexcept;

    // Copies a NUL-terminated ANSI byte string without code-page conversion.
    // maximum_code_units includes the required terminator and is strictly bounded.
    GuestApiStringReadError ReadGuestAnsiString(
        std::uint32_t address,
        std::string* out_string,
        std::size_t maximum_code_units) const;

    // Copies a NUL-terminated UTF-16LE string as raw UTF-16 code units.
    // maximum_code_units includes the required terminator and is strictly bounded.
    GuestApiStringReadError ReadGuestUtf16String(
        std::uint32_t address,
        std::u16string* out_string,
        std::size_t maximum_code_units) const;

private:
    friend class GuestApiDispatcher;

    GuestApiCallContext(const GuestApiThunkInfo* thunk_info,
                        X86GuestMemory* memory,
                        std::uint32_t argument_base,
                        std::uint16_t argument_bytes) noexcept;

    const GuestApiThunkInfo* thunk_info_;
    X86GuestMemory* memory_;
    std::uint32_t argument_base_;
    std::uint16_t argument_bytes_;
};

// These callbacks are trusted native handlers registered by the host plugin.
// Guest code can select only a thunk already present in the guest table; it
// cannot supply or overwrite the callback pointer.
using GuestApiHandler = bool (*)(const GuestApiCallContext& context,
                                 std::uint32_t* out_return_value,
                                 void* user_data);

enum class GuestApiDispatcherError : std::uint8_t {
    None = 0,
    InvalidLibraryName,
    InvalidFunctionName,
    InvalidHandler,
    InvalidCallingConvention,
    InvalidArgumentByteCount,
    DuplicateSymbol,
    CapacityExceeded,
    OutOfMemory,
};

class GuestApiDispatcher final {
public:
    // Register handlers before execution; concurrent mutation is not supported.
    // DLL names compare ASCII case-insensitively; function names remain exact.
    GuestApiDispatcherError AddHandlerByName(
        const char* library_name,
        const char* function_name,
        GuestApiCallingConvention calling_convention,
        std::uint16_t argument_bytes,
        GuestApiHandler handler,
        void* user_data = nullptr);

    GuestApiDispatcherError AddHandlerByOrdinal(
        const char* library_name,
        std::uint16_t ordinal,
        GuestApiCallingConvention calling_convention,
        std::uint16_t argument_bytes,
        GuestApiHandler handler,
        void* user_data = nullptr);

    // Call only when the emulator has intercepted INT imm8 before executing
    // native interrupt semantics. eip_after_trap and cpu->eip must both point
    // immediately after the two-byte INT instruction. On success, EAX receives
    // the handler result; EIP and ESP remain unchanged so the guest RET runs.
    GuestApiDispatchResult DispatchSoftwareInterrupt(
        std::uint8_t interrupt_vector,
        std::uint32_t eip_after_trap,
        X86CpuState* cpu,
        X86GuestMemory* memory,
        const GuestApiThunkTable* thunk_table) const noexcept;

    std::size_t GetHandlerCount() const noexcept;
    void Clear() noexcept;

private:
    struct Entry {
        std::string normalized_library_name;
        std::string function_name;
        std::uint16_t ordinal = 0;
        std::uint16_t argument_bytes = 0;
        GuestApiCallingConvention calling_convention = GuestApiCallingConvention::Cdecl;
        GuestApiHandler handler = nullptr;
        void* user_data = nullptr;
        bool by_ordinal = false;
    };

    std::vector<Entry> entries_;
};

// Adapter state for connecting X86SoftwareInterruptHandler to GuestApiDispatcher.
// Keep this context, dispatcher, and thunk table alive for the whole guest run.
// last_result is overwritten on every callback; it preserves the dispatch reason
// when the runtime backend stops with SoftwareInterruptUnhandled.
struct GuestApiTrapHandlerContext {
    const GuestApiDispatcher* dispatcher = nullptr;
    const GuestApiThunkTable* thunk_table = nullptr;
    GuestApiDispatchResult last_result{};
};

// Compatible with X86SoftwareInterruptHandler. Returns true only when a
// registered guest API thunk was successfully dispatched. It validates that
// the backend reported the address immediately after the two-byte INT imm8.
bool DispatchGuestApiSoftwareInterrupt(
    std::uint8_t interrupt_vector,
    std::uint32_t instruction_address,
    std::uint32_t eip_after_instruction,
    X86CpuState* cpu,
    X86GuestMemory* memory,
    void* user_data) noexcept;

const char* GuestApiStringReadErrorName(GuestApiStringReadError error) noexcept;
const char* GuestApiDispatchStatusName(GuestApiDispatchStatus status) noexcept;
const char* GuestApiDispatcherErrorName(GuestApiDispatcherError error) noexcept;

}  // namespace aml_asi
