#pragma once

#include "aml_asi/pe_mapper.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace aml_asi {

class X86GuestMemory;
enum class GuestMemoryError : std::uint8_t;

// The registry stays deliberately small and deterministic. It stores guest
// addresses only; it never stores or invokes native host function pointers.
constexpr std::size_t kMaximumGuestApiEntries = 4096U;

enum class GuestApiRegistryError : std::uint8_t {
    None = 0,
    InvalidLibraryName,
    InvalidFunctionName,
    InvalidGuestAddress,
    DuplicateSymbol,
    CapacityExceeded,
    OutOfMemory,
};

class GuestApiRegistry final {
public:
    // Populate the registry before binding imports; concurrent mutation is
    // not supported. Module names are matched case-insensitively, as on
    // Windows, while export names remain case-sensitive. Re-registering the
    // same symbol at the same address is idempotent.
    GuestApiRegistryError RegisterByName(const char* library_name,
                                         const char* function_name,
                                         std::uint32_t guest_address);

    GuestApiRegistryError RegisterByOrdinal(const char* library_name,
                                             std::uint16_t ordinal,
                                             std::uint32_t guest_address);

    // On failure, out_guest_address is reset to zero.
    bool Resolve(const char* library_name,
                 bool by_ordinal,
                 std::uint16_t ordinal,
                 const char* function_name,
                 std::uint32_t* out_guest_address) const noexcept;

    // Adapter for BindPe32Imports(). user_data must point to a live registry.
    static bool ResolveCallback(const char* library_name,
                                bool by_ordinal,
                                std::uint16_t ordinal,
                                const char* function_name,
                                std::uint32_t* out_guest_address,
                                void* user_data) noexcept;

    std::size_t GetEntryCount() const noexcept;
    void Clear() noexcept;

private:
    struct Entry {
        std::string normalized_library_name;
        std::string function_name;
        std::uint16_t ordinal = 0;
        std::uint32_t guest_address = 0;
        bool by_ordinal = false;
    };

    std::vector<Entry> entries_;
};

// A guest API thunk begins with INT kGuestApiTrapVector. A compatible backend
// intercepts that instruction, reports EIP immediately after the two-byte INT
// instruction, dispatches the registered API, and resumes at the thunk's RET.
constexpr std::uint8_t kGuestApiTrapVector = 0xF1U;
constexpr std::size_t kGuestApiThunkSize = 8U;

enum class GuestApiCallingConvention : std::uint8_t {
    Cdecl = 0,
    Stdcall,
};

enum class GuestApiThunkError : std::uint8_t {
    None = 0,
    InvalidArgument,
    InvalidLibraryName,
    InvalidFunctionName,
    InvalidCallingConvention,
    InvalidArgumentByteCount,
    DuplicateSymbol,
    CapacityExceeded,
    InvalidGuestBase,
    AddressOverflow,
    AlreadyBuilt,
    NotBuilt,
    MemoryMappingFailed,
    MemoryUnmappingFailed,
    OutOfMemory,
};

struct GuestApiThunkInfo {
    std::uint32_t guest_address = 0;
    const char* library_name = nullptr;
    const char* function_name = nullptr;
    std::uint16_t ordinal = 0;
    std::uint16_t argument_bytes = 0;
    GuestApiCallingConvention calling_convention = GuestApiCallingConvention::Cdecl;
    bool by_ordinal = false;
};

// Generates read/execute-only x86 trap stubs in guest memory. The table does
// not implement the APIs: an emulator backend must intercept INT F1 and a
// separate Win32 layer must provide the actual API semantics.
class GuestApiThunkTable final {
public:
    // Add entries before Build(). argument_bytes describes the x86 stack
    // arguments; for stdcall it is encoded in RET imm16, while cdecl uses RET.
    GuestApiThunkError AddByName(const char* library_name,
                                 const char* function_name,
                                 GuestApiCallingConvention calling_convention,
                                 std::uint16_t argument_bytes = 0U);

    GuestApiThunkError AddByOrdinal(const char* library_name,
                                    std::uint16_t ordinal,
                                    GuestApiCallingConvention calling_convention,
                                    std::uint16_t argument_bytes = 0U);

    // The mapping base must be nonzero and 4 KiB aligned. The generated region
    // is rounded up to full pages and mapped read/execute, never writable.
    GuestApiThunkError Build(X86GuestMemory* memory,
                             std::uint32_t guest_base,
                             GuestMemoryError* out_memory_error = nullptr);

    // Removes the one guest-memory region created by Build().
    GuestApiThunkError Unmap(X86GuestMemory* memory,
                             GuestMemoryError* out_memory_error = nullptr);

    // Binds PE imports to the generated thunk addresses after Build().
    PeMapError BindImports(PeMappedImage* image);

    // eip_after_trap must be the x86 EIP immediately following INT F1.
    // Returned string pointers remain valid while this table is not modified.
    // On failure with a non-null output, resets out_info to a zeroed structure.
    bool ResolveTrap(std::uint32_t eip_after_trap,
                     GuestApiThunkInfo* out_info) const noexcept;

    // Resolve a symbol to its generated guest thunk address after Build().
    // These functions never return native host function pointers.
    bool ResolveByName(const char* library_name,
                       const char* function_name,
                       std::uint32_t* out_guest_address) const noexcept;
    bool ResolveByOrdinal(const char* library_name,
                          std::uint16_t ordinal,
                          std::uint32_t* out_guest_address) const noexcept;

    // On failure with a non-null output, resets out_info to a zeroed structure.
    bool GetThunkInfo(std::size_t index,
                      GuestApiThunkInfo* out_info) const noexcept;

    std::size_t GetThunkCount() const noexcept;
    std::size_t GetMappedSize() const noexcept;
    std::uint32_t GetGuestBase() const noexcept;
    bool IsBuilt() const noexcept;

private:
    struct Entry {
        std::string library_name;
        std::string normalized_library_name;
        std::string function_name;
        std::uint16_t ordinal = 0;
        std::uint16_t argument_bytes = 0;
        GuestApiCallingConvention calling_convention = GuestApiCallingConvention::Cdecl;
        bool by_ordinal = false;
    };

    std::vector<Entry> entries_;
    GuestApiRegistry registry_;
    std::uint32_t guest_base_ = 0;
    std::size_t mapped_size_ = 0;
    bool built_ = false;
};

const char* GuestApiRegistryErrorName(GuestApiRegistryError error) noexcept;
const char* GuestApiThunkErrorName(GuestApiThunkError error) noexcept;

}  // namespace aml_asi
