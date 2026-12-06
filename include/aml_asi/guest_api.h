#pragma once

#include "aml_asi/pe_mapper.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace aml_asi {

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

const char* GuestApiRegistryErrorName(GuestApiRegistryError error) noexcept;

}  // namespace aml_asi
