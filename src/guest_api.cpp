#include "aml_asi/guest_api.h"

#include <utility>

namespace aml_asi {
namespace {

bool IsValidLibraryName(const char* library_name) noexcept {
    if (library_name == nullptr || library_name[0] == '\0') {
        return false;
    }

    for (const unsigned char* cursor =
             reinterpret_cast<const unsigned char*>(library_name);
         *cursor != '\0'; ++cursor) {
        // Import module names are simple names, not filesystem paths.
        if (*cursor == '/' || *cursor == '\\' || *cursor < 0x20U || *cursor == 0x7fU) {
            return false;
        }
    }
    return true;
}

char ToLowerAscii(unsigned char value) noexcept {
    if (value >= 'A' && value <= 'Z') {
        return static_cast<char>(value - 'A' + 'a');
    }
    return static_cast<char>(value);
}

std::string NormalizeLibraryName(const char* library_name) {
    std::string normalized;
    for (const unsigned char* cursor =
             reinterpret_cast<const unsigned char*>(library_name);
         *cursor != '\0'; ++cursor) {
        normalized.push_back(ToLowerAscii(*cursor));
    }
    return normalized;
}

bool MatchesLibraryName(const std::string& normalized_library_name,
                        const char* library_name) noexcept {
    if (!IsValidLibraryName(library_name)) {
        return false;
    }

    std::size_t index = 0;
    for (const unsigned char* cursor =
             reinterpret_cast<const unsigned char*>(library_name);
         *cursor != '\0'; ++cursor, ++index) {
        if (index >= normalized_library_name.size() ||
            normalized_library_name[index] != ToLowerAscii(*cursor)) {
            return false;
        }
    }
    return index == normalized_library_name.size();
}

}  // namespace

GuestApiRegistryError GuestApiRegistry::RegisterByName(
    const char* library_name,
    const char* function_name,
    std::uint32_t guest_address) {
    if (!IsValidLibraryName(library_name)) {
        return GuestApiRegistryError::InvalidLibraryName;
    }
    if (function_name == nullptr || function_name[0] == '\0') {
        return GuestApiRegistryError::InvalidFunctionName;
    }
    if (guest_address == 0) {
        return GuestApiRegistryError::InvalidGuestAddress;
    }

    const std::string normalized_library_name = NormalizeLibraryName(library_name);
    for (const Entry& entry : entries_) {
        if (!entry.by_ordinal &&
            entry.normalized_library_name == normalized_library_name &&
            entry.function_name == function_name) {
            return entry.guest_address == guest_address
                       ? GuestApiRegistryError::None
                       : GuestApiRegistryError::DuplicateSymbol;
        }
    }

    if (entries_.size() >= kMaximumGuestApiEntries) {
        return GuestApiRegistryError::CapacityExceeded;
    }

    Entry entry{};
    entry.normalized_library_name = normalized_library_name;
    entry.function_name = function_name;
    entry.guest_address = guest_address;
    entries_.push_back(std::move(entry));
    return GuestApiRegistryError::None;
}

GuestApiRegistryError GuestApiRegistry::RegisterByOrdinal(
    const char* library_name,
    std::uint16_t ordinal,
    std::uint32_t guest_address) {
    if (!IsValidLibraryName(library_name)) {
        return GuestApiRegistryError::InvalidLibraryName;
    }
    if (guest_address == 0) {
        return GuestApiRegistryError::InvalidGuestAddress;
    }

    const std::string normalized_library_name = NormalizeLibraryName(library_name);
    for (const Entry& entry : entries_) {
        if (entry.by_ordinal &&
            entry.normalized_library_name == normalized_library_name &&
            entry.ordinal == ordinal) {
            return entry.guest_address == guest_address
                       ? GuestApiRegistryError::None
                       : GuestApiRegistryError::DuplicateSymbol;
        }
    }

    if (entries_.size() >= kMaximumGuestApiEntries) {
        return GuestApiRegistryError::CapacityExceeded;
    }

    Entry entry{};
    entry.normalized_library_name = normalized_library_name;
    entry.ordinal = ordinal;
    entry.guest_address = guest_address;
    entry.by_ordinal = true;
    entries_.push_back(std::move(entry));
    return GuestApiRegistryError::None;
}

bool GuestApiRegistry::Resolve(const char* library_name,
                               bool by_ordinal,
                               std::uint16_t ordinal,
                               const char* function_name,
                               std::uint32_t* out_guest_address) const noexcept {
    if (out_guest_address == nullptr) {
        return false;
    }
    *out_guest_address = 0;

    if (!IsValidLibraryName(library_name) ||
        (!by_ordinal && (function_name == nullptr || function_name[0] == '\0'))) {
        return false;
    }

    for (const Entry& entry : entries_) {
        if (!MatchesLibraryName(entry.normalized_library_name, library_name) ||
            entry.by_ordinal != by_ordinal) {
            continue;
        }

        const bool symbol_matches = by_ordinal
            ? entry.ordinal == ordinal
            : entry.function_name == function_name;
        if (symbol_matches) {
            *out_guest_address = entry.guest_address;
            return true;
        }
    }
    return false;
}

bool GuestApiRegistry::ResolveCallback(const char* library_name,
                                       bool by_ordinal,
                                       std::uint16_t ordinal,
                                       const char* function_name,
                                       std::uint32_t* out_guest_address,
                                       void* user_data) noexcept {
    if (user_data == nullptr) {
        if (out_guest_address != nullptr) {
            *out_guest_address = 0;
        }
        return false;
    }

    const auto* registry = static_cast<const GuestApiRegistry*>(user_data);
    return registry->Resolve(library_name, by_ordinal, ordinal,
                             function_name, out_guest_address);
}

std::size_t GuestApiRegistry::GetEntryCount() const noexcept {
    return entries_.size();
}

void GuestApiRegistry::Clear() noexcept {
    entries_.clear();
}

const char* GuestApiRegistryErrorName(GuestApiRegistryError error) noexcept {
    switch (error) {
        case GuestApiRegistryError::None: return "success";
        case GuestApiRegistryError::InvalidLibraryName: return "invalid import library name";
        case GuestApiRegistryError::InvalidFunctionName: return "invalid import function name";
        case GuestApiRegistryError::InvalidGuestAddress: return "guest API address must be nonzero";
        case GuestApiRegistryError::DuplicateSymbol: return "import symbol already has a different guest address";
        case GuestApiRegistryError::CapacityExceeded: return "guest API registry capacity exceeded";
    }
    return "unknown guest API registry error";
}

}  // namespace aml_asi
