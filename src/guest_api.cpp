#include "aml_asi/guest_api.h"

#include "aml_asi/guest_runtime.h"

#include <limits>
#include <new>
#include <stdexcept>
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

bool IsValidCallingConvention(GuestApiCallingConvention convention) noexcept {
    return convention == GuestApiCallingConvention::Cdecl ||
           convention == GuestApiCallingConvention::Stdcall;
}

bool IsValidArgumentByteCount(std::uint16_t argument_bytes) noexcept {
    // x86 API arguments are represented as 32-bit stack slots.
    return (argument_bytes % sizeof(std::uint32_t)) == 0U;
}

GuestApiThunkError ValidateThunkArguments(
    GuestApiCallingConvention convention,
    std::uint16_t argument_bytes) noexcept {
    if (!IsValidCallingConvention(convention)) {
        return GuestApiThunkError::InvalidCallingConvention;
    }
    if (!IsValidArgumentByteCount(argument_bytes)) {
        return GuestApiThunkError::InvalidArgumentByteCount;
    }
    return GuestApiThunkError::None;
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

    try {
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
    } catch (const std::bad_alloc&) {
        return GuestApiRegistryError::OutOfMemory;
    } catch (const std::length_error&) {
        return GuestApiRegistryError::OutOfMemory;
    }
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

    try {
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
    } catch (const std::bad_alloc&) {
        return GuestApiRegistryError::OutOfMemory;
    } catch (const std::length_error&) {
        return GuestApiRegistryError::OutOfMemory;
    }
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

GuestApiThunkError GuestApiThunkTable::AddByName(
    const char* library_name,
    const char* function_name,
    GuestApiCallingConvention calling_convention,
    std::uint16_t argument_bytes) {
    if (built_) {
        return GuestApiThunkError::AlreadyBuilt;
    }
    if (!IsValidLibraryName(library_name)) {
        return GuestApiThunkError::InvalidLibraryName;
    }
    if (function_name == nullptr || function_name[0] == '\0') {
        return GuestApiThunkError::InvalidFunctionName;
    }

    const GuestApiThunkError argument_error =
        ValidateThunkArguments(calling_convention, argument_bytes);
    if (argument_error != GuestApiThunkError::None) {
        return argument_error;
    }

    try {
        const std::string normalized_library_name = NormalizeLibraryName(library_name);
        for (const Entry& entry : entries_) {
            if (!entry.by_ordinal &&
                entry.normalized_library_name == normalized_library_name &&
                entry.function_name == function_name) {
                return entry.calling_convention == calling_convention &&
                               entry.argument_bytes == argument_bytes
                           ? GuestApiThunkError::None
                           : GuestApiThunkError::DuplicateSymbol;
            }
        }

        if (entries_.size() >= kMaximumGuestApiEntries) {
            return GuestApiThunkError::CapacityExceeded;
        }

        Entry entry{};
        entry.library_name = library_name;
        entry.normalized_library_name = normalized_library_name;
        entry.function_name = function_name;
        entry.argument_bytes = argument_bytes;
        entry.calling_convention = calling_convention;
        entries_.push_back(std::move(entry));
        return GuestApiThunkError::None;
    } catch (const std::bad_alloc&) {
        return GuestApiThunkError::OutOfMemory;
    } catch (const std::length_error&) {
        return GuestApiThunkError::OutOfMemory;
    }
}

GuestApiThunkError GuestApiThunkTable::AddByOrdinal(
    const char* library_name,
    std::uint16_t ordinal,
    GuestApiCallingConvention calling_convention,
    std::uint16_t argument_bytes) {
    if (built_) {
        return GuestApiThunkError::AlreadyBuilt;
    }
    if (!IsValidLibraryName(library_name)) {
        return GuestApiThunkError::InvalidLibraryName;
    }

    const GuestApiThunkError argument_error =
        ValidateThunkArguments(calling_convention, argument_bytes);
    if (argument_error != GuestApiThunkError::None) {
        return argument_error;
    }

    try {
        const std::string normalized_library_name = NormalizeLibraryName(library_name);
        for (const Entry& entry : entries_) {
            if (entry.by_ordinal &&
                entry.normalized_library_name == normalized_library_name &&
                entry.ordinal == ordinal) {
                return entry.calling_convention == calling_convention &&
                               entry.argument_bytes == argument_bytes
                           ? GuestApiThunkError::None
                           : GuestApiThunkError::DuplicateSymbol;
            }
        }

        if (entries_.size() >= kMaximumGuestApiEntries) {
            return GuestApiThunkError::CapacityExceeded;
        }

        Entry entry{};
        entry.library_name = library_name;
        entry.normalized_library_name = normalized_library_name;
        entry.ordinal = ordinal;
        entry.argument_bytes = argument_bytes;
        entry.calling_convention = calling_convention;
        entry.by_ordinal = true;
        entries_.push_back(std::move(entry));
        return GuestApiThunkError::None;
    } catch (const std::bad_alloc&) {
        return GuestApiThunkError::OutOfMemory;
    } catch (const std::length_error&) {
        return GuestApiThunkError::OutOfMemory;
    }
}

GuestApiThunkError GuestApiThunkTable::Build(X86GuestMemory* memory,
                                              std::uint32_t guest_base,
                                              GuestMemoryError* out_memory_error) {
    if (out_memory_error != nullptr) {
        *out_memory_error = GuestMemoryError::None;
    }
    if (built_) {
        return GuestApiThunkError::AlreadyBuilt;
    }
    if (memory == nullptr || entries_.empty()) {
        return GuestApiThunkError::InvalidArgument;
    }
    if (guest_base == 0U || (guest_base % kGuestMemoryPageSize) != 0U) {
        return GuestApiThunkError::InvalidGuestBase;
    }

    const std::size_t code_size = entries_.size() * kGuestApiThunkSize;
    const std::size_t page_count =
        (code_size + kGuestMemoryPageSize - 1U) / kGuestMemoryPageSize;
    const std::size_t mapped_size =
        page_count * static_cast<std::size_t>(kGuestMemoryPageSize);
    const std::uint64_t guest_end =
        static_cast<std::uint64_t>(guest_base) + mapped_size;
    if (guest_end > 0x100000000ULL) {
        return GuestApiThunkError::AddressOverflow;
    }

    try {
        // INT3 is the default guard byte; each stub receives an aligned UD2
        // immediately after RET so accidental fall-through faults deterministically.
        std::vector<std::uint8_t> code(mapped_size, 0xccU);
        GuestApiRegistry candidate_registry;
        for (std::size_t index = 0; index < entries_.size(); ++index) {
            const Entry& entry = entries_[index];
            const std::size_t offset = index * kGuestApiThunkSize;
            code[offset] = 0xcdU;  // INT imm8: backend-specific guest API trap.
            code[offset + 1U] = kGuestApiTrapVector;

            if (entry.calling_convention == GuestApiCallingConvention::Stdcall) {
                code[offset + 2U] = 0xc2U;  // RET imm16 performs stdcall cleanup.
                code[offset + 3U] = static_cast<std::uint8_t>(entry.argument_bytes & 0xffU);
                code[offset + 4U] = static_cast<std::uint8_t>(
                    (entry.argument_bytes >> 8U) & 0xffU);
                code[offset + 5U] = 0x0fU;  // UD2 guard after stdcall RET imm16.
                code[offset + 6U] = 0x0bU;
            } else {
                code[offset + 2U] = 0xc3U;  // RET leaves cdecl cleanup to the caller.
                code[offset + 3U] = 0x0fU;  // UD2 guard after cdecl RET.
                code[offset + 4U] = 0x0bU;
            }

            const std::uint64_t address =
                static_cast<std::uint64_t>(guest_base) + offset;
            if (address > std::numeric_limits<std::uint32_t>::max()) {
                return GuestApiThunkError::AddressOverflow;
            }

            const GuestApiRegistryError registry_error = entry.by_ordinal
                ? candidate_registry.RegisterByOrdinal(
                      entry.library_name.c_str(), entry.ordinal,
                      static_cast<std::uint32_t>(address))
                : candidate_registry.RegisterByName(
                      entry.library_name.c_str(), entry.function_name.c_str(),
                      static_cast<std::uint32_t>(address));
            if (registry_error == GuestApiRegistryError::OutOfMemory) {
                return GuestApiThunkError::OutOfMemory;
            }
            if (registry_error != GuestApiRegistryError::None) {
                return registry_error == GuestApiRegistryError::CapacityExceeded
                           ? GuestApiThunkError::CapacityExceeded
                           : GuestApiThunkError::InvalidArgument;
            }
        }

        const GuestMemoryError map_error =
            memory->MapRegion(guest_base, code.data(), code.size(),
                              kGuestMemoryRead | kGuestMemoryExecute);
        if (map_error != GuestMemoryError::None) {
            if (out_memory_error != nullptr) {
                *out_memory_error = map_error;
            }
            return map_error == GuestMemoryError::OutOfMemory
                       ? GuestApiThunkError::OutOfMemory
                       : GuestApiThunkError::MemoryMappingFailed;
        }

        registry_ = std::move(candidate_registry);
        guest_base_ = guest_base;
        mapped_size_ = mapped_size;
        built_ = true;
        return GuestApiThunkError::None;
    } catch (const std::bad_alloc&) {
        return GuestApiThunkError::OutOfMemory;
    } catch (const std::length_error&) {
        return GuestApiThunkError::OutOfMemory;
    }
}

GuestApiThunkError GuestApiThunkTable::Unmap(
    X86GuestMemory* memory,
    GuestMemoryError* out_memory_error) {
    if (out_memory_error != nullptr) {
        *out_memory_error = GuestMemoryError::None;
    }
    if (memory == nullptr) {
        return GuestApiThunkError::InvalidArgument;
    }
    if (!built_) {
        return GuestApiThunkError::NotBuilt;
    }

    const GuestMemoryError unmap_error = memory->UnmapRegion(guest_base_);
    if (unmap_error != GuestMemoryError::None) {
        if (out_memory_error != nullptr) {
            *out_memory_error = unmap_error;
        }
        return GuestApiThunkError::MemoryUnmappingFailed;
    }

    registry_.Clear();
    guest_base_ = 0U;
    mapped_size_ = 0U;
    built_ = false;
    return GuestApiThunkError::None;
}

PeMapError GuestApiThunkTable::BindImports(PeMappedImage* image) {
    if (!built_) {
        return PeMapError::ImportResolutionFailed;
    }
    return BindPe32Imports(
        image, &GuestApiRegistry::ResolveCallback, &registry_);
}

bool GuestApiThunkTable::GetThunkInfo(std::size_t index,
                                      GuestApiThunkInfo* out_info) const noexcept {
    if (out_info == nullptr) {
        return false;
    }
    // Failed metadata lookups must not retain a previous thunk record.
    *out_info = GuestApiThunkInfo{};
    if (!built_ || index >= entries_.size()) {
        return false;
    }

    const Entry& entry = entries_[index];
    const std::uint64_t address =
        static_cast<std::uint64_t>(guest_base_) + index * kGuestApiThunkSize;
    if (address > std::numeric_limits<std::uint32_t>::max()) {
        return false;
    }

    out_info->guest_address = static_cast<std::uint32_t>(address);
    out_info->library_name = entry.library_name.c_str();
    out_info->function_name = entry.by_ordinal ? nullptr : entry.function_name.c_str();
    out_info->ordinal = entry.ordinal;
    out_info->argument_bytes = entry.argument_bytes;
    out_info->calling_convention = entry.calling_convention;
    out_info->by_ordinal = entry.by_ordinal;
    return true;
}

bool GuestApiThunkTable::ResolveTrap(std::uint32_t eip_after_trap,
                                     GuestApiThunkInfo* out_info) const noexcept {
    if (out_info == nullptr) {
        return false;
    }
    // Invalid trap addresses must not leave an earlier thunk record in output.
    *out_info = GuestApiThunkInfo{};
    if (!built_ || eip_after_trap < 2U) {
        return false;
    }

    const std::uint32_t thunk_address = eip_after_trap - 2U;
    if (thunk_address < guest_base_) {
        return false;
    }

    const std::uint32_t offset = thunk_address - guest_base_;
    if ((offset % kGuestApiThunkSize) != 0U) {
        return false;
    }
    return GetThunkInfo(offset / kGuestApiThunkSize, out_info);
}

bool GuestApiThunkTable::ResolveByName(
    const char* library_name,
    const char* function_name,
    std::uint32_t* out_guest_address) const noexcept {
    if (!built_) {
        if (out_guest_address != nullptr) {
            *out_guest_address = 0U;
        }
        return false;
    }
    return registry_.Resolve(library_name, false, 0U, function_name,
                             out_guest_address);
}

bool GuestApiThunkTable::ResolveByOrdinal(
    const char* library_name,
    std::uint16_t ordinal,
    std::uint32_t* out_guest_address) const noexcept {
    if (!built_) {
        if (out_guest_address != nullptr) {
            *out_guest_address = 0U;
        }
        return false;
    }
    return registry_.Resolve(library_name, true, ordinal, nullptr,
                             out_guest_address);
}

std::size_t GuestApiThunkTable::GetThunkCount() const noexcept {
    return entries_.size();
}

std::size_t GuestApiThunkTable::GetMappedSize() const noexcept {
    return mapped_size_;
}

std::uint32_t GuestApiThunkTable::GetGuestBase() const noexcept {
    return guest_base_;
}

bool GuestApiThunkTable::IsBuilt() const noexcept {
    return built_;
}

const char* GuestApiRegistryErrorName(GuestApiRegistryError error) noexcept {
    switch (error) {
        case GuestApiRegistryError::None: return "success";
        case GuestApiRegistryError::InvalidLibraryName: return "invalid import library name";
        case GuestApiRegistryError::InvalidFunctionName: return "invalid import function name";
        case GuestApiRegistryError::InvalidGuestAddress: return "guest API address must be nonzero";
        case GuestApiRegistryError::DuplicateSymbol: return "import symbol already has a different guest address";
        case GuestApiRegistryError::CapacityExceeded: return "guest API registry capacity exceeded";
        case GuestApiRegistryError::OutOfMemory: return "out of memory while updating guest API registry";
    }
    return "unknown guest API registry error";
}

const char* GuestApiThunkErrorName(GuestApiThunkError error) noexcept {
    switch (error) {
        case GuestApiThunkError::None: return "success";
        case GuestApiThunkError::InvalidArgument: return "invalid API thunk argument";
        case GuestApiThunkError::InvalidLibraryName: return "invalid API thunk library name";
        case GuestApiThunkError::InvalidFunctionName: return "invalid API thunk function name";
        case GuestApiThunkError::InvalidCallingConvention: return "unsupported API thunk calling convention";
        case GuestApiThunkError::InvalidArgumentByteCount: return "API thunk argument size must be a multiple of four";
        case GuestApiThunkError::DuplicateSymbol: return "API thunk symbol has conflicting metadata";
        case GuestApiThunkError::CapacityExceeded: return "API thunk table capacity exceeded";
        case GuestApiThunkError::InvalidGuestBase: return "API thunk base must be nonzero and 4 KiB aligned";
        case GuestApiThunkError::AddressOverflow: return "API thunk region exceeds the 32-bit guest address space";
        case GuestApiThunkError::AlreadyBuilt: return "API thunk table is already built";
        case GuestApiThunkError::NotBuilt: return "API thunk table has not been built";
        case GuestApiThunkError::MemoryMappingFailed: return "unable to map API thunk code into guest memory";
        case GuestApiThunkError::MemoryUnmappingFailed: return "unable to unmap API thunk code from guest memory";
        case GuestApiThunkError::OutOfMemory: return "out of memory while preparing guest API thunks";
    }
    return "unknown API thunk error";
}

}  // namespace aml_asi
