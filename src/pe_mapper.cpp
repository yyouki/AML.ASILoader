#include "aml_asi/pe_mapper.h"

#include <algorithm>
#include <cstring>
#include <limits>
#include <new>
#include <stdexcept>
#include <utility>

namespace aml_asi {
namespace {

constexpr std::uint16_t kRelocationAbsolute = 0;
constexpr std::uint16_t kRelocationHighLow = 3;
constexpr std::uint32_t kOrdinalFlag32 = 0x80000000U;
constexpr std::size_t kSectionHeaderSize = 40;
constexpr std::size_t kImportDescriptorSize = 20;
constexpr std::size_t kRelocationBlockHeaderSize = 8;
constexpr std::size_t kMaximumImports = 8192;
constexpr std::size_t kMaximumExports = 16384;
constexpr std::size_t kExportDirectorySize = 40;
constexpr std::size_t kMaximumThunksPerLibrary = 4096;
constexpr std::size_t kMaximumStringLength = 4096;
constexpr std::size_t kTlsDirectory32Size = 24U;
constexpr std::size_t kMaximumTlsCallbacks = 128U;
constexpr std::uint32_t kMaximumTlsTemplateSize = 64U * 1024U * 1024U;
constexpr std::uint32_t kSectionMemRead = 0x40000000U;
constexpr std::uint32_t kSectionMemWrite = 0x80000000U;
constexpr std::uint32_t kSectionMemExecute = 0x20000000U;

bool HasRange(std::size_t total, std::size_t offset, std::size_t length) noexcept {
    return offset <= total && length <= total - offset;
}

std::uint16_t ReadU16(const std::uint8_t* data, std::size_t offset) noexcept {
    return static_cast<std::uint16_t>(data[offset]) |
           static_cast<std::uint16_t>(static_cast<std::uint16_t>(data[offset + 1]) << 8U);
}

std::uint32_t ReadU32(const std::uint8_t* data, std::size_t offset) noexcept {
    return static_cast<std::uint32_t>(data[offset]) |
           (static_cast<std::uint32_t>(data[offset + 1]) << 8U) |
           (static_cast<std::uint32_t>(data[offset + 2]) << 16U) |
           (static_cast<std::uint32_t>(data[offset + 3]) << 24U);
}

void WriteU32(std::uint8_t* data, std::size_t offset, std::uint32_t value) noexcept {
    data[offset] = static_cast<std::uint8_t>(value & 0xffU);
    data[offset + 1] = static_cast<std::uint8_t>((value >> 8U) & 0xffU);
    data[offset + 2] = static_cast<std::uint8_t>((value >> 16U) & 0xffU);
    data[offset + 3] = static_cast<std::uint8_t>((value >> 24U) & 0xffU);
}

bool ReadImageString(const std::vector<std::uint8_t>& image,
                     std::uint32_t rva,
                     std::string* out_string) {
    if (out_string == nullptr || rva >= image.size()) {
        return false;
    }

    const std::size_t maximum =
        std::min(kMaximumStringLength, image.size() - static_cast<std::size_t>(rva));
    const auto begin = image.begin() + rva;
    const auto end = begin + maximum;
    const auto terminator = std::find(begin, end, static_cast<std::uint8_t>(0));
    if (terminator == end) {
        return false;
    }

    out_string->assign(reinterpret_cast<const char*>(&image[rva]),
                       static_cast<std::size_t>(terminator - begin));
    return !out_string->empty();
}

PeMapError ApplyRelocations(PeMappedImage* image) {
    const PeDataDirectory directory = image->info.relocation_directory;
    const std::int64_t delta =
        static_cast<std::int64_t>(image->guest_base) -
        static_cast<std::int64_t>(image->info.image_base);

    if (directory.rva == 0 || directory.size == 0) {
        return delta == 0 ? PeMapError::None : PeMapError::MissingRelocationTable;
    }

    std::size_t cursor = directory.rva;
    std::size_t remaining = directory.size;
    while (remaining != 0) {
        if (remaining < kRelocationBlockHeaderSize ||
            !HasRange(image->bytes.size(), cursor, kRelocationBlockHeaderSize)) {
            return PeMapError::MalformedRelocationBlock;
        }

        const std::uint32_t page_rva = ReadU32(image->bytes.data(), cursor);
        const std::uint32_t block_size = ReadU32(image->bytes.data(), cursor + 4);
        if (block_size < kRelocationBlockHeaderSize ||
            block_size > remaining ||
            ((block_size - kRelocationBlockHeaderSize) % 2U) != 0 ||
            page_rva >= image->bytes.size()) {
            return PeMapError::MalformedRelocationBlock;
        }

        const std::size_t entry_count =
            (block_size - kRelocationBlockHeaderSize) / sizeof(std::uint16_t);
        for (std::size_t index = 0; index < entry_count; ++index) {
            const std::uint16_t entry =
                ReadU16(image->bytes.data(), cursor + kRelocationBlockHeaderSize + index * 2U);
            const std::uint16_t type = static_cast<std::uint16_t>(entry >> 12U);
            const std::uint32_t offset = entry & 0x0fffU;

            if (type == kRelocationAbsolute || delta == 0) {
                continue;
            }
            if (type != kRelocationHighLow) {
                return PeMapError::UnsupportedRelocationType;
            }

            const std::uint64_t target_rva =
                static_cast<std::uint64_t>(page_rva) + offset;
            if (target_rva > std::numeric_limits<std::uint32_t>::max() ||
                !HasRange(image->bytes.size(), static_cast<std::size_t>(target_rva), 4U)) {
                return PeMapError::MalformedRelocationBlock;
            }

            const std::uint32_t old_value =
                ReadU32(image->bytes.data(), static_cast<std::size_t>(target_rva));
            const std::int64_t relocated_value =
                static_cast<std::int64_t>(old_value) + delta;
            if (relocated_value < 0 ||
                relocated_value > std::numeric_limits<std::uint32_t>::max()) {
                return PeMapError::RelocationValueOverflow;
            }
            WriteU32(image->bytes.data(), static_cast<std::size_t>(target_rva),
                     static_cast<std::uint32_t>(relocated_value));
        }

        cursor += block_size;
        remaining -= block_size;
    }

    return PeMapError::None;
}

PeMapError ReadImports(PeMappedImage* image) {
    const PeDataDirectory directory = image->info.import_directory;
    if (directory.rva == 0 || directory.size == 0) {
        return PeMapError::None;
    }
    if (directory.size < kImportDescriptorSize) {
        return PeMapError::MalformedImportDirectory;
    }

    const std::size_t directory_end =
        static_cast<std::size_t>(directory.rva) + directory.size;
    std::size_t descriptor_offset = directory.rva;
    bool found_terminator = false;

    while (descriptor_offset + kImportDescriptorSize <= directory_end) {
        const std::uint32_t original_first_thunk =
            ReadU32(image->bytes.data(), descriptor_offset);
        const std::uint32_t timestamp = ReadU32(image->bytes.data(), descriptor_offset + 4U);
        const std::uint32_t forwarder_chain =
            ReadU32(image->bytes.data(), descriptor_offset + 8U);
        const std::uint32_t name_rva =
            ReadU32(image->bytes.data(), descriptor_offset + 12U);
        const std::uint32_t first_thunk =
            ReadU32(image->bytes.data(), descriptor_offset + 16U);

        if (original_first_thunk == 0 && timestamp == 0 && forwarder_chain == 0 &&
            name_rva == 0 && first_thunk == 0) {
            found_terminator = true;
            break;
        }
        if (name_rva == 0 || first_thunk == 0) {
            return PeMapError::MalformedImportDirectory;
        }

        std::string library_name;
        if (!ReadImageString(image->bytes, name_rva, &library_name)) {
            return PeMapError::InvalidImportName;
        }

        const std::uint32_t lookup_rva =
            original_first_thunk != 0 ? original_first_thunk : first_thunk;
        bool thunk_terminated = false;
        for (std::size_t thunk_index = 0;
             thunk_index < kMaximumThunksPerLibrary;
             ++thunk_index) {
            const std::uint64_t lookup_slot =
                static_cast<std::uint64_t>(lookup_rva) + thunk_index * 4U;
            const std::uint64_t iat_slot =
                static_cast<std::uint64_t>(first_thunk) + thunk_index * 4U;
            if (lookup_slot > std::numeric_limits<std::uint32_t>::max() ||
                iat_slot > std::numeric_limits<std::uint32_t>::max() ||
                !HasRange(image->bytes.size(), static_cast<std::size_t>(lookup_slot), 4U) ||
                !HasRange(image->bytes.size(), static_cast<std::size_t>(iat_slot), 4U)) {
                return PeMapError::MalformedImportDirectory;
            }

            const std::uint32_t thunk =
                ReadU32(image->bytes.data(), static_cast<std::size_t>(lookup_slot));
            if (thunk == 0) {
                thunk_terminated = true;
                break;
            }
            if (image->imports.size() >= kMaximumImports) {
                return PeMapError::TooManyImports;
            }

            PeImportSymbol symbol{};
            symbol.library_name = library_name;
            symbol.iat_rva = static_cast<std::uint32_t>(iat_slot);
            symbol.by_ordinal = (thunk & kOrdinalFlag32) != 0;
            if (symbol.by_ordinal) {
                symbol.ordinal = static_cast<std::uint16_t>(thunk & 0xffffU);
            } else {
                if (thunk > std::numeric_limits<std::uint32_t>::max() - 2U ||
                    !HasRange(image->bytes.size(), thunk, 2U)) {
                    return PeMapError::MalformedImportDirectory;
                }
                if (!ReadImageString(image->bytes, thunk + 2U, &symbol.function_name)) {
                    return PeMapError::InvalidImportName;
                }
            }
            image->imports.push_back(std::move(symbol));
        }

        if (!thunk_terminated) {
            return PeMapError::TooManyImports;
        }
        descriptor_offset += kImportDescriptorSize;
    }

    return found_terminator ? PeMapError::None : PeMapError::MalformedImportDirectory;
}


PeMapError ReadExports(PeMappedImage* image) {
    const PeDataDirectory directory = image->info.export_directory;
    if (directory.rva == 0 && directory.size == 0) {
        return PeMapError::None;
    }
    if (directory.size < kExportDirectorySize ||
        !HasRange(image->bytes.size(), directory.rva, directory.size)) {
        return PeMapError::MalformedExportDirectory;
    }

    const std::size_t directory_begin = directory.rva;
    const std::size_t directory_end = directory_begin + directory.size;
    const std::uint32_t ordinal_base = ReadU32(image->bytes.data(), directory_begin + 16U);
    const std::uint32_t function_count = ReadU32(image->bytes.data(), directory_begin + 20U);
    const std::uint32_t name_count = ReadU32(image->bytes.data(), directory_begin + 24U);
    const std::uint32_t functions_rva = ReadU32(image->bytes.data(), directory_begin + 28U);
    const std::uint32_t names_rva = ReadU32(image->bytes.data(), directory_begin + 32U);
    const std::uint32_t ordinals_rva = ReadU32(image->bytes.data(), directory_begin + 36U);

    if (function_count > kMaximumExports || name_count > kMaximumExports) {
        return PeMapError::TooManyExports;
    }
    // Multiple exported names may alias the same EAT slot.
    if (function_count != 0 &&
        static_cast<std::uint64_t>(ordinal_base) + function_count - 1U >
            std::numeric_limits<std::uint32_t>::max()) {
        return PeMapError::MalformedExportDirectory;
    }

    const auto has_array = [&image](std::uint32_t rva,
                                    std::uint32_t count,
                                    std::size_t element_size) {
        if (count == 0) {
            return true;
        }
        if (rva == 0 || count > std::numeric_limits<std::size_t>::max() / element_size) {
            return false;
        }
        return HasRange(image->bytes.size(), rva,
                        static_cast<std::size_t>(count) * element_size);
    };

    if (!has_array(functions_rva, function_count, sizeof(std::uint32_t)) ||
        !has_array(names_rva, name_count, sizeof(std::uint32_t)) ||
        !has_array(ordinals_rva, name_count, sizeof(std::uint16_t))) {
        return PeMapError::MalformedExportDirectory;
    }

    const std::size_t missing_symbol = std::numeric_limits<std::size_t>::max();
    std::vector<std::size_t> symbol_by_function(function_count, missing_symbol);
    image->exports.reserve(function_count);

    for (std::uint32_t index = 0; index < function_count; ++index) {
        const std::uint32_t function_rva =
            ReadU32(image->bytes.data(),
                    static_cast<std::size_t>(functions_rva) +
                        static_cast<std::size_t>(index) * sizeof(std::uint32_t));
        if (function_rva == 0) {
            continue;
        }
        if (function_rva >= image->bytes.size()) {
            return PeMapError::MalformedExportDirectory;
        }

        PeExportSymbol symbol{};
        symbol.ordinal = ordinal_base + index;
        symbol.function_rva = function_rva;

        if (function_rva >= directory_begin && function_rva < directory_end) {
            const std::size_t maximum =
                std::min(kMaximumStringLength, directory_end - function_rva);
            const auto begin = image->bytes.begin() + function_rva;
            const auto end = begin + maximum;
            const auto terminator =
                std::find(begin, end, static_cast<std::uint8_t>(0));
            if (terminator == end || terminator == begin) {
                return PeMapError::InvalidExportName;
            }
            symbol.forwarder.assign(
                reinterpret_cast<const char*>(&image->bytes[function_rva]),
                static_cast<std::size_t>(terminator - begin));
            symbol.forwarded = true;
        }

        symbol_by_function[index] = image->exports.size();
        image->exports.push_back(std::move(symbol));
    }

    for (std::uint32_t index = 0; index < name_count; ++index) {
        const std::uint32_t name_rva =
            ReadU32(image->bytes.data(),
                    static_cast<std::size_t>(names_rva) +
                        static_cast<std::size_t>(index) * sizeof(std::uint32_t));
        const std::uint16_t function_index =
            ReadU16(image->bytes.data(),
                    static_cast<std::size_t>(ordinals_rva) +
                        static_cast<std::size_t>(index) * sizeof(std::uint16_t));
        if (function_index >= function_count ||
            symbol_by_function[function_index] == missing_symbol) {
            return PeMapError::InvalidExportOrdinal;
        }

        std::string name;
        if (name_rva == 0 || !ReadImageString(image->bytes, name_rva, &name)) {
            return PeMapError::InvalidExportName;
        }
        image->exports[symbol_by_function[function_index]].names.push_back(std::move(name));
    }

    return PeMapError::None;
}


bool IsRvaInSectionWithFlags(const PeMappedImage& image,
                             std::uint32_t rva,
                             std::size_t size,
                             std::uint32_t required_flags) noexcept {
    if (size == 0U || !HasRange(image.bytes.size(), rva, size)) {
        return false;
    }

    for (std::uint16_t index = 0U; index < image.info.section_count; ++index) {
        const std::size_t section_offset =
            static_cast<std::size_t>(image.info.section_table_offset) +
            static_cast<std::size_t>(index) * kSectionHeaderSize;
        if (!HasRange(image.bytes.size(), section_offset, kSectionHeaderSize)) {
            return false;
        }
        const std::uint32_t virtual_size =
            ReadU32(image.bytes.data(), section_offset + 8U);
        const std::uint32_t virtual_address =
            ReadU32(image.bytes.data(), section_offset + 12U);
        const std::uint32_t raw_size =
            ReadU32(image.bytes.data(), section_offset + 16U);
        const std::uint32_t mapped_size = std::max(virtual_size, raw_size);
        const std::uint32_t characteristics =
            ReadU32(image.bytes.data(), section_offset + 36U);
        if ((characteristics & required_flags) != required_flags ||
            mapped_size == 0U || rva < virtual_address) {
            continue;
        }

        const std::uint64_t section_end =
            static_cast<std::uint64_t>(virtual_address) + mapped_size;
        const std::uint64_t requested_end =
            static_cast<std::uint64_t>(rva) + size;
        if (requested_end <= section_end &&
            requested_end <= image.bytes.size()) {
            return true;
        }
    }
    return false;
}

PeMapError ReadTlsDirectory(PeMappedImage* image) {
    if (image == nullptr) {
        return PeMapError::InvalidArgument;
    }
    image->tls = {};
    const PeDataDirectory directory = image->info.tls_directory;
    if (directory.rva == 0U && directory.size == 0U) {
        return PeMapError::None;
    }
    if (directory.size < kTlsDirectory32Size ||
        !HasRange(image->bytes.size(), directory.rva, kTlsDirectory32Size) ||
        !IsRvaInSectionWithFlags(*image, directory.rva,
                                 kTlsDirectory32Size, kSectionMemRead)) {
        return PeMapError::MalformedTlsDirectory;
    }

    const std::size_t offset = directory.rva;
    const std::uint32_t raw_start_va = ReadU32(image->bytes.data(), offset);
    const std::uint32_t raw_end_va = ReadU32(image->bytes.data(), offset + 4U);
    const std::uint32_t index_va = ReadU32(image->bytes.data(), offset + 8U);
    const std::uint32_t callbacks_va = ReadU32(image->bytes.data(), offset + 12U);
    const std::uint32_t zero_fill = ReadU32(image->bytes.data(), offset + 16U);
    const std::uint32_t characteristics = ReadU32(image->bytes.data(), offset + 20U);

    // IMAGE_TLS_DIRECTORY32 stores VAs, not RVAs. Relocations have already
    // been applied, so convert each guest VA relative to this mapped image.
    const auto va_to_rva = [image](std::uint32_t va,
                                   bool allow_image_end,
                                   std::uint32_t* out_rva) noexcept {
        if (out_rva == nullptr || va < image->guest_base) {
            return false;
        }
        const std::uint64_t rva =
            static_cast<std::uint64_t>(va) - image->guest_base;
        if (rva > image->bytes.size() ||
            (!allow_image_end && rva == image->bytes.size())) {
            return false;
        }
        *out_rva = static_cast<std::uint32_t>(rva);
        return true;
    };

    PeTlsDirectoryInfo parsed{};
    if ((raw_start_va == 0U) != (raw_end_va == 0U)) {
        return PeMapError::InvalidTlsAddress;
    }
    if (raw_start_va != 0U) {
        if (!va_to_rva(raw_start_va, false, &parsed.template_start_rva) ||
            !va_to_rva(raw_end_va, true, &parsed.template_end_rva) ||
            parsed.template_end_rva < parsed.template_start_rva) {
            return PeMapError::InvalidTlsAddress;
        }
        const std::uint32_t initialized_size =
            parsed.template_end_rva - parsed.template_start_rva;
        if (initialized_size != 0U &&
            !IsRvaInSectionWithFlags(*image, parsed.template_start_rva,
                                     initialized_size, kSectionMemRead)) {
            return PeMapError::InvalidTlsAddress;
        }
        if (initialized_size > kMaximumTlsTemplateSize ||
            zero_fill > kMaximumTlsTemplateSize - initialized_size) {
            return PeMapError::InvalidTlsAddress;
        }
    } else if (zero_fill > kMaximumTlsTemplateSize) {
        return PeMapError::InvalidTlsAddress;
    }

    if (index_va != 0U) {
        if (!va_to_rva(index_va, false, &parsed.index_rva) ||
            !IsRvaInSectionWithFlags(*image, parsed.index_rva,
                                     sizeof(std::uint32_t), kSectionMemWrite)) {
            return PeMapError::InvalidTlsAddress;
        }
    }

    if (callbacks_va != 0U) {
        if (!va_to_rva(callbacks_va, false, &parsed.callbacks_array_rva)) {
            return PeMapError::InvalidTlsAddress;
        }

        bool terminated = false;
        for (std::size_t index = 0U; index <= kMaximumTlsCallbacks; ++index) {
            const std::uint64_t slot_rva =
                static_cast<std::uint64_t>(parsed.callbacks_array_rva) +
                index * sizeof(std::uint32_t);
            if (slot_rva > std::numeric_limits<std::uint32_t>::max() ||
                !IsRvaInSectionWithFlags(
                    *image, static_cast<std::uint32_t>(slot_rva),
                    sizeof(std::uint32_t), kSectionMemRead)) {
                return PeMapError::InvalidTlsAddress;
            }

            const std::uint32_t callback_va =
                ReadU32(image->bytes.data(), static_cast<std::size_t>(slot_rva));
            if (callback_va == 0U) {
                terminated = true;
                break;
            }

            std::uint32_t callback_rva = 0U;
            if (!va_to_rva(callback_va, false, &callback_rva) ||
                !IsRvaInSectionWithFlags(
                    *image, callback_rva, 1U, kSectionMemExecute)) {
                return PeMapError::InvalidTlsAddress;
            }
            if (index == kMaximumTlsCallbacks) {
                return PeMapError::TooManyTlsCallbacks;
            }
            parsed.callback_rvas.push_back(callback_rva);
        }
        if (!terminated) {
            return PeMapError::TooManyTlsCallbacks;
        }
    }

    // Only the documented alignment nibble is accepted; the remaining bits
    // are reserved by the PE specification.
    const std::uint32_t alignment = (characteristics >> 20U) & 0x0fU;
    if ((characteristics & 0xff0fffffU) != 0U || alignment == 0x0fU) {
        return PeMapError::MalformedTlsDirectory;
    }

    parsed.size_of_zero_fill = zero_fill;
    parsed.characteristics = characteristics;
    image->tls = std::move(parsed);
    return PeMapError::None;
}

}  // namespace

namespace {
void ResetMappedImage(PeMappedImage* image) noexcept {
    if (image == nullptr) {
        return;
    }
    image->bytes.clear();
    image->imports.clear();
    image->exports.clear();
    image->tls = PeTlsDirectoryInfo{};
    image->info = PeImageInfo{};
    image->guest_base = 0U;
    image->entry_point = 0U;
}
}  // namespace

PeMapError MapPe32Image(const std::uint8_t* file_data,
                        std::size_t file_size,
                        std::uint32_t guest_base,
                        PeMappedImage* out_image,
                        PeParseError* out_parse_error) {
    if (out_parse_error != nullptr) {
        *out_parse_error = PeParseError::None;
    }
    if (out_image == nullptr) {
        return PeMapError::InvalidArgument;
    }

    // Clear stale caller state before validating the remaining arguments.
    ResetMappedImage(out_image);
    if (file_data == nullptr || guest_base == 0U) {
        return PeMapError::InvalidArgument;
    }
    try {
        PeImageInfo info{};
        const PeParseError parse_error = ParsePe32X86(file_data, file_size, &info);
        if (out_parse_error != nullptr) {
            *out_parse_error = parse_error;
        }
        if (parse_error != PeParseError::None) {
            return PeMapError::PeParseFailed;
        }

        const std::uint64_t guest_end =
            static_cast<std::uint64_t>(guest_base) + info.image_size;
        if (guest_end > 0x100000000ULL) {
            return PeMapError::GuestAddressOverflow;
        }

        out_image->bytes.assign(info.image_size, 0U);
        out_image->info = info;
        out_image->guest_base = guest_base;

        // Headers and all section contents live in the guest image buffer.
        std::copy(file_data, file_data + info.headers_size, out_image->bytes.begin());
        for (std::uint16_t index = 0U; index < info.section_count; ++index) {
            const std::size_t section_offset =
                static_cast<std::size_t>(info.section_table_offset) +
                static_cast<std::size_t>(index) * kSectionHeaderSize;
            const std::uint32_t raw_size =
                ReadU32(file_data, section_offset + 16U);
            const std::uint32_t raw_offset =
                ReadU32(file_data, section_offset + 20U);
            const std::uint32_t virtual_address =
                ReadU32(file_data, section_offset + 12U);
            if (raw_size == 0U) {
                continue;
            }

            std::copy(file_data + raw_offset,
                      file_data + raw_offset + raw_size,
                      out_image->bytes.begin() + virtual_address);
        }

        const PeMapError relocation_error = ApplyRelocations(out_image);
        if (relocation_error != PeMapError::None) {
            out_image->bytes.clear();
            return relocation_error;
        }

        const PeMapError tls_error = ReadTlsDirectory(out_image);
        if (tls_error != PeMapError::None) {
            out_image->bytes.clear();
            out_image->tls = PeTlsDirectoryInfo{};
            return tls_error;
        }

        const PeMapError export_error = ReadExports(out_image);
        if (export_error != PeMapError::None) {
            out_image->bytes.clear();
            out_image->exports.clear();
            out_image->tls = PeTlsDirectoryInfo{};
            return export_error;
        }

        const PeMapError import_error = ReadImports(out_image);
        if (import_error != PeMapError::None) {
            out_image->bytes.clear();
            out_image->imports.clear();
            out_image->exports.clear();
            out_image->tls = PeTlsDirectoryInfo{};
            return import_error;
        }

        if (info.entry_point_rva != 0U) {
            out_image->entry_point = guest_base + info.entry_point_rva;
        }
        return PeMapError::None;
    } catch (const std::bad_alloc&) {
        ResetMappedImage(out_image);
        return PeMapError::OutOfMemory;
    } catch (const std::length_error&) {
        ResetMappedImage(out_image);
        return PeMapError::OutOfMemory;
    }
}

PeMapError BindPe32Imports(PeMappedImage* image,
                           PeImportResolver resolver,
                           void* user_data) {
    if (image == nullptr || image->bytes.empty()) {
        return PeMapError::InvalidArgument;
    }
    if (!image->imports.empty() && resolver == nullptr) {
        return PeMapError::ImportResolutionFailed;
    }

    struct PendingBinding {
        std::uint32_t iat_rva = 0U;
        std::uint32_t guest_address = 0U;
    };

    try {
        // Resolve and validate every import before modifying the guest IAT.
        std::vector<PendingBinding> pending_bindings;
        pending_bindings.reserve(image->imports.size());
        for (const PeImportSymbol& symbol : image->imports) {
            std::uint32_t guest_address = 0U;
            const bool resolved = resolver(symbol.library_name.c_str(),
                                           symbol.by_ordinal,
                                           symbol.ordinal,
                                           symbol.function_name.c_str(),
                                           &guest_address,
                                           user_data);
            if (!resolved || guest_address == 0U ||
                !HasRange(image->bytes.size(), symbol.iat_rva, 4U)) {
                return PeMapError::ImportResolutionFailed;
            }
            pending_bindings.push_back({symbol.iat_rva, guest_address});
        }

        // Commit only after the complete import set has been resolved successfully.
        for (const PendingBinding& binding : pending_bindings) {
            WriteU32(image->bytes.data(), binding.iat_rva, binding.guest_address);
        }
        return PeMapError::None;
    } catch (const std::bad_alloc&) {
        return PeMapError::OutOfMemory;
    } catch (const std::length_error&) {
        return PeMapError::OutOfMemory;
    }
}

const char* PeMapErrorName(PeMapError error) noexcept {
    switch (error) {
        case PeMapError::None: return "success";
        case PeMapError::InvalidArgument: return "invalid mapper argument";
        case PeMapError::PeParseFailed: return "PE parser rejected the input";
        case PeMapError::GuestAddressOverflow: return "guest image exceeds the 32-bit address space";
        case PeMapError::MissingRelocationTable: return "image requires relocation but has no relocation table";
        case PeMapError::MalformedRelocationBlock: return "malformed base relocation block";
        case PeMapError::UnsupportedRelocationType: return "unsupported base relocation type";
        case PeMapError::RelocationValueOverflow: return "relocated 32-bit value overflow";
        case PeMapError::MalformedImportDirectory: return "malformed import directory";
        case PeMapError::InvalidImportName: return "invalid or unterminated import name";
        case PeMapError::TooManyImports: return "import table exceeds the safety limit";
        case PeMapError::ImportResolutionFailed: return "one or more imports could not be resolved";
        case PeMapError::MalformedExportDirectory: return "malformed PE export directory";
        case PeMapError::InvalidExportName: return "invalid or unterminated PE export name/forwarder";
        case PeMapError::InvalidExportOrdinal: return "export name refers to an invalid ordinal slot";
        case PeMapError::TooManyExports: return "export table exceeds the safety limit";
        case PeMapError::MalformedTlsDirectory: return "malformed PE32 TLS directory";
        case PeMapError::InvalidTlsAddress: return "TLS address is outside the mapped image or required section permissions";
        case PeMapError::TooManyTlsCallbacks: return "TLS callback array exceeds the safety limit or is unterminated";
        case PeMapError::OutOfMemory: return "out of memory while mapping or binding PE image";
    }
    return "unknown PE mapper error";
}

}  // namespace aml_asi
