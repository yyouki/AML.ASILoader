#include "aml_asi/pe_image.h"

#include <limits>

namespace aml_asi {
namespace {

constexpr std::uint16_t kMachineI386 = 0x014c;
constexpr std::uint16_t kPe32Magic = 0x010b;
constexpr std::uint16_t kDosSignature = 0x5a4d;  // MZ
constexpr std::uint32_t kPeSignature = 0x00004550;  // PE\0\0
constexpr std::uint16_t kMaxSections = 96;
constexpr std::uint32_t kMaxImageSize = 256U * 1024U * 1024U;
constexpr std::size_t kDosHeaderMinimum = 64;
constexpr std::size_t kCoffHeaderSize = 20;
constexpr std::size_t kPe32MinimumOptionalHeader = 96;
constexpr std::size_t kSectionHeaderSize = 40;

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

}  // namespace

PeParseError ParsePe32X86(const std::uint8_t* data,
                          std::size_t size,
                          PeImageInfo* out_info) noexcept {
    if (out_info != nullptr) {
        *out_info = PeImageInfo{};
    }
    if (data == nullptr || out_info == nullptr) {
        return PeParseError::NullInput;
    }
    if (size < kDosHeaderMinimum) {
        return PeParseError::TruncatedDosHeader;
    }
    if (ReadU16(data, 0) != kDosSignature) {
        return PeParseError::InvalidDosSignature;
    }

    const std::uint32_t pe_offset_u32 = ReadU32(data, 0x3c);
    if (pe_offset_u32 > std::numeric_limits<std::size_t>::max()) {
        return PeParseError::InvalidPeOffset;
    }
    const std::size_t pe_offset = static_cast<std::size_t>(pe_offset_u32);
    if (pe_offset < kDosHeaderMinimum || !HasRange(size, pe_offset, 4)) {
        return PeParseError::InvalidPeOffset;
    }
    if (ReadU32(data, pe_offset) != kPeSignature) {
        return PeParseError::InvalidPeSignature;
    }

    const std::size_t coff_offset = pe_offset + 4;
    if (!HasRange(size, coff_offset, kCoffHeaderSize)) {
        return PeParseError::TruncatedCoffHeader;
    }
    const std::uint16_t machine = ReadU16(data, coff_offset);
    const std::uint16_t section_count = ReadU16(data, coff_offset + 2);
    const std::uint32_t timestamp = ReadU32(data, coff_offset + 4);
    const std::uint16_t optional_header_size = ReadU16(data, coff_offset + 16);
    const std::uint16_t characteristics = ReadU16(data, coff_offset + 18);

    if (machine != kMachineI386) {
        return PeParseError::UnsupportedMachine;
    }
    if ((characteristics & 0x2000U) == 0) {
        return PeParseError::NotDynamicLibrary;
    }
    if (section_count == 0 || section_count > kMaxSections) {
        return PeParseError::InvalidSectionCount;
    }

    const std::size_t optional_offset = coff_offset + kCoffHeaderSize;
    if (optional_header_size < kPe32MinimumOptionalHeader ||
        !HasRange(size, optional_offset, optional_header_size)) {
        return PeParseError::TruncatedOptionalHeader;
    }
    if (ReadU16(data, optional_offset) != kPe32Magic) {
        return PeParseError::UnsupportedOptionalHeader;
    }

    const std::uint32_t entry_point = ReadU32(data, optional_offset + 16);
    const std::uint32_t image_size = ReadU32(data, optional_offset + 56);
    const std::uint32_t headers_size = ReadU32(data, optional_offset + 60);

    if (image_size == 0 || image_size > kMaxImageSize) {
        return PeParseError::InvalidImageSize;
    }
    if (headers_size == 0 || headers_size > size || headers_size > image_size) {
        return PeParseError::InvalidHeadersSize;
    }
    if (entry_point != 0 && entry_point >= image_size) {
        return PeParseError::InvalidEntryPoint;
    }

    const std::size_t section_table_offset = optional_offset + optional_header_size;
    const std::size_t section_table_bytes =
        static_cast<std::size_t>(section_count) * kSectionHeaderSize;
    if (!HasRange(size, section_table_offset, section_table_bytes) ||
        section_table_offset + section_table_bytes > headers_size) {
        return PeParseError::TruncatedSectionTable;
    }

    for (std::uint16_t index = 0; index < section_count; ++index) {
        const std::size_t section_offset =
            section_table_offset + static_cast<std::size_t>(index) * kSectionHeaderSize;
        const std::uint32_t virtual_size = ReadU32(data, section_offset + 8);
        const std::uint32_t virtual_address = ReadU32(data, section_offset + 12);
        const std::uint32_t raw_size = ReadU32(data, section_offset + 16);
        const std::uint32_t raw_offset = ReadU32(data, section_offset + 20);

        if (raw_size != 0 &&
            (raw_offset < headers_size || !HasRange(size, raw_offset, raw_size))) {
            return PeParseError::InvalidSectionRange;
        }
        if (virtual_size != 0) {
            if (virtual_address >= image_size || virtual_size > image_size - virtual_address) {
                return PeParseError::InvalidSectionRange;
            }
        }
    }

    out_info->machine = machine;
    out_info->section_count = section_count;
    out_info->characteristics = characteristics;
    out_info->timestamp = timestamp;
    out_info->entry_point_rva = entry_point;
    out_info->image_size = image_size;
    out_info->headers_size = headers_size;
    return PeParseError::None;
}

const char* PeParseErrorName(PeParseError error) noexcept {
    switch (error) {
        case PeParseError::None: return "valid PE32 x86 image";
        case PeParseError::NullInput: return "null input or output";
        case PeParseError::TruncatedDosHeader: return "truncated DOS header";
        case PeParseError::InvalidDosSignature: return "invalid DOS signature";
        case PeParseError::InvalidPeOffset: return "invalid PE header offset";
        case PeParseError::TruncatedCoffHeader: return "truncated COFF header";
        case PeParseError::InvalidPeSignature: return "invalid PE signature";
        case PeParseError::UnsupportedMachine: return "unsupported machine (expected x86/I386)";
        case PeParseError::NotDynamicLibrary: return "PE image is not marked as a DLL";
        case PeParseError::InvalidSectionCount: return "invalid section count";
        case PeParseError::TruncatedOptionalHeader: return "truncated optional header";
        case PeParseError::UnsupportedOptionalHeader: return "unsupported optional header (expected PE32)";
        case PeParseError::InvalidImageSize: return "invalid or excessive image size";
        case PeParseError::InvalidHeadersSize: return "invalid headers size";
        case PeParseError::InvalidEntryPoint: return "entry point is outside image";
        case PeParseError::TruncatedSectionTable: return "truncated section table";
        case PeParseError::InvalidSectionRange: return "section range is outside file or image";
    }
    return "unknown PE parse error";
}

}  // namespace aml_asi
