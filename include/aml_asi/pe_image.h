#pragma once

#include <cstddef>
#include <cstdint>

namespace aml_asi {

// Initial guest target: Windows PE32 DLLs built for 32-bit x86.
enum class PeParseError : std::uint8_t {
    None = 0,
    NullInput,
    TruncatedDosHeader,
    InvalidDosSignature,
    InvalidPeOffset,
    TruncatedCoffHeader,
    InvalidPeSignature,
    UnsupportedMachine,
    NotDynamicLibrary,
    InvalidSectionCount,
    TruncatedOptionalHeader,
    UnsupportedOptionalHeader,
    InvalidImageSize,
    InvalidHeadersSize,
    InvalidEntryPoint,
    TruncatedSectionTable,
    InvalidSectionRange,
};

struct PeImageInfo {
    std::uint16_t machine = 0;
    std::uint16_t section_count = 0;
    std::uint16_t characteristics = 0;
    std::uint32_t timestamp = 0;
    std::uint32_t entry_point_rva = 0;
    std::uint32_t image_size = 0;
    std::uint32_t headers_size = 0;
};

// Parses and validates the PE headers and section file ranges without mapping
// or executing the image. The input buffer remains owned by the caller.
PeParseError ParsePe32X86(const std::uint8_t* data,
                          std::size_t size,
                          PeImageInfo* out_info) noexcept;

const char* PeParseErrorName(PeParseError error) noexcept;

}  // namespace aml_asi
