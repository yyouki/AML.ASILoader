#pragma once

#include <cstddef>
#include <cstdint>

namespace aml_asi {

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
    TruncatedDataDirectories,
    InvalidDataDirectory,
};

struct PeDataDirectory {
    std::uint32_t rva = 0;
    std::uint32_t size = 0;
};

struct PeImageInfo {
    std::uint16_t machine = 0;
    std::uint16_t section_count = 0;
    std::uint16_t characteristics = 0;
    std::uint32_t timestamp = 0;
    std::uint32_t entry_point_rva = 0;
    std::uint32_t image_base = 0;
    std::uint32_t section_alignment = 0;
    std::uint32_t file_alignment = 0;
    std::uint32_t image_size = 0;
    std::uint32_t headers_size = 0;
    std::uint32_t section_table_offset = 0;
    PeDataDirectory export_directory{};
    PeDataDirectory import_directory{};
    PeDataDirectory relocation_directory{};
    PeDataDirectory tls_directory{};
};

// Parses and validates PE32/x86 metadata without mapping or executing code.
PeParseError ParsePe32X86(const std::uint8_t* data,
                          std::size_t size,
                          PeImageInfo* out_info) noexcept;

const char* PeParseErrorName(PeParseError error) noexcept;

}  // namespace aml_asi
