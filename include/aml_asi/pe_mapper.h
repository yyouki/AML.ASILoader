#pragma once

#include "aml_asi/pe_image.h"

#include <cstdint>
#include <string>
#include <vector>

namespace aml_asi {

enum class PeMapError : std::uint8_t {
    None = 0,
    InvalidArgument,
    PeParseFailed,
    GuestAddressOverflow,
    MissingRelocationTable,
    MalformedRelocationBlock,
    UnsupportedRelocationType,
    RelocationValueOverflow,
    MalformedImportDirectory,
    InvalidImportName,
    TooManyImports,
    ImportResolutionFailed,
    MalformedExportDirectory,
    InvalidExportName,
    InvalidExportOrdinal,
    TooManyExports,
    MalformedTlsDirectory,
    InvalidTlsAddress,
    TooManyTlsCallbacks,
    // Appended to preserve existing result values.
    OutOfMemory,
};

struct PeImportSymbol {
    std::string library_name;
    std::string function_name;
    std::uint16_t ordinal = 0;
    std::uint32_t iat_rva = 0;
    bool by_ordinal = false;
};

// Export metadata only; forwarded exports are recorded but not resolved.
// Multiple names may refer to one ordinal. An empty names vector is ordinal-only.
struct PeExportSymbol {
    std::vector<std::string> names;
    std::uint32_t ordinal = 0;
    std::uint32_t function_rva = 0;
    std::string forwarder;
    bool forwarded = false;
};

// TLS metadata normalized to guest-image RVAs after base relocations are applied.
// TLS callback addresses are recorded in array order; they are not executed here.
struct PeTlsDirectoryInfo {
    std::uint32_t template_start_rva = 0U;
    std::uint32_t template_end_rva = 0U;
    std::uint32_t index_rva = 0U;
    std::uint32_t callbacks_array_rva = 0U;
    std::uint32_t size_of_zero_fill = 0U;
    std::uint32_t characteristics = 0U;
    std::vector<std::uint32_t> callback_rvas;
};

// This buffer represents a 32-bit guest address space. It is not executable
// host memory and must never be cast to a host function pointer.
struct PeMappedImage {
    std::vector<std::uint8_t> bytes;
    std::vector<PeImportSymbol> imports;
    std::vector<PeExportSymbol> exports;
    PeTlsDirectoryInfo tls{};
    PeImageInfo info{};
    std::uint32_t guest_base = 0;
    std::uint32_t entry_point = 0;
};

// Maps headers and sections, applies PE32 HIGHLOW relocations, and records
// imported symbols. No guest or host code is executed by this function.
// Returns OutOfMemory if internal storage allocation fails and clears out_image.
PeMapError MapPe32Image(const std::uint8_t* file_data,
                        std::size_t file_size,
                        std::uint32_t guest_base,
                        PeMappedImage* out_image,
                        PeParseError* out_parse_error = nullptr);

// The resolver must return a 32-bit guest address (for example, an emulator
// thunk address), never a native ARM function pointer.
using PeImportResolver = bool (*)(const char* library_name,
                                  bool by_ordinal,
                                  std::uint16_t ordinal,
                                  const char* function_name,
                                  std::uint32_t* out_guest_address,
                                  void* user_data);

// Resolves all imports before updating the image. On OutOfMemory, the guest
// image bytes remain unchanged.
PeMapError BindPe32Imports(PeMappedImage* image,
                           PeImportResolver resolver,
                           void* user_data);

const char* PeMapErrorName(PeMapError error) noexcept;

}  // namespace aml_asi
