#include "aml_asi/pe_image.h"
#include "aml_asi/pe_mapper.h"
#include "aml_asi/guest_runtime.h"

#include <cstdint>
#include <iostream>
#include <string>
#include <vector>

namespace {

#define CHECK(condition) do { \
    if (!(condition)) { \
        std::cerr << "CHECK failed at " << __FILE__ << ':' << __LINE__ \
                  << ": " #condition << "\n"; \
        return false; \
    } \
} while (false)

constexpr std::size_t kPeOffset = 0x80;
constexpr std::size_t kOptionalHeader = 0x98;
constexpr std::size_t kSectionTable = 0x178;

void WriteU16(std::vector<std::uint8_t>* data, std::size_t offset, std::uint16_t value) {
    (*data)[offset] = static_cast<std::uint8_t>(value & 0xffU);
    (*data)[offset + 1] = static_cast<std::uint8_t>((value >> 8U) & 0xffU);
}

void WriteU32(std::vector<std::uint8_t>* data, std::size_t offset, std::uint32_t value) {
    for (unsigned int index = 0; index < 4; ++index) {
        (*data)[offset + index] = static_cast<std::uint8_t>((value >> (index * 8U)) & 0xffU);
    }
}

std::uint32_t ReadU32(const std::vector<std::uint8_t>& data, std::size_t offset) {
    return static_cast<std::uint32_t>(data[offset]) |
           (static_cast<std::uint32_t>(data[offset + 1]) << 8U) |
           (static_cast<std::uint32_t>(data[offset + 2]) << 16U) |
           (static_cast<std::uint32_t>(data[offset + 3]) << 24U);
}

std::vector<std::uint8_t> MakeValidPe32() {
    std::vector<std::uint8_t> image(0x800, 0);

    WriteU16(&image, 0, 0x5a4d);             // DOS MZ signature
    WriteU32(&image, 0x3c, 0x80);            // e_lfanew
    WriteU32(&image, kPeOffset, 0x00004550); // PE signature
    WriteU16(&image, 0x84, 0x014c);          // IMAGE_FILE_MACHINE_I386
    WriteU16(&image, 0x86, 3);               // Three sections
    WriteU32(&image, 0x88, 0x65abcdef);      // TimeDateStamp
    WriteU16(&image, 0x94, 0x00e0);          // SizeOfOptionalHeader
    WriteU16(&image, 0x96, 0x2102);          // Executable + DLL + 32-bit machine

    WriteU16(&image, kOptionalHeader, 0x010b);                // PE32 magic
    WriteU32(&image, kOptionalHeader + 16, 0x1000);           // AddressOfEntryPoint
    WriteU32(&image, kOptionalHeader + 28, 0x00400000);       // ImageBase
    WriteU32(&image, kOptionalHeader + 32, 0x1000);           // SectionAlignment
    WriteU32(&image, kOptionalHeader + 36, 0x200);            // FileAlignment
    WriteU32(&image, kOptionalHeader + 56, 0x4000);           // SizeOfImage
    WriteU32(&image, kOptionalHeader + 60, 0x200);            // SizeOfHeaders
    WriteU32(&image, kOptionalHeader + 92, 16);               // NumberOfRvaAndSizes

    // Import directory: one descriptor plus its zero terminator.
    WriteU32(&image, kOptionalHeader + 96 + 1 * 8, 0x2000);
    WriteU32(&image, kOptionalHeader + 96 + 1 * 8 + 4, 40);

    // Base relocation directory: one block with HIGHLOW and ABSOLUTE entries.
    WriteU32(&image, kOptionalHeader + 96 + 5 * 8, 0x3000);
    WriteU32(&image, kOptionalHeader + 96 + 5 * 8 + 4, 12);

    // .text section.
    image[kSectionTable] = '.';
    image[kSectionTable + 1] = 't';
    image[kSectionTable + 2] = 'e';
    image[kSectionTable + 3] = 'x';
    image[kSectionTable + 4] = 't';
    WriteU32(&image, kSectionTable + 8, 0x100);
    WriteU32(&image, kSectionTable + 12, 0x1000);
    WriteU32(&image, kSectionTable + 16, 0x200);
    WriteU32(&image, kSectionTable + 20, 0x200);
    WriteU32(&image, kSectionTable + 36, 0x60000020);  // Read + execute code.

    // .idata section.
    const std::size_t idata = kSectionTable + 40;
    image[idata] = '.';
    image[idata + 1] = 'i';
    image[idata + 2] = 'd';
    image[idata + 3] = 'a';
    image[idata + 4] = 't';
    image[idata + 5] = 'a';
    WriteU32(&image, idata + 8, 0x1000);
    WriteU32(&image, idata + 12, 0x2000);
    WriteU32(&image, idata + 16, 0x200);
    WriteU32(&image, idata + 20, 0x400);
    WriteU32(&image, idata + 36, 0xc0000040);  // Read + write initialized data.

    // .reloc section.
    const std::size_t reloc = kSectionTable + 80;
    image[reloc] = '.';
    image[reloc + 1] = 'r';
    image[reloc + 2] = 'e';
    image[reloc + 3] = 'l';
    image[reloc + 4] = 'o';
    image[reloc + 5] = 'c';
    WriteU32(&image, reloc + 8, 0x1000);
    WriteU32(&image, reloc + 12, 0x3000);
    WriteU32(&image, reloc + 16, 0x200);
    WriteU32(&image, reloc + 20, 0x600);
    WriteU32(&image, reloc + 36, 0x42000040);  // Read-only discardable data.

    // A relocatable absolute pointer in .text at RVA 0x1010.
    WriteU32(&image, 0x210, 0x00401234);

    // IMAGE_IMPORT_DESCRIPTOR at RVA 0x2000 (file offset 0x400).
    WriteU32(&image, 0x400, 0x2040);  // OriginalFirstThunk
    WriteU32(&image, 0x40c, 0x2060);  // Name
    WriteU32(&image, 0x410, 0x2080);  // FirstThunk
    // The following descriptor at file offset 0x414 remains zero.

    // Import lookup table at RVA 0x2040.
    WriteU32(&image, 0x440, 0x20a0);  // IMAGE_IMPORT_BY_NAME RVA
    WriteU32(&image, 0x444, 0);

    // Library name and IAT at RVAs 0x2060 and 0x2080.
    const char library[] = "KERNEL32.dll";
    for (std::size_t i = 0; i < sizeof(library); ++i) {
        image[0x460 + i] = static_cast<std::uint8_t>(library[i]);
    }
    WriteU32(&image, 0x480, 0x20a0);
    WriteU32(&image, 0x484, 0);

    // IMAGE_IMPORT_BY_NAME: hint followed by function name.
    WriteU16(&image, 0x4a0, 0);
    const char function[] = "GetTickCount";
    for (std::size_t i = 0; i < sizeof(function); ++i) {
        image[0x4a2 + i] = static_cast<std::uint8_t>(function[i]);
    }

    // IMAGE_BASE_RELOCATION at RVA 0x3000 (file offset 0x600).
    WriteU32(&image, 0x600, 0x1000);  // PageRVA
    WriteU32(&image, 0x604, 12);     // SizeOfBlock
    WriteU16(&image, 0x608, 0x3010); // HIGHLOW at offset 0x10
    WriteU16(&image, 0x60a, 0);      // ABSOLUTE padding

    return image;
}


std::vector<std::uint8_t> MakePeWithExports() {
    auto image = MakeValidPe32();

    // IMAGE_EXPORT_DIRECTORY at RVA 0x2100 (file offset 0x500).
    WriteU32(&image, kOptionalHeader + 96, 0x2100);
    WriteU32(&image, kOptionalHeader + 100, 0x100);
    WriteU32(&image, 0x50c, 0x21e0); // DLL name RVA.
    WriteU32(&image, 0x510, 10);     // Base ordinal.
    WriteU32(&image, 0x514, 3);      // NumberOfFunctions.
    WriteU32(&image, 0x518, 4);      // NumberOfNames (aliases may exceed function count).
    WriteU32(&image, 0x51c, 0x2140); // AddressOfFunctions.
    WriteU32(&image, 0x520, 0x2150); // AddressOfNames.
    WriteU32(&image, 0x524, 0x2160); // AddressOfNameOrdinals.

    // EAT: one code RVA, one forwarder RVA, and one ordinal-only code RVA.
    WriteU32(&image, 0x540, 0x1000);
    WriteU32(&image, 0x544, 0x2180);
    WriteU32(&image, 0x548, 0x1010);

    // Four names refer to three EAT entries; the first entry has aliases.
    WriteU32(&image, 0x550, 0x21a0);
    WriteU32(&image, 0x554, 0x21ad);
    WriteU32(&image, 0x558, 0x21bd);
    WriteU32(&image, 0x55c, 0x21c9);
    WriteU16(&image, 0x560, 0);
    WriteU16(&image, 0x562, 1);
    WriteU16(&image, 0x564, 0);
    WriteU16(&image, 0x566, 0);

    const char forwarder[] = "KERNEL32.Sleep";
    for (std::size_t i = 0; i < sizeof(forwarder); ++i) {
        image[0x580 + i] = static_cast<std::uint8_t>(forwarder[i]);
    }
    const char first_name[] = "SampleExport";
    for (std::size_t i = 0; i < sizeof(first_name); ++i) {
        image[0x5a0 + i] = static_cast<std::uint8_t>(first_name[i]);
    }
    const char second_name[] = "ForwardedExport";
    for (std::size_t i = 0; i < sizeof(second_name); ++i) {
        image[0x5ad + i] = static_cast<std::uint8_t>(second_name[i]);
    }
    const char alias_name[] = "AliasExport";
    for (std::size_t i = 0; i < sizeof(alias_name); ++i) {
        image[0x5bd + i] = static_cast<std::uint8_t>(alias_name[i]);
    }
    const char legacy_name[] = "LegacyExport";
    for (std::size_t i = 0; i < sizeof(legacy_name); ++i) {
        image[0x5c9 + i] = static_cast<std::uint8_t>(legacy_name[i]);
    }
    const char module_name[] = "sample.dll";
    for (std::size_t i = 0; i < sizeof(module_name); ++i) {
        image[0x5e0 + i] = static_cast<std::uint8_t>(module_name[i]);
    }
    return image;
}

bool TestValidPe32IsAccepted() {
    const auto image = MakeValidPe32();
    aml_asi::PeImageInfo info{};
    CHECK(aml_asi::ParsePe32X86(image.data(), image.size(), &info) ==
          aml_asi::PeParseError::None);
    CHECK(info.machine == 0x014c);
    CHECK(info.section_count == 3);
    CHECK(info.entry_point_rva == 0x1000);
    CHECK(info.image_base == 0x00400000);
    CHECK(info.image_size == 0x4000);
    CHECK(info.export_directory.rva == 0);
    CHECK(info.import_directory.rva == 0x2000);
    CHECK(info.relocation_directory.rva == 0x3000);
    return true;
}

bool TestBadDosSignatureIsRejected() {
    auto image = MakeValidPe32();
    image[0] = 'N';
    aml_asi::PeImageInfo info{};
    CHECK(aml_asi::ParsePe32X86(image.data(), image.size(), &info) ==
          aml_asi::PeParseError::InvalidDosSignature);
    return true;
}

bool TestX64MachineIsRejected() {
    auto image = MakeValidPe32();
    WriteU16(&image, 0x84, 0x8664);
    aml_asi::PeImageInfo info{};
    CHECK(aml_asi::ParsePe32X86(image.data(), image.size(), &info) ==
          aml_asi::PeParseError::UnsupportedMachine);
    return true;
}

bool TestSectionOutsideFileIsRejected() {
    auto image = MakeValidPe32();
    WriteU32(&image, kSectionTable + 20, 0x7f0);
    WriteU32(&image, kSectionTable + 16, 0x200);
    aml_asi::PeImageInfo info{};
    CHECK(aml_asi::ParsePe32X86(image.data(), image.size(), &info) ==
          aml_asi::PeParseError::InvalidSectionRange);
    return true;
}

bool TestTruncatedDosHeaderIsRejected() {
    const std::vector<std::uint8_t> image(12, 0);
    aml_asi::PeImageInfo info{};
    CHECK(aml_asi::ParsePe32X86(image.data(), image.size(), &info) ==
          aml_asi::PeParseError::TruncatedDosHeader);
    return true;
}

bool TestTruncatedCoffHeaderIsRejected() {
    auto image = MakeValidPe32();
    image.resize(kPeOffset + 4 + 5);
    aml_asi::PeImageInfo info{};
    CHECK(aml_asi::ParsePe32X86(image.data(), image.size(), &info) ==
          aml_asi::PeParseError::TruncatedCoffHeader);
    return true;
}

bool TestPe32PlusOptionalHeaderIsRejected() {
    auto image = MakeValidPe32();
    WriteU16(&image, kOptionalHeader, 0x020b);
    aml_asi::PeImageInfo info{};
    CHECK(aml_asi::ParsePe32X86(image.data(), image.size(), &info) ==
          aml_asi::PeParseError::UnsupportedOptionalHeader);
    return true;
}

bool TestExecutableImageIsRejected() {
    auto image = MakeValidPe32();
    WriteU16(&image, 0x96, 0x0102);  // Clear IMAGE_FILE_DLL.
    aml_asi::PeImageInfo info{};
    CHECK(aml_asi::ParsePe32X86(image.data(), image.size(), &info) ==
          aml_asi::PeParseError::NotDynamicLibrary);
    return true;
}

bool TestNullInputIsRejected() {
    aml_asi::PeImageInfo info{};
    CHECK(aml_asi::ParsePe32X86(nullptr, 0, &info) == aml_asi::PeParseError::NullInput);
    CHECK(aml_asi::ParsePe32X86(nullptr, 0, nullptr) == aml_asi::PeParseError::NullInput);
    return true;
}

bool TestTruncatedDataDirectoryIsRejected() {
    auto image = MakeValidPe32();
    WriteU32(&image, kOptionalHeader + 92, 17);
    aml_asi::PeImageInfo info{};
    CHECK(aml_asi::ParsePe32X86(image.data(), image.size(), &info) ==
          aml_asi::PeParseError::TruncatedDataDirectories);
    return true;
}

bool TestMapperCopiesImageAndEnumeratesImports() {
    const auto file = MakeValidPe32();
    aml_asi::PeMappedImage image{};
    CHECK(aml_asi::MapPe32Image(file.data(), file.size(), 0x00400000, &image) ==
          aml_asi::PeMapError::None);
    CHECK(image.bytes.size() == 0x4000);
    CHECK(image.guest_base == 0x00400000);
    CHECK(image.entry_point == 0x00401000);
    CHECK(image.bytes[0x1000] == file[0x200]);
    CHECK(image.imports.size() == 1);
    CHECK(image.imports[0].library_name == "KERNEL32.dll");
    CHECK(image.imports[0].function_name == "GetTickCount");
    CHECK(!image.imports[0].by_ordinal);
    CHECK(image.imports[0].iat_rva == 0x2080);
    return true;
}

bool TestGuestMemoryMapsPeSectionPermissions() {
    const auto file = MakeValidPe32();
    aml_asi::PeMappedImage image{};
    CHECK(aml_asi::MapPe32Image(file.data(), file.size(), 0x00400000U, &image) ==
          aml_asi::PeMapError::None);

    aml_asi::X86GuestMemory memory;
    CHECK(aml_asi::MapPe32ImageIntoGuestMemory(image, &memory) ==
          aml_asi::GuestMemoryError::None);

    CHECK(memory.IsMapped(0x00400000U, 1U, aml_asi::kGuestMemoryRead));
    CHECK(!memory.IsMapped(0x00400000U, 1U, aml_asi::kGuestMemoryExecute));

    CHECK(memory.IsMapped(0x00401000U, 1U,
                          aml_asi::kGuestMemoryRead | aml_asi::kGuestMemoryExecute));
    CHECK(!memory.IsMapped(0x00401000U, 1U, aml_asi::kGuestMemoryWrite));

    CHECK(memory.IsMapped(0x00402000U, 1U,
                          aml_asi::kGuestMemoryRead | aml_asi::kGuestMemoryWrite));
    CHECK(!memory.IsMapped(0x00402000U, 1U, aml_asi::kGuestMemoryExecute));

    CHECK(memory.IsMapped(0x00403000U, 1U, aml_asi::kGuestMemoryRead));
    CHECK(!memory.IsMapped(0x00403000U, 1U, aml_asi::kGuestMemoryExecute));

    const std::uint8_t byte = 0x90U;
    CHECK(memory.WriteBytes(0x00401000U, &byte, 1U) ==
          aml_asi::GuestMemoryError::PermissionDenied);
    CHECK(memory.WriteBytes(0x00402000U, &byte, 1U) ==
          aml_asi::GuestMemoryError::None);
    return true;
}

bool TestGuestMemoryMappingRollsBackOnOverlap() {
    const auto file = MakeValidPe32();
    aml_asi::PeMappedImage image{};
    CHECK(aml_asi::MapPe32Image(file.data(), file.size(), 0x00400000U, &image) ==
          aml_asi::PeMapError::None);

    // Force .idata to overlap .text after static PE parsing.
    WriteU32(&image.bytes, kSectionTable + 40U + 12U, 0x1000U);

    aml_asi::X86GuestMemory memory;
    CHECK(aml_asi::MapPe32ImageIntoGuestMemory(image, &memory) ==
          aml_asi::GuestMemoryError::Overlap);
    CHECK(!memory.IsAddressMapped(0x00400000U, 1U));
    CHECK(!memory.IsAddressMapped(0x00401000U, 1U));
    return true;
}

bool TestMapperAppliesHighLowRelocation() {
    const auto file = MakeValidPe32();
    aml_asi::PeMappedImage image{};
    CHECK(aml_asi::MapPe32Image(file.data(), file.size(), 0x00500000, &image) ==
          aml_asi::PeMapError::None);
    CHECK(ReadU32(image.bytes, 0x1010) == 0x00501234);
    CHECK(image.entry_point == 0x00501000);
    return true;
}

bool TestMapperRequiresRelocationsForDifferentBase() {
    auto file = MakeValidPe32();
    WriteU32(&file, kOptionalHeader + 96 + 5 * 8, 0);
    WriteU32(&file, kOptionalHeader + 96 + 5 * 8 + 4, 0);
    aml_asi::PeMappedImage image{};
    CHECK(aml_asi::MapPe32Image(file.data(), file.size(), 0x00500000, &image) ==
          aml_asi::PeMapError::MissingRelocationTable);
    return true;
}

bool TestMapperRejectsUnsupportedRelocationType() {
    auto file = MakeValidPe32();
    WriteU16(&file, 0x608, 0x4010);  // HIGHADJ is not implemented.
    aml_asi::PeMappedImage image{};
    CHECK(aml_asi::MapPe32Image(file.data(), file.size(), 0x00500000, &image) ==
          aml_asi::PeMapError::UnsupportedRelocationType);
    return true;
}

bool TestMapperRejectsMalformedRelocationBlock() {
    auto file = MakeValidPe32();
    WriteU32(&file, 0x604, 7);
    aml_asi::PeMappedImage image{};
    CHECK(aml_asi::MapPe32Image(file.data(), file.size(), 0x00400000, &image) ==
          aml_asi::PeMapError::MalformedRelocationBlock);
    return true;
}

bool TestMapperRejectsGuestAddressOverflow() {
    const auto file = MakeValidPe32();
    aml_asi::PeMappedImage image{};
    CHECK(aml_asi::MapPe32Image(file.data(), file.size(), 0xfffff000U, &image) ==
          aml_asi::PeMapError::GuestAddressOverflow);
    return true;
}

bool ResolveTestImport(const char* library,
                       bool by_ordinal,
                       std::uint16_t ordinal,
                       const char* function,
                       std::uint32_t* out_address,
                       void* user_data) {
    if (library == nullptr || out_address == nullptr || user_data == nullptr ||
        std::string(library) != "KERNEL32.dll" || by_ordinal || ordinal != 0 ||
        function == nullptr || std::string(function) != "GetTickCount") {
        return false;
    }
    *out_address = *static_cast<std::uint32_t*>(user_data);
    return true;
}

bool TestImportBindingWritesGuestAddress() {
    const auto file = MakeValidPe32();
    aml_asi::PeMappedImage image{};
    CHECK(aml_asi::MapPe32Image(file.data(), file.size(), 0x00400000, &image) ==
          aml_asi::PeMapError::None);
    std::uint32_t stub_address = 0x70001234;
    CHECK(aml_asi::BindPe32Imports(&image, ResolveTestImport, &stub_address) ==
          aml_asi::PeMapError::None);
    CHECK(ReadU32(image.bytes, 0x2080) == stub_address);
    return true;
}

bool TestImportBindingFailsWhenUnresolved() {
    const auto file = MakeValidPe32();
    aml_asi::PeMappedImage image{};
    CHECK(aml_asi::MapPe32Image(file.data(), file.size(), 0x00400000, &image) ==
          aml_asi::PeMapError::None);
    CHECK(aml_asi::BindPe32Imports(&image, nullptr, nullptr) ==
          aml_asi::PeMapError::ImportResolutionFailed);
    return true;
}

bool TestMalformedImportDescriptorIsRejected() {
    auto file = MakeValidPe32();
    WriteU32(&file, 0x410, 0);  // Missing FirstThunk in a non-empty descriptor.
    aml_asi::PeMappedImage image{};
    CHECK(aml_asi::MapPe32Image(file.data(), file.size(), 0x00400000, &image) ==
          aml_asi::PeMapError::MalformedImportDirectory);
    return true;
}


bool TestMapperEnumeratesNamedOrdinalAndForwardedExports() {
    const auto file = MakePeWithExports();
    aml_asi::PeMappedImage image{};
    CHECK(aml_asi::MapPe32Image(file.data(), file.size(), 0x00400000U, &image) ==
          aml_asi::PeMapError::None);
    CHECK(image.info.export_directory.rva == 0x2100U);
    CHECK(image.exports.size() == 3U);

    CHECK(image.exports[0].ordinal == 10U);
    CHECK(image.exports[0].function_rva == 0x1000U);
    CHECK(!image.exports[0].forwarded);
    CHECK(image.exports[0].names.size() == 3U);
    CHECK(image.exports[0].names[0] == "SampleExport");
    CHECK(image.exports[0].names[1] == "AliasExport");
    CHECK(image.exports[0].names[2] == "LegacyExport");

    CHECK(image.exports[1].ordinal == 11U);
    CHECK(image.exports[1].forwarded);
    CHECK(image.exports[1].forwarder == "KERNEL32.Sleep");
    CHECK(image.exports[1].names.size() == 1U);
    CHECK(image.exports[1].names[0] == "ForwardedExport");

    CHECK(image.exports[2].ordinal == 12U);
    CHECK(image.exports[2].function_rva == 0x1010U);
    CHECK(image.exports[2].names.empty());
    return true;
}

bool TestMapperRejectsExportNameOrdinalOutsideFunctionTable() {
    auto file = MakePeWithExports();
    WriteU16(&file, 0x562, 3U);
    aml_asi::PeMappedImage image{};
    CHECK(aml_asi::MapPe32Image(file.data(), file.size(), 0x00400000U, &image) ==
          aml_asi::PeMapError::InvalidExportOrdinal);
    CHECK(image.exports.empty());
    return true;
}

bool TestMapperRejectsExportNameOutsideMappedImage() {
    auto file = MakePeWithExports();
    WriteU32(&file, 0x550, 0x4000U);
    aml_asi::PeMappedImage image{};
    CHECK(aml_asi::MapPe32Image(file.data(), file.size(), 0x00400000U, &image) ==
          aml_asi::PeMapError::InvalidExportName);
    return true;
}

bool TestMapperRejectsUnterminatedForwarderString() {
    auto file = MakePeWithExports();
    WriteU32(&file, 0x544, 0x2180U);
    for (std::size_t offset = 0x580; offset < 0x600; ++offset) {
        file[offset] = static_cast<std::uint8_t>('F');
    }
    aml_asi::PeMappedImage image{};
    CHECK(aml_asi::MapPe32Image(file.data(), file.size(), 0x00400000U, &image) ==
          aml_asi::PeMapError::InvalidExportName);
    return true;
}

bool TestMapperRejectsExportFunctionArrayOutsideImage() {
    auto file = MakePeWithExports();
    WriteU32(&file, 0x51c, 0x3ff8U);
    aml_asi::PeMappedImage image{};
    CHECK(aml_asi::MapPe32Image(file.data(), file.size(), 0x00400000U, &image) ==
          aml_asi::PeMapError::MalformedExportDirectory);
    return true;
}


bool TestMapperRejectsNullExportNameRva() {
    auto file = MakePeWithExports();
    WriteU32(&file, 0x550, 0);
    aml_asi::PeMappedImage image{};
    CHECK(aml_asi::MapPe32Image(file.data(), file.size(), 0x00400000U, &image) ==
          aml_asi::PeMapError::InvalidExportName);
    return true;
}

}  // namespace

int main() {
    const bool passed =
        TestValidPe32IsAccepted() &&
        TestBadDosSignatureIsRejected() &&
        TestX64MachineIsRejected() &&
        TestSectionOutsideFileIsRejected() &&
        TestTruncatedDosHeaderIsRejected() &&
        TestTruncatedCoffHeaderIsRejected() &&
        TestPe32PlusOptionalHeaderIsRejected() &&
        TestExecutableImageIsRejected() &&
        TestNullInputIsRejected() &&
        TestTruncatedDataDirectoryIsRejected() &&
        TestMapperCopiesImageAndEnumeratesImports() &&
        TestGuestMemoryMapsPeSectionPermissions() &&
        TestGuestMemoryMappingRollsBackOnOverlap() &&
        TestMapperAppliesHighLowRelocation() &&
        TestMapperRequiresRelocationsForDifferentBase() &&
        TestMapperRejectsUnsupportedRelocationType() &&
        TestMapperRejectsMalformedRelocationBlock() &&
        TestMapperRejectsGuestAddressOverflow() &&
        TestImportBindingWritesGuestAddress() &&
        TestImportBindingFailsWhenUnresolved() &&
        TestMalformedImportDescriptorIsRejected() &&
        TestMapperEnumeratesNamedOrdinalAndForwardedExports() &&
        TestMapperRejectsExportNameOrdinalOutsideFunctionTable() &&
        TestMapperRejectsExportNameOutsideMappedImage() &&
        TestMapperRejectsUnterminatedForwarderString() &&
        TestMapperRejectsExportFunctionArrayOutsideImage() &&
        TestMapperRejectsNullExportNameRva();

    if (!passed) {
        return 1;
    }
    std::cout << "All PE32 parser/mapper tests passed (27 cases).\n";
    return 0;
}
