#include "aml_asi/pe_image.h"

#include <cstdint>
#include <iostream>
#include <vector>

namespace {

#define CHECK(condition) do { \
    if (!(condition)) { \
        std::cerr << "CHECK failed at " << __FILE__ << ':' << __LINE__ \
                  << ": " #condition << "\n"; \
        return false; \
    } \
} while (false)

void WriteU16(std::vector<std::uint8_t>* data, std::size_t offset, std::uint16_t value) {
    (*data)[offset] = static_cast<std::uint8_t>(value & 0xffU);
    (*data)[offset + 1] = static_cast<std::uint8_t>((value >> 8U) & 0xffU);
}

void WriteU32(std::vector<std::uint8_t>* data, std::size_t offset, std::uint32_t value) {
    for (unsigned int index = 0; index < 4; ++index) {
        (*data)[offset + index] = static_cast<std::uint8_t>((value >> (index * 8U)) & 0xffU);
    }
}

std::vector<std::uint8_t> MakeValidPe32() {
    std::vector<std::uint8_t> image(0x400, 0);
    WriteU16(&image, 0, 0x5a4d);             // DOS MZ signature
    WriteU32(&image, 0x3c, 0x80);            // e_lfanew
    WriteU32(&image, 0x80, 0x00004550);      // PE\0\0 signature
    WriteU16(&image, 0x84, 0x014c);          // IMAGE_FILE_MACHINE_I386
    WriteU16(&image, 0x86, 1);               // NumberOfSections
    WriteU32(&image, 0x88, 0x65abcdef);     // TimeDateStamp
    WriteU16(&image, 0x94, 0x00e0);          // SizeOfOptionalHeader
    WriteU16(&image, 0x96, 0x2102);          // Characteristics
    WriteU16(&image, 0x98, 0x010b);          // PE32 magic
    WriteU32(&image, 0x98 + 16, 0x1000);     // AddressOfEntryPoint
    WriteU32(&image, 0x98 + 56, 0x2000);     // SizeOfImage
    WriteU32(&image, 0x98 + 60, 0x200);      // SizeOfHeaders
    WriteU32(&image, 0x98 + 92, 16);         // NumberOfRvaAndSizes

    const std::size_t section = 0x80 + 4 + 20 + 0xe0;
    image[section] = '.';
    image[section + 1] = 't';
    image[section + 2] = 'e';
    image[section + 3] = 'x';
    image[section + 4] = 't';
    WriteU32(&image, section + 8, 0x1000);   // VirtualSize
    WriteU32(&image, section + 12, 0x1000);  // VirtualAddress
    WriteU32(&image, section + 16, 0x200);   // SizeOfRawData
    WriteU32(&image, section + 20, 0x200);  // PointerToRawData
    return image;
}

bool TestValidPe32IsAccepted() {
    const auto image = MakeValidPe32();
    aml_asi::PeImageInfo info{};
    const auto result = aml_asi::ParsePe32X86(image.data(), image.size(), &info);
    CHECK(result == aml_asi::PeParseError::None);
    CHECK(info.machine == 0x014c);
    CHECK(info.section_count == 1);
    CHECK(info.entry_point_rva == 0x1000);
    CHECK(info.image_size == 0x2000);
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
    const std::size_t section = 0x80 + 4 + 20 + 0xe0;
    WriteU32(&image, section + 20, 0x3f0);
    WriteU32(&image, section + 16, 0x200);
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
    image.resize(0x80 + 4 + 5);
    aml_asi::PeImageInfo info{};
    CHECK(aml_asi::ParsePe32X86(image.data(), image.size(), &info) ==
          aml_asi::PeParseError::TruncatedCoffHeader);
    return true;
}

bool TestPe32PlusOptionalHeaderIsRejected() {
    auto image = MakeValidPe32();
    WriteU16(&image, 0x98, 0x020b);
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
        TestNullInputIsRejected();

    if (!passed) {
        return 1;
    }
    std::cout << "All PE32 parser tests passed.\n";
    return 0;
}
