#include "aml_asi/guest_api.h"

#include <cstdint>
#include <iostream>
#include <string>
#include <vector>

namespace {

#define CHECK(condition) do { \
    if (!(condition)) { \
        std::cerr << "CHECK failed at " << __FILE__ << ':' << __LINE__ \
                  << ": " #condition "\n"; \
        return false; \
    } \
} while (false)

std::uint32_t ReadU32(const std::vector<std::uint8_t>& bytes,
                      std::size_t offset) {
    return static_cast<std::uint32_t>(bytes[offset]) |
           (static_cast<std::uint32_t>(bytes[offset + 1U]) << 8U) |
           (static_cast<std::uint32_t>(bytes[offset + 2U]) << 16U) |
           (static_cast<std::uint32_t>(bytes[offset + 3U]) << 24U);
}

bool TestNameResolutionUsesWindowsModuleCaseRules() {
    aml_asi::GuestApiRegistry registry;
    CHECK(registry.RegisterByName("kernel32.dll", "GetTickCount", 0x70001000U) ==
          aml_asi::GuestApiRegistryError::None);

    std::uint32_t address = 0xffffffffU;
    CHECK(registry.Resolve("KERNEL32.DLL", false, 0U, "GetTickCount", &address));
    CHECK(address == 0x70001000U);

    address = 0xffffffffU;
    CHECK(!registry.Resolve("KERNEL32.DLL", false, 0U, "gettickcount", &address));
    CHECK(address == 0U);
    CHECK(!registry.Resolve("user32.dll", false, 0U, "GetTickCount", &address));
    return true;
}

bool TestOrdinalResolutionAndAliases() {
    aml_asi::GuestApiRegistry registry;
    CHECK(registry.RegisterByOrdinal("USER32.DLL", 17U, 0x70002000U) ==
          aml_asi::GuestApiRegistryError::None);
    CHECK(registry.RegisterByName("user32.dll", "MessageBoxA", 0x70002000U) ==
          aml_asi::GuestApiRegistryError::None);

    std::uint32_t address = 0U;
    CHECK(registry.Resolve("user32.dll", true, 17U, nullptr, &address));
    CHECK(address == 0x70002000U);
    CHECK(registry.Resolve("USER32.dll", false, 0U, "MessageBoxA", &address));
    CHECK(address == 0x70002000U);
    CHECK(!registry.Resolve("user32.dll", true, 18U, nullptr, &address));
    CHECK(address == 0U);
    return true;
}

bool TestRegistrationValidationAndDuplicateProtection() {
    aml_asi::GuestApiRegistry registry;
    CHECK(registry.RegisterByName(nullptr, "Api", 0x70000000U) ==
          aml_asi::GuestApiRegistryError::InvalidLibraryName);
    CHECK(registry.RegisterByName("", "Api", 0x70000000U) ==
          aml_asi::GuestApiRegistryError::InvalidLibraryName);
    CHECK(registry.RegisterByName("../kernel32.dll", "Api", 0x70000000U) ==
          aml_asi::GuestApiRegistryError::InvalidLibraryName);
    CHECK(registry.RegisterByName("kernel32.dll", "", 0x70000000U) ==
          aml_asi::GuestApiRegistryError::InvalidFunctionName);
    CHECK(registry.RegisterByName("kernel32.dll", "Api", 0U) ==
          aml_asi::GuestApiRegistryError::InvalidGuestAddress);

    CHECK(registry.RegisterByName("kernel32.dll", "Api", 0x70000000U) ==
          aml_asi::GuestApiRegistryError::None);
    CHECK(registry.RegisterByName("KERNEL32.DLL", "Api", 0x70000000U) ==
          aml_asi::GuestApiRegistryError::None);
    CHECK(registry.RegisterByName("kernel32.dll", "Api", 0x70000004U) ==
          aml_asi::GuestApiRegistryError::DuplicateSymbol);
    CHECK(registry.RegisterByName("kernel32.dll", "api", 0x70000004U) ==
          aml_asi::GuestApiRegistryError::None);
    CHECK(registry.GetEntryCount() == 2U);
    return true;
}

bool TestImportBindingUsesGuestOnlyAddresses() {
    aml_asi::GuestApiRegistry registry;
    CHECK(registry.RegisterByName("KERNEL32.dll", "GetTickCount", 0x70001000U) ==
          aml_asi::GuestApiRegistryError::None);
    CHECK(registry.RegisterByOrdinal("KERNEL32.dll", 23U, 0x70002000U) ==
          aml_asi::GuestApiRegistryError::None);

    aml_asi::PeMappedImage image{};
    image.bytes.assign(8U, 0U);
    image.imports.push_back({"kernel32.DLL", "GetTickCount", 0U, 0U, false});
    image.imports.push_back({"KERNEL32.dll", "", 23U, 4U, true});

    CHECK(aml_asi::BindPe32Imports(
              &image, &aml_asi::GuestApiRegistry::ResolveCallback, &registry) ==
          aml_asi::PeMapError::None);
    CHECK(ReadU32(image.bytes, 0U) == 0x70001000U);
    CHECK(ReadU32(image.bytes, 4U) == 0x70002000U);
    return true;
}

bool TestImportBindingRejectsUnknownSymbols() {
    aml_asi::GuestApiRegistry registry;
    aml_asi::PeMappedImage image{};
    image.bytes.assign(4U, 0U);
    image.imports.push_back({"kernel32.dll", "UnknownApi", 0U, 0U, false});

    CHECK(aml_asi::BindPe32Imports(
              &image, &aml_asi::GuestApiRegistry::ResolveCallback, &registry) ==
          aml_asi::PeMapError::ImportResolutionFailed);
    CHECK(ReadU32(image.bytes, 0U) == 0U);
    return true;
}

bool TestCapacityLimitAndClear() {
    aml_asi::GuestApiRegistry registry;
    for (std::size_t index = 0U;
         index < aml_asi::kMaximumGuestApiEntries;
         ++index) {
        const std::string function_name = "Api" + std::to_string(index);
        CHECK(registry.RegisterByName("kernel32.dll", function_name.c_str(),
                                      0x70000001U + static_cast<std::uint32_t>(index)) ==
              aml_asi::GuestApiRegistryError::None);
    }

    CHECK(registry.GetEntryCount() == aml_asi::kMaximumGuestApiEntries);
    CHECK(registry.RegisterByName("kernel32.dll", "OneMore", 0x71000000U) ==
          aml_asi::GuestApiRegistryError::CapacityExceeded);
    registry.Clear();
    CHECK(registry.GetEntryCount() == 0U);
    return true;
}

bool TestCallbackRejectsMissingRegistryAndOutput() {
    std::uint32_t address = 0xffffffffU;
    CHECK(!aml_asi::GuestApiRegistry::ResolveCallback(
        "kernel32.dll", false, 0U, "GetTickCount", &address, nullptr));
    CHECK(address == 0U);
    CHECK(!aml_asi::GuestApiRegistry::ResolveCallback(
        "kernel32.dll", false, 0U, "GetTickCount", nullptr, nullptr));
    return true;
}

}  // namespace

int main() {
    const bool passed =
        TestNameResolutionUsesWindowsModuleCaseRules() &&
        TestOrdinalResolutionAndAliases() &&
        TestRegistrationValidationAndDuplicateProtection() &&
        TestImportBindingUsesGuestOnlyAddresses() &&
        TestImportBindingRejectsUnknownSymbols() &&
        TestCapacityLimitAndClear() &&
        TestCallbackRejectsMissingRegistryAndOutput();

    if (!passed) {
        return 1;
    }
    std::cout << "All guest API registry tests passed (7 cases).\n";
    return 0;
}
