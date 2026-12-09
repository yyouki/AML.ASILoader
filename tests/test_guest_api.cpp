#include "aml_asi/guest_api.h"
#include "aml_asi/guest_runtime.h"

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <new>
#include <string>
#include <vector>

namespace {
std::ptrdiff_t g_allocation_failure_countdown = -1;
}

// Deterministic allocation fault injection for the guest API exception tests.
void* operator new(std::size_t size) {
    if (g_allocation_failure_countdown == 0) {
        g_allocation_failure_countdown = -1;
        throw std::bad_alloc();
    }
    if (g_allocation_failure_countdown > 0) {
        --g_allocation_failure_countdown;
    }
    if (void* memory = std::malloc(size == 0U ? 1U : size)) {
        return memory;
    }
    throw std::bad_alloc();
}

void* operator new[](std::size_t size) {
    return ::operator new(size);
}

void operator delete(void* memory) noexcept {
    std::free(memory);
}

void operator delete[](void* memory) noexcept {
    std::free(memory);
}

void operator delete(void* memory, std::size_t) noexcept {
    std::free(memory);
}

void operator delete[](void* memory, std::size_t) noexcept {
    std::free(memory);
}

namespace {

#define CHECK(condition) do { \
    if (!(condition)) { \
        std::cerr << "CHECK failed at " << __FILE__ << ':' << __LINE__ \
                  << ": " #condition "\n"; \
        return false; \
    } \
} while (false)

void SetAllocationFailureCountdown(std::ptrdiff_t successful_allocations) {
    g_allocation_failure_countdown = successful_allocations;
}

std::uint32_t ReadU32(const std::vector<std::uint8_t>& bytes,
                      std::size_t offset) {
    return static_cast<std::uint32_t>(bytes[offset]) |
           (static_cast<std::uint32_t>(bytes[offset + 1U]) << 8U) |
           (static_cast<std::uint32_t>(bytes[offset + 2U]) << 16U) |
           (static_cast<std::uint32_t>(bytes[offset + 3U]) << 24U);
}

void WriteU32(std::vector<std::uint8_t>* bytes,
              std::size_t offset,
              std::uint32_t value) {
    for (std::size_t index = 0U; index < 4U; ++index) {
        (*bytes)[offset + index] =
            static_cast<std::uint8_t>((value >> (index * 8U)) & 0xffU);
    }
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


bool TestRegistryReportsAllocationFailures() {
    constexpr char kLongLibraryName[] =
        "very_long_guest_api_library_name_for_allocation_testing.dll";

    aml_asi::GuestApiRegistry by_name;
    SetAllocationFailureCountdown(0);
    const auto name_result =
        by_name.RegisterByName(kLongLibraryName, "GetTickCount", 0x70001000U);
    SetAllocationFailureCountdown(-1);
    CHECK(name_result == aml_asi::GuestApiRegistryError::OutOfMemory);
    CHECK(by_name.GetEntryCount() == 0U);

    aml_asi::GuestApiRegistry by_ordinal;
    SetAllocationFailureCountdown(0);
    const auto ordinal_result =
        by_ordinal.RegisterByOrdinal(kLongLibraryName, 17U, 0x70002000U);
    SetAllocationFailureCountdown(-1);
    CHECK(ordinal_result == aml_asi::GuestApiRegistryError::OutOfMemory);
    CHECK(by_ordinal.GetEntryCount() == 0U);
    return true;
}

bool TestThunkRegistrationReportsAllocationFailures() {
    constexpr char kLongLibraryName[] =
        "very_long_guest_api_library_name_for_allocation_testing.dll";

    aml_asi::GuestApiThunkTable by_name;
    SetAllocationFailureCountdown(0);
    const auto name_result = by_name.AddByName(
        kLongLibraryName, "GetTickCount",
        aml_asi::GuestApiCallingConvention::Stdcall);
    SetAllocationFailureCountdown(-1);
    CHECK(name_result == aml_asi::GuestApiThunkError::OutOfMemory);
    CHECK(by_name.GetThunkCount() == 0U);

    aml_asi::GuestApiThunkTable by_ordinal;
    SetAllocationFailureCountdown(0);
    const auto ordinal_result = by_ordinal.AddByOrdinal(
        kLongLibraryName, 17U,
        aml_asi::GuestApiCallingConvention::Stdcall);
    SetAllocationFailureCountdown(-1);
    CHECK(ordinal_result == aml_asi::GuestApiThunkError::OutOfMemory);
    CHECK(by_ordinal.GetThunkCount() == 0U);
    return true;
}

bool TestThunkBuildReportsAllocationFailuresAtomically() {
    constexpr char kLongLibraryName[] =
        "very_long_guest_api_library_name_for_allocation_testing.dll";

    aml_asi::GuestApiThunkTable table;
    CHECK(table.AddByName(
              kLongLibraryName, "GetTickCount",
              aml_asi::GuestApiCallingConvention::Stdcall) ==
          aml_asi::GuestApiThunkError::None);

    aml_asi::X86GuestMemory memory;
    constexpr std::uint32_t kThunkBase = 0x73500000U;
    aml_asi::GuestMemoryError memory_error = aml_asi::GuestMemoryError::Overlap;

    // The code buffer allocation fails before any guest mapping is attempted.
    SetAllocationFailureCountdown(0);
    const auto code_result = table.Build(&memory, kThunkBase, &memory_error);
    SetAllocationFailureCountdown(-1);
    CHECK(code_result == aml_asi::GuestApiThunkError::OutOfMemory);
    CHECK(memory_error == aml_asi::GuestMemoryError::None);
    CHECK(!table.IsBuilt());
    CHECK(memory.GetRegionCount() == 0U);

    // The code buffer succeeds, then candidate registry normalization fails.
    SetAllocationFailureCountdown(1);
    const auto registry_result = table.Build(&memory, kThunkBase, &memory_error);
    SetAllocationFailureCountdown(-1);
    CHECK(registry_result == aml_asi::GuestApiThunkError::OutOfMemory);
    CHECK(memory_error == aml_asi::GuestMemoryError::None);
    CHECK(!table.IsBuilt());
    CHECK(memory.GetRegionCount() == 0U);

    // A later retry succeeds and produces the same single executable mapping.
    CHECK(table.Build(&memory, kThunkBase, &memory_error) ==
          aml_asi::GuestApiThunkError::None);
    CHECK(table.IsBuilt());
    CHECK(memory_error == aml_asi::GuestMemoryError::None);
    CHECK(memory.GetRegionCount() == 1U);
    CHECK(table.Unmap(&memory) == aml_asi::GuestApiThunkError::None);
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

bool TestThunkTableBuildsCdeclAndStdcallStubs() {
    aml_asi::GuestApiThunkTable table;
    CHECK(table.AddByName("KERNEL32.dll", "GetTickCount",
                          aml_asi::GuestApiCallingConvention::Cdecl) ==
          aml_asi::GuestApiThunkError::None);
    CHECK(table.AddByOrdinal("user32.dll", 17U,
                             aml_asi::GuestApiCallingConvention::Stdcall, 8U) ==
          aml_asi::GuestApiThunkError::None);
    CHECK(table.GetThunkCount() == 2U);

    aml_asi::X86GuestMemory memory;
    constexpr std::uint32_t kThunkBase = 0x71000000U;
    CHECK(table.Build(&memory, kThunkBase) == aml_asi::GuestApiThunkError::None);
    CHECK(table.IsBuilt());
    CHECK(table.GetGuestBase() == kThunkBase);
    CHECK(table.GetMappedSize() == aml_asi::kGuestMemoryPageSize);

    aml_asi::GuestMemoryRegionInfo region{};
    CHECK(memory.GetRegionInfo(0U, &region));
    CHECK(region.base == kThunkBase);
    CHECK(region.size == aml_asi::kGuestMemoryPageSize);
    CHECK(region.permissions ==
          (aml_asi::kGuestMemoryRead | aml_asi::kGuestMemoryExecute));
    CHECK(!memory.IsMapped(kThunkBase, 1U, aml_asi::kGuestMemoryWrite));

    std::vector<std::uint8_t> bytes(16U, 0U);
    CHECK(memory.ReadBytes(kThunkBase, bytes.data(), bytes.size()) ==
          aml_asi::GuestMemoryError::None);
    CHECK(bytes[0] == 0xcdU && bytes[1] == aml_asi::kGuestApiTrapVector);
    CHECK(bytes[2] == 0xc3U);
    CHECK(bytes[3] == 0x0fU && bytes[4] == 0x0bU);
    CHECK(bytes[8] == 0xcdU && bytes[9] == aml_asi::kGuestApiTrapVector);
    CHECK(bytes[10] == 0xc2U && bytes[11] == 8U && bytes[12] == 0U);
    CHECK(bytes[13] == 0x0fU && bytes[14] == 0x0bU);

    aml_asi::GuestApiThunkInfo info{};
    CHECK(table.ResolveTrap(kThunkBase + 2U, &info));
    CHECK(info.guest_address == kThunkBase);
    CHECK(std::string(info.library_name) == "KERNEL32.dll");
    CHECK(std::string(info.function_name) == "GetTickCount");
    CHECK(info.calling_convention == aml_asi::GuestApiCallingConvention::Cdecl);
    CHECK(info.argument_bytes == 0U);
    CHECK(!info.by_ordinal);

    CHECK(table.ResolveTrap(kThunkBase + 10U, &info));
    CHECK(info.guest_address == kThunkBase + 8U);
    CHECK(info.by_ordinal && info.ordinal == 17U);
    CHECK(info.calling_convention == aml_asi::GuestApiCallingConvention::Stdcall);
    CHECK(info.argument_bytes == 8U);
    CHECK(!table.ResolveTrap(kThunkBase + 3U, &info));
    CHECK(!table.ResolveTrap(kThunkBase + 18U, &info));
    CHECK(!table.ResolveTrap(kThunkBase + 2U, nullptr));

    std::uint8_t byte = 0xccU;
    CHECK(memory.WriteBytes(kThunkBase, &byte, 1U) ==
          aml_asi::GuestMemoryError::PermissionDenied);
    CHECK(table.AddByName("kernel32.dll", "Late",
                          aml_asi::GuestApiCallingConvention::Cdecl) ==
          aml_asi::GuestApiThunkError::AlreadyBuilt);
    CHECK(table.Build(&memory, kThunkBase) ==
          aml_asi::GuestApiThunkError::AlreadyBuilt);

    CHECK(table.Unmap(&memory) == aml_asi::GuestApiThunkError::None);
    CHECK(!memory.IsAddressMapped(kThunkBase, 1U));
    CHECK(!table.IsBuilt());
    CHECK(table.GetMappedSize() == 0U);
    return true;
}

bool IsThunkInfoCleared(const aml_asi::GuestApiThunkInfo& info) {
    return info.guest_address == 0U &&
           info.library_name == nullptr &&
           info.function_name == nullptr &&
           info.ordinal == 0U &&
           info.argument_bytes == 0U &&
           info.calling_convention ==
               aml_asi::GuestApiCallingConvention::Cdecl &&
           !info.by_ordinal;
}

bool TestThunkInfoOutputsResetOnFailure() {
    aml_asi::GuestApiThunkTable table;
    CHECK(table.AddByName("kernel32.dll", "GetTickCount",
                          aml_asi::GuestApiCallingConvention::Stdcall) ==
          aml_asi::GuestApiThunkError::None);

    constexpr std::uint32_t kThunkBase = 0x71500000U;
    const auto stale_info = []() {
        return aml_asi::GuestApiThunkInfo{
            0xdeadbeefU, "stale.dll", "OldProcedure",
            0x1234U, 0x5678U,
            aml_asi::GuestApiCallingConvention::Stdcall, true};
    };

    // Queries before Build must clear the caller's previous output.
    aml_asi::GuestApiThunkInfo info = stale_info();
    CHECK(!table.GetThunkInfo(0U, &info));
    CHECK(IsThunkInfoCleared(info));
    info = stale_info();
    CHECK(!table.ResolveTrap(kThunkBase + 2U, &info));
    CHECK(IsThunkInfoCleared(info));

    aml_asi::X86GuestMemory memory;
    CHECK(table.Build(&memory, kThunkBase) ==
          aml_asi::GuestApiThunkError::None);

    // The valid path still fills all thunk metadata.
    info = stale_info();
    CHECK(table.GetThunkInfo(0U, &info));
    CHECK(info.guest_address == kThunkBase);
    CHECK(std::string(info.library_name) == "kernel32.dll");
    CHECK(std::string(info.function_name) == "GetTickCount");

    // Invalid table indices and trap addresses each clear stale metadata.
    info = stale_info();
    CHECK(!table.GetThunkInfo(1U, &info));
    CHECK(IsThunkInfoCleared(info));

    const std::uint32_t invalid_trap_addresses[] = {
        1U, kThunkBase, kThunkBase + 3U, kThunkBase + 10U
    };
    for (const std::uint32_t trap_address : invalid_trap_addresses) {
        info = stale_info();
        CHECK(!table.ResolveTrap(trap_address, &info));
        CHECK(IsThunkInfoCleared(info));
    }

    // A successful trap lookup remains unchanged.
    info = stale_info();
    CHECK(table.ResolveTrap(kThunkBase + 2U, &info));
    CHECK(info.guest_address == kThunkBase);
    CHECK(info.by_ordinal == false);

    CHECK(table.Unmap(&memory) == aml_asi::GuestApiThunkError::None);
    info = stale_info();
    CHECK(!table.GetThunkInfo(0U, &info));
    CHECK(IsThunkInfoCleared(info));
    info = stale_info();
    CHECK(!table.ResolveTrap(kThunkBase + 2U, &info));
    CHECK(IsThunkInfoCleared(info));
    return true;
}

bool TestThunkTableBindsPeImportsToGeneratedStubs() {
    aml_asi::GuestApiThunkTable table;
    CHECK(table.AddByName("KERNEL32.dll", "GetTickCount",
                          aml_asi::GuestApiCallingConvention::Stdcall, 0U) ==
          aml_asi::GuestApiThunkError::None);
    CHECK(table.AddByOrdinal("KERNEL32.dll", 23U,
                             aml_asi::GuestApiCallingConvention::Cdecl, 4U) ==
          aml_asi::GuestApiThunkError::None);

    aml_asi::X86GuestMemory memory;
    constexpr std::uint32_t kThunkBase = 0x72000000U;
    CHECK(table.Build(&memory, kThunkBase) == aml_asi::GuestApiThunkError::None);

    aml_asi::PeMappedImage image{};
    image.bytes.assign(8U, 0U);
    image.imports.push_back({"kernel32.DLL", "GetTickCount", 0U, 0U, false});
    image.imports.push_back({"KERNEL32.dll", "", 23U, 4U, true});
    CHECK(table.BindImports(&image) == aml_asi::PeMapError::None);
    CHECK(ReadU32(image.bytes, 0U) == kThunkBase);
    CHECK(ReadU32(image.bytes, 4U) == kThunkBase + 8U);

    CHECK(table.Unmap(&memory) == aml_asi::GuestApiThunkError::None);
    return true;
}

bool TestThunkTableBindingIsAtomic() {
    aml_asi::GuestApiThunkTable table;
    CHECK(table.AddByName("KERNEL32.dll", "GetTickCount",
                          aml_asi::GuestApiCallingConvention::Stdcall) ==
          aml_asi::GuestApiThunkError::None);

    aml_asi::X86GuestMemory memory;
    CHECK(table.Build(&memory, 0x72500000U) == aml_asi::GuestApiThunkError::None);

    aml_asi::PeMappedImage image{};
    image.bytes.assign(8U, 0U);
    WriteU32(&image.bytes, 0U, 0x11223344U);
    WriteU32(&image.bytes, 4U, 0x55667788U);
    image.imports.push_back({"kernel32.dll", "GetTickCount", 0U, 0U, false});
    image.imports.push_back({"kernel32.dll", "MissingApi", 0U, 4U, false});

    CHECK(table.BindImports(&image) == aml_asi::PeMapError::ImportResolutionFailed);
    CHECK(ReadU32(image.bytes, 0U) == 0x11223344U);
    CHECK(ReadU32(image.bytes, 4U) == 0x55667788U);
    CHECK(table.Unmap(&memory) == aml_asi::GuestApiThunkError::None);
    return true;
}

bool TestThunkTableValidatesMetadataAndCapacity() {
    aml_asi::GuestApiThunkTable table;
    CHECK(table.AddByName(nullptr, "Api",
                          aml_asi::GuestApiCallingConvention::Cdecl) ==
          aml_asi::GuestApiThunkError::InvalidLibraryName);
    CHECK(table.AddByName("kernel32.dll", "",
                          aml_asi::GuestApiCallingConvention::Cdecl) ==
          aml_asi::GuestApiThunkError::InvalidFunctionName);
    CHECK(table.AddByName("../kernel32.dll", "Api",
                          aml_asi::GuestApiCallingConvention::Cdecl) ==
          aml_asi::GuestApiThunkError::InvalidLibraryName);
    CHECK(table.AddByName("kernel32.dll", "Api",
                          static_cast<aml_asi::GuestApiCallingConvention>(99U)) ==
          aml_asi::GuestApiThunkError::InvalidCallingConvention);
    CHECK(table.AddByName("kernel32.dll", "Api",
                          aml_asi::GuestApiCallingConvention::Cdecl, 2U) ==
          aml_asi::GuestApiThunkError::InvalidArgumentByteCount);

    CHECK(table.AddByName("kernel32.dll", "Api",
                          aml_asi::GuestApiCallingConvention::Cdecl, 4U) ==
          aml_asi::GuestApiThunkError::None);
    CHECK(table.AddByName("KERNEL32.DLL", "Api",
                          aml_asi::GuestApiCallingConvention::Cdecl, 4U) ==
          aml_asi::GuestApiThunkError::None);
    CHECK(table.AddByName("kernel32.dll", "Api",
                          aml_asi::GuestApiCallingConvention::Stdcall, 4U) ==
          aml_asi::GuestApiThunkError::DuplicateSymbol);
    CHECK(table.GetThunkCount() == 1U);

    for (std::size_t index = 1U; index < aml_asi::kMaximumGuestApiEntries; ++index) {
        const std::string function = "Api" + std::to_string(index);
        CHECK(table.AddByName("kernel32.dll", function.c_str(),
                              aml_asi::GuestApiCallingConvention::Cdecl) ==
              aml_asi::GuestApiThunkError::None);
    }
    CHECK(table.GetThunkCount() == aml_asi::kMaximumGuestApiEntries);
    CHECK(table.AddByName("kernel32.dll", "Overflow",
                          aml_asi::GuestApiCallingConvention::Cdecl) ==
          aml_asi::GuestApiThunkError::CapacityExceeded);
    return true;
}

bool TestThunkTableRejectsInvalidBaseAndMappingConflicts() {
    aml_asi::GuestApiThunkTable empty_table;
    aml_asi::X86GuestMemory memory;
    CHECK(empty_table.Build(&memory, 0x73000000U) ==
          aml_asi::GuestApiThunkError::InvalidArgument);

    aml_asi::GuestApiThunkTable table;
    CHECK(table.AddByName("kernel32.dll", "Api",
                          aml_asi::GuestApiCallingConvention::Cdecl) ==
          aml_asi::GuestApiThunkError::None);
    CHECK(table.Build(&memory, 0U) ==
          aml_asi::GuestApiThunkError::InvalidGuestBase);
    CHECK(table.Build(&memory, 0x73000001U) ==
          aml_asi::GuestApiThunkError::InvalidGuestBase);

    constexpr std::uint32_t kOccupiedBase = 0x73000000U;
    const std::uint8_t occupied = 0U;
    CHECK(memory.MapRegion(kOccupiedBase, &occupied, 1U,
                           aml_asi::kGuestMemoryRead) ==
          aml_asi::GuestMemoryError::None);
    aml_asi::GuestMemoryError memory_error = aml_asi::GuestMemoryError::None;
    CHECK(table.Build(&memory, kOccupiedBase, &memory_error) ==
          aml_asi::GuestApiThunkError::MemoryMappingFailed);
    CHECK(memory_error == aml_asi::GuestMemoryError::Overlap);
    return true;
}

bool TestThunkTableRejectsGuestAddressOverflow() {
    aml_asi::GuestApiThunkTable table;
    for (std::size_t index = 0U; index < 513U; ++index) {
        const std::string function = "Api" + std::to_string(index);
        CHECK(table.AddByName("kernel32.dll", function.c_str(),
                              aml_asi::GuestApiCallingConvention::Cdecl) ==
              aml_asi::GuestApiThunkError::None);
    }

    aml_asi::X86GuestMemory memory;
    CHECK(table.Build(&memory, 0xfffff000U) ==
          aml_asi::GuestApiThunkError::AddressOverflow);
    CHECK(!table.IsBuilt());
    return true;
}

bool TestThunkTableUnmapValidation() {
    aml_asi::GuestApiThunkTable table;
    aml_asi::X86GuestMemory memory;
    CHECK(table.Unmap(&memory) == aml_asi::GuestApiThunkError::NotBuilt);
    CHECK(table.Unmap(nullptr) == aml_asi::GuestApiThunkError::InvalidArgument);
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
        TestRegistryReportsAllocationFailures() &&
        TestThunkRegistrationReportsAllocationFailures() &&
        TestThunkBuildReportsAllocationFailuresAtomically() &&
        TestImportBindingUsesGuestOnlyAddresses() &&
        TestThunkTableBuildsCdeclAndStdcallStubs() &&
        TestThunkInfoOutputsResetOnFailure() &&
        TestThunkTableBindsPeImportsToGeneratedStubs() &&
        TestThunkTableBindingIsAtomic() &&
        TestThunkTableValidatesMetadataAndCapacity() &&
        TestThunkTableRejectsInvalidBaseAndMappingConflicts() &&
        TestThunkTableRejectsGuestAddressOverflow() &&
        TestThunkTableUnmapValidation() &&
        TestCallbackRejectsMissingRegistryAndOutput();

    if (!passed) {
        return 1;
    }
    std::cout << "All guest API registry/thunk tests passed (16 cases).\n";
    return 0;
}
