#include "aml_asi/win32_api.h"

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <array>
#include <cstring>
#include <memory>
#include <new>
#include <string>
#include <vector>

namespace {
std::ptrdiff_t g_allocation_failure_countdown = -1;
}

// Deterministic allocation fault injection for Win32 error-path tests.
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

void StoreU32(std::uint32_t value, std::uint8_t* output) {
    for (std::size_t index = 0U; index < sizeof(value); ++index) {
        output[index] = static_cast<std::uint8_t>(
            (value >> (index * 8U)) & 0xffU);
    }
}

std::uint32_t LoadU32(const std::uint8_t* input) {
    return static_cast<std::uint32_t>(input[0]) |
           (static_cast<std::uint32_t>(input[1]) << 8U) |
           (static_cast<std::uint32_t>(input[2]) << 16U) |
           (static_cast<std::uint32_t>(input[3]) << 24U);
}

void StoreImageU32(std::vector<std::uint8_t>* bytes,
                   std::size_t offset,
                   std::uint32_t value) {
    for (std::size_t index = 0U; index < sizeof(value); ++index) {
        (*bytes)[offset + index] = static_cast<std::uint8_t>(
            (value >> (index * 8U)) & 0xffU);
    }
}

aml_asi::PeMappedImage MakeMappableDependencyDll(std::uint32_t guest_base) {
    aml_asi::PeMappedImage image{};
    image.bytes.assign(0x4000U, 0U);
    image.guest_base = guest_base;
    image.info.machine = 0x014cU;
    image.info.characteristics = 0x2000U;  // IMAGE_FILE_DLL.
    image.info.image_size = 0x4000U;
    image.info.headers_size = 0x400U;
    image.info.section_table_offset = 0x200U;
    image.info.section_count = 2U;

    // .text: read/execute at RVA 0x1000.
    StoreImageU32(&image.bytes, 0x208U, 0x800U);
    StoreImageU32(&image.bytes, 0x20cU, 0x1000U);
    StoreImageU32(&image.bytes, 0x210U, 0x800U);
    StoreImageU32(&image.bytes, 0x224U, 0x60000020U);

    // .data: read/write at RVA 0x2000.
    StoreImageU32(&image.bytes, 0x230U, 0x400U);
    StoreImageU32(&image.bytes, 0x234U, 0x2000U);
    StoreImageU32(&image.bytes, 0x238U, 0x400U);
    StoreImageU32(&image.bytes, 0x24cU, 0xc0000040U);
    return image;
}

bool HandleOrdinalTestExport(const aml_asi::GuestApiCallContext&,
                             std::uint32_t* out_return_value,
                             void*) {
    if (out_return_value == nullptr) {
        return false;
    }
    *out_return_value = 0x5a5a1234U;
    return true;
}

bool MapReturnAddress(aml_asi::X86GuestMemory* memory,
                      std::uint32_t address) {
    const std::uint8_t return_instruction[] = {0xc3U};
    return memory->MapRegion(address,
                             return_instruction,
                             sizeof(return_instruction),
                             aml_asi::kGuestMemoryRead |
                                 aml_asi::kGuestMemoryExecute) ==
           aml_asi::GuestMemoryError::None;
}

bool TestWin32PebTlsOutputsResetOnFailure() {
    aml_asi::X86GuestMemory memory;
    aml_asi::Win32PebContext peb(&memory, 0x4c100000U);

    // Uninitialized operations must still write deterministic failure outputs.
    std::uint32_t index = 17U;
    CHECK(peb.AllocateTlsIndex(&index) ==
          aml_asi::Win32PebTlsStatus::InvalidArgument);
    CHECK(index == 0xffffffffU);

    bool allocated = true;
    CHECK(peb.IsTlsIndexAllocated(1U, &allocated) ==
          aml_asi::Win32PebTlsStatus::InvalidArgument);
    CHECK(!allocated);

    CHECK(peb.Initialize() == aml_asi::Win32PebStatus::Success);
    index = 22U;
    CHECK(peb.AllocateTlsIndex(&index) ==
          aml_asi::Win32PebTlsStatus::Success);
    CHECK(index == 1U);

    allocated = false;
    CHECK(peb.IsTlsIndexAllocated(index, &allocated) ==
          aml_asi::Win32PebTlsStatus::Success);
    CHECK(allocated);

    // Invalid indices clear the output instead of exposing stale state.
    allocated = true;
    CHECK(peb.IsTlsIndexAllocated(
              static_cast<std::uint32_t>(aml_asi::kWin32Teb32DynamicTlsCapacity),
              &allocated) == aml_asi::Win32PebTlsStatus::InvalidArgument);
    CHECK(!allocated);

    CHECK(peb.FreeTlsIndex(index) == aml_asi::Win32PebTlsStatus::Success);
    CHECK(peb.Destroy() == aml_asi::Win32PebStatus::Success);

    // Calls after teardown retain the same deterministic failure contract.
    index = 33U;
    CHECK(peb.AllocateTlsIndex(&index) ==
          aml_asi::Win32PebTlsStatus::InvalidArgument);
    CHECK(index == 0xffffffffU);
    allocated = true;
    CHECK(peb.IsTlsIndexAllocated(1U, &allocated) ==
          aml_asi::Win32PebTlsStatus::InvalidArgument);
    CHECK(!allocated);
    CHECK(memory.GetRegionCount() == 0U);
    return true;
}

bool TestDynamicTlsManagerKeepsPebAlive() {
    aml_asi::X86GuestMemory memory;
    constexpr std::uint32_t kPebAddress = 0x4c000000U;
    aml_asi::Win32PebContext peb(&memory, kPebAddress);
    CHECK(peb.Initialize() == aml_asi::Win32PebStatus::Success);

    {
        aml_asi::Win32DynamicTlsManager manager;
        CHECK(manager.BindProcessPeb(&peb) ==
              aml_asi::Win32DynamicTlsStatus::Success);
        CHECK(manager.BindProcessPeb(&peb) ==
              aml_asi::Win32DynamicTlsStatus::Success);  // Idempotent.
        aml_asi::Win32DynamicTlsManager competing_manager;
        CHECK(competing_manager.BindProcessPeb(&peb) ==
              aml_asi::Win32DynamicTlsStatus::InvalidArgument);
        CHECK(peb.Destroy() ==
              aml_asi::Win32PebStatus::TlsManagerStillBound);
        CHECK(peb.IsInitialized());
        CHECK(manager.UnbindProcessPeb() ==
              aml_asi::Win32DynamicTlsStatus::Success);
        CHECK(peb.Destroy() == aml_asi::Win32PebStatus::Success);
    }
    CHECK(memory.GetRegionCount() == 0U);
    return true;
}

bool TestDynamicTlsManagerDestructorReleasesPebLease() {
    aml_asi::X86GuestMemory memory;
    constexpr std::uint32_t kPebAddress = 0x4b000000U;
    aml_asi::Win32PebContext peb(&memory, kPebAddress);
    CHECK(peb.Initialize() == aml_asi::Win32PebStatus::Success);
    {
        aml_asi::Win32DynamicTlsManager manager;
        CHECK(manager.BindProcessPeb(&peb) ==
              aml_asi::Win32DynamicTlsStatus::Success);
        CHECK(peb.Destroy() ==
              aml_asi::Win32PebStatus::TlsManagerStillBound);
    }
    CHECK(peb.Destroy() == aml_asi::Win32PebStatus::Success);
    CHECK(memory.GetRegionCount() == 0U);
    return true;
}

bool TestPebDestructorInvalidatesBoundDynamicTlsManager() {
    aml_asi::X86GuestMemory memory;
    constexpr std::uint32_t kPebAddress = 0x4a000000U;
    aml_asi::Win32DynamicTlsManager manager;
    {
        aml_asi::Win32PebContext peb(&memory, kPebAddress);
        CHECK(peb.Initialize() == aml_asi::Win32PebStatus::Success);
        CHECK(manager.BindProcessPeb(&peb) ==
              aml_asi::Win32DynamicTlsStatus::Success);
        // Final destruction notifies the manager and invalidates its old binding.
    }
    aml_asi::Win32ThreadContext thread_context(0U, 42U);
    CHECK(manager.RegisterThread(&thread_context) ==
          aml_asi::Win32DynamicTlsStatus::PebAccessFailed);

    // A valid replacement PEB must not revive a manager whose original lease was lost.
    aml_asi::Win32PebContext replacement_peb(&memory, 0x4a100000U);
    CHECK(replacement_peb.Initialize() == aml_asi::Win32PebStatus::Success);
    CHECK(manager.BindProcessPeb(&replacement_peb) ==
          aml_asi::Win32DynamicTlsStatus::PebAccessFailed);
    CHECK(replacement_peb.Destroy() == aml_asi::Win32PebStatus::Success);

    CHECK(manager.BindProcessPeb(nullptr) ==
          aml_asi::Win32DynamicTlsStatus::InvalidArgument);
    CHECK(memory.GetRegionCount() == 0U);
    return true;
}

bool TestDynamicTlsManagerUnbindRequiresEmptyResources() {
    aml_asi::X86GuestMemory memory;
    constexpr std::uint32_t kPebAddress = 0x49000000U;
    aml_asi::Win32PebContext peb(&memory, kPebAddress);
    CHECK(peb.Initialize() == aml_asi::Win32PebStatus::Success);
    aml_asi::Win32ThreadContext thread_context(0U, 43U);
    aml_asi::Win32TebContext teb(
        &memory, &thread_context, 43U, 0x50000000U, 0x50001000U,
        0x61000000U, 0x60ff0000U, kPebAddress);
    CHECK(teb.Initialize() == aml_asi::Win32TebStatus::Success);

    aml_asi::Win32DynamicTlsManager manager;
    CHECK(manager.BindProcessPeb(&peb) ==
          aml_asi::Win32DynamicTlsStatus::Success);
    CHECK(manager.RegisterThread(&thread_context, &teb) ==
          aml_asi::Win32DynamicTlsStatus::Success);
    CHECK(manager.UnbindProcessPeb() ==
          aml_asi::Win32DynamicTlsStatus::ThreadsStillRegistered);
    std::uint32_t index = 0xffffffffU;
    CHECK(manager.Allocate(&thread_context, &index) ==
          aml_asi::Win32DynamicTlsStatus::Success);
    CHECK(manager.UnregisterThread(&thread_context) ==
          aml_asi::Win32DynamicTlsStatus::Success);
    CHECK(manager.UnbindProcessPeb() ==
          aml_asi::Win32DynamicTlsStatus::IndicesStillAllocated);

    // The TEB remains caller-owned, so the same thread can be registered again
    // to free the index before the manager releases its process-Peb lease.
    CHECK(manager.RegisterThread(&thread_context, &teb) ==
          aml_asi::Win32DynamicTlsStatus::Success);
    CHECK(manager.Free(&thread_context, index) ==
          aml_asi::Win32DynamicTlsStatus::Success);
    CHECK(manager.UnregisterThread(&thread_context) ==
          aml_asi::Win32DynamicTlsStatus::Success);
    CHECK(teb.Destroy() == aml_asi::Win32TebStatus::Success);
    CHECK(manager.UnbindProcessPeb() ==
          aml_asi::Win32DynamicTlsStatus::Success);
    CHECK(peb.Destroy() == aml_asi::Win32PebStatus::Success);
    CHECK(memory.GetRegionCount() == 0U);
    return true;
}

bool TestPebDestroyRejectsReferencedTeb() {
    aml_asi::X86GuestMemory memory;
    constexpr std::uint32_t kPebAddress = 0x4d000000U;
    aml_asi::Win32PebContext peb(&memory, kPebAddress);
    CHECK(peb.Initialize() == aml_asi::Win32PebStatus::Success);

    aml_asi::Win32ThreadContext thread_context(0U, 41U);
    aml_asi::Win32TebContext teb(
        &memory, &thread_context, 41U, 0x50000000U, 0x50001000U,
        0x61000000U, 0x60ff0000U, kPebAddress);
    CHECK(teb.Initialize() == aml_asi::Win32TebStatus::Success);
    CHECK(peb.OwnsTeb(&teb));
    CHECK(teb.BindProcessPebContext(&peb));
    CHECK(teb.BindProcessPebContext(&peb));  // Binding is idempotent.
    CHECK(peb.GetRegisteredTebCount() == 1U);

    // The PEB must remain mapped while the initialized TEB points to it.
    CHECK(peb.Destroy() == aml_asi::Win32PebStatus::TebsStillRegistered);
    CHECK(peb.IsInitialized());
    CHECK(peb.OwnsTeb(&teb));

    CHECK(teb.Destroy() == aml_asi::Win32TebStatus::Success);
    CHECK(peb.GetRegisteredTebCount() == 0U);
    CHECK(peb.Destroy() == aml_asi::Win32PebStatus::Success);
    CHECK(memory.GetRegionCount() == 0U);
    return true;
}

bool TestPebDestructorInvalidatesReferencedTeb() {
    aml_asi::X86GuestMemory memory;
    constexpr std::uint32_t kPebAddress = 0x4f000000U;
    aml_asi::Win32ThreadContext thread_context(0U, 42U);
    // Declare the TEB before the inner PEB so the PEB is destroyed first.
    aml_asi::Win32TebContext teb(
        &memory, &thread_context, 42U, 0x50000000U, 0x50001000U,
        0x61000000U, 0x60ff0000U, kPebAddress);
    {
        aml_asi::Win32PebContext peb(&memory, kPebAddress);
        CHECK(peb.Initialize() == aml_asi::Win32PebStatus::Success);
        CHECK(teb.Initialize() == aml_asi::Win32TebStatus::Success);
        CHECK(peb.OwnsTeb(&teb));
        CHECK(teb.BindProcessPebContext(&peb));
        CHECK(peb.GetRegisteredTebCount() == 1U);
        CHECK(peb.Destroy() == aml_asi::Win32PebStatus::TebsStillRegistered);
    }

    // PEB destruction invalidates the cached pointer and clears the guest field.
    CHECK(teb.IsInitialized());
    CHECK(!teb.ReferencesPeb(kPebAddress));
    CHECK(teb.Destroy() == aml_asi::Win32TebStatus::Success);
    CHECK(memory.GetRegionCount() == 0U);
    return true;
}

bool TestTebDestructorDropsPebReferenceAfterCleanupFailure() {
    aml_asi::X86GuestMemory memory;
    constexpr std::uint32_t kPebAddress = 0x4f100000U;
    constexpr std::uint32_t kTebAddress = 0x50002000U;
    constexpr std::uint32_t kTlsVectorAddress = 0x50003000U;
    aml_asi::Win32PebContext peb(&memory, kPebAddress);
    CHECK(peb.Initialize() == aml_asi::Win32PebStatus::Success);
    aml_asi::Win32ThreadContext thread_context(0U, 43U);
    {
        aml_asi::Win32TebContext teb(
            &memory, &thread_context, 43U, kTebAddress, kTlsVectorAddress,
            0x61000000U, 0x60ff0000U, kPebAddress);
        CHECK(teb.Initialize() == aml_asi::Win32TebStatus::Success);
        CHECK(teb.BindProcessPebContext(&peb));
        CHECK(peb.GetRegisteredTebCount() == 1U);

        // Simulate a guest-memory teardown failure before the TEB owner dies.
        CHECK(memory.UnmapRegion(kTebAddress) ==
              aml_asi::GuestMemoryError::None);
    }

    // The failed TEB destructor must still remove its host callback reference.
    CHECK(peb.GetRegisteredTebCount() == 0U);
    CHECK(peb.Destroy() == aml_asi::Win32PebStatus::Success);
    CHECK(memory.UnmapRegion(kTlsVectorAddress) ==
          aml_asi::GuestMemoryError::None);
    CHECK(memory.GetRegionCount() == 0U);
    return true;
}

bool TestPebDestructorReleasesOwnedMapping() {
    aml_asi::X86GuestMemory memory;
    constexpr std::uint32_t kPebAddress = 0x4e000000U;
    constexpr std::uint32_t kImageBase = 0x15000000U;
    {
        aml_asi::Win32PebContext peb(&memory, kPebAddress);
        CHECK(peb.Initialize() == aml_asi::Win32PebStatus::Success);
        CHECK(peb.RegisterLoaderModule("still-registered.dll", kImageBase,
                                       0x4000U, kImageBase + 0x1000U,
                                       0x87654321U) ==
              aml_asi::Win32PebLoaderStatus::Success);
        // The context destructor is final cleanup; callers must not destroy it
        // while a live session still references the PEB.
    }

    // Re-mapping the same address proves the destructor released the PEB range.
    CHECK(memory.MapZeroed(kPebAddress, aml_asi::kWin32Peb32MappingSize,
                           aml_asi::kGuestMemoryRead |
                               aml_asi::kGuestMemoryWrite) ==
          aml_asi::GuestMemoryError::None);
    CHECK(memory.UnmapRange(kPebAddress, aml_asi::kWin32Peb32MappingSize) ==
          aml_asi::GuestMemoryError::None);
    return true;
}

bool TestPebDestroyRejectsRegisteredModules() {
    aml_asi::X86GuestMemory memory;
    constexpr std::uint32_t kPebAddress = 0x4f000000U;
    constexpr std::uint32_t kImageBase = 0x14000000U;
    aml_asi::Win32PebContext peb(&memory, kPebAddress);
    CHECK(peb.Initialize() == aml_asi::Win32PebStatus::Success);

    // A mapped but unattached module still owns an entry in the PEB loader lists.
    CHECK(peb.RegisterLoaderModule("teardown.dll", kImageBase, 0x4000U,
                                   kImageBase + 0x1000U, 0x12345678U) ==
          aml_asi::Win32PebLoaderStatus::Success);
    CHECK(peb.Destroy() ==
          aml_asi::Win32PebStatus::ModulesStillRegistered);
    CHECK(peb.IsInitialized());
    CHECK(peb.ValidateLoaderLists() ==
          aml_asi::Win32PebLoaderStatus::Success);

    // An attached module must also keep the PEB alive until detach/unregister.
    CHECK(peb.SetLoaderModuleInitialized(kImageBase, true) ==
          aml_asi::Win32PebLoaderStatus::Success);
    CHECK(peb.Destroy() ==
          aml_asi::Win32PebStatus::ModulesStillRegistered);
    CHECK(peb.IsInitialized());
    CHECK(peb.ValidateLoaderLists() ==
          aml_asi::Win32PebLoaderStatus::Success);

    CHECK(peb.SetLoaderModuleInitialized(kImageBase, false) ==
          aml_asi::Win32PebLoaderStatus::Success);
    CHECK(peb.UnregisterLoaderModule(kImageBase) ==
          aml_asi::Win32PebLoaderStatus::Success);
    CHECK(peb.ValidateLoaderLists() ==
          aml_asi::Win32PebLoaderStatus::Success);
    CHECK(peb.Destroy() == aml_asi::Win32PebStatus::Success);
    CHECK(!peb.IsInitialized());
    return true;
}

bool TestPebLoaderListsPreserveMultiModuleOrder() {
    aml_asi::X86GuestMemory memory;
    constexpr std::uint32_t kPebAddress = 0x50000000U;
    aml_asi::Win32PebContext peb(&memory, kPebAddress);
    CHECK(peb.Initialize() == aml_asi::Win32PebStatus::Success);

    const auto read_u32 = [&](std::uint32_t address,
                              std::uint32_t* out_value) {
        std::uint8_t bytes[sizeof(std::uint32_t)]{};
        if (out_value == nullptr ||
            memory.ReadBytes(address, bytes, sizeof(bytes)) !=
                aml_asi::GuestMemoryError::None) {
            return false;
        }
        *out_value = LoadU32(bytes);
        return true;
    };
    const auto collect_image_bases = [&](std::uint32_t list_offset,
                                         std::uint32_t link_offset,
                                         std::vector<std::uint32_t>* out_bases) {
        if (out_bases == nullptr) return false;
        out_bases->clear();
        const std::uint32_t head =
            peb.GetLoaderDataAddress() + list_offset;
        std::uint32_t current = 0U;
        if (!read_u32(head, &current)) return false;
        while (current != head) {
            if (out_bases->size() >= 3U ||
                current < link_offset) {
                return false;
            }
            const std::uint32_t entry = current - link_offset;
            std::uint32_t image_base = 0U;
            if (!read_u32(entry + aml_asi::kWin32LdrDataTableEntry32DllBaseOffset,
                          &image_base)) {
                return false;
            }
            out_bases->push_back(image_base);
            if (!read_u32(current, &current)) return false;
        }
        return true;
    };

    constexpr std::uint32_t kAlphaBase = 0x10000000U;
    constexpr std::uint32_t kBravoBase = 0x11000000U;
    constexpr std::uint32_t kCharlieBase = 0x12000000U;
    constexpr std::uint32_t kImageSize = 0x4000U;
    CHECK(peb.RegisterLoaderModule("invalid-entry.dll", 0x13000000U,
                                   kImageSize, 0x13004000U, 0U) ==
          aml_asi::Win32PebLoaderStatus::InvalidArgument);
    CHECK(peb.RegisterLoaderModule("alpha.dll", kAlphaBase, kImageSize,
                                   kAlphaBase + 0x1000U, 0x11111111U) ==
          aml_asi::Win32PebLoaderStatus::Success);
    CHECK(peb.RegisterLoaderModule("bravo.dll", kBravoBase, kImageSize,
                                   kBravoBase + 0x1000U, 0x22222222U) ==
          aml_asi::Win32PebLoaderStatus::Success);
    CHECK(peb.RegisterLoaderModule("charlie.dll", kCharlieBase, kImageSize,
                                   kCharlieBase + 0x1000U, 0x33333333U) ==
          aml_asi::Win32PebLoaderStatus::Success);
    CHECK(peb.ValidateLoaderLists() ==
          aml_asi::Win32PebLoaderStatus::Success);

    std::vector<std::uint32_t> bases;
    CHECK(collect_image_bases(
              aml_asi::kWin32PebLdrData32InLoadOrderListOffset,
              aml_asi::kWin32LdrDataTableEntry32InLoadOrderLinksOffset,
              &bases));
    CHECK((bases == std::vector<std::uint32_t>{
        kAlphaBase, kBravoBase, kCharlieBase}));
    CHECK(collect_image_bases(
              aml_asi::kWin32PebLdrData32InMemoryOrderListOffset,
              aml_asi::kWin32LdrDataTableEntry32InMemoryOrderLinksOffset,
              &bases));
    CHECK((bases == std::vector<std::uint32_t>{
        kAlphaBase, kBravoBase, kCharlieBase}));

    // Initialization order follows successful attach order, not map order.
    CHECK(peb.SetLoaderModuleInitialized(kBravoBase, true) ==
          aml_asi::Win32PebLoaderStatus::Success);
    CHECK(peb.SetLoaderModuleInitialized(kAlphaBase, true) ==
          aml_asi::Win32PebLoaderStatus::Success);
    CHECK(peb.SetLoaderModuleInitialized(kCharlieBase, true) ==
          aml_asi::Win32PebLoaderStatus::Success);
    CHECK(collect_image_bases(
              aml_asi::kWin32PebLdrData32InInitializationOrderListOffset,
              aml_asi::kWin32LdrDataTableEntry32InInitializationOrderLinksOffset,
              &bases));
    CHECK((bases == std::vector<std::uint32_t>{
        kBravoBase, kAlphaBase, kCharlieBase}));

    // Remove a middle initialization node, then a middle loader entry.
    CHECK(peb.SetLoaderModuleInitialized(kAlphaBase, false) ==
          aml_asi::Win32PebLoaderStatus::Success);
    CHECK(collect_image_bases(
              aml_asi::kWin32PebLdrData32InInitializationOrderListOffset,
              aml_asi::kWin32LdrDataTableEntry32InInitializationOrderLinksOffset,
              &bases));
    CHECK((bases == std::vector<std::uint32_t>{
        kBravoBase, kCharlieBase}));
    CHECK(peb.SetLoaderModuleInitialized(kBravoBase, false) ==
          aml_asi::Win32PebLoaderStatus::Success);
    CHECK(peb.UnregisterLoaderModule(kBravoBase) ==
          aml_asi::Win32PebLoaderStatus::Success);
    CHECK(collect_image_bases(
              aml_asi::kWin32PebLdrData32InLoadOrderListOffset,
              aml_asi::kWin32LdrDataTableEntry32InLoadOrderLinksOffset,
              &bases));
    CHECK((bases == std::vector<std::uint32_t>{
        kAlphaBase, kCharlieBase}));
    CHECK(collect_image_bases(
              aml_asi::kWin32PebLdrData32InMemoryOrderListOffset,
              aml_asi::kWin32LdrDataTableEntry32InMemoryOrderLinksOffset,
              &bases));
    CHECK((bases == std::vector<std::uint32_t>{
        kAlphaBase, kCharlieBase}));

    CHECK(peb.SetLoaderModuleInitialized(kCharlieBase, false) ==
          aml_asi::Win32PebLoaderStatus::Success);
    CHECK(peb.UnregisterLoaderModule(kCharlieBase) ==
          aml_asi::Win32PebLoaderStatus::Success);
    CHECK(peb.SetLoaderModuleInitialized(kAlphaBase, false) ==
          aml_asi::Win32PebLoaderStatus::Success);
    CHECK(peb.UnregisterLoaderModule(kAlphaBase) ==
          aml_asi::Win32PebLoaderStatus::Success);
    CHECK(peb.ValidateLoaderLists() ==
          aml_asi::Win32PebLoaderStatus::Success);
    CHECK(collect_image_bases(
              aml_asi::kWin32PebLdrData32InLoadOrderListOffset,
              aml_asi::kWin32LdrDataTableEntry32InLoadOrderLinksOffset,
              &bases));
    CHECK(bases.empty());
    CHECK(peb.Destroy() == aml_asi::Win32PebStatus::Success);
    return true;
}

bool TestKernel32BaseApisDispatchAndRespectGuestMemory() {
    aml_asi::GuestApiThunkTable thunk_table;
    aml_asi::GuestApiDispatcher dispatcher;
    aml_asi::Win32ThreadContext thread_context(0x12345678U, 0x55667788U);
    aml_asi::X86GuestMemory memory;
    aml_asi::Win32ProcessContext process_context(0x11223344U, true);
    aml_asi::Win32VirtualMemoryContext virtual_memory_context(
        &memory, &thread_context);
    aml_asi::Win32ModuleContext module_context(&thunk_table, &thread_context);

    const auto registration = aml_asi::RegisterWin32Kernel32BaseApis(
        &thunk_table, &dispatcher, &thread_context, &process_context,
        &virtual_memory_context, &module_context);
    CHECK(registration.status ==
          aml_asi::Win32ApiRegistrationStatus::Success);
    CHECK(registration.registered_api_count == 16U);
    CHECK(thunk_table.GetThunkCount() == 16U);
    CHECK(dispatcher.GetHandlerCount() == 16U);
    constexpr std::uint32_t kThunkBase = 0x71000000U;
    constexpr std::uint32_t kReturnAddress = 0x00401000U;
    constexpr std::uint32_t kStackBase = 0x72000000U;
    constexpr std::uint32_t kAnsiAddress = 0x73000000U;
    constexpr std::uint32_t kUtf16Address = 0x73100000U;
    constexpr std::uint32_t kInvalidAddress = 0x7ffff000U;

    const std::uint8_t stack_bytes[] = {
        0x00U, 0x10U, 0x40U, 0x00U, // Return address: 0x00401000.
        0x00U, 0x00U, 0x00U, 0x00U  // First x86 stack argument.
    };
    const std::uint8_t ansi_bytes[] = {'h', 'i', 0U};
    const std::uint8_t utf16_bytes[] = {
        'A', 0U, 'B', 0U, 'C', 0U, 0U, 0U
    };

    CHECK(thunk_table.Build(&memory, kThunkBase) ==
          aml_asi::GuestApiThunkError::None);
    const char* expected_names[] = {
        "GetLastError", "SetLastError", "lstrlenA", "lstrlenW",
        "GetCurrentProcessId", "GetCurrentThreadId", "GetCurrentProcess",
        "GetCurrentThread", "GetTickCount", "IsDebuggerPresent",
        "VirtualAlloc", "VirtualFree", "VirtualProtect", "VirtualQuery",
        "GetModuleHandleA", "GetProcAddress"
    };
    const std::uint16_t expected_argument_bytes[] = {
        0U, 4U, 4U, 4U, 0U, 0U, 0U, 0U, 0U, 0U, 16U, 12U, 16U, 12U, 4U, 8U
    };
    for (std::size_t index = 0U; index < 16U; ++index) {
        aml_asi::GuestApiThunkInfo info{};
        CHECK(thunk_table.GetThunkInfo(index, &info));
        CHECK(info.by_ordinal == false);
        CHECK(std::string(info.library_name) == "kernel32.dll");
        CHECK(std::string(info.function_name) == expected_names[index]);
        CHECK(info.calling_convention ==
              aml_asi::GuestApiCallingConvention::Stdcall);
        CHECK(info.argument_bytes == expected_argument_bytes[index]);
    }

    CHECK(MapReturnAddress(&memory, kReturnAddress));
    CHECK(memory.MapRegion(kStackBase,
                           stack_bytes,
                           sizeof(stack_bytes),
                           aml_asi::kGuestMemoryRead |
                               aml_asi::kGuestMemoryWrite) ==
          aml_asi::GuestMemoryError::None);
    CHECK(memory.MapRegion(kAnsiAddress,
                           ansi_bytes,
                           sizeof(ansi_bytes),
                           aml_asi::kGuestMemoryRead) ==
          aml_asi::GuestMemoryError::None);
    CHECK(memory.MapRegion(kUtf16Address,
                           utf16_bytes,
                           sizeof(utf16_bytes),
                           aml_asi::kGuestMemoryRead) ==
          aml_asi::GuestMemoryError::None);

    aml_asi::X86CpuState cpu{};
    cpu.esp = kStackBase;

    const auto invoke = [&](std::size_t thunk_index,
                            std::uint32_t argument,
                            bool has_argument,
                            std::uint32_t initial_eax,
                            std::uint32_t expected_eax,
                            std::uint32_t* out_actual_eax = nullptr) {
        aml_asi::GuestApiThunkInfo info{};
        if (!thunk_table.GetThunkInfo(thunk_index, &info)) {
            return false;
        }

        if (has_argument) {
            std::uint8_t argument_bytes[sizeof(std::uint32_t)]{};
            StoreU32(argument, argument_bytes);
            if (memory.WriteBytes(kStackBase + sizeof(std::uint32_t),
                                  argument_bytes,
                                  sizeof(argument_bytes)) !=
                aml_asi::GuestMemoryError::None) {
                return false;
            }
        }

        cpu.eax = initial_eax;
        cpu.eip = info.guest_address + 2U;
        const aml_asi::GuestApiDispatchResult dispatch =
            dispatcher.DispatchSoftwareInterrupt(
                aml_asi::kGuestApiTrapVector,
                cpu.eip,
                &cpu,
                &memory,
                &thunk_table);
        if (out_actual_eax != nullptr) {
            *out_actual_eax = cpu.eax;
        }
        return dispatch.status == aml_asi::GuestApiDispatchStatus::Dispatched &&
               cpu.eax == expected_eax && cpu.esp == kStackBase &&
               cpu.eip == info.guest_address + 2U;
    };

    CHECK(invoke(0U, 0U, false, 0xffffffffU, 0x12345678U));
    CHECK(invoke(1U, 0x00001234U, true, 0xffffffffU, 0U));
    CHECK(thread_context.GetLastError() == 0x00001234U);
    CHECK(invoke(0U, 0U, false, 0xffffffffU, 0x00001234U));
    CHECK(invoke(2U, kAnsiAddress, true, 0xffffffffU, 2U));
    CHECK(invoke(3U, kUtf16Address, true, 0xffffffffU, 3U));
    CHECK(invoke(4U, 0U, false, 0xffffffffU, process_context.GetProcessId()));
    CHECK(invoke(5U, 0U, false, 0xffffffffU, thread_context.GetThreadId()));
    CHECK(invoke(6U, 0U, false, 0U,
                 aml_asi::kWin32CurrentProcessPseudoHandle));
    CHECK(invoke(7U, 0U, false, 0U,
                 aml_asi::kWin32CurrentThreadPseudoHandle));

    const std::uint32_t tick_before = process_context.GetTickCount();
    std::uint32_t api_tick = 0U;
    CHECK(invoke(8U, 0U, false, 0xffffffffU, 0U, &api_tick));
    const std::uint32_t tick_after = process_context.GetTickCount();
    CHECK(api_tick >= tick_before && api_tick <= tick_after);

    CHECK(invoke(9U, 0U, false, 0xffffffffU, 1U));
    process_context.SetDebuggerPresent(false);
    CHECK(invoke(9U, 0U, false, 0xffffffffU, 0U));

    // An invalid guest string pointer fails dispatch without changing EAX.
    aml_asi::GuestApiThunkInfo ansi_info{};
    CHECK(thunk_table.GetThunkInfo(2U, &ansi_info));
    std::uint8_t invalid_pointer_bytes[sizeof(std::uint32_t)]{};
    StoreU32(kInvalidAddress, invalid_pointer_bytes);
    CHECK(memory.WriteBytes(kStackBase + sizeof(std::uint32_t),
                            invalid_pointer_bytes,
                            sizeof(invalid_pointer_bytes)) ==
          aml_asi::GuestMemoryError::None);
    cpu.eax = 0xaabbccddU;
    cpu.eip = ansi_info.guest_address + 2U;
    const auto invalid_dispatch = dispatcher.DispatchSoftwareInterrupt(
        aml_asi::kGuestApiTrapVector,
        cpu.eip,
        &cpu,
        &memory,
        &thunk_table);
    CHECK(invalid_dispatch.status ==
          aml_asi::GuestApiDispatchStatus::HandlerFailed);
    CHECK(cpu.eax == 0xaabbccddU);

    // Last-error storage is independent between guest-thread contexts.
    aml_asi::Win32ThreadContext other_thread(0xabcdef01U, 0x99887766U);
    CHECK(other_thread.GetLastError() == 0xabcdef01U);
    CHECK(other_thread.GetThreadId() != thread_context.GetThreadId());
    CHECK(thread_context.GetLastError() == 0x00001234U);

    CHECK(memory.UnmapRegion(kUtf16Address) ==
          aml_asi::GuestMemoryError::None);
    CHECK(memory.UnmapRegion(kAnsiAddress) ==
          aml_asi::GuestMemoryError::None);
    CHECK(memory.UnmapRegion(kStackBase) ==
          aml_asi::GuestMemoryError::None);
    CHECK(memory.UnmapRegion(kReturnAddress) ==
          aml_asi::GuestMemoryError::None);
    CHECK(thunk_table.Unmap(&memory) ==
          aml_asi::GuestApiThunkError::None);
    return true;
}

bool TestRegistrationRejectsInvalidOrNonEmptyInputs() {
    aml_asi::GuestApiThunkTable thunk_table;
    aml_asi::GuestApiDispatcher dispatcher;
    aml_asi::Win32ThreadContext thread_context;
    aml_asi::Win32ProcessContext process_context;
    aml_asi::X86GuestMemory memory;
    aml_asi::Win32VirtualMemoryContext virtual_memory_context(
        &memory, &thread_context);
    aml_asi::Win32ModuleContext module_context(&thunk_table, &thread_context);

    CHECK(aml_asi::RegisterWin32Kernel32BaseApis(
              nullptr, &dispatcher, &thread_context, &process_context,
              &virtual_memory_context, &module_context).status ==
          aml_asi::Win32ApiRegistrationStatus::InvalidArgument);
    CHECK(aml_asi::RegisterWin32Kernel32BaseApis(
              &thunk_table, nullptr, &thread_context, &process_context,
              &virtual_memory_context, &module_context).status ==
          aml_asi::Win32ApiRegistrationStatus::InvalidArgument);
    CHECK(aml_asi::RegisterWin32Kernel32BaseApis(
              &thunk_table, &dispatcher, nullptr, &process_context,
              &virtual_memory_context, &module_context).status ==
          aml_asi::Win32ApiRegistrationStatus::InvalidArgument);
    CHECK(aml_asi::RegisterWin32Kernel32BaseApis(
              &thunk_table, &dispatcher, &thread_context, nullptr,
              &virtual_memory_context, &module_context).status ==
          aml_asi::Win32ApiRegistrationStatus::InvalidArgument);
    CHECK(aml_asi::RegisterWin32Kernel32BaseApis(
              &thunk_table, &dispatcher, &thread_context, &process_context,
              &virtual_memory_context, nullptr).status ==
          aml_asi::Win32ApiRegistrationStatus::InvalidArgument);

    aml_asi::Win32ThreadContext other_thread_context;
    aml_asi::Win32ModuleContext mismatched_module_context(
        &thunk_table, &other_thread_context);
    CHECK(aml_asi::RegisterWin32Kernel32BaseApis(
              &thunk_table, &dispatcher, &thread_context, &process_context,
              &virtual_memory_context, &mismatched_module_context).status ==
          aml_asi::Win32ApiRegistrationStatus::InvalidArgument);

    CHECK(thunk_table.AddByName(
              "kernel32.dll", "Existing",
              aml_asi::GuestApiCallingConvention::Stdcall, 0U) ==
          aml_asi::GuestApiThunkError::None);
    const auto result = aml_asi::RegisterWin32Kernel32BaseApis(
        &thunk_table, &dispatcher, &thread_context, &process_context,
        &virtual_memory_context, &module_context);
    CHECK(result.status ==
          aml_asi::Win32ApiRegistrationStatus::TablesNotEmpty);
    CHECK(thunk_table.GetThunkCount() == 1U);
    CHECK(dispatcher.GetHandlerCount() == 0U);

    CHECK(std::string(aml_asi::Win32ApiRegistrationStatusName(
              aml_asi::Win32ApiRegistrationStatus::Success)) == "success");
    return true;
}


bool TestWin32VirtualMemoryOutputsResetOnFailure() {
    aml_asi::X86GuestMemory memory;
    aml_asi::Win32ThreadContext thread_context;
    aml_asi::Win32VirtualMemoryContext virtual_memory(
        &memory, &thread_context, 0x50000000U, 0x50020000U);
    aml_asi::Win32VirtualMemoryContext unavailable_memory(
        nullptr, &thread_context);

    // A query without a managed allocation clears every output field.
    aml_asi::Win32MemoryBasicInformation information{
        1U, 2U, 3U, 4U, 5U, 6U, 7U};
    CHECK(!virtual_memory.Query(0x50000000U, &information));
    CHECK(information.base_address == 0U);
    CHECK(information.allocation_base == 0U);
    CHECK(information.allocation_protect == 0U);
    CHECK(information.region_size == 0U);
    CHECK(information.state == 0U);
    CHECK(information.protect == 0U);
    CHECK(information.type == 0U);

    // An unavailable backing memory object also clears valid output pointers.
    information = aml_asi::Win32MemoryBasicInformation{
        11U, 12U, 13U, 14U, 15U, 16U, 17U};
    CHECK(!unavailable_memory.Query(0x50000000U, &information));
    CHECK(information.base_address == 0U);
    CHECK(information.allocation_base == 0U);
    CHECK(information.allocation_protect == 0U);
    CHECK(information.region_size == 0U);
    CHECK(information.state == 0U);
    CHECK(information.protect == 0U);
    CHECK(information.type == 0U);

    std::uint32_t old_protection = 0xaaaaaaaaU;
    CHECK(!unavailable_memory.Protect(
        0x50000000U, 0x1000U, aml_asi::kWin32PageReadWrite,
        &old_protection));
    CHECK(old_protection == 0U);

    const std::uint32_t allocation = virtual_memory.Allocate(
        0U, 0x1000U,
        aml_asi::kWin32MemReserve | aml_asi::kWin32MemCommit,
        aml_asi::kWin32PageReadWrite);
    CHECK(allocation == 0x50000000U);

    information = aml_asi::Win32MemoryBasicInformation{
        21U, 22U, 23U, 24U, 25U, 26U, 27U};
    CHECK(virtual_memory.Query(allocation, &information));
    CHECK(information.base_address == allocation);
    CHECK(information.allocation_base == allocation);
    CHECK(information.allocation_protect == aml_asi::kWin32PageReadWrite);
    CHECK(information.region_size == 0x1000U);
    CHECK(information.state == aml_asi::kWin32MemCommit);
    CHECK(information.protect == aml_asi::kWin32PageReadWrite);
    CHECK(information.type == aml_asi::kWin32MemPrivate);

    // Invalid protection and out-of-allocation ranges leave no stale result.
    old_protection = 0xbbbbbbbbU;
    CHECK(!virtual_memory.Protect(
        allocation, 0x1000U, 0xffffffffU, &old_protection));
    CHECK(old_protection == 0U);

    old_protection = 0xccccccccU;
    CHECK(virtual_memory.Protect(
        allocation, 0x1000U, aml_asi::kWin32PageReadOnly,
        &old_protection));
    CHECK(old_protection == aml_asi::kWin32PageReadWrite);

    old_protection = 0xddddddddU;
    CHECK(!virtual_memory.Protect(
        allocation + 0x10000U, 0x1000U,
        aml_asi::kWin32PageReadWrite, &old_protection));
    CHECK(old_protection == 0U);

    CHECK(virtual_memory.Release(
        allocation, 0U, aml_asi::kWin32MemRelease));
    information = aml_asi::Win32MemoryBasicInformation{
        31U, 32U, 33U, 34U, 35U, 36U, 37U};
    CHECK(!virtual_memory.Query(allocation, &information));
    CHECK(information.base_address == 0U);
    CHECK(information.allocation_base == 0U);
    CHECK(information.allocation_protect == 0U);
    CHECK(information.region_size == 0U);
    CHECK(information.state == 0U);
    CHECK(information.protect == 0U);
    CHECK(information.type == 0U);

    CHECK(virtual_memory.GetAllocationCount() == 0U);
    CHECK(memory.GetRegionCount() == 0U);
    return true;
}

bool TestVirtualAllocAndVirtualFreeUseOnlyBoundedGuestMemory() {
    aml_asi::GuestApiThunkTable thunk_table;
    aml_asi::GuestApiDispatcher dispatcher;
    aml_asi::Win32ThreadContext thread_context;
    aml_asi::Win32ProcessContext process_context;
    aml_asi::X86GuestMemory memory;
    aml_asi::Win32VirtualMemoryContext virtual_memory_context(
        &memory, &thread_context);
    aml_asi::Win32ModuleContext module_context(&thunk_table, &thread_context);

    CHECK(aml_asi::RegisterWin32Kernel32BaseApis(
              &thunk_table, &dispatcher, &thread_context, &process_context,
              &virtual_memory_context, &module_context).status ==
          aml_asi::Win32ApiRegistrationStatus::Success);

    constexpr std::uint32_t kThunkBase = 0x71000000U;
    constexpr std::uint32_t kReturnAddress = 0x00402000U;
    constexpr std::uint32_t kStackBase = 0x72000000U;
    const std::uint8_t return_code[] = {0xc3U};
    CHECK(thunk_table.Build(&memory, kThunkBase) ==
          aml_asi::GuestApiThunkError::None);
    CHECK(memory.MapRegion(kReturnAddress, return_code, sizeof(return_code),
              aml_asi::kGuestMemoryRead | aml_asi::kGuestMemoryExecute) ==
          aml_asi::GuestMemoryError::None);

    // Occupy the first 64 KiB slot to verify the guest allocator skips collisions.
    const std::uint8_t occupied = 0xaaU;
    CHECK(memory.MapRegion(0x50000000U, &occupied, sizeof(occupied),
              aml_asi::kGuestMemoryRead) == aml_asi::GuestMemoryError::None);

    std::array<std::uint8_t, 96U> stack_bytes{};
    StoreU32(kReturnAddress, stack_bytes.data());
    CHECK(memory.MapRegion(kStackBase, stack_bytes.data(), stack_bytes.size(),
              aml_asi::kGuestMemoryRead | aml_asi::kGuestMemoryWrite) ==
          aml_asi::GuestMemoryError::None);

    aml_asi::X86CpuState cpu{};
    cpu.esp = kStackBase;

    const auto invoke = [&](std::size_t thunk_index,
                            const std::uint32_t* arguments,
                            std::size_t argument_count,
                            std::uint32_t expected_result,
                            std::uint32_t* actual_result = nullptr) {
        aml_asi::GuestApiThunkInfo info{};
        if (!thunk_table.GetThunkInfo(thunk_index, &info) ||
            info.argument_bytes != argument_count * sizeof(std::uint32_t)) {
            return false;
        }

        for (std::size_t index = 0U; index < argument_count; ++index) {
            std::uint8_t encoded[sizeof(std::uint32_t)]{};
            StoreU32(arguments[index], encoded);
            const std::uint32_t argument_address =
                kStackBase + static_cast<std::uint32_t>(
                    sizeof(std::uint32_t) + index * sizeof(std::uint32_t));
            if (memory.WriteBytes(argument_address, encoded, sizeof(encoded)) !=
                aml_asi::GuestMemoryError::None) {
                return false;
            }
        }

        cpu.eax = 0xffffffffU;
        cpu.eip = info.guest_address + 2U;
        const auto dispatch = dispatcher.DispatchSoftwareInterrupt(
            aml_asi::kGuestApiTrapVector, cpu.eip, &cpu, &memory, &thunk_table);
        if (actual_result != nullptr) {
            *actual_result = cpu.eax;
        }

        // 0xffffffff is a test-only sentinel meaning the result is checked separately.
        return dispatch.status == aml_asi::GuestApiDispatchStatus::Dispatched &&
               (expected_result == 0xffffffffU || cpu.eax == expected_result) &&
               cpu.esp == kStackBase;
    };

    const std::uint32_t allocate_args[] = {
        0U, 5000U, aml_asi::kWin32MemReserve | aml_asi::kWin32MemCommit, aml_asi::kWin32PageReadWrite
    };
    std::uint32_t allocation_base = 0U;
    CHECK(invoke(10U, allocate_args, 4U, 0xffffffffU, &allocation_base));
    CHECK(allocation_base == 0x50010000U);
    CHECK(virtual_memory_context.GetAllocationCount() == 1U);
    CHECK(memory.IsMapped(allocation_base, 8192U,
              aml_asi::kGuestMemoryRead | aml_asi::kGuestMemoryWrite));
    CHECK(!memory.IsMapped(allocation_base, 8192U, aml_asi::kGuestMemoryExecute));

    constexpr std::uint32_t kQueryInformationAddress = kStackBase + 48U;
    const std::uint32_t initial_query_args[] = {
        allocation_base + 32U,
        kQueryInformationAddress,
        static_cast<std::uint32_t>(
            sizeof(aml_asi::Win32MemoryBasicInformation))
    };
    CHECK(invoke(13U, initial_query_args, 3U,
                 sizeof(aml_asi::Win32MemoryBasicInformation)));
    std::array<std::uint8_t,
               sizeof(aml_asi::Win32MemoryBasicInformation)> query_bytes{};
    CHECK(memory.ReadBytes(kQueryInformationAddress,
                           query_bytes.data(),
                           query_bytes.size()) ==
          aml_asi::GuestMemoryError::None);
    CHECK(LoadU32(query_bytes.data() + 0U) == allocation_base);
    CHECK(LoadU32(query_bytes.data() + 4U) == allocation_base);
    CHECK(LoadU32(query_bytes.data() + 8U) ==
          aml_asi::kWin32PageReadWrite);
    CHECK(LoadU32(query_bytes.data() + 12U) == 8192U);
    CHECK(LoadU32(query_bytes.data() + 16U) == aml_asi::kWin32MemCommit);
    CHECK(LoadU32(query_bytes.data() + 20U) ==
          aml_asi::kWin32PageReadWrite);
    CHECK(LoadU32(query_bytes.data() + 24U) == aml_asi::kWin32MemPrivate);

    std::uint8_t zero_bytes[8]{};
    CHECK(memory.ReadBytes(allocation_base, zero_bytes, sizeof(zero_bytes)) ==
          aml_asi::GuestMemoryError::None);
    for (std::uint8_t byte : zero_bytes) {
        CHECK(byte == 0U);
    }

    const std::uint8_t payload[] = {1U, 2U, 3U, 4U};
    CHECK(memory.WriteBytes(allocation_base, payload, sizeof(payload)) ==
          aml_asi::GuestMemoryError::None);
    std::uint8_t copied[sizeof(payload)]{};
    CHECK(memory.ReadBytes(allocation_base, copied, sizeof(copied)) ==
          aml_asi::GuestMemoryError::None);
    CHECK(std::memcmp(payload, copied, sizeof(payload)) == 0);

    const std::uint32_t invalid_free_args[] = {
        allocation_base, 4096U, aml_asi::kWin32MemRelease
    };
    CHECK(invoke(11U, invalid_free_args, 3U, 0U));
    CHECK(thread_context.GetLastError() == aml_asi::kWin32ErrorInvalidParameter);
    CHECK(virtual_memory_context.GetAllocationCount() == 1U);

    constexpr std::uint32_t kOldProtectionAddress = kStackBase + 32U;
    const std::uint32_t protect_first_page_args[] = {
        allocation_base + 32U, 16U, aml_asi::kWin32PageReadOnly,
        kOldProtectionAddress
    };
    CHECK(invoke(12U, protect_first_page_args, 4U, 1U));
    std::uint8_t old_protection_bytes[sizeof(std::uint32_t)]{};
    CHECK(memory.ReadBytes(kOldProtectionAddress,
                           old_protection_bytes,
                           sizeof(old_protection_bytes)) ==
          aml_asi::GuestMemoryError::None);
    std::uint32_t old_protection =
        static_cast<std::uint32_t>(old_protection_bytes[0]) |
        (static_cast<std::uint32_t>(old_protection_bytes[1]) << 8U) |
        (static_cast<std::uint32_t>(old_protection_bytes[2]) << 16U) |
        (static_cast<std::uint32_t>(old_protection_bytes[3]) << 24U);
    CHECK(old_protection == aml_asi::kWin32PageReadWrite);
    CHECK(memory.IsMapped(allocation_base, 4096U, aml_asi::kGuestMemoryRead));
    CHECK(!memory.IsMapped(allocation_base, 4096U, aml_asi::kGuestMemoryWrite));
    CHECK(memory.IsMapped(allocation_base + 4096U, 4096U,
              aml_asi::kGuestMemoryRead | aml_asi::kGuestMemoryWrite));

    const std::uint32_t query_read_only_page_args[] = {
        allocation_base + 128U, kQueryInformationAddress,
        static_cast<std::uint32_t>(
            sizeof(aml_asi::Win32MemoryBasicInformation))
    };
    CHECK(invoke(13U, query_read_only_page_args, 3U,
                 sizeof(aml_asi::Win32MemoryBasicInformation)));
    CHECK(memory.ReadBytes(kQueryInformationAddress,
                           query_bytes.data(),
                           query_bytes.size()) ==
          aml_asi::GuestMemoryError::None);
    CHECK(LoadU32(query_bytes.data() + 0U) == allocation_base);
    CHECK(LoadU32(query_bytes.data() + 8U) ==
          aml_asi::kWin32PageReadWrite);
    CHECK(LoadU32(query_bytes.data() + 12U) == 4096U);
    CHECK(LoadU32(query_bytes.data() + 20U) ==
          aml_asi::kWin32PageReadOnly);

    const std::uint32_t query_second_page_args[] = {
        allocation_base + 4100U, kQueryInformationAddress,
        static_cast<std::uint32_t>(
            sizeof(aml_asi::Win32MemoryBasicInformation))
    };
    CHECK(invoke(13U, query_second_page_args, 3U,
                 sizeof(aml_asi::Win32MemoryBasicInformation)));
    CHECK(memory.ReadBytes(kQueryInformationAddress,
                           query_bytes.data(),
                           query_bytes.size()) ==
          aml_asi::GuestMemoryError::None);
    CHECK(LoadU32(query_bytes.data() + 0U) == allocation_base + 4096U);
    CHECK(LoadU32(query_bytes.data() + 12U) == 4096U);
    CHECK(LoadU32(query_bytes.data() + 20U) ==
          aml_asi::kWin32PageReadWrite);

    // A byte range crossing a page boundary changes both pages and reports
    // the protection of the first affected page.
    const std::uint32_t protect_cross_page_args[] = {
        allocation_base + 4090U, 20U, aml_asi::kWin32PageNoAccess,
        kOldProtectionAddress
    };
    CHECK(invoke(12U, protect_cross_page_args, 4U, 1U));
    CHECK(memory.ReadBytes(kOldProtectionAddress,
                           old_protection_bytes,
                           sizeof(old_protection_bytes)) ==
          aml_asi::GuestMemoryError::None);
    old_protection =
        static_cast<std::uint32_t>(old_protection_bytes[0]) |
        (static_cast<std::uint32_t>(old_protection_bytes[1]) << 8U) |
        (static_cast<std::uint32_t>(old_protection_bytes[2]) << 16U) |
        (static_cast<std::uint32_t>(old_protection_bytes[3]) << 24U);
    CHECK(old_protection == aml_asi::kWin32PageReadOnly);
    CHECK(!memory.IsMapped(allocation_base, 8192U, aml_asi::kGuestMemoryRead));
    CHECK(memory.IsAddressMapped(allocation_base, 8192U));

    const std::uint32_t query_no_access_args[] = {
        allocation_base + 8190U, kQueryInformationAddress,
        static_cast<std::uint32_t>(
            sizeof(aml_asi::Win32MemoryBasicInformation))
    };
    CHECK(invoke(13U, query_no_access_args, 3U,
                 sizeof(aml_asi::Win32MemoryBasicInformation)));
    CHECK(memory.ReadBytes(kQueryInformationAddress,
                           query_bytes.data(),
                           query_bytes.size()) ==
          aml_asi::GuestMemoryError::None);
    CHECK(LoadU32(query_bytes.data() + 0U) == allocation_base);
    CHECK(LoadU32(query_bytes.data() + 8U) ==
          aml_asi::kWin32PageReadWrite);
    CHECK(LoadU32(query_bytes.data() + 12U) == 8192U);
    CHECK(LoadU32(query_bytes.data() + 20U) ==
          aml_asi::kWin32PageNoAccess);

    const std::uint32_t restore_pages_args[] = {
        allocation_base, 8192U, aml_asi::kWin32PageReadWrite,
        kOldProtectionAddress
    };
    CHECK(invoke(12U, restore_pages_args, 4U, 1U));
    CHECK(memory.ReadBytes(kOldProtectionAddress,
                           old_protection_bytes,
                           sizeof(old_protection_bytes)) ==
          aml_asi::GuestMemoryError::None);
    old_protection =
        static_cast<std::uint32_t>(old_protection_bytes[0]) |
        (static_cast<std::uint32_t>(old_protection_bytes[1]) << 8U) |
        (static_cast<std::uint32_t>(old_protection_bytes[2]) << 16U) |
        (static_cast<std::uint32_t>(old_protection_bytes[3]) << 24U);
    CHECK(old_protection == aml_asi::kWin32PageNoAccess);
    CHECK(memory.IsMapped(allocation_base, 8192U,
              aml_asi::kGuestMemoryRead | aml_asi::kGuestMemoryWrite));
    std::uint8_t payload_after_protection[sizeof(payload)]{};
    CHECK(memory.ReadBytes(allocation_base,
                           payload_after_protection,
                           sizeof(payload_after_protection)) ==
          aml_asi::GuestMemoryError::None);
    CHECK(std::memcmp(payload, payload_after_protection, sizeof(payload)) == 0);

    // An old-protection pointer inside the changed pages is rejected before mutation.
    const std::uint32_t overlapping_output_args[] = {
        allocation_base, 4096U, aml_asi::kWin32PageReadOnly,
        allocation_base + 16U
    };
    CHECK(invoke(12U, overlapping_output_args, 4U, 0U));
    CHECK(thread_context.GetLastError() == aml_asi::kWin32ErrorInvalidParameter);
    CHECK(memory.IsMapped(allocation_base, 4096U, aml_asi::kGuestMemoryWrite));

    const std::uint32_t outside_allocation_args[] = {
        allocation_base + 8192U, 1U, aml_asi::kWin32PageReadOnly,
        kOldProtectionAddress
    };
    CHECK(invoke(12U, outside_allocation_args, 4U, 0U));
    CHECK(thread_context.GetLastError() == aml_asi::kWin32ErrorInvalidAddress);

    const std::uint32_t invalid_protection_args[] = {
        allocation_base, 4096U, 0x80U, kOldProtectionAddress
    };
    CHECK(invoke(12U, invalid_protection_args, 4U, 0U));
    CHECK(thread_context.GetLastError() == aml_asi::kWin32ErrorInvalidParameter);

    const std::uint32_t invalid_output_args[] = {
        allocation_base, 4096U, aml_asi::kWin32PageReadOnly, 0x7ffff000U
    };
    CHECK(invoke(12U, invalid_output_args, 4U, 0U));
    CHECK(thread_context.GetLastError() == aml_asi::kWin32ErrorInvalidParameter);
    CHECK(memory.IsMapped(allocation_base, 8192U,
              aml_asi::kGuestMemoryRead | aml_asi::kGuestMemoryWrite));

    const std::uint32_t short_query_args[] = {
        allocation_base, kQueryInformationAddress,
        static_cast<std::uint32_t>(
            sizeof(aml_asi::Win32MemoryBasicInformation) - 1U)
    };
    CHECK(invoke(13U, short_query_args, 3U, 0U));
    CHECK(thread_context.GetLastError() ==
          aml_asi::kWin32ErrorInvalidParameter);

    const std::uint32_t outside_query_args[] = {
        allocation_base + 8192U, kQueryInformationAddress,
        static_cast<std::uint32_t>(
            sizeof(aml_asi::Win32MemoryBasicInformation))
    };
    CHECK(invoke(13U, outside_query_args, 3U, 0U));
    CHECK(thread_context.GetLastError() ==
          aml_asi::kWin32ErrorInvalidAddress);

    const std::uint32_t invalid_query_buffer_args[] = {
        allocation_base, 0x7ffff000U,
        static_cast<std::uint32_t>(
            sizeof(aml_asi::Win32MemoryBasicInformation))
    };
    CHECK(invoke(13U, invalid_query_buffer_args, 3U, 0U));
    CHECK(thread_context.GetLastError() ==
          aml_asi::kWin32ErrorInvalidAddress);

    const std::uint32_t free_args[] = {allocation_base, 0U, aml_asi::kWin32MemRelease};
    CHECK(invoke(11U, free_args, 3U, 1U));
    CHECK(virtual_memory_context.GetAllocationCount() == 0U);
    CHECK(!memory.IsAddressMapped(allocation_base, 1U));
    CHECK(!memory.IsAddressMapped(allocation_base + 4096U, 1U));

    const std::uint32_t executable_args[] = {
        0U, 4096U, aml_asi::kWin32MemReserve | aml_asi::kWin32MemCommit, aml_asi::kWin32PageExecuteRead
    };
    std::uint32_t executable_base = 0U;
    CHECK(invoke(10U, executable_args, 4U, 0xffffffffU, &executable_base));
    CHECK(executable_base != 0U && (executable_base % 65536U) == 0U);
    CHECK(memory.IsMapped(executable_base, 4096U,
              aml_asi::kGuestMemoryRead | aml_asi::kGuestMemoryExecute));
    CHECK(!memory.IsMapped(executable_base, 4096U, aml_asi::kGuestMemoryWrite));
    const std::uint32_t executable_free[] = {
        executable_base, 0U, aml_asi::kWin32MemRelease
    };
    CHECK(invoke(11U, executable_free, 3U, 1U));

    const std::uint32_t bad_size_args[] = {
        0U, 0U, aml_asi::kWin32MemReserve | aml_asi::kWin32MemCommit, aml_asi::kWin32PageReadWrite
    };
    std::uint32_t failed_result = 0xffffffffU;
    CHECK(invoke(10U, bad_size_args, 4U, 0U, &failed_result));
    CHECK(thread_context.GetLastError() == aml_asi::kWin32ErrorInvalidParameter);
    CHECK(failed_result == 0U);

    const std::uint32_t reserve_only_args[] = {
        0U, 4096U, aml_asi::kWin32MemReserve, aml_asi::kWin32PageReadWrite
    };
    CHECK(invoke(10U, reserve_only_args, 4U, 0U, &failed_result));
    CHECK(thread_context.GetLastError() == aml_asi::kWin32ErrorInvalidParameter);
    CHECK(failed_result == 0U);

    CHECK(memory.UnmapRegion(kStackBase) == aml_asi::GuestMemoryError::None);
    CHECK(memory.UnmapRegion(kReturnAddress) == aml_asi::GuestMemoryError::None);
    CHECK(memory.UnmapRegion(0x50000000U) == aml_asi::GuestMemoryError::None);
    CHECK(thunk_table.Unmap(&memory) == aml_asi::GuestApiThunkError::None);
    return true;
}

bool TestPebTracksModuleContextLifetime() {
    aml_asi::X86GuestMemory memory;
    constexpr std::uint32_t kPebAddress = 0x4b000000U;
    aml_asi::Win32ThreadContext thread_context;
    aml_asi::GuestApiThunkTable thunk_table;
    aml_asi::Win32ModuleContext modules(&thunk_table, &thread_context);
    aml_asi::Win32PebContext peb(&memory, kPebAddress);
    CHECK(peb.Initialize() == aml_asi::Win32PebStatus::Success);
    CHECK(modules.BindProcessPeb(&peb));
    CHECK(modules.BindProcessPeb(&peb));
    CHECK(peb.Destroy() == aml_asi::Win32PebStatus::ModuleContextStillBound);
    CHECK(modules.UnbindProcessPeb());
    CHECK(peb.Destroy() == aml_asi::Win32PebStatus::Success);

    // Destroying the registry first must also release its PEB lease.
    aml_asi::Win32PebContext second_peb(&memory, 0x4b010000U);
    CHECK(second_peb.Initialize() == aml_asi::Win32PebStatus::Success);
    {
        aml_asi::Win32ModuleContext scoped_modules(&thunk_table, &thread_context);
        CHECK(scoped_modules.BindProcessPeb(&second_peb));
        CHECK(second_peb.Destroy() == aml_asi::Win32PebStatus::ModuleContextStillBound);
    }
    CHECK(second_peb.Destroy() == aml_asi::Win32PebStatus::Success);
    CHECK(memory.GetRegionCount() == 0U);
    return true;
}

bool TestPebDestructorInvalidatesModuleContext() {
    aml_asi::X86GuestMemory memory;
    constexpr std::uint32_t kPebAddress = 0x4b100000U;
    aml_asi::Win32ThreadContext thread_context;
    aml_asi::GuestApiThunkTable thunk_table;
    aml_asi::Win32ModuleContext modules(&thunk_table, &thread_context);
    {
        aml_asi::Win32PebContext peb(&memory, kPebAddress);
        CHECK(peb.Initialize() == aml_asi::Win32PebStatus::Success);
        CHECK(modules.BindProcessPeb(&peb));
    }
    aml_asi::Win32PebContext replacement(&memory, 0x4b200000U);
    CHECK(replacement.Initialize() == aml_asi::Win32PebStatus::Success);
    CHECK(!modules.BindProcessPeb(&replacement));
    CHECK(!modules.UnbindProcessPeb());
    CHECK(replacement.Destroy() == aml_asi::Win32PebStatus::Success);
    CHECK(memory.GetRegionCount() == 0U);
    return true;
}

bool TestModuleLookupsFailAfterPebInvalidation() {
    aml_asi::X86GuestMemory memory;
    auto peb = std::make_unique<aml_asi::Win32PebContext>(
        &memory, 0x4b300000U);
    CHECK(peb->Initialize() == aml_asi::Win32PebStatus::Success);

    aml_asi::Win32ThreadContext thread_context;
    aml_asi::Win32ModuleContext modules(nullptr, &thread_context);
    CHECK(modules.BindProcessPeb(peb.get()));

    aml_asi::PeMappedImage image = MakeMappableDependencyDll(0x12000000U);
    image.info.export_directory = {0x2000U, 0x100U};
    aml_asi::PeExportSymbol paint{};
    paint.names.push_back("Paint");
    paint.ordinal = 1U;
    paint.function_rva = 0x1100U;
    image.exports.push_back(paint);

    CHECK(memory.MapRegion(
              image.guest_base, image.bytes.data(), image.bytes.size(),
              aml_asi::kGuestMemoryRead | aml_asi::kGuestMemoryWrite |
                  aml_asi::kGuestMemoryExecute) ==
          aml_asi::GuestMemoryError::None);
    CHECK(modules.RegisterMappedModule("sample.dll", image, &memory) ==
          aml_asi::Win32ModuleRegistrationStatus::Success);
    CHECK(modules.GetModuleHandleA("SAMPLE.DLL") == image.guest_base);

    std::uint32_t export_address = 0U;
    CHECK(modules.ResolveProcedureAddress(
              image.guest_base, false, 0U, "Paint", &export_address));
    CHECK(export_address == image.guest_base + paint.function_rva);

    peb.reset();  // Invalidate the registry before attempting stale lookups.

    CHECK(modules.GetModuleHandleA("sample.dll") == 0U);
    CHECK(thread_context.GetLastError() == aml_asi::kWin32ErrorInvalidAddress);
    CHECK(modules.GetModuleHandleA("kernel32.dll") == 0U);
    CHECK(thread_context.GetLastError() == aml_asi::kWin32ErrorInvalidAddress);

    export_address = 0xffffffffU;
    CHECK(!modules.ResolveProcedureAddress(
        image.guest_base, false, 0U, "Paint", &export_address));
    CHECK(export_address == 0U);
    CHECK(thread_context.GetLastError() == aml_asi::kWin32ErrorInvalidAddress);

    // State changes must report the same invalid-address error after PEB loss.
    modules.SetLastError(0x12345678U);
    CHECK(!modules.SetMappedModuleInitialized(image.guest_base, true));
    CHECK(thread_context.GetLastError() == aml_asi::kWin32ErrorInvalidAddress);

    // Dependency preflight reports PEB invalidation distinctly from bad arguments.
    std::vector<std::size_t> dependency_order{77U};
    CHECK(modules.BuildDependencyLoadOrder(image, nullptr, 0U,
                                            &dependency_order) ==
          aml_asi::Win32DependencyPlanStatus::ProcessPebBindingLost);
    CHECK(dependency_order.size() == 1U && dependency_order[0] == 77U);
    CHECK(std::string(aml_asi::Win32DependencyPlanStatusName(
              aml_asi::Win32DependencyPlanStatus::ProcessPebBindingLost)) ==
          "process PEB binding was invalidated");

    // Dependency loading preserves the planner's PEB-loss status and does not map candidates.
    modules.SetLastError(0x23456789U);
    const auto dependency_load = modules.MapAndRegisterDependencies(
        image, nullptr, 0U, &memory);
    CHECK(dependency_load.status ==
          aml_asi::Win32DependencyLoadStatus::ProcessPebBindingLost);
    CHECK(dependency_load.plan_status ==
          aml_asi::Win32DependencyPlanStatus::ProcessPebBindingLost);
    CHECK(dependency_load.loaded_module_count == 0U);
    CHECK(thread_context.GetLastError() == aml_asi::kWin32ErrorInvalidAddress);
    CHECK(std::string(aml_asi::Win32DependencyLoadStatusName(
              aml_asi::Win32DependencyLoadStatus::ProcessPebBindingLost)) ==
          "process PEB binding was invalidated");
    CHECK(memory.GetRegionCount() == 1U);

    // Module registration reports PEB invalidation distinctly and sets last error.
    modules.SetLastError(0x12345678U);
    CHECK(modules.RegisterMappedModule("replacement.dll", image, &memory) ==
          aml_asi::Win32ModuleRegistrationStatus::ProcessPebBindingLost);
    CHECK(thread_context.GetLastError() == aml_asi::kWin32ErrorInvalidAddress);
    CHECK(std::string(aml_asi::Win32ModuleRegistrationStatusName(
              aml_asi::Win32ModuleRegistrationStatus::ProcessPebBindingLost)) ==
          "process PEB binding was invalidated");

    // Image-set import binding reports PEB invalidation separately from resolution errors.
    aml_asi::PeMappedImage* image_set[] = {&image};
    modules.SetLastError(0x87654321U);
    const auto binding_result = modules.BindMappedImageSetImports(
        image_set, 1U, &memory);
    CHECK(binding_result.status ==
          aml_asi::Win32MappedImportBindingStatus::ProcessPebBindingLost);
    CHECK(thread_context.GetLastError() == aml_asi::kWin32ErrorInvalidAddress);
    CHECK(std::string(aml_asi::Win32MappedImportBindingStatusName(
              aml_asi::Win32MappedImportBindingStatus::ProcessPebBindingLost)) ==
          "process PEB binding was invalidated");
    CHECK(modules.GetMappedModuleCount() == 1U);

    // Host metadata can still be removed so the mapped image can be released.
    CHECK(modules.GetMappedModuleCount() == 1U);
    CHECK(modules.UnregisterMappedModule(image.guest_base));
    CHECK(modules.GetMappedModuleCount() == 0U);
    CHECK(memory.UnmapRegion(image.guest_base) == aml_asi::GuestMemoryError::None);
    CHECK(memory.GetRegionCount() == 0U);
    return true;
}

bool TestKernel32ModuleAndProcedureLookup() {
    aml_asi::GuestApiThunkTable thunk_table;
    aml_asi::GuestApiDispatcher dispatcher;
    aml_asi::Win32ThreadContext thread_context;
    aml_asi::Win32ProcessContext process_context;
    aml_asi::X86GuestMemory memory;
    aml_asi::Win32VirtualMemoryContext virtual_memory_context(
        &memory, &thread_context);
    aml_asi::Win32ModuleContext module_context(&thunk_table, &thread_context);
    constexpr std::uint32_t kProcessPebAddress = 0x50000000U;
    aml_asi::Win32PebContext process_peb(&memory, kProcessPebAddress);
    CHECK(process_peb.Initialize() == aml_asi::Win32PebStatus::Success);
    CHECK(process_peb.ValidateLoaderLists() ==
          aml_asi::Win32PebLoaderStatus::Success);
    CHECK(module_context.BindProcessPeb(&process_peb));

    const auto registration = aml_asi::RegisterWin32Kernel32BaseApis(
        &thunk_table, &dispatcher, &thread_context, &process_context,
        &virtual_memory_context, &module_context);
    CHECK(registration.status == aml_asi::Win32ApiRegistrationStatus::Success);
    CHECK(registration.registered_api_count == 16U);

    CHECK(thunk_table.AddByOrdinal(
              aml_asi::kWin32Kernel32LibraryName, 0x1234U,
              aml_asi::GuestApiCallingConvention::Stdcall, 0U) ==
          aml_asi::GuestApiThunkError::None);
    CHECK(dispatcher.AddHandlerByOrdinal(
              aml_asi::kWin32Kernel32LibraryName, 0x1234U,
              aml_asi::GuestApiCallingConvention::Stdcall, 0U,
              &HandleOrdinalTestExport) ==
          aml_asi::GuestApiDispatcherError::None);

    constexpr std::uint32_t kThunkBase = 0x71000000U;
    constexpr std::uint32_t kReturnAddress = 0x00403000U;
    constexpr std::uint32_t kStackBase = 0x72000000U;
    constexpr std::uint32_t kModuleNameAddress = 0x73000000U;
    constexpr std::uint32_t kGetLastErrorNameAddress = 0x73001000U;
    constexpr std::uint32_t kLowercaseProcedureAddress = 0x73002000U;
    constexpr std::uint32_t kUnknownModuleNameAddress = 0x73003000U;
    constexpr std::uint32_t kInvalidAddress = 0x7ffff000U;

    constexpr std::uint32_t kSampleModuleNameAddress = 0x73004000U;
    constexpr std::uint32_t kPaintExportNameAddress = 0x73005000U;
    constexpr std::uint32_t kForwardedExportNameAddress = 0x73006000U;
    constexpr std::uint32_t kAllocationFailureNameAddress = 0x73007000U;
    constexpr char kLongProcedureName[] =
        "LongProcedureNameForAllocationFailureTesting";
    const std::uint8_t sample_module_name[] = {
        'S', 'a', 'M', 'p', 'L', 'e', '.', 'D', 'l', 'L', 0U
    };
    const std::uint8_t paint_export_name[] = {'P', 'a', 'i', 'n', 't', 0U};
    const std::uint8_t forwarded_export_name[] = {
        'F', 'o', 'r', 'w', 'a', 'r', 'd', 'e', 'd', 0U
    };

    const std::uint8_t module_name[] = {
        'K', 'E', 'R', 'N', 'E', 'L', '3', '2', '.', 'D', 'L', 'L', 0U
    };
    const std::uint8_t get_last_error_name[] = {
        'G', 'e', 't', 'L', 'a', 's', 't', 'E', 'r', 'r', 'o', 'r', 0U
    };
    const std::uint8_t lowercase_procedure_name[] = {
        'g', 'e', 't', 'l', 'a', 's', 't', 'e', 'r', 'r', 'o', 'r', 0U
    };
    const std::uint8_t unknown_module_name[] = {
        'u', 's', 'e', 'r', '3', '2', '.', 'd', 'l', 'l', 0U
    };

    CHECK(thunk_table.Build(&memory, kThunkBase) ==
          aml_asi::GuestApiThunkError::None);
    CHECK(MapReturnAddress(&memory, kReturnAddress));
    std::array<std::uint8_t, 24U> stack_bytes{};
    StoreU32(kReturnAddress, stack_bytes.data());
    CHECK(memory.MapRegion(kStackBase, stack_bytes.data(), stack_bytes.size(),
              aml_asi::kGuestMemoryRead | aml_asi::kGuestMemoryWrite) ==
          aml_asi::GuestMemoryError::None);
    CHECK(memory.MapRegion(kModuleNameAddress, module_name, sizeof(module_name),
              aml_asi::kGuestMemoryRead) == aml_asi::GuestMemoryError::None);
    CHECK(memory.MapRegion(kGetLastErrorNameAddress, get_last_error_name,
              sizeof(get_last_error_name), aml_asi::kGuestMemoryRead) ==
          aml_asi::GuestMemoryError::None);
    CHECK(memory.MapRegion(kLowercaseProcedureAddress,
              lowercase_procedure_name, sizeof(lowercase_procedure_name),
              aml_asi::kGuestMemoryRead) == aml_asi::GuestMemoryError::None);
    CHECK(memory.MapRegion(kUnknownModuleNameAddress, unknown_module_name,
              sizeof(unknown_module_name), aml_asi::kGuestMemoryRead) ==
          aml_asi::GuestMemoryError::None);

    CHECK(memory.MapRegion(kSampleModuleNameAddress, sample_module_name,
              sizeof(sample_module_name), aml_asi::kGuestMemoryRead) ==
          aml_asi::GuestMemoryError::None);
    CHECK(memory.MapRegion(kPaintExportNameAddress, paint_export_name,
              sizeof(paint_export_name), aml_asi::kGuestMemoryRead) ==
          aml_asi::GuestMemoryError::None);
    CHECK(memory.MapRegion(kForwardedExportNameAddress, forwarded_export_name,
              sizeof(forwarded_export_name), aml_asi::kGuestMemoryRead) ==
          aml_asi::GuestMemoryError::None);
    CHECK(memory.MapRegion(
              kAllocationFailureNameAddress,
              reinterpret_cast<const std::uint8_t*>(kLongProcedureName),
              sizeof(kLongProcedureName), aml_asi::kGuestMemoryRead) ==
          aml_asi::GuestMemoryError::None);


    // This image models a PE DLL already mapped by the host into guest memory.
    aml_asi::PeMappedImage mapped_module{};
    mapped_module.guest_base = 0x10000000U;
    mapped_module.info.machine = 0x014cU;
    mapped_module.info.characteristics = 0x2000U;
    mapped_module.info.image_size = 0x4000U;
    mapped_module.info.headers_size = 0x200U;
    mapped_module.info.export_directory = {0x2000U, 0x100U};
    mapped_module.info.timestamp = 0x1234abcdU;
    mapped_module.entry_point = mapped_module.guest_base + 0x1000U;
    mapped_module.bytes.resize(mapped_module.info.image_size, 0U);
    aml_asi::PeExportSymbol paint_export{};
    paint_export.names.push_back("Paint");
    paint_export.ordinal = 5U;
    paint_export.function_rva = 0x1100U;
    mapped_module.exports.push_back(paint_export);

    aml_asi::PeExportSymbol forwarded_export{};
    forwarded_export.names.push_back("Forwarded");
    forwarded_export.ordinal = 6U;
    forwarded_export.function_rva = 0x2020U;
    forwarded_export.forwarder = "OTHERDLL.RealPaint";
    forwarded_export.forwarded = true;
    mapped_module.exports.push_back(forwarded_export);

    aml_asi::PeExportSymbol forwarded_ordinal_export{};
    forwarded_ordinal_export.names.push_back("ForwardedOrdinal");
    forwarded_ordinal_export.ordinal = 7U;
    forwarded_ordinal_export.function_rva = 0x2024U;
    forwarded_ordinal_export.forwarder = "OTHERDLL.#12";
    forwarded_ordinal_export.forwarded = true;
    mapped_module.exports.push_back(forwarded_ordinal_export);

    aml_asi::PeExportSymbol forwarded_kernel_export{};
    forwarded_kernel_export.names.push_back("ForwardedKernel");
    forwarded_kernel_export.ordinal = 8U;
    forwarded_kernel_export.function_rva = 0x2028U;
    forwarded_kernel_export.forwarder = "KERNEL32.DLL.GetLastError";
    forwarded_kernel_export.forwarded = true;
    mapped_module.exports.push_back(forwarded_kernel_export);

    aml_asi::PeExportSymbol forwarded_chain_export{};
    forwarded_chain_export.names.push_back("ForwardedChain");
    forwarded_chain_export.ordinal = 10U;
    forwarded_chain_export.function_rva = 0x202cU;
    forwarded_chain_export.forwarder = "OTHERDLL.ForwardPaint";
    forwarded_chain_export.forwarded = true;
    mapped_module.exports.push_back(forwarded_chain_export);

    aml_asi::PeExportSymbol forwarded_cycle_export{};
    forwarded_cycle_export.names.push_back("ForwardedCycle");
    forwarded_cycle_export.ordinal = 11U;
    forwarded_cycle_export.function_rva = 0x2030U;
    forwarded_cycle_export.forwarder = "OTHERDLL.BackToSample";
    forwarded_cycle_export.forwarded = true;
    mapped_module.exports.push_back(forwarded_cycle_export);

    aml_asi::PeExportSymbol forwarded_missing_export{};
    forwarded_missing_export.names.push_back("ForwardedMissing");
    forwarded_missing_export.ordinal = 12U;
    forwarded_missing_export.function_rva = 0x2034U;
    forwarded_missing_export.forwarder = "MISSINGDLL.DoesNotExist";
    forwarded_missing_export.forwarded = true;
    mapped_module.exports.push_back(forwarded_missing_export);

    aml_asi::PeExportSymbol cycle_target_export{};
    cycle_target_export.names.push_back("CycleTarget");
    cycle_target_export.ordinal = 15U;
    cycle_target_export.function_rva = 0x2038U;
    cycle_target_export.forwarder = "OTHERDLL.BackToSample";
    cycle_target_export.forwarded = true;
    mapped_module.exports.push_back(cycle_target_export);

    aml_asi::PeExportSymbol ordinal_only_export{};
    ordinal_only_export.ordinal = 9U;
    ordinal_only_export.function_rva = 0x1200U;
    mapped_module.exports.push_back(ordinal_only_export);

    // Registration requires a real guest mapping, including every export target.
    CHECK(module_context.RegisterMappedModule("unmapped.dll", mapped_module, &memory) ==
          aml_asi::Win32ModuleRegistrationStatus::InvalidImage);
    CHECK(memory.MapRegion(mapped_module.guest_base, mapped_module.bytes.data(),
              mapped_module.bytes.size(),
              aml_asi::kGuestMemoryRead | aml_asi::kGuestMemoryExecute) ==
          aml_asi::GuestMemoryError::None);
    auto malformed_forwarder_module = mapped_module;
    malformed_forwarder_module.exports[1].forwarder = "OTHERDLL";
    CHECK(module_context.RegisterMappedModule(
              "bad-forwarder.dll", malformed_forwarder_module, &memory) ==
          aml_asi::Win32ModuleRegistrationStatus::InvalidImage);
    CHECK(module_context.RegisterMappedModule("sample.dll", mapped_module, &memory) ==
          aml_asi::Win32ModuleRegistrationStatus::Success);
    CHECK(process_peb.ValidateLoaderLists() ==
          aml_asi::Win32PebLoaderStatus::Success);

    const auto read_peb_u32 = [&](std::uint32_t address,
                                  std::uint32_t* out_value) {
        std::uint8_t bytes[sizeof(std::uint32_t)]{};
        if (out_value == nullptr ||
            memory.ReadBytes(address, bytes, sizeof(bytes)) !=
                aml_asi::GuestMemoryError::None) {
            return false;
        }
        *out_value = LoadU32(bytes);
        return true;
    };
    const std::uint32_t loader_data = process_peb.GetLoaderDataAddress();
    const std::uint32_t load_head =
        loader_data + aml_asi::kWin32PebLdrData32InLoadOrderListOffset;
    const std::uint32_t memory_head =
        loader_data + aml_asi::kWin32PebLdrData32InMemoryOrderListOffset;
    const std::uint32_t initialization_head =
        loader_data +
        aml_asi::kWin32PebLdrData32InInitializationOrderListOffset;
    std::uint32_t load_link = 0U;
    std::uint32_t memory_link = 0U;
    std::uint32_t list_tail = 0U;
    CHECK(read_peb_u32(load_head, &load_link) &&
          load_link != load_head);
    CHECK(read_peb_u32(load_head + 4U, &list_tail) &&
          list_tail == load_link);
    CHECK(read_peb_u32(memory_head, &memory_link) &&
          memory_link != memory_head);
    const std::uint32_t sample_entry =
        load_link - aml_asi::kWin32LdrDataTableEntry32InLoadOrderLinksOffset;
    CHECK(memory_link ==
          sample_entry +
              aml_asi::kWin32LdrDataTableEntry32InMemoryOrderLinksOffset);
    std::uint32_t entry_value = 0U;
    CHECK(read_peb_u32(
              sample_entry + aml_asi::kWin32LdrDataTableEntry32DllBaseOffset,
              &entry_value) && entry_value == mapped_module.guest_base);
    CHECK(read_peb_u32(
              sample_entry + aml_asi::kWin32LdrDataTableEntry32SizeOfImageOffset,
              &entry_value) && entry_value == mapped_module.info.image_size);
    CHECK(read_peb_u32(
              sample_entry + aml_asi::kWin32LdrDataTableEntry32EntryPointOffset,
              &entry_value) && entry_value == mapped_module.entry_point);
    CHECK(read_peb_u32(
              sample_entry + aml_asi::kWin32LdrDataTableEntry32FlagsOffset,
              &entry_value) &&
          entry_value == aml_asi::kWin32LdrDataTableEntry32ImageIsDllFlag);
    CHECK(read_peb_u32(
              sample_entry + aml_asi::kWin32LdrDataTableEntry32TimeDateStampOffset,
              &entry_value) && entry_value == mapped_module.info.timestamp);
    CHECK(read_peb_u32(
              sample_entry + aml_asi::kWin32LdrDataTableEntry32FullDllNameOffset + 4U,
              &entry_value) &&
          entry_value ==
              sample_entry +
                  aml_asi::kWin32LdrDataTableEntry32NameBufferOffset);
    std::uint8_t sample_name_utf16[20U]{};
    CHECK(memory.ReadBytes(entry_value, sample_name_utf16,
                           sizeof(sample_name_utf16)) ==
          aml_asi::GuestMemoryError::None);
    const char* expected_sample_name = "sample.dll";
    for (std::size_t index = 0U; index < 10U; ++index) {
        CHECK(sample_name_utf16[index * 2U] ==
              static_cast<std::uint8_t>(expected_sample_name[index]));
        CHECK(sample_name_utf16[index * 2U + 1U] == 0U);
    }
    CHECK(process_peb.ValidateLoaderEntries() ==
          aml_asi::Win32PebLoaderStatus::Success);

    // Guest-visible LDR metadata must stay synchronized with the host registry.
    const std::uint32_t sample_timestamp_address =
        sample_entry + aml_asi::kWin32LdrDataTableEntry32TimeDateStampOffset;
    std::uint8_t corrupted_timestamp[sizeof(std::uint32_t)]{};
    StoreU32(mapped_module.info.timestamp ^ 0x1U, corrupted_timestamp);
    CHECK(memory.WriteBytes(sample_timestamp_address, corrupted_timestamp,
                            sizeof(corrupted_timestamp)) ==
          aml_asi::GuestMemoryError::None);
    CHECK(process_peb.ValidateLoaderEntries() ==
          aml_asi::Win32PebLoaderStatus::AccessFailed);
    CHECK(process_peb.ValidateLoaderLists() ==
          aml_asi::Win32PebLoaderStatus::AccessFailed);
    CHECK(process_peb.SetLoaderModuleInitialized(
              mapped_module.guest_base, true) ==
          aml_asi::Win32PebLoaderStatus::AccessFailed);
    std::uint8_t restored_timestamp[sizeof(std::uint32_t)]{};
    StoreU32(mapped_module.info.timestamp, restored_timestamp);
    CHECK(memory.WriteBytes(sample_timestamp_address, restored_timestamp,
                            sizeof(restored_timestamp)) ==
          aml_asi::GuestMemoryError::None);
    CHECK(process_peb.ValidateLoaderLists() ==
          aml_asi::Win32PebLoaderStatus::Success);

    const std::uint32_t sample_name_pointer_address =
        sample_entry + aml_asi::kWin32LdrDataTableEntry32BaseDllNameOffset + 4U;
    std::uint8_t corrupted_name_pointer[sizeof(std::uint32_t)]{};
    StoreU32(sample_entry + 0x100U, corrupted_name_pointer);
    CHECK(memory.WriteBytes(sample_name_pointer_address,
                            corrupted_name_pointer,
                            sizeof(corrupted_name_pointer)) ==
          aml_asi::GuestMemoryError::None);
    CHECK(process_peb.ValidateLoaderEntries() ==
          aml_asi::Win32PebLoaderStatus::AccessFailed);
    std::uint8_t restored_name_pointer[sizeof(std::uint32_t)]{};
    StoreU32(sample_entry +
                 aml_asi::kWin32LdrDataTableEntry32NameBufferOffset,
             restored_name_pointer);
    CHECK(memory.WriteBytes(sample_name_pointer_address,
                            restored_name_pointer,
                            sizeof(restored_name_pointer)) ==
          aml_asi::GuestMemoryError::None);
    CHECK(process_peb.ValidateLoaderLists() ==
          aml_asi::Win32PebLoaderStatus::Success);

    // Verify the inline UTF-16 basename bytes, not only their descriptor.
    const std::uint32_t sample_name_buffer =
        sample_entry + aml_asi::kWin32LdrDataTableEntry32NameBufferOffset;
    const std::uint8_t bad_first_name_unit[] = {'X', 0U};
    CHECK(memory.WriteBytes(sample_name_buffer, bad_first_name_unit,
                            sizeof(bad_first_name_unit)) ==
          aml_asi::GuestMemoryError::None);
    CHECK(process_peb.ValidateLoaderEntries() ==
          aml_asi::Win32PebLoaderStatus::AccessFailed);
    const std::uint8_t restored_first_name_unit[] = {'s', 0U};
    CHECK(memory.WriteBytes(sample_name_buffer, restored_first_name_unit,
                            sizeof(restored_first_name_unit)) ==
          aml_asi::GuestMemoryError::None);
    CHECK(process_peb.ValidateLoaderLists() ==
          aml_asi::Win32PebLoaderStatus::Success);

    CHECK(read_peb_u32(initialization_head, &entry_value) &&
          entry_value == initialization_head);
    CHECK(read_peb_u32(initialization_head + 4U, &entry_value) &&
          entry_value == initialization_head);

    const std::uint32_t sample_initialization_link =
        sample_entry +
        aml_asi::kWin32LdrDataTableEntry32InInitializationOrderLinksOffset;
    CHECK(process_peb.SetLoaderModuleInitialized(
              mapped_module.guest_base, true) ==
          aml_asi::Win32PebLoaderStatus::Success);
    CHECK(read_peb_u32(initialization_head, &entry_value) &&
          entry_value == sample_initialization_link);
    CHECK(read_peb_u32(initialization_head + 4U, &entry_value) &&
          entry_value == sample_initialization_link);
    // Prevent image unregistration while the DLL remains initialized.
    CHECK(!module_context.UnregisterMappedModule(mapped_module.guest_base));
    CHECK(process_peb.SetLoaderModuleInitialized(
              mapped_module.guest_base, true) ==
          aml_asi::Win32PebLoaderStatus::Success);
    CHECK(process_peb.SetLoaderModuleInitialized(
              mapped_module.guest_base, false) ==
          aml_asi::Win32PebLoaderStatus::Success);
    CHECK(read_peb_u32(initialization_head, &entry_value) &&
          entry_value == initialization_head);
    CHECK(read_peb_u32(initialization_head + 4U, &entry_value) &&
          entry_value == initialization_head);
    module_context.SetLastError(0U);

    aml_asi::PeMappedImage other_module{};
    other_module.guest_base = 0x11000000U;
    other_module.info.machine = 0x014cU;
    other_module.info.characteristics = 0x2000U;
    other_module.info.image_size = 0x4000U;
    other_module.info.headers_size = 0x200U;
    other_module.info.export_directory = {0x2000U, 0x100U};
    other_module.bytes.resize(other_module.info.image_size, 0U);

    aml_asi::PeExportSymbol real_paint_export{};
    real_paint_export.names.push_back("RealPaint");
    real_paint_export.ordinal = 12U;
    real_paint_export.function_rva = 0x1500U;
    other_module.exports.push_back(real_paint_export);

    aml_asi::PeExportSymbol forward_paint_export{};
    forward_paint_export.names.push_back("ForwardPaint");
    forward_paint_export.ordinal = 13U;
    forward_paint_export.function_rva = 0x2020U;
    forward_paint_export.forwarder = "OTHERDLL.RealPaint";
    forward_paint_export.forwarded = true;
    other_module.exports.push_back(forward_paint_export);

    aml_asi::PeExportSymbol back_to_sample_export{};
    back_to_sample_export.names.push_back("BackToSample");
    back_to_sample_export.ordinal = 14U;
    back_to_sample_export.function_rva = 0x2024U;
    back_to_sample_export.forwarder = "SAMPLE.CycleTarget";
    back_to_sample_export.forwarded = true;
    other_module.exports.push_back(back_to_sample_export);

    CHECK(memory.MapRegion(other_module.guest_base, other_module.bytes.data(),
              other_module.bytes.size(),
              aml_asi::kGuestMemoryRead | aml_asi::kGuestMemoryExecute) ==
          aml_asi::GuestMemoryError::None);
    CHECK(module_context.RegisterMappedModule("otherdll.dll", other_module, &memory) ==
          aml_asi::Win32ModuleRegistrationStatus::Success);
    CHECK(process_peb.ValidateLoaderLists() ==
          aml_asi::Win32PebLoaderStatus::Success);
    std::uint32_t second_load_link = 0U;
    std::uint32_t second_memory_link = 0U;
    CHECK(read_peb_u32(load_head + 4U, &second_load_link));
    CHECK(read_peb_u32(memory_head + 4U, &second_memory_link));
    const std::uint32_t other_entry =
        second_load_link -
        aml_asi::kWin32LdrDataTableEntry32InLoadOrderLinksOffset;
    CHECK(second_load_link != load_link);
    CHECK(second_memory_link ==
          other_entry +
              aml_asi::kWin32LdrDataTableEntry32InMemoryOrderLinksOffset);
    std::uint32_t sample_next = 0U;
    CHECK(read_peb_u32(load_link, &sample_next) &&
          sample_next == second_load_link);
    CHECK(module_context.GetMappedModuleCount() == 2U);
    CHECK(module_context.GetModuleHandleA("SAMPLE.DLL") == mapped_module.guest_base);
    CHECK(module_context.RegisterMappedModule("SAMPLE.DLL", mapped_module, &memory) ==
          aml_asi::Win32ModuleRegistrationStatus::DuplicateName);

    auto overlapping_module = mapped_module;
    overlapping_module.guest_base = 0x10001000U;
    CHECK(module_context.RegisterMappedModule("overlap.dll", overlapping_module, &memory) ==
          aml_asi::Win32ModuleRegistrationStatus::AddressConflict);

    auto overflowing_module = mapped_module;
    overflowing_module.guest_base = 0xfffff000U;
    CHECK(module_context.RegisterMappedModule("overflow.dll", overflowing_module, &memory) ==
          aml_asi::Win32ModuleRegistrationStatus::InvalidImage);

    auto peb_overlap_module = mapped_module;
    peb_overlap_module.guest_base = kProcessPebAddress + 0x1000U;
    peb_overlap_module.entry_point = 0U;  // Keep the copied PE entry point inside the test image.
    CHECK(module_context.RegisterMappedModule(
              "peb-overlap.dll", peb_overlap_module, &memory) ==
          aml_asi::Win32ModuleRegistrationStatus::AddressConflict);

    CHECK(module_context.RegisterMappedModule("kernel32.dll", mapped_module, &memory) ==
          aml_asi::Win32ModuleRegistrationStatus::DuplicateName);
    // Registry metadata is copied, so later caller mutation cannot alter lookups.
    mapped_module.exports[0].function_rva = 0x1300U;

    auto thunk_overlap_module = mapped_module;
    thunk_overlap_module.guest_base = kThunkBase;
    thunk_overlap_module.entry_point = 0U;  // Isolate the thunk-range overlap check.
    CHECK(module_context.RegisterMappedModule("thunk-overlap.dll", thunk_overlap_module, &memory) ==
          aml_asi::Win32ModuleRegistrationStatus::AddressConflict);

    aml_asi::X86CpuState cpu{};
    cpu.esp = kStackBase;
    const auto invoke = [&](std::size_t thunk_index,
                            const std::uint32_t* arguments,
                            std::size_t argument_count,
                            std::uint32_t expected_result) {
        aml_asi::GuestApiThunkInfo thunk{};
        if (!thunk_table.GetThunkInfo(thunk_index, &thunk) ||
            thunk.argument_bytes != argument_count * sizeof(std::uint32_t)) {
            return false;
        }
        for (std::size_t index = 0U; index < argument_count; ++index) {
            std::uint8_t encoded[sizeof(std::uint32_t)]{};
            StoreU32(arguments[index], encoded);
            if (memory.WriteBytes(
                    kStackBase + sizeof(std::uint32_t) +
                        static_cast<std::uint32_t>(index * sizeof(std::uint32_t)),
                    encoded, sizeof(encoded)) != aml_asi::GuestMemoryError::None) {
                return false;
            }
        }
        cpu.eax = 0xffffffffU;
        cpu.eip = thunk.guest_address + 2U;
        const auto dispatch = dispatcher.DispatchSoftwareInterrupt(
            aml_asi::kGuestApiTrapVector, cpu.eip, &cpu, &memory, &thunk_table);
        return dispatch.status == aml_asi::GuestApiDispatchStatus::Dispatched &&
               cpu.eax == expected_result && cpu.esp == kStackBase &&
               cpu.eip == thunk.guest_address + 2U;
    };

    const std::uint32_t get_module_args[] = {kModuleNameAddress};
    CHECK(invoke(14U, get_module_args, 1U, kThunkBase));
    CHECK(thread_context.GetLastError() == 0U);

    aml_asi::GuestApiThunkInfo get_last_error_thunk{};
    CHECK(thunk_table.GetThunkInfo(0U, &get_last_error_thunk));
    const std::uint32_t get_proc_args[] = {
        kThunkBase, kGetLastErrorNameAddress
    };
    CHECK(invoke(15U, get_proc_args, 2U, get_last_error_thunk.guest_address));

    // ReadGuestAnsiString allocation failure maps to ERROR_NOT_ENOUGH_MEMORY.
    const std::uint32_t long_module_args[] = {kAllocationFailureNameAddress};
    module_context.SetLastError(0x12345678U);
    SetAllocationFailureCountdown(0);
    const bool module_name_oom_dispatched =
        invoke(14U, long_module_args, 1U, 0U);
    SetAllocationFailureCountdown(-1);
    CHECK(module_name_oom_dispatched);
    CHECK(thread_context.GetLastError() == aml_asi::kWin32ErrorNotEnoughMemory);

    const std::uint32_t long_proc_args[] = {
        kThunkBase, kAllocationFailureNameAddress
    };
    module_context.SetLastError(0x23456789U);
    SetAllocationFailureCountdown(0);
    const bool procedure_name_oom_dispatched =
        invoke(15U, long_proc_args, 2U, 0U);
    SetAllocationFailureCountdown(-1);
    CHECK(procedure_name_oom_dispatched);
    CHECK(thread_context.GetLastError() == aml_asi::kWin32ErrorNotEnoughMemory);


    const std::uint32_t sample_module_args[] = {kSampleModuleNameAddress};
    // Successful GetModuleHandleA calls must not overwrite the caller's last-error value.
    module_context.SetLastError(0x456789abU);
    CHECK(invoke(14U, sample_module_args, 1U, mapped_module.guest_base));
    CHECK(thread_context.GetLastError() == 0x456789abU);

    const std::uint32_t sample_export_args[] = {
        mapped_module.guest_base, kPaintExportNameAddress
    };
    CHECK(invoke(15U, sample_export_args, 2U,
                 mapped_module.guest_base + 0x1100U));

    const std::uint32_t ordinal_only_export_args[] = {
        mapped_module.guest_base, 9U
    };
    CHECK(invoke(15U, ordinal_only_export_args, 2U,
                 mapped_module.guest_base + 0x1200U));

    const std::uint32_t forwarded_export_args[] = {
        mapped_module.guest_base, kForwardedExportNameAddress
    };
    CHECK(invoke(15U, forwarded_export_args, 2U,
                 other_module.guest_base + 0x1500U));

    std::uint32_t forwarded_address = 0U;

    // Internal name materialization failures must not be reported as missing exports.
    module_context.SetLastError(0x3456789aU);
    SetAllocationFailureCountdown(0);
    const bool resolution_oom_succeeded = module_context.ResolveProcedureAddress(
        kThunkBase, false, 0U, kLongProcedureName, &forwarded_address);
    SetAllocationFailureCountdown(-1);
    CHECK(!resolution_oom_succeeded);
    CHECK(forwarded_address == 0U);
    CHECK(thread_context.GetLastError() == aml_asi::kWin32ErrorNotEnoughMemory);

    CHECK(module_context.ResolveProcedureAddress(
              mapped_module.guest_base, true, 7U, nullptr,
              &forwarded_address));
    CHECK(forwarded_address == other_module.guest_base + 0x1500U);

    aml_asi::GuestApiThunkInfo forwarded_kernel_thunk{};
    CHECK(thunk_table.GetThunkInfo(0U, &forwarded_kernel_thunk));
    CHECK(module_context.ResolveProcedureAddress(
              mapped_module.guest_base, true, 8U, nullptr,
              &forwarded_address));
    CHECK(forwarded_address == forwarded_kernel_thunk.guest_address);

    CHECK(module_context.ResolveProcedureAddress(
              mapped_module.guest_base, true, 10U, nullptr,
              &forwarded_address));
    CHECK(forwarded_address == other_module.guest_base + 0x1500U);

    CHECK(!module_context.ResolveProcedureAddress(
              mapped_module.guest_base, true, 11U, nullptr,
              &forwarded_address));
    CHECK(forwarded_address == 0U);
    CHECK(thread_context.GetLastError() ==
          aml_asi::kWin32ErrorProcedureNotFound);

    CHECK(!module_context.ResolveProcedureAddress(
              mapped_module.guest_base, true, 12U, nullptr,
              &forwarded_address));
    CHECK(forwarded_address == 0U);
    CHECK(thread_context.GetLastError() ==
          aml_asi::kWin32ErrorProcedureNotFound);

    const std::uint32_t wrong_case_args[] = {
        kThunkBase, kLowercaseProcedureAddress
    };
    CHECK(invoke(15U, wrong_case_args, 2U, 0U));
    CHECK(thread_context.GetLastError() ==
          aml_asi::kWin32ErrorProcedureNotFound);

    // Low-word values are treated as ordinal identifiers, not dereferenced as pointers.
    aml_asi::GuestApiThunkInfo ordinal_thunk{};
    CHECK(thunk_table.GetThunkInfo(16U, &ordinal_thunk));
    const std::uint32_t ordinal_args[] = {kThunkBase, 0x1234U};
    CHECK(invoke(15U, ordinal_args, 2U, ordinal_thunk.guest_address));
    CHECK(invoke(16U, nullptr, 0U, 0x5a5a1234U));

    const std::uint32_t unknown_ordinal_args[] = {kThunkBase, 0x1235U};
    CHECK(invoke(15U, unknown_ordinal_args, 2U, 0U));
    CHECK(thread_context.GetLastError() ==
          aml_asi::kWin32ErrorProcedureNotFound);

    const std::uint32_t invalid_handle_args[] = {
        kThunkBase + 0x1000U, kGetLastErrorNameAddress
    };
    CHECK(invoke(15U, invalid_handle_args, 2U, 0U));
    CHECK(thread_context.GetLastError() ==
          aml_asi::kWin32ErrorProcedureNotFound);

    const std::uint32_t unsupported_module_args[] = {
        kUnknownModuleNameAddress
    };
    CHECK(invoke(14U, unsupported_module_args, 1U, 0U));
    CHECK(thread_context.GetLastError() ==
          aml_asi::kWin32ErrorModuleNotFound);

    const std::uint32_t invalid_name_args[] = {kInvalidAddress};
    CHECK(invoke(14U, invalid_name_args, 1U, 0U));
    CHECK(thread_context.GetLastError() ==
          aml_asi::kWin32ErrorInvalidParameter);

    const std::uint32_t invalid_proc_name_args[] = {
        kThunkBase, kInvalidAddress
    };
    CHECK(invoke(15U, invalid_proc_name_args, 2U, 0U));
    CHECK(thread_context.GetLastError() ==
          aml_asi::kWin32ErrorInvalidParameter);

    // NULL asks for the main executable, which is not yet represented as a module.
    const std::uint32_t main_module_args[] = {0U};
    CHECK(invoke(14U, main_module_args, 1U, 0U));
    CHECK(thread_context.GetLastError() ==
          aml_asi::kWin32ErrorModuleNotFound);


    CHECK(module_context.UnregisterMappedModule(mapped_module.guest_base));
    CHECK(module_context.GetMappedModuleCount() == 1U);
    CHECK(read_peb_u32(load_head, &load_link) &&
          load_link == second_load_link);
    CHECK(read_peb_u32(load_head + 4U, &list_tail) &&
          list_tail == second_load_link);
    CHECK(read_peb_u32(second_load_link, &entry_value) &&
          entry_value == load_head);
    CHECK(read_peb_u32(memory_head, &memory_link) &&
          memory_link == second_memory_link);
    CHECK(read_peb_u32(memory_head + 4U, &entry_value) &&
          entry_value == second_memory_link);
    CHECK(module_context.GetModuleHandleA("sample.dll") == 0U);
    CHECK(thread_context.GetLastError() == aml_asi::kWin32ErrorModuleNotFound);
    CHECK(memory.UnmapRegion(kForwardedExportNameAddress) ==
          aml_asi::GuestMemoryError::None);
    CHECK(memory.UnmapRegion(kAllocationFailureNameAddress) ==
          aml_asi::GuestMemoryError::None);
    CHECK(memory.UnmapRegion(kPaintExportNameAddress) ==
          aml_asi::GuestMemoryError::None);
    CHECK(memory.UnmapRegion(kSampleModuleNameAddress) ==
          aml_asi::GuestMemoryError::None);
    CHECK(memory.UnmapRegion(mapped_module.guest_base) ==
          aml_asi::GuestMemoryError::None);
    CHECK(process_peb.ValidateLoaderLists() ==
          aml_asi::Win32PebLoaderStatus::Success);

    // A broken head backlink must block even idempotent state changes and unload.
    std::uint8_t corrupted_tail[sizeof(std::uint32_t)]{};
    StoreU32(0xdeadbeefU, corrupted_tail);
    CHECK(memory.WriteBytes(load_head + sizeof(std::uint32_t),
                            corrupted_tail, sizeof(corrupted_tail)) ==
          aml_asi::GuestMemoryError::None);
    CHECK(process_peb.ValidateLoaderLists() ==
          aml_asi::Win32PebLoaderStatus::AccessFailed);
    CHECK(process_peb.SetLoaderModuleInitialized(
              other_module.guest_base, false) ==
          aml_asi::Win32PebLoaderStatus::AccessFailed);
    CHECK(!module_context.UnregisterMappedModule(other_module.guest_base));
    CHECK(module_context.GetMappedModuleCount() == 1U);
    std::uint8_t valid_tail[sizeof(std::uint32_t)]{};
    StoreU32(second_load_link, valid_tail);
    CHECK(memory.WriteBytes(load_head + sizeof(std::uint32_t),
                            valid_tail, sizeof(valid_tail)) ==
          aml_asi::GuestMemoryError::None);
    CHECK(process_peb.ValidateLoaderLists() ==
          aml_asi::Win32PebLoaderStatus::Success);

    // A read-only loader-entry page must reject unload without changing list links.
    const std::uint32_t other_entry_page =
        other_entry & ~(aml_asi::kGuestMemoryPageSize - 1U);
    aml_asi::GuestMemoryPermissions previous_entry_permissions = 0U;
    CHECK(memory.ProtectRange(
              other_entry_page, aml_asi::kGuestMemoryPageSize,
              aml_asi::kGuestMemoryRead, &previous_entry_permissions) ==
          aml_asi::GuestMemoryError::None);
    CHECK(!module_context.UnregisterMappedModule(other_module.guest_base));
    CHECK(module_context.GetMappedModuleCount() == 1U);
    CHECK(process_peb.ValidateLoaderLists() ==
          aml_asi::Win32PebLoaderStatus::Success);
    aml_asi::GuestMemoryPermissions ignored_permissions = 0U;
    CHECK(memory.ProtectRange(
              other_entry_page, aml_asi::kGuestMemoryPageSize,
              previous_entry_permissions, &ignored_permissions) ==
          aml_asi::GuestMemoryError::None);
    CHECK(process_peb.ValidateLoaderLists() ==
          aml_asi::Win32PebLoaderStatus::Success);

    CHECK(module_context.UnregisterMappedModule(other_module.guest_base));
    CHECK(module_context.GetMappedModuleCount() == 0U);
    CHECK(read_peb_u32(load_head, &entry_value) && entry_value == load_head);
    CHECK(read_peb_u32(load_head + 4U, &entry_value) && entry_value == load_head);
    CHECK(read_peb_u32(memory_head, &entry_value) && entry_value == memory_head);
    CHECK(read_peb_u32(memory_head + 4U, &entry_value) && entry_value == memory_head);
    CHECK(process_peb.ValidateLoaderLists() ==
          aml_asi::Win32PebLoaderStatus::Success);
    CHECK(module_context.UnbindProcessPeb());
    CHECK(process_peb.Destroy() == aml_asi::Win32PebStatus::Success);
    const std::uint64_t peb_mapping_end =
        static_cast<std::uint64_t>(kProcessPebAddress) +
        aml_asi::kWin32Peb32MappingSize;
    for (std::size_t index = 0U; index < memory.GetRegionCount(); ++index) {
        aml_asi::GuestMemoryRegionInfo region{};
        CHECK(memory.GetRegionInfo(index, &region));
        const std::uint64_t region_begin = region.base;
        const std::uint64_t region_end = region_begin + region.size;
        CHECK(region_end <= kProcessPebAddress ||
              region_begin >= peb_mapping_end);
    }
    CHECK(memory.UnmapRegion(other_module.guest_base) ==
          aml_asi::GuestMemoryError::None);
    CHECK(memory.UnmapRegion(kUnknownModuleNameAddress) ==
          aml_asi::GuestMemoryError::None);
    CHECK(memory.UnmapRegion(kLowercaseProcedureAddress) ==
          aml_asi::GuestMemoryError::None);
    CHECK(memory.UnmapRegion(kGetLastErrorNameAddress) ==
          aml_asi::GuestMemoryError::None);
    CHECK(memory.UnmapRegion(kModuleNameAddress) ==
          aml_asi::GuestMemoryError::None);
    CHECK(memory.UnmapRegion(kStackBase) == aml_asi::GuestMemoryError::None);
    CHECK(memory.UnmapRegion(kReturnAddress) == aml_asi::GuestMemoryError::None);
    CHECK(thunk_table.Unmap(&memory) == aml_asi::GuestApiThunkError::None);
    return true;
}



bool TestModuleRegistryBindsImportsAtomically() {
    aml_asi::GuestApiThunkTable thunk_table;
    aml_asi::Win32ThreadContext thread_context;
    aml_asi::Win32ModuleContext module_context(&thunk_table, &thread_context);
    aml_asi::X86GuestMemory memory;

    CHECK(thunk_table.AddByName(
              "kernel32.dll", "GetLastError",
              aml_asi::GuestApiCallingConvention::Stdcall, 0U) ==
          aml_asi::GuestApiThunkError::None);
    CHECK(thunk_table.Build(&memory, 0x71000000U) ==
          aml_asi::GuestApiThunkError::None);

    aml_asi::PeMappedImage dependency{};
    dependency.guest_base = 0x10000000U;
    dependency.info.machine = 0x014cU;
    dependency.info.characteristics = 0x2000U;
    dependency.info.image_size = 0x4000U;
    dependency.info.headers_size = 0x200U;
    dependency.info.export_directory = {0x2000U, 0x100U};
    dependency.bytes.resize(dependency.info.image_size, 0U);

    aml_asi::PeExportSymbol named_export{};
    named_export.names.push_back("Paint");
    named_export.ordinal = 5U;
    named_export.function_rva = 0x1100U;
    dependency.exports.push_back(named_export);

    aml_asi::PeExportSymbol ordinal_export{};
    ordinal_export.ordinal = 9U;
    ordinal_export.function_rva = 0x1200U;
    dependency.exports.push_back(ordinal_export);

    aml_asi::PeExportSymbol forwarded_named_export{};
    forwarded_named_export.names.push_back("ForwardedPaint");
    forwarded_named_export.ordinal = 10U;
    forwarded_named_export.function_rva = 0x2020U;
    forwarded_named_export.forwarder = "paintdep.Paint";
    forwarded_named_export.forwarded = true;
    dependency.exports.push_back(forwarded_named_export);

    aml_asi::PeExportSymbol forwarded_ordinal_export{};
    forwarded_ordinal_export.ordinal = 11U;
    forwarded_ordinal_export.function_rva = 0x2024U;
    forwarded_ordinal_export.forwarder = "paintdep.#12";
    forwarded_ordinal_export.forwarded = true;
    dependency.exports.push_back(forwarded_ordinal_export);

    aml_asi::PeMappedImage paint_dependency{};
    paint_dependency.guest_base = 0x11000000U;
    paint_dependency.info.machine = 0x014cU;
    paint_dependency.info.characteristics = 0x2000U;
    paint_dependency.info.image_size = 0x4000U;
    paint_dependency.info.headers_size = 0x200U;
    paint_dependency.info.export_directory = {0x2000U, 0x100U};
    paint_dependency.bytes.resize(paint_dependency.info.image_size, 0U);
    aml_asi::PeExportSymbol paint_target{};
    paint_target.names.push_back("Paint");
    paint_target.ordinal = 12U;
    paint_target.function_rva = 0x1500U;
    paint_dependency.exports.push_back(paint_target);

    CHECK(memory.MapRegion(dependency.guest_base, dependency.bytes.data(),
              dependency.bytes.size(),
              aml_asi::kGuestMemoryRead | aml_asi::kGuestMemoryExecute) ==
          aml_asi::GuestMemoryError::None);
    CHECK(module_context.RegisterMappedModule(
              "sample.dll", dependency, &memory) ==
          aml_asi::Win32ModuleRegistrationStatus::Success);
    CHECK(memory.MapRegion(paint_dependency.guest_base,
              paint_dependency.bytes.data(), paint_dependency.bytes.size(),
              aml_asi::kGuestMemoryRead | aml_asi::kGuestMemoryExecute) ==
          aml_asi::GuestMemoryError::None);
    CHECK(module_context.RegisterMappedModule(
              "paintdep.dll", paint_dependency, &memory) ==
          aml_asi::Win32ModuleRegistrationStatus::Success);

    aml_asi::GuestApiThunkInfo kernel_thunk{};
    CHECK(thunk_table.GetThunkInfo(0U, &kernel_thunk));

    aml_asi::PeMappedImage importing_image{};
    importing_image.bytes.resize(0x1000U, 0U);

    aml_asi::PeImportSymbol named_import{};
    named_import.library_name = "SAMPLE.DLL";
    named_import.function_name = "Paint";
    named_import.iat_rva = 0x300U;
    importing_image.imports.push_back(named_import);

    aml_asi::PeImportSymbol ordinal_import{};
    ordinal_import.library_name = "sample.dll";
    ordinal_import.by_ordinal = true;
    ordinal_import.ordinal = 9U;
    ordinal_import.iat_rva = 0x304U;
    importing_image.imports.push_back(ordinal_import);

    aml_asi::PeImportSymbol kernel_import{};
    kernel_import.library_name = "KERNEL32.DLL";
    kernel_import.function_name = "GetLastError";
    kernel_import.iat_rva = 0x308U;
    importing_image.imports.push_back(kernel_import);

    aml_asi::PeImportSymbol forwarded_named_import{};
    forwarded_named_import.library_name = "sample.dll";
    forwarded_named_import.function_name = "ForwardedPaint";
    forwarded_named_import.iat_rva = 0x30cU;
    importing_image.imports.push_back(forwarded_named_import);

    aml_asi::PeImportSymbol forwarded_ordinal_import{};
    forwarded_ordinal_import.library_name = "sample.dll";
    forwarded_ordinal_import.by_ordinal = true;
    forwarded_ordinal_import.ordinal = 11U;
    forwarded_ordinal_import.iat_rva = 0x310U;
    importing_image.imports.push_back(forwarded_ordinal_import);

    CHECK(module_context.BindImports(&importing_image, &memory) ==
          aml_asi::PeMapError::None);
    CHECK(LoadU32(importing_image.bytes.data() + 0x300U) ==
          dependency.guest_base + 0x1100U);
    CHECK(LoadU32(importing_image.bytes.data() + 0x304U) ==
          dependency.guest_base + 0x1200U);
    CHECK(LoadU32(importing_image.bytes.data() + 0x308U) ==
          kernel_thunk.guest_address);
    CHECK(LoadU32(importing_image.bytes.data() + 0x30cU) ==
          paint_dependency.guest_base + 0x1500U);
    CHECK(LoadU32(importing_image.bytes.data() + 0x310U) ==
          paint_dependency.guest_base + 0x1500U);

    // A later unresolved import must not leave the earlier IAT slot modified.
    aml_asi::PeMappedImage failed_image{};
    failed_image.bytes.resize(0x1000U, 0U);
    StoreU32(0xaabbccddU, failed_image.bytes.data() + 0x300U);
    StoreU32(0x11223344U, failed_image.bytes.data() + 0x304U);
    failed_image.imports.push_back(named_import);
    aml_asi::PeImportSymbol missing_import{};
    missing_import.library_name = "sample.dll";
    missing_import.function_name = "Missing";
    missing_import.iat_rva = 0x304U;
    failed_image.imports.push_back(missing_import);

    CHECK(module_context.BindImports(&failed_image, &memory) ==
          aml_asi::PeMapError::ImportResolutionFailed);
    CHECK(LoadU32(failed_image.bytes.data() + 0x300U) == 0xaabbccddU);
    CHECK(LoadU32(failed_image.bytes.data() + 0x304U) == 0x11223344U);
    CHECK(thread_context.GetLastError() ==
          aml_asi::kWin32ErrorProcedureNotFound);

    // A forwarded target is rechecked after resolution, even if its registry
    // metadata remains present after an owner violates unregister-before-unmap.
    aml_asi::PeMappedImage forwarded_only_image{};
    forwarded_only_image.bytes.resize(0x1000U, 0U);
    aml_asi::PeImportSymbol forwarded_only_import = forwarded_named_import;
    forwarded_only_import.iat_rva = 0x300U;
    forwarded_only_image.imports.push_back(forwarded_only_import);
    CHECK(module_context.BindImports(&forwarded_only_image, &memory) ==
          aml_asi::PeMapError::None);
    CHECK(LoadU32(forwarded_only_image.bytes.data() + 0x300U) ==
          paint_dependency.guest_base + 0x1500U);

    CHECK(memory.UnmapRegion(paint_dependency.guest_base) ==
          aml_asi::GuestMemoryError::None);
    CHECK(module_context.BindImports(&forwarded_only_image, &memory) ==
          aml_asi::PeMapError::ImportResolutionFailed);
    // Failed rebind must preserve the IAT value written by the earlier success.
    CHECK(LoadU32(forwarded_only_image.bytes.data() + 0x300U) ==
          paint_dependency.guest_base + 0x1500U);
    CHECK(thread_context.GetLastError() ==
          aml_asi::kWin32ErrorProcedureNotFound);
    CHECK(module_context.UnregisterMappedModule(paint_dependency.guest_base));

    // Rebinding after dependency unmapping is refused rather than using a stale RVA.
    CHECK(module_context.UnregisterMappedModule(dependency.guest_base));
    CHECK(memory.UnmapRegion(dependency.guest_base) ==
          aml_asi::GuestMemoryError::None);
    CHECK(module_context.BindImports(&importing_image, &memory) ==
          aml_asi::PeMapError::ImportResolutionFailed);
    CHECK(thunk_table.Unmap(&memory) == aml_asi::GuestApiThunkError::None);
    return true;
}


void AddNamedExport(aml_asi::PeMappedImage* image,
                    const std::string& name,
                    std::uint32_t ordinal,
                    std::uint32_t function_rva) {
    image->info.export_directory = {0x2080U, 0x100U};
    aml_asi::PeExportSymbol symbol{};
    symbol.names.push_back(name);
    symbol.ordinal = ordinal;
    symbol.function_rva = function_rva;
    image->exports.push_back(symbol);
}

void AddImport(aml_asi::PeMappedImage* image,
               const std::string& library,
               const std::string& function,
               std::uint32_t iat_rva) {
    aml_asi::PeImportSymbol symbol{};
    symbol.library_name = library;
    symbol.function_name = function;
    symbol.iat_rva = iat_rva;
    image->imports.push_back(symbol);
}

std::uint32_t ReadGuestU32(const aml_asi::X86GuestMemory& memory,
                           std::uint32_t address) {
    std::uint8_t bytes[4U]{};
    if (memory.ReadBytes(address, bytes, sizeof(bytes)) !=
        aml_asi::GuestMemoryError::None) {
        return 0U;
    }
    return LoadU32(bytes);
}

bool TestMappedImageSetImportsUpdatesGuestMemoryAtomically() {
    aml_asi::GuestApiThunkTable thunk_table;
    aml_asi::Win32ThreadContext thread_context;
    aml_asi::Win32ModuleContext module_context(&thunk_table, &thread_context);
    aml_asi::X86GuestMemory memory;

    CHECK(thunk_table.AddByName(
              "kernel32.dll", "GetLastError",
              aml_asi::GuestApiCallingConvention::Stdcall, 0U) ==
          aml_asi::GuestApiThunkError::None);
    CHECK(thunk_table.Build(&memory, 0x71000000U) ==
          aml_asi::GuestApiThunkError::None);

    aml_asi::PeMappedImage root = MakeMappableDependencyDll(0x00400000U);
    aml_asi::PeMappedImage alpha = MakeMappableDependencyDll(0x10000000U);
    aml_asi::PeMappedImage beta = MakeMappableDependencyDll(0x11000000U);
    AddImport(&root, "alpha.dll", "AlphaProc", 0x2010U);
    AddImport(&alpha, "beta.dll", "BetaProc", 0x2014U);
    AddImport(&beta, "kernel32.dll", "GetLastError", 0x2018U);
    AddNamedExport(&alpha, "AlphaProc", 1U, 0x1100U);
    AddNamedExport(&beta, "BetaProc", 2U, 0x1200U);

    CHECK(aml_asi::MapPe32ImageIntoGuestMemory(root, &memory) ==
          aml_asi::GuestMemoryError::None);
    const aml_asi::Win32DependencyImage candidates[] = {
        {"alpha.dll", &alpha},
        {"beta.dll", &beta},
    };
    const aml_asi::Win32DependencyLoadResult load_result =
        module_context.MapAndRegisterDependencies(root, candidates, 2U, &memory);
    CHECK(load_result.status == aml_asi::Win32DependencyLoadStatus::Success);
    CHECK(load_result.loaded_module_count == 2U);

    aml_asi::PeMappedImage* image_set[] = {&root, &alpha, &beta};
    const aml_asi::Win32MappedImportBindingResult bind_result =
        module_context.BindMappedImageSetImports(image_set, 3U, &memory);
    CHECK(bind_result.status ==
          aml_asi::Win32MappedImportBindingStatus::Success);
    CHECK(bind_result.bound_import_count == 3U);

    aml_asi::GuestApiThunkInfo kernel_thunk{};
    CHECK(thunk_table.GetThunkInfo(0U, &kernel_thunk));
    CHECK(ReadGuestU32(memory, root.guest_base + 0x2010U) ==
          alpha.guest_base + 0x1100U);
    CHECK(ReadGuestU32(memory, alpha.guest_base + 0x2014U) ==
          beta.guest_base + 0x1200U);
    CHECK(ReadGuestU32(memory, beta.guest_base + 0x2018U) ==
          kernel_thunk.guest_address);
    CHECK(LoadU32(root.bytes.data() + 0x2010U) ==
          alpha.guest_base + 0x1100U);
    CHECK(LoadU32(alpha.bytes.data() + 0x2014U) ==
          beta.guest_base + 0x1200U);
    CHECK(LoadU32(beta.bytes.data() + 0x2018U) ==
          kernel_thunk.guest_address);

    CHECK(module_context.UnregisterMappedModule(alpha.guest_base));
    CHECK(aml_asi::UnmapPe32ImageFromGuestMemory(alpha, &memory) ==
          aml_asi::GuestMemoryError::None);
    CHECK(module_context.UnregisterMappedModule(beta.guest_base));
    CHECK(aml_asi::UnmapPe32ImageFromGuestMemory(beta, &memory) ==
          aml_asi::GuestMemoryError::None);
    CHECK(aml_asi::UnmapPe32ImageFromGuestMemory(root, &memory) ==
          aml_asi::GuestMemoryError::None);
    CHECK(thunk_table.Unmap(&memory) == aml_asi::GuestApiThunkError::None);
    return true;
}

bool TestMappedImageSetImportResolutionFailureChangesNothing() {
    aml_asi::Win32ThreadContext thread_context;
    aml_asi::Win32ModuleContext module_context(nullptr, &thread_context);
    aml_asi::X86GuestMemory memory;

    aml_asi::PeMappedImage dependency = MakeMappableDependencyDll(0x10000000U);
    AddNamedExport(&dependency, "ExistingProc", 7U, 0x1100U);
    CHECK(aml_asi::MapPe32ImageIntoGuestMemory(dependency, &memory) ==
          aml_asi::GuestMemoryError::None);
    CHECK(module_context.RegisterMappedModule(
              "dependency.dll", dependency, &memory) ==
          aml_asi::Win32ModuleRegistrationStatus::Success);

    aml_asi::PeMappedImage root = MakeMappableDependencyDll(0x00400000U);
    aml_asi::PeMappedImage dependent = MakeMappableDependencyDll(0x11000000U);
    AddImport(&root, "dependency.dll", "ExistingProc", 0x2010U);
    AddImport(&dependent, "dependency.dll", "MissingProc", 0x2014U);
    CHECK(aml_asi::MapPe32ImageIntoGuestMemory(root, &memory) ==
          aml_asi::GuestMemoryError::None);
    CHECK(aml_asi::MapPe32ImageIntoGuestMemory(dependent, &memory) ==
          aml_asi::GuestMemoryError::None);
    CHECK(module_context.RegisterMappedModule(
              "dependent.dll", dependent, &memory) ==
          aml_asi::Win32ModuleRegistrationStatus::Success);

    aml_asi::PeMappedImage* image_set[] = {&root, &dependent};
    const aml_asi::Win32MappedImportBindingResult bind_result =
        module_context.BindMappedImageSetImports(image_set, 2U, &memory);
    CHECK(bind_result.status ==
          aml_asi::Win32MappedImportBindingStatus::ImportResolutionFailed);
    CHECK(bind_result.pe_error == aml_asi::PeMapError::ImportResolutionFailed);
    CHECK(bind_result.failed_image_index == 1U);
    CHECK(bind_result.failed_import_index == 0U);
    CHECK(ReadGuestU32(memory, root.guest_base + 0x2010U) == 0U);
    CHECK(ReadGuestU32(memory, dependent.guest_base + 0x2014U) == 0U);
    CHECK(LoadU32(root.bytes.data() + 0x2010U) == 0U);
    CHECK(LoadU32(dependent.bytes.data() + 0x2014U) == 0U);

    CHECK(module_context.UnregisterMappedModule(dependent.guest_base));
    CHECK(aml_asi::UnmapPe32ImageFromGuestMemory(dependent, &memory) ==
          aml_asi::GuestMemoryError::None);
    CHECK(aml_asi::UnmapPe32ImageFromGuestMemory(root, &memory) ==
          aml_asi::GuestMemoryError::None);
    CHECK(module_context.UnregisterMappedModule(dependency.guest_base));
    CHECK(aml_asi::UnmapPe32ImageFromGuestMemory(dependency, &memory) ==
          aml_asi::GuestMemoryError::None);
    return true;
}

bool TestDependencyPlannerReturnsDependencyFirstOrder() {
    aml_asi::GuestApiThunkTable thunk_table;
    aml_asi::Win32ThreadContext thread_context;
    aml_asi::Win32ModuleContext module_context(&thunk_table, &thread_context);
    aml_asi::X86GuestMemory memory;
    CHECK(thunk_table.AddByName(
              "kernel32.dll", "GetLastError",
              aml_asi::GuestApiCallingConvention::Stdcall, 0U) ==
          aml_asi::GuestApiThunkError::None);
    CHECK(thunk_table.Build(&memory, 0x71000000U) ==
          aml_asi::GuestApiThunkError::None);

    aml_asi::PeMappedImage root{};
    root.guest_base = 0x00400000U;
    root.info.machine = 0x014cU;
    root.info.characteristics = 0x2000U;
    root.info.image_size = 0x1000U;
    root.info.headers_size = 0x200U;
    root.bytes.resize(root.info.image_size);
    aml_asi::PeImportSymbol root_alpha{};
    root_alpha.library_name = "ALPHA.DLL";
    root.imports.push_back(root_alpha);
    aml_asi::PeImportSymbol root_kernel{};
    root_kernel.library_name = "KERNEL32.dll";
    root.imports.push_back(root_kernel);
    aml_asi::PeImportSymbol root_registered{};
    root_registered.library_name = "registered.dll";
    root.imports.push_back(root_registered);

    aml_asi::PeMappedImage registered{};
    registered.guest_base = 0x12000000U;
    registered.info.machine = 0x014cU;
    registered.info.characteristics = 0x2000U;
    registered.info.image_size = 0x2000U;
    registered.info.headers_size = 0x200U;
    registered.bytes.resize(registered.info.image_size);
    CHECK(memory.MapRegion(registered.guest_base, registered.bytes.data(),
              registered.bytes.size(),
              aml_asi::kGuestMemoryRead | aml_asi::kGuestMemoryExecute) ==
          aml_asi::GuestMemoryError::None);
    CHECK(module_context.RegisterMappedModule(
              "registered.dll", registered, &memory) ==
          aml_asi::Win32ModuleRegistrationStatus::Success);

    aml_asi::PeMappedImage alpha{};
    alpha.guest_base = 0x10000000U;
    alpha.info.machine = 0x014cU;
    alpha.info.characteristics = 0x2000U;
    alpha.info.image_size = 0x2000U;
    alpha.info.headers_size = 0x200U;
    alpha.bytes.resize(alpha.info.image_size);
    aml_asi::PeImportSymbol alpha_beta{};
    alpha_beta.library_name = "beta.dll";
    alpha.imports.push_back(alpha_beta);

    aml_asi::PeMappedImage beta{};
    beta.guest_base = 0x11000000U;
    beta.info.machine = 0x014cU;
    beta.info.characteristics = 0x2000U;
    beta.info.image_size = 0x2000U;
    beta.info.headers_size = 0x200U;
    beta.bytes.resize(beta.info.image_size);
    aml_asi::PeImportSymbol beta_kernel{};
    beta_kernel.library_name = "kernel32.dll";
    beta.imports.push_back(beta_kernel);

    const aml_asi::Win32DependencyImage candidates[] = {
        {"alpha.dll", &alpha},
        {"Beta.DLL", &beta},
    };
    std::vector<std::size_t> order{99U};
    CHECK(module_context.BuildDependencyLoadOrder(
              root, candidates, 2U, &order) ==
          aml_asi::Win32DependencyPlanStatus::Success);
    CHECK(order.size() == 2U);
    CHECK(order[0] == 1U);
    CHECK(order[1] == 0U);

    // Already registered PE modules and built kernel32 thunks need no catalog entries.
    CHECK(module_context.UnregisterMappedModule(registered.guest_base));
    CHECK(memory.UnmapRegion(registered.guest_base) ==
          aml_asi::GuestMemoryError::None);
    CHECK(thunk_table.Unmap(&memory) == aml_asi::GuestApiThunkError::None);
    return true;
}

bool TestDependencyLoaderMapsAndRegistersInDependencyOrder() {
    aml_asi::Win32ThreadContext thread_context;
    aml_asi::Win32ModuleContext module_context(nullptr, &thread_context);
    aml_asi::X86GuestMemory memory;

    aml_asi::PeMappedImage root{};
    root.guest_base = 0x00400000U;
    root.info.machine = 0x014cU;
    root.info.characteristics = 0x2000U;
    root.info.image_size = 0x1000U;
    root.info.headers_size = 0x200U;
    root.bytes.resize(root.info.image_size);
    aml_asi::PeImportSymbol root_alpha{};
    root_alpha.library_name = "alpha.dll";
    root.imports.push_back(root_alpha);

    aml_asi::PeMappedImage alpha = MakeMappableDependencyDll(0x10000000U);
    aml_asi::PeImportSymbol alpha_beta{};
    alpha_beta.library_name = "beta.dll";
    alpha.imports.push_back(alpha_beta);
    aml_asi::PeMappedImage beta = MakeMappableDependencyDll(0x11000000U);
    const aml_asi::Win32DependencyImage candidates[] = {
        {"alpha.dll", &alpha},
        {"beta.dll", &beta},
    };

    const aml_asi::Win32DependencyLoadResult result =
        module_context.MapAndRegisterDependencies(root, candidates, 2U, &memory);
    CHECK(result.status == aml_asi::Win32DependencyLoadStatus::Success);
    CHECK(result.plan_status == aml_asi::Win32DependencyPlanStatus::Success);
    CHECK(result.loaded_module_count == 2U);
    CHECK(module_context.GetMappedModuleCount() == 2U);
    CHECK(module_context.GetModuleHandleA("beta.dll") == beta.guest_base);
    CHECK(module_context.GetModuleHandleA("ALPHA.DLL") == alpha.guest_base);
    CHECK(memory.GetRegionCount() == 6U);

    // Explicit cleanup follows the required unregister-before-unmap order.
    CHECK(module_context.UnregisterMappedModule(alpha.guest_base));
    CHECK(aml_asi::UnmapPe32ImageFromGuestMemory(alpha, &memory) ==
          aml_asi::GuestMemoryError::None);
    CHECK(module_context.UnregisterMappedModule(beta.guest_base));
    CHECK(aml_asi::UnmapPe32ImageFromGuestMemory(beta, &memory) ==
          aml_asi::GuestMemoryError::None);
    CHECK(module_context.GetMappedModuleCount() == 0U);
    CHECK(memory.GetRegionCount() == 0U);
    return true;
}

bool TestDependencyLoaderRollsBackAfterMappingFailure() {
    aml_asi::Win32ThreadContext thread_context;
    aml_asi::Win32ModuleContext module_context(nullptr, &thread_context);
    aml_asi::X86GuestMemory memory;

    aml_asi::PeMappedImage root{};
    root.guest_base = 0x00400000U;
    root.info.machine = 0x014cU;
    root.info.characteristics = 0x2000U;
    root.info.image_size = 0x1000U;
    root.info.headers_size = 0x200U;
    root.bytes.resize(root.info.image_size);
    aml_asi::PeImportSymbol root_alpha{};
    root_alpha.library_name = "alpha.dll";
    root.imports.push_back(root_alpha);

    aml_asi::PeMappedImage alpha = MakeMappableDependencyDll(0x10000000U);
    aml_asi::PeImportSymbol alpha_beta{};
    alpha_beta.library_name = "beta.dll";
    alpha.imports.push_back(alpha_beta);
    aml_asi::PeMappedImage beta = MakeMappableDependencyDll(0x11000000U);
    const aml_asi::Win32DependencyImage candidates[] = {
        {"alpha.dll", &alpha},
        {"beta.dll", &beta},
    };

    // An unrelated mapping blocks alpha; beta must be removed during rollback.
    CHECK(memory.MapZeroed(alpha.guest_base, 0x400U,
                           aml_asi::kGuestMemoryRead) ==
          aml_asi::GuestMemoryError::None);
    const aml_asi::Win32DependencyLoadResult result =
        module_context.MapAndRegisterDependencies(root, candidates, 2U, &memory);
    CHECK(result.status == aml_asi::Win32DependencyLoadStatus::ImageMappingFailed);
    CHECK(result.memory_error == aml_asi::GuestMemoryError::Overlap);
    CHECK(result.loaded_module_count == 1U);
    CHECK(result.rollback_memory_error == aml_asi::GuestMemoryError::None);
    CHECK(!result.rollback_registry_error);
    CHECK(result.failed_candidate_index == 0U);
    CHECK(module_context.GetMappedModuleCount() == 0U);
    CHECK(memory.GetRegionCount() == 1U);
    aml_asi::GuestMemoryRegionInfo remaining{};
    CHECK(memory.GetRegionInfo(0U, &remaining));
    CHECK(remaining.base == alpha.guest_base);
    return true;
}

bool TestDependencyLoaderRollsBackAfterRegistrationFailure() {
    aml_asi::Win32ThreadContext thread_context;
    aml_asi::Win32ModuleContext module_context(nullptr, &thread_context);
    aml_asi::X86GuestMemory memory;

    aml_asi::PeMappedImage root{};
    root.guest_base = 0x00400000U;
    root.info.machine = 0x014cU;
    root.info.characteristics = 0x2000U;
    root.info.image_size = 0x1000U;
    root.info.headers_size = 0x200U;
    root.bytes.resize(root.info.image_size);
    aml_asi::PeImportSymbol root_alpha{};
    root_alpha.library_name = "alpha.dll";
    root.imports.push_back(root_alpha);

    aml_asi::PeMappedImage alpha = MakeMappableDependencyDll(0x10000000U);
    aml_asi::PeImportSymbol alpha_beta{};
    alpha_beta.library_name = "beta.dll";
    alpha.imports.push_back(alpha_beta);
    // Export metadata without an export directory is rejected by the registry.
    alpha.exports.push_back(aml_asi::PeExportSymbol{});
    aml_asi::PeMappedImage beta = MakeMappableDependencyDll(0x11000000U);
    const aml_asi::Win32DependencyImage candidates[] = {
        {"alpha.dll", &alpha},
        {"beta.dll", &beta},
    };

    const aml_asi::Win32DependencyLoadResult result =
        module_context.MapAndRegisterDependencies(root, candidates, 2U, &memory);
    CHECK(result.status ==
          aml_asi::Win32DependencyLoadStatus::ModuleRegistrationFailed);
    CHECK(result.registration_status ==
          aml_asi::Win32ModuleRegistrationStatus::InvalidImage);
    CHECK(result.loaded_module_count == 1U);
    CHECK(result.rollback_memory_error == aml_asi::GuestMemoryError::None);
    CHECK(!result.rollback_registry_error);
    CHECK(result.failed_candidate_index == 0U);
    CHECK(module_context.GetMappedModuleCount() == 0U);
    CHECK(memory.GetRegionCount() == 0U);
    return true;
}

bool TestDependencyPlannerRejectsMissingCyclesAndAmbiguousCatalogs() {
    aml_asi::Win32ThreadContext thread_context;
    aml_asi::Win32ModuleContext module_context(nullptr, &thread_context);

    aml_asi::PeMappedImage root{};
    root.guest_base = 0x00400000U;
    root.info.machine = 0x014cU;
    root.info.characteristics = 0x2000U;
    root.info.image_size = 0x1000U;
    root.info.headers_size = 0x200U;
    root.bytes.resize(root.info.image_size);
    aml_asi::PeImportSymbol root_import{};
    root_import.library_name = "alpha.dll";
    root.imports.push_back(root_import);

    aml_asi::PeMappedImage alpha{};
    alpha.guest_base = 0x10000000U;
    alpha.info.machine = 0x014cU;
    alpha.info.characteristics = 0x2000U;
    alpha.info.image_size = 0x2000U;
    alpha.info.headers_size = 0x200U;
    alpha.bytes.resize(alpha.info.image_size);
    aml_asi::PeMappedImage beta{};
    beta.guest_base = 0x11000000U;
    beta.info.machine = 0x014cU;
    beta.info.characteristics = 0x2000U;
    beta.info.image_size = 0x2000U;
    beta.info.headers_size = 0x200U;
    beta.bytes.resize(beta.info.image_size);
    aml_asi::PeImportSymbol alpha_beta{};
    alpha_beta.library_name = "beta.dll";
    alpha.imports.push_back(alpha_beta);
    aml_asi::PeImportSymbol beta_alpha{};
    beta_alpha.library_name = "alpha.dll";
    beta.imports.push_back(beta_alpha);

    std::vector<std::size_t> order{77U};
    const aml_asi::Win32DependencyImage missing_catalog[] = {
        {"alpha.dll", &alpha},
    };
    CHECK(module_context.BuildDependencyLoadOrder(
              root, missing_catalog, 1U, &order) ==
          aml_asi::Win32DependencyPlanStatus::MissingModule);
    CHECK(order.size() == 1U && order[0] == 77U);

    const aml_asi::Win32DependencyImage cycle_catalog[] = {
        {"alpha.dll", &alpha},
        {"beta.dll", &beta},
    };
    CHECK(module_context.BuildDependencyLoadOrder(
              root, cycle_catalog, 2U, &order) ==
          aml_asi::Win32DependencyPlanStatus::CyclicDependency);
    CHECK(order.size() == 1U && order[0] == 77U);

    const aml_asi::Win32DependencyImage duplicate_catalog[] = {
        {"alpha.dll", &alpha},
        {"ALPHA.DLL", &beta},
    };
    CHECK(module_context.BuildDependencyLoadOrder(
              root, duplicate_catalog, 2U, &order) ==
          aml_asi::Win32DependencyPlanStatus::DuplicateModule);
    CHECK(order.size() == 1U && order[0] == 77U);

    CHECK(module_context.BuildDependencyLoadOrder(
              root, cycle_catalog, 257U, &order) ==
          aml_asi::Win32DependencyPlanStatus::CapacityExceeded);

    aml_asi::PeMappedImage invalid_candidate = alpha;
    invalid_candidate.info.machine = 0x8664U;  // PE32+ guest is outside this planner.
    const aml_asi::Win32DependencyImage invalid_catalog[] = {
        {"invalid.dll", &invalid_candidate},
    };
    aml_asi::PeMappedImage invalid_root = root;
    invalid_root.imports.clear();
    aml_asi::PeImportSymbol invalid_root_import{};
    invalid_root_import.library_name = "invalid.dll";
    invalid_root.imports.push_back(invalid_root_import);
    CHECK(module_context.BuildDependencyLoadOrder(
              invalid_root, invalid_catalog, 1U, &order) ==
          aml_asi::Win32DependencyPlanStatus::InvalidArgument);
    CHECK(order.size() == 1U && order[0] == 77U);

    CHECK(module_context.BuildDependencyLoadOrder(
              root, nullptr, 0U, nullptr) ==
          aml_asi::Win32DependencyPlanStatus::InvalidArgument);
    CHECK(std::string(aml_asi::Win32DependencyPlanStatusName(
              aml_asi::Win32DependencyPlanStatus::CyclicDependency)) ==
          "cyclic DLL dependency is unsupported");
    return true;
}

bool TestWin32TebInitializesGuestLayoutTlsAndFsState() {
    aml_asi::X86GuestMemory memory;
    CHECK(memory.MapZeroed(0x71000000U, 0x10000U,
                           aml_asi::kGuestMemoryRead |
                               aml_asi::kGuestMemoryWrite) ==
          aml_asi::GuestMemoryError::None);
    CHECK(memory.MapZeroed(0x7ffdc000U, 0x1000U,
                           aml_asi::kGuestMemoryRead) ==
          aml_asi::GuestMemoryError::None);
    CHECK(memory.MapZeroed(0x6ff00000U, 0x1000U,
                           aml_asi::kGuestMemoryRead |
                               aml_asi::kGuestMemoryWrite) ==
          aml_asi::GuestMemoryError::None);

    aml_asi::Win32ThreadContext thread_context(0x11223344U, 0x55667788U);
    aml_asi::Win32TebContext teb(
        &memory, &thread_context, 0x12345678U,
        0x7ffde000U, 0x7ffdd000U,
        0x71010000U, 0x71000000U, 0x7ffdc000U);

    CHECK(teb.Initialize() == aml_asi::Win32TebStatus::Success);
    CHECK(teb.IsInitialized());
    CHECK(teb.Initialize() == aml_asi::Win32TebStatus::AlreadyInitialized);

    const auto read_u32 = [&](std::uint32_t address,
                              std::uint32_t* out_value) {
        std::uint8_t bytes[4U]{};
        if (out_value == nullptr ||
            memory.ReadBytes(address, bytes, sizeof(bytes)) !=
                aml_asi::GuestMemoryError::None) {
            return false;
        }
        *out_value = LoadU32(bytes);
        return true;
    };

    std::uint32_t value = 0U;
    CHECK(read_u32(0x7ffde000U + 0x00U, &value) && value == 0xffffffffU);
    CHECK(read_u32(0x7ffde000U + 0x04U, &value) && value == 0x71010000U);
    CHECK(read_u32(0x7ffde000U + 0x08U, &value) && value == 0x71000000U);
    CHECK(read_u32(0x7ffde000U + aml_asi::kWin32Teb32SelfOffset, &value) &&
          value == 0x7ffde000U);
    CHECK(read_u32(
        0x7ffde000U + aml_asi::kWin32Teb32ClientProcessIdOffset, &value) &&
          value == 0x12345678U);
    CHECK(read_u32(
        0x7ffde000U + aml_asi::kWin32Teb32ClientThreadIdOffset, &value) &&
          value == 0x55667788U);
    CHECK(read_u32(0x7ffde000U + aml_asi::kWin32Teb32TlsVectorOffset, &value) &&
          value == 0x7ffdd000U);
    CHECK(read_u32(0x7ffde000U + aml_asi::kWin32Teb32PebOffset, &value) &&
          value == 0x7ffdc000U);
    CHECK(read_u32(0x7ffde000U + aml_asi::kWin32Teb32LastErrorOffset, &value) &&
          value == 0x11223344U);

    std::uint32_t tls_block = 0xffffffffU;
    CHECK(teb.GetStaticTlsBlock(0U, &tls_block) && tls_block == 0U);
    CHECK(teb.SetStaticTlsBlock(3U, 0x6ff00000U));
    CHECK(teb.GetStaticTlsBlock(3U, &tls_block) &&
          tls_block == 0x6ff00000U);
    CHECK(!teb.SetStaticTlsBlock(
        aml_asi::kWin32Teb32StaticTlsCapacity, 0x6ff00000U));
    CHECK(!teb.SetStaticTlsBlock(0U, 0x6fe00000U));

    // Guest code may update FS:[0x34] directly; GetLastError must observe it.
    const std::uint8_t guest_error[4U] = {0xddU, 0xccU, 0xbbU, 0xaaU};
    CHECK(memory.WriteBytes(
              0x7ffde000U + aml_asi::kWin32Teb32LastErrorOffset,
              guest_error, sizeof(guest_error)) ==
          aml_asi::GuestMemoryError::None);
    CHECK(thread_context.GetLastError() == 0xaabbccddU);

    CHECK(thread_context.SetLastError(0xdeadbeefU));
    CHECK(read_u32(
        0x7ffde000U + aml_asi::kWin32Teb32LastErrorOffset, &value) &&
          value == 0xdeadbeefU);

    aml_asi::X86SegmentRegisterState fs{};
    CHECK(teb.GetFsSegmentState(&fs));
    CHECK(fs.selector == aml_asi::kWin32Teb32DefaultFsSelector);
    CHECK(fs.attributes == 0x04f3U);
    CHECK(fs.base == 0x7ffde000U);
    CHECK(fs.limit == aml_asi::kWin32Teb32Size - 1U);

    aml_asi::DllMainCallOptions options{};
    options.initial_segments.cs.selector = 0x1bU;
    CHECK(teb.ApplyToDllMainOptions(&options));
    CHECK(options.initial_segments.fs.selector == fs.selector);
    CHECK(options.initial_segments.fs.base == fs.base);
    CHECK(options.initial_segments.fs.limit == fs.limit);
    CHECK(options.initial_segments.cs.selector == 0x1bU);
    CHECK(!teb.ApplyToDllMainOptions(nullptr));

    CHECK(teb.Destroy() == aml_asi::Win32TebStatus::Success);
    CHECK(!teb.IsInitialized());
    CHECK(thread_context.GetLastError() == 0xdeadbeefU);
    CHECK(!memory.IsAddressMapped(0x7ffde000U, aml_asi::kWin32Teb32Size));
    CHECK(!memory.IsAddressMapped(
        0x7ffdd000U, aml_asi::kGuestMemoryPageSize));
    CHECK(memory.IsAddressMapped(0x71000000U, 0x10000U));
    CHECK(memory.IsAddressMapped(0x7ffdc000U, 0x1000U));
    CHECK(memory.IsAddressMapped(0x6ff00000U, 0x1000U));

    CHECK(memory.UnmapRegion(0x6ff00000U) ==
          aml_asi::GuestMemoryError::None);
    CHECK(memory.UnmapRegion(0x7ffdc000U) ==
          aml_asi::GuestMemoryError::None);
    CHECK(memory.UnmapRegion(0x71000000U) ==
          aml_asi::GuestMemoryError::None);
    return true;
}

bool TestWin32TebFsGetterResetsOutputOnFailure() {
    aml_asi::X86GuestMemory memory;
    aml_asi::Win32ThreadContext thread_context(0U, 306U);
    aml_asi::Win32TebContext teb(
        &memory, &thread_context, 33U, 0x51100000U, 0x51101000U,
        0x62100000U, 0x620f0000U);

    // A TEB that has not been initialized must not preserve stale FS state.
    aml_asi::X86SegmentRegisterState fs{0x1111U, 0x2222U, 0x33334444U,
                                         0x55556666U};
    CHECK(!teb.GetFsSegmentState(&fs));
    CHECK(fs.selector == 0U);
    CHECK(fs.attributes == 0U);
    CHECK(fs.base == 0U);
    CHECK(fs.limit == 0U);

    CHECK(teb.Initialize() == aml_asi::Win32TebStatus::Success);
    CHECK(teb.GetFsSegmentState(&fs));
    CHECK(fs.selector == aml_asi::kWin32Teb32DefaultFsSelector);
    CHECK(fs.base == teb.GetTebAddress());

    CHECK(teb.Destroy() == aml_asi::Win32TebStatus::Success);

    // The same zero-on-failure contract applies after teardown.
    fs = aml_asi::X86SegmentRegisterState{
        0xaaaaU, 0xbbbbU, 0xccccccccU, 0xddddddddU};
    CHECK(!teb.GetFsSegmentState(&fs));
    CHECK(fs.selector == 0U);
    CHECK(fs.attributes == 0U);
    CHECK(fs.base == 0U);
    CHECK(fs.limit == 0U);
    CHECK(memory.GetRegionCount() == 0U);
    return true;
}

bool TestWin32TebDestroyUnmapsProtectedMappingFragments() {
    aml_asi::X86GuestMemory memory;
    aml_asi::Win32ThreadContext thread_context(0U, 305U);
    aml_asi::Win32TebContext teb(
        &memory, &thread_context, 32U, 0x51200000U, 0x51201000U,
        0x62200000U, 0x621f0000U);
    CHECK(teb.Initialize() == aml_asi::Win32TebStatus::Success);
    CHECK(memory.GetRegionCount() == 2U);

    // Partial protection changes split each owned page into adjacent regions.
    aml_asi::GuestMemoryPermissions previous_teb_permissions = 0U;
    CHECK(memory.ProtectRange(
              teb.GetTebAddress() + aml_asi::kGuestMemoryPageSize / 2U,
              aml_asi::kGuestMemoryPageSize / 2U,
              aml_asi::kGuestMemoryRead,
              &previous_teb_permissions) == aml_asi::GuestMemoryError::None);
    aml_asi::GuestMemoryPermissions previous_tls_permissions = 0U;
    CHECK(memory.ProtectRange(
              teb.GetStaticTlsVectorAddress() +
                  aml_asi::kGuestMemoryPageSize / 2U,
              aml_asi::kGuestMemoryPageSize / 2U,
              aml_asi::kGuestMemoryRead,
              &previous_tls_permissions) == aml_asi::GuestMemoryError::None);

    CHECK(memory.GetRegionCount() > 2U);
    CHECK(teb.Destroy() == aml_asi::Win32TebStatus::Success);
    CHECK(!memory.IsAddressMapped(
        0x51200000U, aml_asi::kWin32Teb32Size));
    CHECK(!memory.IsAddressMapped(
        0x51201000U, aml_asi::kGuestMemoryPageSize));
    CHECK(memory.GetRegionCount() == 0U);
    CHECK(thread_context.GetLastError() == 0U);
    return true;
}

bool TestWin32TebRejectsInvalidRangesAndDuplicateThreadBinding() {
    aml_asi::X86GuestMemory memory;
    aml_asi::Win32ThreadContext thread_context(7U, 9U);

    aml_asi::Win32TebContext invalid_overlap(
        &memory, &thread_context, 3U,
        0x7ffde000U, 0x7ffde000U,
        0x71010000U, 0x71000000U);
    CHECK(invalid_overlap.Initialize() ==
          aml_asi::Win32TebStatus::InvalidArgument);
    CHECK(memory.GetRegionCount() == 0U);

    CHECK(memory.MapZeroed(0x71000000U, 0x10000U,
                           aml_asi::kGuestMemoryRead |
                               aml_asi::kGuestMemoryWrite) ==
          aml_asi::GuestMemoryError::None);

    aml_asi::Win32TebContext first(
        &memory, &thread_context, 3U,
        0x7ffde000U, 0x7ffdd000U,
        0x71010000U, 0x71000000U);
    CHECK(first.Initialize() == aml_asi::Win32TebStatus::Success);
    CHECK(memory.GetRegionCount() == 3U);

    // A thread context can be bound to only one guest TEB at a time.
    aml_asi::Win32TebContext second(
        &memory, &thread_context, 3U,
        0x7ffdc000U, 0x7ffdb000U,
        0x71010000U, 0x71000000U);
    CHECK(second.Initialize() == aml_asi::Win32TebStatus::ThreadBindingFailed);
    CHECK(!second.IsInitialized());
    CHECK(memory.GetRegionCount() == 3U);
    CHECK(first.IsInitialized());
    CHECK(first.Destroy() == aml_asi::Win32TebStatus::Success);
    CHECK(memory.UnmapRegion(0x71000000U) ==
          aml_asi::GuestMemoryError::None);
    CHECK(memory.GetRegionCount() == 0U);
    return true;
}




aml_asi::PeMappedImage MakeTlsTestDll(std::uint32_t guest_base) {
    aml_asi::PeMappedImage image = MakeMappableDependencyDll(guest_base);
    image.info.tls_directory.rva = 0x2080U;
    image.info.tls_directory.size = 24U;
    image.tls.template_start_rva = 0x2200U;
    image.tls.template_end_rva = 0x2205U;
    image.tls.index_rva = 0x2300U;
    image.tls.size_of_zero_fill = 3U;
    image.tls.characteristics = 0x00300000U;  // Four-byte TLS alignment.
    return image;
}

bool PrepareTlsTestImage(aml_asi::X86GuestMemory* memory,
                         const aml_asi::PeMappedImage& image,
                         std::uint32_t original_index) {
    if (memory == nullptr ||
        aml_asi::MapPe32ImageIntoGuestMemory(image, memory) !=
            aml_asi::GuestMemoryError::None) {
        return false;
    }
    const std::uint8_t template_bytes[5U] = {
        0x11U, 0x22U, 0x33U, 0x44U, 0x55U
    };
    std::uint8_t index_bytes[sizeof(std::uint32_t)]{};
    StoreU32(original_index, index_bytes);
    return memory->WriteBytes(image.guest_base + 0x2200U,
                              template_bytes, sizeof(template_bytes)) ==
               aml_asi::GuestMemoryError::None &&
           memory->WriteBytes(image.guest_base + 0x2300U,
                              index_bytes, sizeof(index_bytes)) ==
               aml_asi::GuestMemoryError::None;
}

bool TestWin32StaticTlsManagerResetsIndexOutputsOnFailure() {
    aml_asi::X86GuestMemory memory;
    aml_asi::Win32StaticTlsManager manager(
        &memory, 0x68000000U, 0x68100000U);
    aml_asi::Win32StaticTlsManager unavailable_manager(nullptr);

    // Failed lookups always replace the caller's previous index.
    std::uint32_t index = 17U;
    CHECK(!manager.GetModuleIndex(0U, &index));
    CHECK(index == 0xffffffffU);
    index = 18U;
    CHECK(!manager.GetModuleIndex(0x44000000U, &index));
    CHECK(index == 0xffffffffU);

    // Registration failures use the same TLS_OUT_OF_INDEXES sentinel.
    const aml_asi::PeMappedImage invalid_image{};
    index = 19U;
    CHECK(manager.RegisterModule(invalid_image, &index) ==
          aml_asi::Win32StaticTlsStatus::InvalidImage);
    CHECK(index == 0xffffffffU);
    index = 20U;
    CHECK(unavailable_manager.RegisterModule(invalid_image, &index) ==
          aml_asi::Win32StaticTlsStatus::InvalidArgument);
    CHECK(index == 0xffffffffU);

    const aml_asi::PeMappedImage image = MakeTlsTestDll(0x44000000U);
    CHECK(PrepareTlsTestImage(&memory, image, 0xdecafbadU));
    index = 21U;
    CHECK(manager.RegisterModule(image, &index) ==
          aml_asi::Win32StaticTlsStatus::Success);
    CHECK(index == 0U);

    // Duplicate registration fails without leaking the successful index.
    index = 22U;
    CHECK(manager.RegisterModule(image, &index) ==
          aml_asi::Win32StaticTlsStatus::DuplicateModule);
    CHECK(index == 0xffffffffU);

    index = 23U;
    CHECK(!manager.GetModuleIndex(image.guest_base + 0x1000U, &index));
    CHECK(index == 0xffffffffU);
    CHECK(manager.GetModuleIndex(image.guest_base, &index));
    CHECK(index == 0U);

    CHECK(manager.UnregisterModule(image.guest_base) ==
          aml_asi::Win32StaticTlsStatus::Success);
    index = 24U;
    CHECK(!manager.GetModuleIndex(image.guest_base, &index));
    CHECK(index == 0xffffffffU);

    CHECK(aml_asi::UnmapPe32ImageFromGuestMemory(image, &memory) ==
          aml_asi::GuestMemoryError::None);
    CHECK(memory.GetRegionCount() == 0U);
    return true;
}

bool TestWin32StaticTlsManagerAllocatesModulesForEveryThread() {
    aml_asi::X86GuestMemory memory;
    const auto rw = aml_asi::kGuestMemoryRead | aml_asi::kGuestMemoryWrite;
    CHECK(memory.MapZeroed(0x71000000U, 0x10000U, rw) ==
          aml_asi::GuestMemoryError::None);
    CHECK(memory.MapZeroed(0x72000000U, 0x10000U, rw) ==
          aml_asi::GuestMemoryError::None);
    CHECK(memory.MapZeroed(0x73000000U, 0x10000U, rw) ==
          aml_asi::GuestMemoryError::None);

    aml_asi::Win32ThreadContext thread_context_one(0U, 11U);
    aml_asi::Win32ThreadContext thread_context_two(0U, 12U);
    aml_asi::Win32ThreadContext thread_context_three(0U, 13U);
    aml_asi::Win32TebContext teb_one(
        &memory, &thread_context_one, 1U,
        0x7ffde000U, 0x7ffdd000U, 0x71010000U, 0x71000000U);
    aml_asi::Win32TebContext teb_two(
        &memory, &thread_context_two, 1U,
        0x7ffdc000U, 0x7ffdb000U, 0x72010000U, 0x72000000U);
    aml_asi::Win32TebContext teb_three(
        &memory, &thread_context_three, 1U,
        0x7ffd8000U, 0x7ffd7000U, 0x73010000U, 0x73000000U);
    CHECK(teb_one.Initialize() == aml_asi::Win32TebStatus::Success);
    CHECK(teb_two.Initialize() == aml_asi::Win32TebStatus::Success);
    CHECK(teb_three.Initialize() == aml_asi::Win32TebStatus::Success);

    const std::uint32_t original_index = 0xdecafbadU;
    const aml_asi::PeMappedImage image = MakeTlsTestDll(0x40000000U);
    CHECK(PrepareTlsTestImage(&memory, image, original_index));

    aml_asi::Win32StaticTlsManager tls_manager(
        &memory, 0x68000000U, 0x68100000U);
    CHECK(tls_manager.RegisterThread(&teb_one) ==
          aml_asi::Win32StaticTlsStatus::Success);
    CHECK(tls_manager.RegisterThread(&teb_two) ==
          aml_asi::Win32StaticTlsStatus::Success);
    CHECK(tls_manager.GetThreadCount() == 2U);
    CHECK(tls_manager.RegisterThread(&teb_one) ==
          aml_asi::Win32StaticTlsStatus::DuplicateThread);

    std::uint32_t tls_index = 0xffffffffU;
    CHECK(tls_manager.RegisterModule(image, &tls_index) ==
          aml_asi::Win32StaticTlsStatus::Success);
    CHECK(tls_index == 0U);
    CHECK(tls_manager.GetModuleCount() == 1U);
    std::uint32_t looked_up_index = 99U;
    CHECK(tls_manager.GetModuleIndex(image.guest_base, &looked_up_index));
    CHECK(looked_up_index == tls_index);

    std::uint8_t index_bytes[sizeof(std::uint32_t)]{};
    CHECK(memory.ReadBytes(image.guest_base + 0x2300U,
                           index_bytes, sizeof(index_bytes)) ==
          aml_asi::GuestMemoryError::None);
    CHECK(LoadU32(index_bytes) == tls_index);

    std::uint32_t block_one = 0U;
    std::uint32_t block_two = 0U;
    CHECK(teb_one.GetStaticTlsBlock(tls_index, &block_one));
    CHECK(teb_two.GetStaticTlsBlock(tls_index, &block_two));
    CHECK(block_one != 0U && block_two != 0U && block_one != block_two);
    CHECK((block_one & 3U) == 0U && (block_two & 3U) == 0U);

    const auto check_tls_block = [&](std::uint32_t block) {
        std::uint8_t bytes[8U]{};
        const std::uint8_t expected[5U] = {
            0x11U, 0x22U, 0x33U, 0x44U, 0x55U
        };
        if (memory.ReadBytes(block, bytes, sizeof(bytes)) !=
            aml_asi::GuestMemoryError::None) {
            return false;
        }
        return std::memcmp(bytes, expected, sizeof(expected)) == 0 &&
               bytes[5U] == 0U && bytes[6U] == 0U && bytes[7U] == 0U;
    };
    CHECK(check_tls_block(block_one));
    CHECK(check_tls_block(block_two));

    // A thread registered after module load receives its own initialized block.
    CHECK(tls_manager.RegisterThread(&teb_three) ==
          aml_asi::Win32StaticTlsStatus::Success);
    CHECK(tls_manager.GetThreadCount() == 3U);
    std::uint32_t block_three = 0U;
    CHECK(teb_three.GetStaticTlsBlock(tls_index, &block_three));
    CHECK(block_three != 0U && block_three != block_one &&
          block_three != block_two);
    CHECK(check_tls_block(block_three));

    CHECK(tls_manager.RegisterModule(image, &looked_up_index) ==
          aml_asi::Win32StaticTlsStatus::DuplicateModule);
    CHECK(tls_manager.UnregisterModule(image.guest_base) ==
          aml_asi::Win32StaticTlsStatus::Success);
    CHECK(tls_manager.GetModuleCount() == 0U);
    CHECK(!memory.IsAddressMapped(block_one, 1U));
    CHECK(!memory.IsAddressMapped(block_two, 1U));
    CHECK(!memory.IsAddressMapped(block_three, 1U));

    for (aml_asi::Win32TebContext* teb :
         {&teb_one, &teb_two, &teb_three}) {
        std::uint32_t block = 0xffffffffU;
        CHECK(teb->GetStaticTlsBlock(tls_index, &block) && block == 0U);
    }
    CHECK(memory.ReadBytes(image.guest_base + 0x2300U,
                           index_bytes, sizeof(index_bytes)) ==
          aml_asi::GuestMemoryError::None);
    CHECK(LoadU32(index_bytes) == original_index);

    CHECK(tls_manager.UnregisterThread(&teb_one) ==
          aml_asi::Win32StaticTlsStatus::Success);
    CHECK(tls_manager.UnregisterThread(&teb_two) ==
          aml_asi::Win32StaticTlsStatus::Success);
    CHECK(tls_manager.UnregisterThread(&teb_three) ==
          aml_asi::Win32StaticTlsStatus::Success);
    CHECK(tls_manager.GetThreadCount() == 0U);
    CHECK(teb_one.Destroy() == aml_asi::Win32TebStatus::Success);
    CHECK(teb_two.Destroy() == aml_asi::Win32TebStatus::Success);
    CHECK(teb_three.Destroy() == aml_asi::Win32TebStatus::Success);
    CHECK(aml_asi::UnmapPe32ImageFromGuestMemory(image, &memory) ==
          aml_asi::GuestMemoryError::None);
    CHECK(memory.UnmapRegion(0x71000000U) ==
          aml_asi::GuestMemoryError::None);
    CHECK(memory.UnmapRegion(0x72000000U) ==
          aml_asi::GuestMemoryError::None);
    CHECK(memory.UnmapRegion(0x73000000U) ==
          aml_asi::GuestMemoryError::None);
    return true;
}

bool TestWin32StaticTlsManagerUnmapsProtectedTlsBlocks() {
    aml_asi::X86GuestMemory memory;
    const auto rw = aml_asi::kGuestMemoryRead | aml_asi::kGuestMemoryWrite;
    CHECK(memory.MapZeroed(0x74000000U, 0x10000U, rw) ==
          aml_asi::GuestMemoryError::None);
    CHECK(memory.MapZeroed(0x75000000U, 0x10000U, rw) ==
          aml_asi::GuestMemoryError::None);

    aml_asi::Win32ThreadContext first_context(0U, 31U);
    aml_asi::Win32ThreadContext second_context(0U, 32U);
    aml_asi::Win32TebContext first_teb(
        &memory, &first_context, 3U, 0x7ffde000U, 0x7ffdd000U,
        0x74010000U, 0x74000000U);
    aml_asi::Win32TebContext second_teb(
        &memory, &second_context, 3U, 0x7ffdc000U, 0x7ffdb000U,
        0x75010000U, 0x75000000U);
    CHECK(first_teb.Initialize() == aml_asi::Win32TebStatus::Success);
    CHECK(second_teb.Initialize() == aml_asi::Win32TebStatus::Success);

    const std::uint32_t original_index = 0x13572468U;
    const aml_asi::PeMappedImage image = MakeTlsTestDll(0x42000000U);
    CHECK(PrepareTlsTestImage(&memory, image, original_index));

    aml_asi::Win32StaticTlsManager manager(
        &memory, 0x68000000U, 0x68100000U);
    CHECK(manager.RegisterThread(&first_teb) ==
          aml_asi::Win32StaticTlsStatus::Success);
    CHECK(manager.RegisterThread(&second_teb) ==
          aml_asi::Win32StaticTlsStatus::Success);

    std::uint32_t tls_index = 0xffffffffU;
    CHECK(manager.RegisterModule(image, &tls_index) ==
          aml_asi::Win32StaticTlsStatus::Success);
    std::uint32_t first_block = 0U;
    std::uint32_t second_block = 0U;
    CHECK(first_teb.GetStaticTlsBlock(tls_index, &first_block));
    CHECK(second_teb.GetStaticTlsBlock(tls_index, &second_block));
    CHECK(first_block != 0U && second_block != 0U);

    // ProtectRange splits each owned TLS block without removing its bytes.
    aml_asi::GuestMemoryPermissions previous_first = 0U;
    CHECK(memory.ProtectRange(
              first_block + 4U, 4U, aml_asi::kGuestMemoryRead,
              &previous_first) == aml_asi::GuestMemoryError::None);
    CHECK(manager.UnregisterThread(&first_teb) ==
          aml_asi::Win32StaticTlsStatus::Success);
    CHECK(!memory.IsAddressMapped(first_block, 8U));
    std::uint32_t vector_block = 0xffffffffU;
    CHECK(first_teb.GetStaticTlsBlock(tls_index, &vector_block));
    CHECK(vector_block == 0U);

    aml_asi::GuestMemoryPermissions previous_second = 0U;
    CHECK(memory.ProtectRange(
              second_block + 4U, 4U, aml_asi::kGuestMemoryRead,
              &previous_second) == aml_asi::GuestMemoryError::None);
    CHECK(manager.UnregisterModule(image.guest_base) ==
          aml_asi::Win32StaticTlsStatus::Success);
    CHECK(!memory.IsAddressMapped(second_block, 8U));
    CHECK(manager.GetModuleCount() == 0U);
    CHECK(second_teb.GetStaticTlsBlock(tls_index, &vector_block));
    CHECK(vector_block == 0U);

    std::uint8_t index_bytes[sizeof(std::uint32_t)]{};
    CHECK(memory.ReadBytes(image.guest_base + 0x2300U,
                           index_bytes, sizeof(index_bytes)) ==
          aml_asi::GuestMemoryError::None);
    CHECK(LoadU32(index_bytes) == original_index);

    CHECK(manager.UnregisterThread(&second_teb) ==
          aml_asi::Win32StaticTlsStatus::Success);
    CHECK(first_teb.Destroy() == aml_asi::Win32TebStatus::Success);
    CHECK(second_teb.Destroy() == aml_asi::Win32TebStatus::Success);
    CHECK(aml_asi::UnmapPe32ImageFromGuestMemory(image, &memory) ==
          aml_asi::GuestMemoryError::None);
    CHECK(memory.UnmapRegion(0x74000000U) ==
          aml_asi::GuestMemoryError::None);
    CHECK(memory.UnmapRegion(0x75000000U) ==
          aml_asi::GuestMemoryError::None);
    CHECK(memory.GetRegionCount() == 0U);
    return true;
}

bool TestWin32StaticTlsManagerRollsBackPartialModuleAllocation() {
    aml_asi::X86GuestMemory memory;
    const auto rw = aml_asi::kGuestMemoryRead | aml_asi::kGuestMemoryWrite;
    CHECK(memory.MapZeroed(0x71000000U, 0x10000U, rw) ==
          aml_asi::GuestMemoryError::None);
    CHECK(memory.MapZeroed(0x72000000U, 0x10000U, rw) ==
          aml_asi::GuestMemoryError::None);

    aml_asi::Win32ThreadContext thread_context_one(0U, 21U);
    aml_asi::Win32ThreadContext thread_context_two(0U, 22U);
    aml_asi::Win32TebContext teb_one(
        &memory, &thread_context_one, 2U,
        0x7ffde000U, 0x7ffdd000U, 0x71010000U, 0x71000000U);
    aml_asi::Win32TebContext teb_two(
        &memory, &thread_context_two, 2U,
        0x7ffdc000U, 0x7ffdb000U, 0x72010000U, 0x72000000U);
    CHECK(teb_one.Initialize() == aml_asi::Win32TebStatus::Success);
    CHECK(teb_two.Initialize() == aml_asi::Win32TebStatus::Success);

    const std::uint32_t original_index = 0x1234abcdU;
    const aml_asi::PeMappedImage image = MakeTlsTestDll(0x41000000U);
    CHECK(PrepareTlsTestImage(&memory, image, original_index));

    // Exactly one eight-byte block fits; the second thread forces rollback.
    aml_asi::Win32StaticTlsManager tls_manager(
        &memory, 0x68000000U, 0x68000008U);
    CHECK(tls_manager.RegisterThread(&teb_one) ==
          aml_asi::Win32StaticTlsStatus::Success);
    CHECK(tls_manager.RegisterThread(&teb_two) ==
          aml_asi::Win32StaticTlsStatus::Success);

    std::uint32_t tls_index = 0xffffffffU;
    CHECK(tls_manager.RegisterModule(image, &tls_index) ==
          aml_asi::Win32StaticTlsStatus::AddressSpaceExhausted);
    CHECK(tls_manager.GetModuleCount() == 0U);
    CHECK(!memory.IsAddressMapped(0x68000000U, 1U));
    std::uint32_t block = 0xffffffffU;
    CHECK(teb_one.GetStaticTlsBlock(0U, &block) && block == 0U);
    CHECK(teb_two.GetStaticTlsBlock(0U, &block) && block == 0U);

    std::uint8_t index_bytes[sizeof(std::uint32_t)]{};
    CHECK(memory.ReadBytes(image.guest_base + 0x2300U,
                           index_bytes, sizeof(index_bytes)) ==
          aml_asi::GuestMemoryError::None);
    CHECK(LoadU32(index_bytes) == original_index);

    CHECK(tls_manager.UnregisterThread(&teb_one) ==
          aml_asi::Win32StaticTlsStatus::Success);
    CHECK(tls_manager.UnregisterThread(&teb_two) ==
          aml_asi::Win32StaticTlsStatus::Success);
    CHECK(teb_one.Destroy() == aml_asi::Win32TebStatus::Success);
    CHECK(teb_two.Destroy() == aml_asi::Win32TebStatus::Success);
    CHECK(aml_asi::UnmapPe32ImageFromGuestMemory(image, &memory) ==
          aml_asi::GuestMemoryError::None);
    CHECK(memory.UnmapRegion(0x71000000U) ==
          aml_asi::GuestMemoryError::None);
    CHECK(memory.UnmapRegion(0x72000000U) ==
          aml_asi::GuestMemoryError::None);
    return true;
}

bool TestWin32TebTlsGettersResetOutputsOnFailure() {
    aml_asi::X86GuestMemory memory;
    aml_asi::Win32ThreadContext thread_context(0U, 304U);
    aml_asi::Win32TebContext teb(
        &memory, &thread_context, 31U, 0x51300000U, 0x51301000U,
        0x62300000U, 0x622f0000U);

    // Uninitialized TEBs and out-of-range indices clear non-null outputs.
    std::uint32_t value = 0xaaaaaaaaU;
    CHECK(!teb.GetDynamicTlsValue(1U, &value));
    CHECK(value == 0U);
    std::uint32_t block = 0xbbbbbbbbU;
    CHECK(!teb.GetStaticTlsBlock(1U, &block));
    CHECK(block == 0U);

    CHECK(teb.Initialize() == aml_asi::Win32TebStatus::Success);
    value = 0xccccccccU;
    CHECK(!teb.GetDynamicTlsValue(
        aml_asi::kWin32Teb32DynamicTlsCapacity, &value));
    CHECK(value == 0U);
    block = 0xddddddddU;
    CHECK(!teb.GetStaticTlsBlock(
        aml_asi::kWin32Teb32StaticTlsCapacity, &block));
    CHECK(block == 0U);

    CHECK(teb.SetDynamicTlsValue(1U, 0x11223344U));
    CHECK(teb.SetDynamicTlsValue(64U, 0xaabbccddU));

    // Deny reads from the inline slots while leaving the TEB mapping alive.
    aml_asi::GuestMemoryPermissions previous_inline_permissions = 0U;
    CHECK(memory.ProtectRange(
              teb.GetTebAddress() + aml_asi::kWin32Teb32TlsSlotsOffset,
              aml_asi::kWin32Teb32TlsSlotsCount * sizeof(std::uint32_t),
              aml_asi::kGuestMemoryWrite,
              &previous_inline_permissions) == aml_asi::GuestMemoryError::None);
    value = 0xeeeeeeeeU;
    CHECK(!teb.GetDynamicTlsValue(1U, &value));
    CHECK(value == 0U);
    aml_asi::GuestMemoryPermissions ignored_inline_permissions = 0U;
    CHECK(memory.ProtectRange(
              teb.GetTebAddress() + aml_asi::kWin32Teb32TlsSlotsOffset,
              aml_asi::kWin32Teb32TlsSlotsCount * sizeof(std::uint32_t),
              previous_inline_permissions,
              &ignored_inline_permissions) == aml_asi::GuestMemoryError::None);

    // A malformed expansion pointer also leaves a deterministic output.
    std::uint8_t expansion_bytes[sizeof(std::uint32_t)]{};
    const std::uint32_t expansion_pointer =
        teb.GetTebAddress() + aml_asi::kWin32Teb32TlsExpansionSlotsOffset;
    CHECK(memory.ReadBytes(expansion_pointer, expansion_bytes,
                           sizeof(expansion_bytes)) ==
          aml_asi::GuestMemoryError::None);
    const std::uint32_t expansion_address = LoadU32(expansion_bytes);
    CHECK(expansion_address != 0U);
    std::uint8_t invalid_expansion[sizeof(std::uint32_t)]{};
    StoreU32(expansion_address + 1U, invalid_expansion);
    CHECK(memory.WriteBytes(expansion_pointer, invalid_expansion,
                            sizeof(invalid_expansion)) ==
          aml_asi::GuestMemoryError::None);
    value = 0xffffffffU;
    CHECK(!teb.GetDynamicTlsValue(64U, &value));
    CHECK(value == 0U);
    StoreU32(expansion_address, invalid_expansion);
    CHECK(memory.WriteBytes(expansion_pointer, invalid_expansion,
                            sizeof(invalid_expansion)) ==
          aml_asi::GuestMemoryError::None);

    // Deny reads from the static TLS vector to exercise its memory-failure path.
    aml_asi::GuestMemoryPermissions previous_vector_permissions = 0U;
    CHECK(memory.ProtectRange(
              teb.GetStaticTlsVectorAddress(), aml_asi::kGuestMemoryPageSize,
              aml_asi::kGuestMemoryWrite, &previous_vector_permissions) ==
          aml_asi::GuestMemoryError::None);
    block = 0xffffffffU;
    CHECK(!teb.GetStaticTlsBlock(0U, &block));
    CHECK(block == 0U);
    aml_asi::GuestMemoryPermissions ignored_vector_permissions = 0U;
    CHECK(memory.ProtectRange(
              teb.GetStaticTlsVectorAddress(), aml_asi::kGuestMemoryPageSize,
              previous_vector_permissions, &ignored_vector_permissions) ==
          aml_asi::GuestMemoryError::None);

    CHECK(teb.Destroy() == aml_asi::Win32TebStatus::Success);
    CHECK(memory.GetRegionCount() == 0U);
    return true;
}

bool TestWin32TebMirrorsInlineAndExpansionTlsSlots() {
    aml_asi::X86GuestMemory memory;
    aml_asi::Win32ThreadContext thread_context(0U, 301U);
    aml_asi::Win32TebContext teb(
        &memory, &thread_context, 30U, 0x51000000U, 0x51001000U,
        0x62000000U, 0x61ff0000U);
    CHECK(teb.Initialize() == aml_asi::Win32TebStatus::Success);

    const auto read_word = [&](std::uint32_t address,
                               std::uint32_t* out_value) {
        std::uint8_t bytes[sizeof(std::uint32_t)]{};
        if (out_value == nullptr ||
            memory.ReadBytes(address, bytes, sizeof(bytes)) !=
                aml_asi::GuestMemoryError::None) {
            return false;
        }
        *out_value = LoadU32(bytes);
        return true;
    };

    std::uint32_t value = 0U;
    CHECK(teb.GetDynamicTlsValue(0U, &value) && value == 0U);
    CHECK(teb.SetDynamicTlsValue(0U, 0x12345678U));
    CHECK(read_word(teb.GetTebAddress() +
                        aml_asi::kWin32Teb32TlsSlotsOffset,
                    &value));
    CHECK(value == 0x12345678U);

    CHECK(teb.SetDynamicTlsValue(63U, 0xabcdef01U));
    CHECK(read_word(teb.GetTebAddress() +
                        aml_asi::kWin32Teb32TlsSlotsOffset + 63U * 4U,
                    &value));
    CHECK(value == 0xabcdef01U);

    // The inline array is always present; expansion storage is lazy.
    CHECK(read_word(teb.GetTebAddress() +
                        aml_asi::kWin32Teb32TlsExpansionSlotsOffset,
                    &value));
    CHECK(value == 0U);

    CHECK(teb.SetDynamicTlsValue(64U, 0x11223344U));
    std::uint32_t expansion_address = 0U;
    CHECK(read_word(teb.GetTebAddress() +
                        aml_asi::kWin32Teb32TlsExpansionSlotsOffset,
                    &expansion_address));
    CHECK(expansion_address != 0U);
    CHECK(memory.IsMapped(expansion_address,
                          aml_asi::kWin32Teb32TlsExpansionSlotsSize,
                          aml_asi::kGuestMemoryRead |
                              aml_asi::kGuestMemoryWrite));
    CHECK(read_word(expansion_address, &value));
    CHECK(value == 0x11223344U);

    CHECK(teb.SetDynamicTlsValue(1087U, 0x55667788U));
    CHECK(read_word(expansion_address + 1023U * 4U, &value));
    CHECK(value == 0x55667788U);
    CHECK(teb.GetDynamicTlsValue(1087U, &value));
    CHECK(value == 0x55667788U);
    CHECK(!teb.GetDynamicTlsValue(1088U, &value));
    CHECK(!teb.SetDynamicTlsValue(1088U, 1U));

    CHECK(teb.ClearDynamicTlsValues());
    CHECK(teb.GetDynamicTlsValue(0U, &value) && value == 0U);
    CHECK(teb.GetDynamicTlsValue(64U, &value) && value == 0U);
    CHECK(teb.GetDynamicTlsValue(1087U, &value) && value == 0U);

    CHECK(teb.Destroy() == aml_asi::Win32TebStatus::Success);
    CHECK(memory.GetRegionCount() == 0U);
    return true;
}

bool TestWin32TebClearTlsValuesValidatesExpansionBeforeMutation() {
    aml_asi::X86GuestMemory memory;
    aml_asi::Win32ThreadContext thread_context(0U, 303U);
    aml_asi::Win32TebContext teb(
        &memory, &thread_context, 31U, 0x51100000U, 0x51101000U,
        0x62100000U, 0x620f0000U);
    CHECK(teb.Initialize() == aml_asi::Win32TebStatus::Success);
    CHECK(teb.SetDynamicTlsValue(1U, 0x11223344U));
    CHECK(teb.SetDynamicTlsValue(64U, 0xaabbccddU));

    std::uint8_t expansion_bytes[sizeof(std::uint32_t)]{};
    CHECK(memory.ReadBytes(
              teb.GetTebAddress() + aml_asi::kWin32Teb32TlsExpansionSlotsOffset,
              expansion_bytes, sizeof(expansion_bytes)) ==
          aml_asi::GuestMemoryError::None);
    const std::uint32_t expansion_address = LoadU32(expansion_bytes);
    CHECK(expansion_address != 0U);

    // A read-only expansion array must be rejected before inline values change.
    aml_asi::GuestMemoryPermissions previous_permissions = 0U;
    CHECK(memory.ProtectRange(
              expansion_address, aml_asi::kGuestMemoryPageSize,
              aml_asi::kGuestMemoryRead, &previous_permissions) ==
          aml_asi::GuestMemoryError::None);
    CHECK(!teb.ClearDynamicTlsValues());

    std::uint32_t value = 0U;
    CHECK(teb.GetDynamicTlsValue(1U, &value) && value == 0x11223344U);
    CHECK(teb.GetDynamicTlsValue(64U, &value) && value == 0xaabbccddU);

    aml_asi::GuestMemoryPermissions ignored_permissions = 0U;
    CHECK(memory.ProtectRange(
              expansion_address, aml_asi::kGuestMemoryPageSize,
              previous_permissions, &ignored_permissions) ==
          aml_asi::GuestMemoryError::None);
    CHECK(teb.ClearDynamicTlsValues());
    CHECK(teb.GetDynamicTlsValue(1U, &value) && value == 0U);
    CHECK(teb.GetDynamicTlsValue(64U, &value) && value == 0U);

    CHECK(teb.Destroy() == aml_asi::Win32TebStatus::Success);
    CHECK(memory.GetRegionCount() == 0U);
    return true;
}

bool TestWin32DynamicTlsManagerMirrorsValuesAcrossRegisteredTebs() {
    aml_asi::X86GuestMemory memory;
    aml_asi::Win32ThreadContext first_context(0U, 401U);
    aml_asi::Win32ThreadContext second_context(0U, 402U);
    aml_asi::Win32TebContext first_teb(
        &memory, &first_context, 40U, 0x52000000U, 0x52001000U,
        0x63000000U, 0x62ff0000U);
    aml_asi::Win32TebContext second_teb(
        &memory, &second_context, 40U, 0x52002000U, 0x52003000U,
        0x63020000U, 0x63010000U);
    CHECK(first_teb.Initialize() == aml_asi::Win32TebStatus::Success);
    CHECK(second_teb.Initialize() == aml_asi::Win32TebStatus::Success);

    aml_asi::Win32DynamicTlsManager manager;
    CHECK(manager.RegisterThread(&first_context, &first_teb) ==
          aml_asi::Win32DynamicTlsStatus::Success);
    CHECK(manager.RegisterThread(&second_context, &second_teb) ==
          aml_asi::Win32DynamicTlsStatus::Success);

    std::uint32_t inline_index = 0xffffffffU;
    std::uint32_t expansion_index = 0xffffffffU;
    for (std::size_t allocation = 0U; allocation < 64U; ++allocation) {
        std::uint32_t allocated = 0xffffffffU;
        CHECK(manager.Allocate(&first_context, &allocated) ==
              aml_asi::Win32DynamicTlsStatus::Success);
        const std::uint32_t expected =
            allocation < 63U ? static_cast<std::uint32_t>(allocation + 1U)
                             : 64U;
        CHECK(allocated == expected);
        if (allocation == 0U) inline_index = allocated;
        if (allocation == 63U) expansion_index = allocated;
    }

    CHECK(manager.SetValue(&first_context, inline_index, 0x11112222U) ==
          aml_asi::Win32DynamicTlsStatus::Success);
    CHECK(manager.SetValue(&second_context, inline_index, 0x33334444U) ==
          aml_asi::Win32DynamicTlsStatus::Success);
    CHECK(manager.SetValue(&first_context, expansion_index, 0xaabbccddU) ==
          aml_asi::Win32DynamicTlsStatus::Success);
    CHECK(manager.SetValue(&second_context, expansion_index, 0xdeadbeefU) ==
          aml_asi::Win32DynamicTlsStatus::Success);

    std::uint32_t value = 0U;
    CHECK(first_teb.GetDynamicTlsValue(inline_index, &value));
    CHECK(value == 0x11112222U);
    CHECK(second_teb.GetDynamicTlsValue(inline_index, &value));
    CHECK(value == 0x33334444U);
    CHECK(first_teb.GetDynamicTlsValue(expansion_index, &value));
    CHECK(value == 0xaabbccddU);
    CHECK(second_teb.GetDynamicTlsValue(expansion_index, &value));
    CHECK(value == 0xdeadbeefU);

    // TlsFree clears the selected slot from every registered thread.
    CHECK(manager.Free(&first_context, expansion_index) ==
          aml_asi::Win32DynamicTlsStatus::Success);
    CHECK(first_teb.GetDynamicTlsValue(expansion_index, &value) && value == 0U);
    CHECK(second_teb.GetDynamicTlsValue(expansion_index, &value) && value == 0U);
    CHECK(manager.GetAllocatedIndexCount() == 63U);

    CHECK(manager.UnregisterThread(&first_context) ==
          aml_asi::Win32DynamicTlsStatus::Success);
    CHECK(manager.UnregisterThread(&second_context) ==
          aml_asi::Win32DynamicTlsStatus::Success);
    CHECK(first_teb.GetDynamicTlsValue(inline_index, &value) && value == 0U);
    CHECK(second_teb.GetDynamicTlsValue(inline_index, &value) && value == 0U);
    CHECK(manager.GetThreadCount() == 0U);

    CHECK(first_teb.Destroy() == aml_asi::Win32TebStatus::Success);
    CHECK(second_teb.Destroy() == aml_asi::Win32TebStatus::Success);
    CHECK(memory.GetRegionCount() == 0U);
    return true;
}

bool TestWin32PebTlsBitmapsDriveDynamicTlsAllocation() {
    aml_asi::X86GuestMemory memory;
    constexpr std::uint32_t peb_address = 0x50000000U;
    constexpr std::uint32_t image_base = 0x00400000U;
    aml_asi::Win32PebContext peb(&memory, peb_address, image_base, true);
    CHECK(peb.Initialize() == aml_asi::Win32PebStatus::Success);
    CHECK(peb.IsInitialized() && peb.IsBackedBy(&memory));

    const auto read_u32 = [&](std::uint32_t address,
                              std::uint32_t* out_value) {
        std::uint8_t bytes[sizeof(std::uint32_t)]{};
        if (out_value == nullptr ||
            memory.ReadBytes(address, bytes, sizeof(bytes)) !=
                aml_asi::GuestMemoryError::None) {
            return false;
        }
        *out_value = LoadU32(bytes);
        return true;
    };

    const auto write_u32 = [&](std::uint32_t address, std::uint32_t new_value) {
        std::uint8_t bytes[sizeof(std::uint32_t)]{};
        for (std::size_t index = 0U; index < sizeof(new_value); ++index) {
            bytes[index] = static_cast<std::uint8_t>(
                (new_value >> (index * 8U)) & 0xffU);
        }
        return memory.WriteBytes(address, bytes, sizeof(bytes)) ==
               aml_asi::GuestMemoryError::None;
    };

    std::uint8_t being_debugged = 0U;
    CHECK(memory.ReadBytes(peb_address +
              aml_asi::kWin32Peb32BeingDebuggedOffset,
              &being_debugged, sizeof(being_debugged)) ==
          aml_asi::GuestMemoryError::None);
    CHECK(being_debugged == 1U);

    std::uint32_t value = 0U;
    CHECK(read_u32(peb_address + aml_asi::kWin32Peb32ImageBaseAddressOffset,
                   &value) && value == image_base);

    // PEB.Ldr points to an initialized PE32 loader-data block with empty lists.
    std::uint32_t loader_data_address = 0U;
    CHECK(read_u32(peb_address + aml_asi::kWin32Peb32LdrDataPointerOffset,
                   &loader_data_address));
    CHECK(loader_data_address == peb.GetLoaderDataAddress());
    CHECK(read_u32(loader_data_address + aml_asi::kWin32PebLdrData32LengthOffset,
                   &value) && value == aml_asi::kWin32PebLdrData32Size);
    std::uint8_t loader_initialized = 0U;
    CHECK(memory.ReadBytes(loader_data_address +
                               aml_asi::kWin32PebLdrData32InitializedOffset,
                           &loader_initialized, sizeof(loader_initialized)) ==
          aml_asi::GuestMemoryError::None);
    CHECK(loader_initialized == 1U);
    const std::uint32_t loader_list_offsets[] = {
        aml_asi::kWin32PebLdrData32InLoadOrderListOffset,
        aml_asi::kWin32PebLdrData32InMemoryOrderListOffset,
        aml_asi::kWin32PebLdrData32InInitializationOrderListOffset,
    };
    for (const std::uint32_t list_offset : loader_list_offsets) {
        const std::uint32_t head = loader_data_address + list_offset;
        CHECK(read_u32(head, &value) && value == head);
        CHECK(read_u32(head + sizeof(std::uint32_t), &value) && value == head);
    }

    CHECK(read_u32(peb_address + aml_asi::kWin32Peb32TlsBitmapOffset,
                   &value) &&
          value == peb_address +
              aml_asi::kWin32Peb32BitmapDescriptorPageOffset);
    CHECK(read_u32(peb_address +
                       aml_asi::kWin32Peb32BitmapDescriptorPageOffset,
                   &value) && value == aml_asi::kWin32Peb32TlsBitmapCount);
    CHECK(read_u32(peb_address +
                       aml_asi::kWin32Peb32BitmapDescriptorPageOffset + 4U,
                   &value) &&
          value == peb_address + aml_asi::kWin32Peb32TlsBitmapBitsOffset);
    CHECK(read_u32(peb_address + aml_asi::kWin32Peb32TlsBitmapBitsOffset,
                   &value) && value == 1U);  // Primary index zero is reserved.

    CHECK(read_u32(peb_address +
                       aml_asi::kWin32Peb32TlsExpansionBitmapOffset,
                   &value) &&
          value == peb_address +
              aml_asi::kWin32Peb32BitmapDescriptorPageOffset + 8U);
    CHECK(read_u32(peb_address +
                       aml_asi::kWin32Peb32BitmapDescriptorPageOffset + 8U,
                   &value) &&
          value == aml_asi::kWin32Peb32TlsExpansionBitmapCount);
    CHECK(read_u32(peb_address +
                       aml_asi::kWin32Peb32BitmapDescriptorPageOffset + 12U,
                   &value) &&
          value == peb_address +
              aml_asi::kWin32Peb32TlsExpansionBitmapBitsOffset);
    CHECK(read_u32(peb_address +
                       aml_asi::kWin32Peb32TlsExpansionBitmapBitsOffset,
                   &value) && value == 0U);

    aml_asi::Win32ThreadContext first_context(0U, 501U);
    aml_asi::Win32ThreadContext second_context(0U, 502U);
    aml_asi::Win32TebContext first_teb(
        &memory, &first_context, 50U, 0x52000000U, 0x52001000U,
        0x63010000U, 0x63000000U, peb.GetPebAddress());
    aml_asi::Win32TebContext second_teb(
        &memory, &second_context, 50U, 0x52002000U, 0x52003000U,
        0x63030000U, 0x63020000U, peb.GetPebAddress());
    CHECK(first_teb.Initialize() == aml_asi::Win32TebStatus::Success);
    CHECK(second_teb.Initialize() == aml_asi::Win32TebStatus::Success);
    CHECK(read_u32(first_teb.GetTebAddress() +
                       aml_asi::kWin32Teb32PebOffset,
                   &value) && value == peb_address);

    aml_asi::Win32DynamicTlsManager manager;
    CHECK(manager.BindProcessPeb(&peb) ==
          aml_asi::Win32DynamicTlsStatus::Success);
    constexpr std::uint32_t wrong_peb_address = 0x51000000U;
    CHECK(write_u32(first_teb.GetTebAddress() + aml_asi::kWin32Teb32PebOffset,
                    wrong_peb_address));
    CHECK(!peb.OwnsTeb(&first_teb));
    CHECK(manager.RegisterThread(&first_context, &first_teb) ==
          aml_asi::Win32DynamicTlsStatus::PebAccessFailed);
    CHECK(write_u32(first_teb.GetTebAddress() + aml_asi::kWin32Teb32PebOffset,
                    peb_address));
    CHECK(peb.OwnsTeb(&first_teb));
    CHECK(manager.RegisterThread(&first_context) ==
          aml_asi::Win32DynamicTlsStatus::PebAccessFailed);
    CHECK(manager.RegisterThread(&first_context, &second_teb) ==
          aml_asi::Win32DynamicTlsStatus::InvalidArgument);
    CHECK(manager.RegisterThread(&first_context, &first_teb) ==
          aml_asi::Win32DynamicTlsStatus::Success);
    CHECK(manager.RegisterThread(&second_context, &second_teb) ==
          aml_asi::Win32DynamicTlsStatus::Success);
    CHECK(peb.GetRegisteredTebCount() == 2U);
    CHECK(peb.Destroy() == aml_asi::Win32PebStatus::TebsStillRegistered);

    std::uint32_t first_index = 0xffffffffU;
    CHECK(manager.Allocate(&first_context, &first_index) ==
          aml_asi::Win32DynamicTlsStatus::Success);
    CHECK(first_index == 1U);
    bool allocated = false;
    CHECK(peb.IsTlsIndexAllocated(first_index, &allocated) ==
          aml_asi::Win32PebTlsStatus::Success && allocated);
    CHECK(first_teb.GetDynamicTlsValue(first_index, &value) && value == 0U);
    CHECK(second_teb.GetDynamicTlsValue(first_index, &value) && value == 0U);

    // Fill all remaining primary indices; the next one comes from the expansion bitmap.
    for (std::uint32_t expected = 2U; expected < 64U; ++expected) {
        std::uint32_t index = 0xffffffffU;
        CHECK(manager.Allocate(&first_context, &index) ==
              aml_asi::Win32DynamicTlsStatus::Success);
        CHECK(index == expected);
    }
    std::uint32_t expansion_index = 0xffffffffU;
    CHECK(manager.Allocate(&first_context, &expansion_index) ==
          aml_asi::Win32DynamicTlsStatus::Success);
    CHECK(expansion_index == 64U);
    CHECK(peb.IsTlsIndexAllocated(expansion_index, &allocated) ==
          aml_asi::Win32PebTlsStatus::Success && allocated);

    // TlsAlloc provisions the caller's expansion storage before returning.
    CHECK(read_u32(first_teb.GetTebAddress() +
                       aml_asi::kWin32Teb32TlsExpansionSlotsOffset,
                   &value) && value != 0U);
    CHECK(read_u32(second_teb.GetTebAddress() +
                       aml_asi::kWin32Teb32TlsExpansionSlotsOffset,
                   &value) && value == 0U);

    CHECK(manager.SetValue(&first_context, expansion_index, 0x11112222U) ==
          aml_asi::Win32DynamicTlsStatus::Success);
    CHECK(manager.SetValue(&second_context, expansion_index, 0x33334444U) ==
          aml_asi::Win32DynamicTlsStatus::Success);
    CHECK(read_u32(second_teb.GetTebAddress() +
                       aml_asi::kWin32Teb32TlsExpansionSlotsOffset,
                   &value) && value != 0U);
    CHECK(first_teb.GetDynamicTlsValue(expansion_index, &value) &&
          value == 0x11112222U);
    CHECK(second_teb.GetDynamicTlsValue(expansion_index, &value) &&
          value == 0x33334444U);

    // Guest writes to a registered worker's live PEB pointer invalidate
    // process-wide dynamic TLS operations until the binding is restored.
    CHECK(write_u32(second_teb.GetTebAddress() + aml_asi::kWin32Teb32PebOffset,
                    wrong_peb_address));
    CHECK(!peb.OwnsTeb(&second_teb));
    std::uint32_t rejected_index = 0xffffffffU;
    CHECK(manager.Allocate(&first_context, &rejected_index) ==
          aml_asi::Win32DynamicTlsStatus::PebAccessFailed);
    CHECK(manager.GetValue(&first_context, expansion_index, &value) ==
          aml_asi::Win32DynamicTlsStatus::PebAccessFailed);
    CHECK(manager.SetValue(&first_context, expansion_index, 0x55556666U) ==
          aml_asi::Win32DynamicTlsStatus::PebAccessFailed);
    CHECK(manager.Free(&first_context, expansion_index) ==
          aml_asi::Win32DynamicTlsStatus::PebAccessFailed);
    CHECK(write_u32(second_teb.GetTebAddress() + aml_asi::kWin32Teb32PebOffset,
                    peb_address));
    CHECK(peb.OwnsTeb(&second_teb));
    CHECK(manager.GetValue(&first_context, expansion_index, &value) ==
          aml_asi::Win32DynamicTlsStatus::Success && value == 0x11112222U);

    CHECK(manager.Free(&first_context, expansion_index) ==
          aml_asi::Win32DynamicTlsStatus::Success);
    CHECK(peb.IsTlsIndexAllocated(expansion_index, &allocated) ==
          aml_asi::Win32PebTlsStatus::Success && !allocated);
    CHECK(first_teb.GetDynamicTlsValue(expansion_index, &value) && value == 0U);
    CHECK(second_teb.GetDynamicTlsValue(expansion_index, &value) && value == 0U);

    for (std::uint32_t index = 1U; index < 64U; ++index) {
        CHECK(manager.Free(&first_context, index) ==
              aml_asi::Win32DynamicTlsStatus::Success);
    }
    CHECK(manager.GetAllocatedIndexCount() == 0U);
    CHECK(manager.UnregisterThread(&first_context) ==
          aml_asi::Win32DynamicTlsStatus::Success);
    CHECK(manager.UnregisterThread(&second_context) ==
          aml_asi::Win32DynamicTlsStatus::Success);
    // Unregistering a TLS thread does not destroy its caller-owned TEB.
    CHECK(peb.GetRegisteredTebCount() == 2U);

    CHECK(first_teb.Destroy() == aml_asi::Win32TebStatus::Success);
    CHECK(peb.GetRegisteredTebCount() == 1U);
    CHECK(second_teb.Destroy() == aml_asi::Win32TebStatus::Success);
    CHECK(peb.GetRegisteredTebCount() == 0U);
    CHECK(manager.UnbindProcessPeb() ==
          aml_asi::Win32DynamicTlsStatus::Success);
    CHECK(peb.Destroy() == aml_asi::Win32PebStatus::Success);
    CHECK(memory.GetRegionCount() == 0U);
    return true;
}

bool TestWin32DynamicTlsManagerIsProcessScopedAndThreadIsolated() {
    aml_asi::Win32ThreadContext first(0x1111U,101U), second(0x2222U,102U);
    aml_asi::Win32DynamicTlsManager manager;
    CHECK(manager.RegisterThread(&first)==aml_asi::Win32DynamicTlsStatus::Success);
    CHECK(manager.RegisterThread(&second)==aml_asi::Win32DynamicTlsStatus::Success);
    CHECK(manager.RegisterThread(&first)==aml_asi::Win32DynamicTlsStatus::DuplicateThread);
    std::uint32_t index=0xffffffffU;
    CHECK(manager.Allocate(&first,&index)==aml_asi::Win32DynamicTlsStatus::Success);
    CHECK(index==1U && manager.GetAllocatedIndexCount()==1U);
    CHECK(manager.SetValue(&first,index,0x12345678U)==aml_asi::Win32DynamicTlsStatus::Success);
    CHECK(manager.SetValue(&second,index,0x87654321U)==aml_asi::Win32DynamicTlsStatus::Success);
    CHECK(first.SetLastError(0xabcdef01U));
    std::uint32_t value=0U;
    CHECK(manager.GetValue(&first,index,&value)==aml_asi::Win32DynamicTlsStatus::Success);
    CHECK(value==0x12345678U && first.GetLastError()==0U);
    CHECK(manager.GetValue(&second,index,&value)==aml_asi::Win32DynamicTlsStatus::Success);
    CHECK(value==0x87654321U && second.GetLastError()==0U);
    CHECK(first.SetLastError(77U));
    CHECK(manager.SetValue(&first,index,0U)==aml_asi::Win32DynamicTlsStatus::Success);
    CHECK(first.GetLastError()==77U);
    CHECK(manager.GetValue(&first,index,&value)==aml_asi::Win32DynamicTlsStatus::Success);
    CHECK(value==0U && first.GetLastError()==0U);
    CHECK(manager.Free(&first,index)==aml_asi::Win32DynamicTlsStatus::Success);
    CHECK(manager.GetAllocatedIndexCount()==0U);
    CHECK(manager.GetValue(&second,index,&value)==aml_asi::Win32DynamicTlsStatus::IndexNotAllocated);
    CHECK(second.GetLastError()==aml_asi::kWin32ErrorInvalidParameter);
    CHECK(manager.Allocate(&second,&index)==aml_asi::Win32DynamicTlsStatus::Success);
    CHECK(index==1U);
    CHECK(manager.UnregisterThread(&first)==aml_asi::Win32DynamicTlsStatus::Success);
    CHECK(manager.UnregisterThread(&second)==aml_asi::Win32DynamicTlsStatus::Success);
    CHECK(manager.GetThreadCount()==0U);
    return true;
}

bool TestWin32DynamicTlsManagerResetsOutputsOnFailure() {
    aml_asi::Win32DynamicTlsManager manager;
    aml_asi::Win32ThreadContext registered_thread(0U, 111U);
    aml_asi::Win32ThreadContext unregistered_thread(0U, 112U);
    CHECK(manager.RegisterThread(&registered_thread) ==
          aml_asi::Win32DynamicTlsStatus::Success);

    // Allocation failure must not leak a previously valid index.
    std::uint32_t index = 7U;
    CHECK(manager.Allocate(&unregistered_thread, &index) ==
          aml_asi::Win32DynamicTlsStatus::ThreadNotFound);
    CHECK(index == 0xffffffffU);

    index = 9U;
    CHECK(manager.Allocate(nullptr, &index) ==
          aml_asi::Win32DynamicTlsStatus::InvalidArgument);
    CHECK(index == 0xffffffffU);

    // Failed reads clear the value regardless of why the lookup failed.
    std::uint32_t value = 0xdeadbeefU;
    CHECK(manager.GetValue(&registered_thread, 1U, &value) ==
          aml_asi::Win32DynamicTlsStatus::IndexNotAllocated);
    CHECK(value == 0U);

    value = 0xcafebabeU;
    CHECK(manager.GetValue(&unregistered_thread, 1U, &value) ==
          aml_asi::Win32DynamicTlsStatus::ThreadNotFound);
    CHECK(value == 0U);

    value = 0x12345678U;
    CHECK(manager.GetValue(nullptr, 1U, &value) ==
          aml_asi::Win32DynamicTlsStatus::InvalidArgument);
    CHECK(value == 0U);

    // Successful operations still return the allocated index and stored value.
    CHECK(manager.Allocate(&registered_thread, &index) ==
          aml_asi::Win32DynamicTlsStatus::Success);
    CHECK(index == 1U);
    CHECK(manager.SetValue(&registered_thread, index, 0x87654321U) ==
          aml_asi::Win32DynamicTlsStatus::Success);
    CHECK(manager.GetValue(&registered_thread, index, &value) ==
          aml_asi::Win32DynamicTlsStatus::Success);
    CHECK(value == 0x87654321U);

    CHECK(manager.Free(&registered_thread, index) ==
          aml_asi::Win32DynamicTlsStatus::Success);
    CHECK(manager.UnregisterThread(&registered_thread) ==
          aml_asi::Win32DynamicTlsStatus::Success);
    return true;
}

bool TestKernel32DynamicTlsApisDispatchThroughThunks() {
    aml_asi::GuestApiThunkTable thunk_table;
    aml_asi::GuestApiDispatcher dispatcher;
    aml_asi::Win32ThreadContext thread_context(0x1234U, 77U);
    aml_asi::Win32ProcessContext process_context;
    aml_asi::X86GuestMemory memory;
    aml_asi::Win32VirtualMemoryContext virtual_memory_context(&memory,&thread_context);
    aml_asi::Win32ModuleContext module_context(&thunk_table,&thread_context);
    aml_asi::Win32DynamicTlsManager tls_manager;
    CHECK(tls_manager.RegisterThread(&thread_context)==aml_asi::Win32DynamicTlsStatus::Success);
    aml_asi::Win32DynamicTlsApiContext tls_api{&tls_manager,&thread_context};

    const auto registration=aml_asi::RegisterWin32Kernel32BaseApis(
        &thunk_table,&dispatcher,&thread_context,&process_context,
        &virtual_memory_context,&module_context,&tls_api);
    CHECK(registration.status==aml_asi::Win32ApiRegistrationStatus::Success);
    CHECK(registration.registered_api_count==20U);
    CHECK(thunk_table.GetThunkCount()==20U && dispatcher.GetHandlerCount()==20U);
    const char* names[]={"TlsAlloc","TlsFree","TlsGetValue","TlsSetValue"};
    const std::uint16_t arg_bytes[]={0U,4U,4U,8U};

    constexpr std::uint32_t thunk_base=0x71000000U;
    constexpr std::uint32_t return_address=0x00403000U;
    constexpr std::uint32_t stack_base=0x72000000U;
    CHECK(thunk_table.Build(&memory,thunk_base)==aml_asi::GuestApiThunkError::None);
    // Thunk metadata becomes addressable only after Build() maps the table.
    for(std::size_t i=0U;i<4U;++i){
        aml_asi::GuestApiThunkInfo info{};
        CHECK(thunk_table.GetThunkInfo(16U+i,&info));
        CHECK(std::string(info.function_name)==names[i]);
        CHECK(info.argument_bytes==arg_bytes[i]);
        CHECK(info.calling_convention==aml_asi::GuestApiCallingConvention::Stdcall);
    }
    CHECK(MapReturnAddress(&memory,return_address));
    CHECK(memory.MapZeroed(stack_base,0x1000U,
        aml_asi::kGuestMemoryRead|aml_asi::kGuestMemoryWrite)==aml_asi::GuestMemoryError::None);
    aml_asi::X86CpuState cpu{};
    cpu.esp=stack_base;
    auto invoke=[&](std::size_t thunk_index,const std::uint32_t* args,
                    std::size_t arg_count,std::uint32_t expected,
                    std::uint32_t* actual=nullptr){
        std::uint8_t ret[4U]; StoreU32(return_address,ret);
        if(memory.WriteBytes(stack_base,ret,sizeof(ret))!=aml_asi::GuestMemoryError::None) return false;
        for(std::size_t i=0U;i<arg_count;++i){
            std::uint8_t bytes[4U]; StoreU32(args[i],bytes);
            if(memory.WriteBytes(stack_base+4U+static_cast<std::uint32_t>(i*4U),bytes,4U)!=aml_asi::GuestMemoryError::None) return false;
        }
        aml_asi::GuestApiThunkInfo info{};
        if(!thunk_table.GetThunkInfo(thunk_index,&info)) return false;
        cpu.eax=0xdeadbeefU; cpu.esp=stack_base; cpu.eip=info.guest_address+2U;
        const auto result=dispatcher.DispatchSoftwareInterrupt(
            aml_asi::kGuestApiTrapVector,cpu.eip,&cpu,&memory,&thunk_table);
        if(actual!=nullptr) *actual=cpu.eax;
        return result.status==aml_asi::GuestApiDispatchStatus::Dispatched &&
            cpu.eax==expected && cpu.esp==stack_base && cpu.eip==info.guest_address+2U;
    };

    std::uint32_t index=0xffffffffU;
    CHECK(invoke(16U,nullptr,0U,1U,&index));
    CHECK(index==1U);
    const std::uint32_t set_args[]={index,0x12345678U};
    CHECK(invoke(19U,set_args,2U,1U));
    CHECK(thread_context.GetLastError()==0x1234U);
    std::uint32_t get_value=0U;
    CHECK(invoke(18U,&index,1U,0x12345678U,&get_value));
    CHECK(get_value==0x12345678U && thread_context.GetLastError()==0U);

    CHECK(thread_context.SetLastError(55U));
    const std::uint32_t zero_args[]={index,0U};
    CHECK(invoke(19U,zero_args,2U,1U));
    CHECK(thread_context.GetLastError()==55U);
    CHECK(invoke(18U,&index,1U,0U,&get_value));
    CHECK(get_value==0U && thread_context.GetLastError()==0U);

    CHECK(invoke(17U,&index,1U,1U));
    CHECK(invoke(18U,&index,1U,0U,&get_value));
    CHECK(get_value==0U && thread_context.GetLastError()==aml_asi::kWin32ErrorInvalidParameter);
    CHECK(invoke(19U,zero_args,2U,0U));
    CHECK(thread_context.GetLastError()==aml_asi::kWin32ErrorInvalidParameter);

    while(tls_manager.GetAllocatedIndexCount()<aml_asi::kWin32DynamicTlsAvailableSlotCount){
        std::uint32_t allocated=0xffffffffU;
        CHECK(tls_manager.Allocate(&thread_context,&allocated)==aml_asi::Win32DynamicTlsStatus::Success);
    }
    CHECK(invoke(16U,nullptr,0U,0xffffffffU,&index));
    CHECK(index==0xffffffffU && thread_context.GetLastError()==aml_asi::kWin32ErrorNoMoreItems);

    CHECK(thunk_table.Unmap(&memory)==aml_asi::GuestApiThunkError::None);
    CHECK(memory.UnmapRegion(stack_base)==aml_asi::GuestMemoryError::None);
    CHECK(memory.UnmapRegion(return_address)==aml_asi::GuestMemoryError::None);
    CHECK(tls_manager.UnregisterThread(&thread_context)==aml_asi::Win32DynamicTlsStatus::Success);
    return true;
}

}  // namespace

int main() {
    if (!TestWin32PebTlsOutputsResetOnFailure() ||
        !TestDynamicTlsManagerKeepsPebAlive() ||
        !TestDynamicTlsManagerDestructorReleasesPebLease() ||
        !TestPebDestructorInvalidatesBoundDynamicTlsManager() ||
        !TestDynamicTlsManagerUnbindRequiresEmptyResources() ||
        !TestPebDestroyRejectsReferencedTeb() ||
        !TestPebDestructorInvalidatesReferencedTeb() ||
        !TestTebDestructorDropsPebReferenceAfterCleanupFailure() ||
        !TestPebDestructorReleasesOwnedMapping() ||
        !TestPebTracksModuleContextLifetime() ||
        !TestPebDestructorInvalidatesModuleContext() ||
        !TestModuleLookupsFailAfterPebInvalidation() ||
        !TestPebDestroyRejectsRegisteredModules() ||
        !TestPebLoaderListsPreserveMultiModuleOrder() ||
        !TestKernel32BaseApisDispatchAndRespectGuestMemory() ||
        !TestRegistrationRejectsInvalidOrNonEmptyInputs() ||
        !TestWin32VirtualMemoryOutputsResetOnFailure() ||
        !TestVirtualAllocAndVirtualFreeUseOnlyBoundedGuestMemory() ||
        !TestKernel32ModuleAndProcedureLookup() ||
        !TestModuleRegistryBindsImportsAtomically() ||
        !TestMappedImageSetImportsUpdatesGuestMemoryAtomically() ||
        !TestMappedImageSetImportResolutionFailureChangesNothing() ||
        !TestDependencyPlannerReturnsDependencyFirstOrder() ||
        !TestDependencyLoaderMapsAndRegistersInDependencyOrder() ||
        !TestDependencyLoaderRollsBackAfterMappingFailure() ||
        !TestDependencyLoaderRollsBackAfterRegistrationFailure() ||
        !TestDependencyPlannerRejectsMissingCyclesAndAmbiguousCatalogs() ||
        !TestWin32TebInitializesGuestLayoutTlsAndFsState() ||
        !TestWin32TebFsGetterResetsOutputOnFailure() ||
        !TestWin32TebRejectsInvalidRangesAndDuplicateThreadBinding() ||
        !TestWin32TebDestroyUnmapsProtectedMappingFragments() ||
        !TestWin32StaticTlsManagerResetsIndexOutputsOnFailure() ||
        !TestWin32StaticTlsManagerAllocatesModulesForEveryThread() ||
        !TestWin32StaticTlsManagerUnmapsProtectedTlsBlocks() ||
        !TestWin32StaticTlsManagerRollsBackPartialModuleAllocation() ||
        !TestWin32TebTlsGettersResetOutputsOnFailure() ||
        !TestWin32TebMirrorsInlineAndExpansionTlsSlots() ||
        !TestWin32TebClearTlsValuesValidatesExpansionBeforeMutation() ||
        !TestWin32DynamicTlsManagerMirrorsValuesAcrossRegisteredTebs() ||
        !TestWin32PebTlsBitmapsDriveDynamicTlsAllocation() ||
        !TestWin32DynamicTlsManagerIsProcessScopedAndThreadIsolated() ||
        !TestWin32DynamicTlsManagerResetsOutputsOnFailure() ||
        !TestKernel32DynamicTlsApisDispatchThroughThunks()) {
        return 1;
    }

    std::cout << "All Win32 API tests passed (41 cases).\n";
    return 0;
}
