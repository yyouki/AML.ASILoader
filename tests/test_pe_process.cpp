#include "aml_asi/pe_process.h"

#include <cstdint>
#include <iostream>
#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace {

#define CHECK(condition) do { \
    if (!(condition)) { \
        std::cerr << "CHECK failed at " << __FILE__ << ':' << __LINE__ \
                  << ": " #condition "\n"; \
        return false; \
    } \
} while (false)

std::uint32_t ReadU32(const std::uint8_t* bytes) {
    return static_cast<std::uint32_t>(bytes[0]) |
           (static_cast<std::uint32_t>(bytes[1]) << 8U) |
           (static_cast<std::uint32_t>(bytes[2]) << 16U) |
           (static_cast<std::uint32_t>(bytes[3]) << 24U);
}

void WriteImageU32(std::vector<std::uint8_t>* bytes,
                   std::size_t offset,
                   std::uint32_t value) {
    for (std::size_t index = 0U; index < sizeof(value); ++index) {
        (*bytes)[offset + index] = static_cast<std::uint8_t>(
            (value >> (index * 8U)) & 0xffU);
    }
}

aml_asi::PeMappedImage MakeDll(std::uint32_t guest_base) {
    aml_asi::PeMappedImage image{};
    image.bytes.assign(0x4000U, 0U);
    image.guest_base = guest_base;
    image.entry_point = guest_base + 0x1000U;
    image.info.machine = 0x014cU;
    image.info.characteristics = 0x2000U;  // IMAGE_FILE_DLL.
    image.info.image_size = 0x4000U;
    image.info.headers_size = 0x400U;
    image.info.section_table_offset = 0x200U;
    image.info.section_count = 2U;

    // .text: executable code at RVA 0x1000.
    WriteImageU32(&image.bytes, 0x208U, 0x800U);
    WriteImageU32(&image.bytes, 0x20cU, 0x1000U);
    WriteImageU32(&image.bytes, 0x210U, 0x800U);
    WriteImageU32(&image.bytes, 0x224U, 0x60000020U);

    // .data: writable IAT and export metadata at RVA 0x2000.
    WriteImageU32(&image.bytes, 0x230U, 0x800U);
    WriteImageU32(&image.bytes, 0x234U, 0x2000U);
    WriteImageU32(&image.bytes, 0x238U, 0x800U);
    WriteImageU32(&image.bytes, 0x24cU, 0xc0000040U);
    return image;
}

void ConfigureStaticTls(aml_asi::PeMappedImage* image,
                         std::uint32_t template_value,
                         std::uint32_t previous_index = 0xccccccccU) {
    image->info.tls_directory = {0x2080U, 24U};
    image->tls.template_start_rva = 0x2100U;
    image->tls.template_end_rva = 0x2104U;
    image->tls.index_rva = 0x20f0U;
    image->tls.size_of_zero_fill = 4U;
    WriteImageU32(&image->bytes, 0x20f0U, previous_index);
    WriteImageU32(&image->bytes, 0x2100U, template_value);
}

void AddImport(aml_asi::PeMappedImage* image,
               const char* library_name,
               const char* function_name,
               std::uint32_t iat_rva) {
    aml_asi::PeImportSymbol symbol{};
    symbol.library_name = library_name;
    symbol.function_name = function_name;
    symbol.iat_rva = iat_rva;
    image->imports.push_back(std::move(symbol));
}

void AddNamedExport(aml_asi::PeMappedImage* image,
                    const char* function_name,
                    std::uint32_t ordinal,
                    std::uint32_t function_rva) {
    image->info.export_directory = {0x2200U, 40U};
    aml_asi::PeExportSymbol symbol{};
    symbol.names.emplace_back(function_name);
    symbol.ordinal = ordinal;
    symbol.function_rva = function_rva;
    image->exports.push_back(std::move(symbol));
}

std::uint32_t ReadGuestU32(const aml_asi::X86GuestMemory& memory,
                           std::uint32_t address) {
    std::uint8_t bytes[4U]{};
    if (memory.ReadBytes(address, bytes, sizeof(bytes)) !=
        aml_asi::GuestMemoryError::None) {
        return 0U;
    }
    return ReadU32(bytes);
}

struct DllEvent {
    std::uint32_t entry_point = 0U;
    std::uint32_t module_handle = 0U;
    std::uint32_t reason = 0U;
    std::uint32_t reserved = 0U;
    std::uint32_t fs_base = 0U;
};

class ProcessTestBackend final : public aml_asi::X86ExecutionBackend {
public:
    ProcessTestBackend(std::uint32_t stack_top,
                       std::uint32_t rejected_attach_entry = 0U,
                       std::uint32_t failed_detach_entry_once = 0U)
        : stack_top_(stack_top),
          rejected_attach_entry_(rejected_attach_entry),
          failed_detach_entry_once_(failed_detach_entry_once) {}

    aml_asi::X86ExecutionResult Execute(
        aml_asi::X86CpuState* cpu,
        aml_asi::X86GuestMemory* memory,
        const aml_asi::X86ExecutionOptions& options) override {
        if (cpu == nullptr || memory == nullptr) {
            return {aml_asi::X86ExecutionStatus::InvalidState, 0U, 0U};
        }

        std::uint8_t frame[16U]{};
        if (memory->ReadBytes(cpu->esp, frame, sizeof(frame)) !=
            aml_asi::GuestMemoryError::None) {
            return {aml_asi::X86ExecutionStatus::MemoryFault, 0U, cpu->esp};
        }

        const DllEvent event{
            cpu->eip, ReadU32(frame + 4U),
            ReadU32(frame + 8U), ReadU32(frame + 12U),
            cpu->segments.fs.base};
        events.push_back(event);

        if (event.reason == 0U &&
            event.entry_point == failed_detach_entry_once_ &&
            !detach_failure_used_) {
            detach_failure_used_ = true;
            return {aml_asi::X86ExecutionStatus::BackendError, 2U,
                    event.entry_point};
        }

        cpu->eax = event.reason == 1U &&
                           event.entry_point != rejected_attach_entry_
                       ? 1U
                       : 0U;
        cpu->eip = options.stop_address;
        cpu->esp = stack_top_;
        return {aml_asi::X86ExecutionStatus::StopAddressReached, 5U, 0U};
    }

    std::vector<DllEvent> events;

private:
    std::uint32_t stack_top_;
    std::uint32_t rejected_attach_entry_;
    std::uint32_t failed_detach_entry_once_;
    bool detach_failure_used_ = false;
};

aml_asi::DllMainCallOptions MakeCallOptions() {
    aml_asi::DllMainCallOptions options{};
    options.stack_base = 0x70000000U;
    options.stack_size = 64U * 1024U;
    return options;
}

bool TestLoadSessionMapsBindsAttachesAndRetriesDetach() {
    aml_asi::X86GuestMemory memory;
    aml_asi::Win32ThreadContext thread_context;
    aml_asi::Win32ModuleContext modules(nullptr, &thread_context);
    constexpr std::uint32_t kProcessPebAddress = 0x50000000U;
    aml_asi::Win32PebContext process_peb(&memory, kProcessPebAddress);
    CHECK(process_peb.Initialize() == aml_asi::Win32PebStatus::Success);
    aml_asi::PeMappedImage root = MakeDll(0x00400000U);
    aml_asi::PeMappedImage dependency = MakeDll(0x10000000U);
    AddImport(&root, "dependency.dll", "DependencyEntry", 0x2010U);
    AddNamedExport(&dependency, "DependencyEntry", 7U, 0x1100U);

    const aml_asi::Pe32DllDependencyCandidate candidates[] = {
        {"dependency.dll", &dependency},
    };
    const aml_asi::DllMainCallOptions options = MakeCallOptions();
    ProcessTestBackend backend(
        options.stack_base + static_cast<std::uint32_t>(options.stack_size),
        0U, root.entry_point);
    aml_asi::Pe32DllLoadSession session(
        &memory, &modules, &backend, nullptr, nullptr, &process_peb);

    const aml_asi::Pe32DllLoadSessionResult loaded =
        session.LoadAndAttach("root.dll", &root, candidates, 1U, options);
    CHECK(loaded.status == aml_asi::Pe32DllLoadSessionStatus::Success);
    CHECK(loaded.import_binding_result.status ==
          aml_asi::Win32MappedImportBindingStatus::Success);
    CHECK(loaded.import_binding_result.bound_import_count == 1U);
    CHECK(session.IsActive());
    CHECK(session.GetLoadedDependencyCount() == 1U);
    CHECK(modules.GetMappedModuleCount() == 2U);
    CHECK(ReadGuestU32(memory, root.guest_base + 0x2010U) ==
          dependency.guest_base + 0x1100U);
    CHECK(backend.events.size() == 2U);
    CHECK(backend.events[0].entry_point == dependency.entry_point);
    CHECK(backend.events[0].reason == 1U);
    CHECK(backend.events[1].entry_point == root.entry_point);
    CHECK(backend.events[1].reason == 1U);

    const std::uint32_t initialization_head =
        process_peb.GetLoaderDataAddress() +
        aml_asi::kWin32PebLdrData32InInitializationOrderListOffset;
    const std::uint32_t first_initialization_link =
        ReadGuestU32(memory, initialization_head);
    const std::uint32_t second_initialization_link =
        ReadGuestU32(memory, first_initialization_link);
    const std::uint32_t first_initialization_entry =
        first_initialization_link -
        aml_asi::kWin32LdrDataTableEntry32InInitializationOrderLinksOffset;
    const std::uint32_t second_initialization_entry =
        second_initialization_link -
        aml_asi::kWin32LdrDataTableEntry32InInitializationOrderLinksOffset;
    CHECK(first_initialization_link != initialization_head);
    CHECK(second_initialization_link != initialization_head);
    CHECK(ReadGuestU32(memory, first_initialization_entry +
              aml_asi::kWin32LdrDataTableEntry32DllBaseOffset) ==
          dependency.guest_base);
    CHECK(ReadGuestU32(memory, second_initialization_entry +
              aml_asi::kWin32LdrDataTableEntry32DllBaseOffset) ==
          root.guest_base);
    CHECK(ReadGuestU32(memory, initialization_head + 4U) ==
          second_initialization_link);
    CHECK(ReadGuestU32(memory, second_initialization_link + 4U) ==
          first_initialization_link);

    const aml_asi::Pe32DllLoadSessionResult failed_detach =
        session.DetachAndUnload(0U, options);
    CHECK(failed_detach.status == aml_asi::Pe32DllLoadSessionStatus::DetachFailed);
    CHECK(failed_detach.resources_retained);
    CHECK(modules.GetMappedModuleCount() == 2U);
    CHECK(memory.IsAddressMapped(root.guest_base, root.info.headers_size));
    CHECK(memory.IsAddressMapped(dependency.guest_base,
                                 dependency.info.headers_size));
    // A failed PROCESS_DETACH must leave still-attached modules in init order.
    CHECK(ReadGuestU32(memory, initialization_head) ==
          first_initialization_link);
    CHECK(ReadGuestU32(memory, initialization_head + 4U) ==
          second_initialization_link);

    const aml_asi::Pe32DllLoadSessionResult unloaded =
        session.DetachAndUnload(0U, options);
    CHECK(unloaded.status == aml_asi::Pe32DllLoadSessionStatus::Success);
    CHECK(!session.IsActive());
    CHECK(session.GetLoadedDependencyCount() == 0U);
    CHECK(modules.GetMappedModuleCount() == 0U);
    CHECK(ReadGuestU32(memory, initialization_head) == initialization_head);
    CHECK(ReadGuestU32(memory, initialization_head + 4U) == initialization_head);
    CHECK(modules.UnbindProcessPeb());
    CHECK(session.UnbindProcessPeb());
    CHECK(process_peb.Destroy() == aml_asi::Win32PebStatus::Success);
    CHECK(memory.GetRegionCount() == 0U);
    CHECK(backend.events.size() == 5U);
    CHECK(backend.events[2].entry_point == root.entry_point);
    CHECK(backend.events[2].reason == 0U);
    CHECK(backend.events[3].entry_point == root.entry_point);
    CHECK(backend.events[3].reason == 0U);
    CHECK(backend.events[4].entry_point == dependency.entry_point);
    CHECK(backend.events[4].reason == 0U);
    return true;
}

bool TestLoadSessionCleansRootWhenDependencyPlanningFails() {
    aml_asi::X86GuestMemory memory;
    aml_asi::Win32ThreadContext thread_context;
    aml_asi::Win32ModuleContext modules(nullptr, &thread_context);
    aml_asi::PeMappedImage root = MakeDll(0x00400000U);
    AddImport(&root, "missing.dll", "MissingEntry", 0x2010U);

    const aml_asi::DllMainCallOptions options = MakeCallOptions();
    ProcessTestBackend backend(
        options.stack_base + static_cast<std::uint32_t>(options.stack_size));
    aml_asi::Pe32DllLoadSession session(&memory, &modules, &backend);

    const aml_asi::Pe32DllLoadSessionResult result =
        session.LoadAndAttach("root.dll", &root, nullptr, 0U, options);
    CHECK(result.status ==
          aml_asi::Pe32DllLoadSessionStatus::DependencyPlanningFailed);
    CHECK(result.plan_status == aml_asi::Win32DependencyPlanStatus::MissingModule);
    CHECK(!result.resources_retained);
    CHECK(!session.IsActive());
    CHECK(modules.GetMappedModuleCount() == 0U);
    CHECK(memory.GetRegionCount() == 0U);
    CHECK(backend.events.empty());
    return true;
}

bool TestLoadSessionCleansAllImagesWhenImportBindingFails() {
    aml_asi::X86GuestMemory memory;
    aml_asi::Win32ThreadContext thread_context;
    aml_asi::Win32ModuleContext modules(nullptr, &thread_context);
    aml_asi::PeMappedImage root = MakeDll(0x00400000U);
    aml_asi::PeMappedImage dependency = MakeDll(0x10000000U);
    AddImport(&root, "dependency.dll", "MissingEntry", 0x2010U);
    AddNamedExport(&dependency, "ExistingEntry", 1U, 0x1100U);

    const aml_asi::Pe32DllDependencyCandidate candidates[] = {
        {"dependency.dll", &dependency},
    };
    const aml_asi::DllMainCallOptions options = MakeCallOptions();
    ProcessTestBackend backend(
        options.stack_base + static_cast<std::uint32_t>(options.stack_size));
    aml_asi::Pe32DllLoadSession session(&memory, &modules, &backend);

    const aml_asi::Pe32DllLoadSessionResult result =
        session.LoadAndAttach("root.dll", &root, candidates, 1U, options);
    CHECK(result.status == aml_asi::Pe32DllLoadSessionStatus::ImportBindingFailed);
    CHECK(result.import_binding_result.status ==
          aml_asi::Win32MappedImportBindingStatus::ImportResolutionFailed);
    CHECK(!result.resources_retained);
    CHECK(!session.IsActive());
    CHECK(modules.GetMappedModuleCount() == 0U);
    CHECK(memory.GetRegionCount() == 0U);
    CHECK(backend.events.empty());
    CHECK(ReadU32(root.bytes.data() + 0x2010U) == 0U);
    return true;
}

bool TestLoadSessionStopsCleanupAtFirstFailedImageAndRetries() {
    aml_asi::X86GuestMemory memory;
    aml_asi::Win32ThreadContext thread_context;
    aml_asi::Win32ModuleContext modules(nullptr, &thread_context);
    aml_asi::PeMappedImage root = MakeDll(0x00400000U);
    aml_asi::PeMappedImage dependency = MakeDll(0x10000000U);
    AddImport(&root, "dependency.dll", "DependencyEntry", 0x2010U);
    AddNamedExport(&dependency, "DependencyEntry", 3U, 0x1100U);

    const aml_asi::Pe32DllDependencyCandidate candidates[] = {
        {"dependency.dll", &dependency},
    };
    const aml_asi::DllMainCallOptions options = MakeCallOptions();
    ProcessTestBackend backend(
        options.stack_base + static_cast<std::uint32_t>(options.stack_size));
    aml_asi::Pe32DllLoadSession session(&memory, &modules, &backend);

    const aml_asi::Pe32DllLoadSessionResult loaded =
        session.LoadAndAttach("root.dll", &root, candidates, 1U, options);
    CHECK(loaded.status == aml_asi::Pe32DllLoadSessionStatus::Success);

    // Change only .data permissions so DllMain can still detach, but root
    // image unmapping must refuse to delete the modified mapping.
    aml_asi::GuestMemoryPermissions previous = 0U;
    CHECK(memory.ProtectRange(
              root.guest_base + 0x2000U, 0x800U,
              aml_asi::kGuestMemoryRead, &previous) ==
          aml_asi::GuestMemoryError::None);
    CHECK(previous ==
          (aml_asi::kGuestMemoryRead | aml_asi::kGuestMemoryWrite));

    const aml_asi::Pe32DllLoadSessionResult cleanup_failed =
        session.DetachAndUnload(0U, options);
    CHECK(cleanup_failed.status == aml_asi::Pe32DllLoadSessionStatus::CleanupFailed);
    CHECK(cleanup_failed.cleanup_memory_error ==
          aml_asi::GuestMemoryError::InvalidImage);
    CHECK(cleanup_failed.resources_retained);
    CHECK(session.GetLoadedDependencyCount() == 1U);
    CHECK(modules.GetMappedModuleCount() == 1U);
    CHECK(memory.IsAddressMapped(root.guest_base, root.info.headers_size));
    CHECK(memory.IsAddressMapped(dependency.guest_base,
                                 dependency.info.headers_size));

    // Restore the expected section permissions; the next cleanup attempt can
    // now remove the root, followed by its dependency.
    CHECK(memory.ProtectRange(
              root.guest_base + 0x2000U, 0x800U,
              aml_asi::kGuestMemoryRead | aml_asi::kGuestMemoryWrite,
              &previous) == aml_asi::GuestMemoryError::None);
    CHECK(previous == aml_asi::kGuestMemoryRead);

    const aml_asi::Pe32DllLoadSessionResult retry =
        session.DetachAndUnload(0U, options);
    CHECK(retry.status == aml_asi::Pe32DllLoadSessionStatus::Success);
    CHECK(!session.IsActive());
    CHECK(modules.GetMappedModuleCount() == 0U);
    CHECK(memory.GetRegionCount() == 0U);
    return true;
}

bool TestLoadSessionRetainsAndRetriesAttachRollback() {
    aml_asi::X86GuestMemory memory;
    aml_asi::Win32ThreadContext thread_context;
    aml_asi::Win32ModuleContext modules(nullptr, &thread_context);
    aml_asi::PeMappedImage root = MakeDll(0x00400000U);
    aml_asi::PeMappedImage dependency = MakeDll(0x10000000U);
    AddImport(&root, "dependency.dll", "DependencyEntry", 0x2010U);
    AddNamedExport(&dependency, "DependencyEntry", 2U, 0x1100U);

    const aml_asi::Pe32DllDependencyCandidate candidates[] = {
        {"dependency.dll", &dependency},
    };
    const aml_asi::DllMainCallOptions options = MakeCallOptions();
    ProcessTestBackend backend(
        options.stack_base + static_cast<std::uint32_t>(options.stack_size),
        root.entry_point, dependency.entry_point);
    aml_asi::Pe32DllLoadSession session(&memory, &modules, &backend);

    const aml_asi::Pe32DllLoadSessionResult attach =
        session.LoadAndAttach("root.dll", &root, candidates, 1U, options);
    CHECK(attach.status ==
          aml_asi::Pe32DllLoadSessionStatus::AttachRollbackPending);
    CHECK(attach.resources_retained);
    CHECK(session.IsActive());
    CHECK(session.GetLoadedDependencyCount() == 1U);
    CHECK(modules.GetMappedModuleCount() == 2U);
    CHECK(backend.events.size() == 4U);
    CHECK(backend.events[0].entry_point == dependency.entry_point);
    CHECK(backend.events[0].reason == 1U);
    CHECK(backend.events[1].entry_point == root.entry_point);
    CHECK(backend.events[1].reason == 1U);
    // A rejected root receives PROCESS_DETACH before dependency rollback.
    CHECK(backend.events[2].entry_point == root.entry_point);
    CHECK(backend.events[2].reason == 0U);
    CHECK(backend.events[3].entry_point == dependency.entry_point);
    CHECK(backend.events[3].reason == 0U);

    const aml_asi::Pe32DllLoadSessionResult retry =
        session.DetachAndUnload(0U, options);
    CHECK(retry.status == aml_asi::Pe32DllLoadSessionStatus::Success);
    CHECK(!session.IsActive());
    CHECK(modules.GetMappedModuleCount() == 0U);
    CHECK(memory.GetRegionCount() == 0U);
    CHECK(backend.events.size() == 5U);
    CHECK(backend.events[4].entry_point == dependency.entry_point);
    CHECK(backend.events[4].reason == 0U);
    return true;
}

bool TestLoadSessionRegistersStaticTlsForInitialAndWorkerThreads() {
    aml_asi::X86GuestMemory memory;
    aml_asi::Win32ThreadContext primary_context(0U, 1U);
    aml_asi::Win32TebContext primary_teb(
        &memory, &primary_context, 1U, 0x50000000U, 0x50001000U,
        0x61000000U, 0x60ff0000U);
    CHECK(primary_teb.Initialize() == aml_asi::Win32TebStatus::Success);

    aml_asi::Win32ModuleContext modules(nullptr, &primary_context);
    aml_asi::Win32StaticTlsManager tls_manager(&memory);
    aml_asi::PeMappedImage root = MakeDll(0x00400000U);
    aml_asi::PeMappedImage dependency = MakeDll(0x10000000U);
    ConfigureStaticTls(&root, 0xa1b2c3d4U);
    ConfigureStaticTls(&dependency, 0x11223344U);
    AddImport(&root, "dependency.dll", "DependencyEntry", 0x2010U);
    AddNamedExport(&dependency, "DependencyEntry", 7U, 0x1100U);

    const aml_asi::Pe32DllDependencyCandidate candidates[] = {
        {"dependency.dll", &dependency},
    };
    const aml_asi::DllMainCallOptions options = MakeCallOptions();
    ProcessTestBackend backend(
        options.stack_base + static_cast<std::uint32_t>(options.stack_size));
    aml_asi::Pe32DllLoadSession session(
        &memory, &modules, &backend, &tls_manager);

    const auto initial_registration = session.RegisterInitialThread(&primary_teb);
    CHECK(initial_registration.status ==
          aml_asi::Pe32DllThreadLifecycleStatus::Success);
    CHECK(tls_manager.GetThreadCount() == 1U);

    const auto loaded = session.LoadAndAttach(
        "root.dll", &root, candidates, 1U, options);
    CHECK(loaded.status == aml_asi::Pe32DllLoadSessionStatus::Success);
    CHECK(tls_manager.GetModuleCount() == 2U);
    CHECK(tls_manager.GetThreadCount() == 1U);
    CHECK(ReadGuestU32(memory, dependency.guest_base + 0x20f0U) == 0U);
    CHECK(ReadGuestU32(memory, root.guest_base + 0x20f0U) == 1U);

    std::uint32_t primary_dependency_block = 0U;
    std::uint32_t primary_root_block = 0U;
    CHECK(primary_teb.GetStaticTlsBlock(0U, &primary_dependency_block));
    CHECK(primary_teb.GetStaticTlsBlock(1U, &primary_root_block));
    CHECK(primary_dependency_block != 0U && primary_root_block != 0U);
    std::uint8_t tls_bytes[8U]{};
    CHECK(memory.ReadBytes(primary_dependency_block, tls_bytes,
                           sizeof(tls_bytes)) == aml_asi::GuestMemoryError::None);
    CHECK(ReadU32(tls_bytes) == 0x11223344U);
    CHECK(ReadU32(tls_bytes + 4U) == 0U);
    CHECK(memory.ReadBytes(primary_root_block, tls_bytes, sizeof(tls_bytes)) ==
          aml_asi::GuestMemoryError::None);
    CHECK(ReadU32(tls_bytes) == 0xa1b2c3d4U);
    CHECK(ReadU32(tls_bytes + 4U) == 0U);

    // The initial thread gets PROCESS_ATTACH only; no duplicate THREAD_ATTACH.
    CHECK(backend.events.size() == 2U);
    CHECK(backend.events[0].entry_point == dependency.entry_point);
    CHECK(backend.events[0].reason == 1U);
    CHECK(backend.events[0].fs_base == primary_teb.GetTebAddress());
    CHECK(backend.events[1].entry_point == root.entry_point);
    CHECK(backend.events[1].reason == 1U);
    CHECK(backend.events[1].fs_base == primary_teb.GetTebAddress());

    aml_asi::Win32ThreadContext worker_context(0U, 2U);
    aml_asi::Win32TebContext worker_teb(
        &memory, &worker_context, 1U, 0x50002000U, 0x50003000U,
        0x61020000U, 0x61010000U);
    CHECK(worker_teb.Initialize() == aml_asi::Win32TebStatus::Success);

    const auto thread_attach = session.AttachThread(&worker_teb, options);
    CHECK(thread_attach.status ==
          aml_asi::Pe32DllThreadLifecycleStatus::Success);
    CHECK(tls_manager.GetThreadCount() == 2U);
    std::uint32_t worker_dependency_block = 0U;
    std::uint32_t worker_root_block = 0U;
    CHECK(worker_teb.GetStaticTlsBlock(0U, &worker_dependency_block));
    CHECK(worker_teb.GetStaticTlsBlock(1U, &worker_root_block));
    CHECK(worker_dependency_block != 0U && worker_root_block != 0U);
    CHECK(worker_dependency_block != primary_dependency_block);
    CHECK(worker_root_block != primary_root_block);
    CHECK(memory.ReadBytes(worker_dependency_block, tls_bytes,
                           sizeof(tls_bytes)) == aml_asi::GuestMemoryError::None);
    CHECK(ReadU32(tls_bytes) == 0x11223344U);
    CHECK(ReadU32(tls_bytes + 4U) == 0U);
    CHECK(memory.ReadBytes(worker_root_block, tls_bytes, sizeof(tls_bytes)) ==
          aml_asi::GuestMemoryError::None);
    CHECK(ReadU32(tls_bytes) == 0xa1b2c3d4U);
    CHECK(ReadU32(tls_bytes + 4U) == 0U);
    CHECK(backend.events.size() == 4U);
    CHECK(backend.events[2].entry_point == dependency.entry_point);
    CHECK(backend.events[2].reason == 2U);
    CHECK(backend.events[2].fs_base == worker_teb.GetTebAddress());
    CHECK(backend.events[3].entry_point == root.entry_point);
    CHECK(backend.events[3].reason == 2U);
    CHECK(backend.events[3].fs_base == worker_teb.GetTebAddress());

    const auto blocked_unload = session.DetachAndUnload(0U, options);
    CHECK(blocked_unload.status == aml_asi::Pe32DllLoadSessionStatus::DetachFailed);
    CHECK(blocked_unload.lifecycle_result.status ==
          aml_asi::Pe32DllLifecycleStatus::ThreadStillAttached);
    CHECK(tls_manager.GetModuleCount() == 2U);
    CHECK(tls_manager.GetThreadCount() == 2U);
    CHECK(modules.GetMappedModuleCount() == 2U);

    const auto worker_detach = session.DetachThread(&worker_teb, options);
    CHECK(worker_detach.status ==
          aml_asi::Pe32DllThreadLifecycleStatus::Success);
    CHECK(tls_manager.GetThreadCount() == 1U);
    CHECK(backend.events.size() == 6U);
    CHECK(backend.events[4].entry_point == root.entry_point);
    CHECK(backend.events[4].reason == 3U);
    CHECK(backend.events[4].fs_base == worker_teb.GetTebAddress());
    CHECK(backend.events[5].entry_point == dependency.entry_point);
    CHECK(backend.events[5].reason == 3U);
    CHECK(backend.events[5].fs_base == worker_teb.GetTebAddress());

    const auto unloaded = session.DetachAndUnload(0U, options);
    CHECK(unloaded.status == aml_asi::Pe32DllLoadSessionStatus::Success);
    CHECK(!session.IsActive());
    CHECK(tls_manager.GetModuleCount() == 0U);
    CHECK(tls_manager.GetThreadCount() == 0U);
    CHECK(modules.GetMappedModuleCount() == 0U);
    // Both caller-owned TEB/vector pairs remain mapped until Destroy is called.
    CHECK(memory.GetRegionCount() == 4U);
    CHECK(backend.events.size() == 8U);
    CHECK(backend.events[6].entry_point == root.entry_point);
    CHECK(backend.events[6].reason == 0U);
    CHECK(backend.events[6].fs_base == primary_teb.GetTebAddress());
    CHECK(backend.events[7].entry_point == dependency.entry_point);
    CHECK(backend.events[7].reason == 0U);
    CHECK(backend.events[7].fs_base == primary_teb.GetTebAddress());

    CHECK(worker_teb.Destroy() == aml_asi::Win32TebStatus::Success);
    CHECK(primary_teb.Destroy() == aml_asi::Win32TebStatus::Success);
    CHECK(memory.GetRegionCount() == 0U);
    return true;
}

bool TestLoadSessionRequiresInitialThreadForStaticTls() {
    aml_asi::X86GuestMemory memory;
    aml_asi::Win32ThreadContext thread_context;
    aml_asi::Win32ModuleContext modules(nullptr, &thread_context);
    aml_asi::PeMappedImage root = MakeDll(0x00400000U);
    ConfigureStaticTls(&root, 0x12345678U);
    const auto options = MakeCallOptions();
    ProcessTestBackend backend(
        options.stack_base + static_cast<std::uint32_t>(options.stack_size));
    aml_asi::Pe32DllLoadSession session(&memory, &modules, &backend);

    const auto result = session.LoadAndAttach("root.dll", &root, nullptr, 0U, options);
    CHECK(result.status == aml_asi::Pe32DllLoadSessionStatus::StaticTlsManagerRequired);
    CHECK(!result.resources_retained);
    CHECK(!session.IsActive());
    CHECK(modules.GetMappedModuleCount() == 0U);
    CHECK(memory.GetRegionCount() == 0U);
    CHECK(backend.events.empty());
    return true;
}

bool TestLoadSessionRequiresInitialTebWhenManagerIsConfigured() {
    aml_asi::X86GuestMemory memory;
    aml_asi::Win32ThreadContext thread_context;
    aml_asi::Win32ModuleContext modules(nullptr, &thread_context);
    aml_asi::Win32StaticTlsManager tls_manager(&memory);
    aml_asi::PeMappedImage root = MakeDll(0x00400000U);
    ConfigureStaticTls(&root, 0x12345678U);
    const auto options = MakeCallOptions();
    ProcessTestBackend backend(
        options.stack_base + static_cast<std::uint32_t>(options.stack_size));
    aml_asi::Pe32DllLoadSession session(
        &memory, &modules, &backend, &tls_manager);

    const auto result = session.LoadAndAttach("root.dll", &root, nullptr, 0U, options);
    CHECK(result.status == aml_asi::Pe32DllLoadSessionStatus::InitialThreadRequired);
    CHECK(!result.resources_retained);
    CHECK(!session.IsActive());
    CHECK(modules.GetMappedModuleCount() == 0U);
    CHECK(tls_manager.GetModuleCount() == 0U);
    CHECK(tls_manager.GetThreadCount() == 0U);
    CHECK(memory.GetRegionCount() == 0U);
    CHECK(backend.events.empty());
    return true;
}

bool TestLoadSessionRollsBackStaticTlsRegistrationFailure() {
    aml_asi::X86GuestMemory memory;
    aml_asi::Win32ThreadContext thread_context;
    aml_asi::Win32TebContext teb(
        &memory, &thread_context, 1U, 0x50000000U, 0x50001000U,
        0x61000000U, 0x60ff0000U);
    CHECK(teb.Initialize() == aml_asi::Win32TebStatus::Success);
    aml_asi::Win32ModuleContext modules(nullptr, &thread_context);
    aml_asi::Win32StaticTlsManager tls_manager(&memory, 0x68000000U,
                                               0x68000004U);
    aml_asi::PeMappedImage root = MakeDll(0x00400000U);
    ConfigureStaticTls(&root, 0x12345678U);
    const auto options = MakeCallOptions();
    ProcessTestBackend backend(
        options.stack_base + static_cast<std::uint32_t>(options.stack_size));
    aml_asi::Pe32DllLoadSession session(
        &memory, &modules, &backend, &tls_manager);
    CHECK(session.RegisterInitialThread(&teb).status ==
          aml_asi::Pe32DllThreadLifecycleStatus::Success);

    const auto result = session.LoadAndAttach("root.dll", &root, nullptr, 0U, options);
    CHECK(result.status ==
          aml_asi::Pe32DllLoadSessionStatus::StaticTlsRegistrationFailed);
    CHECK(result.static_tls_status ==
          aml_asi::Win32StaticTlsStatus::AddressSpaceExhausted);
    CHECK(!result.resources_retained);
    CHECK(!session.IsActive());
    CHECK(modules.GetMappedModuleCount() == 0U);
    CHECK(tls_manager.GetModuleCount() == 0U);
    CHECK(tls_manager.GetThreadCount() == 0U);
    CHECK(memory.GetRegionCount() == 2U);
    CHECK(backend.events.empty());
    CHECK(teb.Destroy() == aml_asi::Win32TebStatus::Success);
    CHECK(memory.GetRegionCount() == 0U);
    return true;
}


bool TestLoadSessionManagesDynamicTlsWithoutStaticManager() {
    aml_asi::X86GuestMemory memory;
    aml_asi::Win32ThreadContext primary_context(0U, 11U);
    aml_asi::Win32TebContext primary_teb(
        &memory, &primary_context, 11U, 0x50000000U, 0x50001000U,
        0x61000000U, 0x60ff0000U);
    CHECK(primary_teb.Initialize() == aml_asi::Win32TebStatus::Success);

    aml_asi::Win32ModuleContext modules(nullptr, &primary_context);
    aml_asi::Win32DynamicTlsManager dynamic_tls_manager;
    aml_asi::PeMappedImage root = MakeDll(0x00400000U);
    const auto options = MakeCallOptions();
    ProcessTestBackend backend(
        options.stack_base + static_cast<std::uint32_t>(options.stack_size));
    aml_asi::Pe32DllLoadSession session(
        &memory, &modules, &backend, nullptr, &dynamic_tls_manager);

    const auto initial_registration = session.RegisterInitialThread(&primary_teb);
    CHECK(initial_registration.status ==
          aml_asi::Pe32DllThreadLifecycleStatus::Success);
    CHECK(dynamic_tls_manager.GetThreadCount() == 1U);
    CHECK(dynamic_tls_manager.IsThreadRegistered(&primary_context));

    aml_asi::Win32DynamicTlsApiContext primary_api_context{};
    CHECK(session.CreateDynamicTlsApiContext(
        &primary_teb, &primary_api_context));
    CHECK(primary_api_context.manager == &dynamic_tls_manager);
    CHECK(primary_api_context.thread_context == &primary_context);

    std::uint32_t tls_index = aml_asi::kWin32DynamicTlsSlotCount;
    CHECK(dynamic_tls_manager.Allocate(&primary_context, &tls_index) ==
          aml_asi::Win32DynamicTlsStatus::Success);
    CHECK(tls_index < aml_asi::kWin32DynamicTlsSlotCount);
    CHECK(dynamic_tls_manager.SetValue(
              &primary_context, tls_index, 0x11223344U) ==
          aml_asi::Win32DynamicTlsStatus::Success);
    std::uint32_t tls_value = 0U;
    CHECK(dynamic_tls_manager.GetValue(
              &primary_context, tls_index, &tls_value) ==
          aml_asi::Win32DynamicTlsStatus::Success);
    CHECK(tls_value == 0x11223344U);
    CHECK(primary_teb.GetDynamicTlsValue(tls_index, &tls_value));
    CHECK(tls_value == 0x11223344U);

    const auto loaded =
        session.LoadAndAttach("root.dll", &root, nullptr, 0U, options);
    CHECK(loaded.status == aml_asi::Pe32DllLoadSessionStatus::Success);
    CHECK(dynamic_tls_manager.GetThreadCount() == 1U);

    aml_asi::Win32ThreadContext worker_context(0U, 12U);
    aml_asi::Win32TebContext worker_teb(
        &memory, &worker_context, 11U, 0x50002000U, 0x50003000U,
        0x61020000U, 0x61010000U);
    CHECK(worker_teb.Initialize() == aml_asi::Win32TebStatus::Success);

    const auto worker_attach = session.AttachThread(&worker_teb, options);
    CHECK(worker_attach.status ==
          aml_asi::Pe32DllThreadLifecycleStatus::Success);
    CHECK(dynamic_tls_manager.GetThreadCount() == 2U);
    CHECK(dynamic_tls_manager.IsThreadRegistered(&worker_context));

    aml_asi::Win32DynamicTlsApiContext worker_api_context{};
    CHECK(session.CreateDynamicTlsApiContext(&worker_teb, &worker_api_context));
    CHECK(worker_api_context.manager == &dynamic_tls_manager);
    CHECK(worker_api_context.thread_context == &worker_context);

    CHECK(dynamic_tls_manager.GetValue(
              &worker_context, tls_index, &tls_value) ==
          aml_asi::Win32DynamicTlsStatus::Success);
    CHECK(tls_value == 0U);
    CHECK(worker_teb.GetDynamicTlsValue(tls_index, &tls_value));
    CHECK(tls_value == 0U);
    CHECK(dynamic_tls_manager.SetValue(
              &worker_context, tls_index, 0xaabbccddU) ==
          aml_asi::Win32DynamicTlsStatus::Success);
    CHECK(worker_teb.GetDynamicTlsValue(tls_index, &tls_value));
    CHECK(tls_value == 0xaabbccddU);
    CHECK(dynamic_tls_manager.GetValue(
              &primary_context, tls_index, &tls_value) ==
          aml_asi::Win32DynamicTlsStatus::Success);
    CHECK(tls_value == 0x11223344U);

    const auto worker_detach = session.DetachThread(&worker_teb, options);
    CHECK(worker_detach.status ==
          aml_asi::Pe32DllThreadLifecycleStatus::Success);
    CHECK(dynamic_tls_manager.GetThreadCount() == 1U);
    CHECK(!dynamic_tls_manager.IsThreadRegistered(&worker_context));
    CHECK(worker_teb.GetDynamicTlsValue(tls_index, &tls_value));
    CHECK(tls_value == 0U);
    CHECK(!session.CreateDynamicTlsApiContext(&worker_teb, &worker_api_context));

    CHECK(dynamic_tls_manager.Free(&primary_context, tls_index) ==
          aml_asi::Win32DynamicTlsStatus::Success);
    CHECK(primary_teb.GetDynamicTlsValue(tls_index, &tls_value));
    CHECK(tls_value == 0U);
    const auto unloaded = session.DetachAndUnload(0U, options);
    CHECK(unloaded.status == aml_asi::Pe32DllLoadSessionStatus::Success);
    CHECK(!session.IsActive());
    CHECK(dynamic_tls_manager.GetThreadCount() == 0U);
    CHECK(modules.GetMappedModuleCount() == 0U);

    CHECK(worker_teb.Destroy() == aml_asi::Win32TebStatus::Success);
    CHECK(primary_teb.Destroy() == aml_asi::Win32TebStatus::Success);
    CHECK(memory.GetRegionCount() == 0U);
    return true;
}

bool TestLoadSessionBindsProcessPebForDynamicTls() {
    aml_asi::X86GuestMemory memory;
    constexpr std::uint32_t peb_address = 0x48000000U;
    aml_asi::Win32PebContext peb(&memory, peb_address, 0x00400000U);
    CHECK(peb.Initialize() == aml_asi::Win32PebStatus::Success);

    aml_asi::Win32ThreadContext primary_context(0U, 31U);
    aml_asi::Win32TebContext primary_teb(
        &memory, &primary_context, 31U, 0x50000000U, 0x50001000U,
        0x61000000U, 0x60ff0000U, peb_address);
    CHECK(primary_teb.Initialize() == aml_asi::Win32TebStatus::Success);

    aml_asi::Win32ModuleContext modules(nullptr, &primary_context);
    aml_asi::Win32DynamicTlsManager dynamic_tls_manager;
    aml_asi::PeMappedImage root = MakeDll(0x00400000U);
    const auto options = MakeCallOptions();
    ProcessTestBackend backend(
        options.stack_base + static_cast<std::uint32_t>(options.stack_size));
    aml_asi::Pe32DllLoadSession session(
        &memory, &modules, &backend, nullptr, &dynamic_tls_manager, &peb);

    // The load session binds the manager to its PEB before registering the first TEB.
    const auto initial = session.RegisterInitialThread(&primary_teb);
    CHECK(initial.status == aml_asi::Pe32DllThreadLifecycleStatus::Success);
    CHECK(initial.dynamic_tls_status ==
          aml_asi::Win32DynamicTlsStatus::Success);
    CHECK(dynamic_tls_manager.GetThreadCount() == 1U);
    CHECK(dynamic_tls_manager.IsThreadRegistered(&primary_context));
    CHECK(peb.GetRegisteredTebCount() == 1U);
    CHECK(peb.Destroy() == aml_asi::Win32PebStatus::TebsStillRegistered);
    CHECK(peb.IsInitialized());

    aml_asi::Win32DynamicTlsApiContext primary_api{};
    CHECK(session.CreateDynamicTlsApiContext(&primary_teb, &primary_api));
    std::uint32_t tls_index = aml_asi::kWin32DynamicTlsSlotCount;
    CHECK(primary_api.manager->Allocate(primary_api.thread_context,
                                         &tls_index) ==
          aml_asi::Win32DynamicTlsStatus::Success);
    CHECK(tls_index == 1U);
    bool allocated = false;
    CHECK(peb.IsTlsIndexAllocated(tls_index, &allocated) ==
          aml_asi::Win32PebTlsStatus::Success && allocated);
    CHECK(primary_api.manager->SetValue(
              primary_api.thread_context, tls_index, 0x12345678U) ==
          aml_asi::Win32DynamicTlsStatus::Success);

    const auto loaded =
        session.LoadAndAttach("root.dll", &root, nullptr, 0U, options);
    CHECK(loaded.status == aml_asi::Pe32DllLoadSessionStatus::Success);
    CHECK(peb.Destroy() == aml_asi::Win32PebStatus::ModulesStillRegistered);
    CHECK(peb.GetRegisteredTebCount() == 1U);

    // A TEB attached to another PEB must not enter this process session.
    constexpr std::uint32_t other_peb_address = 0x49000000U;
    aml_asi::Win32PebContext other_peb(&memory, other_peb_address);
    CHECK(other_peb.Initialize() == aml_asi::Win32PebStatus::Success);
    aml_asi::Win32ThreadContext wrong_context(0U, 32U);
    aml_asi::Win32TebContext wrong_teb(
        &memory, &wrong_context, 31U, 0x50002000U, 0x50003000U,
        0x61020000U, 0x61010000U, other_peb_address);
    CHECK(wrong_teb.Initialize() == aml_asi::Win32TebStatus::Success);
    const auto wrong_attach = session.AttachThread(&wrong_teb, options);
    CHECK(wrong_attach.status ==
          aml_asi::Pe32DllThreadLifecycleStatus::DynamicTlsRegistrationFailed);
    CHECK(wrong_attach.dynamic_tls_status ==
          aml_asi::Win32DynamicTlsStatus::PebAccessFailed);
    CHECK(dynamic_tls_manager.GetThreadCount() == 1U);

    aml_asi::Win32ThreadContext worker_context(0U, 33U);
    aml_asi::Win32TebContext worker_teb(
        &memory, &worker_context, 31U, 0x50004000U, 0x50005000U,
        0x61040000U, 0x61030000U, peb_address);
    CHECK(worker_teb.Initialize() == aml_asi::Win32TebStatus::Success);
    const auto worker_attach = session.AttachThread(&worker_teb, options);
    CHECK(worker_attach.status ==
          aml_asi::Pe32DllThreadLifecycleStatus::Success);
    CHECK(dynamic_tls_manager.GetThreadCount() == 2U);
    CHECK(peb.GetRegisteredTebCount() == 2U);

    std::uint32_t tls_value = 0U;
    CHECK(dynamic_tls_manager.GetValue(
              &worker_context, tls_index, &tls_value) ==
          aml_asi::Win32DynamicTlsStatus::Success);
    CHECK(tls_value == 0U);
    CHECK(dynamic_tls_manager.GetValue(
              &primary_context, tls_index, &tls_value) ==
          aml_asi::Win32DynamicTlsStatus::Success);
    CHECK(tls_value == 0x12345678U);

    const auto worker_detach = session.DetachThread(&worker_teb, options);
    CHECK(worker_detach.status ==
          aml_asi::Pe32DllThreadLifecycleStatus::Success);
    CHECK(dynamic_tls_manager.GetThreadCount() == 1U);
    // Detaching a worker does not destroy its caller-owned TEB or release its PEB reference.
    CHECK(peb.GetRegisteredTebCount() == 2U);

    CHECK(dynamic_tls_manager.Free(&primary_context, tls_index) ==
          aml_asi::Win32DynamicTlsStatus::Success);
    CHECK(peb.IsTlsIndexAllocated(tls_index, &allocated) ==
          aml_asi::Win32PebTlsStatus::Success && !allocated);
    const auto unloaded = session.DetachAndUnload(0U, options);
    CHECK(unloaded.status == aml_asi::Pe32DllLoadSessionStatus::Success);
    CHECK(dynamic_tls_manager.GetThreadCount() == 0U);
    CHECK(modules.GetMappedModuleCount() == 0U);
    CHECK(peb.ValidateLoaderLists() ==
          aml_asi::Win32PebLoaderStatus::Success);
    // The modules are gone, but both caller-owned TEBs still reference the PEB.
    CHECK(peb.GetRegisteredTebCount() == 2U);
    CHECK(peb.Destroy() == aml_asi::Win32PebStatus::TebsStillRegistered);

    CHECK(worker_teb.Destroy() == aml_asi::Win32TebStatus::Success);
    CHECK(peb.GetRegisteredTebCount() == 1U);
    CHECK(wrong_teb.Destroy() == aml_asi::Win32TebStatus::Success);
    CHECK(primary_teb.Destroy() == aml_asi::Win32TebStatus::Success);
    CHECK(peb.GetRegisteredTebCount() == 0U);
    CHECK(dynamic_tls_manager.UnbindProcessPeb() ==
          aml_asi::Win32DynamicTlsStatus::Success);
    CHECK(modules.UnbindProcessPeb());
    CHECK(session.UnbindProcessPeb());
    CHECK(other_peb.Destroy() == aml_asi::Win32PebStatus::Success);
    CHECK(peb.Destroy() == aml_asi::Win32PebStatus::Success);
    CHECK(memory.GetRegionCount() == 0U);
    return true;
}

bool TestLoadSessionPropagatesModuleContextPebLoss() {
    aml_asi::X86GuestMemory memory;
    auto peb = std::make_unique<aml_asi::Win32PebContext>(
        &memory, 0x47300000U);
    CHECK(peb->Initialize() == aml_asi::Win32PebStatus::Success);

    constexpr std::uint32_t initial_last_error = 0x12345678U;
    aml_asi::Win32ThreadContext thread_context(initial_last_error);
    aml_asi::Win32ModuleContext modules(nullptr, &thread_context);
    CHECK(modules.BindProcessPeb(peb.get()));

    // The module context loses its PEB independently of the load session.
    peb.reset();

    ProcessTestBackend backend(0U);
    aml_asi::Pe32DllLoadSession session(&memory, &modules, &backend);
    aml_asi::PeMappedImage root = MakeDll(0x00400000U);
    const auto result = session.LoadAndAttach(
        "root.dll", &root, nullptr, 0U, MakeCallOptions());

    CHECK(result.status == aml_asi::Pe32DllLoadSessionStatus::ProcessPebBindingLost);
    CHECK(result.registration_status ==
          aml_asi::Win32ModuleRegistrationStatus::ProcessPebBindingLost);
    CHECK(!result.resources_retained);
    CHECK(!session.IsActive());
    CHECK(modules.GetMappedModuleCount() == 0U);
    CHECK(thread_context.GetLastError() == initial_last_error);
    CHECK(std::string(aml_asi::Pe32DllLoadSessionStatusName(result.status)) ==
          "process PEB binding was invalidated; DLL callbacks are blocked");
    CHECK(memory.GetRegionCount() == 0U);
    CHECK(backend.events.empty());
    return true;
}

bool TestPebTracksLoadSessionLifetime() {
    aml_asi::X86GuestMemory memory;
    constexpr std::uint32_t peb_address = 0x47000000U;
    aml_asi::Win32PebContext peb(&memory, peb_address);
    CHECK(peb.Initialize() == aml_asi::Win32PebStatus::Success);
    aml_asi::Win32ThreadContext thread_context;
    aml_asi::Win32ModuleContext modules(nullptr, &thread_context);
    ProcessTestBackend backend(0U);
    {
        aml_asi::Pe32DllLoadSession session(
            &memory, &modules, &backend, nullptr, nullptr, &peb);
        CHECK(peb.Destroy() == aml_asi::Win32PebStatus::LoadSessionStillBound);
        CHECK(session.UnbindProcessPeb());
        CHECK(peb.Destroy() == aml_asi::Win32PebStatus::Success);
    }

    // The session destructor releases the PEB lease when explicit unbind is not used.
    aml_asi::Win32PebContext second_peb(&memory, 0x47010000U);
    CHECK(second_peb.Initialize() == aml_asi::Win32PebStatus::Success);
    {
        aml_asi::Pe32DllLoadSession scoped_session(
            &memory, &modules, &backend, nullptr, nullptr, &second_peb);
        CHECK(second_peb.Destroy() == aml_asi::Win32PebStatus::LoadSessionStillBound);
    }
    CHECK(second_peb.Destroy() == aml_asi::Win32PebStatus::Success);
    CHECK(memory.GetRegionCount() == 0U);
    return true;
}

bool TestPebDestructorInvalidatesLoadSession() {
    aml_asi::X86GuestMemory memory;
    aml_asi::Win32ThreadContext thread_context;
    aml_asi::Win32ModuleContext modules(nullptr, &thread_context);
    ProcessTestBackend backend(0U);
    auto peb = std::make_unique<aml_asi::Win32PebContext>(
        &memory, 0x47100000U);
    CHECK(peb->Initialize() == aml_asi::Win32PebStatus::Success);
    aml_asi::Pe32DllLoadSession session(
        &memory, &modules, &backend, nullptr, nullptr, peb.get());
    CHECK(peb->Destroy() == aml_asi::Win32PebStatus::LoadSessionStillBound);
    peb.reset();  // PEB notifies the still-live session before unmapping.
    CHECK(session.RegisterInitialThread(nullptr).status ==
          aml_asi::Pe32DllThreadLifecycleStatus::ProcessPebBindingLost);
    return true;
}


bool TestModuleContextPebInvalidationBlocksUnboundSessionDetach() {
    aml_asi::X86GuestMemory memory;
    auto peb = std::make_unique<aml_asi::Win32PebContext>(
        &memory, 0x47400000U);
    CHECK(peb->Initialize() == aml_asi::Win32PebStatus::Success);

    aml_asi::Win32ThreadContext thread_context;
    aml_asi::Win32ModuleContext modules(nullptr, &thread_context);
    CHECK(modules.BindProcessPeb(peb.get()));

    // This session does not receive the PEB pointer directly; it relies on the module context.
    aml_asi::PeMappedImage root = MakeDll(0x00400000U);
    const auto options = MakeCallOptions();
    ProcessTestBackend backend(
        options.stack_base + static_cast<std::uint32_t>(options.stack_size));
    aml_asi::Pe32DllLoadSession session(&memory, &modules, &backend);

    const auto loaded = session.LoadAndAttach(
        "root.dll", &root, nullptr, 0U, options);
    CHECK(loaded.status == aml_asi::Pe32DllLoadSessionStatus::Success);
    CHECK(backend.events.size() == 1U);
    CHECK(modules.GetMappedModuleCount() == 1U);

    peb.reset();  // Invalidates the module context, but not a directly bound session.

    // A rejected reload must report the mappings retained from the earlier load.
    aml_asi::PeMappedImage rejected_root = MakeDll(0x00410000U);
    const auto rejected_load = session.LoadAndAttach(
        "rejected.dll", &rejected_root, nullptr, 0U, options);
    CHECK(rejected_load.status ==
          aml_asi::Pe32DllLoadSessionStatus::ProcessPebBindingLost);
    CHECK(rejected_load.registration_status ==
          aml_asi::Win32ModuleRegistrationStatus::ProcessPebBindingLost);
    CHECK(rejected_load.resources_retained);
    CHECK(rejected_load.loaded_dependency_count ==
          session.GetLoadedDependencyCount());
    CHECK(session.IsActive());
    CHECK(!memory.IsAddressMapped(
        rejected_root.guest_base, rejected_root.info.headers_size));

    CHECK(session.RegisterInitialThread(nullptr).status ==
          aml_asi::Pe32DllThreadLifecycleStatus::ProcessPebBindingLost);
    CHECK(session.AttachThread(nullptr, options).status ==
          aml_asi::Pe32DllThreadLifecycleStatus::ProcessPebBindingLost);
    CHECK(session.DetachThread(nullptr, options).status ==
          aml_asi::Pe32DllThreadLifecycleStatus::ProcessPebBindingLost);

    const auto unload = session.DetachAndUnload(0U, options);
    CHECK(unload.status == aml_asi::Pe32DllLoadSessionStatus::ProcessPebBindingLost);
    CHECK(unload.resources_retained);
    CHECK(session.IsActive());
    CHECK(modules.GetMappedModuleCount() == 1U);
    CHECK(memory.IsAddressMapped(root.guest_base, root.info.headers_size));
    CHECK(backend.events.size() == 1U);  // No DLL_PROCESS_DETACH callback ran.
    return true;
}

bool TestPebInvalidationBlocksDllDetachCallbacks() {
    aml_asi::X86GuestMemory memory;
    constexpr std::uint32_t peb_address = 0x47200000U;
    auto peb = std::make_unique<aml_asi::Win32PebContext>(
        &memory, peb_address);
    CHECK(peb->Initialize() == aml_asi::Win32PebStatus::Success);

    aml_asi::Win32ThreadContext primary_context(0U, 41U);
    aml_asi::Win32TebContext primary_teb(
        &memory, &primary_context, 41U, 0x52000000U, 0x52001000U,
        0x63000000U, 0x62ff0000U, peb_address);
    CHECK(primary_teb.Initialize() == aml_asi::Win32TebStatus::Success);

    aml_asi::Win32ThreadContext worker_context(0U, 42U);
    aml_asi::Win32TebContext worker_teb(
        &memory, &worker_context, 41U, 0x52002000U, 0x52003000U,
        0x63020000U, 0x63010000U, peb_address);
    CHECK(worker_teb.Initialize() == aml_asi::Win32TebStatus::Success);

    aml_asi::Win32ModuleContext modules(nullptr, &primary_context);
    aml_asi::Win32DynamicTlsManager dynamic_tls_manager;
    aml_asi::PeMappedImage root = MakeDll(0x00400000U);
    const auto options = MakeCallOptions();
    ProcessTestBackend backend(
        options.stack_base + static_cast<std::uint32_t>(options.stack_size));
    aml_asi::Pe32DllLoadSession session(
        &memory, &modules, &backend, nullptr, &dynamic_tls_manager, peb.get());

    CHECK(session.RegisterInitialThread(&primary_teb).status ==
          aml_asi::Pe32DllThreadLifecycleStatus::Success);
    CHECK(session.LoadAndAttach("root.dll", &root, nullptr, 0U, options).status ==
          aml_asi::Pe32DllLoadSessionStatus::Success);
    CHECK(session.AttachThread(&worker_teb, options).status ==
          aml_asi::Pe32DllThreadLifecycleStatus::Success);
    const std::size_t callbacks_before_invalidation = backend.events.size();
    CHECK(callbacks_before_invalidation == 2U);

    peb.reset();  // Invalidates the PEB, both TEB bindings, and the TLS manager.

    aml_asi::Win32DynamicTlsApiContext worker_api{};
    CHECK(!session.CreateDynamicTlsApiContext(&worker_teb, &worker_api));
    CHECK(session.AttachThread(&worker_teb, options).status ==
          aml_asi::Pe32DllThreadLifecycleStatus::ProcessPebBindingLost);
    CHECK(session.DetachThread(&worker_teb, options).status ==
          aml_asi::Pe32DllThreadLifecycleStatus::ProcessPebBindingLost);

    const auto unload = session.DetachAndUnload(0U, options);
    CHECK(unload.status ==
          aml_asi::Pe32DllLoadSessionStatus::ProcessPebBindingLost);
    CHECK(unload.resources_retained);
    CHECK(session.IsActive());
    CHECK(modules.GetMappedModuleCount() == 1U);
    CHECK(backend.events.size() == callbacks_before_invalidation);
    return true;
}

bool TestLoadSessionRequiresInitialThreadForDynamicTls() {
    aml_asi::X86GuestMemory memory;
    aml_asi::Win32ThreadContext thread_context(0U, 21U);
    aml_asi::Win32ModuleContext modules(nullptr, &thread_context);
    aml_asi::Win32DynamicTlsManager dynamic_tls_manager;
    aml_asi::PeMappedImage root = MakeDll(0x00400000U);
    const auto options = MakeCallOptions();
    ProcessTestBackend backend(
        options.stack_base + static_cast<std::uint32_t>(options.stack_size));
    aml_asi::Pe32DllLoadSession session(
        &memory, &modules, &backend, nullptr, &dynamic_tls_manager);

    const auto result =
        session.LoadAndAttach("root.dll", &root, nullptr, 0U, options);
    CHECK(result.status ==
          aml_asi::Pe32DllLoadSessionStatus::InitialThreadRequired);
    CHECK(!result.resources_retained);
    CHECK(!session.IsActive());
    CHECK(dynamic_tls_manager.GetThreadCount() == 0U);
    CHECK(modules.GetMappedModuleCount() == 0U);
    CHECK(memory.GetRegionCount() == 0U);
    CHECK(backend.events.empty());
    return true;
}

bool TestLoadSessionReportsDynamicTlsThreadCapacityFailure() {
    aml_asi::X86GuestMemory memory;
    aml_asi::Win32DynamicTlsManager dynamic_tls_manager;
    std::vector<aml_asi::Win32ThreadContext> registered_threads;
    registered_threads.reserve(aml_asi::kWin32MaximumDynamicTlsThreads);
    for (std::size_t index = 0U;
         index < aml_asi::kWin32MaximumDynamicTlsThreads; ++index) {
        registered_threads.emplace_back(0U, static_cast<std::uint32_t>(index + 1U));
        CHECK(dynamic_tls_manager.RegisterThread(&registered_threads.back()) ==
              aml_asi::Win32DynamicTlsStatus::Success);
    }

    aml_asi::Win32ThreadContext overflow_context(0U, 999U);
    aml_asi::Win32TebContext overflow_teb(
        &memory, &overflow_context, 1U, 0x50000000U, 0x50001000U,
        0x61000000U, 0x60ff0000U);
    CHECK(overflow_teb.Initialize() == aml_asi::Win32TebStatus::Success);
    aml_asi::Win32ModuleContext modules(nullptr, &overflow_context);
    const auto options = MakeCallOptions();
    ProcessTestBackend backend(
        options.stack_base + static_cast<std::uint32_t>(options.stack_size));
    aml_asi::Pe32DllLoadSession session(
        &memory, &modules, &backend, nullptr, &dynamic_tls_manager);

    const auto registration = session.RegisterInitialThread(&overflow_teb);
    CHECK(registration.status ==
          aml_asi::Pe32DllThreadLifecycleStatus::DynamicTlsRegistrationFailed);
    CHECK(registration.dynamic_tls_status ==
          aml_asi::Win32DynamicTlsStatus::CapacityExceeded);
    CHECK(dynamic_tls_manager.GetThreadCount() ==
          aml_asi::kWin32MaximumDynamicTlsThreads);
    CHECK(!session.IsActive());

    CHECK(overflow_teb.Destroy() == aml_asi::Win32TebStatus::Success);
    for (auto& thread : registered_threads) {
        CHECK(dynamic_tls_manager.UnregisterThread(&thread) ==
              aml_asi::Win32DynamicTlsStatus::Success);
    }
    CHECK(dynamic_tls_manager.GetThreadCount() == 0U);
    CHECK(memory.GetRegionCount() == 0U);
    return true;
}

}  // namespace

int main() {
    const bool passed =
        TestLoadSessionMapsBindsAttachesAndRetriesDetach() &&
        TestLoadSessionCleansRootWhenDependencyPlanningFails() &&
        TestLoadSessionCleansAllImagesWhenImportBindingFails() &&
        TestLoadSessionStopsCleanupAtFirstFailedImageAndRetries() &&
        TestLoadSessionRetainsAndRetriesAttachRollback() &&
        TestLoadSessionRegistersStaticTlsForInitialAndWorkerThreads() &&
        TestLoadSessionRequiresInitialThreadForStaticTls() &&
        TestLoadSessionRequiresInitialTebWhenManagerIsConfigured() &&
        TestLoadSessionRollsBackStaticTlsRegistrationFailure() &&
        TestLoadSessionManagesDynamicTlsWithoutStaticManager() &&
        TestPebTracksLoadSessionLifetime() &&
        TestPebDestructorInvalidatesLoadSession() &&
        TestLoadSessionPropagatesModuleContextPebLoss() &&
        TestModuleContextPebInvalidationBlocksUnboundSessionDetach() &&
        TestPebInvalidationBlocksDllDetachCallbacks() &&
        TestLoadSessionBindsProcessPebForDynamicTls() &&
        TestLoadSessionRequiresInitialThreadForDynamicTls() &&
        TestLoadSessionReportsDynamicTlsThreadCapacityFailure();
    if (!passed) {
        return 1;
    }
    std::cout << "All PE32 DLL load-session tests passed (18 cases).\n";
    return 0;
}
