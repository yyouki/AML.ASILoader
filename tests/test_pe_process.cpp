#include "aml_asi/pe_process.h"

#include <cstdint>
#include <iostream>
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
            ReadU32(frame + 8U), ReadU32(frame + 12U)};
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
    aml_asi::Pe32DllLoadSession session(&memory, &modules, &backend);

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

    const aml_asi::Pe32DllLoadSessionResult failed_detach =
        session.DetachAndUnload(0U, options);
    CHECK(failed_detach.status == aml_asi::Pe32DllLoadSessionStatus::DetachFailed);
    CHECK(failed_detach.resources_retained);
    CHECK(modules.GetMappedModuleCount() == 2U);
    CHECK(memory.IsAddressMapped(root.guest_base, root.info.headers_size));
    CHECK(memory.IsAddressMapped(dependency.guest_base,
                                 dependency.info.headers_size));

    const aml_asi::Pe32DllLoadSessionResult unloaded =
        session.DetachAndUnload(0U, options);
    CHECK(unloaded.status == aml_asi::Pe32DllLoadSessionStatus::Success);
    CHECK(!session.IsActive());
    CHECK(session.GetLoadedDependencyCount() == 0U);
    CHECK(modules.GetMappedModuleCount() == 0U);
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

}  // namespace

int main() {
    const bool passed =
        TestLoadSessionMapsBindsAttachesAndRetriesDetach() &&
        TestLoadSessionCleansRootWhenDependencyPlanningFails() &&
        TestLoadSessionCleansAllImagesWhenImportBindingFails() &&
        TestLoadSessionStopsCleanupAtFirstFailedImageAndRetries() &&
        TestLoadSessionRetainsAndRetriesAttachRollback();
    if (!passed) {
        return 1;
    }
    std::cout << "All PE32 DLL load-session tests passed (5 cases).\n";
    return 0;
}
