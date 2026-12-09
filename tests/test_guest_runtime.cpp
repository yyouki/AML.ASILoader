#include "aml_asi/guest_runtime.h"
#include "aml_asi/win32_api.h"

#include <algorithm>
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

bool SegmentRegisterEquals(
    const aml_asi::X86SegmentRegisterState& left,
    const aml_asi::X86SegmentRegisterState& right) {
    return left.selector == right.selector &&
           left.attributes == right.attributes &&
           left.base == right.base &&
           left.limit == right.limit;
}

bool SegmentStateEquals(const aml_asi::X86SegmentState& left,
                        const aml_asi::X86SegmentState& right) {
    return SegmentRegisterEquals(left.cs, right.cs) &&
           SegmentRegisterEquals(left.ds, right.ds) &&
           SegmentRegisterEquals(left.es, right.es) &&
           SegmentRegisterEquals(left.fs, right.fs) &&
           SegmentRegisterEquals(left.gs, right.gs) &&
           SegmentRegisterEquals(left.ss, right.ss);
}

struct DllLifecycleEvent {
    std::uint32_t entry_point = 0U;
    std::uint32_t module_handle = 0U;
    std::uint32_t reason = 0U;
    std::uint32_t reserved = 0U;
};

aml_asi::PeMappedImage MakeMappablePeImage(std::uint32_t guest_base);

struct TlsCallbackEvent {
    std::uint32_t callback_address = 0U;
    std::uint32_t module_handle = 0U;
    std::uint32_t reason = 0U;
    std::uint32_t reserved = 0U;
};

class TlsCallbackRecordingBackend final : public aml_asi::X86ExecutionBackend {
public:
    explicit TlsCallbackRecordingBackend(std::uint32_t expected_stack_top,
                                         bool fail = false)
        : expected_stack_top_(expected_stack_top), fail_(fail) {}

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
        events.push_back({
            cpu->eip, ReadU32(frame + 4U),
            ReadU32(frame + 8U), ReadU32(frame + 12U)
        });
        frame_valid =
            ReadU32(frame) == options.stop_address &&
            ReadU32(frame + 12U) == 0U &&
            cpu->eflags == 0x202U;
        if (fail_) {
            return {aml_asi::X86ExecutionStatus::BackendError, 3U, cpu->eip};
        }

        // TLS callbacks return VOID; deliberately leave EAX as zero.
        cpu->eax = 0U;
        cpu->eip = options.stop_address;
        cpu->esp = expected_stack_top_;
        return {aml_asi::X86ExecutionStatus::StopAddressReached, 7U, 0U};
    }

    std::vector<TlsCallbackEvent> events;
    bool frame_valid = false;

private:
    std::uint32_t expected_stack_top_;
    bool fail_;
};

struct IntegratedTlsLifecycleEvent {
    std::uint32_t address = 0U;
    std::uint32_t module_handle = 0U;
    std::uint32_t reason = 0U;
    std::uint32_t reserved = 0U;
    bool is_tls_callback = false;
    std::uint32_t fs_base = 0U;
};

class IntegratedTlsLifecycleBackend final
    : public aml_asi::X86ExecutionBackend {
public:
    IntegratedTlsLifecycleBackend(
        std::uint32_t expected_stack_top,
        std::vector<std::uint32_t> callback_addresses,
        std::uint32_t rejected_dllmain_attach = 0U,
        std::uint32_t failed_callback_address = 0U,
        std::uint32_t failed_callback_reason = 0U)
        : expected_stack_top_(expected_stack_top),
          callback_addresses_(std::move(callback_addresses)),
          rejected_dllmain_attach_(rejected_dllmain_attach),
          failed_callback_address_(failed_callback_address),
          failed_callback_reason_(failed_callback_reason) {}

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

        const bool is_callback =
            std::find(callback_addresses_.begin(),
                      callback_addresses_.end(), cpu->eip) !=
            callback_addresses_.end();
        const IntegratedTlsLifecycleEvent event{
            cpu->eip, ReadU32(frame + 4U), ReadU32(frame + 8U),
            ReadU32(frame + 12U), is_callback, cpu->segments.fs.base
        };
        events.push_back(event);
        frame_valid = ReadU32(frame) == options.stop_address &&
                      event.module_handle != 0U &&
                      (!is_callback || event.reserved == 0U);

        if (is_callback && cpu->eip == failed_callback_address_ &&
            event.reason == failed_callback_reason_ &&
            !callback_failure_used_) {
            callback_failure_used_ = true;
            return {aml_asi::X86ExecutionStatus::BackendError, 4U, cpu->eip};
        }

        // TLS callbacks return VOID; only DllMain's attach BOOL is meaningful.
        cpu->eax = (!is_callback && event.reason == 1U &&
                    cpu->eip != rejected_dllmain_attach_) ? 1U : 0U;
        cpu->eip = options.stop_address;
        cpu->esp = expected_stack_top_;
        return {aml_asi::X86ExecutionStatus::StopAddressReached, 8U, 0U};
    }

    std::vector<IntegratedTlsLifecycleEvent> events;
    bool frame_valid = false;

private:
    std::uint32_t expected_stack_top_;
    std::vector<std::uint32_t> callback_addresses_;
    std::uint32_t rejected_dllmain_attach_;
    std::uint32_t failed_callback_address_;
    std::uint32_t failed_callback_reason_;
    bool callback_failure_used_ = false;
};

void ConfigureLifecycleTls(
    aml_asi::PeMappedImage* image,
    std::initializer_list<std::uint32_t> callback_rvas) {
    image->info.tls_directory.rva = 0x2080U;
    image->info.tls_directory.size = 24U;
    image->tls.callback_rvas.assign(callback_rvas.begin(),
                                    callback_rvas.end());
}

class DllLifecycleBackend final : public aml_asi::X86ExecutionBackend {
public:
    explicit DllLifecycleBackend(std::uint32_t stack_top,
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
        const DllLifecycleEvent event{
            cpu->eip, ReadU32(frame + 4U), ReadU32(frame + 8U),
            ReadU32(frame + 12U)};
        events.push_back(event);

        if (event.reason == 0U &&
            event.entry_point == failed_detach_entry_once_ &&
            !detach_failure_used_) {
            detach_failure_used_ = true;
            return {aml_asi::X86ExecutionStatus::BackendError, 5U, event.entry_point};
        }

        // Attach may reject; detach returns FALSE deliberately to verify Windows ignores it.
        cpu->eax = (event.reason == 1U &&
                    event.entry_point != rejected_attach_entry_) ? 1U : 0U;
        cpu->eip = options.stop_address;
        cpu->esp = stack_top_;
        return {aml_asi::X86ExecutionStatus::StopAddressReached, 5U, 0U};
    }

    std::vector<DllLifecycleEvent> events;

private:
    std::uint32_t stack_top_;
    std::uint32_t rejected_attach_entry_;
    std::uint32_t failed_detach_entry_once_;
    bool detach_failure_used_ = false;
};

aml_asi::PeMappedImage MakeLifecycleMappedImage(
    aml_asi::X86GuestMemory* memory,
    std::uint32_t guest_base) {
    aml_asi::PeMappedImage image = MakeMappablePeImage(guest_base);
    image.entry_point = guest_base + 0x1000U;
    if (aml_asi::MapPe32ImageIntoGuestMemory(image, memory) !=
        aml_asi::GuestMemoryError::None) {
        image.bytes.clear();
    }
    return image;
}

class RecordingBackend final : public aml_asi::X86ExecutionBackend {
public:
    RecordingBackend(std::uint32_t expected_stack_top,
                     std::uint32_t return_value,
                     aml_asi::X86ExecutionStatus status =
                         aml_asi::X86ExecutionStatus::StopAddressReached)
        : expected_stack_top_(expected_stack_top),
          return_value_(return_value),
          status_(status) {}

    aml_asi::X86ExecutionResult Execute(
        aml_asi::X86CpuState* cpu,
        aml_asi::X86GuestMemory* memory,
        const aml_asi::X86ExecutionOptions& options) override {
        if (cpu == nullptr || memory == nullptr) {
            return {aml_asi::X86ExecutionStatus::InvalidState, 0, 0};
        }
        segment_state_ = cpu->segments;

        std::uint8_t frame[16]{};
        frame_valid_ =
            memory->ReadBytes(cpu->esp, frame, sizeof(frame)) ==
                aml_asi::GuestMemoryError::None &&
            ReadU32(frame) == options.stop_address &&
            ReadU32(frame + 4U) == 0x00400000U &&
            ReadU32(frame + 8U) == 1U &&
            ReadU32(frame + 12U) == 0U;

        initial_state_valid_ =
            cpu->eip == 0x00401000U &&
            cpu->eflags == 0x202U &&
            options.instruction_limit == 10'000'000U;

        if (status_ == aml_asi::X86ExecutionStatus::StopAddressReached) {
            cpu->eax = return_value_;
            cpu->eip = options.stop_address;
            cpu->esp = expected_stack_top_;
        }
        return {status_, 42U, 0U};
    }

    bool FrameValid() const { return frame_valid_; }
    bool InitialStateValid() const { return initial_state_valid_; }
    const aml_asi::X86SegmentState& SegmentState() const {
        return segment_state_;
    }

private:
    std::uint32_t expected_stack_top_;
    std::uint32_t return_value_;
    aml_asi::X86ExecutionStatus status_;
    aml_asi::X86SegmentState segment_state_{};
    bool frame_valid_ = false;
    bool initial_state_valid_ = false;
};


void WriteU32(std::vector<std::uint8_t>* bytes,
              std::size_t offset,
              std::uint32_t value) {
    (*bytes)[offset] = static_cast<std::uint8_t>(value & 0xffU);
    (*bytes)[offset + 1U] = static_cast<std::uint8_t>((value >> 8U) & 0xffU);
    (*bytes)[offset + 2U] = static_cast<std::uint8_t>((value >> 16U) & 0xffU);
    (*bytes)[offset + 3U] = static_cast<std::uint8_t>((value >> 24U) & 0xffU);
}

aml_asi::PeMappedImage MakeMappablePeImage(std::uint32_t guest_base) {
    aml_asi::PeMappedImage image{};
    image.bytes.assign(0x4000U, 0U);
    image.guest_base = guest_base;
    image.info.machine = 0x014cU;
    image.info.characteristics = 0x2000U;  // IMAGE_FILE_DLL.
    image.info.image_size = 0x4000U;
    image.info.headers_size = 0x400U;
    image.info.section_table_offset = 0x200U;
    image.info.section_count = 2U;

    // .text section: read/execute at RVA 0x1000, size 0x800.
    WriteU32(&image.bytes, 0x208U, 0x800U);
    WriteU32(&image.bytes, 0x20cU, 0x1000U);
    WriteU32(&image.bytes, 0x210U, 0x800U);
    WriteU32(&image.bytes, 0x224U, 0x60000020U);

    // .data section: read/write at RVA 0x2000, size 0x400.
    WriteU32(&image.bytes, 0x230U, 0x400U);
    WriteU32(&image.bytes, 0x234U, 0x2000U);
    WriteU32(&image.bytes, 0x238U, 0x400U);
    WriteU32(&image.bytes, 0x24cU, 0xc0000040U);
    return image;
}

void ConfigureStaticTlsLifecycleImage(
    aml_asi::PeMappedImage* image,
    std::uint32_t template_value,
    std::uint32_t previous_index_value = 0xeeeeeeeeU) {
    image->info.tls_directory.rva = 0x2080U;
    image->info.tls_directory.size = 24U;
    image->tls.template_start_rva = 0x2100U;
    image->tls.template_end_rva = 0x2104U;
    image->tls.index_rva = 0x20f0U;
    image->tls.size_of_zero_fill = 4U;
    image->tls.callback_rvas = {0x1100U, 0x1200U};
    WriteU32(&image->bytes, 0x2100U, template_value);
    WriteU32(&image->bytes, 0x20f0U, previous_index_value);
}

aml_asi::PeMappedImage MakeMappedImage(aml_asi::X86GuestMemory* memory) {
    aml_asi::PeMappedImage image{};
    image.bytes.assign(0x4000U, 0U);
    image.guest_base = 0x00400000U;
    image.entry_point = 0x00401000U;
    image.info.machine = 0x014cU;  // IMAGE_FILE_MACHINE_I386.
    image.info.characteristics = 0x2000U;  // IMAGE_FILE_DLL.
    image.info.image_size = 0x4000U;
    image.info.headers_size = 0x400U;
    const std::vector<std::uint8_t> code(0x1000U, 0x90U);
    memory->MapRegion(0x00401000U, code.data(), code.size(),
                      aml_asi::kGuestMemoryRead | aml_asi::kGuestMemoryExecute);
    return image;
}

bool TestGuestMemoryBoundariesAndPermissions() {
    aml_asi::X86GuestMemory memory;
    const std::uint8_t first[] = {1U, 2U, 3U, 4U};
    const std::uint8_t second[] = {5U, 6U, 7U, 8U};
    CHECK(memory.MapRegion(0x1000U, first, sizeof(first),
                           aml_asi::kGuestMemoryRead) ==
          aml_asi::GuestMemoryError::None);
    CHECK(memory.MapRegion(0x1004U, second, sizeof(second),
                           aml_asi::kGuestMemoryRead | aml_asi::kGuestMemoryWrite) ==
          aml_asi::GuestMemoryError::None);

    // A single guest access may cross two adjacent mapped regions.
    std::uint8_t output[8]{};
    CHECK(memory.ReadBytes(0x1000U, output, sizeof(output)) ==
          aml_asi::GuestMemoryError::None);
    CHECK(output[0] == 1U && output[3] == 4U &&
          output[4] == 5U && output[7] == 8U);

    const std::uint8_t replacement[] = {9U, 10U, 11U, 12U};
    CHECK(memory.WriteBytes(0x1004U, replacement, sizeof(replacement)) ==
          aml_asi::GuestMemoryError::None);
    CHECK(memory.WriteBytes(0x1000U, replacement, sizeof(replacement)) ==
          aml_asi::GuestMemoryError::PermissionDenied);

    // A failed cross-region write must not partially modify the read-only region.
    CHECK(memory.ReadBytes(0x1000U, output, sizeof(output)) ==
          aml_asi::GuestMemoryError::None);
    CHECK(output[0] == 1U && output[3] == 4U &&
          output[4] == 9U && output[7] == 12U);
    CHECK(memory.ReadBytes(0x1008U, output, 1U) ==
          aml_asi::GuestMemoryError::Unmapped);
    CHECK(memory.MapZeroed(0x1002U, 4U, aml_asi::kGuestMemoryRead) ==
          aml_asi::GuestMemoryError::Overlap);
    CHECK(memory.MapZeroed(0xfffffff0U, 32U, aml_asi::kGuestMemoryRead) ==
          aml_asi::GuestMemoryError::AddressOverflow);
    CHECK(memory.IsMapped(0x1000U, 8U, aml_asi::kGuestMemoryRead));
    CHECK(!memory.IsMapped(0x1000U, 8U, aml_asi::kGuestMemoryWrite));
    return true;
}

bool TestGuestMemoryRegionMetadataIsExposedSafely() {
    aml_asi::X86GuestMemory memory;
    const std::uint8_t code[] = {0x90U, 0xc3U};
    CHECK(memory.MapRegion(0x1000U, code, sizeof(code),
                           aml_asi::kGuestMemoryRead | aml_asi::kGuestMemoryExecute) ==
          aml_asi::GuestMemoryError::None);
    CHECK(memory.MapZeroed(0x2000U, 0x1000U,
                           aml_asi::kGuestMemoryRead | aml_asi::kGuestMemoryWrite) ==
          aml_asi::GuestMemoryError::None);

    CHECK(memory.GetRegionCount() == 2U);
    aml_asi::GuestMemoryRegionInfo first{};
    aml_asi::GuestMemoryRegionInfo second{};
    CHECK(memory.GetRegionInfo(0U, &first));
    CHECK(memory.GetRegionInfo(1U, &second));
    CHECK(first.base == 0x1000U);
    CHECK(first.size == sizeof(code));
    CHECK(first.permissions ==
          (aml_asi::kGuestMemoryRead | aml_asi::kGuestMemoryExecute));
    CHECK(second.base == 0x2000U);
    CHECK(second.size == 0x1000U);
    CHECK(second.permissions ==
          (aml_asi::kGuestMemoryRead | aml_asi::kGuestMemoryWrite));

    CHECK(!memory.GetRegionInfo(2U, &first));
    CHECK(!memory.GetRegionInfo(0U, nullptr));
    return true;
}

bool TestGuestMemoryOutputsResetOnFailure() {
    aml_asi::X86GuestMemory memory;

    aml_asi::GuestMemoryRegionInfo info{};
    info.base = 0xdeadbeefU;
    info.size = 0x1234U;
    info.permissions = 0xffU;
    CHECK(!memory.GetRegionInfo(0U, &info));
    CHECK(info.base == 0U && info.size == 0U && info.permissions == 0U);

    const std::uint8_t bytes[] = {0x90U, 0xc3U};
    CHECK(memory.MapRegion(0x1000U, bytes, sizeof(bytes),
                           aml_asi::kGuestMemoryRead) ==
          aml_asi::GuestMemoryError::None);

    info.base = 0xdeadbeefU;
    info.size = 0x1234U;
    info.permissions = 0xffU;
    CHECK(!memory.GetRegionInfo(1U, &info));
    CHECK(info.base == 0U && info.size == 0U && info.permissions == 0U);
    CHECK(memory.GetRegionInfo(0U, &info));
    CHECK(info.base == 0x1000U && info.size == sizeof(bytes));
    CHECK(info.permissions == aml_asi::kGuestMemoryRead);

    aml_asi::GuestMemoryPermissions previous = 0xffU;
    CHECK(memory.ProtectRange(0U, sizeof(bytes), aml_asi::kGuestMemoryRead,
                              &previous) ==
          aml_asi::GuestMemoryError::InvalidArgument);
    CHECK(previous == 0U);

    previous = 0xffU;
    CHECK(memory.ProtectRange(0xfffffff0U, 32U, aml_asi::kGuestMemoryRead,
                              &previous) ==
          aml_asi::GuestMemoryError::AddressOverflow);
    CHECK(previous == 0U);

    previous = 0xffU;
    CHECK(memory.ProtectRange(0x2000U, sizeof(bytes), aml_asi::kGuestMemoryRead,
                              &previous) ==
          aml_asi::GuestMemoryError::Unmapped);
    CHECK(previous == 0U);

    previous = 0xffU;
    CHECK(memory.ProtectRange(
              0x1000U, sizeof(bytes),
              static_cast<aml_asi::GuestMemoryPermissions>(0x80U), &previous) ==
          aml_asi::GuestMemoryError::InvalidArgument);
    CHECK(previous == 0U);

    previous = 0xffU;
    CHECK(memory.ProtectRange(0x1000U, sizeof(bytes), aml_asi::kGuestMemoryWrite,
                              &previous) == aml_asi::GuestMemoryError::None);
    CHECK(previous == aml_asi::kGuestMemoryRead);
    return true;
}

bool TestPageMapPlanPreservesExactGuestAccessBoundaries() {
    aml_asi::X86GuestMemory memory;

    const std::uint8_t read_data[0x7fdU] = {};
    const std::uint8_t read_tail[0x800U] = {};
    const std::uint8_t mixed_left[0x800U] = {};
    const std::uint8_t mixed_right[0x800U] = {};
    const std::uint8_t same_left[0x800U] = {};
    const std::uint8_t same_right[0x800U] = {};
    const std::uint8_t high_address[0x10U] = {};

    // Page 0x1000 is partially covered: its leading bytes must stay inaccessible.
    CHECK(memory.MapRegion(0x1003U, read_data, sizeof(read_data),
                           aml_asi::kGuestMemoryRead) ==
          aml_asi::GuestMemoryError::None);
    CHECK(memory.MapRegion(0x1800U, read_tail, sizeof(read_tail),
                           aml_asi::kGuestMemoryRead) ==
          aml_asi::GuestMemoryError::None);

    // One page is fully covered by two regions with different permissions.
    CHECK(memory.MapRegion(0x3000U, mixed_left, sizeof(mixed_left),
                           aml_asi::kGuestMemoryRead) ==
          aml_asi::GuestMemoryError::None);
    CHECK(memory.MapRegion(0x3800U, mixed_right, sizeof(mixed_right),
                           aml_asi::kGuestMemoryRead | aml_asi::kGuestMemoryWrite) ==
          aml_asi::GuestMemoryError::None);

    // A full page split across adjacent regions with equal permissions is safe.
    CHECK(memory.MapRegion(0x4000U, same_left, sizeof(same_left),
                           aml_asi::kGuestMemoryRead) ==
          aml_asi::GuestMemoryError::None);
    CHECK(memory.MapRegion(0x4800U, same_right, sizeof(same_right),
                           aml_asi::kGuestMemoryRead) ==
          aml_asi::GuestMemoryError::None);

    // The last valid guest page must not overflow the 32-bit address space.
    CHECK(memory.MapRegion(0xfffffff0U, high_address, sizeof(high_address),
                           aml_asi::kGuestMemoryRead | aml_asi::kGuestMemoryExecute) ==
          aml_asi::GuestMemoryError::None);

    std::vector<aml_asi::GuestMemoryPagePlanEntry> pages;
    CHECK(memory.BuildPageMapPlan(&pages) == aml_asi::GuestMemoryError::None);
    CHECK(pages.size() == 4U);

    CHECK(pages[0].base == 0x1000U);
    CHECK(pages[0].permissions == aml_asi::kGuestMemoryRead);
    CHECK(pages[0].requires_access_validation);

    CHECK(pages[1].base == 0x3000U);
    CHECK(pages[1].permissions ==
          (aml_asi::kGuestMemoryRead | aml_asi::kGuestMemoryWrite));
    CHECK(pages[1].requires_access_validation);

    CHECK(pages[2].base == 0x4000U);
    CHECK(pages[2].permissions == aml_asi::kGuestMemoryRead);
    CHECK(!pages[2].requires_access_validation);

    CHECK(pages[3].base == 0xfffff000U);
    CHECK(pages[3].permissions ==
          (aml_asi::kGuestMemoryRead | aml_asi::kGuestMemoryExecute));
    CHECK(pages[3].requires_access_validation);

    CHECK(memory.BuildPageMapPlan(nullptr) ==
          aml_asi::GuestMemoryError::InvalidArgument);

    aml_asi::X86GuestMemory empty_memory;
    pages.clear();
    CHECK(empty_memory.BuildPageMapPlan(&pages) == aml_asi::GuestMemoryError::None);
    CHECK(pages.empty());
    return true;
}

bool TestBackendRegionSnapshotIsBoundedAndPointerFree() {
    aml_asi::X86GuestMemory memory;
    const std::uint8_t code[] = {0xb8U, 0x01U, 0x00U, 0x00U, 0x00U, 0xc3U};
    CHECK(memory.MapRegion(0x3000U, code, sizeof(code),
                           aml_asi::kGuestMemoryExecute) ==
          aml_asi::GuestMemoryError::None);

    std::uint8_t snapshot[sizeof(code)]{};
    CHECK(memory.GetRegionCount() == 1U);
    CHECK(memory.CopyRegionBytesForBackend(0U, 0U, snapshot, sizeof(snapshot)));
    CHECK(snapshot[0] == 0xb8U && snapshot[1] == 0x01U &&
          snapshot[5] == 0xc3U);

    // Copying for emulator setup does not grant the guest ordinary read access.
    std::uint8_t guest_read = 0U;
    CHECK(memory.ReadBytes(0x3000U, &guest_read, 1U) ==
          aml_asi::GuestMemoryError::PermissionDenied);
    std::uint8_t instruction[2]{};
    std::size_t fetched = 0U;
    CHECK(memory.FetchInstructionBytes(0x3000U, instruction,
                                        sizeof(instruction), &fetched) ==
          aml_asi::GuestMemoryError::None);
    CHECK(fetched == 2U && instruction[0] == 0xb8U && instruction[1] == 0x01U);

    // Partial snapshots are allowed, but invalid indices and ranges are rejected.
    std::uint8_t partial[2]{};
    CHECK(memory.CopyRegionBytesForBackend(0U, 2U, partial, sizeof(partial)));
    CHECK(partial[0] == 0x00U && partial[1] == 0x00U);
    CHECK(!memory.CopyRegionBytesForBackend(1U, 0U, snapshot, 1U));
    CHECK(!memory.CopyRegionBytesForBackend(0U, sizeof(code), snapshot, 1U));
    CHECK(!memory.CopyRegionBytesForBackend(0U, sizeof(code) - 1U, snapshot, 2U));
    CHECK(!memory.CopyRegionBytesForBackend(0U, 0U, snapshot, 0U));
    CHECK(!memory.CopyRegionBytesForBackend(0U, 0U, nullptr, 1U));
    return true;
}

bool TestBackendWritebackHonorsGuestPermissionsAndBounds() {
    aml_asi::X86GuestMemory memory;
    const std::uint8_t writable[] = {0x10U, 0x20U, 0x30U, 0x40U};
    const std::uint8_t read_only_code[] = {0x90U, 0xc3U};
    CHECK(memory.MapRegion(0x5000U, writable, sizeof(writable),
                           aml_asi::kGuestMemoryRead | aml_asi::kGuestMemoryWrite) ==
          aml_asi::GuestMemoryError::None);
    CHECK(memory.MapRegion(0x6000U, read_only_code, sizeof(read_only_code),
                           aml_asi::kGuestMemoryRead | aml_asi::kGuestMemoryExecute) ==
          aml_asi::GuestMemoryError::None);

    const std::uint8_t replacement[] = {0xaaU, 0xbbU};
    CHECK(memory.WriteRegionBytesFromBackend(0U, 1U, replacement,
                                              sizeof(replacement)) ==
          aml_asi::GuestMemoryError::None);

    std::uint8_t current[sizeof(writable)]{};
    CHECK(memory.ReadBytes(0x5000U, current, sizeof(current)) ==
          aml_asi::GuestMemoryError::None);
    CHECK(current[0] == 0x10U && current[1] == 0xaaU &&
          current[2] == 0xbbU && current[3] == 0x40U);

    // Executable/read-only guest code cannot be overwritten by backend write-back.
    CHECK(memory.WriteRegionBytesFromBackend(1U, 0U, replacement,
                                              sizeof(replacement)) ==
          aml_asi::GuestMemoryError::PermissionDenied);
    std::uint8_t unchanged[sizeof(read_only_code)]{};
    CHECK(memory.ReadBytes(0x6000U, unchanged, sizeof(unchanged)) ==
          aml_asi::GuestMemoryError::None);
    CHECK(unchanged[0] == 0x90U && unchanged[1] == 0xc3U);

    CHECK(memory.WriteRegionBytesFromBackend(2U, 0U, replacement, 1U) ==
          aml_asi::GuestMemoryError::Unmapped);
    CHECK(memory.WriteRegionBytesFromBackend(0U, sizeof(writable) - 1U,
                                              replacement, sizeof(replacement)) ==
          aml_asi::GuestMemoryError::AddressOverflow);
    CHECK(memory.WriteRegionBytesFromBackend(0U, 0U, replacement, 0U) ==
          aml_asi::GuestMemoryError::InvalidArgument);
    CHECK(memory.WriteRegionBytesFromBackend(0U, 0U, nullptr, 1U) ==
          aml_asi::GuestMemoryError::InvalidArgument);
    return true;
}

bool TestInstructionFetchEnforcesExecutePermission() {
    aml_asi::X86GuestMemory memory;
    const std::uint8_t first_code[] = {0xb8U, 0x78U};
    const std::uint8_t second_code[] = {0x56U, 0x34U, 0x12U};
    const std::uint8_t data[] = {0x90U, 0xc3U};

    CHECK(memory.MapRegion(0x1000U, first_code, sizeof(first_code),
                           aml_asi::kGuestMemoryRead | aml_asi::kGuestMemoryExecute) ==
          aml_asi::GuestMemoryError::None);
    CHECK(memory.MapRegion(0x1002U, second_code, sizeof(second_code),
                           aml_asi::kGuestMemoryRead | aml_asi::kGuestMemoryExecute) ==
          aml_asi::GuestMemoryError::None);
    CHECK(memory.MapRegion(0x2000U, data, sizeof(data),
                           aml_asi::kGuestMemoryRead) ==
          aml_asi::GuestMemoryError::None);

    std::uint8_t instruction[15]{};
    std::size_t fetched = 0;
    CHECK(memory.FetchInstructionBytes(0x1000U, instruction, 5U, &fetched) ==
          aml_asi::GuestMemoryError::None);
    CHECK(fetched == 5U);
    CHECK(instruction[0] == 0xb8U && instruction[1] == 0x78U &&
          instruction[2] == 0x56U && instruction[3] == 0x34U &&
          instruction[4] == 0x12U);

    CHECK(memory.FetchInstructionBytes(0x2000U, instruction, 2U, &fetched) ==
          aml_asi::GuestMemoryError::PermissionDenied);
    CHECK(fetched == 0U);
    CHECK(memory.FetchInstructionBytes(0x3000U, instruction, 2U, &fetched) ==
          aml_asi::GuestMemoryError::Unmapped);
    CHECK(fetched == 0U);
    CHECK(memory.FetchInstructionBytes(0x1000U, instruction, 16U, &fetched) ==
          aml_asi::GuestMemoryError::InvalidArgument);
    return true;
}

bool TestInstructionFetchStopsAtNonExecutableBoundary() {
    aml_asi::X86GuestMemory memory;
    const std::uint8_t code[] = {0x90U, 0xc3U};
    const std::uint8_t data[] = {0xccU, 0xccU};
    CHECK(memory.MapRegion(0x4000U, code, sizeof(code),
                           aml_asi::kGuestMemoryExecute) ==
          aml_asi::GuestMemoryError::None);
    CHECK(memory.MapRegion(0x4002U, data, sizeof(data),
                           aml_asi::kGuestMemoryRead) ==
          aml_asi::GuestMemoryError::None);

    std::uint8_t instruction[4]{};
    std::size_t fetched = 0;
    CHECK(memory.FetchInstructionBytes(0x4000U, instruction, sizeof(instruction), &fetched) ==
          aml_asi::GuestMemoryError::None);
    CHECK(fetched == 2U);
    CHECK(instruction[0] == 0x90U && instruction[1] == 0xc3U);
    return true;
}

struct InterruptProbeState {
    bool allow = true;
    bool called = false;
    std::uint8_t vector = 0U;
    std::uint32_t instruction_address = 0U;
    std::uint32_t eip_after_instruction = 0U;
};

bool ProbeSoftwareInterrupt(std::uint8_t vector,
                            std::uint32_t instruction_address,
                            std::uint32_t eip_after_instruction,
                            aml_asi::X86CpuState* cpu,
                            aml_asi::X86GuestMemory*,
                            void* user_data) noexcept {
    if (cpu == nullptr || user_data == nullptr) {
        return false;
    }
    auto* state = static_cast<InterruptProbeState*>(user_data);
    state->called = true;
    state->vector = vector;
    state->instruction_address = instruction_address;
    state->eip_after_instruction = eip_after_instruction;
    if (!state->allow) {
        return false;
    }
    cpu->eax = 1U;
    return true;
}

// Test double only: simulates a backend pausing at INT and calling the hook.
class InterruptAwareRecordingBackend final : public aml_asi::X86ExecutionBackend {
public:
    explicit InterruptAwareRecordingBackend(std::uint32_t expected_stack_top)
        : expected_stack_top_(expected_stack_top) {}

    aml_asi::X86ExecutionResult Execute(
        aml_asi::X86CpuState* cpu,
        aml_asi::X86GuestMemory* memory,
        const aml_asi::X86ExecutionOptions& options) override {
        if (cpu == nullptr || memory == nullptr ||
            options.software_interrupt_handler == nullptr) {
            return {aml_asi::X86ExecutionStatus::InvalidState, 0U, 0U};
        }

        constexpr std::uint32_t kInstructionAddress = 0x00401020U;
        constexpr std::uint8_t kVector = 0xf1U;
        cpu->eip = kInstructionAddress + 2U;
        if (!options.software_interrupt_handler(
                kVector, kInstructionAddress, cpu->eip, cpu, memory,
                options.software_interrupt_user_data)) {
            return {aml_asi::X86ExecutionStatus::SoftwareInterruptUnhandled,
                    1U, kInstructionAddress, kVector};
        }

        cpu->eip = options.stop_address;
        cpu->esp = expected_stack_top_;
        return {aml_asi::X86ExecutionStatus::StopAddressReached, 8U, 0U, 0U};
    }

private:
    std::uint32_t expected_stack_top_;
};

bool TestDllMainUsesWindowsStdcallFrame() {
    aml_asi::X86GuestMemory memory;
    const aml_asi::PeMappedImage image = MakeMappedImage(&memory);
    aml_asi::DllMainCallOptions options{};
    options.initial_segments.cs = {0x1bU, 0xc09bU, 0U, 0xffffffffU};
    options.initial_segments.ds = {0x23U, 0xc093U, 0U, 0xffffffffU};
    options.initial_segments.es = {0x23U, 0xc093U, 0U, 0xffffffffU};
    options.initial_segments.fs = {0x3bU, 0xc093U, 0x7ffde000U, 0x0fffU};
    options.initial_segments.gs = {0x00U, 0x0000U, 0U, 0U};
    options.initial_segments.ss = {0x23U, 0xc093U, 0U, 0xffffffffU};
    RecordingBackend backend(options.stack_base + options.stack_size, 1U);

    const aml_asi::DllEntryResult result =
        aml_asi::RunPe32DllMain(image, &memory, &backend, options);
    CHECK(result.status == aml_asi::DllEntryStatus::Accepted);
    CHECK(result.setup_error == aml_asi::DllEntrySetupError::None);
    CHECK(result.execution_status == aml_asi::X86ExecutionStatus::StopAddressReached);
    CHECK(result.return_value == 1U);
    CHECK(result.instructions_executed == 42U);
    CHECK(backend.FrameValid());
    CHECK(backend.InitialStateValid());
    CHECK(SegmentStateEquals(backend.SegmentState(), options.initial_segments));
    CHECK(!memory.IsAddressMapped(options.stack_base, options.stack_size));
    return true;
}

class StackMutatingBackend final : public aml_asi::X86ExecutionBackend {
public:
    explicit StackMutatingBackend(bool remove_middle_region)
        : remove_middle_region_(remove_middle_region) {}

    aml_asi::X86ExecutionResult Execute(
        aml_asi::X86CpuState* cpu,
        aml_asi::X86GuestMemory* memory,
        const aml_asi::X86ExecutionOptions& options) override {
        if (cpu == nullptr || memory == nullptr) {
            return {aml_asi::X86ExecutionStatus::InvalidState, 0U, 0U};
        }

        aml_asi::GuestMemoryPermissions previous = 0U;
        const std::uint32_t middle = cpu->esp + 4U;
        const aml_asi::GuestMemoryError protect_error = memory->ProtectRange(
            middle, 4U, aml_asi::kGuestMemoryRead, &previous);
        if (protect_error != aml_asi::GuestMemoryError::None) {
            return {aml_asi::X86ExecutionStatus::MemoryFault, 0U, middle};
        }

        if (remove_middle_region_) {
            const aml_asi::GuestMemoryError unmap_error =
                memory->UnmapRange(middle, 4U);
            if (unmap_error != aml_asi::GuestMemoryError::None) {
                return {aml_asi::X86ExecutionStatus::BackendError, 0U, middle};
            }
        }

        cpu->eax = 1U;
        cpu->eip = options.stop_address;
        cpu->esp += 16U;  // Simulate the stdcall RET 16 cleanup.
        return {aml_asi::X86ExecutionStatus::StopAddressReached, 3U, 0U};
    }

private:
    bool remove_middle_region_;
};

bool TestDllMainCleansSplitStackMappings() {
    aml_asi::X86GuestMemory memory;
    const aml_asi::PeMappedImage image = MakeMappedImage(&memory);
    const aml_asi::DllMainCallOptions options{};
    StackMutatingBackend backend(false);

    const aml_asi::DllEntryResult result =
        aml_asi::RunPe32DllMain(image, &memory, &backend, options);
    CHECK(result.status == aml_asi::DllEntryStatus::Accepted);
    CHECK(result.cleanup_memory_error == aml_asi::GuestMemoryError::None);
    CHECK(!memory.IsAddressMapped(options.stack_base, options.stack_size));
    return true;
}

bool TestDllMainReportsIncompleteStackCleanup() {
    aml_asi::X86GuestMemory memory;
    const aml_asi::PeMappedImage image = MakeMappedImage(&memory);
    const aml_asi::DllMainCallOptions options{};
    StackMutatingBackend backend(true);

    const aml_asi::DllEntryResult result =
        aml_asi::RunPe32DllMain(image, &memory, &backend, options);
    CHECK(result.status == aml_asi::DllEntryStatus::ExecutionFailed);
    CHECK(result.execution_status ==
          aml_asi::X86ExecutionStatus::StopAddressReached);
    CHECK(result.cleanup_memory_error == aml_asi::GuestMemoryError::Unmapped);
    CHECK(memory.GetRegionCount() > 0U);
    return true;
}

bool TestDllMainRejectsInvalidPe32DllMetadata() {
    const auto rejected = [](void (*mutate)(aml_asi::PeMappedImage*)) {
        aml_asi::X86GuestMemory memory;
        aml_asi::PeMappedImage image = MakeMappedImage(&memory);
        mutate(&image);
        const aml_asi::DllMainCallOptions options{};
        RecordingBackend backend(options.stack_base + options.stack_size, 1U);
        const aml_asi::DllEntryResult result =
            aml_asi::RunPe32DllMain(image, &memory, &backend, options);
        return result.status == aml_asi::DllEntryStatus::SetupFailed &&
               result.setup_error == aml_asi::DllEntrySetupError::InvalidImage &&
               !backend.FrameValid() &&
               !memory.IsAddressMapped(options.stack_base, options.stack_size);
    };

    const auto wrong_machine = [](aml_asi::PeMappedImage* image) {
        image->info.machine = 0x8664U;  // IMAGE_FILE_MACHINE_AMD64.
    };
    const auto not_a_dll = [](aml_asi::PeMappedImage* image) {
        image->info.characteristics = 0U;
    };
    const auto truncated_image = [](aml_asi::PeMappedImage* image) {
        --image->info.image_size;
    };
    const auto invalid_headers = [](aml_asi::PeMappedImage* image) {
        image->info.headers_size = image->info.image_size + 1U;
    };

    CHECK(rejected(wrong_machine));
    CHECK(rejected(not_a_dll));
    CHECK(rejected(truncated_image));
    CHECK(rejected(invalid_headers));
    return true;
}

bool TestDllLifecycleRejectsNonDllImages() {
    aml_asi::X86GuestMemory memory;
    aml_asi::PeMappedImage root =
        MakeLifecycleMappedImage(&memory, 0x00400000U);
    CHECK(!root.bytes.empty());
    root.info.characteristics = 0U;

    DllLifecycleBackend backend(0x70010000U);
    aml_asi::Pe32DllLifecycle lifecycle(&memory, &backend);
    const aml_asi::Pe32DllLifecycleResult result =
        lifecycle.Attach(root, nullptr, 0U);
    CHECK(result.status == aml_asi::Pe32DllLifecycleStatus::InvalidArgument);
    CHECK(result.failed_image_index == 0U);
    CHECK(result.attached_module_count == 0U);
    CHECK(backend.events.empty());
    CHECK(aml_asi::UnmapPe32ImageFromGuestMemory(root, &memory) ==
          aml_asi::GuestMemoryError::None);
    return true;
}

bool TestDllMainFalseReturnIsRejected() {
    aml_asi::X86GuestMemory memory;
    const aml_asi::PeMappedImage image = MakeMappedImage(&memory);
    const aml_asi::DllMainCallOptions options{};
    RecordingBackend backend(options.stack_base + options.stack_size, 0U);

    const aml_asi::DllEntryResult result =
        aml_asi::RunPe32DllMain(image, &memory, &backend, options);
    CHECK(result.status == aml_asi::DllEntryStatus::Rejected);
    CHECK(result.return_value == 0U);
    return true;
}

bool TestEntryPointMustBeExecutable() {
    aml_asi::X86GuestMemory memory;
    aml_asi::PeMappedImage image{};
    image.bytes.assign(0x4000U, 0U);
    image.guest_base = 0x00400000U;
    image.entry_point = 0x00401000U;
    image.info.machine = 0x014cU;
    image.info.characteristics = 0x2000U;
    image.info.image_size = 0x4000U;
    image.info.headers_size = 0x400U;
    const std::vector<std::uint8_t> data(0x1000U, 0U);
    CHECK(memory.MapRegion(0x00401000U, data.data(), data.size(),
                           aml_asi::kGuestMemoryRead | aml_asi::kGuestMemoryWrite) ==
          aml_asi::GuestMemoryError::None);

    const aml_asi::DllMainCallOptions options{};
    RecordingBackend backend(options.stack_base + options.stack_size, 1U);
    const aml_asi::DllEntryResult result =
        aml_asi::RunPe32DllMain(image, &memory, &backend, options);
    CHECK(result.status == aml_asi::DllEntryStatus::SetupFailed);
    CHECK(result.setup_error == aml_asi::DllEntrySetupError::EntryPointNotExecutable);
    return true;
}

bool TestDllMainForwardsSoftwareInterruptCallback() {
    aml_asi::X86GuestMemory memory;
    const aml_asi::PeMappedImage image = MakeMappedImage(&memory);
    aml_asi::DllMainCallOptions options{};
    InterruptProbeState probe{};
    options.software_interrupt_handler = &ProbeSoftwareInterrupt;
    options.software_interrupt_user_data = &probe;
    InterruptAwareRecordingBackend backend(options.stack_base + options.stack_size);

    const aml_asi::DllEntryResult result =
        aml_asi::RunPe32DllMain(image, &memory, &backend, options);
    CHECK(result.status == aml_asi::DllEntryStatus::Accepted);
    CHECK(result.execution_status == aml_asi::X86ExecutionStatus::StopAddressReached);
    CHECK(probe.called);
    CHECK(probe.vector == 0xf1U);
    CHECK(probe.instruction_address == 0x00401020U);
    CHECK(probe.eip_after_instruction == 0x00401022U);
    CHECK(result.instructions_executed == 8U);
    CHECK(!memory.IsAddressMapped(options.stack_base, options.stack_size));
    return true;
}

bool TestDllMainFailsWhenSoftwareInterruptIsRejected() {
    aml_asi::X86GuestMemory memory;
    const aml_asi::PeMappedImage image = MakeMappedImage(&memory);
    aml_asi::DllMainCallOptions options{};
    InterruptProbeState probe{};
    probe.allow = false;
    options.software_interrupt_handler = &ProbeSoftwareInterrupt;
    options.software_interrupt_user_data = &probe;
    InterruptAwareRecordingBackend backend(options.stack_base + options.stack_size);

    const aml_asi::DllEntryResult result =
        aml_asi::RunPe32DllMain(image, &memory, &backend, options);
    CHECK(result.status == aml_asi::DllEntryStatus::ExecutionFailed);
    CHECK(result.execution_status ==
          aml_asi::X86ExecutionStatus::SoftwareInterruptUnhandled);
    CHECK(result.fault_address == 0x00401020U);
    CHECK(result.interrupt_vector == 0xf1U);
    CHECK(std::string(aml_asi::X86ExecutionStatusName(result.execution_status)) ==
          "unhandled guest software interrupt");
    CHECK(probe.called && probe.vector == 0xf1U);
    CHECK(!memory.IsAddressMapped(options.stack_base, options.stack_size));
    return true;
}

bool TestBackendFailureDoesNotReportDllSuccess() {
    aml_asi::X86GuestMemory memory;
    const aml_asi::PeMappedImage image = MakeMappedImage(&memory);
    const aml_asi::DllMainCallOptions options{};
    RecordingBackend backend(options.stack_base + options.stack_size, 1U,
                             aml_asi::X86ExecutionStatus::InstructionLimit);

    const aml_asi::DllEntryResult result =
        aml_asi::RunPe32DllMain(image, &memory, &backend, options);
    CHECK(result.status == aml_asi::DllEntryStatus::ExecutionFailed);
    CHECK(result.execution_status == aml_asi::X86ExecutionStatus::InstructionLimit);
    return true;
}


bool TestPeImageMappingRollbackHandlesMaximumSectionCount() {
    constexpr std::uint16_t kSectionCount = 96U;
    constexpr std::uint32_t kImageSize = 0x62000U;
    constexpr std::uint32_t kHeadersSize = 0x2000U;
    constexpr std::uint32_t kFirstSectionRva = kHeadersSize;
    constexpr std::uint32_t kSectionStride = 0x1000U;
    constexpr std::uint32_t kSectionSize = 0x100U;
    constexpr std::uint32_t kGuestBase = 0x10000000U;

    aml_asi::PeMappedImage image{};
    image.bytes.assign(kImageSize, 0U);
    image.guest_base = kGuestBase;
    image.info.machine = 0x014cU;
    image.info.characteristics = 0x2000U;
    image.info.image_size = kImageSize;
    image.info.headers_size = kHeadersSize;
    image.info.section_table_offset = 0x200U;
    image.info.section_count = kSectionCount;

    for (std::uint16_t index = 0U; index < kSectionCount; ++index) {
        const std::size_t section_header =
            static_cast<std::size_t>(image.info.section_table_offset) +
            static_cast<std::size_t>(index) * 40U;
        const std::uint32_t section_rva =
            kFirstSectionRva + static_cast<std::uint32_t>(index) * kSectionStride;
        WriteU32(&image.bytes, section_header + 8U, kSectionSize);
        WriteU32(&image.bytes, section_header + 12U, section_rva);
        WriteU32(&image.bytes, section_header + 16U, kSectionSize);
        WriteU32(&image.bytes, section_header + 36U, 0x40000040U);
    }

    // The fixed rollback buffer must cover the headers and all 96 sections.
    aml_asi::X86GuestMemory mapped_memory;
    CHECK(aml_asi::MapPe32ImageIntoGuestMemory(image, &mapped_memory) ==
          aml_asi::GuestMemoryError::None);
    CHECK(mapped_memory.GetRegionCount() ==
          static_cast<std::size_t>(kSectionCount) + 1U);
    CHECK(aml_asi::UnmapPe32ImageFromGuestMemory(image, &mapped_memory) ==
          aml_asi::GuestMemoryError::None);
    CHECK(mapped_memory.GetRegionCount() == 0U);

    // A collision at the final section must roll back every earlier mapping.
    const std::uint32_t last_section_rva =
        kFirstSectionRva +
        static_cast<std::uint32_t>(kSectionCount - 1U) * kSectionStride;
    const std::uint32_t collision_address = kGuestBase + last_section_rva;
    const std::uint8_t collision_byte = 0xaaU;
    aml_asi::X86GuestMemory collision_memory;
    CHECK(collision_memory.MapRegion(
              collision_address, &collision_byte, 1U, aml_asi::kGuestMemoryRead) ==
          aml_asi::GuestMemoryError::None);
    CHECK(aml_asi::MapPe32ImageIntoGuestMemory(image, &collision_memory) ==
          aml_asi::GuestMemoryError::Overlap);
    CHECK(collision_memory.GetRegionCount() == 1U);
    CHECK(collision_memory.IsAddressMapped(collision_address, 1U));
    CHECK(!collision_memory.IsAddressMapped(kGuestBase, kHeadersSize));
    CHECK(!collision_memory.IsAddressMapped(
        kGuestBase + kFirstSectionRva, kSectionSize));
    return true;
}

bool TestPeImageUnmappingRemovesOnlyItsExactRegions() {
    aml_asi::X86GuestMemory memory;
    const aml_asi::PeMappedImage image = MakeMappablePeImage(0x10000000U);
    const std::uint8_t unrelated_bytes[] = {0xaaU, 0xbbU};
    CHECK(memory.MapRegion(0x20000000U, unrelated_bytes,
              sizeof(unrelated_bytes), aml_asi::kGuestMemoryRead) ==
          aml_asi::GuestMemoryError::None);

    CHECK(aml_asi::MapPe32ImageIntoGuestMemory(image, &memory) ==
          aml_asi::GuestMemoryError::None);
    CHECK(memory.GetRegionCount() == 4U);
    CHECK(memory.IsMapped(image.guest_base, image.info.headers_size,
                          aml_asi::kGuestMemoryRead));
    CHECK(memory.IsMapped(image.guest_base + 0x1000U, 0x800U,
                          aml_asi::kGuestMemoryRead |
                              aml_asi::kGuestMemoryExecute));
    CHECK(memory.IsMapped(image.guest_base + 0x2000U, 0x400U,
                          aml_asi::kGuestMemoryRead |
                              aml_asi::kGuestMemoryWrite));

    CHECK(aml_asi::UnmapPe32ImageFromGuestMemory(image, &memory) ==
          aml_asi::GuestMemoryError::None);
    CHECK(memory.GetRegionCount() == 1U);
    CHECK(!memory.IsAddressMapped(image.guest_base, image.info.headers_size));
    CHECK(!memory.IsAddressMapped(image.guest_base + 0x1000U, 1U));
    CHECK(!memory.IsAddressMapped(image.guest_base + 0x2000U, 1U));
    CHECK(memory.IsAddressMapped(0x20000000U, sizeof(unrelated_bytes)));
    return true;
}

bool TestPeImageUnmappingPreflightsAllRegionsBeforeChangingMemory() {
    aml_asi::X86GuestMemory memory;
    const aml_asi::PeMappedImage image = MakeMappablePeImage(0x30000000U);
    CHECK(aml_asi::MapPe32ImageIntoGuestMemory(image, &memory) ==
          aml_asi::GuestMemoryError::None);

    // A missing later region must not cause the earlier headers/text to be removed.
    CHECK(memory.UnmapRegion(image.guest_base + 0x2000U) ==
          aml_asi::GuestMemoryError::None);
    CHECK(aml_asi::UnmapPe32ImageFromGuestMemory(image, &memory) ==
          aml_asi::GuestMemoryError::Unmapped);
    CHECK(memory.IsAddressMapped(image.guest_base, image.info.headers_size));
    CHECK(memory.IsAddressMapped(image.guest_base + 0x1000U, 0x800U));

    // A section with changed permissions is rejected before other regions are unmapped.
    aml_asi::GuestMemoryPermissions previous = 0U;
    CHECK(memory.ProtectRange(image.guest_base + 0x1000U, 0x800U,
              aml_asi::kGuestMemoryRead, &previous) ==
          aml_asi::GuestMemoryError::None);
    CHECK(previous == (aml_asi::kGuestMemoryRead | aml_asi::kGuestMemoryExecute));
    CHECK(aml_asi::UnmapPe32ImageFromGuestMemory(image, &memory) ==
          aml_asi::GuestMemoryError::InvalidImage);
    CHECK(memory.IsAddressMapped(image.guest_base, image.info.headers_size));
    CHECK(memory.IsAddressMapped(image.guest_base + 0x1000U, 0x800U));

    // Restore the original permission and remove the remaining test mappings.
    CHECK(memory.ProtectRange(image.guest_base + 0x1000U, 0x800U,
              aml_asi::kGuestMemoryRead | aml_asi::kGuestMemoryExecute,
              &previous) == aml_asi::GuestMemoryError::None);
    CHECK(aml_asi::UnmapPe32ImageFromGuestMemory(image, &memory) ==
          aml_asi::GuestMemoryError::Unmapped);
    CHECK(memory.UnmapRegion(image.guest_base + 0x1000U) ==
          aml_asi::GuestMemoryError::None);
    CHECK(memory.UnmapRegion(image.guest_base) ==
          aml_asi::GuestMemoryError::None);
    return true;
}


}  // namespace

bool TestPeTlsCallbackUsesStdcallArgumentsAndValidatesMetadata() {
    aml_asi::X86GuestMemory memory;
    aml_asi::PeMappedImage image = MakeMappablePeImage(0x00400000U);
    image.info.tls_directory.rva = 0x2080U;
    image.info.tls_directory.size = 24U;
    image.tls.callback_rvas = {0x1100U, 0x1200U, 0x2000U};
    CHECK(aml_asi::MapPe32ImageIntoGuestMemory(image, &memory) ==
          aml_asi::GuestMemoryError::None);

    const aml_asi::TlsCallbackCallOptions options{};
    const std::uint32_t stack_top =
        options.stack_base + static_cast<std::uint32_t>(options.stack_size);
    TlsCallbackRecordingBackend backend(stack_top);

    for (std::uint32_t reason = 0U; reason <= 3U; ++reason) {
        aml_asi::TlsCallbackCallOptions call_options = options;
        call_options.reason =
            static_cast<aml_asi::TlsCallbackReason>(reason);
        call_options.initial_segments.fs.selector = 0x3bU;
        call_options.initial_segments.fs.base = 0x7ffde000U;

        const aml_asi::TlsCallbackResult result =
            aml_asi::RunPe32TlsCallback(
                image, 0x1100U, &memory, &backend, call_options);
        CHECK(result.status == aml_asi::TlsCallbackStatus::Success);
        CHECK(result.execution_status ==
              aml_asi::X86ExecutionStatus::StopAddressReached);
        CHECK(result.instructions_executed == 7U);
        CHECK(result.cleanup_memory_error ==
              aml_asi::GuestMemoryError::None);
        CHECK(backend.events.back().callback_address ==
              image.guest_base + 0x1100U);
        CHECK(backend.events.back().module_handle == image.guest_base);
        CHECK(backend.events.back().reason == reason);
        CHECK(backend.events.back().reserved == 0U);
        CHECK(backend.frame_valid);
        CHECK(!memory.IsAddressMapped(options.stack_base, options.stack_size));
    }

    // A valid executable address is still rejected unless it came from the
    // parser's null-terminated callback list.
    const std::size_t call_count = backend.events.size();
    const auto unregistered = aml_asi::RunPe32TlsCallback(
        image, 0x1300U, &memory, &backend, options);
    CHECK(unregistered.status ==
          aml_asi::TlsCallbackStatus::CallbackNotRegistered);
    CHECK(backend.events.size() == call_count);

    // Metadata that points into a mapped but non-executable data section fails.
    const auto non_executable = aml_asi::RunPe32TlsCallback(
        image, 0x2000U, &memory, &backend, options);
    CHECK(non_executable.status ==
          aml_asi::TlsCallbackStatus::CallbackNotExecutable);
    CHECK(backend.events.size() == call_count);

    TlsCallbackRecordingBackend failing_backend(stack_top, true);
    const auto failed = aml_asi::RunPe32TlsCallback(
        image, 0x1200U, &memory, &failing_backend, options);
    CHECK(failed.status == aml_asi::TlsCallbackStatus::ExecutionFailed);
    CHECK(failed.execution_status == aml_asi::X86ExecutionStatus::BackendError);
    CHECK(failed.cleanup_memory_error ==
          aml_asi::GuestMemoryError::None);
    CHECK(!memory.IsAddressMapped(options.stack_base, options.stack_size));

    CHECK(aml_asi::UnmapPe32ImageFromGuestMemory(image, &memory) ==
          aml_asi::GuestMemoryError::None);
    return true;
}

bool TestDllLifecycleIntegratesTlsCallbacksAroundDllMain() {
    aml_asi::X86GuestMemory memory;
    const aml_asi::DllMainCallOptions options{};
    const std::uint32_t stack_top =
        options.stack_base + static_cast<std::uint32_t>(options.stack_size);

    aml_asi::PeMappedImage root =
        MakeLifecycleMappedImage(&memory, 0x00400000U);
    aml_asi::PeMappedImage first =
        MakeLifecycleMappedImage(&memory, 0x10000000U);
    aml_asi::PeMappedImage second =
        MakeLifecycleMappedImage(&memory, 0x11000000U);
    CHECK(!root.bytes.empty() && !first.bytes.empty() && !second.bytes.empty());
    ConfigureLifecycleTls(&root, {0x1100U, 0x1200U});
    ConfigureLifecycleTls(&first, {0x1100U, 0x1200U});
    ConfigureLifecycleTls(&second, {0x1100U, 0x1200U});

    const std::vector<std::uint32_t> callback_addresses = {
        first.guest_base + 0x1100U, first.guest_base + 0x1200U,
        second.guest_base + 0x1100U, second.guest_base + 0x1200U,
        root.guest_base + 0x1100U, root.guest_base + 0x1200U
    };
    IntegratedTlsLifecycleBackend backend(stack_top, callback_addresses);
    const aml_asi::PeMappedImage* dependencies[] = {&first, &second};
    aml_asi::Pe32DllLifecycle lifecycle(&memory, &backend);

    const auto attach = lifecycle.Attach(root, dependencies, 2U, options);
    CHECK(attach.status == aml_asi::Pe32DllLifecycleStatus::Success);
    CHECK(attach.attached_module_count == 3U);
    CHECK(lifecycle.GetAttachedModuleCount() == 3U);
    CHECK(backend.events.size() == 9U);

    const std::uint32_t attach_order[] = {
        first.guest_base + 0x1100U, first.guest_base + 0x1200U,
        first.entry_point,
        second.guest_base + 0x1100U, second.guest_base + 0x1200U,
        second.entry_point,
        root.guest_base + 0x1100U, root.guest_base + 0x1200U,
        root.entry_point
    };
    for (std::size_t index = 0U; index < 9U; ++index) {
        CHECK(backend.events[index].address == attach_order[index]);
        CHECK(backend.events[index].reason == 1U);
        CHECK(backend.events[index].is_tls_callback == (index % 3U != 2U));
        CHECK(backend.events[index].reserved == 0U);
    }

    const auto detach = lifecycle.Detach(1U, options);
    CHECK(detach.status == aml_asi::Pe32DllLifecycleStatus::Success);
    CHECK(detach.detached_module_count == 3U);
    CHECK(lifecycle.GetAttachedModuleCount() == 0U);
    CHECK(backend.events.size() == 18U);

    const std::uint32_t detach_order[] = {
        root.guest_base + 0x1100U, root.guest_base + 0x1200U,
        root.entry_point,
        second.guest_base + 0x1100U, second.guest_base + 0x1200U,
        second.entry_point,
        first.guest_base + 0x1100U, first.guest_base + 0x1200U,
        first.entry_point
    };
    for (std::size_t index = 0U; index < 9U; ++index) {
        const auto& event = backend.events[index + 9U];
        CHECK(event.address == detach_order[index]);
        CHECK(event.reason == 0U);
        CHECK(event.is_tls_callback == (index % 3U != 2U));
        CHECK(event.reserved == (event.is_tls_callback ? 0U : 1U));
    }
    CHECK(backend.frame_valid);

    CHECK(aml_asi::UnmapPe32ImageFromGuestMemory(root, &memory) ==
          aml_asi::GuestMemoryError::None);
    CHECK(aml_asi::UnmapPe32ImageFromGuestMemory(first, &memory) ==
          aml_asi::GuestMemoryError::None);
    CHECK(aml_asi::UnmapPe32ImageFromGuestMemory(second, &memory) ==
          aml_asi::GuestMemoryError::None);
    return true;
}

bool TestDllLifecycleRollsBackCallbacksWhenAttachCallbackFails() {
    aml_asi::X86GuestMemory memory;
    const aml_asi::DllMainCallOptions options{};
    const std::uint32_t stack_top =
        options.stack_base + static_cast<std::uint32_t>(options.stack_size);
    aml_asi::PeMappedImage image =
        MakeLifecycleMappedImage(&memory, 0x00400000U);
    CHECK(!image.bytes.empty());
    ConfigureLifecycleTls(&image, {0x1100U, 0x1200U});

    const std::uint32_t first_callback = image.guest_base + 0x1100U;
    const std::uint32_t failing_callback = image.guest_base + 0x1200U;
    IntegratedTlsLifecycleBackend backend(
        stack_top, {first_callback, failing_callback},
        0U, failing_callback, 1U);
    aml_asi::Pe32DllLifecycle lifecycle(&memory, &backend);
    const auto result = lifecycle.Attach(image, nullptr, 0U, options);

    CHECK(result.status ==
          aml_asi::Pe32DllLifecycleStatus::TlsCallbackAttachFailed);
    CHECK(result.failed_image_index == 0U);
    CHECK(result.tls_callback_result.status ==
          aml_asi::TlsCallbackStatus::ExecutionFailed);
    CHECK(result.rollback_tls_callback_result.status ==
          aml_asi::TlsCallbackStatus::Success);
    CHECK(result.attached_module_count == 0U);
    CHECK(lifecycle.GetAttachedModuleCount() == 0U);
    CHECK(backend.events.size() == 3U);
    CHECK(backend.events[0].address == first_callback);
    CHECK(backend.events[0].reason == 1U);
    CHECK(backend.events[1].address == failing_callback);
    CHECK(backend.events[1].reason == 1U);
    CHECK(backend.events[2].address == first_callback);
    CHECK(backend.events[2].reason == 0U);
    CHECK(backend.events[2].is_tls_callback);

    CHECK(aml_asi::UnmapPe32ImageFromGuestMemory(image, &memory) ==
          aml_asi::GuestMemoryError::None);
    return true;
}

bool TestDllLifecycleRetriesTlsCallbackDetachAtFailedIndex() {
    aml_asi::X86GuestMemory memory;
    const aml_asi::DllMainCallOptions options{};
    const std::uint32_t stack_top =
        options.stack_base + static_cast<std::uint32_t>(options.stack_size);
    aml_asi::PeMappedImage image =
        MakeLifecycleMappedImage(&memory, 0x00400000U);
    CHECK(!image.bytes.empty());
    ConfigureLifecycleTls(&image, {0x1100U, 0x1200U});

    const std::uint32_t first_callback = image.guest_base + 0x1100U;
    const std::uint32_t second_callback = image.guest_base + 0x1200U;
    IntegratedTlsLifecycleBackend backend(
        stack_top, {first_callback, second_callback},
        0U, second_callback, 0U);
    aml_asi::Pe32DllLifecycle lifecycle(&memory, &backend);

    CHECK(lifecycle.Attach(image, nullptr, 0U, options).status ==
          aml_asi::Pe32DllLifecycleStatus::Success);
    CHECK(backend.events.size() == 3U);
    CHECK(backend.events[0].address == first_callback);
    CHECK(backend.events[1].address == second_callback);
    CHECK(backend.events[2].address == image.entry_point);

    const auto failed_detach = lifecycle.Detach(0U, options);
    CHECK(failed_detach.status ==
          aml_asi::Pe32DllLifecycleStatus::TlsCallbackDetachFailed);
    CHECK(failed_detach.failed_image_index == 0U);
    CHECK(failed_detach.tls_callback_result.status ==
          aml_asi::TlsCallbackStatus::ExecutionFailed);
    CHECK(failed_detach.attached_module_count == 1U);
    CHECK(lifecycle.GetAttachedModuleCount() == 1U);
    CHECK(backend.events.size() == 5U);
    CHECK(backend.events[3].address == first_callback);
    CHECK(backend.events[3].reason == 0U);
    CHECK(backend.events[4].address == second_callback);
    CHECK(backend.events[4].reason == 0U);

    const auto retry = lifecycle.Detach(0U, options);
    CHECK(retry.status == aml_asi::Pe32DllLifecycleStatus::Success);
    CHECK(retry.detached_module_count == 1U);
    CHECK(lifecycle.GetAttachedModuleCount() == 0U);
    CHECK(backend.events.size() == 7U);
    // The first callback is not sent a second detach after its prior success.
    CHECK(backend.events[5].address == second_callback);
    CHECK(backend.events[5].reason == 0U);
    CHECK(backend.events[6].address == image.entry_point);
    CHECK(backend.events[6].reason == 0U);

    CHECK(aml_asi::UnmapPe32ImageFromGuestMemory(image, &memory) ==
          aml_asi::GuestMemoryError::None);
    return true;
}

bool TestDllLifecycleAttachesDependencyFirstAndDetachesReverse() {
    aml_asi::X86GuestMemory memory;
    const aml_asi::DllMainCallOptions options{};
    DllLifecycleBackend backend(
        options.stack_base + static_cast<std::uint32_t>(options.stack_size));
    aml_asi::PeMappedImage root =
        MakeLifecycleMappedImage(&memory, 0x00400000U);
    aml_asi::PeMappedImage first =
        MakeLifecycleMappedImage(&memory, 0x10000000U);
    aml_asi::PeMappedImage second =
        MakeLifecycleMappedImage(&memory, 0x11000000U);
    CHECK(!root.bytes.empty() && !first.bytes.empty() && !second.bytes.empty());

    const aml_asi::PeMappedImage* dependencies[] = {&first, &second};
    aml_asi::Pe32DllLifecycle lifecycle(&memory, &backend);
    const aml_asi::Pe32DllLifecycleResult attach_result =
        lifecycle.Attach(root, dependencies, 2U, options);
    CHECK(attach_result.status == aml_asi::Pe32DllLifecycleStatus::Success);
    CHECK(attach_result.attached_module_count == 3U);
    CHECK(lifecycle.GetAttachedModuleCount() == 3U);
    CHECK(backend.events.size() == 3U);
    CHECK(backend.events[0].entry_point == first.entry_point);
    CHECK(backend.events[1].entry_point == second.entry_point);
    CHECK(backend.events[2].entry_point == root.entry_point);
    for (const DllLifecycleEvent& event : backend.events) {
        CHECK(event.reason == 1U);
        CHECK(event.reserved == 0U);
        CHECK(event.module_handle != 0U);
    }

    const aml_asi::Pe32DllLifecycleResult second_attach =
        lifecycle.Attach(root, dependencies, 2U, options);
    CHECK(second_attach.status == aml_asi::Pe32DllLifecycleStatus::AlreadyInitialized);
    CHECK(backend.events.size() == 3U);

    const aml_asi::Pe32DllLifecycleResult detach_result = lifecycle.Detach(1U, options);
    CHECK(detach_result.status == aml_asi::Pe32DllLifecycleStatus::Success);
    CHECK(detach_result.detached_module_count == 3U);
    CHECK(lifecycle.GetAttachedModuleCount() == 0U);
    CHECK(backend.events.size() == 6U);
    CHECK(backend.events[3].entry_point == root.entry_point);
    CHECK(backend.events[4].entry_point == second.entry_point);
    CHECK(backend.events[5].entry_point == first.entry_point);
    for (std::size_t index = 3U; index < backend.events.size(); ++index) {
        CHECK(backend.events[index].reason == 0U);
        CHECK(backend.events[index].reserved == 1U);
        CHECK(backend.events[index].module_handle != 0U);
    }

    CHECK(aml_asi::UnmapPe32ImageFromGuestMemory(root, &memory) ==
          aml_asi::GuestMemoryError::None);
    CHECK(aml_asi::UnmapPe32ImageFromGuestMemory(first, &memory) ==
          aml_asi::GuestMemoryError::None);
    CHECK(aml_asi::UnmapPe32ImageFromGuestMemory(second, &memory) ==
          aml_asi::GuestMemoryError::None);
    return true;
}

bool TestDllLifecycleRejectRollsBackPreviouslyAttachedModules() {
    aml_asi::X86GuestMemory memory;
    const aml_asi::DllMainCallOptions options{};
    aml_asi::PeMappedImage root =
        MakeLifecycleMappedImage(&memory, 0x00400000U);
    aml_asi::PeMappedImage first =
        MakeLifecycleMappedImage(&memory, 0x10000000U);
    aml_asi::PeMappedImage rejected =
        MakeLifecycleMappedImage(&memory, 0x11000000U);
    CHECK(!root.bytes.empty() && !first.bytes.empty() && !rejected.bytes.empty());

    DllLifecycleBackend backend(
        options.stack_base + static_cast<std::uint32_t>(options.stack_size),
        rejected.entry_point);
    const aml_asi::PeMappedImage* dependencies[] = {&first, &rejected};
    aml_asi::Pe32DllLifecycle lifecycle(&memory, &backend);
    const aml_asi::Pe32DllLifecycleResult result =
        lifecycle.Attach(root, dependencies, 2U, options);
    CHECK(result.status == aml_asi::Pe32DllLifecycleStatus::AttachRejected);
    CHECK(result.failed_image_index == 2U);
    CHECK(result.detached_module_count == 2U);
    CHECK(result.attached_module_count == 0U);
    CHECK(lifecycle.GetAttachedModuleCount() == 0U);
    CHECK(backend.events.size() == 4U);
    CHECK(backend.events[0].entry_point == first.entry_point);
    CHECK(backend.events[0].reason == 1U);
    CHECK(backend.events[1].entry_point == rejected.entry_point);
    CHECK(backend.events[1].reason == 1U);
    // Windows notifies the rejected module with PROCESS_DETACH before
    // rolling back modules that had previously attached successfully.
    CHECK(backend.events[2].entry_point == rejected.entry_point);
    CHECK(backend.events[2].reason == 0U);
    CHECK(backend.events[3].entry_point == first.entry_point);
    CHECK(backend.events[3].reason == 0U);

    CHECK(aml_asi::UnmapPe32ImageFromGuestMemory(root, &memory) ==
          aml_asi::GuestMemoryError::None);
    CHECK(aml_asi::UnmapPe32ImageFromGuestMemory(first, &memory) ==
          aml_asi::GuestMemoryError::None);
    CHECK(aml_asi::UnmapPe32ImageFromGuestMemory(rejected, &memory) ==
          aml_asi::GuestMemoryError::None);
    return true;
}

bool TestDllLifecycleDetachFailureRetainsRetryableState() {
    aml_asi::X86GuestMemory memory;
    const aml_asi::DllMainCallOptions options{};
    aml_asi::PeMappedImage root =
        MakeLifecycleMappedImage(&memory, 0x00400000U);
    aml_asi::PeMappedImage first =
        MakeLifecycleMappedImage(&memory, 0x10000000U);
    aml_asi::PeMappedImage second =
        MakeLifecycleMappedImage(&memory, 0x11000000U);
    CHECK(!root.bytes.empty() && !first.bytes.empty() && !second.bytes.empty());

    DllLifecycleBackend backend(
        options.stack_base + static_cast<std::uint32_t>(options.stack_size),
        0U, second.entry_point);
    const aml_asi::PeMappedImage* dependencies[] = {&first, &second};
    aml_asi::Pe32DllLifecycle lifecycle(&memory, &backend);
    CHECK(lifecycle.Attach(root, dependencies, 2U, options).status ==
          aml_asi::Pe32DllLifecycleStatus::Success);

    const aml_asi::Pe32DllLifecycleResult failed_detach = lifecycle.Detach(0U, options);
    CHECK(failed_detach.status == aml_asi::Pe32DllLifecycleStatus::DetachFailed);
    CHECK(failed_detach.failed_image_index == 2U);
    CHECK(failed_detach.detached_module_count == 1U);
    CHECK(failed_detach.attached_module_count == 2U);
    CHECK(lifecycle.GetAttachedModuleCount() == 2U);

    const aml_asi::Pe32DllLifecycleResult retry = lifecycle.Detach(0U, options);
    CHECK(retry.status == aml_asi::Pe32DllLifecycleStatus::Success);
    CHECK(retry.detached_module_count == 2U);
    CHECK(lifecycle.GetAttachedModuleCount() == 0U);

    CHECK(backend.events.size() == 7U);
    CHECK(backend.events[3].entry_point == root.entry_point);
    CHECK(backend.events[3].reason == 0U);
    CHECK(backend.events[4].entry_point == second.entry_point);
    CHECK(backend.events[4].reason == 0U);
    CHECK(backend.events[5].entry_point == second.entry_point);
    CHECK(backend.events[5].reason == 0U);
    CHECK(backend.events[6].entry_point == first.entry_point);
    CHECK(backend.events[6].reason == 0U);

    CHECK(aml_asi::UnmapPe32ImageFromGuestMemory(root, &memory) ==
          aml_asi::GuestMemoryError::None);
    CHECK(aml_asi::UnmapPe32ImageFromGuestMemory(first, &memory) ==
          aml_asi::GuestMemoryError::None);
    CHECK(aml_asi::UnmapPe32ImageFromGuestMemory(second, &memory) ==
          aml_asi::GuestMemoryError::None);
    return true;
}

bool TestDllLifecycleThreadNotificationsUseStaticTlsAndRetryDetach() {
    aml_asi::X86GuestMemory memory;
    const aml_asi::DllMainCallOptions options{};
    const std::uint32_t stack_top =
        options.stack_base + static_cast<std::uint32_t>(options.stack_size);

    aml_asi::PeMappedImage dependency = MakeMappablePeImage(0x10000000U);
    dependency.entry_point = dependency.guest_base + 0x1000U;
    ConfigureStaticTlsLifecycleImage(&dependency, 0x11223344U);
    CHECK(aml_asi::MapPe32ImageIntoGuestMemory(dependency, &memory) ==
          aml_asi::GuestMemoryError::None);

    aml_asi::PeMappedImage root = MakeMappablePeImage(0x00400000U);
    root.entry_point = root.guest_base + 0x1000U;
    ConfigureStaticTlsLifecycleImage(&root, 0xa1b2c3d4U);
    CHECK(aml_asi::MapPe32ImageIntoGuestMemory(root, &memory) ==
          aml_asi::GuestMemoryError::None);

    aml_asi::Win32StaticTlsManager tls_manager(&memory);
    std::uint32_t dependency_tls_index = 0U;
    std::uint32_t root_tls_index = 0U;
    CHECK(tls_manager.RegisterModule(dependency, &dependency_tls_index) ==
          aml_asi::Win32StaticTlsStatus::Success);
    CHECK(tls_manager.RegisterModule(root, &root_tls_index) ==
          aml_asi::Win32StaticTlsStatus::Success);
    CHECK(dependency_tls_index != root_tls_index);

    aml_asi::Win32ThreadContext primary_thread_context(0U, 1U);
    aml_asi::Win32TebContext primary_teb(
        &memory, &primary_thread_context, 1U, 0x50000000U, 0x50001000U,
        0x61000000U, 0x60ff0000U);
    CHECK(primary_teb.Initialize() == aml_asi::Win32TebStatus::Success);

    const std::uint32_t callback_addresses[] = {
        dependency.guest_base + 0x1100U,
        dependency.guest_base + 0x1200U,
        root.guest_base + 0x1100U,
        root.guest_base + 0x1200U
    };

    // Static TLS is available to the process-attach callbacks on the first thread.
    CHECK(tls_manager.GetThreadCount() == 0U);

    // Recreate the lifecycle with its execution backend and register the first thread.
    IntegratedTlsLifecycleBackend backend(
        stack_top,
        std::vector<std::uint32_t>(callback_addresses,
                                   callback_addresses + 4U),
        0U, root.guest_base + 0x1200U, 3U);
    aml_asi::Pe32DllLifecycle threaded_lifecycle(&memory, &backend);
    const auto initial_registration =
        threaded_lifecycle.RegisterInitialThread(&primary_teb, &tls_manager);
    CHECK(initial_registration.status ==
          aml_asi::Pe32DllThreadLifecycleStatus::Success);
    CHECK(tls_manager.GetThreadCount() == 1U);

    std::uint32_t primary_dependency_block = 0U;
    std::uint32_t primary_root_block = 0U;
    CHECK(primary_teb.GetStaticTlsBlock(
        dependency_tls_index, &primary_dependency_block));
    CHECK(primary_teb.GetStaticTlsBlock(root_tls_index, &primary_root_block));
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

    const aml_asi::PeMappedImage* dependencies[] = {&dependency};
    // The lifecycle picks up the initial thread's FS base automatically.
    const aml_asi::DllMainCallOptions primary_options = options;
    const auto process_attach = threaded_lifecycle.Attach(
        root, dependencies, 1U, primary_options);
    CHECK(process_attach.status == aml_asi::Pe32DllLifecycleStatus::Success);
    CHECK(backend.events.size() == 6U);
    // The process's initial thread receives PROCESS_ATTACH, not THREAD_ATTACH.
    for (const IntegratedTlsLifecycleEvent& event : backend.events) {
        CHECK(event.reason == 1U);
        CHECK(event.fs_base == primary_teb.GetTebAddress());
    }

    aml_asi::Win32ThreadContext worker_thread_context(0U, 2U);
    aml_asi::Win32TebContext worker_teb(
        &memory, &worker_thread_context, 1U, 0x50002000U, 0x50003000U,
        0x61010000U, 0x61000000U);
    CHECK(worker_teb.Initialize() == aml_asi::Win32TebStatus::Success);

    aml_asi::Win32StaticTlsManager mismatched_tls_manager(&memory);
    const auto mismatched_manager = threaded_lifecycle.AttachThread(
        &worker_teb, &mismatched_tls_manager, options);
    CHECK(mismatched_manager.status ==
          aml_asi::Pe32DllThreadLifecycleStatus::StaticTlsManagerMismatch);
    CHECK(tls_manager.GetThreadCount() == 1U);
    CHECK(mismatched_tls_manager.GetThreadCount() == 0U);

    const auto thread_attach = threaded_lifecycle.AttachThread(
        &worker_teb, &tls_manager, options);
    CHECK(thread_attach.status ==
          aml_asi::Pe32DllThreadLifecycleStatus::Success);
    CHECK(thread_attach.attached_module_count == 2U);
    CHECK(tls_manager.GetThreadCount() == 2U);

    std::uint32_t worker_dependency_block = 0U;
    std::uint32_t worker_root_block = 0U;
    CHECK(worker_teb.GetStaticTlsBlock(
        dependency_tls_index, &worker_dependency_block));
    CHECK(worker_teb.GetStaticTlsBlock(root_tls_index, &worker_root_block));
    CHECK(worker_dependency_block != 0U && worker_root_block != 0U);
    CHECK(memory.ReadBytes(worker_dependency_block, tls_bytes,
                           sizeof(tls_bytes)) == aml_asi::GuestMemoryError::None);
    CHECK(ReadU32(tls_bytes) == 0x11223344U);
    CHECK(ReadU32(tls_bytes + 4U) == 0U);
    CHECK(memory.ReadBytes(worker_root_block, tls_bytes, sizeof(tls_bytes)) ==
          aml_asi::GuestMemoryError::None);
    CHECK(ReadU32(tls_bytes) == 0xa1b2c3d4U);
    CHECK(ReadU32(tls_bytes + 4U) == 0U);

    CHECK(backend.events.size() == 12U);
    const std::uint32_t thread_attach_order[] = {
        dependency.guest_base + 0x1100U,
        dependency.guest_base + 0x1200U,
        dependency.entry_point,
        root.guest_base + 0x1100U,
        root.guest_base + 0x1200U,
        root.entry_point
    };
    for (std::size_t index = 0U; index < 6U; ++index) {
        const IntegratedTlsLifecycleEvent& event = backend.events[index + 6U];
        CHECK(event.address == thread_attach_order[index]);
        CHECK(event.reason == 2U);
        CHECK(event.fs_base == worker_teb.GetTebAddress());
    }
    CHECK(backend.frame_valid);

    const auto blocked_process_detach =
        threaded_lifecycle.Detach(0U, primary_options);
    CHECK(blocked_process_detach.status ==
          aml_asi::Pe32DllLifecycleStatus::ThreadStillAttached);
    CHECK(backend.events.size() == 12U);

    const auto failed_thread_detach =
        threaded_lifecycle.DetachThread(&worker_teb, options);
    CHECK(failed_thread_detach.status ==
          aml_asi::Pe32DllThreadLifecycleStatus::TlsCallbackDetachFailed);
    CHECK(failed_thread_detach.failed_image_index == 0U);
    CHECK(tls_manager.GetThreadCount() == 2U);
    CHECK(backend.events.size() == 14U);
    CHECK(backend.events[12U].address == root.guest_base + 0x1100U);
    CHECK(backend.events[12U].reason == 3U);
    CHECK(backend.events[13U].address == root.guest_base + 0x1200U);
    CHECK(backend.events[13U].reason == 3U);

    const auto retry_thread_detach =
        threaded_lifecycle.DetachThread(&worker_teb, options);
    CHECK(retry_thread_detach.status ==
          aml_asi::Pe32DllThreadLifecycleStatus::Success);
    CHECK(tls_manager.GetThreadCount() == 1U);
    CHECK(backend.events.size() == 19U);
    // The successful first callback is not repeated during the retry.
    CHECK(backend.events[14U].address == root.guest_base + 0x1200U);
    CHECK(backend.events[14U].reason == 3U);
    CHECK(backend.events[15U].address == root.entry_point);
    CHECK(backend.events[15U].reason == 3U);
    CHECK(backend.events[16U].address == dependency.guest_base + 0x1100U);
    CHECK(backend.events[17U].address == dependency.guest_base + 0x1200U);
    CHECK(backend.events[18U].address == dependency.entry_point);
    for (std::size_t index = 14U; index < 19U; ++index) {
        CHECK(backend.events[index].reason == 3U);
        CHECK(backend.events[index].fs_base == worker_teb.GetTebAddress());
    }

    const auto process_detach =
        threaded_lifecycle.Detach(0U, primary_options);
    CHECK(process_detach.status == aml_asi::Pe32DllLifecycleStatus::Success);
    CHECK(threaded_lifecycle.GetAttachedModuleCount() == 0U);
    CHECK(backend.events.size() == 25U);
    const std::uint32_t process_detach_order[] = {
        root.guest_base + 0x1100U,
        root.guest_base + 0x1200U,
        root.entry_point,
        dependency.guest_base + 0x1100U,
        dependency.guest_base + 0x1200U,
        dependency.entry_point
    };
    for (std::size_t index = 0U; index < 6U; ++index) {
        const IntegratedTlsLifecycleEvent& event = backend.events[index + 19U];
        CHECK(event.address == process_detach_order[index]);
        CHECK(event.reason == 0U);
        CHECK(event.fs_base == primary_teb.GetTebAddress());
    }

    const auto initial_thread_detach =
        threaded_lifecycle.DetachThread(&primary_teb, options);
    CHECK(initial_thread_detach.status ==
          aml_asi::Pe32DllThreadLifecycleStatus::Success);
    CHECK(tls_manager.GetThreadCount() == 0U);
    CHECK(tls_manager.UnregisterModule(root.guest_base) ==
          aml_asi::Win32StaticTlsStatus::Success);
    CHECK(tls_manager.UnregisterModule(dependency.guest_base) ==
          aml_asi::Win32StaticTlsStatus::Success);
    CHECK(primary_teb.Destroy() == aml_asi::Win32TebStatus::Success);
    CHECK(worker_teb.Destroy() == aml_asi::Win32TebStatus::Success);
    CHECK(aml_asi::UnmapPe32ImageFromGuestMemory(root, &memory) ==
          aml_asi::GuestMemoryError::None);
    CHECK(aml_asi::UnmapPe32ImageFromGuestMemory(dependency, &memory) ==
          aml_asi::GuestMemoryError::None);
    return true;
}

int main() {
    const bool passed =
        TestPeImageMappingRollbackHandlesMaximumSectionCount() &&
        TestPeImageUnmappingRemovesOnlyItsExactRegions() &&
        TestPeImageUnmappingPreflightsAllRegionsBeforeChangingMemory() &&
        TestGuestMemoryBoundariesAndPermissions() &&
        TestGuestMemoryRegionMetadataIsExposedSafely() &&
        TestGuestMemoryOutputsResetOnFailure() &&
        TestPageMapPlanPreservesExactGuestAccessBoundaries() &&
        TestBackendRegionSnapshotIsBoundedAndPointerFree() &&
        TestBackendWritebackHonorsGuestPermissionsAndBounds() &&
        TestInstructionFetchEnforcesExecutePermission() &&
        TestInstructionFetchStopsAtNonExecutableBoundary() &&
        TestDllMainUsesWindowsStdcallFrame() &&
        TestDllMainCleansSplitStackMappings() &&
        TestDllMainReportsIncompleteStackCleanup() &&
        TestDllMainRejectsInvalidPe32DllMetadata() &&
        TestDllLifecycleRejectsNonDllImages() &&
        TestDllMainFalseReturnIsRejected() &&
        TestEntryPointMustBeExecutable() &&
        TestDllMainForwardsSoftwareInterruptCallback() &&
        TestDllMainFailsWhenSoftwareInterruptIsRejected() &&
        TestBackendFailureDoesNotReportDllSuccess() &&
        TestPeTlsCallbackUsesStdcallArgumentsAndValidatesMetadata() &&
        TestDllLifecycleIntegratesTlsCallbacksAroundDllMain() &&
        TestDllLifecycleRollsBackCallbacksWhenAttachCallbackFails() &&
        TestDllLifecycleRetriesTlsCallbackDetachAtFailedIndex() &&
        TestDllLifecycleAttachesDependencyFirstAndDetachesReverse() &&
        TestDllLifecycleRejectRollsBackPreviouslyAttachedModules() &&
        TestDllLifecycleDetachFailureRetainsRetryableState() &&
        TestDllLifecycleThreadNotificationsUseStaticTlsAndRetryDetach();

    if (!passed) {
        return 1;
    }
    std::cout << "All x86 guest runtime tests passed (29 cases).\n";
    return 0;
}
