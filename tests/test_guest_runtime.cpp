#include "aml_asi/guest_runtime.h"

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

std::uint32_t ReadU32(const std::uint8_t* bytes) {
    return static_cast<std::uint32_t>(bytes[0]) |
           (static_cast<std::uint32_t>(bytes[1]) << 8U) |
           (static_cast<std::uint32_t>(bytes[2]) << 16U) |
           (static_cast<std::uint32_t>(bytes[3]) << 24U);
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

private:
    std::uint32_t expected_stack_top_;
    std::uint32_t return_value_;
    aml_asi::X86ExecutionStatus status_;
    bool frame_valid_ = false;
    bool initial_state_valid_ = false;
};

aml_asi::PeMappedImage MakeMappedImage(aml_asi::X86GuestMemory* memory) {
    aml_asi::PeMappedImage image{};
    image.bytes.assign(0x4000U, 0U);
    image.guest_base = 0x00400000U;
    image.entry_point = 0x00401000U;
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

bool TestDllMainUsesWindowsStdcallFrame() {
    aml_asi::X86GuestMemory memory;
    const aml_asi::PeMappedImage image = MakeMappedImage(&memory);
    const aml_asi::DllMainCallOptions options{};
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
    CHECK(!memory.IsAddressMapped(options.stack_base, options.stack_size));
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

}  // namespace

int main() {
    const bool passed =
        TestGuestMemoryBoundariesAndPermissions() &&
        TestDllMainUsesWindowsStdcallFrame() &&
        TestDllMainFalseReturnIsRejected() &&
        TestEntryPointMustBeExecutable() &&
        TestBackendFailureDoesNotReportDllSuccess();

    if (!passed) {
        return 1;
    }
    std::cout << "All x86 guest runtime tests passed (5 cases).\n";
    return 0;
}
