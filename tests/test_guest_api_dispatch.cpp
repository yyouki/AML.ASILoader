#include "aml_asi/guest_api_dispatch.h"

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <new>
#include <stdexcept>
#include <string>
#include <vector>

namespace {
std::ptrdiff_t g_allocation_failure_countdown = -1;
}

// Deterministic allocation fault injection for dispatcher error-path tests.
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

struct SumState {
    std::uint32_t first = 0U;
    std::uint32_t second = 0U;
    std::size_t calls = 0U;
};

bool MapReturnCode(aml_asi::X86GuestMemory* memory,
                   std::uint32_t address) {
    const std::uint8_t return_code[] = {0xc3U};
    return memory->MapRegion(address, return_code, sizeof(return_code),
        aml_asi::kGuestMemoryRead | aml_asi::kGuestMemoryExecute) ==
        aml_asi::GuestMemoryError::None;
}

bool MapCallStack(aml_asi::X86GuestMemory* memory,
                  std::uint32_t stack_base,
                  std::uint32_t return_address,
                  std::uint32_t first = 0U,
                  std::uint32_t second = 0U) {
    const std::uint32_t values[] = {return_address, first, second};
    std::uint8_t bytes[sizeof(values)]{};
    for (std::size_t i = 0U; i < 3U; ++i) {
        for (std::size_t j = 0U; j < 4U; ++j) {
            bytes[i * 4U + j] =
                static_cast<std::uint8_t>((values[i] >> (j * 8U)) & 0xffU);
        }
    }
    return memory->MapRegion(stack_base, bytes, sizeof(bytes),
        aml_asi::kGuestMemoryRead | aml_asi::kGuestMemoryWrite) ==
        aml_asi::GuestMemoryError::None;
}

bool SumHandler(const aml_asi::GuestApiCallContext& context,
                std::uint32_t* out_return_value,
                void* user_data) {
    if (out_return_value == nullptr || user_data == nullptr) {
        return false;
    }
    auto* state = static_cast<SumState*>(user_data);
    std::uint32_t first = 0U;
    std::uint32_t second = 0U;
    std::uint32_t beyond = 0xffffffffU;
    if (!context.ReadArgumentU32(0U, &first) ||
        !context.ReadArgumentU32(1U, &second) ||
        context.ReadArgumentU32(2U, &beyond) || beyond != 0U) {
        return false;
    }
    const auto& thunk = context.GetThunkInfo();
    if (context.GetArgumentByteCount() != 8U ||
        std::string(thunk.library_name) != "KERNEL32.dll" ||
        std::string(thunk.function_name) != "AddValues" ||
        first != state->first || second != state->second) {
        return false;
    }
    ++state->calls;
    *out_return_value = first + second;
    return true;
}

bool ConstantHandler(const aml_asi::GuestApiCallContext&,
                     std::uint32_t* out_return_value,
                     void*) {
    if (out_return_value == nullptr) {
        return false;
    }
    *out_return_value = 0x12345678U;
    return true;
}

bool FailingHandler(const aml_asi::GuestApiCallContext&,
                    std::uint32_t*,
                    void*) {
    return false;
}

bool ThrowingHandler(const aml_asi::GuestApiCallContext&,
                     std::uint32_t*,
                     void*) {
    throw std::runtime_error("expected test exception");
}

struct MemoryHandlerState {
    std::uint32_t writable_address = 0U;
    std::uint32_t read_only_address = 0U;
};

bool MemoryHandler(const aml_asi::GuestApiCallContext& context,
                   std::uint32_t* out_return_value,
                   void* user_data) {
    if (out_return_value == nullptr || user_data == nullptr) {
        return false;
    }
    const auto* state = static_cast<const MemoryHandlerState*>(user_data);
    std::uint8_t bytes[4]{};
    if (context.ReadGuestMemory(state->writable_address, bytes, sizeof(bytes)) !=
            aml_asi::GuestMemoryError::None ||
        context.ReadGuestMemory(state->writable_address, nullptr, sizeof(bytes)) !=
            aml_asi::GuestMemoryError::InvalidArgument ||
        context.ReadGuestMemory(state->writable_address, bytes,
            aml_asi::kMaximumGuestApiMemoryTransfer + 1U) !=
            aml_asi::GuestMemoryError::InvalidArgument) {
        return false;
    }

    ++bytes[0];
    if (context.WriteGuestMemory(state->writable_address, bytes, sizeof(bytes)) !=
            aml_asi::GuestMemoryError::None ||
        context.WriteGuestMemory(state->read_only_address, bytes, sizeof(bytes)) !=
            aml_asi::GuestMemoryError::PermissionDenied ||
        context.WriteGuestMemory(state->writable_address, nullptr, sizeof(bytes)) !=
            aml_asi::GuestMemoryError::InvalidArgument) {
        return false;
    }

    *out_return_value = static_cast<std::uint32_t>(bytes[0]) +
                        static_cast<std::uint32_t>(bytes[1]) +
                        static_cast<std::uint32_t>(bytes[2]) +
                        static_cast<std::uint32_t>(bytes[3]);
    return true;
}

bool TestDispatcherInvokesHandlerAndPreservesGuestCallFrame() {
    aml_asi::GuestApiThunkTable thunks;
    CHECK(thunks.AddByName("KERNEL32.dll", "AddValues",
        aml_asi::GuestApiCallingConvention::Stdcall, 8U) ==
        aml_asi::GuestApiThunkError::None);

    aml_asi::X86GuestMemory memory;
    constexpr std::uint32_t kThunkBase = 0x71000000U;
    constexpr std::uint32_t kCodeBase = 0x00400000U;
    constexpr std::uint32_t kStackBase = 0x72000000U;
    CHECK(thunks.Build(&memory, kThunkBase) == aml_asi::GuestApiThunkError::None);
    CHECK(MapReturnCode(&memory, kCodeBase));
    CHECK(MapCallStack(&memory, kStackBase, kCodeBase, 17U, 25U));

    SumState state{17U, 25U, 0U};
    aml_asi::GuestApiDispatcher dispatcher;
    CHECK(dispatcher.AddHandlerByName("kernel32.dll", "AddValues",
        aml_asi::GuestApiCallingConvention::Stdcall, 8U,
        &SumHandler, &state) == aml_asi::GuestApiDispatcherError::None);

    aml_asi::X86CpuState cpu{};
    cpu.eax = 0xabcdef01U;
    cpu.esp = kStackBase;
    cpu.eip = kThunkBase + 2U;
    const auto result = dispatcher.DispatchSoftwareInterrupt(
        aml_asi::kGuestApiTrapVector, cpu.eip, &cpu, &memory, &thunks);

    CHECK(result.status == aml_asi::GuestApiDispatchStatus::Dispatched);
    CHECK(result.thunk_address == kThunkBase);
    CHECK(result.return_value == 42U && cpu.eax == 42U);
    CHECK(cpu.esp == kStackBase);  // The guest RET imm16 performs stdcall cleanup.
    CHECK(cpu.eip == kThunkBase + 2U);  // Resume at the thunk's RET instruction.
    CHECK(state.calls == 1U);

    CHECK(memory.UnmapRegion(kStackBase) == aml_asi::GuestMemoryError::None);
    CHECK(memory.UnmapRegion(kCodeBase) == aml_asi::GuestMemoryError::None);
    CHECK(thunks.Unmap(&memory) == aml_asi::GuestApiThunkError::None);
    return true;
}

bool TestDispatcherRejectsNonThunkInterruptsAndEipMismatch() {
    aml_asi::GuestApiThunkTable thunks;
    CHECK(thunks.AddByName("kernel32.dll", "Fixed",
        aml_asi::GuestApiCallingConvention::Cdecl) ==
        aml_asi::GuestApiThunkError::None);

    aml_asi::X86GuestMemory memory;
    constexpr std::uint32_t kThunkBase = 0x73000000U;
    constexpr std::uint32_t kCodeBase = 0x00410000U;
    constexpr std::uint32_t kStackBase = 0x73100000U;
    constexpr std::uint32_t kFakeTrapBase = 0x73200000U;
    const std::uint8_t fake_trap[] = {0xcdU, aml_asi::kGuestApiTrapVector};
    CHECK(thunks.Build(&memory, kThunkBase) == aml_asi::GuestApiThunkError::None);
    CHECK(MapReturnCode(&memory, kCodeBase));
    CHECK(MapCallStack(&memory, kStackBase, kCodeBase));
    CHECK(memory.MapRegion(kFakeTrapBase, fake_trap, sizeof(fake_trap),
        aml_asi::kGuestMemoryRead | aml_asi::kGuestMemoryExecute) ==
        aml_asi::GuestMemoryError::None);

    aml_asi::GuestApiDispatcher dispatcher;
    CHECK(dispatcher.AddHandlerByName("kernel32.dll", "Fixed",
        aml_asi::GuestApiCallingConvention::Cdecl, 0U,
        &ConstantHandler) == aml_asi::GuestApiDispatcherError::None);
    aml_asi::X86CpuState cpu{};
    cpu.esp = kStackBase;
    cpu.eip = kThunkBase + 2U;

    auto result = dispatcher.DispatchSoftwareInterrupt(
        0x80U, cpu.eip, &cpu, &memory, &thunks);
    CHECK(result.status == aml_asi::GuestApiDispatchStatus::NotApiTrap);

    result = dispatcher.DispatchSoftwareInterrupt(
        aml_asi::kGuestApiTrapVector, cpu.eip + 1U, &cpu, &memory, &thunks);
    CHECK(result.status == aml_asi::GuestApiDispatchStatus::CpuEipMismatch);

    cpu.eip = kFakeTrapBase + 2U;
    result = dispatcher.DispatchSoftwareInterrupt(
        aml_asi::kGuestApiTrapVector, cpu.eip, &cpu, &memory, &thunks);
    CHECK(result.status == aml_asi::GuestApiDispatchStatus::UnknownThunk);
    CHECK(cpu.eax == 0U);

    CHECK(memory.UnmapRegion(kFakeTrapBase) == aml_asi::GuestMemoryError::None);
    CHECK(memory.UnmapRegion(kStackBase) == aml_asi::GuestMemoryError::None);
    CHECK(memory.UnmapRegion(kCodeBase) == aml_asi::GuestMemoryError::None);
    CHECK(thunks.Unmap(&memory) == aml_asi::GuestApiThunkError::None);
    return true;
}

bool TestDispatcherValidatesGuestStackAndReturnAddress() {
    aml_asi::GuestApiThunkTable thunks;
    CHECK(thunks.AddByName("kernel32.dll", "Fixed",
        aml_asi::GuestApiCallingConvention::Cdecl) ==
        aml_asi::GuestApiThunkError::None);
    aml_asi::X86GuestMemory memory;
    constexpr std::uint32_t kThunkBase = 0x74000000U;
    constexpr std::uint32_t kStackBase = 0x74100000U;
    CHECK(thunks.Build(&memory, kThunkBase) == aml_asi::GuestApiThunkError::None);

    aml_asi::GuestApiDispatcher dispatcher;
    CHECK(dispatcher.AddHandlerByName("kernel32.dll", "Fixed",
        aml_asi::GuestApiCallingConvention::Cdecl, 0U,
        &ConstantHandler) == aml_asi::GuestApiDispatcherError::None);
    aml_asi::X86CpuState cpu{};
    cpu.eip = kThunkBase + 2U;
    cpu.esp = 0U;
    auto result = dispatcher.DispatchSoftwareInterrupt(
        aml_asi::kGuestApiTrapVector, cpu.eip, &cpu, &memory, &thunks);
    CHECK(result.status == aml_asi::GuestApiDispatchStatus::InvalidStack);

    cpu.esp = kStackBase;  // Unmapped stack memory is rejected.
    result = dispatcher.DispatchSoftwareInterrupt(
        aml_asi::kGuestApiTrapVector, cpu.eip, &cpu, &memory, &thunks);
    CHECK(result.status == aml_asi::GuestApiDispatchStatus::StackUnreadable);

    const std::uint8_t invalid_return[] = {0U, 0U, 0U, 0U};
    CHECK(memory.MapRegion(kStackBase, invalid_return, sizeof(invalid_return),
        aml_asi::kGuestMemoryRead) == aml_asi::GuestMemoryError::None);
    result = dispatcher.DispatchSoftwareInterrupt(
        aml_asi::kGuestApiTrapVector, cpu.eip, &cpu, &memory, &thunks);
    CHECK(result.status ==
          aml_asi::GuestApiDispatchStatus::ReturnAddressNotExecutable);

    CHECK(memory.UnmapRegion(kStackBase) == aml_asi::GuestMemoryError::None);
    CHECK(thunks.Unmap(&memory) == aml_asi::GuestApiThunkError::None);
    return true;
}

bool TestDispatcherReportsMissingFailedAndThrowingHandlers() {
    aml_asi::GuestApiThunkTable thunks;
    CHECK(thunks.AddByName("kernel32.dll", "Missing",
        aml_asi::GuestApiCallingConvention::Cdecl) == aml_asi::GuestApiThunkError::None);
    CHECK(thunks.AddByName("kernel32.dll", "Fail",
        aml_asi::GuestApiCallingConvention::Cdecl) == aml_asi::GuestApiThunkError::None);
    CHECK(thunks.AddByName("kernel32.dll", "Throw",
        aml_asi::GuestApiCallingConvention::Cdecl) == aml_asi::GuestApiThunkError::None);

    aml_asi::X86GuestMemory memory;
    constexpr std::uint32_t kThunkBase = 0x75000000U;
    constexpr std::uint32_t kCodeBase = 0x00420000U;
    constexpr std::uint32_t kStackBase = 0x75100000U;
    CHECK(thunks.Build(&memory, kThunkBase) == aml_asi::GuestApiThunkError::None);
    CHECK(MapReturnCode(&memory, kCodeBase));
    CHECK(MapCallStack(&memory, kStackBase, kCodeBase));

    aml_asi::GuestApiDispatcher dispatcher;
    CHECK(dispatcher.AddHandlerByName("kernel32.dll", "Fail",
        aml_asi::GuestApiCallingConvention::Cdecl, 0U,
        &FailingHandler) == aml_asi::GuestApiDispatcherError::None);
    CHECK(dispatcher.AddHandlerByName("kernel32.dll", "Throw",
        aml_asi::GuestApiCallingConvention::Cdecl, 0U,
        &ThrowingHandler) == aml_asi::GuestApiDispatcherError::None);

    aml_asi::X86CpuState cpu{};
    cpu.esp = kStackBase;
    cpu.eip = kThunkBase + 2U;
    auto result = dispatcher.DispatchSoftwareInterrupt(
        aml_asi::kGuestApiTrapVector, cpu.eip, &cpu, &memory, &thunks);
    CHECK(result.status == aml_asi::GuestApiDispatchStatus::HandlerNotFound);

    cpu.eip = kThunkBase + aml_asi::kGuestApiThunkSize + 2U;
    result = dispatcher.DispatchSoftwareInterrupt(
        aml_asi::kGuestApiTrapVector, cpu.eip, &cpu, &memory, &thunks);
    CHECK(result.status == aml_asi::GuestApiDispatchStatus::HandlerFailed);

    cpu.eip = kThunkBase + 2U * aml_asi::kGuestApiThunkSize + 2U;
    result = dispatcher.DispatchSoftwareInterrupt(
        aml_asi::kGuestApiTrapVector, cpu.eip, &cpu, &memory, &thunks);
    CHECK(result.status == aml_asi::GuestApiDispatchStatus::HandlerException);
    CHECK(cpu.eax == 0U);

    CHECK(memory.UnmapRegion(kStackBase) == aml_asi::GuestMemoryError::None);
    CHECK(memory.UnmapRegion(kCodeBase) == aml_asi::GuestMemoryError::None);
    CHECK(thunks.Unmap(&memory) == aml_asi::GuestApiThunkError::None);
    return true;
}


bool TestDispatcherRegistrationReportsAllocationFailures() {
    constexpr char kLongLibraryName[] =
        "very_long_guest_api_library_name_for_allocation_testing.dll";
    constexpr char kLongFunctionName[] =
        "FunctionNameLongEnoughToRequireDynamicStorage";

    aml_asi::GuestApiDispatcher by_name;
    SetAllocationFailureCountdown(0);
    const auto name_result = by_name.AddHandlerByName(
        kLongLibraryName, kLongFunctionName,
        aml_asi::GuestApiCallingConvention::Stdcall, 4U,
        &ConstantHandler);
    SetAllocationFailureCountdown(-1);
    CHECK(name_result == aml_asi::GuestApiDispatcherError::OutOfMemory);
    CHECK(by_name.GetHandlerCount() == 0U);

    aml_asi::GuestApiDispatcher by_ordinal;
    SetAllocationFailureCountdown(0);
    const auto ordinal_result = by_ordinal.AddHandlerByOrdinal(
        kLongLibraryName, 17U,
        aml_asi::GuestApiCallingConvention::Stdcall, 4U,
        &ConstantHandler);
    SetAllocationFailureCountdown(-1);
    CHECK(ordinal_result == aml_asi::GuestApiDispatcherError::OutOfMemory);
    CHECK(by_ordinal.GetHandlerCount() == 0U);

    // Let the function-name allocation succeed, then fail vector growth.
    aml_asi::GuestApiDispatcher vector_growth;
    SetAllocationFailureCountdown(1);
    const auto vector_result = vector_growth.AddHandlerByName(
        "kernel32.dll", kLongFunctionName,
        aml_asi::GuestApiCallingConvention::Stdcall, 4U,
        &ConstantHandler);
    SetAllocationFailureCountdown(-1);
    CHECK(vector_result == aml_asi::GuestApiDispatcherError::OutOfMemory);
    CHECK(vector_growth.GetHandlerCount() == 0U);
    CHECK(vector_growth.AddHandlerByName(
              "kernel32.dll", "Retry",
              aml_asi::GuestApiCallingConvention::Stdcall, 0U,
              &ConstantHandler) == aml_asi::GuestApiDispatcherError::None);
    CHECK(vector_growth.GetHandlerCount() == 1U);

    CHECK(std::string(aml_asi::GuestApiDispatcherErrorName(
        aml_asi::GuestApiDispatcherError::OutOfMemory)) ==
        "out of memory while registering guest API handler");
    return true;
}

struct StringAllocationState {
    std::uint32_t address = 0U;
    bool use_utf16 = false;
    std::string ansi = "stale";
    std::u16string utf16 = u"stale";
    aml_asi::GuestApiStringReadError error =
        aml_asi::GuestApiStringReadError::InvalidArgument;
};

bool StringAllocationHandler(const aml_asi::GuestApiCallContext& context,
                             std::uint32_t* out_return_value,
                             void* user_data) {
    if (out_return_value == nullptr || user_data == nullptr) {
        return false;
    }
    auto* state = static_cast<StringAllocationState*>(user_data);
    state->error = state->use_utf16
        ? context.ReadGuestUtf16String(state->address, &state->utf16, 200U)
        : context.ReadGuestAnsiString(state->address, &state->ansi, 200U);
    *out_return_value = static_cast<std::uint32_t>(state->error);
    return true;
}

bool TestGuestStringReadersReportAllocationFailures() {
    aml_asi::GuestApiThunkTable thunks;
    CHECK(thunks.AddByName("kernel32.dll", "ReadAnsi",
        aml_asi::GuestApiCallingConvention::Cdecl) ==
        aml_asi::GuestApiThunkError::None);
    CHECK(thunks.AddByName("kernel32.dll", "ReadUtf16",
        aml_asi::GuestApiCallingConvention::Cdecl) ==
        aml_asi::GuestApiThunkError::None);

    aml_asi::X86GuestMemory memory;
    constexpr std::uint32_t kThunkBase = 0x78600000U;
    constexpr std::uint32_t kCodeBase = 0x00460000U;
    constexpr std::uint32_t kStackBase = 0x78610000U;
    constexpr std::uint32_t kStringBase = 0x78700000U;
    const std::uint8_t ansi[] = {'o', 'k', 0U};
    const std::uint8_t utf16[] = {'o', 0U, 'k', 0U, 0U, 0U};
    CHECK(thunks.Build(&memory, kThunkBase) == aml_asi::GuestApiThunkError::None);
    CHECK(MapReturnCode(&memory, kCodeBase));
    CHECK(MapCallStack(&memory, kStackBase, kCodeBase));
    CHECK(memory.MapRegion(kStringBase, ansi, sizeof(ansi),
        aml_asi::kGuestMemoryRead) == aml_asi::GuestMemoryError::None);
    constexpr std::uint32_t kUtf16Base = 0x78800000U;
    CHECK(memory.MapRegion(kUtf16Base, utf16, sizeof(utf16),
        aml_asi::kGuestMemoryRead) == aml_asi::GuestMemoryError::None);

    StringAllocationState state{};
    state.address = kStringBase;
    aml_asi::GuestApiDispatcher dispatcher;
    CHECK(dispatcher.AddHandlerByName("kernel32.dll", "ReadAnsi",
        aml_asi::GuestApiCallingConvention::Cdecl, 0U,
        &StringAllocationHandler, &state) ==
        aml_asi::GuestApiDispatcherError::None);
    CHECK(dispatcher.AddHandlerByName("kernel32.dll", "ReadUtf16",
        aml_asi::GuestApiCallingConvention::Cdecl, 0U,
        &StringAllocationHandler, &state) ==
        aml_asi::GuestApiDispatcherError::None);

    aml_asi::X86CpuState cpu{};
    cpu.esp = kStackBase;
    cpu.eip = kThunkBase + 2U;
    SetAllocationFailureCountdown(0);
    auto result = dispatcher.DispatchSoftwareInterrupt(
        aml_asi::kGuestApiTrapVector, cpu.eip, &cpu, &memory, &thunks);
    SetAllocationFailureCountdown(-1);
    CHECK(result.status == aml_asi::GuestApiDispatchStatus::Dispatched);
    CHECK(state.error == aml_asi::GuestApiStringReadError::OutOfMemory);
    CHECK(state.ansi.empty());

    state.address = kUtf16Base;
    state.use_utf16 = true;
    cpu.eip = kThunkBase + aml_asi::kGuestApiThunkSize + 2U;
    SetAllocationFailureCountdown(0);
    result = dispatcher.DispatchSoftwareInterrupt(
        aml_asi::kGuestApiTrapVector, cpu.eip, &cpu, &memory, &thunks);
    SetAllocationFailureCountdown(-1);
    CHECK(result.status == aml_asi::GuestApiDispatchStatus::Dispatched);
    CHECK(state.error == aml_asi::GuestApiStringReadError::OutOfMemory);
    CHECK(state.utf16.empty());
    CHECK(std::string(aml_asi::GuestApiStringReadErrorName(
        aml_asi::GuestApiStringReadError::OutOfMemory)) ==
        "out of memory while reading guest string");

    CHECK(memory.UnmapRegion(kUtf16Base) == aml_asi::GuestMemoryError::None);
    CHECK(memory.UnmapRegion(kStringBase) == aml_asi::GuestMemoryError::None);
    CHECK(memory.UnmapRegion(kStackBase) == aml_asi::GuestMemoryError::None);
    CHECK(memory.UnmapRegion(kCodeBase) == aml_asi::GuestMemoryError::None);
    CHECK(thunks.Unmap(&memory) == aml_asi::GuestApiThunkError::None);
    return true;
}

bool TestDispatcherValidatesHandlerMetadataAndCapacity() {
    aml_asi::GuestApiDispatcher dispatcher;
    CHECK(dispatcher.AddHandlerByName(nullptr, "Api",
        aml_asi::GuestApiCallingConvention::Cdecl, 0U, &ConstantHandler) ==
        aml_asi::GuestApiDispatcherError::InvalidLibraryName);
    CHECK(dispatcher.AddHandlerByName("kernel32.dll", "",
        aml_asi::GuestApiCallingConvention::Cdecl, 0U, &ConstantHandler) ==
        aml_asi::GuestApiDispatcherError::InvalidFunctionName);
    CHECK(dispatcher.AddHandlerByName("kernel32.dll", "Api",
        aml_asi::GuestApiCallingConvention::Cdecl, 0U, nullptr) ==
        aml_asi::GuestApiDispatcherError::InvalidHandler);
    CHECK(dispatcher.AddHandlerByName("kernel32.dll", "Api",
        static_cast<aml_asi::GuestApiCallingConvention>(99U), 0U, &ConstantHandler) ==
        aml_asi::GuestApiDispatcherError::InvalidCallingConvention);
    CHECK(dispatcher.AddHandlerByName("kernel32.dll", "Api",
        aml_asi::GuestApiCallingConvention::Cdecl, 2U, &ConstantHandler) ==
        aml_asi::GuestApiDispatcherError::InvalidArgumentByteCount);

    CHECK(dispatcher.AddHandlerByName("kernel32.dll", "Api",
        aml_asi::GuestApiCallingConvention::Cdecl, 4U, &ConstantHandler) ==
        aml_asi::GuestApiDispatcherError::None);
    CHECK(dispatcher.AddHandlerByName("KERNEL32.DLL", "Api",
        aml_asi::GuestApiCallingConvention::Cdecl, 4U, &ConstantHandler) ==
        aml_asi::GuestApiDispatcherError::None);
    CHECK(dispatcher.AddHandlerByName("kernel32.dll", "Api",
        aml_asi::GuestApiCallingConvention::Stdcall, 4U, &ConstantHandler) ==
        aml_asi::GuestApiDispatcherError::DuplicateSymbol);

    for (std::size_t index = 1U; index < aml_asi::kMaximumGuestApiEntries; ++index) {
        const std::string name = "Api" + std::to_string(index);
        CHECK(dispatcher.AddHandlerByName("user32.dll", name.c_str(),
            aml_asi::GuestApiCallingConvention::Cdecl, 0U, &ConstantHandler) ==
            aml_asi::GuestApiDispatcherError::None);
    }
    CHECK(dispatcher.GetHandlerCount() == aml_asi::kMaximumGuestApiEntries);
    CHECK(dispatcher.AddHandlerByName("user32.dll", "Overflow",
        aml_asi::GuestApiCallingConvention::Cdecl, 0U, &ConstantHandler) ==
        aml_asi::GuestApiDispatcherError::CapacityExceeded);
    dispatcher.Clear();
    CHECK(dispatcher.GetHandlerCount() == 0U);
    return true;
}

struct StringReaderState {
    std::uint32_t ansi_address = 0U;
    std::uint32_t utf16_address = 0U;
    std::uint32_t unterminated_address = 0U;
    std::uint32_t unmapped_boundary_address = 0U;
    std::uint32_t high_address = 0U;
    std::uint32_t permission_denied_address = 0U;
    std::string ansi;
    std::u16string utf16;
    std::string unterminated;
    std::string boundary;
    std::string overflow;
    std::u16string wide_overflow;
    std::string invalid_limit;
    std::string permission_denied;
    aml_asi::GuestApiStringReadError permission_denied_error =
        aml_asi::GuestApiStringReadError::InvalidArgument;
    aml_asi::GuestApiStringReadError ansi_error =
        aml_asi::GuestApiStringReadError::InvalidArgument;
    aml_asi::GuestApiStringReadError utf16_error =
        aml_asi::GuestApiStringReadError::InvalidArgument;
    aml_asi::GuestApiStringReadError unterminated_error =
        aml_asi::GuestApiStringReadError::InvalidArgument;
    aml_asi::GuestApiStringReadError boundary_error =
        aml_asi::GuestApiStringReadError::InvalidArgument;
    aml_asi::GuestApiStringReadError overflow_error =
        aml_asi::GuestApiStringReadError::InvalidArgument;
    aml_asi::GuestApiStringReadError wide_overflow_error =
        aml_asi::GuestApiStringReadError::InvalidArgument;
    aml_asi::GuestApiStringReadError invalid_limit_error =
        aml_asi::GuestApiStringReadError::None;
};

bool StringReaderHandler(const aml_asi::GuestApiCallContext& context,
                         std::uint32_t* out_return_value,
                         void* user_data) {
    if (out_return_value == nullptr || user_data == nullptr) {
        return false;
    }
    auto* state = static_cast<StringReaderState*>(user_data);
    state->ansi_error = context.ReadGuestAnsiString(
        state->ansi_address, &state->ansi, 3U);
    state->utf16_error = context.ReadGuestUtf16String(
        state->utf16_address, &state->utf16, 4U);
    state->unterminated = "stale";
    state->unterminated_error = context.ReadGuestAnsiString(
        state->unterminated_address, &state->unterminated, 3U);
    state->boundary = "stale";
    state->boundary_error = context.ReadGuestAnsiString(
        state->unmapped_boundary_address, &state->boundary, 4U);
    state->overflow = "stale";
    state->overflow_error = context.ReadGuestAnsiString(
        state->high_address, &state->overflow, 4U);
    state->wide_overflow = u"stale";
    state->wide_overflow_error = context.ReadGuestUtf16String(
        state->high_address, &state->wide_overflow, 4U);
    state->invalid_limit = "stale";
    state->invalid_limit_error = context.ReadGuestAnsiString(
        state->ansi_address, &state->invalid_limit,
        aml_asi::kMaximumGuestApiStringCodeUnits + 1U);
    state->permission_denied = "stale";
    state->permission_denied_error = context.ReadGuestAnsiString(
        state->permission_denied_address, &state->permission_denied, 4U);

    *out_return_value = state->ansi_error == aml_asi::GuestApiStringReadError::None &&
                        state->utf16_error == aml_asi::GuestApiStringReadError::None
                            ? 1U : 0U;
    return true;
}

bool TestCallContextReadsBoundedAnsiAndUtf16GuestStrings() {
    aml_asi::GuestApiThunkTable thunks;
    CHECK(thunks.AddByName("kernel32.dll", "ReadStrings",
        aml_asi::GuestApiCallingConvention::Cdecl) ==
        aml_asi::GuestApiThunkError::None);

    aml_asi::X86GuestMemory memory;
    constexpr std::uint32_t kThunkBase = 0x78000000U;
    constexpr std::uint32_t kCodeBase = 0x00450000U;
    constexpr std::uint32_t kStackBase = 0x78010000U;
    constexpr std::uint32_t kAnsiBase = 0x78100000U;
    constexpr std::uint32_t kUtf16Base = 0x78200000U;
    constexpr std::uint32_t kUnterminatedBase = 0x78300000U;
    constexpr std::uint32_t kBoundaryBase = 0x78400000U;
    constexpr std::uint32_t kHighBase = 0xfffffffeU;
    constexpr std::uint32_t kPermissionDeniedBase = 0x78500000U;
    const std::uint8_t ansi[] = {'o', 'k', 0U};
    const std::uint8_t utf16[] = {'A', 0U, 'B', 0U, 0U, 0U};
    const std::uint8_t unterminated[] = {'x', 'y', 'z'};
    const std::uint8_t boundary[] = {'x', 'y'};
    const std::uint8_t high_bytes[] = {'x', 'y'};
    const std::uint8_t write_only[] = {'n', 0U};

    CHECK(thunks.Build(&memory, kThunkBase) == aml_asi::GuestApiThunkError::None);
    CHECK(MapReturnCode(&memory, kCodeBase));
    CHECK(MapCallStack(&memory, kStackBase, kCodeBase));
    CHECK(memory.MapRegion(kAnsiBase, ansi, sizeof(ansi),
        aml_asi::kGuestMemoryRead) == aml_asi::GuestMemoryError::None);
    CHECK(memory.MapRegion(kUtf16Base, utf16, sizeof(utf16),
        aml_asi::kGuestMemoryRead) == aml_asi::GuestMemoryError::None);
    CHECK(memory.MapRegion(kUnterminatedBase, unterminated, sizeof(unterminated),
        aml_asi::kGuestMemoryRead) == aml_asi::GuestMemoryError::None);
    CHECK(memory.MapRegion(kBoundaryBase, boundary, sizeof(boundary),
        aml_asi::kGuestMemoryRead) == aml_asi::GuestMemoryError::None);
    CHECK(memory.MapRegion(kHighBase, high_bytes, sizeof(high_bytes),
        aml_asi::kGuestMemoryRead) == aml_asi::GuestMemoryError::None);
    CHECK(memory.MapRegion(kPermissionDeniedBase, write_only, sizeof(write_only),
        aml_asi::kGuestMemoryWrite) == aml_asi::GuestMemoryError::None);

    StringReaderState state{};
    state.ansi_address = kAnsiBase;
    state.utf16_address = kUtf16Base;
    state.unterminated_address = kUnterminatedBase;
    state.unmapped_boundary_address = kBoundaryBase;
    state.high_address = kHighBase;
    state.permission_denied_address = kPermissionDeniedBase;

    aml_asi::GuestApiDispatcher dispatcher;
    CHECK(dispatcher.AddHandlerByName("kernel32.dll", "ReadStrings",
        aml_asi::GuestApiCallingConvention::Cdecl, 0U,
        &StringReaderHandler, &state) == aml_asi::GuestApiDispatcherError::None);

    aml_asi::X86CpuState cpu{};
    cpu.esp = kStackBase;
    cpu.eip = kThunkBase + 2U;
    const auto result = dispatcher.DispatchSoftwareInterrupt(
        aml_asi::kGuestApiTrapVector, cpu.eip, &cpu, &memory, &thunks);
    CHECK(result.status == aml_asi::GuestApiDispatchStatus::Dispatched);
    CHECK(result.return_value == 1U && cpu.eax == 1U);

    CHECK(state.ansi_error == aml_asi::GuestApiStringReadError::None);
    CHECK(state.ansi == "ok");
    CHECK(state.utf16_error == aml_asi::GuestApiStringReadError::None);
    CHECK(state.utf16 == u"AB");
    CHECK(state.unterminated_error == aml_asi::GuestApiStringReadError::Unterminated);
    CHECK(state.unterminated.empty());
    CHECK(state.boundary_error == aml_asi::GuestApiStringReadError::Unmapped);
    CHECK(state.boundary.empty());
    CHECK(state.overflow_error == aml_asi::GuestApiStringReadError::AddressOverflow);
    CHECK(state.overflow.empty());
    CHECK(state.wide_overflow_error == aml_asi::GuestApiStringReadError::AddressOverflow);
    CHECK(state.wide_overflow.empty());
    CHECK(state.invalid_limit_error == aml_asi::GuestApiStringReadError::InvalidArgument);
    CHECK(state.invalid_limit.empty());
    CHECK(state.permission_denied_error ==
          aml_asi::GuestApiStringReadError::PermissionDenied);
    CHECK(state.permission_denied.empty());

    CHECK(std::string(aml_asi::GuestApiStringReadErrorName(
        aml_asi::GuestApiStringReadError::Unterminated)) ==
        "guest string has no NUL terminator within the limit");

    CHECK(memory.UnmapRegion(kPermissionDeniedBase) == aml_asi::GuestMemoryError::None);
    CHECK(memory.UnmapRegion(kHighBase) == aml_asi::GuestMemoryError::None);
    CHECK(memory.UnmapRegion(kBoundaryBase) == aml_asi::GuestMemoryError::None);
    CHECK(memory.UnmapRegion(kUnterminatedBase) == aml_asi::GuestMemoryError::None);
    CHECK(memory.UnmapRegion(kUtf16Base) == aml_asi::GuestMemoryError::None);
    CHECK(memory.UnmapRegion(kAnsiBase) == aml_asi::GuestMemoryError::None);
    CHECK(memory.UnmapRegion(kStackBase) == aml_asi::GuestMemoryError::None);
    CHECK(memory.UnmapRegion(kCodeBase) == aml_asi::GuestMemoryError::None);
    CHECK(thunks.Unmap(&memory) == aml_asi::GuestApiThunkError::None);
    return true;
}

bool TestRuntimeCallbackBridgesGuestApiDispatcher() {
    aml_asi::GuestApiThunkTable thunks;
    CHECK(thunks.AddByName("KERNEL32.dll", "AddValues",
        aml_asi::GuestApiCallingConvention::Stdcall, 8U) ==
        aml_asi::GuestApiThunkError::None);

    aml_asi::X86GuestMemory memory;
    constexpr std::uint32_t kThunkBase = 0x77000000U;
    constexpr std::uint32_t kCodeBase = 0x00440000U;
    constexpr std::uint32_t kStackBase = 0x77010000U;
    CHECK(thunks.Build(&memory, kThunkBase) == aml_asi::GuestApiThunkError::None);
    CHECK(MapReturnCode(&memory, kCodeBase));
    CHECK(MapCallStack(&memory, kStackBase, kCodeBase, 17U, 25U));

    SumState state{17U, 25U, 0U};
    aml_asi::GuestApiDispatcher dispatcher;
    CHECK(dispatcher.AddHandlerByName("kernel32.dll", "AddValues",
        aml_asi::GuestApiCallingConvention::Stdcall, 8U,
        &SumHandler, &state) == aml_asi::GuestApiDispatcherError::None);

    aml_asi::GuestApiTrapHandlerContext context{};
    context.dispatcher = &dispatcher;
    context.thunk_table = &thunks;

    aml_asi::X86CpuState cpu{};
    cpu.esp = kStackBase;
    cpu.eip = kThunkBase + 2U;
    CHECK(aml_asi::DispatchGuestApiSoftwareInterrupt(
        aml_asi::kGuestApiTrapVector, kThunkBase, cpu.eip,
        &cpu, &memory, &context));
    CHECK(context.last_result.status == aml_asi::GuestApiDispatchStatus::Dispatched);
    CHECK(context.last_result.return_value == 42U);
    CHECK(cpu.eax == 42U && cpu.eip == kThunkBase + 2U && cpu.esp == kStackBase);
    CHECK(state.calls == 1U);

    CHECK(!aml_asi::DispatchGuestApiSoftwareInterrupt(
        0x80U, kThunkBase, cpu.eip, &cpu, &memory, &context));
    CHECK(context.last_result.status == aml_asi::GuestApiDispatchStatus::NotApiTrap);

    CHECK(!aml_asi::DispatchGuestApiSoftwareInterrupt(
        aml_asi::kGuestApiTrapVector, kThunkBase + 1U, cpu.eip,
        &cpu, &memory, &context));
    CHECK(context.last_result.status == aml_asi::GuestApiDispatchStatus::CpuEipMismatch);

    CHECK(memory.UnmapRegion(kStackBase) == aml_asi::GuestMemoryError::None);
    CHECK(memory.UnmapRegion(kCodeBase) == aml_asi::GuestMemoryError::None);
    CHECK(thunks.Unmap(&memory) == aml_asi::GuestApiThunkError::None);
    return true;
}

bool TestCallContextBoundsGuestMemoryTransfers() {
    aml_asi::GuestApiThunkTable thunks;
    CHECK(thunks.AddByName("kernel32.dll", "BufferAccess",
        aml_asi::GuestApiCallingConvention::Cdecl) ==
        aml_asi::GuestApiThunkError::None);

    aml_asi::X86GuestMemory memory;
    constexpr std::uint32_t kThunkBase = 0x76000000U;
    constexpr std::uint32_t kCodeBase = 0x00430000U;
    constexpr std::uint32_t kStackBase = 0x76010000U;
    constexpr std::uint32_t kWritableBase = 0x76100000U;
    constexpr std::uint32_t kReadOnlyBase = 0x76200000U;
    const std::uint8_t writable[] = {1U, 2U, 3U, 4U};
    const std::uint8_t read_only[] = {9U, 8U, 7U, 6U};
    CHECK(thunks.Build(&memory, kThunkBase) == aml_asi::GuestApiThunkError::None);
    CHECK(MapReturnCode(&memory, kCodeBase));
    CHECK(MapCallStack(&memory, kStackBase, kCodeBase));
    CHECK(memory.MapRegion(kWritableBase, writable, sizeof(writable),
        aml_asi::kGuestMemoryRead | aml_asi::kGuestMemoryWrite) ==
        aml_asi::GuestMemoryError::None);
    CHECK(memory.MapRegion(kReadOnlyBase, read_only, sizeof(read_only),
        aml_asi::kGuestMemoryRead) == aml_asi::GuestMemoryError::None);

    MemoryHandlerState state{kWritableBase, kReadOnlyBase};
    aml_asi::GuestApiDispatcher dispatcher;
    CHECK(dispatcher.AddHandlerByName("kernel32.dll", "BufferAccess",
        aml_asi::GuestApiCallingConvention::Cdecl, 0U,
        &MemoryHandler, &state) == aml_asi::GuestApiDispatcherError::None);

    aml_asi::X86CpuState cpu{};
    cpu.esp = kStackBase;
    cpu.eip = kThunkBase + 2U;
    const auto result = dispatcher.DispatchSoftwareInterrupt(
        aml_asi::kGuestApiTrapVector, cpu.eip, &cpu, &memory, &thunks);
    CHECK(result.status == aml_asi::GuestApiDispatchStatus::Dispatched);
    CHECK(cpu.eax == 11U);

    std::uint8_t actual[4]{};
    CHECK(memory.ReadBytes(kWritableBase, actual, sizeof(actual)) ==
        aml_asi::GuestMemoryError::None);
    CHECK(actual[0] == 2U && actual[1] == 2U &&
          actual[2] == 3U && actual[3] == 4U);

    CHECK(memory.UnmapRegion(kReadOnlyBase) == aml_asi::GuestMemoryError::None);
    CHECK(memory.UnmapRegion(kWritableBase) == aml_asi::GuestMemoryError::None);
    CHECK(memory.UnmapRegion(kStackBase) == aml_asi::GuestMemoryError::None);
    CHECK(memory.UnmapRegion(kCodeBase) == aml_asi::GuestMemoryError::None);
    CHECK(thunks.Unmap(&memory) == aml_asi::GuestApiThunkError::None);
    return true;
}

}  // namespace

int main() {
    const bool passed =
        TestDispatcherInvokesHandlerAndPreservesGuestCallFrame() &&
        TestDispatcherRejectsNonThunkInterruptsAndEipMismatch() &&
        TestDispatcherValidatesGuestStackAndReturnAddress() &&
        TestDispatcherReportsMissingFailedAndThrowingHandlers() &&
        TestDispatcherRegistrationReportsAllocationFailures() &&
        TestGuestStringReadersReportAllocationFailures() &&
        TestDispatcherValidatesHandlerMetadataAndCapacity() &&
        TestCallContextBoundsGuestMemoryTransfers() &&
        TestRuntimeCallbackBridgesGuestApiDispatcher() &&
        TestCallContextReadsBoundedAnsiAndUtf16GuestStrings();

    if (!passed) {
        return 1;
    }
    std::cout << "All guest API dispatcher tests passed (10 cases).\n";
    return 0;
}
