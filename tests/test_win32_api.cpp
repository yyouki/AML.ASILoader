#include "aml_asi/win32_api.h"

#include <cstdint>
#include <iostream>
#include <array>
#include <cstring>
#include <string>

namespace {

#define CHECK(condition) do { \
    if (!(condition)) { \
        std::cerr << "CHECK failed at " << __FILE__ << ':' << __LINE__ \
                  << ": " #condition "\n"; \
        return false; \
    } \
} while (false)

void StoreU32(std::uint32_t value, std::uint8_t* output) {
    for (std::size_t index = 0U; index < sizeof(value); ++index) {
        output[index] = static_cast<std::uint8_t>(
            (value >> (index * 8U)) & 0xffU);
    }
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

bool TestKernel32BaseApisDispatchAndRespectGuestMemory() {
    aml_asi::GuestApiThunkTable thunk_table;
    aml_asi::GuestApiDispatcher dispatcher;
    aml_asi::Win32ThreadContext thread_context(0x12345678U, 0x55667788U);
    aml_asi::X86GuestMemory memory;
    aml_asi::Win32ProcessContext process_context(0x11223344U, true);
    aml_asi::Win32VirtualMemoryContext virtual_memory_context(
        &memory, &thread_context);

    const auto registration = aml_asi::RegisterWin32Kernel32BaseApis(
        &thunk_table, &dispatcher, &thread_context, &process_context,
        &virtual_memory_context);
    CHECK(registration.status ==
          aml_asi::Win32ApiRegistrationStatus::Success);
    CHECK(registration.registered_api_count == 12U);
    CHECK(thunk_table.GetThunkCount() == 12U);
    CHECK(dispatcher.GetHandlerCount() == 12U);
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
        "VirtualAlloc", "VirtualFree"
    };
    const std::uint16_t expected_argument_bytes[] = {
        0U, 4U, 4U, 4U, 0U, 0U, 0U, 0U, 0U, 0U, 16U, 12U
    };
    for (std::size_t index = 0U; index < 12U; ++index) {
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

    CHECK(aml_asi::RegisterWin32Kernel32BaseApis(
              nullptr, &dispatcher, &thread_context, &process_context,
              &virtual_memory_context).status ==
          aml_asi::Win32ApiRegistrationStatus::InvalidArgument);
    CHECK(aml_asi::RegisterWin32Kernel32BaseApis(
              &thunk_table, nullptr, &thread_context, &process_context,
              &virtual_memory_context).status ==
          aml_asi::Win32ApiRegistrationStatus::InvalidArgument);
    CHECK(aml_asi::RegisterWin32Kernel32BaseApis(
              &thunk_table, &dispatcher, nullptr, &process_context,
              &virtual_memory_context).status ==
          aml_asi::Win32ApiRegistrationStatus::InvalidArgument);
    CHECK(aml_asi::RegisterWin32Kernel32BaseApis(
              &thunk_table, &dispatcher, &thread_context, nullptr,
              &virtual_memory_context).status ==
          aml_asi::Win32ApiRegistrationStatus::InvalidArgument);

    CHECK(thunk_table.AddByName(
              "kernel32.dll", "Existing",
              aml_asi::GuestApiCallingConvention::Stdcall, 0U) ==
          aml_asi::GuestApiThunkError::None);
    const auto result = aml_asi::RegisterWin32Kernel32BaseApis(
        &thunk_table, &dispatcher, &thread_context, &process_context,
        &virtual_memory_context);
    CHECK(result.status ==
          aml_asi::Win32ApiRegistrationStatus::TablesNotEmpty);
    CHECK(thunk_table.GetThunkCount() == 1U);
    CHECK(dispatcher.GetHandlerCount() == 0U);

    CHECK(std::string(aml_asi::Win32ApiRegistrationStatusName(
              aml_asi::Win32ApiRegistrationStatus::Success)) == "success");
    return true;
}

}  // namespace

int main() {
    if (!TestKernel32BaseApisDispatchAndRespectGuestMemory() ||
        !TestRegistrationRejectsInvalidOrNonEmptyInputs() ||
        !TestVirtualAllocAndVirtualFreeUseOnlyBoundedGuestMemory()) {
        return 1;
    }

    std::cout << "All Win32 API tests passed (3 cases).\n";
    return 0;
}
