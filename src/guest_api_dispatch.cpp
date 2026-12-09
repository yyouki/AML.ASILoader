#include "aml_asi/guest_api_dispatch.h"

#include <algorithm>
#include <limits>
#include <new>
#include <stdexcept>
#include <utility>

namespace aml_asi {
namespace {

constexpr std::uint64_t kGuestAddressSpaceSize = 0x100000000ULL;

bool IsValidLibraryName(const char* library_name) noexcept {
    if (library_name == nullptr || library_name[0] == '\0') {
        return false;
    }
    for (const unsigned char* cursor =
             reinterpret_cast<const unsigned char*>(library_name);
         *cursor != '\0'; ++cursor) {
        if (*cursor == '/' || *cursor == '\\' || *cursor < 0x20U || *cursor == 0x7fU) {
            return false;
        }
    }
    return true;
}

char ToLowerAscii(unsigned char value) noexcept {
    if (value >= 'A' && value <= 'Z') {
        return static_cast<char>(value - 'A' + 'a');
    }
    return static_cast<char>(value);
}

std::string NormalizeLibraryName(const char* library_name) {
    std::string normalized;
    for (const unsigned char* cursor =
             reinterpret_cast<const unsigned char*>(library_name);
         *cursor != '\0'; ++cursor) {
        normalized.push_back(ToLowerAscii(*cursor));
    }
    return normalized;
}

bool MatchesNormalizedLibraryName(const std::string& normalized_name,
                                  const char* library_name) noexcept {
    if (library_name == nullptr) {
        return false;
    }
    std::size_t index = 0U;
    for (const unsigned char* cursor =
             reinterpret_cast<const unsigned char*>(library_name);
         *cursor != '\0'; ++cursor, ++index) {
        if (index >= normalized_name.size() ||
            normalized_name[index] != ToLowerAscii(*cursor)) {
            return false;
        }
    }
    return index == normalized_name.size();
}

bool IsValidConvention(GuestApiCallingConvention convention) noexcept {
    return convention == GuestApiCallingConvention::Cdecl ||
           convention == GuestApiCallingConvention::Stdcall;
}

bool IsValidArgumentBytes(std::uint16_t argument_bytes) noexcept {
    return (argument_bytes % sizeof(std::uint32_t)) == 0U;
}

GuestApiDispatchResult DispatchFailure(GuestApiDispatchStatus status,
                                       std::uint32_t thunk_address = 0U) noexcept {
    GuestApiDispatchResult result{};
    result.status = status;
    result.thunk_address = thunk_address;
    return result;
}

}  // namespace

GuestApiCallContext::GuestApiCallContext(const GuestApiThunkInfo* thunk_info,
                                         X86GuestMemory* memory,
                                         std::uint32_t argument_base,
                                         std::uint16_t argument_bytes) noexcept
    : thunk_info_(thunk_info),
      memory_(memory),
      argument_base_(argument_base),
      argument_bytes_(argument_bytes) {}

const GuestApiThunkInfo& GuestApiCallContext::GetThunkInfo() const noexcept {
    return *thunk_info_;
}

std::uint32_t GuestApiCallContext::GetArgumentBase() const noexcept {
    return argument_base_;
}

std::uint16_t GuestApiCallContext::GetArgumentByteCount() const noexcept {
    return argument_bytes_;
}

bool GuestApiCallContext::ReadArgumentU32(std::size_t index,
                                          std::uint32_t* out_value) const noexcept {
    if (out_value == nullptr) {
        return false;
    }
    *out_value = 0U;

    if (index > std::numeric_limits<std::size_t>::max() / sizeof(std::uint32_t)) {
        return false;
    }
    const std::size_t offset = index * sizeof(std::uint32_t);
    if (offset > argument_bytes_ ||
        sizeof(std::uint32_t) > static_cast<std::size_t>(argument_bytes_) - offset) {
        return false;
    }

    const std::uint64_t address =
        static_cast<std::uint64_t>(argument_base_) + offset;
    if (address > std::numeric_limits<std::uint32_t>::max()) {
        return false;
    }

    std::uint8_t bytes[sizeof(std::uint32_t)]{};
    if (memory_ == nullptr ||
        memory_->ReadBytes(static_cast<std::uint32_t>(address),
                           bytes, sizeof(bytes)) != GuestMemoryError::None) {
        return false;
    }

    *out_value = static_cast<std::uint32_t>(bytes[0]) |
                 (static_cast<std::uint32_t>(bytes[1]) << 8U) |
                 (static_cast<std::uint32_t>(bytes[2]) << 16U) |
                 (static_cast<std::uint32_t>(bytes[3]) << 24U);
    return true;
}

GuestMemoryError GuestApiCallContext::ReadGuestMemory(
    std::uint32_t address,
    std::uint8_t* destination,
    std::size_t size) const noexcept {
    if (memory_ == nullptr || destination == nullptr || size == 0U ||
        size > kMaximumGuestApiMemoryTransfer) {
        return GuestMemoryError::InvalidArgument;
    }
    return memory_->ReadBytes(address, destination, size);
}

GuestMemoryError GuestApiCallContext::WriteGuestMemory(
    std::uint32_t address,
    const std::uint8_t* source,
    std::size_t size) const noexcept {
    if (memory_ == nullptr || source == nullptr || size == 0U ||
        size > kMaximumGuestApiMemoryTransfer) {
        return GuestMemoryError::InvalidArgument;
    }
    return memory_->WriteBytes(address, source, size);
}

namespace {

GuestApiStringReadError ConvertGuestStringReadError(
    GuestMemoryError error) noexcept {
    switch (error) {
        case GuestMemoryError::None:
            return GuestApiStringReadError::None;
        case GuestMemoryError::InvalidArgument:
            return GuestApiStringReadError::InvalidArgument;
        case GuestMemoryError::AddressOverflow:
            return GuestApiStringReadError::AddressOverflow;
        case GuestMemoryError::Unmapped:
            return GuestApiStringReadError::Unmapped;
        case GuestMemoryError::PermissionDenied:
            return GuestApiStringReadError::PermissionDenied;
        case GuestMemoryError::OutOfMemory:
            return GuestApiStringReadError::InvalidArgument;
        case GuestMemoryError::InvalidImage:
        case GuestMemoryError::Overlap:
            return GuestApiStringReadError::InvalidArgument;
    }
    return GuestApiStringReadError::InvalidArgument;
}

}  // namespace

GuestApiStringReadError GuestApiCallContext::ReadGuestAnsiString(
    std::uint32_t address,
    std::string* out_string,
    std::size_t maximum_code_units) const {
    if (out_string == nullptr) {
        return GuestApiStringReadError::InvalidArgument;
    }
    out_string->clear();
    if (memory_ == nullptr || address == 0U || maximum_code_units == 0U ||
        maximum_code_units > kMaximumGuestApiStringCodeUnits) {
        return GuestApiStringReadError::InvalidArgument;
    }

    try {
        out_string->reserve(
            std::min<std::size_t>(maximum_code_units - 1U, 128U));
        for (std::size_t index = 0U; index < maximum_code_units; ++index) {
            const std::uint64_t current_address =
                static_cast<std::uint64_t>(address) + index;
            if (current_address > std::numeric_limits<std::uint32_t>::max()) {
                out_string->clear();
                return GuestApiStringReadError::AddressOverflow;
            }

            std::uint8_t code_unit = 0U;
            const GuestMemoryError read_error = memory_->ReadBytes(
                static_cast<std::uint32_t>(current_address), &code_unit, 1U);
            if (read_error != GuestMemoryError::None) {
                out_string->clear();
                return ConvertGuestStringReadError(read_error);
            }
            if (code_unit == 0U) {
                return GuestApiStringReadError::None;
            }
            out_string->push_back(static_cast<char>(code_unit));
        }
    } catch (const std::bad_alloc&) {
        out_string->clear();
        return GuestApiStringReadError::OutOfMemory;
    } catch (const std::length_error&) {
        out_string->clear();
        return GuestApiStringReadError::OutOfMemory;
    }

    out_string->clear();
    return GuestApiStringReadError::Unterminated;
}

GuestApiStringReadError GuestApiCallContext::ReadGuestUtf16String(
    std::uint32_t address,
    std::u16string* out_string,
    std::size_t maximum_code_units) const {
    if (out_string == nullptr) {
        return GuestApiStringReadError::InvalidArgument;
    }
    out_string->clear();
    if (memory_ == nullptr || address == 0U || maximum_code_units == 0U ||
        maximum_code_units > kMaximumGuestApiStringCodeUnits) {
        return GuestApiStringReadError::InvalidArgument;
    }

    try {
        out_string->reserve(
            std::min<std::size_t>(maximum_code_units - 1U, 128U));
        for (std::size_t index = 0U; index < maximum_code_units; ++index) {
            const std::uint64_t current_address =
                static_cast<std::uint64_t>(address) +
                index * sizeof(std::uint16_t);
            if (current_address >
                static_cast<std::uint64_t>(
                    std::numeric_limits<std::uint32_t>::max()) - 1U) {
                out_string->clear();
                return GuestApiStringReadError::AddressOverflow;
            }

            std::uint8_t bytes[sizeof(std::uint16_t)]{};
            const GuestMemoryError read_error = memory_->ReadBytes(
                static_cast<std::uint32_t>(current_address),
                bytes, sizeof(bytes));
            if (read_error != GuestMemoryError::None) {
                out_string->clear();
                return ConvertGuestStringReadError(read_error);
            }
            const char16_t code_unit = static_cast<char16_t>(
                static_cast<std::uint16_t>(bytes[0]) |
                (static_cast<std::uint16_t>(bytes[1]) << 8U));
            if (code_unit == u'\0') {
                return GuestApiStringReadError::None;
            }
            out_string->push_back(code_unit);
        }
    } catch (const std::bad_alloc&) {
        out_string->clear();
        return GuestApiStringReadError::OutOfMemory;
    } catch (const std::length_error&) {
        out_string->clear();
        return GuestApiStringReadError::OutOfMemory;
    }

    out_string->clear();
    return GuestApiStringReadError::Unterminated;
}

GuestApiDispatcherError GuestApiDispatcher::AddHandlerByName(
    const char* library_name,
    const char* function_name,
    GuestApiCallingConvention calling_convention,
    std::uint16_t argument_bytes,
    GuestApiHandler handler,
    void* user_data) {
    if (!IsValidLibraryName(library_name)) {
        return GuestApiDispatcherError::InvalidLibraryName;
    }
    if (function_name == nullptr || function_name[0] == '\0') {
        return GuestApiDispatcherError::InvalidFunctionName;
    }
    if (handler == nullptr) {
        return GuestApiDispatcherError::InvalidHandler;
    }
    if (!IsValidConvention(calling_convention)) {
        return GuestApiDispatcherError::InvalidCallingConvention;
    }
    if (!IsValidArgumentBytes(argument_bytes)) {
        return GuestApiDispatcherError::InvalidArgumentByteCount;
    }

    try {
        const std::string normalized_library_name =
            NormalizeLibraryName(library_name);
        for (const Entry& entry : entries_) {
            if (!entry.by_ordinal &&
                entry.normalized_library_name == normalized_library_name &&
                entry.function_name == function_name) {
                return entry.handler == handler && entry.user_data == user_data &&
                               entry.calling_convention == calling_convention &&
                               entry.argument_bytes == argument_bytes
                           ? GuestApiDispatcherError::None
                           : GuestApiDispatcherError::DuplicateSymbol;
            }
        }

        if (entries_.size() >= kMaximumGuestApiEntries) {
            return GuestApiDispatcherError::CapacityExceeded;
        }

        Entry entry{};
        entry.normalized_library_name = normalized_library_name;
        entry.function_name = function_name;
        entry.argument_bytes = argument_bytes;
        entry.calling_convention = calling_convention;
        entry.handler = handler;
        entry.user_data = user_data;
        entries_.push_back(std::move(entry));
        return GuestApiDispatcherError::None;
    } catch (const std::bad_alloc&) {
        return GuestApiDispatcherError::OutOfMemory;
    } catch (const std::length_error&) {
        return GuestApiDispatcherError::OutOfMemory;
    }
}

GuestApiDispatcherError GuestApiDispatcher::AddHandlerByOrdinal(
    const char* library_name,
    std::uint16_t ordinal,
    GuestApiCallingConvention calling_convention,
    std::uint16_t argument_bytes,
    GuestApiHandler handler,
    void* user_data) {
    if (!IsValidLibraryName(library_name)) {
        return GuestApiDispatcherError::InvalidLibraryName;
    }
    if (handler == nullptr) {
        return GuestApiDispatcherError::InvalidHandler;
    }
    if (!IsValidConvention(calling_convention)) {
        return GuestApiDispatcherError::InvalidCallingConvention;
    }
    if (!IsValidArgumentBytes(argument_bytes)) {
        return GuestApiDispatcherError::InvalidArgumentByteCount;
    }

    try {
        const std::string normalized_library_name =
            NormalizeLibraryName(library_name);
        for (const Entry& entry : entries_) {
            if (entry.by_ordinal &&
                entry.normalized_library_name == normalized_library_name &&
                entry.ordinal == ordinal) {
                return entry.handler == handler && entry.user_data == user_data &&
                               entry.calling_convention == calling_convention &&
                               entry.argument_bytes == argument_bytes
                           ? GuestApiDispatcherError::None
                           : GuestApiDispatcherError::DuplicateSymbol;
            }
        }

        if (entries_.size() >= kMaximumGuestApiEntries) {
            return GuestApiDispatcherError::CapacityExceeded;
        }

        Entry entry{};
        entry.normalized_library_name = normalized_library_name;
        entry.ordinal = ordinal;
        entry.argument_bytes = argument_bytes;
        entry.calling_convention = calling_convention;
        entry.handler = handler;
        entry.user_data = user_data;
        entry.by_ordinal = true;
        entries_.push_back(std::move(entry));
        return GuestApiDispatcherError::None;
    } catch (const std::bad_alloc&) {
        return GuestApiDispatcherError::OutOfMemory;
    } catch (const std::length_error&) {
        return GuestApiDispatcherError::OutOfMemory;
    }
}

GuestApiDispatchResult GuestApiDispatcher::DispatchSoftwareInterrupt(
    std::uint8_t interrupt_vector,
    std::uint32_t eip_after_trap,
    X86CpuState* cpu,
    X86GuestMemory* memory,
    const GuestApiThunkTable* thunk_table) const noexcept {
    if (interrupt_vector != kGuestApiTrapVector) {
        return DispatchFailure(GuestApiDispatchStatus::NotApiTrap);
    }
    if (cpu == nullptr || memory == nullptr || thunk_table == nullptr ||
        !thunk_table->IsBuilt()) {
        return DispatchFailure(GuestApiDispatchStatus::InvalidArgument);
    }
    if (cpu->eip != eip_after_trap) {
        return DispatchFailure(GuestApiDispatchStatus::CpuEipMismatch);
    }
    if (eip_after_trap < 2U) {
        return DispatchFailure(GuestApiDispatchStatus::UnknownThunk);
    }

    const std::uint32_t thunk_address = eip_after_trap - 2U;
    GuestApiThunkInfo thunk_info{};
    if (!thunk_table->ResolveTrap(eip_after_trap, &thunk_info) ||
        thunk_info.guest_address != thunk_address ||
        thunk_info.library_name == nullptr ||
        (!thunk_info.by_ordinal && thunk_info.function_name == nullptr)) {
        return DispatchFailure(GuestApiDispatchStatus::UnknownThunk);
    }

    if (!memory->IsMapped(thunk_address, 2U, kGuestMemoryExecute)) {
        return DispatchFailure(GuestApiDispatchStatus::InvalidThunkInstruction,
                               thunk_address);
    }
    std::uint8_t instruction[2]{};
    if (memory->ReadBytes(thunk_address, instruction, sizeof(instruction)) !=
            GuestMemoryError::None ||
        instruction[0] != 0xcdU || instruction[1] != kGuestApiTrapVector) {
        return DispatchFailure(GuestApiDispatchStatus::InvalidThunkInstruction,
                               thunk_address);
    }

    const std::uint64_t required_stack_size =
        sizeof(std::uint32_t) + thunk_info.argument_bytes;
    const std::uint64_t stack_end =
        static_cast<std::uint64_t>(cpu->esp) + required_stack_size;
    if (cpu->esp == 0U || stack_end > kGuestAddressSpaceSize) {
        return DispatchFailure(GuestApiDispatchStatus::InvalidStack,
                               thunk_address);
    }
    if (!memory->IsMapped(cpu->esp,
                          static_cast<std::size_t>(required_stack_size),
                          kGuestMemoryRead)) {
        return DispatchFailure(GuestApiDispatchStatus::StackUnreadable,
                               thunk_address);
    }

    std::uint8_t return_address_bytes[sizeof(std::uint32_t)]{};
    if (memory->ReadBytes(cpu->esp, return_address_bytes,
                          sizeof(return_address_bytes)) != GuestMemoryError::None) {
        return DispatchFailure(GuestApiDispatchStatus::StackUnreadable,
                               thunk_address);
    }
    const std::uint32_t return_address =
        static_cast<std::uint32_t>(return_address_bytes[0]) |
        (static_cast<std::uint32_t>(return_address_bytes[1]) << 8U) |
        (static_cast<std::uint32_t>(return_address_bytes[2]) << 16U) |
        (static_cast<std::uint32_t>(return_address_bytes[3]) << 24U);
    if (return_address == 0U ||
        !memory->IsMapped(return_address, 1U, kGuestMemoryExecute)) {
        return DispatchFailure(GuestApiDispatchStatus::ReturnAddressNotExecutable,
                               thunk_address);
    }

    const Entry* matched_entry = nullptr;
    for (const Entry& entry : entries_) {
        if (!MatchesNormalizedLibraryName(entry.normalized_library_name,
                                          thunk_info.library_name) ||
            entry.by_ordinal != thunk_info.by_ordinal ||
            entry.calling_convention != thunk_info.calling_convention ||
            entry.argument_bytes != thunk_info.argument_bytes) {
            continue;
        }

        const bool symbol_matches = entry.by_ordinal
            ? entry.ordinal == thunk_info.ordinal
            : thunk_info.function_name != nullptr &&
                  entry.function_name == thunk_info.function_name;
        if (symbol_matches) {
            matched_entry = &entry;
            break;
        }
    }
    if (matched_entry == nullptr) {
        return DispatchFailure(GuestApiDispatchStatus::HandlerNotFound,
                               thunk_address);
    }

    const std::uint64_t argument_base =
        static_cast<std::uint64_t>(cpu->esp) + sizeof(std::uint32_t);
    if (argument_base > std::numeric_limits<std::uint32_t>::max()) {
        return DispatchFailure(GuestApiDispatchStatus::InvalidStack,
                               thunk_address);
    }

    const GuestApiCallContext context(
        &thunk_info, memory, static_cast<std::uint32_t>(argument_base),
        thunk_info.argument_bytes);
    std::uint32_t return_value = 0U;
    bool handler_succeeded = false;
    try {
        handler_succeeded =
            matched_entry->handler(context, &return_value, matched_entry->user_data);
    } catch (...) {
        return DispatchFailure(GuestApiDispatchStatus::HandlerException,
                               thunk_address);
    }

    if (!handler_succeeded) {
        return DispatchFailure(GuestApiDispatchStatus::HandlerFailed,
                               thunk_address);
    }

    // Leave ESP and EIP untouched; the thunk's RET/RET imm16 applies the ABI cleanup.
    cpu->eax = return_value;
    GuestApiDispatchResult result{};
    result.status = GuestApiDispatchStatus::Dispatched;
    result.thunk_address = thunk_address;
    result.return_value = return_value;
    return result;
}

std::size_t GuestApiDispatcher::GetHandlerCount() const noexcept {
    return entries_.size();
}

void GuestApiDispatcher::Clear() noexcept {
    entries_.clear();
}

bool DispatchGuestApiSoftwareInterrupt(
    std::uint8_t interrupt_vector,
    std::uint32_t instruction_address,
    std::uint32_t eip_after_instruction,
    X86CpuState* cpu,
    X86GuestMemory* memory,
    void* user_data) noexcept {
    auto* context = static_cast<GuestApiTrapHandlerContext*>(user_data);
    if (context == nullptr) {
        return false;
    }

    if (instruction_address > std::numeric_limits<std::uint32_t>::max() - 2U ||
        eip_after_instruction != instruction_address + 2U) {
        context->last_result = DispatchFailure(
            GuestApiDispatchStatus::CpuEipMismatch, instruction_address);
        return false;
    }
    if (context->dispatcher == nullptr || context->thunk_table == nullptr) {
        context->last_result = DispatchFailure(
            GuestApiDispatchStatus::InvalidArgument, instruction_address);
        return false;
    }

    context->last_result = context->dispatcher->DispatchSoftwareInterrupt(
        interrupt_vector, eip_after_instruction, cpu, memory,
        context->thunk_table);
    return context->last_result.status == GuestApiDispatchStatus::Dispatched;
}

const char* GuestApiStringReadErrorName(GuestApiStringReadError error) noexcept {
    switch (error) {
        case GuestApiStringReadError::None: return "success";
        case GuestApiStringReadError::InvalidArgument: return "invalid guest string read argument";
        case GuestApiStringReadError::AddressOverflow: return "guest string address exceeds the 32-bit address space";
        case GuestApiStringReadError::Unmapped: return "guest string points to unmapped memory";
        case GuestApiStringReadError::PermissionDenied: return "guest string memory is not readable";
        case GuestApiStringReadError::Unterminated: return "guest string has no NUL terminator within the limit";
        case GuestApiStringReadError::OutOfMemory: return "out of memory while reading guest string";
    }
    return "unknown guest string read error";
}

const char* GuestApiDispatchStatusName(GuestApiDispatchStatus status) noexcept {
    switch (status) {
        case GuestApiDispatchStatus::Dispatched: return "API handler dispatched";
        case GuestApiDispatchStatus::NotApiTrap: return "software interrupt is not the guest API trap";
        case GuestApiDispatchStatus::InvalidArgument: return "invalid guest API dispatch argument";
        case GuestApiDispatchStatus::CpuEipMismatch: return "CPU EIP does not match the post-trap address";
        case GuestApiDispatchStatus::UnknownThunk: return "software interrupt is not at a registered API thunk";
        case GuestApiDispatchStatus::InvalidThunkInstruction: return "registered API thunk instruction failed validation";
        case GuestApiDispatchStatus::InvalidStack: return "invalid guest API call stack";
        case GuestApiDispatchStatus::StackUnreadable: return "guest API call stack is not readable";
        case GuestApiDispatchStatus::ReturnAddressNotExecutable: return "guest API return address is not executable";
        case GuestApiDispatchStatus::HandlerNotFound: return "no host API handler is registered for this thunk";
        case GuestApiDispatchStatus::HandlerFailed: return "guest API handler reported failure";
        case GuestApiDispatchStatus::HandlerException: return "guest API handler raised an exception";
    }
    return "unknown guest API dispatch status";
}

const char* GuestApiDispatcherErrorName(GuestApiDispatcherError error) noexcept {
    switch (error) {
        case GuestApiDispatcherError::None: return "success";
        case GuestApiDispatcherError::InvalidLibraryName: return "invalid API handler library name";
        case GuestApiDispatcherError::InvalidFunctionName: return "invalid API handler function name";
        case GuestApiDispatcherError::InvalidHandler: return "API handler callback is null";
        case GuestApiDispatcherError::InvalidCallingConvention: return "invalid API handler calling convention";
        case GuestApiDispatcherError::InvalidArgumentByteCount: return "API handler argument size must be a multiple of four";
        case GuestApiDispatcherError::DuplicateSymbol: return "API handler symbol has conflicting metadata";
        case GuestApiDispatcherError::CapacityExceeded: return "API handler registry capacity exceeded";
        case GuestApiDispatcherError::OutOfMemory: return "out of memory while registering guest API handler";
    }
    return "unknown guest API dispatcher error";
}

}  // namespace aml_asi
