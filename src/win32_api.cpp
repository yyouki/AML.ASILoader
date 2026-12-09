#include "aml_asi/win32_api.h"

#include <algorithm>
#include <array>
#include <limits>
#include <new>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>

namespace aml_asi {
namespace {

constexpr std::uint16_t kNoArguments = 0U;
constexpr std::uint16_t kOneArgument = sizeof(std::uint32_t);
constexpr std::uint16_t kThreeArguments = 3U * sizeof(std::uint32_t);
constexpr std::uint16_t kFourArguments = 4U * sizeof(std::uint32_t);
constexpr std::uint16_t kTwoArguments = 2U * sizeof(std::uint32_t);

bool EqualsAsciiCaseInsensitive(const char* left, const char* right) noexcept {
    if (left == nullptr || right == nullptr) {
        return false;
    }
    while (*left != '\0' && *right != '\0') {
        const auto fold = [](unsigned char value) noexcept {
            return (value >= 'A' && value <= 'Z')
                       ? static_cast<unsigned char>(value - 'A' + 'a')
                       : value;
        };
        if (fold(static_cast<unsigned char>(*left)) !=
            fold(static_cast<unsigned char>(*right))) {
            return false;
        }
        ++left;
        ++right;
    }
    return *left == '\0' && *right == '\0';
}


bool IsValidModuleName(const char* name) noexcept {
    if (name == nullptr || name[0] == '\0') {
        return false;
    }
    for (std::size_t index = 0U; index <= kWin32MaximumModuleNameLength; ++index) {
        const unsigned char value = static_cast<unsigned char>(name[index]);
        if (value == 0U) {
            return index != 0U;
        }
        // The current ANSI module registry deliberately accepts printable ASCII only.
        if (index == kWin32MaximumModuleNameLength || value < 0x20U || value > 0x7eU) {
            return false;
        }
    }
    return false;
}

bool IsValidExportName(std::string_view name) noexcept {
    if (name.empty() || name.size() > kWin32MaximumExportNameLength) {
        return false;
    }
    for (unsigned char value : name) {
        if (value < 0x20U || value > 0x7eU) {
            return false;
        }
    }
    return true;
}

bool EqualsAsciiCaseInsensitive(std::string_view left,
                                std::string_view right) noexcept {
    if (left.size() != right.size()) {
        return false;
    }
    for (std::size_t index = 0U; index < left.size(); ++index) {
        const auto fold = [](unsigned char value) noexcept {
            return (value >= 'A' && value <= 'Z')
                       ? static_cast<unsigned char>(value - 'A' + 'a')
                       : value;
        };
        if (fold(static_cast<unsigned char>(left[index])) !=
            fold(static_cast<unsigned char>(right[index]))) {
            return false;
        }
    }
    return true;
}

struct ParsedForwarder {
    std::string_view module_name;
    std::string_view function_name;
    std::uint16_t ordinal = 0U;
    bool by_ordinal = false;
};

bool IsValidForwarderModuleName(std::string_view name) noexcept {
    if (name.empty() || name.size() > kWin32MaximumModuleNameLength) {
        return false;
    }
    for (unsigned char value : name) {
        if (value < 0x21U || value > 0x7eU ||
            value == '/' || value == '\\' || value == ':') {
            return false;
        }
    }
    return true;
}

bool ParseForwarder(const std::string& value,
                    ParsedForwarder* out_forwarder) noexcept {
    if (out_forwarder == nullptr || value.empty() ||
        value.size() > kWin32MaximumModuleNameLength +
                           kWin32MaximumExportNameLength + 5U) {
        return false;
    }

    const std::string_view text(value);
    const std::size_t first_dot = text.find('.');
    if (first_dot == std::string_view::npos || first_dot == 0U ||
        first_dot + 1U >= text.size()) {
        return false;
    }

    // PE forwarders usually omit ".dll"; accept it when explicitly present.
    std::size_t module_end = first_dot;
    std::size_t symbol_begin = first_dot + 1U;
    const std::size_t second_dot = text.find('.', first_dot + 1U);
    if (second_dot != std::string_view::npos &&
        second_dot - first_dot - 1U == 3U &&
        EqualsAsciiCaseInsensitive(text.substr(first_dot + 1U, 3U), "dll")) {
        module_end = second_dot;
        symbol_begin = second_dot + 1U;
    }

    ParsedForwarder parsed{};
    parsed.module_name = text.substr(0U, module_end);
    parsed.function_name = text.substr(symbol_begin);
    if (!IsValidForwarderModuleName(parsed.module_name) ||
        parsed.function_name.empty()) {
        return false;
    }

    if (parsed.function_name.front() == '#') {
        if (parsed.function_name.size() == 1U) {
            return false;
        }
        std::uint32_t ordinal_value = 0U;
        for (std::size_t index = 1U; index < parsed.function_name.size(); ++index) {
            const unsigned char digit =
                static_cast<unsigned char>(parsed.function_name[index]);
            if (digit < '0' || digit > '9') {
                return false;
            }
            ordinal_value = ordinal_value * 10U +
                            static_cast<std::uint32_t>(digit - '0');
            if (ordinal_value > 0xffffU) {
                return false;
            }
        }
        parsed.ordinal = static_cast<std::uint16_t>(ordinal_value);
        parsed.by_ordinal = true;
    } else if (!IsValidExportName(parsed.function_name)) {
        return false;
    }

    *out_forwarder = parsed;
    return true;
}

bool RangesOverlap(std::uint64_t first_begin,
                   std::uint64_t first_end,
                   std::uint64_t second_begin,
                   std::uint64_t second_end) noexcept {
    return first_begin < second_end && second_begin < first_end;
}



struct RegisteredModuleImportContext {
    Win32ModuleContext* modules = nullptr;
    const X86GuestMemory* guest_memory = nullptr;
};

bool ResolveRegisteredModuleImport(const char* library_name,
                                   bool by_ordinal,
                                   std::uint16_t ordinal,
                                   const char* function_name,
                                   std::uint32_t* out_guest_address,
                                   void* user_data) {
    if (out_guest_address == nullptr || user_data == nullptr) {
        return false;
    }
    *out_guest_address = 0U;
    auto* context = static_cast<RegisteredModuleImportContext*>(user_data);
    if (context->modules == nullptr || context->guest_memory == nullptr ||
        library_name == nullptr) {
        return false;
    }

    const std::uint32_t module_handle =
        context->modules->GetModuleHandleA(library_name);
    if (module_handle == 0U ||
        !context->modules->ResolveProcedureAddress(
            module_handle, by_ordinal, ordinal, function_name,
            out_guest_address)) {
        return false;
    }

    // A registry entry can become stale if its owner violates unregister-before-unmap.
    if (*out_guest_address == 0U ||
        !context->guest_memory->IsAddressMapped(*out_guest_address, 1U)) {
        *out_guest_address = 0U;
        context->modules->SetLastError(kWin32ErrorProcedureNotFound);
        return false;
    }
    return true;
}


bool DecodeWin32PageProtection(std::uint32_t protection,
                               GuestMemoryPermissions* out_permissions) noexcept {
    if (out_permissions == nullptr) {
        return false;
    }
    switch (protection) {
        case kWin32PageNoAccess:
            *out_permissions = 0U;
            return true;
        case kWin32PageReadOnly:
            *out_permissions = kGuestMemoryRead;
            return true;
        case kWin32PageReadWrite:
            *out_permissions = kGuestMemoryRead | kGuestMemoryWrite;
            return true;
        case kWin32PageExecuteRead:
            *out_permissions = kGuestMemoryRead | kGuestMemoryExecute;
            return true;
        case kWin32PageExecuteReadWrite:
            *out_permissions = kGuestMemoryRead | kGuestMemoryWrite |
                               kGuestMemoryExecute;
            return true;
        default:
            return false;
    }
}

bool EncodeWin32PageProtection(GuestMemoryPermissions permissions,
                               std::uint32_t* out_protection) noexcept {
    if (out_protection == nullptr) {
        return false;
    }
    switch (permissions) {
        case 0U:
            *out_protection = kWin32PageNoAccess;
            return true;
        case kGuestMemoryRead:
            *out_protection = kWin32PageReadOnly;
            return true;
        case kGuestMemoryRead | kGuestMemoryWrite:
            *out_protection = kWin32PageReadWrite;
            return true;
        case kGuestMemoryRead | kGuestMemoryExecute:
            *out_protection = kWin32PageExecuteRead;
            return true;
        case kGuestMemoryRead | kGuestMemoryWrite | kGuestMemoryExecute:
            *out_protection = kWin32PageExecuteReadWrite;
            return true;
        default:
            return false;
    }
}

void StoreU32LittleEndian(std::uint32_t value, std::uint8_t* output) noexcept {
    output[0] = static_cast<std::uint8_t>(value & 0xffU);
    output[1] = static_cast<std::uint8_t>((value >> 8U) & 0xffU);
    output[2] = static_cast<std::uint8_t>((value >> 16U) & 0xffU);
    output[3] = static_cast<std::uint8_t>((value >> 24U) & 0xffU);
}

bool HandleGetLastError(const GuestApiCallContext&,
                        std::uint32_t* out_return_value,
                        void* user_data) {
    if (out_return_value == nullptr || user_data == nullptr) {
        return false;
    }

    const auto* thread_context =
        static_cast<const Win32ThreadContext*>(user_data);
    *out_return_value = thread_context->GetLastError();
    return true;
}

bool HandleSetLastError(const GuestApiCallContext& context,
                        std::uint32_t* out_return_value,
                        void* user_data) {
    if (out_return_value == nullptr || user_data == nullptr) {
        return false;
    }

    std::uint32_t error = 0U;
    if (!context.ReadArgumentU32(0U, &error)) {
        return false;
    }

    auto* thread_context = static_cast<Win32ThreadContext*>(user_data);
    if (!thread_context->SetLastError(error)) {
        return false;
    }
    *out_return_value = 0U;
    return true;
}

bool HandleTlsAlloc(const GuestApiCallContext&,
                   std::uint32_t* out_return_value,
                   void* user_data) {
    if (out_return_value == nullptr || user_data == nullptr) return false;
    auto* api = static_cast<Win32DynamicTlsApiContext*>(user_data);
    if (api->manager == nullptr || api->thread_context == nullptr) return false;

    std::uint32_t index = 0xffffffffU;
    const Win32DynamicTlsStatus status =
        api->manager->Allocate(api->thread_context, &index);
    if (status == Win32DynamicTlsStatus::Success) {
        *out_return_value = index;
        return true;
    }
    if (status != Win32DynamicTlsStatus::NoAvailableIndices) {
        const std::uint32_t error =
            (status == Win32DynamicTlsStatus::TebAccessFailed ||
             status == Win32DynamicTlsStatus::OutOfMemory ||
             status == Win32DynamicTlsStatus::RollbackFailed)
                ? kWin32ErrorNotEnoughMemory
                : kWin32ErrorInvalidParameter;
        api->thread_context->SetLastError(error);
    }
    *out_return_value = 0xffffffffU;  // TLS_OUT_OF_INDEXES
    return true;
}

bool HandleTlsFree(const GuestApiCallContext& context,
                   std::uint32_t* out_return_value,
                   void* user_data) {
    if (out_return_value == nullptr || user_data == nullptr) return false;
    auto* api = static_cast<Win32DynamicTlsApiContext*>(user_data);
    if (api->manager == nullptr || api->thread_context == nullptr) return false;
    std::uint32_t index = 0U;
    if (!context.ReadArgumentU32(0U, &index)) return false;
    const Win32DynamicTlsStatus status =
        api->manager->Free(api->thread_context, index);
    if (status == Win32DynamicTlsStatus::ThreadNotFound ||
        status == Win32DynamicTlsStatus::PebAccessFailed ||
        status == Win32DynamicTlsStatus::TebAccessFailed) {
        api->thread_context->SetLastError(kWin32ErrorInvalidParameter);
    }
    *out_return_value = status == Win32DynamicTlsStatus::Success ? 1U : 0U;
    return true;
}

bool HandleTlsGetValue(const GuestApiCallContext& context,
                       std::uint32_t* out_return_value,
                       void* user_data) {
    if (out_return_value == nullptr || user_data == nullptr) return false;
    auto* api = static_cast<Win32DynamicTlsApiContext*>(user_data);
    if (api->manager == nullptr || api->thread_context == nullptr) return false;
    std::uint32_t index = 0U;
    if (!context.ReadArgumentU32(0U, &index)) return false;
    std::uint32_t value = 0U;
    const Win32DynamicTlsStatus status =
        api->manager->GetValue(api->thread_context, index, &value);
    if (status == Win32DynamicTlsStatus::ThreadNotFound ||
        status == Win32DynamicTlsStatus::PebAccessFailed ||
        status == Win32DynamicTlsStatus::TebAccessFailed) {
        api->thread_context->SetLastError(kWin32ErrorInvalidParameter);
    }
    *out_return_value = status == Win32DynamicTlsStatus::Success ? value : 0U;
    return true;
}

bool HandleTlsSetValue(const GuestApiCallContext& context,
                       std::uint32_t* out_return_value,
                       void* user_data) {
    if (out_return_value == nullptr || user_data == nullptr) return false;
    auto* api = static_cast<Win32DynamicTlsApiContext*>(user_data);
    if (api->manager == nullptr || api->thread_context == nullptr) return false;
    std::uint32_t index = 0U;
    std::uint32_t value = 0U;
    if (!context.ReadArgumentU32(0U, &index) ||
        !context.ReadArgumentU32(1U, &value)) return false;
    const Win32DynamicTlsStatus status =
        api->manager->SetValue(api->thread_context, index, value);
    if (status == Win32DynamicTlsStatus::ThreadNotFound ||
        status == Win32DynamicTlsStatus::PebAccessFailed ||
        status == Win32DynamicTlsStatus::TebAccessFailed) {
        api->thread_context->SetLastError(kWin32ErrorInvalidParameter);
    }
    *out_return_value = status == Win32DynamicTlsStatus::Success ? 1U : 0U;
    return true;
}

bool HandleLstrlenA(const GuestApiCallContext& context,
                    std::uint32_t* out_return_value,
                    void*) {
    if (out_return_value == nullptr) {
        return false;
    }

    std::uint32_t string_address = 0U;
    if (!context.ReadArgumentU32(0U, &string_address)) {
        return false;
    }

    std::string value;
    if (context.ReadGuestAnsiString(string_address,
                                    &value,
                                    kMaximumGuestApiStringCodeUnits) !=
        GuestApiStringReadError::None) {
        return false;
    }

    if (value.size() >
        static_cast<std::size_t>(std::numeric_limits<std::int32_t>::max())) {
        return false;
    }

    // lstrlenA returns the number of bytes before the NUL terminator.
    *out_return_value = static_cast<std::uint32_t>(value.size());
    return true;
}

bool HandleLstrlenW(const GuestApiCallContext& context,
                    std::uint32_t* out_return_value,
                    void*) {
    if (out_return_value == nullptr) {
        return false;
    }

    std::uint32_t string_address = 0U;
    if (!context.ReadArgumentU32(0U, &string_address)) {
        return false;
    }

    std::u16string value;
    if (context.ReadGuestUtf16String(string_address,
                                    &value,
                                    kMaximumGuestApiStringCodeUnits) !=
        GuestApiStringReadError::None) {
        return false;
    }

    if (value.size() >
        static_cast<std::size_t>(std::numeric_limits<std::int32_t>::max())) {
        return false;
    }

    // lstrlenW counts UTF-16 code units, not Unicode scalar values.
    *out_return_value = static_cast<std::uint32_t>(value.size());
    return true;
}

bool HandleGetCurrentProcessId(const GuestApiCallContext&,
                               std::uint32_t* out_return_value,
                               void* user_data) {
    if (out_return_value == nullptr || user_data == nullptr) {
        return false;
    }

    const auto* process_context =
        static_cast<const Win32ProcessContext*>(user_data);
    *out_return_value = process_context->GetProcessId();
    return true;
}

bool HandleGetCurrentThreadId(const GuestApiCallContext&,
                              std::uint32_t* out_return_value,
                              void* user_data) {
    if (out_return_value == nullptr || user_data == nullptr) {
        return false;
    }

    const auto* thread_context =
        static_cast<const Win32ThreadContext*>(user_data);
    *out_return_value = thread_context->GetThreadId();
    return true;
}

bool HandleGetCurrentProcess(const GuestApiCallContext&,
                             std::uint32_t* out_return_value,
                             void*) {
    if (out_return_value == nullptr) {
        return false;
    }

    *out_return_value = kWin32CurrentProcessPseudoHandle;
    return true;
}

bool HandleGetCurrentThread(const GuestApiCallContext&,
                            std::uint32_t* out_return_value,
                            void*) {
    if (out_return_value == nullptr) {
        return false;
    }

    *out_return_value = kWin32CurrentThreadPseudoHandle;
    return true;
}

bool HandleGetTickCount(const GuestApiCallContext&,
                        std::uint32_t* out_return_value,
                        void* user_data) {
    if (out_return_value == nullptr || user_data == nullptr) {
        return false;
    }

    const auto* process_context =
        static_cast<const Win32ProcessContext*>(user_data);
    *out_return_value = process_context->GetTickCount();
    return true;
}

bool HandleIsDebuggerPresent(const GuestApiCallContext&,
                             std::uint32_t* out_return_value,
                             void* user_data) {
    if (out_return_value == nullptr || user_data == nullptr) {
        return false;
    }

    const auto* process_context =
        static_cast<const Win32ProcessContext*>(user_data);
    *out_return_value = process_context->IsDebuggerPresent() ? 1U : 0U;
    return true;
}


bool HandleGetModuleHandleA(const GuestApiCallContext& context,
                            std::uint32_t* out_return_value,
                            void* user_data) {
    if (out_return_value == nullptr || user_data == nullptr) {
        return false;
    }

    std::uint32_t module_name_address = 0U;
    if (!context.ReadArgumentU32(0U, &module_name_address)) {
        return false;
    }

    auto* modules = static_cast<Win32ModuleContext*>(user_data);
    if (module_name_address == 0U) {
        // The guest main executable is not represented by this compatibility module table.
        *out_return_value = modules->GetModuleHandleA(nullptr);
        return true;
    }

    std::string module_name;
    const GuestApiStringReadError read_error = context.ReadGuestAnsiString(
        module_name_address, &module_name, kMaximumGuestApiStringCodeUnits);
    if (read_error != GuestApiStringReadError::None) {
        modules->SetLastError(
            read_error == GuestApiStringReadError::OutOfMemory
                ? kWin32ErrorNotEnoughMemory
                : kWin32ErrorInvalidParameter);
        *out_return_value = 0U;
        return true;
    }

    *out_return_value = modules->GetModuleHandleA(module_name.c_str());
    return true;
}

bool HandleGetProcAddress(const GuestApiCallContext& context,
                          std::uint32_t* out_return_value,
                          void* user_data) {
    if (out_return_value == nullptr || user_data == nullptr) {
        return false;
    }

    std::uint32_t module_handle = 0U;
    std::uint32_t procedure_identifier = 0U;
    if (!context.ReadArgumentU32(0U, &module_handle) ||
        !context.ReadArgumentU32(1U, &procedure_identifier)) {
        return false;
    }

    auto* modules = static_cast<Win32ModuleContext*>(user_data);
    *out_return_value = 0U;
    if (procedure_identifier <= 0xffffU) {
        modules->ResolveProcedureAddress(
            module_handle, true,
            static_cast<std::uint16_t>(procedure_identifier),
            nullptr, out_return_value);
        return true;
    }

    std::string function_name;
    const GuestApiStringReadError read_error = context.ReadGuestAnsiString(
        procedure_identifier, &function_name, kMaximumGuestApiStringCodeUnits);
    if (read_error != GuestApiStringReadError::None) {
        modules->SetLastError(
            read_error == GuestApiStringReadError::OutOfMemory
                ? kWin32ErrorNotEnoughMemory
                : kWin32ErrorInvalidParameter);
        return true;
    }

    modules->ResolveProcedureAddress(
        module_handle, false, 0U, function_name.c_str(), out_return_value);
    return true;
}

bool HandleVirtualAlloc(const GuestApiCallContext& context,
                        std::uint32_t* out_return_value,
                        void* user_data) {
    if (out_return_value == nullptr || user_data == nullptr) {
        return false;
    }

    std::uint32_t requested_address = 0U;
    std::uint32_t size = 0U;
    std::uint32_t allocation_type = 0U;
    std::uint32_t protection = 0U;
    if (!context.ReadArgumentU32(0U, &requested_address) ||
        !context.ReadArgumentU32(1U, &size) ||
        !context.ReadArgumentU32(2U, &allocation_type) ||
        !context.ReadArgumentU32(3U, &protection)) {
        return false;
    }

    auto* virtual_memory =
        static_cast<Win32VirtualMemoryContext*>(user_data);
    *out_return_value = virtual_memory->Allocate(
        requested_address, size, allocation_type, protection);
    return true;
}

bool HandleVirtualFree(const GuestApiCallContext& context,
                       std::uint32_t* out_return_value,
                       void* user_data) {
    if (out_return_value == nullptr || user_data == nullptr) {
        return false;
    }

    std::uint32_t address = 0U;
    std::uint32_t size = 0U;
    std::uint32_t free_type = 0U;
    if (!context.ReadArgumentU32(0U, &address) ||
        !context.ReadArgumentU32(1U, &size) ||
        !context.ReadArgumentU32(2U, &free_type)) {
        return false;
    }

    auto* virtual_memory =
        static_cast<Win32VirtualMemoryContext*>(user_data);
    *out_return_value = virtual_memory->Release(address, size, free_type)
                            ? 1U : 0U;
    return true;
}

bool HandleVirtualProtect(const GuestApiCallContext& context,
                          std::uint32_t* out_return_value,
                          void* user_data) {
    if (out_return_value == nullptr || user_data == nullptr) {
        return false;
    }

    std::uint32_t address = 0U;
    std::uint32_t size = 0U;
    std::uint32_t protection = 0U;
    std::uint32_t old_protection_address = 0U;
    if (!context.ReadArgumentU32(0U, &address) ||
        !context.ReadArgumentU32(1U, &size) ||
        !context.ReadArgumentU32(2U, &protection) ||
        !context.ReadArgumentU32(3U, &old_protection_address)) {
        return false;
    }

    auto* virtual_memory =
        static_cast<Win32VirtualMemoryContext*>(user_data);

    // The output DWORD must remain writable after the target pages change.
    // This bounded subset rejects output pointers that overlap the affected pages.
    const std::uint64_t requested_end =
        static_cast<std::uint64_t>(address) + size;
    bool overlaps_protected_pages = false;
    if (address != 0U && size != 0U &&
        requested_end <= 0x100000000ULL) {
        const std::uint64_t page_begin =
            static_cast<std::uint64_t>(address) &
            ~static_cast<std::uint64_t>(kGuestMemoryPageSize - 1U);
        const std::uint64_t page_end =
            (requested_end + kGuestMemoryPageSize - 1U) &
            ~static_cast<std::uint64_t>(kGuestMemoryPageSize - 1U);
        const std::uint64_t output_begin = old_protection_address;
        const std::uint64_t output_end = output_begin + sizeof(std::uint32_t);
        overlaps_protected_pages =
            output_begin < page_end && page_begin < output_end;
    }

    std::uint8_t previous_output[sizeof(std::uint32_t)]{};
    if (old_protection_address == 0U || overlaps_protected_pages ||
        context.ReadGuestMemory(old_protection_address,
                                previous_output,
                                sizeof(previous_output)) != GuestMemoryError::None ||
        context.WriteGuestMemory(old_protection_address,
                                 previous_output,
                                 sizeof(previous_output)) != GuestMemoryError::None) {
        virtual_memory->SetLastError(kWin32ErrorInvalidParameter);
        *out_return_value = 0U;
        return true;
    }

    std::uint32_t old_protection = 0U;
    if (!virtual_memory->Protect(address, size, protection, &old_protection)) {
        *out_return_value = 0U;
        return true;
    }

    std::uint8_t encoded_old_protection[sizeof(std::uint32_t)]{};
    for (std::size_t index = 0U; index < sizeof(old_protection); ++index) {
        encoded_old_protection[index] = static_cast<std::uint8_t>(
            (old_protection >> (index * 8U)) & 0xffU);
    }
    // The output pointer was validated and is outside the changed page range.
    if (context.WriteGuestMemory(old_protection_address,
                                 encoded_old_protection,
                                 sizeof(encoded_old_protection)) != GuestMemoryError::None) {
        virtual_memory->SetLastError(kWin32ErrorInvalidAddress);
        *out_return_value = 0U;
        return true;
    }

    *out_return_value = 1U;
    return true;
}

bool HandleVirtualQuery(const GuestApiCallContext& context,
                        std::uint32_t* out_return_value,
                        void* user_data) {
    if (out_return_value == nullptr || user_data == nullptr) {
        return false;
    }

    std::uint32_t address = 0U;
    std::uint32_t information_address = 0U;
    std::uint32_t information_size = 0U;
    if (!context.ReadArgumentU32(0U, &address) ||
        !context.ReadArgumentU32(1U, &information_address) ||
        !context.ReadArgumentU32(2U, &information_size)) {
        return false;
    }

    auto* virtual_memory =
        static_cast<Win32VirtualMemoryContext*>(user_data);
    if (information_address == 0U ||
        information_size < sizeof(Win32MemoryBasicInformation)) {
        virtual_memory->SetLastError(kWin32ErrorInvalidParameter);
        *out_return_value = 0U;
        return true;
    }

    Win32MemoryBasicInformation information{};
    if (!virtual_memory->Query(address, &information)) {
        *out_return_value = 0U;
        return true;
    }

    const std::uint32_t fields[] = {
        information.base_address,
        information.allocation_base,
        information.allocation_protect,
        information.region_size,
        information.state,
        information.protect,
        information.type
    };
    std::uint8_t encoded_information[sizeof(Win32MemoryBasicInformation)]{};
    for (std::size_t index = 0U; index < sizeof(fields) / sizeof(fields[0]); ++index) {
        StoreU32LittleEndian(fields[index],
                             encoded_information + index * sizeof(std::uint32_t));
    }

    if (context.WriteGuestMemory(information_address,
                                 encoded_information,
                                 sizeof(encoded_information)) != GuestMemoryError::None) {
        virtual_memory->SetLastError(kWin32ErrorInvalidAddress);
        *out_return_value = 0U;
        return true;
    }

    *out_return_value =
        static_cast<std::uint32_t>(sizeof(Win32MemoryBasicInformation));
    return true;
}

struct ApiDefinition {
    const char* function_name;
    std::uint16_t argument_bytes;
    GuestApiHandler handler;
    void* user_data;
};

}  // namespace

Win32ProcessContext::Win32ProcessContext(std::uint32_t process_id,
                                         bool debugger_present) noexcept
    : process_id_(process_id),
      debugger_present_(debugger_present),
      start_time_(std::chrono::steady_clock::now()) {}

std::uint32_t Win32ProcessContext::GetProcessId() const noexcept {
    return process_id_;
}

std::uint32_t Win32ProcessContext::GetTickCount() const noexcept {
    const auto elapsed = std::chrono::steady_clock::now() - start_time_;
    const auto milliseconds =
        std::chrono::duration_cast<std::chrono::milliseconds>(elapsed).count();
    // Win32 GetTickCount is a wrapping 32-bit millisecond counter.
    return static_cast<std::uint32_t>(static_cast<std::uint64_t>(milliseconds));
}

bool Win32ProcessContext::IsDebuggerPresent() const noexcept {
    return debugger_present_;
}

void Win32ProcessContext::SetDebuggerPresent(bool present) noexcept {
    debugger_present_ = present;
}

Win32ThreadContext::Win32ThreadContext(std::uint32_t initial_last_error,
                                       std::uint32_t thread_id) noexcept
    : last_error_(initial_last_error),
      thread_id_(thread_id) {}

std::uint32_t Win32ThreadContext::GetLastError() const noexcept {
    if (teb_memory_ != nullptr && teb_address_ != 0U) {
        std::uint8_t bytes[sizeof(std::uint32_t)]{};
        const std::uint32_t address =
            teb_address_ + kWin32Teb32LastErrorOffset;
        if (teb_memory_->ReadBytes(address, bytes, sizeof(bytes)) ==
            GuestMemoryError::None) {
            last_error_ =
                static_cast<std::uint32_t>(bytes[0]) |
                (static_cast<std::uint32_t>(bytes[1]) << 8U) |
                (static_cast<std::uint32_t>(bytes[2]) << 16U) |
                (static_cast<std::uint32_t>(bytes[3]) << 24U);
        }
    }
    return last_error_;
}

bool Win32ThreadContext::SetLastError(std::uint32_t error) noexcept {
    if (teb_memory_ != nullptr && teb_address_ != 0U) {
        std::uint8_t bytes[sizeof(std::uint32_t)]{
            static_cast<std::uint8_t>(error & 0xffU),
            static_cast<std::uint8_t>((error >> 8U) & 0xffU),
            static_cast<std::uint8_t>((error >> 16U) & 0xffU),
            static_cast<std::uint8_t>((error >> 24U) & 0xffU),
        };
        const std::uint32_t address =
            teb_address_ + kWin32Teb32LastErrorOffset;
        if (teb_memory_->WriteBytes(address, bytes, sizeof(bytes)) !=
            GuestMemoryError::None) {
            return false;
        }
    }
    last_error_ = error;
    return true;
}

bool Win32ThreadContext::BindGuestTeb(
    X86GuestMemory* memory,
    std::uint32_t teb_address) noexcept {
    if (memory == nullptr || teb_address == 0U ||
        teb_memory_ != nullptr || teb_address_ != 0U ||
        static_cast<std::uint64_t>(teb_address) +
                kWin32Teb32LastErrorOffset + sizeof(std::uint32_t) >
            0x100000000ULL ||
        !memory->IsMapped(teb_address + kWin32Teb32LastErrorOffset,
                          sizeof(std::uint32_t),
                          kGuestMemoryRead | kGuestMemoryWrite)) {
        return false;
    }

    std::uint8_t bytes[sizeof(std::uint32_t)]{
        static_cast<std::uint8_t>(last_error_ & 0xffU),
        static_cast<std::uint8_t>((last_error_ >> 8U) & 0xffU),
        static_cast<std::uint8_t>((last_error_ >> 16U) & 0xffU),
        static_cast<std::uint8_t>((last_error_ >> 24U) & 0xffU),
    };
    if (memory->WriteBytes(teb_address + kWin32Teb32LastErrorOffset,
                           bytes, sizeof(bytes)) != GuestMemoryError::None) {
        return false;
    }
    teb_memory_ = memory;
    teb_address_ = teb_address;
    return true;
}

bool Win32ThreadContext::UnbindGuestTeb(
    X86GuestMemory* memory,
    std::uint32_t teb_address) noexcept {
    if (memory == nullptr || memory != teb_memory_ ||
        teb_address == 0U || teb_address != teb_address_) {
        return false;
    }

    std::uint8_t bytes[sizeof(std::uint32_t)]{};
    if (memory->ReadBytes(teb_address + kWin32Teb32LastErrorOffset,
                          bytes, sizeof(bytes)) != GuestMemoryError::None) {
        return false;
    }
    last_error_ =
        static_cast<std::uint32_t>(bytes[0]) |
        (static_cast<std::uint32_t>(bytes[1]) << 8U) |
        (static_cast<std::uint32_t>(bytes[2]) << 16U) |
        (static_cast<std::uint32_t>(bytes[3]) << 24U);
    teb_memory_ = nullptr;
    teb_address_ = 0U;
    return true;
}

std::uint32_t Win32ThreadContext::GetThreadId() const noexcept {
    return thread_id_;
}

Win32DynamicTlsManager::Win32DynamicTlsManager() noexcept {
    allocated_[0] = true;  // Reserve the primary PEB TLS bitmap's index zero.
}

Win32DynamicTlsManager::~Win32DynamicTlsManager() noexcept {
    // Drop the reciprocal PEB lease before this manager storage disappears.
    if (peb_ != nullptr) {
        peb_->UnregisterDynamicTlsManager(this);
        peb_ = nullptr;
    }
}

void Win32DynamicTlsManager::OnProcessPebDestroyed(
    Win32PebContext* peb) noexcept {
    if (peb_ == peb) {
        peb_ = nullptr;
        peb_binding_lost_ = true;
    }
}

Win32DynamicTlsStatus Win32DynamicTlsManager::BindProcessPeb(
    Win32PebContext* peb) noexcept {
    if (peb == nullptr || !peb->IsInitialized()) {
        return Win32DynamicTlsStatus::InvalidArgument;
    }
    // A destroyed process PEB permanently invalidates this manager binding.
    if (peb_binding_lost_) return Win32DynamicTlsStatus::PebAccessFailed;
    if (peb_ != nullptr) {
        return peb_ == peb ? Win32DynamicTlsStatus::Success
                           : Win32DynamicTlsStatus::InvalidArgument;
    }
    if (!threads_.empty() || GetAllocatedIndexCount() != 0U) {
        return Win32DynamicTlsStatus::InvalidArgument;
    }

    // The PEB must be unused except for its reserved primary TLS index zero.
    for (std::uint32_t index = 0U;
         index < kWin32DynamicTlsSlotCount; ++index) {
        bool allocated = false;
        if (peb->IsTlsIndexAllocated(index, &allocated) !=
            Win32PebTlsStatus::Success) {
            return Win32DynamicTlsStatus::PebAccessFailed;
        }
        if (allocated != (index == 0U)) {
            return Win32DynamicTlsStatus::InvalidArgument;
        }
    }

    const Win32PebStatus lease_status =
        peb->RegisterDynamicTlsManager(this);
    if (lease_status != Win32PebStatus::Success) {
        return lease_status == Win32PebStatus::DynamicTlsManagerAlreadyBound
            ? Win32DynamicTlsStatus::InvalidArgument
            : Win32DynamicTlsStatus::PebAccessFailed;
    }
    peb_ = peb;
    return Win32DynamicTlsStatus::Success;
}

Win32DynamicTlsStatus Win32DynamicTlsManager::UnbindProcessPeb() noexcept {
    if (peb_binding_lost_) return Win32DynamicTlsStatus::PebAccessFailed;
    if (peb_ == nullptr) return Win32DynamicTlsStatus::Success;
    if (!threads_.empty()) return Win32DynamicTlsStatus::ThreadsStillRegistered;
    if (GetAllocatedIndexCount() != 0U) {
        return Win32DynamicTlsStatus::IndicesStillAllocated;
    }

    peb_->UnregisterDynamicTlsManager(this);
    peb_ = nullptr;
    return Win32DynamicTlsStatus::Success;
}

Win32DynamicTlsManager::ThreadRecord*
Win32DynamicTlsManager::FindThread(Win32ThreadContext* thread) noexcept {
    const auto found = std::find_if(threads_.begin(), threads_.end(),
        [thread](const ThreadRecord& item) { return item.context == thread; });
    return found == threads_.end() ? nullptr : &*found;
}

const Win32DynamicTlsManager::ThreadRecord*
Win32DynamicTlsManager::FindThread(const Win32ThreadContext* thread) const noexcept {
    const auto found = std::find_if(threads_.begin(), threads_.end(),
        [thread](const ThreadRecord& item) { return item.context == thread; });
    return found == threads_.end() ? nullptr : &*found;
}

bool Win32DynamicTlsManager::IsAllocated(std::uint32_t index) const noexcept {
    return index != 0U && index < allocated_.size() && allocated_[index];
}

bool Win32DynamicTlsManager::MatchesProcessPebState() const noexcept {
    if (peb_binding_lost_) return false;
    if (peb_ == nullptr) return true;

    // The guest may modify TEB.ProcessEnvironmentBlock after registration.
    // Reject TLS operations while any registered thread has a stale binding.
    for (const ThreadRecord& record : threads_) {
        if (!peb_->OwnsTeb(record.teb)) return false;
    }

    for (std::uint32_t index = 0U;
         index < kWin32DynamicTlsSlotCount; ++index) {
        bool peb_allocated = false;
        if (peb_->IsTlsIndexAllocated(index, &peb_allocated) !=
                Win32PebTlsStatus::Success ||
            peb_allocated != allocated_[index]) {
            return false;
        }
    }
    return true;
}

Win32DynamicTlsStatus Win32DynamicTlsManager::SetFailureLastError(
    Win32ThreadContext* thread, std::uint32_t error) noexcept {
    return thread != nullptr && thread->SetLastError(error)
        ? Win32DynamicTlsStatus::Success
        : Win32DynamicTlsStatus::LastErrorUpdateFailed;
}

Win32DynamicTlsStatus Win32DynamicTlsManager::RegisterThread(
    Win32ThreadContext* thread, Win32TebContext* teb) noexcept {
    if (thread == nullptr ||
        (teb != nullptr && teb->GetThreadContext() != thread)) {
        return Win32DynamicTlsStatus::InvalidArgument;
    }
    if (peb_binding_lost_) return Win32DynamicTlsStatus::PebAccessFailed;
    if (peb_ != nullptr &&
        (!peb_->OwnsTeb(teb) || !teb->BindProcessPebContext(peb_))) {
        return Win32DynamicTlsStatus::PebAccessFailed;
    }
    if (FindThread(thread) != nullptr) return Win32DynamicTlsStatus::DuplicateThread;
    if (threads_.size() >= kWin32MaximumDynamicTlsThreads)
        return Win32DynamicTlsStatus::CapacityExceeded;
    if (teb != nullptr && !teb->ClearDynamicTlsValues()) {
        return Win32DynamicTlsStatus::TebAccessFailed;
    }
    // Threads created after an expansion index was allocated must receive
    // their own expansion array before becoming visible to the guest runtime.
    if (teb != nullptr) {
        for (std::size_t index = kWin32Peb32TlsBitmapCount;
             index < allocated_.size(); ++index) {
            if (allocated_[index] && !teb->PrepareDynamicTlsSlot(index)) {
                return Win32DynamicTlsStatus::TebAccessFailed;
            }
        }
    }
    try {
        ThreadRecord record{};
        record.context = thread;
        record.teb = teb;
        threads_.push_back(std::move(record));
    } catch (...) { return Win32DynamicTlsStatus::OutOfMemory; }
    return Win32DynamicTlsStatus::Success;
}

Win32DynamicTlsStatus Win32DynamicTlsManager::UnregisterThread(
    Win32ThreadContext* thread) noexcept {
    if (thread == nullptr) return Win32DynamicTlsStatus::InvalidArgument;
    const auto found = std::find_if(threads_.begin(), threads_.end(),
        [thread](const ThreadRecord& item) { return item.context == thread; });
    if (found == threads_.end()) return Win32DynamicTlsStatus::ThreadNotFound;
    if (found->teb != nullptr && !found->teb->ClearDynamicTlsValues()) {
        return Win32DynamicTlsStatus::TebAccessFailed;
    }
    threads_.erase(found);
    return Win32DynamicTlsStatus::Success;
}

Win32DynamicTlsStatus Win32DynamicTlsManager::Allocate(
    Win32ThreadContext* thread, std::uint32_t* out_index) noexcept {
    if (out_index == nullptr) return Win32DynamicTlsStatus::InvalidArgument;
    // Keep failed calls from exposing a stale TLS index to the caller.
    *out_index = 0xffffffffU;
    if (thread == nullptr) return Win32DynamicTlsStatus::InvalidArgument;
    ThreadRecord* record = FindThread(thread);
    if (record == nullptr) return Win32DynamicTlsStatus::ThreadNotFound;

    if (!MatchesProcessPebState()) {
        return Win32DynamicTlsStatus::PebAccessFailed;
    }

    std::uint32_t index = 0xffffffffU;
    if (peb_ != nullptr) {
        const Win32PebTlsStatus peb_status = peb_->AllocateTlsIndex(&index);
        if (peb_status == Win32PebTlsStatus::NoAvailableIndices) {
            const auto error = SetFailureLastError(thread, kWin32ErrorNoMoreItems);
            return error == Win32DynamicTlsStatus::Success
                ? Win32DynamicTlsStatus::NoAvailableIndices : error;
        }
        if (peb_status != Win32PebTlsStatus::Success) {
            return Win32DynamicTlsStatus::PebAccessFailed;
        }
    } else {
        for (std::size_t candidate = 1U;
             candidate < allocated_.size(); ++candidate) {
            if (!allocated_[candidate]) {
                index = static_cast<std::uint32_t>(candidate);
                break;
            }
        }
        if (index == 0xffffffffU) {
            const auto error = SetFailureLastError(thread, kWin32ErrorNoMoreItems);
            return error == Win32DynamicTlsStatus::Success
                ? Win32DynamicTlsStatus::NoAvailableIndices : error;
        }
    }

    if (index == 0U || index >= allocated_.size() || allocated_[index]) {
        if (peb_ != nullptr &&
            peb_->FreeTlsIndex(index) != Win32PebTlsStatus::Success) {
            return Win32DynamicTlsStatus::RollbackFailed;
        }
        return Win32DynamicTlsStatus::PebAccessFailed;
    }

    // Windows provides a zeroed value for the allocating thread immediately.
    if (record->teb != nullptr &&
        !record->teb->PrepareDynamicTlsSlot(index)) {
        if (peb_ != nullptr &&
            peb_->FreeTlsIndex(index) != Win32PebTlsStatus::Success) {
            return Win32DynamicTlsStatus::RollbackFailed;
        }
        return Win32DynamicTlsStatus::TebAccessFailed;
    }

    allocated_[index] = true;
    record->values[index] = 0U;
    *out_index = index;
    return Win32DynamicTlsStatus::Success;
}

Win32DynamicTlsStatus Win32DynamicTlsManager::Free(
    Win32ThreadContext* thread, std::uint32_t index) noexcept {
    if (thread == nullptr) return Win32DynamicTlsStatus::InvalidArgument;
    if (FindThread(thread) == nullptr) return Win32DynamicTlsStatus::ThreadNotFound;
    if (!MatchesProcessPebState()) return Win32DynamicTlsStatus::PebAccessFailed;
    if (!IsAllocated(index)) {
        const auto error=SetFailureLastError(thread,kWin32ErrorInvalidParameter);
        return error==Win32DynamicTlsStatus::Success
            ? Win32DynamicTlsStatus::IndexNotAllocated : error;
    }

    // Snapshot every thread's current value before changing any TEB slot.
    std::array<std::uint32_t, kWin32MaximumDynamicTlsThreads> previous{};
    for (std::size_t position = 0U; position < threads_.size(); ++position) {
        const ThreadRecord& record = threads_[position];
        if (record.teb != nullptr) {
            if (!record.teb->GetDynamicTlsValue(index, &previous[position])) {
                return Win32DynamicTlsStatus::TebAccessFailed;
            }
        } else {
            previous[position] = record.values[index];
        }
    }

    // Clear all guest-visible values first. If one write fails, restore the
    // earlier slots so the allocated index remains usable across all threads.
    std::size_t cleared = 0U;
    for (; cleared < threads_.size(); ++cleared) {
        ThreadRecord& record = threads_[cleared];
        if (record.teb != nullptr &&
            !record.teb->SetDynamicTlsValue(index, 0U)) {
            bool rollback_succeeded = true;
            for (std::size_t restore = 0U; restore < cleared; ++restore) {
                ThreadRecord& prior = threads_[restore];
                if (prior.teb != nullptr &&
                    !prior.teb->SetDynamicTlsValue(index, previous[restore])) {
                    rollback_succeeded = false;
                }
            }
            return rollback_succeeded
                ? Win32DynamicTlsStatus::TebAccessFailed
                : Win32DynamicTlsStatus::RollbackFailed;
        }
    }

    // Release the process-wide PEB allocation only after every TEB value is
    // cleared. Restore previously cleared slots if the guest bitmap is invalid.
    if (peb_ != nullptr &&
        peb_->FreeTlsIndex(index) != Win32PebTlsStatus::Success) {
        bool rollback_succeeded = true;
        for (std::size_t restore = 0U; restore < threads_.size(); ++restore) {
            ThreadRecord& prior = threads_[restore];
            if (prior.teb != nullptr &&
                !prior.teb->SetDynamicTlsValue(index, previous[restore])) {
                rollback_succeeded = false;
            }
        }
        return rollback_succeeded ? Win32DynamicTlsStatus::PebAccessFailed
                                  : Win32DynamicTlsStatus::RollbackFailed;
    }

    for (ThreadRecord& record : threads_) {
        record.values[index] = 0U;
    }
    allocated_[index] = false;
    return Win32DynamicTlsStatus::Success;
}

Win32DynamicTlsStatus Win32DynamicTlsManager::GetValue(
    Win32ThreadContext* thread, std::uint32_t index,
    std::uint32_t* out_value) noexcept {
    if (out_value == nullptr) return Win32DynamicTlsStatus::InvalidArgument;
    // Clear failed reads so callers never observe a stale thread-local value.
    *out_value = 0U;
    if (thread == nullptr) return Win32DynamicTlsStatus::InvalidArgument;
    ThreadRecord* record = FindThread(thread);
    if (record == nullptr) return Win32DynamicTlsStatus::ThreadNotFound;
    if (!MatchesProcessPebState()) return Win32DynamicTlsStatus::PebAccessFailed;
    if (!IsAllocated(index)) {
        const auto error=SetFailureLastError(thread,kWin32ErrorInvalidParameter);
        return error==Win32DynamicTlsStatus::Success
            ? Win32DynamicTlsStatus::IndexNotAllocated : error;
    }

    std::uint32_t value = 0U;
    if (record->teb != nullptr) {
        if (!record->teb->GetDynamicTlsValue(index, &value)) {
            return Win32DynamicTlsStatus::TebAccessFailed;
        }
        record->values[index] = value;
    } else {
        value = record->values[index];
    }
    *out_value = value;
    return SetFailureLastError(thread, 0U);
}

Win32DynamicTlsStatus Win32DynamicTlsManager::SetValue(
    Win32ThreadContext* thread, std::uint32_t index,
    std::uint32_t value) noexcept {
    if (thread == nullptr) return Win32DynamicTlsStatus::InvalidArgument;
    ThreadRecord* record = FindThread(thread);
    if (record == nullptr) return Win32DynamicTlsStatus::ThreadNotFound;
    if (!MatchesProcessPebState()) return Win32DynamicTlsStatus::PebAccessFailed;
    if (!IsAllocated(index)) {
        const auto error=SetFailureLastError(thread,kWin32ErrorInvalidParameter);
        return error==Win32DynamicTlsStatus::Success
            ? Win32DynamicTlsStatus::IndexNotAllocated : error;
    }
    if (record->teb != nullptr &&
        !record->teb->SetDynamicTlsValue(index, value)) {
        return Win32DynamicTlsStatus::TebAccessFailed;
    }
    record->values[index] = value;
    return Win32DynamicTlsStatus::Success;
}

std::size_t Win32DynamicTlsManager::GetAllocatedIndexCount() const noexcept {
    const auto count = static_cast<std::size_t>(
        std::count(allocated_.begin(), allocated_.end(), true));
    return count == 0U ? 0U : count - 1U;  // Exclude the permanently reserved zero bit.
}
std::size_t Win32DynamicTlsManager::GetThreadCount() const noexcept { return threads_.size(); }

bool Win32DynamicTlsManager::IsThreadRegistered(
    const Win32ThreadContext* thread) const noexcept {
    return thread != nullptr && FindThread(thread) != nullptr;
}

const char* Win32DynamicTlsStatusName(Win32DynamicTlsStatus status) noexcept {
    switch(status) {
        case Win32DynamicTlsStatus::Success: return "success";
        case Win32DynamicTlsStatus::InvalidArgument: return "invalid dynamic TLS argument";
        case Win32DynamicTlsStatus::DuplicateThread: return "dynamic TLS thread is already registered";
        case Win32DynamicTlsStatus::ThreadNotFound: return "dynamic TLS thread is not registered";
        case Win32DynamicTlsStatus::CapacityExceeded: return "dynamic TLS thread capacity exceeded";
        case Win32DynamicTlsStatus::NoAvailableIndices: return "no dynamic TLS indices are available";
        case Win32DynamicTlsStatus::IndexNotAllocated: return "dynamic TLS index is not allocated";
        case Win32DynamicTlsStatus::OutOfMemory: return "dynamic TLS allocation failed";
        case Win32DynamicTlsStatus::LastErrorUpdateFailed: return "failed to update guest last-error value";
        case Win32DynamicTlsStatus::TebAccessFailed: return "failed to access guest TEB TLS slots";
        case Win32DynamicTlsStatus::RollbackFailed: return "failed to restore TEB TLS slots after rollback";
        case Win32DynamicTlsStatus::PebAccessFailed: return "failed to access the guest PEB TLS bitmaps";
        case Win32DynamicTlsStatus::ThreadsStillRegistered: return "dynamic TLS threads must be unregistered before PEB unbinding";
        case Win32DynamicTlsStatus::IndicesStillAllocated: return "dynamic TLS indices must be freed before PEB unbinding";
    }
    return "unknown dynamic TLS status";
}

Win32ModuleContext::Win32ModuleContext(
    GuestApiThunkTable* thunk_table,
    Win32ThreadContext* thread_context) noexcept
    : thunk_table_(thunk_table),
      thread_context_(thread_context) {}

Win32ModuleContext::~Win32ModuleContext() {
    if (process_peb_ != nullptr) {
        process_peb_->UnregisterModuleContext(this);
        process_peb_ = nullptr;
    }
}

void Win32ModuleContext::OnProcessPebDestroyed(
    Win32PebContext* peb) noexcept {
    if (peb == nullptr || process_peb_ != peb) return;
    process_peb_ = nullptr;
    process_peb_binding_lost_ = true;
}

bool Win32ModuleContext::IsBoundTo(
    const GuestApiThunkTable* thunk_table,
    const Win32ThreadContext* thread_context) const noexcept {
    return thunk_table_ == thunk_table && thread_context_ == thread_context &&
           thunk_table_ != nullptr && thread_context_ != nullptr;
}

bool Win32ModuleContext::BindProcessPeb(
    Win32PebContext* process_peb) noexcept {
    if (process_peb_binding_lost_ || process_peb == nullptr ||
        !process_peb->IsInitialized()) {
        if (thread_context_ != nullptr) {
            thread_context_->SetLastError(kWin32ErrorInvalidParameter);
        }
        return false;
    }
    if (process_peb_ == process_peb) return true;
    if (process_peb_ != nullptr || !modules_.empty()) {
        if (thread_context_ != nullptr) thread_context_->SetLastError(kWin32ErrorInvalidParameter);
        return false;
    }
    if (process_peb->RegisterModuleContext(this) != Win32PebStatus::Success) {
        if (thread_context_ != nullptr) thread_context_->SetLastError(kWin32ErrorInvalidParameter);
        return false;
    }
    process_peb_ = process_peb;
    return true;
}

bool Win32ModuleContext::UnbindProcessPeb() noexcept {
    if (process_peb_ == nullptr) return !process_peb_binding_lost_;
    if (!modules_.empty()) return false;
    process_peb_->UnregisterModuleContext(this);
    process_peb_ = nullptr;
    return true;
}


bool Win32ModuleContext::SetMappedModuleInitialized(
    std::uint32_t module_handle, bool initialized) noexcept {
    const auto module = std::find_if(
        modules_.begin(), modules_.end(),
        [module_handle](const RegisteredModule& item) {
            return item.guest_base == module_handle;
        });
    if (module == modules_.end()) {
        if (thread_context_ != nullptr) {
            thread_context_->SetLastError(kWin32ErrorInvalidAddress);
        }
        return false;
    }

    if (process_peb_binding_lost_) {
        if (thread_context_ != nullptr) {
            thread_context_->SetLastError(kWin32ErrorInvalidAddress);
        }
        return false;
    }
    // Without a process PEB, retain the host-only compatibility behavior.
    if (process_peb_ == nullptr) return true;
    if (!process_peb_->IsInitialized()) {
        if (thread_context_ != nullptr) {
            thread_context_->SetLastError(kWin32ErrorInvalidAddress);
        }
        return false;
    }

    if (process_peb_->SetLoaderModuleInitialized(
            module_handle, initialized) != Win32PebLoaderStatus::Success) {
        if (thread_context_ != nullptr) {
            thread_context_->SetLastError(kWin32ErrorInvalidAddress);
        }
        return false;
    }
    return true;
}

Win32ModuleRegistrationStatus Win32ModuleContext::RegisterMappedModule(
    const char* module_name,
    const PeMappedImage& image,
    const X86GuestMemory* guest_memory) noexcept {
    if (thread_context_ == nullptr || guest_memory == nullptr ||
        !IsValidModuleName(module_name)) {
        return Win32ModuleRegistrationStatus::InvalidArgument;
    }
    if (process_peb_binding_lost_) {
        if (thread_context_ != nullptr) {
            thread_context_->SetLastError(kWin32ErrorInvalidAddress);
        }
        return Win32ModuleRegistrationStatus::ProcessPebBindingLost;
    }
    if (process_peb_ != nullptr &&
        (!process_peb_->IsInitialized() ||
         !process_peb_->IsBackedBy(guest_memory))) {
        return Win32ModuleRegistrationStatus::InvalidArgument;
    }
    if (EqualsAsciiCaseInsensitive(module_name, kWin32Kernel32LibraryName)) {
        return Win32ModuleRegistrationStatus::DuplicateName;
    }

    constexpr std::uint16_t kPeMachineI386 = 0x014cU;
    constexpr std::uint16_t kPeImageFileDll = 0x2000U;
    if (image.guest_base == 0U ||
        image.guest_base == kWin32CurrentProcessPseudoHandle ||
        image.guest_base == kWin32CurrentThreadPseudoHandle ||
        image.info.machine != kPeMachineI386 ||
        (image.info.characteristics & kPeImageFileDll) == 0U ||
        image.info.image_size == 0U ||
        image.info.image_size > kWin32MaximumMappedModuleImageSize ||
        image.info.headers_size == 0U ||
        image.info.headers_size > image.info.image_size ||
        image.bytes.empty() ||
        image.bytes.size() != static_cast<std::size_t>(image.info.image_size) ||
        image.bytes.size() > std::numeric_limits<std::uint32_t>::max()) {
        return Win32ModuleRegistrationStatus::InvalidImage;
    }

    const std::uint64_t image_begin = image.guest_base;
    const std::uint64_t image_end = image_begin + image.info.image_size;
    if (image_end > 0x100000000ULL ||
        !guest_memory->IsAddressMapped(image.guest_base, image.info.headers_size) ||
        (image.entry_point != 0U &&
         (image.entry_point < image.guest_base ||
          static_cast<std::uint64_t>(image.entry_point) >= image_end))) {
        return Win32ModuleRegistrationStatus::InvalidImage;
    }
    if (process_peb_ != nullptr) {
        const std::uint64_t peb_begin = process_peb_->GetPebAddress();
        const std::uint64_t peb_end = peb_begin + kWin32Peb32MappingSize;
        if (RangesOverlap(image_begin, image_end, peb_begin, peb_end)) {
            return Win32ModuleRegistrationStatus::AddressConflict;
        }
    }

    if (modules_.size() >= kWin32MaximumMappedModules) {
        return Win32ModuleRegistrationStatus::CapacityExceeded;
    }

    const PeDataDirectory export_directory = image.info.export_directory;
    const bool export_directory_absent =
        export_directory.rva == 0U && export_directory.size == 0U;
    if ((!export_directory_absent &&
         (export_directory.rva == 0U || export_directory.size < 40U ||
          export_directory.rva >= image.info.image_size ||
          export_directory.size > image.info.image_size - export_directory.rva)) ||
        (!image.exports.empty() && export_directory_absent)) {
        return Win32ModuleRegistrationStatus::InvalidImage;
    }

    std::size_t current_export_count = 0U;
    for (const RegisteredModule& module : modules_) {
        current_export_count += module.exports.size() + module.export_name_count;
        if (EqualsAsciiCaseInsensitive(module.name.c_str(), module_name)) {
            return Win32ModuleRegistrationStatus::DuplicateName;
        }
        const std::uint64_t existing_begin = module.guest_base;
        const std::uint64_t existing_end = existing_begin + module.image_size;
        if (RangesOverlap(image_begin, image_end, existing_begin, existing_end)) {
            return Win32ModuleRegistrationStatus::AddressConflict;
        }
    }

    if (thunk_table_ != nullptr && thunk_table_->IsBuilt()) {
        const std::uint64_t thunk_begin = thunk_table_->GetGuestBase();
        const std::uint64_t thunk_end = thunk_begin + thunk_table_->GetMappedSize();
        if (RangesOverlap(image_begin, image_end, thunk_begin, thunk_end)) {
            return Win32ModuleRegistrationStatus::AddressConflict;
        }
    }

    std::set<std::uint32_t> ordinals;
    std::set<std::string> names;
    std::size_t module_name_count = 0U;
    try {
        if (image.exports.size() > kWin32MaximumExportsPerMappedModule ||
            current_export_count > kWin32MaximumMappedModuleExports -
                                      std::min(image.exports.size(),
                                               kWin32MaximumMappedModuleExports)) {
            return Win32ModuleRegistrationStatus::CapacityExceeded;
        }

        for (const PeExportSymbol& symbol : image.exports) {
            if (symbol.function_rva >= image.info.image_size ||
                !guest_memory->IsAddressMapped(
                    image.guest_base + symbol.function_rva, 1U) ||
                !ordinals.insert(symbol.ordinal).second) {
                return Win32ModuleRegistrationStatus::InvalidImage;
            }

            if (symbol.forwarded) {
                const std::uint64_t forwarder_begin = export_directory.rva;
                const std::uint64_t forwarder_end =
                    forwarder_begin + export_directory.size;
                if (symbol.forwarder.empty() ||
                    symbol.function_rva < forwarder_begin ||
                    symbol.function_rva >= forwarder_end ||
                    symbol.forwarder.size() >
                        kWin32MaximumModuleNameLength +
                            kWin32MaximumExportNameLength + 5U) {
                    return Win32ModuleRegistrationStatus::InvalidImage;
                }
                ParsedForwarder parsed_forwarder{};
                if (!ParseForwarder(symbol.forwarder, &parsed_forwarder)) {
                    return Win32ModuleRegistrationStatus::InvalidImage;
                }
            } else if (!symbol.forwarder.empty()) {
                return Win32ModuleRegistrationStatus::InvalidImage;
            }

            for (const std::string& name : symbol.names) {
                if (!IsValidExportName(name) || !names.insert(name).second) {
                    return Win32ModuleRegistrationStatus::InvalidImage;
                }
                ++module_name_count;
            }
        }

        if (module_name_count > kWin32MaximumExportsPerMappedModule ||
            module_name_count > kWin32MaximumMappedModuleExports -
                                    current_export_count - image.exports.size()) {
            return Win32ModuleRegistrationStatus::CapacityExceeded;
        }

        RegisteredModule module{};
        module.name = module_name;
        module.guest_base = image.guest_base;
        module.image_size = image.info.image_size;
        module.exports = image.exports;
        module.export_name_count = module_name_count;
        modules_.push_back(std::move(module));
    } catch (...) {
        return Win32ModuleRegistrationStatus::OutOfMemory;
    }

    if (process_peb_ != nullptr) {
        const Win32PebLoaderStatus loader_status =
            process_peb_->RegisterLoaderModule(
                module_name, image.guest_base, image.info.image_size,
                image.entry_point, image.info.timestamp);
        if (loader_status != Win32PebLoaderStatus::Success) {
            modules_.pop_back();
            switch (loader_status) {
                case Win32PebLoaderStatus::CapacityExceeded:
                    return Win32ModuleRegistrationStatus::CapacityExceeded;
                case Win32PebLoaderStatus::AddressConflict:
                    return Win32ModuleRegistrationStatus::AddressConflict;
                case Win32PebLoaderStatus::Success:
                    break;
                case Win32PebLoaderStatus::InvalidArgument:
                case Win32PebLoaderStatus::NotInitialized:
                case Win32PebLoaderStatus::AccessFailed:
                    return Win32ModuleRegistrationStatus::LoaderRegistryFailed;
            }
            return Win32ModuleRegistrationStatus::LoaderRegistryFailed;
        }
    }
    return Win32ModuleRegistrationStatus::Success;
}

bool Win32ModuleContext::UnregisterMappedModule(
    std::uint32_t module_handle) noexcept {
    const auto module = std::find_if(
        modules_.begin(), modules_.end(),
        [module_handle](const RegisteredModule& item) {
            return item.guest_base == module_handle;
        });
    if (module == modules_.end()) {
        if (thread_context_ != nullptr) {
            thread_context_->SetLastError(kWin32ErrorInvalidAddress);
        }
        return false;
    }
    if (process_peb_ != nullptr && process_peb_->IsInitialized() &&
        process_peb_->UnregisterLoaderModule(module_handle) !=
            Win32PebLoaderStatus::Success) {
        if (thread_context_ != nullptr) {
            thread_context_->SetLastError(kWin32ErrorInvalidAddress);
        }
        return false;
    }
    modules_.erase(module);
    return true;
}

std::size_t Win32ModuleContext::GetMappedModuleCount() const noexcept {
    return modules_.size();
}


Win32DependencyPlanStatus Win32ModuleContext::BuildDependencyLoadOrder(
    const PeMappedImage& root_image,
    const Win32DependencyImage* candidates,
    std::size_t candidate_count,
    std::vector<std::size_t>* out_load_order) const noexcept {
    constexpr std::size_t kMaximumImportsPerImage = 8192U;
    constexpr std::size_t kMaximumDependencyEdges = 65536U;
    if (process_peb_binding_lost_) {
        return Win32DependencyPlanStatus::ProcessPebBindingLost;
    }
    if (out_load_order == nullptr ||
        (candidate_count != 0U && candidates == nullptr)) {
        return Win32DependencyPlanStatus::InvalidArgument;
    }
    if (candidate_count > kWin32MaximumDependencyCandidates ||
        root_image.imports.size() > kMaximumImportsPerImage) {
        return Win32DependencyPlanStatus::CapacityExceeded;
    }

    try {

        const auto is_valid_pe32_dll = [](const PeMappedImage& image) noexcept {
            constexpr std::uint16_t kPeMachineI386 = 0x014cU;
            constexpr std::uint16_t kPeImageFileDll = 0x2000U;
            return image.guest_base != 0U &&
                   image.info.machine == kPeMachineI386 &&
                   (image.info.characteristics & kPeImageFileDll) != 0U &&
                   image.info.image_size != 0U &&
                   image.bytes.size() == image.info.image_size &&
                   image.info.headers_size != 0U &&
                   image.info.headers_size <= image.info.image_size;
        };
        if (!is_valid_pe32_dll(root_image)) {
            return Win32DependencyPlanStatus::InvalidArgument;
        }

        // Validate the supplied catalog before traversing it. Duplicate names
        // would make the dependency target ambiguous.
        for (std::size_t index = 0U; index < candidate_count; ++index) {
            const Win32DependencyImage& candidate = candidates[index];
            if (candidate.image == nullptr ||
                candidate.module_name.empty() ||
                candidate.module_name.size() > kWin32MaximumModuleNameLength ||
                candidate.module_name.find('\0') != std::string::npos ||
                !IsValidModuleName(candidate.module_name.c_str()) ||
                !is_valid_pe32_dll(*candidate.image) ||
                candidate.image->imports.size() > kMaximumImportsPerImage) {
                return Win32DependencyPlanStatus::InvalidArgument;
            }
            if (EqualsAsciiCaseInsensitive(candidate.module_name.c_str(),
                                            kWin32Kernel32LibraryName)) {
                return Win32DependencyPlanStatus::DuplicateModule;
            }
            for (std::size_t previous = 0U; previous < index; ++previous) {
                if (EqualsAsciiCaseInsensitive(
                        candidates[previous].module_name,
                        candidate.module_name)) {
                    return Win32DependencyPlanStatus::DuplicateModule;
                }
            }
        }

        const auto is_registered = [this](const std::string& name) noexcept {
            if (thunk_table_ != nullptr && thunk_table_->IsBuilt() &&
                EqualsAsciiCaseInsensitive(name.c_str(),
                                           kWin32Kernel32LibraryName)) {
                return true;
            }
            for (const RegisteredModule& module : modules_) {
                if (EqualsAsciiCaseInsensitive(module.name, name)) {
                    return true;
                }
            }
            return false;
        };

        const auto find_candidate = [candidates, candidate_count](
                                        const std::string& name) noexcept {
            for (std::size_t index = 0U; index < candidate_count; ++index) {
                if (EqualsAsciiCaseInsensitive(
                        candidates[index].module_name, name)) {
                    return index;
                }
            }
            return candidate_count;
        };

        // 0 = unseen, 1 = currently visiting, 2 = fully planned.
        std::vector<std::uint8_t> visit_state(candidate_count, 0U);
        std::vector<std::size_t> planned_order;
        planned_order.reserve(candidate_count);
        std::size_t dependency_edges = 0U;

        const auto visit = [&](auto&& self,
                               std::size_t candidate_index)
            -> Win32DependencyPlanStatus {
            if (visit_state[candidate_index] == 1U) {
                return Win32DependencyPlanStatus::CyclicDependency;
            }
            if (visit_state[candidate_index] == 2U) {
                return Win32DependencyPlanStatus::Success;
            }

            visit_state[candidate_index] = 1U;
            const PeMappedImage& image = *candidates[candidate_index].image;
            for (const PeImportSymbol& import : image.imports) {
                if (import.library_name.empty() ||
                    import.library_name.size() > kWin32MaximumModuleNameLength ||
                    import.library_name.find('\0') != std::string::npos ||
                    !IsValidModuleName(import.library_name.c_str())) {
                    return Win32DependencyPlanStatus::InvalidArgument;
                }
                if (is_registered(import.library_name)) {
                    continue;
                }

                if (++dependency_edges > kMaximumDependencyEdges) {
                    return Win32DependencyPlanStatus::CapacityExceeded;
                }
                const std::size_t dependency_index =
                    find_candidate(import.library_name);
                if (dependency_index == candidate_count) {
                    return Win32DependencyPlanStatus::MissingModule;
                }

                const Win32DependencyPlanStatus dependency_status =
                    self(self, dependency_index);
                if (dependency_status != Win32DependencyPlanStatus::Success) {
                    return dependency_status;
                }
            }

            visit_state[candidate_index] = 2U;
            planned_order.push_back(candidate_index);
            return Win32DependencyPlanStatus::Success;
        };

        for (const PeImportSymbol& import : root_image.imports) {
            if (import.library_name.empty() ||
                import.library_name.size() > kWin32MaximumModuleNameLength ||
                import.library_name.find('\0') != std::string::npos ||
                !IsValidModuleName(import.library_name.c_str())) {
                return Win32DependencyPlanStatus::InvalidArgument;
            }
            if (is_registered(import.library_name)) {
                continue;
            }

            if (++dependency_edges > kMaximumDependencyEdges) {
                return Win32DependencyPlanStatus::CapacityExceeded;
            }
            const std::size_t dependency_index =
                find_candidate(import.library_name);
            if (dependency_index == candidate_count) {
                return Win32DependencyPlanStatus::MissingModule;
            }

            const Win32DependencyPlanStatus dependency_status =
                visit(visit, dependency_index);
            if (dependency_status != Win32DependencyPlanStatus::Success) {
                return dependency_status;
            }
        }

        // Preserve the caller's previous plan on all failure paths.
        out_load_order->swap(planned_order);
        return Win32DependencyPlanStatus::Success;
    } catch (...) {
        return Win32DependencyPlanStatus::OutOfMemory;
    }
}


Win32DependencyLoadResult Win32ModuleContext::MapAndRegisterDependencies(
    const PeMappedImage& root_image,
    const Win32DependencyImage* candidates,
    std::size_t candidate_count,
    X86GuestMemory* guest_memory) noexcept {
    Win32DependencyLoadResult result{};
    if (thread_context_ == nullptr || guest_memory == nullptr ||
        (candidate_count != 0U && candidates == nullptr)) {
        result.status = Win32DependencyLoadStatus::InvalidArgument;
        return result;
    }

    std::vector<std::size_t> load_order;
    result.plan_status = BuildDependencyLoadOrder(
        root_image, candidates, candidate_count, &load_order);
    if (result.plan_status != Win32DependencyPlanStatus::Success) {
        if (result.plan_status == Win32DependencyPlanStatus::ProcessPebBindingLost) {
            result.status = Win32DependencyLoadStatus::ProcessPebBindingLost;
            thread_context_->SetLastError(kWin32ErrorInvalidAddress);
        } else {
            result.status = Win32DependencyLoadStatus::PlanFailed;
        }
        return result;
    }
    result.status = Win32DependencyLoadStatus::Success;

    std::size_t loaded_count = 0U;
    for (const std::size_t candidate_index : load_order) {
        const Win32DependencyImage& candidate = candidates[candidate_index];

        GuestMemoryError mapping_error = GuestMemoryError::None;
        try {
            mapping_error = MapPe32ImageIntoGuestMemory(
                *candidate.image, guest_memory);
        } catch (...) {
            // The mapper allocates its rollback list before mapping the first region.
            mapping_error = GuestMemoryError::OutOfMemory;
        }
        if (mapping_error != GuestMemoryError::None) {
            result.status = Win32DependencyLoadStatus::ImageMappingFailed;
            result.memory_error = mapping_error;
            result.failed_candidate_index = candidate_index;
            break;
        }

        result.registration_status = RegisterMappedModule(
            candidate.module_name.c_str(), *candidate.image, guest_memory);
        if (result.registration_status != Win32ModuleRegistrationStatus::Success) {
            result.status = Win32DependencyLoadStatus::ModuleRegistrationFailed;
            result.failed_candidate_index = candidate_index;
            // The current image was mapped but did not enter the registry.
            result.rollback_memory_error = UnmapPe32ImageFromGuestMemory(
                *candidate.image, guest_memory);
            break;
        }

        ++loaded_count;
    }

    result.loaded_module_count = loaded_count;
    if (result.status == Win32DependencyLoadStatus::Success) {
        return result;
    }

    // Roll back only modules registered by this transaction, in reverse load order.
    while (loaded_count != 0U) {
        const std::size_t candidate_index = load_order[--loaded_count];
        const PeMappedImage& image = *candidates[candidate_index].image;
        if (!UnregisterMappedModule(image.guest_base)) {
            // Keep its guest mapping intact if registry removal unexpectedly fails.
            result.rollback_registry_error = true;
            continue;
        }

        const GuestMemoryError unmap_error =
            UnmapPe32ImageFromGuestMemory(image, guest_memory);
        if (unmap_error != GuestMemoryError::None &&
            result.rollback_memory_error == GuestMemoryError::None) {
            result.rollback_memory_error = unmap_error;
        }
    }

    if (result.rollback_registry_error ||
        result.rollback_memory_error != GuestMemoryError::None) {
        result.status = Win32DependencyLoadStatus::RollbackFailed;
    }
    return result;
}

std::uint32_t Win32ModuleContext::GetModuleHandleA(
    const char* module_name) noexcept {
    if (process_peb_binding_lost_) {
        if (thread_context_ != nullptr) {
            thread_context_->SetLastError(kWin32ErrorInvalidAddress);
        }
        return 0U;
    }
    if (module_name == nullptr || module_name[0] == '\0') {
        if (thread_context_ != nullptr) {
            thread_context_->SetLastError(kWin32ErrorModuleNotFound);
        }
        return 0U;
    }

    if (thunk_table_ != nullptr && thunk_table_->IsBuilt() &&
        EqualsAsciiCaseInsensitive(module_name, kWin32Kernel32LibraryName)) {
        // kernel32 is represented by guest API thunks, not a mapped PE image.
        return thunk_table_->GetGuestBase();
    }

    for (const RegisteredModule& module : modules_) {
        if (EqualsAsciiCaseInsensitive(module.name.c_str(), module_name)) {
            return module.guest_base;
        }
    }

    if (thread_context_ != nullptr) {
        thread_context_->SetLastError(kWin32ErrorModuleNotFound);
    }
    return 0U;
}

bool Win32ModuleContext::ResolveProcedureAddress(
    std::uint32_t module_handle,
    bool by_ordinal,
    std::uint16_t ordinal,
    const char* function_name,
    std::uint32_t* out_guest_address) noexcept {
    if (out_guest_address == nullptr) {
        if (thread_context_ != nullptr) {
            thread_context_->SetLastError(kWin32ErrorInvalidParameter);
        }
        return false;
    }
    *out_guest_address = 0U;
    if (process_peb_binding_lost_) {
        if (thread_context_ != nullptr) {
            thread_context_->SetLastError(kWin32ErrorInvalidAddress);
        }
        return false;
    }

    constexpr std::size_t kMaximumForwarderDepth = 16U;
    struct ForwarderVisit {
        std::uint32_t module_handle = 0U;
        std::uint32_t ordinal = 0U;
    };
    std::array<ForwarderVisit, kMaximumForwarderDepth> visited{};
    std::size_t visited_count = 0U;

    std::uint32_t current_module_handle = module_handle;
    bool current_by_ordinal = by_ordinal;
    std::uint16_t current_ordinal = ordinal;
    std::string_view current_name =
        function_name != nullptr ? std::string_view(function_name)
                                 : std::string_view();

    const auto fail = [this, out_guest_address]() noexcept {
        *out_guest_address = 0U;
        if (thread_context_ != nullptr) {
            thread_context_->SetLastError(kWin32ErrorProcedureNotFound);
        }
        return false;
    };

    // Only modules already registered by the host are eligible forwarder targets.
    const auto find_forwarded_module = [this](std::string_view name) noexcept {
        if (thunk_table_ != nullptr && thunk_table_->IsBuilt() &&
            (EqualsAsciiCaseInsensitive(name, kWin32Kernel32LibraryName) ||
             EqualsAsciiCaseInsensitive(name, "kernel32"))) {
            return thunk_table_->GetGuestBase();
        }

        for (const RegisteredModule& module : modules_) {
            const std::string_view registered_name(module.name);
            if (EqualsAsciiCaseInsensitive(registered_name, name)) {
                return module.guest_base;
            }

            // Standard PE forwarders commonly omit the ".dll" suffix.
            if (name.find('.') == std::string_view::npos &&
                registered_name.size() == name.size() + 4U &&
                EqualsAsciiCaseInsensitive(registered_name.substr(0U, name.size()), name) &&
                EqualsAsciiCaseInsensitive(registered_name.substr(name.size()), ".dll")) {
                return module.guest_base;
            }
            if (name.size() > 4U &&
                EqualsAsciiCaseInsensitive(name.substr(name.size() - 4U), ".dll") &&
                registered_name.size() == name.size() - 4U &&
                EqualsAsciiCaseInsensitive(registered_name, name.substr(0U, name.size() - 4U))) {
                return module.guest_base;
            }
        }
        return 0U;
    };

    try {
        for (;;) {
            // kernel32 is represented by generated guest thunks, never host pointers.
            if (thunk_table_ != nullptr && thunk_table_->IsBuilt() &&
                current_module_handle == thunk_table_->GetGuestBase()) {
                const std::string terminated_name(current_name);
                const bool resolved = current_by_ordinal
                    ? thunk_table_->ResolveByOrdinal(
                          kWin32Kernel32LibraryName, current_ordinal,
                          out_guest_address)
                    : thunk_table_->ResolveByName(
                          kWin32Kernel32LibraryName, terminated_name.c_str(),
                          out_guest_address);
                if (!resolved || *out_guest_address == 0U) {
                    return fail();
                }
                return true;
            }

            const auto module = std::find_if(
                modules_.begin(), modules_.end(),
                [current_module_handle](const RegisteredModule& item) {
                    return item.guest_base == current_module_handle;
                });
            if (module == modules_.end()) {
                return fail();
            }

            const PeExportSymbol* resolved_symbol = nullptr;
            for (const PeExportSymbol& symbol : module->exports) {
                if (current_by_ordinal) {
                    if (symbol.ordinal == current_ordinal) {
                        resolved_symbol = &symbol;
                        break;
                    }
                } else {
                    for (const std::string& name : symbol.names) {
                        if (std::string_view(name) == current_name) {
                            resolved_symbol = &symbol;
                            break;
                        }
                    }
                    if (resolved_symbol != nullptr) {
                        break;
                    }
                }
            }

            if (resolved_symbol == nullptr) {
                return fail();
            }

            if (!resolved_symbol->forwarded) {
                const std::uint64_t guest_address =
                    static_cast<std::uint64_t>(module->guest_base) +
                    resolved_symbol->function_rva;
                if (guest_address == 0U ||
                    guest_address > std::numeric_limits<std::uint32_t>::max()) {
                    return fail();
                }
                *out_guest_address = static_cast<std::uint32_t>(guest_address);
                return true;
            }

            // Repeated (module, ordinal) pairs indicate a forwarding cycle.
            for (std::size_t index = 0U; index < visited_count; ++index) {
                if (visited[index].module_handle == current_module_handle &&
                    visited[index].ordinal == resolved_symbol->ordinal) {
                    return fail();
                }
            }
            if (visited_count >= kMaximumForwarderDepth) {
                return fail();
            }
            visited[visited_count++] =
                ForwarderVisit{current_module_handle, resolved_symbol->ordinal};

            ParsedForwarder forwarder{};
            if (!ParseForwarder(resolved_symbol->forwarder, &forwarder)) {
                return fail();
            }

            const std::uint32_t forwarded_module =
                find_forwarded_module(forwarder.module_name);
            if (forwarded_module == 0U) {
                return fail();
            }

            current_module_handle = forwarded_module;
            current_by_ordinal = forwarder.by_ordinal;
            current_ordinal = forwarder.ordinal;
            current_name = forwarder.function_name;
        }
    } catch (const std::bad_alloc&) {
        *out_guest_address = 0U;
        if (thread_context_ != nullptr) {
            thread_context_->SetLastError(kWin32ErrorNotEnoughMemory);
        }
        return false;
    } catch (const std::length_error&) {
        *out_guest_address = 0U;
        if (thread_context_ != nullptr) {
            thread_context_->SetLastError(kWin32ErrorNotEnoughMemory);
        }
        return false;
    } catch (...) {
        return fail();
    }
}


Win32MappedImportBindingResult Win32ModuleContext::BindMappedImageSetImports(
    PeMappedImage* const* images,
    std::size_t image_count,
    X86GuestMemory* guest_memory) noexcept {
    constexpr std::uint16_t kMachineI386 = 0x014cU;
    constexpr std::size_t kMaximumImportsPerImage = 8192U;

    Win32MappedImportBindingResult result{};
    if (thread_context_ == nullptr || guest_memory == nullptr ||
        images == nullptr || image_count == 0U ||
        image_count > kWin32MaximumMappedImportImages) {
        result.status = Win32MappedImportBindingStatus::InvalidArgument;
        return result;
    }
    if (process_peb_binding_lost_) {
        result.status = Win32MappedImportBindingStatus::ProcessPebBindingLost;
        if (thread_context_ != nullptr) {
            thread_context_->SetLastError(kWin32ErrorInvalidAddress);
        }
        return result;
    }

    struct PendingBinding {
        PeMappedImage* image = nullptr;
        std::uint32_t iat_rva = 0U;
        std::uint32_t guest_iat_address = 0U;
        std::uint32_t guest_target = 0U;
        std::array<std::uint8_t, 4U> previous_guest_value{};
    };

    try {
        std::set<PeMappedImage*> unique_images;
        std::set<std::uint32_t> unique_iat_slots;
        std::vector<PendingBinding> pending;
        RegisteredModuleImportContext context{this, guest_memory};
        std::size_t total_imports = 0U;

        // Validate every image and resolve/snapshot every IAT slot before writes.
        for (std::size_t image_index = 0U; image_index < image_count; ++image_index) {
            PeMappedImage* image = images[image_index];
            result.failed_image_index = image_index;
            result.failed_import_index = static_cast<std::size_t>(-1);

            if (image == nullptr || !unique_images.insert(image).second) {
                result.status = Win32MappedImportBindingStatus::InvalidArgument;
                return result;
            }
            const std::uint64_t image_end =
                static_cast<std::uint64_t>(image->guest_base) + image->info.image_size;
            if (image->guest_base == 0U ||
                image->info.machine != kMachineI386 ||
                image->info.image_size == 0U ||
                image->bytes.size() != image->info.image_size ||
                image->info.headers_size == 0U ||
                image->info.headers_size > image->info.image_size ||
                image_end > 0x100000000ULL ||
                !guest_memory->IsMapped(
                    image->guest_base, image->info.headers_size, kGuestMemoryRead) ||
                image->imports.size() > kMaximumImportsPerImage) {
                result.status = Win32MappedImportBindingStatus::InvalidImage;
                return result;
            }

            // Every dependency entry must refer to a module registered by this context.
            if (image_index != 0U) {
                const auto registered = std::find_if(
                    modules_.begin(), modules_.end(),
                    [image](const RegisteredModule& module) {
                        return module.guest_base == image->guest_base &&
                               module.image_size == image->info.image_size;
                    });
                if (registered == modules_.end()) {
                    result.status = Win32MappedImportBindingStatus::InvalidImage;
                    return result;
                }
            }

            // Reject overlapping image address ranges in the submitted image set.
            for (std::size_t previous_index = 0U;
                 previous_index < image_index;
                 ++previous_index) {
                const PeMappedImage* previous = images[previous_index];
                const std::uint64_t previous_end =
                    static_cast<std::uint64_t>(previous->guest_base) +
                    previous->info.image_size;
                if (static_cast<std::uint64_t>(image->guest_base) < previous_end &&
                    static_cast<std::uint64_t>(previous->guest_base) < image_end) {
                    result.status = Win32MappedImportBindingStatus::InvalidImage;
                    return result;
                }
            }

            if (image->imports.size() >
                kWin32MaximumMappedImportBindings - total_imports) {
                result.status = Win32MappedImportBindingStatus::CapacityExceeded;
                return result;
            }
            total_imports += image->imports.size();

            for (std::size_t import_index = 0U;
                 import_index < image->imports.size();
                 ++import_index) {
                result.failed_import_index = import_index;
                const PeImportSymbol& symbol = image->imports[import_index];
                if (symbol.library_name.empty() ||
                    symbol.library_name.size() > kWin32MaximumModuleNameLength ||
                    symbol.library_name.find('\0') != std::string::npos ||
                    !IsValidModuleName(symbol.library_name.c_str()) ||
                    (!symbol.by_ordinal &&
                     !IsValidExportName(symbol.function_name)) ||
                    (symbol.iat_rva & 3U) != 0U ||
                    symbol.iat_rva > image->bytes.size() ||
                    image->bytes.size() - symbol.iat_rva < sizeof(std::uint32_t)) {
                    result.status = Win32MappedImportBindingStatus::InvalidImage;
                    return result;
                }

                const std::uint64_t guest_iat =
                    static_cast<std::uint64_t>(image->guest_base) + symbol.iat_rva;
                if (guest_iat > std::numeric_limits<std::uint32_t>::max() ||
                    (guest_iat & 3U) != 0U ||
                    guest_iat + sizeof(std::uint32_t) > 0x100000000ULL) {
                    result.status = Win32MappedImportBindingStatus::InvalidImage;
                    return result;
                }
                const std::uint32_t guest_iat_address =
                    static_cast<std::uint32_t>(guest_iat);
                if (!unique_iat_slots.insert(guest_iat_address).second) {
                    result.status = Win32MappedImportBindingStatus::InvalidImage;
                    return result;
                }

                if (!guest_memory->IsAddressMapped(
                        guest_iat_address, sizeof(std::uint32_t))) {
                    result.status = Win32MappedImportBindingStatus::GuestMemoryAccessFailed;
                    result.memory_error = GuestMemoryError::Unmapped;
                    return result;
                }
                if (!guest_memory->IsMapped(
                        guest_iat_address, sizeof(std::uint32_t),
                        kGuestMemoryRead | kGuestMemoryWrite)) {
                    result.status = Win32MappedImportBindingStatus::GuestMemoryAccessFailed;
                    result.memory_error = GuestMemoryError::PermissionDenied;
                    return result;
                }

                PendingBinding binding{};
                binding.image = image;
                binding.iat_rva = symbol.iat_rva;
                binding.guest_iat_address = guest_iat_address;
                const GuestMemoryError read_error = guest_memory->ReadBytes(
                    guest_iat_address,
                    binding.previous_guest_value.data(),
                    binding.previous_guest_value.size());
                if (read_error != GuestMemoryError::None) {
                    result.status = Win32MappedImportBindingStatus::GuestMemoryAccessFailed;
                    result.memory_error = read_error;
                    return result;
                }

                const bool resolved = ResolveRegisteredModuleImport(
                    symbol.library_name.c_str(),
                    symbol.by_ordinal,
                    symbol.ordinal,
                    symbol.function_name.c_str(),
                    &binding.guest_target,
                    &context);
                if (!resolved || binding.guest_target == 0U) {
                    result.status = Win32MappedImportBindingStatus::ImportResolutionFailed;
                    result.pe_error = PeMapError::ImportResolutionFailed;
                    return result;
                }
                pending.push_back(binding);
            }
        }

        // Commit guest IAT values. On an unexpected write error, restore prior bytes.
        std::size_t committed_count = 0U;
        for (const PendingBinding& binding : pending) {
            std::array<std::uint8_t, 4U> replacement{};
            for (std::size_t byte = 0U; byte < replacement.size(); ++byte) {
                replacement[byte] = static_cast<std::uint8_t>(
                    (binding.guest_target >> (byte * 8U)) & 0xffU);
            }
            const GuestMemoryError write_error = guest_memory->WriteBytes(
                binding.guest_iat_address, replacement.data(), replacement.size());
            if (write_error != GuestMemoryError::None) {
                result.status = Win32MappedImportBindingStatus::GuestMemoryWriteFailed;
                result.memory_error = write_error;
                result.failed_image_index = static_cast<std::size_t>(
                    std::find(images, images + image_count, binding.image) - images);
                result.failed_import_index = static_cast<std::size_t>(
                    std::find_if(binding.image->imports.begin(),
                                 binding.image->imports.end(),
                                 [&binding](const PeImportSymbol& item) {
                                     return item.iat_rva == binding.iat_rva;
                                 }) - binding.image->imports.begin());
                break;
            }
            ++committed_count;
        }

        if (result.status == Win32MappedImportBindingStatus::GuestMemoryWriteFailed) {
            while (committed_count != 0U) {
                const PendingBinding& binding = pending[--committed_count];
                const GuestMemoryError rollback_error = guest_memory->WriteBytes(
                    binding.guest_iat_address,
                    binding.previous_guest_value.data(),
                    binding.previous_guest_value.size());
                if (rollback_error != GuestMemoryError::None &&
                    result.rollback_memory_error == GuestMemoryError::None) {
                    result.rollback_memory_error = rollback_error;
                }
            }
            if (result.rollback_memory_error != GuestMemoryError::None) {
                result.status = Win32MappedImportBindingStatus::RollbackFailed;
            }
            return result;
        }

        // The guest set is now fully committed; synchronize host-side image copies.
        for (const PendingBinding& binding : pending) {
            for (std::size_t byte = 0U; byte < sizeof(binding.guest_target); ++byte) {
                binding.image->bytes[binding.iat_rva + byte] =
                    static_cast<std::uint8_t>(
                        (binding.guest_target >> (byte * 8U)) & 0xffU);
            }
        }
        result.status = Win32MappedImportBindingStatus::Success;
        result.failed_image_index = static_cast<std::size_t>(-1);
        result.failed_import_index = static_cast<std::size_t>(-1);
        result.bound_import_count = pending.size();
        return result;
    } catch (...) {
        result.status = Win32MappedImportBindingStatus::OutOfMemory;
        result.pe_error = PeMapError::None;
        return result;
    }
}

PeMapError Win32ModuleContext::BindImports(
    PeMappedImage* image,
    const X86GuestMemory* guest_memory) noexcept {
    if (image == nullptr || guest_memory == nullptr) {
        return PeMapError::InvalidArgument;
    }
    if (process_peb_binding_lost_) {
        if (thread_context_ != nullptr) {
            thread_context_->SetLastError(kWin32ErrorInvalidAddress);
        }
        return PeMapError::ImportResolutionFailed;
    }

    RegisteredModuleImportContext context{this, guest_memory};
    try {
        return BindPe32Imports(image, &ResolveRegisteredModuleImport, &context);
    } catch (...) {
        // BindPe32Imports stages bindings before it mutates any IAT entry.
        return PeMapError::ImportResolutionFailed;
    }
}

void Win32ModuleContext::SetLastError(std::uint32_t error) noexcept {
    if (thread_context_ != nullptr) {
        thread_context_->SetLastError(error);
    }
}

bool Win32ModuleContext::IsProcessPebBindingLost() const noexcept {
    return process_peb_binding_lost_;
}

const char* Win32ModuleRegistrationStatusName(
    Win32ModuleRegistrationStatus status) noexcept {
    switch (status) {
        case Win32ModuleRegistrationStatus::Success: return "success";
        case Win32ModuleRegistrationStatus::InvalidArgument: return "invalid module registry argument";
        case Win32ModuleRegistrationStatus::InvalidImage: return "invalid mapped PE image or export metadata";
        case Win32ModuleRegistrationStatus::DuplicateName: return "module name is already registered";
        case Win32ModuleRegistrationStatus::AddressConflict: return "module guest address range conflicts with another mapping";
        case Win32ModuleRegistrationStatus::CapacityExceeded: return "mapped module registry capacity exceeded";
        case Win32ModuleRegistrationStatus::OutOfMemory: return "unable to allocate module registry metadata";
        case Win32ModuleRegistrationStatus::LoaderRegistryFailed: return "unable to update the process PEB loader registry";
        case Win32ModuleRegistrationStatus::ProcessPebBindingLost: return "process PEB binding was invalidated";
    }
    return "unknown module registration status";
}


const char* Win32DependencyPlanStatusName(
    Win32DependencyPlanStatus status) noexcept {
    switch (status) {
        case Win32DependencyPlanStatus::Success: return "success";
        case Win32DependencyPlanStatus::InvalidArgument: return "invalid dependency plan argument";
        case Win32DependencyPlanStatus::DuplicateModule: return "duplicate dependency module";
        case Win32DependencyPlanStatus::MissingModule: return "dependency module is missing";
        case Win32DependencyPlanStatus::CyclicDependency: return "cyclic DLL dependency is unsupported";
        case Win32DependencyPlanStatus::CapacityExceeded: return "dependency plan capacity exceeded";
        case Win32DependencyPlanStatus::OutOfMemory: return "unable to allocate dependency plan";
        case Win32DependencyPlanStatus::ProcessPebBindingLost: return "process PEB binding was invalidated";
    }
    return "unknown dependency plan status";
}

const char* Win32DependencyLoadStatusName(
    Win32DependencyLoadStatus status) noexcept {
    switch (status) {
        case Win32DependencyLoadStatus::Success: return "success";
        case Win32DependencyLoadStatus::InvalidArgument: return "invalid dependency load argument";
        case Win32DependencyLoadStatus::PlanFailed: return "dependency preflight failed";
        case Win32DependencyLoadStatus::ImageMappingFailed: return "dependency image mapping failed";
        case Win32DependencyLoadStatus::ModuleRegistrationFailed: return "dependency module registration failed";
        case Win32DependencyLoadStatus::RollbackFailed: return "dependency rollback failed";
        case Win32DependencyLoadStatus::ProcessPebBindingLost: return "process PEB binding was invalidated";
    }
    return "unknown dependency load status";
}
const char* Win32MappedImportBindingStatusName(
    Win32MappedImportBindingStatus status) noexcept {
    switch (status) {
        case Win32MappedImportBindingStatus::Success: return "success";
        case Win32MappedImportBindingStatus::InvalidArgument: return "invalid mapped import binding argument";
        case Win32MappedImportBindingStatus::InvalidImage: return "invalid mapped image or IAT metadata";
        case Win32MappedImportBindingStatus::CapacityExceeded: return "mapped import binding capacity exceeded";
        case Win32MappedImportBindingStatus::ImportResolutionFailed: return "one or more mapped imports could not be resolved";
        case Win32MappedImportBindingStatus::GuestMemoryAccessFailed: return "mapped IAT is not readable and writable guest memory";
        case Win32MappedImportBindingStatus::GuestMemoryWriteFailed: return "unable to commit mapped IAT writes";
        case Win32MappedImportBindingStatus::RollbackFailed: return "mapped IAT rollback failed";
        case Win32MappedImportBindingStatus::OutOfMemory: return "unable to allocate mapped import transaction";
        case Win32MappedImportBindingStatus::ProcessPebBindingLost: return "process PEB binding was invalidated";
    }
    return "unknown mapped import binding status";
}

Win32VirtualMemoryContext::Win32VirtualMemoryContext(
    X86GuestMemory* memory,
    Win32ThreadContext* thread_context,
    std::uint32_t arena_base,
    std::uint32_t arena_end) noexcept
    : memory_(memory),
      thread_context_(thread_context),
      arena_base_(arena_base),
      arena_end_(arena_end),
      next_candidate_(arena_base) {}

std::uint32_t Win32VirtualMemoryContext::Allocate(
    std::uint32_t requested_address,
    std::uint32_t size,
    std::uint32_t allocation_type,
    std::uint32_t protection) noexcept {
    if (memory_ == nullptr || thread_context_ == nullptr ||
        requested_address != 0U || size == 0U ||
        allocation_type != (kWin32MemReserve | kWin32MemCommit)) {
        if (thread_context_ != nullptr) {
            thread_context_->SetLastError(kWin32ErrorInvalidParameter);
        }
        return 0U;
    }

    GuestMemoryPermissions permissions = 0U;
    if (!DecodeWin32PageProtection(protection, &permissions)) {
        thread_context_->SetLastError(kWin32ErrorInvalidParameter);
        return 0U;
    }

    const std::uint64_t rounded_size =
        (static_cast<std::uint64_t>(size) + kGuestMemoryPageSize - 1U) &
        ~static_cast<std::uint64_t>(kGuestMemoryPageSize - 1U);
    if (rounded_size == 0U ||
        rounded_size > kWin32MaximumVirtualAllocationSize ||
        arena_base_ == 0U || arena_base_ >= arena_end_ ||
        (arena_base_ % 65536U) != 0U ||
        (arena_end_ % kGuestMemoryPageSize) != 0U) {
        thread_context_->SetLastError(kWin32ErrorNotEnoughMemory);
        return 0U;
    }

    constexpr std::uint32_t kAllocationGranularity = 65536U;
    const std::size_t maximum_attempts =
        static_cast<std::size_t>(
            (static_cast<std::uint64_t>(arena_end_) - arena_base_ +
             kAllocationGranularity - 1U) / kAllocationGranularity);

    std::uint32_t candidate = next_candidate_;
    if (candidate < arena_base_ || candidate >= arena_end_ ||
        (candidate % kAllocationGranularity) != 0U) {
        candidate = arena_base_;
    }

    for (std::size_t attempt = 0U; attempt < maximum_attempts; ++attempt) {
        const std::uint64_t candidate_end =
            static_cast<std::uint64_t>(candidate) + rounded_size;
        if (candidate_end <= arena_end_) {
            GuestMemoryError map_error = GuestMemoryError::None;
            try {
                map_error = memory_->MapZeroed(
                    candidate, static_cast<std::size_t>(rounded_size),
                    permissions);
            } catch (...) {
                thread_context_->SetLastError(kWin32ErrorNotEnoughMemory);
                return 0U;
            }

            if (map_error == GuestMemoryError::None) {
                try {
                    allocations_.push_back(
                        {candidate, static_cast<std::size_t>(rounded_size), protection});
                } catch (...) {
                    memory_->UnmapRegion(candidate);
                    thread_context_->SetLastError(kWin32ErrorNotEnoughMemory);
                    return 0U;
                }

                const std::uint64_t following =
                    candidate_end +
                    (kAllocationGranularity -
                     (candidate_end % kAllocationGranularity)) %
                        kAllocationGranularity;
                next_candidate_ = following >= arena_end_
                                      ? arena_base_
                                      : static_cast<std::uint32_t>(following);
                return candidate;
            }

            if (map_error != GuestMemoryError::Overlap) {
                thread_context_->SetLastError(kWin32ErrorNotEnoughMemory);
                return 0U;
            }
        }

        const std::uint64_t following =
            static_cast<std::uint64_t>(candidate) + kAllocationGranularity;
        candidate = following >= arena_end_
                        ? arena_base_
                        : static_cast<std::uint32_t>(following);
    }

    thread_context_->SetLastError(kWin32ErrorNotEnoughMemory);
    return 0U;
}

bool Win32VirtualMemoryContext::Release(std::uint32_t address,
                                        std::uint32_t size,
                                        std::uint32_t free_type) noexcept {
    if (memory_ == nullptr || thread_context_ == nullptr ||
        address == 0U || size != 0U || free_type != kWin32MemRelease) {
        if (thread_context_ != nullptr) {
            thread_context_->SetLastError(kWin32ErrorInvalidParameter);
        }
        return false;
    }

    const auto allocation = std::find_if(
        allocations_.begin(), allocations_.end(),
        [address](const Allocation& item) { return item.base == address; });
    if (allocation == allocations_.end()) {
        thread_context_->SetLastError(kWin32ErrorInvalidAddress);
        return false;
    }

    if (memory_->UnmapRange(address, allocation->size) != GuestMemoryError::None) {
        thread_context_->SetLastError(kWin32ErrorInvalidAddress);
        return false;
    }

    allocations_.erase(allocation);
    return true;
}

bool Win32VirtualMemoryContext::Protect(
    std::uint32_t address,
    std::uint32_t size,
    std::uint32_t protection,
    std::uint32_t* out_old_protection) noexcept {
    if (out_old_protection == nullptr) {
        if (thread_context_ != nullptr) {
            thread_context_->SetLastError(kWin32ErrorInvalidParameter);
        }
        return false;
    }
    // A failed protection change must not expose a stale previous value.
    *out_old_protection = 0U;
    if (memory_ == nullptr || thread_context_ == nullptr ||
        address == 0U || size == 0U) {
        if (thread_context_ != nullptr) {
            thread_context_->SetLastError(kWin32ErrorInvalidParameter);
        }
        return false;
    }

    GuestMemoryPermissions new_permissions = 0U;
    if (!DecodeWin32PageProtection(protection, &new_permissions)) {
        thread_context_->SetLastError(kWin32ErrorInvalidParameter);
        return false;
    }

    const std::uint64_t requested_end =
        static_cast<std::uint64_t>(address) + size;
    if (requested_end > 0x100000000ULL) {
        thread_context_->SetLastError(kWin32ErrorInvalidParameter);
        return false;
    }
    const std::uint64_t page_begin =
        static_cast<std::uint64_t>(address) &
        ~static_cast<std::uint64_t>(kGuestMemoryPageSize - 1U);
    const std::uint64_t page_end =
        (requested_end + kGuestMemoryPageSize - 1U) &
        ~static_cast<std::uint64_t>(kGuestMemoryPageSize - 1U);
    if (page_end <= page_begin || page_end > 0x100000000ULL) {
        thread_context_->SetLastError(kWin32ErrorInvalidParameter);
        return false;
    }

    const auto allocation = std::find_if(
        allocations_.begin(), allocations_.end(),
        [page_begin, page_end](const Allocation& item) {
            const std::uint64_t allocation_begin = item.base;
            const std::uint64_t allocation_end =
                allocation_begin + item.size;
            return page_begin >= allocation_begin &&
                   page_end <= allocation_end;
        });
    if (allocation == allocations_.end()) {
        thread_context_->SetLastError(kWin32ErrorInvalidAddress);
        return false;
    }

    GuestMemoryPermissions previous_permissions = 0U;
    const GuestMemoryError protect_error = memory_->ProtectRange(
        static_cast<std::uint32_t>(page_begin),
        static_cast<std::size_t>(page_end - page_begin),
        new_permissions,
        &previous_permissions);
    if (protect_error != GuestMemoryError::None) {
        thread_context_->SetLastError(
            protect_error == GuestMemoryError::OutOfMemory
                ? kWin32ErrorNotEnoughMemory
                : (protect_error == GuestMemoryError::Unmapped
                       ? kWin32ErrorInvalidAddress
                       : kWin32ErrorInvalidParameter));
        return false;
    }

    if (!EncodeWin32PageProtection(previous_permissions, out_old_protection)) {
        // All regions from this managed arena must use one of the supported PAGE_* mappings.
        thread_context_->SetLastError(kWin32ErrorInvalidParameter);
        return false;
    }
    return true;
}

bool Win32VirtualMemoryContext::Query(
    std::uint32_t address,
    Win32MemoryBasicInformation* out_information) noexcept {
    if (out_information == nullptr) {
        if (thread_context_ != nullptr) {
            thread_context_->SetLastError(kWin32ErrorInvalidParameter);
        }
        return false;
    }
    // A failed query must not preserve stale region metadata.
    *out_information = Win32MemoryBasicInformation{};
    if (memory_ == nullptr || thread_context_ == nullptr || address == 0U) {
        if (thread_context_ != nullptr) {
            thread_context_->SetLastError(kWin32ErrorInvalidParameter);
        }
        return false;
    }

    const auto allocation = std::find_if(
        allocations_.begin(), allocations_.end(),
        [address](const Allocation& item) {
            const std::uint64_t begin = item.base;
            const std::uint64_t end = begin + item.size;
            return address >= begin && static_cast<std::uint64_t>(address) < end;
        });
    if (allocation == allocations_.end()) {
        thread_context_->SetLastError(kWin32ErrorInvalidAddress);
        return false;
    }

    const std::uint64_t allocation_begin = allocation->base;
    const std::uint64_t allocation_end =
        allocation_begin + allocation->size;

    GuestMemoryRegionInfo containing_region{};
    bool region_found = false;
    for (std::size_t index = 0U; index < memory_->GetRegionCount(); ++index) {
        GuestMemoryRegionInfo candidate{};
        if (!memory_->GetRegionInfo(index, &candidate)) {
            continue;
        }
        const std::uint64_t candidate_begin = candidate.base;
        const std::uint64_t candidate_end =
            candidate_begin + candidate.size;
        if (address >= candidate_begin &&
            static_cast<std::uint64_t>(address) < candidate_end &&
            candidate_begin >= allocation_begin &&
            candidate_end <= allocation_end) {
            containing_region = candidate;
            region_found = true;
            break;
        }
    }
    if (!region_found) {
        thread_context_->SetLastError(kWin32ErrorInvalidAddress);
        return false;
    }

    // VirtualQuery coalesces adjacent committed regions with identical attributes.
    std::uint64_t region_begin = containing_region.base;
    std::uint64_t region_end =
        region_begin + containing_region.size;
    const GuestMemoryPermissions permissions = containing_region.permissions;

    bool expanded = true;
    while (expanded) {
        expanded = false;
        for (std::size_t index = 0U; index < memory_->GetRegionCount(); ++index) {
            GuestMemoryRegionInfo candidate{};
            if (!memory_->GetRegionInfo(index, &candidate) ||
                candidate.permissions != permissions ||
                candidate.base < allocation_begin) {
                continue;
            }
            const std::uint64_t candidate_begin = candidate.base;
            const std::uint64_t candidate_end =
                candidate_begin + candidate.size;
            if (candidate_end == region_begin &&
                candidate_end <= allocation_end) {
                region_begin = candidate_begin;
                expanded = true;
                break;
            }
        }
    }

    expanded = true;
    while (expanded) {
        expanded = false;
        for (std::size_t index = 0U; index < memory_->GetRegionCount(); ++index) {
            GuestMemoryRegionInfo candidate{};
            if (!memory_->GetRegionInfo(index, &candidate) ||
                candidate.permissions != permissions) {
                continue;
            }
            const std::uint64_t candidate_begin = candidate.base;
            const std::uint64_t candidate_end =
                candidate_begin + candidate.size;
            if (candidate_begin == region_end &&
                candidate_begin >= allocation_begin &&
                candidate_end <= allocation_end) {
                region_end = candidate_end;
                expanded = true;
                break;
            }
        }
    }

    std::uint32_t protection = 0U;
    if (!EncodeWin32PageProtection(permissions, &protection) ||
        region_begin < allocation_begin || region_end > allocation_end ||
        region_end <= region_begin) {
        thread_context_->SetLastError(kWin32ErrorInvalidAddress);
        return false;
    }

    Win32MemoryBasicInformation information{};
    information.base_address = static_cast<std::uint32_t>(region_begin);
    information.allocation_base = allocation->base;
    information.allocation_protect = allocation->allocation_protect;
    information.region_size = static_cast<std::uint32_t>(
        region_end - region_begin);
    information.state = kWin32MemCommit;
    information.protect = protection;
    information.type = kWin32MemPrivate;
    *out_information = information;
    return true;
}

void Win32VirtualMemoryContext::SetLastError(std::uint32_t error) noexcept {
    if (thread_context_ != nullptr) {
        thread_context_->SetLastError(error);
    }
}

std::size_t Win32VirtualMemoryContext::GetAllocationCount() const noexcept {
    return allocations_.size();
}

Win32ApiRegistrationResult RegisterWin32Kernel32BaseApis(
    GuestApiThunkTable* thunk_table,
    GuestApiDispatcher* dispatcher,
    Win32ThreadContext* thread_context,
    Win32ProcessContext* process_context,
    Win32VirtualMemoryContext* virtual_memory_context,
    Win32ModuleContext* module_context,
    Win32DynamicTlsApiContext* dynamic_tls_api_context) {
    Win32ApiRegistrationResult result{};
    if (thunk_table == nullptr || dispatcher == nullptr ||
        thread_context == nullptr || process_context == nullptr ||
        virtual_memory_context == nullptr || module_context == nullptr ||
        !module_context->IsBoundTo(thunk_table, thread_context) ||
        (dynamic_tls_api_context != nullptr &&
         (dynamic_tls_api_context->manager == nullptr ||
          dynamic_tls_api_context->thread_context != thread_context ||
          !dynamic_tls_api_context->manager->IsThreadRegistered(thread_context)))) {
        result.status = Win32ApiRegistrationStatus::InvalidArgument;
        return result;
    }

    if (thunk_table->IsBuilt() || thunk_table->GetThunkCount() != 0U ||
        dispatcher->GetHandlerCount() != 0U) {
        result.status = Win32ApiRegistrationStatus::TablesNotEmpty;
        return result;
    }

    const ApiDefinition base_apis[] = {
        {"GetLastError", kNoArguments, &HandleGetLastError, thread_context},
        {"SetLastError", kOneArgument, &HandleSetLastError, thread_context},
        {"lstrlenA", kOneArgument, &HandleLstrlenA, nullptr},
        {"lstrlenW", kOneArgument, &HandleLstrlenW, nullptr},
        {"GetCurrentProcessId", kNoArguments, &HandleGetCurrentProcessId, process_context},
        {"GetCurrentThreadId", kNoArguments, &HandleGetCurrentThreadId, thread_context},
        {"GetCurrentProcess", kNoArguments, &HandleGetCurrentProcess, nullptr},
        {"GetCurrentThread", kNoArguments, &HandleGetCurrentThread, nullptr},
        {"GetTickCount", kNoArguments, &HandleGetTickCount, process_context},
        {"IsDebuggerPresent", kNoArguments, &HandleIsDebuggerPresent, process_context},
        {"VirtualAlloc", kFourArguments, &HandleVirtualAlloc, virtual_memory_context},
        {"VirtualFree", kThreeArguments, &HandleVirtualFree, virtual_memory_context},
        {"VirtualProtect", kFourArguments, &HandleVirtualProtect, virtual_memory_context},
        {"VirtualQuery", kThreeArguments, &HandleVirtualQuery, virtual_memory_context},
        {"GetModuleHandleA", kOneArgument, &HandleGetModuleHandleA, module_context},
        {"GetProcAddress", kTwoArguments, &HandleGetProcAddress, module_context},
    };
    const ApiDefinition dynamic_tls_apis[] = {
        {"TlsAlloc", kNoArguments, &HandleTlsAlloc, dynamic_tls_api_context},
        {"TlsFree", kOneArgument, &HandleTlsFree, dynamic_tls_api_context},
        {"TlsGetValue", kOneArgument, &HandleTlsGetValue, dynamic_tls_api_context},
        {"TlsSetValue", kTwoArguments, &HandleTlsSetValue, dynamic_tls_api_context},
    };
    const std::size_t base_api_count = sizeof(base_apis) / sizeof(base_apis[0]);
    const std::size_t dynamic_tls_api_count = sizeof(dynamic_tls_apis) / sizeof(dynamic_tls_apis[0]);
    const std::size_t api_count = base_api_count +
        (dynamic_tls_api_context != nullptr ? dynamic_tls_api_count : 0U);
    const auto get_api = [&](std::size_t index) -> const ApiDefinition& {
        return index < base_api_count ? base_apis[index]
                                      : dynamic_tls_apis[index - base_api_count];
    };

    for (std::size_t index = 0U; index < api_count; ++index) {
        const ApiDefinition& api = get_api(index);
        result.thunk_error = thunk_table->AddByName(
            kWin32Kernel32LibraryName,
            api.function_name,
            GuestApiCallingConvention::Stdcall,
            api.argument_bytes);
        if (result.thunk_error != GuestApiThunkError::None) {
            result.status = Win32ApiRegistrationStatus::ThunkRegistrationFailed;
            return result;
        }
    }

    for (std::size_t index = 0U; index < api_count; ++index) {
        const ApiDefinition& api = get_api(index);
        result.dispatcher_error = dispatcher->AddHandlerByName(
            kWin32Kernel32LibraryName,
            api.function_name,
            GuestApiCallingConvention::Stdcall,
            api.argument_bytes,
            api.handler,
            api.user_data);
        if (result.dispatcher_error != GuestApiDispatcherError::None) {
            result.status =
                Win32ApiRegistrationStatus::DispatcherRegistrationFailed;
            return result;
        }
        ++result.registered_api_count;
    }

    result.status = Win32ApiRegistrationStatus::Success;
    return result;
}

const char* Win32ApiRegistrationStatusName(
    Win32ApiRegistrationStatus status) noexcept {
    switch (status) {
        case Win32ApiRegistrationStatus::Success:
            return "success";
        case Win32ApiRegistrationStatus::InvalidArgument:
            return "invalid Win32 API registration argument";
        case Win32ApiRegistrationStatus::TablesNotEmpty:
            return "Win32 API registration requires empty thunk and dispatcher tables";
        case Win32ApiRegistrationStatus::ThunkRegistrationFailed:
            return "failed to register a Win32 API thunk";
        case Win32ApiRegistrationStatus::DispatcherRegistrationFailed:
            return "failed to register a Win32 API handler";
    }
    return "unknown Win32 API registration status";
}

}  // namespace aml_asi
