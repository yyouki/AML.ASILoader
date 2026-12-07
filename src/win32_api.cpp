#include "aml_asi/win32_api.h"

#include <algorithm>
#include <limits>
#include <set>
#include <string>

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

bool IsValidExportName(const std::string& name) noexcept {
    if (name.empty() || name.size() > kWin32MaximumExportNameLength) {
        return false;
    }
    for (unsigned char value : name) {
        if (value == 0U || value < 0x20U || value > 0x7eU) {
            return false;
        }
    }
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
    thread_context->SetLastError(error);
    *out_return_value = 0U;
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
    if (context.ReadGuestAnsiString(module_name_address,
                                    &module_name,
                                    kMaximumGuestApiStringCodeUnits) !=
        GuestApiStringReadError::None) {
        modules->SetLastError(kWin32ErrorInvalidParameter);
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
    if (context.ReadGuestAnsiString(
            procedure_identifier,
            &function_name,
            kMaximumGuestApiStringCodeUnits) != GuestApiStringReadError::None) {
        modules->SetLastError(kWin32ErrorInvalidParameter);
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
    return last_error_;
}

void Win32ThreadContext::SetLastError(std::uint32_t error) noexcept {
    last_error_ = error;
}

std::uint32_t Win32ThreadContext::GetThreadId() const noexcept {
    return thread_id_;
}

Win32ModuleContext::Win32ModuleContext(
    GuestApiThunkTable* thunk_table,
    Win32ThreadContext* thread_context) noexcept
    : thunk_table_(thunk_table),
      thread_context_(thread_context) {}

bool Win32ModuleContext::IsBoundTo(
    const GuestApiThunkTable* thunk_table,
    const Win32ThreadContext* thread_context) const noexcept {
    return thunk_table_ == thunk_table && thread_context_ == thread_context &&
           thunk_table_ != nullptr && thread_context_ != nullptr;
}

Win32ModuleRegistrationStatus Win32ModuleContext::RegisterMappedModule(
    const char* module_name,
    const PeMappedImage& image,
    const X86GuestMemory* guest_memory) noexcept {
    if (thread_context_ == nullptr || guest_memory == nullptr ||
        !IsValidModuleName(module_name)) {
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
        !guest_memory->IsAddressMapped(image.guest_base, image.info.headers_size)) {
        return Win32ModuleRegistrationStatus::InvalidImage;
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
                    symbol.forwarder.size() > kWin32MaximumExportNameLength) {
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
    modules_.erase(module);
    return true;
}

std::size_t Win32ModuleContext::GetMappedModuleCount() const noexcept {
    return modules_.size();
}

std::uint32_t Win32ModuleContext::GetModuleHandleA(
    const char* module_name) noexcept {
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

    if (thunk_table_ != nullptr && thunk_table_->IsBuilt() &&
        module_handle == thunk_table_->GetGuestBase()) {
        const bool resolved = by_ordinal
            ? thunk_table_->ResolveByOrdinal(
                  kWin32Kernel32LibraryName, ordinal, out_guest_address)
            : thunk_table_->ResolveByName(
                  kWin32Kernel32LibraryName, function_name, out_guest_address);
        if (!resolved) {
            *out_guest_address = 0U;
            if (thread_context_ != nullptr) {
                thread_context_->SetLastError(kWin32ErrorProcedureNotFound);
            }
            return false;
        }
        return true;
    }

    const auto module = std::find_if(
        modules_.begin(), modules_.end(),
        [module_handle](const RegisteredModule& item) {
            return item.guest_base == module_handle;
        });
    if (module == modules_.end()) {
        if (thread_context_ != nullptr) {
            thread_context_->SetLastError(kWin32ErrorProcedureNotFound);
        }
        return false;
    }

    const PeExportSymbol* resolved_symbol = nullptr;
    for (const PeExportSymbol& symbol : module->exports) {
        if (by_ordinal) {
            if (symbol.ordinal == ordinal) {
                resolved_symbol = &symbol;
                break;
            }
        } else {
            for (const std::string& name : symbol.names) {
                if (function_name != nullptr && name == function_name) {
                    resolved_symbol = &symbol;
                    break;
                }
            }
            if (resolved_symbol != nullptr) {
                break;
            }
        }
    }

    if (resolved_symbol == nullptr || resolved_symbol->forwarded) {
        if (thread_context_ != nullptr) {
            thread_context_->SetLastError(kWin32ErrorProcedureNotFound);
        }
        return false;
    }

    const std::uint64_t guest_address =
        static_cast<std::uint64_t>(module->guest_base) +
        resolved_symbol->function_rva;
    if (guest_address == 0U ||
        guest_address > std::numeric_limits<std::uint32_t>::max()) {
        if (thread_context_ != nullptr) {
            thread_context_->SetLastError(kWin32ErrorProcedureNotFound);
        }
        return false;
    }

    *out_guest_address = static_cast<std::uint32_t>(guest_address);
    return true;
}


PeMapError Win32ModuleContext::BindImports(
    PeMappedImage* image,
    const X86GuestMemory* guest_memory) noexcept {
    if (image == nullptr || guest_memory == nullptr) {
        return PeMapError::InvalidArgument;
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
    }
    return "unknown module registration status";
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
    if (memory_ == nullptr || thread_context_ == nullptr ||
        address == 0U || size == 0U || out_old_protection == nullptr) {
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
    if (memory_ == nullptr || thread_context_ == nullptr ||
        address == 0U || out_information == nullptr) {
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
    Win32ModuleContext* module_context) {
    Win32ApiRegistrationResult result{};
    if (thunk_table == nullptr || dispatcher == nullptr ||
        thread_context == nullptr || process_context == nullptr ||
        virtual_memory_context == nullptr || module_context == nullptr ||
        !module_context->IsBoundTo(thunk_table, thread_context)) {
        result.status = Win32ApiRegistrationStatus::InvalidArgument;
        return result;
    }

    if (thunk_table->IsBuilt() || thunk_table->GetThunkCount() != 0U ||
        dispatcher->GetHandlerCount() != 0U) {
        result.status = Win32ApiRegistrationStatus::TablesNotEmpty;
        return result;
    }

    const ApiDefinition apis[] = {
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

    for (const ApiDefinition& api : apis) {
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

    for (const ApiDefinition& api : apis) {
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
