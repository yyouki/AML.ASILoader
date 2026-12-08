#include "aml_asi/pe_process.h"
#include "aml_asi/win32_api.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <limits>
#include <new>

namespace aml_asi {
namespace {

constexpr std::uint32_t kWin32Teb32ExceptionListOffset = 0x00U;
constexpr std::uint32_t kWin32Teb32StackBaseOffset = 0x04U;
constexpr std::uint32_t kWin32Teb32StackLimitOffset = 0x08U;
constexpr std::uint32_t kWin32Teb32SubsystemTibOffset = 0x0cU;
constexpr std::uint32_t kWin32Teb32FiberDataOffset = 0x10U;
constexpr std::uint32_t kWin32Teb32ArbitraryUserPointerOffset = 0x14U;
constexpr std::uint32_t kWin32Teb32EnvironmentPointerOffset = 0x1cU;
constexpr std::uint32_t kWin32Teb32ActiveRpcHandleOffset = 0x28U;
constexpr std::size_t kWin32Teb32PrefixSize = 0x38U;
constexpr std::uint16_t kWin32Teb32FsAttributes = 0x04f3U;
// Reserve a bounded guest address range for lazily allocated expansion arrays.
// Existing image/stack/heap mappings are skipped by MapZeroed's overlap check.
constexpr std::uint32_t kTlsExpansionArenaBase = 0x7E000000U;
constexpr std::uint32_t kTlsExpansionArenaEnd = 0x7F000000U;

bool IsValidGuestRange(std::uint32_t base, std::uint32_t size) noexcept {
    return base != 0U && size != 0U &&
           static_cast<std::uint64_t>(base) + size <= 0x100000000ULL;
}

bool RangesOverlap(std::uint64_t first_begin,
                   std::uint64_t first_end,
                   std::uint64_t second_begin,
                   std::uint64_t second_end) noexcept {
    return first_begin < second_end && second_begin < first_end;
}

void StoreU32(std::uint32_t value, std::uint8_t* output) noexcept {
    output[0] = static_cast<std::uint8_t>(value & 0xffU);
    output[1] = static_cast<std::uint8_t>((value >> 8U) & 0xffU);
    output[2] = static_cast<std::uint8_t>((value >> 16U) & 0xffU);
    output[3] = static_cast<std::uint8_t>((value >> 24U) & 0xffU);
}

std::uint32_t LoadU32(const std::uint8_t* input) noexcept {
    return static_cast<std::uint32_t>(input[0]) |
           (static_cast<std::uint32_t>(input[1]) << 8U) |
           (static_cast<std::uint32_t>(input[2]) << 16U) |
           (static_cast<std::uint32_t>(input[3]) << 24U);
}

bool IsStackRangeValid(std::uint32_t stack_base,
                       std::uint32_t stack_limit) noexcept {
    // Windows x86 stacks grow down: StackLimit must be below StackBase.
    return stack_limit != 0U && stack_base > stack_limit;
}

}  // namespace

Win32PebContext::Win32PebContext(
    X86GuestMemory* memory, std::uint32_t peb_address,
    std::uint32_t image_base, bool debugger_present) noexcept
    : memory_(memory),
      peb_address_(peb_address),
      image_base_(image_base),
      debugger_present_(debugger_present) {}

Win32PebContext::~Win32PebContext() {
    // Host-side registries may outlive the PEB object; invalidate their
    // reciprocal bindings before releasing the guest mapping.
    if (module_context_ != nullptr) {
        Win32ModuleContext* context = module_context_;
        module_context_ = nullptr;
        context->OnProcessPebDestroyed(this);
    }
    if (load_session_ != nullptr) {
        Pe32DllLoadSession* session = load_session_;
        load_session_ = nullptr;
        session->OnProcessPebDestroyed(this);
    }

    // A tracked TEB may outlive the PEB object. Invalidate its host binding
    // before the final mapping cleanup so later TEB teardown cannot dereference
    // a stale PEB pointer.
    for (Win32TebContext* teb : teb_references_) {
        if (teb != nullptr) teb->OnProcessPebDestroyed(this);
    }
    teb_references_ = {};

    // A manager may outlive the PEB object; invalidate its binding before the
    // final mapping cleanup so later calls fail closed instead of using a stale pointer.
    if (dynamic_tls_manager_ != nullptr) {
        Win32DynamicTlsManager* manager = dynamic_tls_manager_;
        dynamic_tls_manager_ = nullptr;
        manager->OnProcessPebDestroyed(this);
    }

    // Callers must keep the PEB alive until registered modules are unloaded.
    // Destruction is the final ownership boundary, so release the mapping even
    // when explicit Destroy() would reject the still-populated module registry.
    initialized_ = false;
    if (mapped_ && memory_ != nullptr &&
        memory_->UnmapRange(peb_address_, kWin32Peb32MappingSize) ==
            GuestMemoryError::None) {
        mapped_ = false;
        loader_modules_ = {};
        teb_references_ = {};
    }
}

Win32PebStatus Win32PebContext::Initialize() noexcept {
    if (initialized_) return Win32PebStatus::AlreadyInitialized;
    if (mapped_) return Win32PebStatus::UnmapFailed;
    if (memory_ == nullptr || peb_address_ == 0U ||
        (peb_address_ & (kGuestMemoryPageSize - 1U)) != 0U ||
        static_cast<std::uint64_t>(peb_address_) +
            kWin32Peb32MappingSize > 0x100000000ULL) {
        return Win32PebStatus::InvalidArgument;
    }

    const auto permissions = kGuestMemoryRead | kGuestMemoryWrite;
    if (memory_->MapZeroed(peb_address_, kWin32Peb32MappingSize,
                           permissions) != GuestMemoryError::None) {
        return Win32PebStatus::MappingFailed;
    }
    mapped_ = true;
    loader_modules_ = {};
    teb_references_ = {};

    // PEB fields point to bounded RTL_BITMAP descriptors in the owned metadata page.
    constexpr std::uint32_t kBitmapDescriptorSize = 8U;
    const std::uint32_t main_descriptor =
        peb_address_ + kWin32Peb32BitmapDescriptorPageOffset;
    const std::uint32_t expansion_descriptor =
        main_descriptor + kBitmapDescriptorSize;
    const std::uint32_t loader_data_address =
        peb_address_ + kWin32Peb32LoaderDataOffset;
    std::uint8_t peb_fields[4U]{};
    const std::uint8_t being_debugged = static_cast<std::uint8_t>(
        debugger_present_ ? 1U : 0U);
    std::uint8_t descriptor[2U * kBitmapDescriptorSize]{};
    std::array<std::uint8_t, kWin32PebLdrData32Size> loader_data{};

    StoreU32(static_cast<std::uint32_t>(kWin32Peb32TlsBitmapCount),
             descriptor);
    StoreU32(peb_address_ + kWin32Peb32TlsBitmapBitsOffset,
             descriptor + sizeof(std::uint32_t));
    StoreU32(static_cast<std::uint32_t>(kWin32Peb32TlsExpansionBitmapCount),
             descriptor + kBitmapDescriptorSize);
    StoreU32(peb_address_ + kWin32Peb32TlsExpansionBitmapBitsOffset,
             descriptor + kBitmapDescriptorSize + sizeof(std::uint32_t));

    // Create an initialized PEB_LDR_DATA32 with empty circular list heads.
    // Module records are linked by a later loader-registry integration layer.
    StoreU32(kWin32PebLdrData32Size,
             loader_data.data() + kWin32PebLdrData32LengthOffset);
    loader_data[kWin32PebLdrData32InitializedOffset] = 1U;
    const std::uint32_t list_offsets[] = {
        kWin32PebLdrData32InLoadOrderListOffset,
        kWin32PebLdrData32InMemoryOrderListOffset,
        kWin32PebLdrData32InInitializationOrderListOffset,
    };
    for (const std::uint32_t list_offset : list_offsets) {
        const std::uint32_t head_address = loader_data_address + list_offset;
        StoreU32(head_address, loader_data.data() + list_offset);
        StoreU32(head_address, loader_data.data() + list_offset +
                                      sizeof(std::uint32_t));
    }

    std::uint8_t word[sizeof(std::uint32_t)]{};
    StoreU32(1U, word);  // Reserve PEB TLS index zero in the primary bitmap.

    bool write_ok =
        memory_->WriteBytes(peb_address_ + kWin32Peb32BeingDebuggedOffset,
                            &being_debugged, sizeof(being_debugged)) ==
            GuestMemoryError::None;
    StoreU32(image_base_, peb_fields);
    write_ok = write_ok &&
        memory_->WriteBytes(peb_address_ + kWin32Peb32ImageBaseAddressOffset,
                            peb_fields, sizeof(peb_fields)) ==
            GuestMemoryError::None;
    StoreU32(loader_data_address, peb_fields);
    write_ok = write_ok &&
        memory_->WriteBytes(peb_address_ + kWin32Peb32LdrDataPointerOffset,
                            peb_fields, sizeof(peb_fields)) ==
            GuestMemoryError::None;
    write_ok = write_ok &&
        memory_->WriteBytes(loader_data_address, loader_data.data(),
                            loader_data.size()) == GuestMemoryError::None;
    StoreU32(0U, peb_fields);
    write_ok = write_ok &&
        memory_->WriteBytes(peb_address_ + kWin32Peb32TlsExpansionCounterOffset,
                            peb_fields, sizeof(peb_fields)) ==
            GuestMemoryError::None;
    StoreU32(main_descriptor, peb_fields);
    write_ok = write_ok &&
        memory_->WriteBytes(peb_address_ + kWin32Peb32TlsBitmapOffset,
                            peb_fields, sizeof(peb_fields)) ==
            GuestMemoryError::None;
    write_ok = write_ok &&
        memory_->WriteBytes(peb_address_ + kWin32Peb32TlsBitmapBitsOffset,
                            word, sizeof(word)) == GuestMemoryError::None;
    StoreU32(expansion_descriptor, peb_fields);
    write_ok = write_ok &&
        memory_->WriteBytes(
            peb_address_ + kWin32Peb32TlsExpansionBitmapOffset,
            peb_fields, sizeof(peb_fields)) == GuestMemoryError::None;
    write_ok = write_ok &&
        memory_->WriteBytes(main_descriptor, descriptor,
                            sizeof(descriptor)) == GuestMemoryError::None;

    if (!write_ok) {
        if (memory_->UnmapRegion(peb_address_) == GuestMemoryError::None) {
            mapped_ = false;
            return Win32PebStatus::InitializationWriteFailed;
        }
        return Win32PebStatus::UnmapFailed;
    }
    initialized_ = true;
    return Win32PebStatus::Success;
}

Win32PebStatus Win32PebContext::Destroy() noexcept {
    if (!mapped_ && !initialized_) return Win32PebStatus::NotInitialized;

    // Keep loader metadata alive until every module has been unregistered.
    for (const LoaderModuleRecord& module : loader_modules_) {
        if (module.used) return Win32PebStatus::ModulesStillRegistered;
    }
    // A live TEB still contains TEB.ProcessEnvironmentBlock after DLL unload.
    for (const Win32TebContext* teb : teb_references_) {
        if (teb != nullptr) return Win32PebStatus::TebsStillRegistered;
    }
    if (dynamic_tls_manager_ != nullptr) {
        return Win32PebStatus::TlsManagerStillBound;
    }
    if (module_context_ != nullptr) {
        return Win32PebStatus::ModuleContextStillBound;
    }
    if (load_session_ != nullptr) {
        return Win32PebStatus::LoadSessionStillBound;
    }

    initialized_ = false;
    if (mapped_) {
        // ProtectRange may split the owned PEB mapping into adjacent regions.
        if (memory_ == nullptr ||
            memory_->UnmapRange(peb_address_, kWin32Peb32MappingSize) !=
                GuestMemoryError::None) {
            return Win32PebStatus::UnmapFailed;
        }
        mapped_ = false;
        loader_modules_ = {};
        teb_references_ = {};
    }
    return Win32PebStatus::Success;
}

bool Win32PebContext::IsInitialized() const noexcept {
    return initialized_;
}

bool Win32PebContext::IsBackedBy(
    const X86GuestMemory* memory) const noexcept {
    return initialized_ && memory != nullptr && memory_ == memory;
}

bool Win32PebContext::OwnsTeb(const Win32TebContext* teb) const noexcept {
    return initialized_ && teb != nullptr && teb->IsBackedBy(memory_) &&
           teb->ReferencesPeb(peb_address_);
}

Win32PebStatus Win32PebContext::RegisterDynamicTlsManager(
    Win32DynamicTlsManager* manager) noexcept {
    if (!initialized_ || memory_ == nullptr) {
        return Win32PebStatus::NotInitialized;
    }
    if (manager == nullptr) return Win32PebStatus::InvalidArgument;
    if (dynamic_tls_manager_ != nullptr &&
        dynamic_tls_manager_ != manager) {
        return Win32PebStatus::DynamicTlsManagerAlreadyBound;
    }
    dynamic_tls_manager_ = manager;
    return Win32PebStatus::Success;
}

void Win32PebContext::UnregisterDynamicTlsManager(
    Win32DynamicTlsManager* manager) noexcept {
    if (manager != nullptr && dynamic_tls_manager_ == manager) {
        dynamic_tls_manager_ = nullptr;
    }
}

Win32PebStatus Win32PebContext::RegisterModuleContext(
    Win32ModuleContext* context) noexcept {
    if (!initialized_ || memory_ == nullptr) return Win32PebStatus::NotInitialized;
    if (context == nullptr) return Win32PebStatus::InvalidArgument;
    if (module_context_ != nullptr && module_context_ != context) {
        return Win32PebStatus::ModuleContextAlreadyBound;
    }
    module_context_ = context;
    return Win32PebStatus::Success;
}

void Win32PebContext::UnregisterModuleContext(
    Win32ModuleContext* context) noexcept {
    if (context != nullptr && module_context_ == context) module_context_ = nullptr;
}

Win32PebStatus Win32PebContext::RegisterLoadSession(
    Pe32DllLoadSession* session) noexcept {
    if (!initialized_ || memory_ == nullptr) return Win32PebStatus::NotInitialized;
    if (session == nullptr) return Win32PebStatus::InvalidArgument;
    if (load_session_ != nullptr && load_session_ != session) {
        return Win32PebStatus::LoadSessionAlreadyBound;
    }
    load_session_ = session;
    return Win32PebStatus::Success;
}

void Win32PebContext::UnregisterLoadSession(
    Pe32DllLoadSession* session) noexcept {
    if (session != nullptr && load_session_ == session) load_session_ = nullptr;
}

Win32PebStatus Win32PebContext::RegisterTebReference(
    Win32TebContext* teb) noexcept {
    if (!initialized_ || memory_ == nullptr) {
        return Win32PebStatus::NotInitialized;
    }
    if (teb == nullptr || !teb->IsBackedBy(memory_) ||
        !teb->ReferencesPeb(peb_address_)) {
        return Win32PebStatus::InvalidArgument;
    }

    std::size_t free_slot = teb_references_.size();
    for (std::size_t index = 0U; index < teb_references_.size(); ++index) {
        if (teb_references_[index] == teb) return Win32PebStatus::Success;
        if (teb_references_[index] == nullptr &&
            free_slot == teb_references_.size()) {
            free_slot = index;
        }
    }
    if (free_slot == teb_references_.size()) {
        return Win32PebStatus::TebCapacityExceeded;
    }
    teb_references_[free_slot] = teb;
    return Win32PebStatus::Success;
}

Win32PebStatus Win32PebContext::UnregisterTebReference(
    Win32TebContext* teb) noexcept {
    if (teb == nullptr) return Win32PebStatus::InvalidArgument;

    // Idempotence permits cleanup after an earlier final teardown attempt.
    for (Win32TebContext*& registered : teb_references_) {
        if (registered == teb) {
            registered = nullptr;
            return Win32PebStatus::Success;
        }
    }
    return Win32PebStatus::Success;
}

std::size_t Win32PebContext::GetRegisteredTebCount() const noexcept {
    std::size_t count = 0U;
    for (const Win32TebContext* teb : teb_references_) {
        if (teb != nullptr) ++count;
    }
    return count;
}

std::uint32_t Win32PebContext::GetPebAddress() const noexcept {
    return peb_address_;
}

std::uint32_t Win32PebContext::GetLoaderDataAddress() const noexcept {
    return peb_address_ + kWin32Peb32LoaderDataOffset;
}


Win32PebLoaderStatus Win32PebContext::ValidateLoaderEntries() const noexcept {
    if (!initialized_ || memory_ == nullptr) {
        return Win32PebLoaderStatus::NotInitialized;
    }

    const auto read_u16 = [&](std::uint32_t address,
                              std::uint16_t* out_value) noexcept {
        std::uint8_t bytes[sizeof(std::uint16_t)]{};
        if (out_value == nullptr ||
            memory_->ReadBytes(address, bytes, sizeof(bytes)) !=
                GuestMemoryError::None) {
            return false;
        }
        *out_value = static_cast<std::uint16_t>(bytes[0]) |
            static_cast<std::uint16_t>(
                static_cast<std::uint16_t>(bytes[1]) << 8U);
        return true;
    };
    const auto read_u32 = [&](std::uint32_t address,
                              std::uint32_t* out_value) noexcept {
        std::uint8_t bytes[sizeof(std::uint32_t)]{};
        if (out_value == nullptr ||
            memory_->ReadBytes(address, bytes, sizeof(bytes)) !=
                GuestMemoryError::None) {
            return false;
        }
        *out_value = LoadU32(bytes);
        return true;
    };

    for (const LoaderModuleRecord& record : loader_modules_) {
        if (!record.used) continue;
        if (record.name_length == 0U ||
            record.name_length > kWin32MaximumModuleNameLength) {
            return Win32PebLoaderStatus::AccessFailed;
        }

        std::uint32_t value = 0U;
        if (!read_u32(record.entry_address +
                          kWin32LdrDataTableEntry32DllBaseOffset, &value) ||
            value != record.image_base ||
            !read_u32(record.entry_address +
                          kWin32LdrDataTableEntry32EntryPointOffset, &value) ||
            value != record.entry_point ||
            !read_u32(record.entry_address +
                          kWin32LdrDataTableEntry32SizeOfImageOffset, &value) ||
            value != record.image_size ||
            !read_u32(record.entry_address +
                          kWin32LdrDataTableEntry32FlagsOffset, &value) ||
            value != kWin32LdrDataTableEntry32ImageIsDllFlag ||
            !read_u32(record.entry_address +
                          kWin32LdrDataTableEntry32TimeDateStampOffset, &value) ||
            value != record.time_date_stamp) {
            return Win32PebLoaderStatus::AccessFailed;
        }

        const std::uint16_t expected_length = static_cast<std::uint16_t>(
            record.name_length * sizeof(std::uint16_t));
        const std::uint16_t expected_maximum = static_cast<std::uint16_t>(
            expected_length + sizeof(std::uint16_t));
        const std::uint32_t expected_name_buffer =
            record.entry_address + kWin32LdrDataTableEntry32NameBufferOffset;
        const std::uint32_t name_fields[] = {
            kWin32LdrDataTableEntry32FullDllNameOffset,
            kWin32LdrDataTableEntry32BaseDllNameOffset,
        };
        for (const std::uint32_t field_offset : name_fields) {
            std::uint16_t length = 0U;
            std::uint16_t maximum_length = 0U;
            std::uint32_t buffer = 0U;
            if (!read_u16(record.entry_address + field_offset, &length) ||
                !read_u16(record.entry_address + field_offset +
                              sizeof(std::uint16_t) * 1U, &maximum_length) ||
                !read_u32(record.entry_address + field_offset +
                              sizeof(std::uint32_t), &buffer) ||
                length != expected_length ||
                maximum_length != expected_maximum ||
                buffer != expected_name_buffer) {
                return Win32PebLoaderStatus::AccessFailed;
            }
        }

        std::array<std::uint8_t,
                   kWin32LdrDataTableEntry32NameBufferCapacity> name_bytes{};
        if (memory_->ReadBytes(expected_name_buffer, name_bytes.data(),
                               name_bytes.size()) != GuestMemoryError::None) {
            return Win32PebLoaderStatus::AccessFailed;
        }
        for (std::size_t index = 0U; index < record.name_length; ++index) {
            if (name_bytes[index * sizeof(std::uint16_t)] !=
                    static_cast<std::uint8_t>(record.module_name[index]) ||
                name_bytes[index * sizeof(std::uint16_t) + 1U] != 0U) {
                return Win32PebLoaderStatus::AccessFailed;
            }
        }
        const std::size_t terminator_offset =
            static_cast<std::size_t>(record.name_length) *
            sizeof(std::uint16_t);
        if (name_bytes[terminator_offset] != 0U ||
            name_bytes[terminator_offset + 1U] != 0U) {
            return Win32PebLoaderStatus::AccessFailed;
        }
    }

    return Win32PebLoaderStatus::Success;
}

Win32PebLoaderStatus Win32PebContext::ValidateLoaderLists() const noexcept {
    if (!initialized_ || memory_ == nullptr) {
        return Win32PebLoaderStatus::NotInitialized;
    }
    if (ValidateLoaderEntries() != Win32PebLoaderStatus::Success) {
        return Win32PebLoaderStatus::AccessFailed;
    }

    const auto read_u32 = [&](std::uint32_t address,
                              std::uint32_t* out_value) noexcept {
        std::uint8_t bytes[sizeof(std::uint32_t)]{};
        if (out_value == nullptr ||
            memory_->ReadBytes(address, bytes, sizeof(bytes)) !=
                GuestMemoryError::None) {
            return false;
        }
        *out_value = LoadU32(bytes);
        return true;
    };

    struct LoaderListSpec {
        std::uint32_t list_offset;
        std::uint32_t link_offset;
        bool include_uninitialized;
    };
    constexpr LoaderListSpec lists[] = {
        {kWin32PebLdrData32InLoadOrderListOffset,
         kWin32LdrDataTableEntry32InLoadOrderLinksOffset, true},
        {kWin32PebLdrData32InMemoryOrderListOffset,
         kWin32LdrDataTableEntry32InMemoryOrderLinksOffset, true},
        {kWin32PebLdrData32InInitializationOrderListOffset,
         kWin32LdrDataTableEntry32InInitializationOrderLinksOffset, false},
    };

    for (const LoaderListSpec& list : lists) {
        const std::uint32_t head = GetLoaderDataAddress() + list.list_offset;
        std::uint32_t first = 0U;
        std::uint32_t last = 0U;
        if (!read_u32(head, &first) ||
            !read_u32(head + sizeof(std::uint32_t), &last)) {
            return Win32PebLoaderStatus::AccessFailed;
        }

        const auto is_owned_link = [&](std::uint32_t address) noexcept {
            for (const LoaderModuleRecord& record : loader_modules_) {
                if (record.used &&
                    record.entry_address + list.link_offset == address) {
                    return true;
                }
            }
            return false;
        };

        std::array<bool, kWin32Peb32LoaderEntryCapacity> visited{};
        std::uint32_t current = first;
        std::uint32_t previous = head;
        std::size_t visited_count = 0U;

        while (current != head) {
            if (visited_count >= loader_modules_.size()) {
                return Win32PebLoaderStatus::AccessFailed;
            }

            std::size_t slot_index = loader_modules_.size();
            for (std::size_t index = 0U; index < loader_modules_.size(); ++index) {
                const LoaderModuleRecord& record = loader_modules_[index];
                if (record.used &&
                    record.entry_address + list.link_offset == current) {
                    slot_index = index;
                    break;
                }
            }
            if (slot_index == loader_modules_.size() || visited[slot_index]) {
                return Win32PebLoaderStatus::AccessFailed;
            }

            std::uint32_t forward = 0U;
            std::uint32_t backward = 0U;
            std::uint32_t forward_back = 0U;
            if (!read_u32(current, &forward) ||
                !read_u32(current + sizeof(std::uint32_t), &backward) ||
                backward != previous ||
                (forward != head && !is_owned_link(forward)) ||
                !read_u32(forward + sizeof(std::uint32_t), &forward_back) ||
                forward_back != current) {
                return Win32PebLoaderStatus::AccessFailed;
            }

            visited[slot_index] = true;
            ++visited_count;
            previous = current;
            current = forward;
        }

        if (previous != last) {
            return Win32PebLoaderStatus::AccessFailed;
        }

        for (std::size_t index = 0U; index < loader_modules_.size(); ++index) {
            const LoaderModuleRecord& record = loader_modules_[index];
            const bool expected = record.used &&
                (list.include_uninitialized || record.initialized);
            if (visited[index] != expected) {
                return Win32PebLoaderStatus::AccessFailed;
            }
        }
    }

    return Win32PebLoaderStatus::Success;
}

Win32PebLoaderStatus Win32PebContext::RegisterLoaderModule(
    const char* module_name,
    std::uint32_t image_base,
    std::uint32_t image_size,
    std::uint32_t entry_point,
    std::uint32_t time_date_stamp) noexcept {
    if (!initialized_ || memory_ == nullptr || module_name == nullptr ||
        image_base == 0U || image_size == 0U) {
        return initialized_ ? Win32PebLoaderStatus::InvalidArgument
                            : Win32PebLoaderStatus::NotInitialized;
    }
    if (ValidateLoaderLists() != Win32PebLoaderStatus::Success) {
        return Win32PebLoaderStatus::AccessFailed;
    }

    std::size_t name_length = 0U;
    for (; name_length <= kWin32MaximumModuleNameLength; ++name_length) {
        const unsigned char value =
            static_cast<unsigned char>(module_name[name_length]);
        if (value == 0U) break;
        // The host currently supplies ANSI module basenames, not UTF-8 paths.
        if (value > 0x7fU) return Win32PebLoaderStatus::InvalidArgument;
    }
    if (name_length == 0U || name_length > kWin32MaximumModuleNameLength) {
        return Win32PebLoaderStatus::InvalidArgument;
    }

    const std::uint64_t image_begin = image_base;
    const std::uint64_t image_end = image_begin + image_size;
    const std::uint64_t peb_begin = peb_address_;
    const std::uint64_t peb_end = peb_begin + kWin32Peb32MappingSize;
    if (image_end > 0x100000000ULL ||
        (entry_point != 0U &&
         (static_cast<std::uint64_t>(entry_point) < image_begin ||
          static_cast<std::uint64_t>(entry_point) >= image_end))) {
        return Win32PebLoaderStatus::InvalidArgument;
    }
    if (RangesOverlap(image_begin, image_end, peb_begin, peb_end)) {
        return Win32PebLoaderStatus::AddressConflict;
    }

    std::size_t free_slot = kWin32MaximumMappedModules;
    for (std::size_t index = 0U; index < loader_modules_.size(); ++index) {
        const LoaderModuleRecord& current = loader_modules_[index];
        if (!current.used) {
            if (free_slot == kWin32MaximumMappedModules) free_slot = index;
            continue;
        }
        const std::uint64_t current_begin = current.image_base;
        const std::uint64_t current_end = current_begin + current.image_size;
        if (RangesOverlap(image_begin, image_end, current_begin, current_end)) {
            return Win32PebLoaderStatus::AddressConflict;
        }
    }
    if (free_slot == kWin32MaximumMappedModules) {
        return Win32PebLoaderStatus::CapacityExceeded;
    }

    const std::uint32_t entry_address =
        peb_address_ + kWin32Peb32LoaderEntryTableOffset +
        static_cast<std::uint32_t>(free_slot) *
            kWin32Peb32LoaderEntrySlotSize;
    const std::uint32_t name_address =
        entry_address + kWin32LdrDataTableEntry32NameBufferOffset;
    std::array<std::uint8_t, kWin32Peb32LoaderEntrySlotSize> entry_bytes{};

    StoreU32(image_base,
             entry_bytes.data() + kWin32LdrDataTableEntry32DllBaseOffset);
    StoreU32(image_size,
             entry_bytes.data() + kWin32LdrDataTableEntry32SizeOfImageOffset);
    StoreU32(kWin32LdrDataTableEntry32ImageIsDllFlag,
             entry_bytes.data() + kWin32LdrDataTableEntry32FlagsOffset);
    StoreU32(entry_point,
             entry_bytes.data() + kWin32LdrDataTableEntry32EntryPointOffset);
    StoreU32(time_date_stamp,
             entry_bytes.data() + kWin32LdrDataTableEntry32TimeDateStampOffset);

    const std::uint16_t name_length_bytes =
        static_cast<std::uint16_t>(name_length * sizeof(std::uint16_t));
    const std::uint16_t name_maximum_bytes =
        static_cast<std::uint16_t>((name_length + 1U) * sizeof(std::uint16_t));
    const auto store_unicode_string = [&](std::uint32_t field_offset) noexcept {
        std::uint8_t* field = entry_bytes.data() + field_offset;
        field[0] = static_cast<std::uint8_t>(name_length_bytes & 0xffU);
        field[1] = static_cast<std::uint8_t>((name_length_bytes >> 8U) & 0xffU);
        field[2] = static_cast<std::uint8_t>(name_maximum_bytes & 0xffU);
        field[3] = static_cast<std::uint8_t>((name_maximum_bytes >> 8U) & 0xffU);
        StoreU32(name_address, field + 4U);
    };
    store_unicode_string(kWin32LdrDataTableEntry32FullDllNameOffset);
    store_unicode_string(kWin32LdrDataTableEntry32BaseDllNameOffset);

    // No full path is supplied by the mapper; both descriptors expose the basename.
    std::uint8_t* name_bytes =
        entry_bytes.data() + kWin32LdrDataTableEntry32NameBufferOffset;
    for (std::size_t index = 0U; index < name_length; ++index) {
        name_bytes[index * 2U] =
            static_cast<std::uint8_t>(module_name[index]);
    }

    if (memory_->WriteBytes(entry_address, entry_bytes.data(),
                            entry_bytes.size()) != GuestMemoryError::None) {
        return Win32PebLoaderStatus::AccessFailed;
    }

    LoaderModuleRecord& slot = loader_modules_[free_slot];
    slot.used = true;
    slot.image_base = image_base;
    slot.image_size = image_size;
    slot.entry_address = entry_address;
    slot.entry_point = entry_point;
    slot.time_date_stamp = time_date_stamp;
    slot.name_length = static_cast<std::uint16_t>(name_length);
    for (std::size_t index = 0U; index < name_length; ++index) {
        slot.module_name[index] = module_name[index];
    }

    const auto read_u32 = [&](std::uint32_t address,
                              std::uint32_t* out_value) noexcept {
        std::uint8_t bytes[sizeof(std::uint32_t)]{};
        if (out_value == nullptr ||
            memory_->ReadBytes(address, bytes, sizeof(bytes)) !=
                GuestMemoryError::None) {
            return false;
        }
        *out_value = LoadU32(bytes);
        return true;
    };
    const auto write_u32 = [&](std::uint32_t address,
                               std::uint32_t value) noexcept {
        std::uint8_t bytes[sizeof(std::uint32_t)]{};
        StoreU32(value, bytes);
        return memory_->WriteBytes(address, bytes, sizeof(bytes)) ==
               GuestMemoryError::None;
    };
    const auto is_owned_link = [&](std::uint32_t address,
                                   std::uint32_t link_offset) noexcept {
        for (const LoaderModuleRecord& record : loader_modules_) {
            if (record.used && record.entry_address + link_offset == address) {
                return true;
            }
        }
        return false;
    };

    const auto append_link = [&](std::uint32_t list_offset,
                                 std::uint32_t link_offset) noexcept {
        const std::uint32_t head = GetLoaderDataAddress() + list_offset;
        const std::uint32_t node = entry_address + link_offset;
        std::uint32_t first = 0U;
        std::uint32_t last = 0U;
        if (!read_u32(head, &first) ||
            !read_u32(head + sizeof(std::uint32_t), &last)) {
            return false;
        }

        if (first == head) {
            if (last != head) return false;
        } else {
            std::uint32_t first_back = 0U;
            std::uint32_t last_forward = 0U;
            if (last == head || !is_owned_link(first, link_offset) ||
                !is_owned_link(last, link_offset) ||
                !read_u32(first + sizeof(std::uint32_t), &first_back) ||
                !read_u32(last, &last_forward) ||
                first_back != head || last_forward != head) {
                return false;
            }
        }

        std::uint8_t links[2U * sizeof(std::uint32_t)]{};
        StoreU32(head, links);
        StoreU32(last, links + sizeof(std::uint32_t));
        if (memory_->WriteBytes(node, links, sizeof(links)) !=
            GuestMemoryError::None) {
            return false;
        }
        if (!write_u32(last, node)) return false;
        if (!write_u32(head + sizeof(std::uint32_t), node)) {
            (void)write_u32(last, head);
            return false;
        }
        return true;
    };

    const auto remove_link = [&](std::uint32_t list_offset,
                                 std::uint32_t link_offset) noexcept {
        const std::uint32_t head = GetLoaderDataAddress() + list_offset;
        const std::uint32_t node = entry_address + link_offset;
        std::uint32_t forward = 0U;
        std::uint32_t backward = 0U;
        std::uint32_t forward_back = 0U;
        std::uint32_t backward_forward = 0U;
        if (!read_u32(node, &forward) ||
            !read_u32(node + sizeof(std::uint32_t), &backward) ||
            forward == node || backward == node ||
            (forward != head && !is_owned_link(forward, link_offset)) ||
            (backward != head && !is_owned_link(backward, link_offset)) ||
            !read_u32(forward + sizeof(std::uint32_t), &forward_back) ||
            !read_u32(backward, &backward_forward) ||
            forward_back != node || backward_forward != node) {
            return false;
        }
        if (!write_u32(backward, forward)) return false;
        if (!write_u32(forward + sizeof(std::uint32_t), backward)) {
            (void)write_u32(backward, node);
            return false;
        }
        return true;
    };

    if (!append_link(kWin32PebLdrData32InLoadOrderListOffset,
                     kWin32LdrDataTableEntry32InLoadOrderLinksOffset)) {
        std::array<std::uint8_t, kWin32Peb32LoaderEntrySlotSize> empty{};
        (void)memory_->WriteBytes(entry_address, empty.data(), empty.size());
        slot = LoaderModuleRecord{};
        return Win32PebLoaderStatus::AccessFailed;
    }
    if (!append_link(kWin32PebLdrData32InMemoryOrderListOffset,
                     kWin32LdrDataTableEntry32InMemoryOrderLinksOffset)) {
        const bool rolled_back = remove_link(
            kWin32PebLdrData32InLoadOrderListOffset,
            kWin32LdrDataTableEntry32InLoadOrderLinksOffset);
        if (!rolled_back) return Win32PebLoaderStatus::AccessFailed;
        std::array<std::uint8_t, kWin32Peb32LoaderEntrySlotSize> empty{};
        (void)memory_->WriteBytes(entry_address, empty.data(), empty.size());
        slot = LoaderModuleRecord{};
        return Win32PebLoaderStatus::AccessFailed;
    }
    return Win32PebLoaderStatus::Success;
}

Win32PebLoaderStatus Win32PebContext::UnregisterLoaderModule(
    std::uint32_t image_base) noexcept {
    if (!initialized_ || memory_ == nullptr || image_base == 0U) {
        return initialized_ ? Win32PebLoaderStatus::InvalidArgument
                            : Win32PebLoaderStatus::NotInitialized;
    }
    if (ValidateLoaderLists() != Win32PebLoaderStatus::Success) {
        return Win32PebLoaderStatus::AccessFailed;
    }

    std::size_t slot_index = loader_modules_.size();
    for (std::size_t index = 0U; index < loader_modules_.size(); ++index) {
        if (loader_modules_[index].used &&
            loader_modules_[index].image_base == image_base) {
            slot_index = index;
            break;
        }
    }
    if (slot_index == loader_modules_.size()) {
        return Win32PebLoaderStatus::InvalidArgument;
    }

    const LoaderModuleRecord slot = loader_modules_[slot_index];
    // The entry must leave initialization order only after its detach notification.
    if (slot.initialized) return Win32PebLoaderStatus::InvalidArgument;
    const auto read_u32 = [&](std::uint32_t address,
                              std::uint32_t* out_value) noexcept {
        std::uint8_t bytes[sizeof(std::uint32_t)]{};
        if (out_value == nullptr ||
            memory_->ReadBytes(address, bytes, sizeof(bytes)) !=
                GuestMemoryError::None) {
            return false;
        }
        *out_value = LoadU32(bytes);
        return true;
    };
    const auto write_u32 = [&](std::uint32_t address,
                               std::uint32_t value) noexcept {
        std::uint8_t bytes[sizeof(std::uint32_t)]{};
        StoreU32(value, bytes);
        return memory_->WriteBytes(address, bytes, sizeof(bytes)) ==
               GuestMemoryError::None;
    };
    const auto is_owned_link = [&](std::uint32_t address,
                                   std::uint32_t link_offset) noexcept {
        for (const LoaderModuleRecord& record : loader_modules_) {
            if (record.used && record.entry_address + link_offset == address) {
                return true;
            }
        }
        return false;
    };

    struct LinkState {
        std::uint32_t head = 0U;
        std::uint32_t node = 0U;
        std::uint32_t forward = 0U;
        std::uint32_t backward = 0U;
    };
    const auto read_link_state = [&](std::uint32_t list_offset,
                                     std::uint32_t link_offset,
                                     LinkState* out_state) noexcept {
        if (out_state == nullptr) return false;
        LinkState state{};
        state.head = GetLoaderDataAddress() + list_offset;
        state.node = slot.entry_address + link_offset;
        std::uint32_t forward_back = 0U;
        std::uint32_t backward_forward = 0U;
        if (!read_u32(state.node, &state.forward) ||
            !read_u32(state.node + sizeof(std::uint32_t), &state.backward) ||
            state.forward == state.node || state.backward == state.node ||
            (state.forward != state.head &&
             !is_owned_link(state.forward, link_offset)) ||
            (state.backward != state.head &&
             !is_owned_link(state.backward, link_offset)) ||
            !read_u32(state.forward + sizeof(std::uint32_t), &forward_back) ||
            !read_u32(state.backward, &backward_forward) ||
            forward_back != state.node || backward_forward != state.node) {
            return false;
        }
        *out_state = state;
        return true;
    };

    LinkState load_state{};
    LinkState memory_state{};
    if (!read_link_state(kWin32PebLdrData32InLoadOrderListOffset,
                         kWin32LdrDataTableEntry32InLoadOrderLinksOffset,
                         &load_state) ||
        !read_link_state(kWin32PebLdrData32InMemoryOrderListOffset,
                         kWin32LdrDataTableEntry32InMemoryOrderLinksOffset,
                         &memory_state)) {
        return Win32PebLoaderStatus::AccessFailed;
    }

    std::array<std::uint8_t, kWin32Peb32LoaderEntrySlotSize> entry_snapshot{};
    if (memory_->ReadBytes(slot.entry_address, entry_snapshot.data(),
                           entry_snapshot.size()) != GuestMemoryError::None) {
        return Win32PebLoaderStatus::AccessFailed;
    }

    const auto unlink = [&](const LinkState& state) noexcept {
        if (!write_u32(state.backward, state.forward)) return false;
        if (!write_u32(state.forward + sizeof(std::uint32_t),
                       state.backward)) {
            (void)write_u32(state.backward, state.node);
            return false;
        }
        return true;
    };
    const auto restore_link = [&](const LinkState& state) noexcept {
        std::uint8_t links[2U * sizeof(std::uint32_t)]{};
        StoreU32(state.forward, links);
        StoreU32(state.backward, links + sizeof(std::uint32_t));
        if (memory_->WriteBytes(state.node, links, sizeof(links)) !=
            GuestMemoryError::None) {
            return false;
        }
        if (!write_u32(state.backward, state.node)) return false;
        return write_u32(state.forward + sizeof(std::uint32_t),
                         state.node);
    };

    // Clear the entry first: a denied guest write must not leave list links half-mutated.
    std::array<std::uint8_t, kWin32Peb32LoaderEntrySlotSize> empty{};
    if (memory_->WriteBytes(slot.entry_address, empty.data(), empty.size()) !=
        GuestMemoryError::None) {
        return Win32PebLoaderStatus::AccessFailed;
    }

    if (!unlink(load_state)) {
        (void)memory_->WriteBytes(slot.entry_address, entry_snapshot.data(),
                                  entry_snapshot.size());
        (void)restore_link(load_state);
        return Win32PebLoaderStatus::AccessFailed;
    }
    if (!unlink(memory_state)) {
        // Restore metadata and both links because a failed guest write may have partially updated one.
        (void)memory_->WriteBytes(slot.entry_address, entry_snapshot.data(),
                                  entry_snapshot.size());
        (void)restore_link(memory_state);
        (void)restore_link(load_state);
        return Win32PebLoaderStatus::AccessFailed;
    }

    loader_modules_[slot_index] = LoaderModuleRecord{};
    return Win32PebLoaderStatus::Success;
}


Win32PebLoaderStatus Win32PebContext::SetLoaderModuleInitialized(
    std::uint32_t image_base, bool initialized) noexcept {
    if (!initialized_ || memory_ == nullptr || image_base == 0U) {
        return initialized_ ? Win32PebLoaderStatus::InvalidArgument
                            : Win32PebLoaderStatus::NotInitialized;
    }
    if (ValidateLoaderLists() != Win32PebLoaderStatus::Success) {
        return Win32PebLoaderStatus::AccessFailed;
    }

    std::size_t slot_index = loader_modules_.size();
    for (std::size_t index = 0U; index < loader_modules_.size(); ++index) {
        if (loader_modules_[index].used &&
            loader_modules_[index].image_base == image_base) {
            slot_index = index;
            break;
        }
    }
    if (slot_index == loader_modules_.size()) {
        return Win32PebLoaderStatus::InvalidArgument;
    }

    LoaderModuleRecord& slot = loader_modules_[slot_index];
    if (slot.initialized == initialized) return Win32PebLoaderStatus::Success;

    constexpr std::uint32_t kListOffset =
        kWin32PebLdrData32InInitializationOrderListOffset;
    constexpr std::uint32_t kLinkOffset =
        kWin32LdrDataTableEntry32InInitializationOrderLinksOffset;
    const std::uint32_t head = GetLoaderDataAddress() + kListOffset;
    const std::uint32_t node = slot.entry_address + kLinkOffset;

    const auto read_u32 = [&](std::uint32_t address,
                              std::uint32_t* out_value) noexcept {
        std::uint8_t bytes[sizeof(std::uint32_t)]{};
        if (out_value == nullptr ||
            memory_->ReadBytes(address, bytes, sizeof(bytes)) !=
                GuestMemoryError::None) {
            return false;
        }
        *out_value = LoadU32(bytes);
        return true;
    };
    const auto write_u32 = [&](std::uint32_t address,
                               std::uint32_t value) noexcept {
        std::uint8_t bytes[sizeof(std::uint32_t)]{};
        StoreU32(value, bytes);
        return memory_->WriteBytes(address, bytes, sizeof(bytes)) ==
               GuestMemoryError::None;
    };
    const auto is_owned_initialized_link = [&](std::uint32_t address) noexcept {
        for (const LoaderModuleRecord& record : loader_modules_) {
            if (record.used && record.initialized &&
                record.entry_address + kLinkOffset == address) {
                return true;
            }
        }
        return false;
    };

    if (initialized) {
        std::uint32_t first = 0U;
        std::uint32_t last = 0U;
        if (!read_u32(head, &first) ||
            !read_u32(head + sizeof(std::uint32_t), &last)) {
            return Win32PebLoaderStatus::AccessFailed;
        }

        if (first == head) {
            if (last != head) return Win32PebLoaderStatus::AccessFailed;
        } else {
            std::uint32_t first_back = 0U;
            std::uint32_t last_forward = 0U;
            if (last == head || !is_owned_initialized_link(first) ||
                !is_owned_initialized_link(last) ||
                !read_u32(first + sizeof(std::uint32_t), &first_back) ||
                !read_u32(last, &last_forward) ||
                first_back != head || last_forward != head) {
                return Win32PebLoaderStatus::AccessFailed;
            }
        }

        std::uint8_t links[2U * sizeof(std::uint32_t)]{};
        StoreU32(head, links);
        StoreU32(last, links + sizeof(std::uint32_t));
        if (memory_->WriteBytes(node, links, sizeof(links)) !=
            GuestMemoryError::None) {
            return Win32PebLoaderStatus::AccessFailed;
        }
        if (!write_u32(last, node)) {
            return Win32PebLoaderStatus::AccessFailed;
        }
        if (!write_u32(head + sizeof(std::uint32_t), node)) {
            (void)write_u32(last, head);
            return Win32PebLoaderStatus::AccessFailed;
        }

        slot.initialized = true;
        return Win32PebLoaderStatus::Success;
    }

    std::uint32_t forward = 0U;
    std::uint32_t backward = 0U;
    std::uint32_t forward_back = 0U;
    std::uint32_t backward_forward = 0U;
    if (!read_u32(node, &forward) ||
        !read_u32(node + sizeof(std::uint32_t), &backward) ||
        forward == node || backward == node ||
        (forward != head && !is_owned_initialized_link(forward)) ||
        (backward != head && !is_owned_initialized_link(backward)) ||
        !read_u32(forward + sizeof(std::uint32_t), &forward_back) ||
        !read_u32(backward, &backward_forward) ||
        forward_back != node || backward_forward != node) {
        return Win32PebLoaderStatus::AccessFailed;
    }

    if (!write_u32(backward, forward)) {
        return Win32PebLoaderStatus::AccessFailed;
    }
    if (!write_u32(forward + sizeof(std::uint32_t), backward)) {
        // Restore the backward neighbor so a retry still sees the original node.
        (void)write_u32(backward, node);
        return Win32PebLoaderStatus::AccessFailed;
    }

    slot.initialized = false;
    return Win32PebLoaderStatus::Success;
}

bool Win32PebContext::ReadTlsBit(
    std::uint32_t index, bool* out_allocated) const noexcept {
    if (!initialized_ || out_allocated == nullptr ||
        index >= kWin32Teb32DynamicTlsCapacity) {
        return false;
    }

    const bool expansion = index >= kWin32Peb32TlsBitmapCount;
    const std::uint32_t bit_index = expansion
        ? index - static_cast<std::uint32_t>(kWin32Peb32TlsBitmapCount)
        : index;
    const std::uint32_t pointer_field = peb_address_ +
        (expansion ? kWin32Peb32TlsExpansionBitmapOffset
                   : kWin32Peb32TlsBitmapOffset);
    const std::uint32_t expected_descriptor =
        peb_address_ + kWin32Peb32BitmapDescriptorPageOffset +
        (expansion ? 8U : 0U);
    const std::uint32_t expected_buffer = peb_address_ +
        (expansion ? kWin32Peb32TlsExpansionBitmapBitsOffset
                   : kWin32Peb32TlsBitmapBitsOffset);
    std::uint8_t pointer_bytes[sizeof(std::uint32_t)]{};
    std::uint8_t descriptor[8U]{};
    if (memory_->ReadBytes(pointer_field, pointer_bytes,
                           sizeof(pointer_bytes)) != GuestMemoryError::None ||
        LoadU32(pointer_bytes) != expected_descriptor ||
        memory_->ReadBytes(expected_descriptor, descriptor,
                           sizeof(descriptor)) != GuestMemoryError::None ||
        LoadU32(descriptor) !=
            (expansion ? kWin32Peb32TlsExpansionBitmapCount
                       : kWin32Peb32TlsBitmapCount) ||
        LoadU32(descriptor + sizeof(std::uint32_t)) != expected_buffer) {
        return false;
    }

    const std::uint32_t word_address =
        expected_buffer + (bit_index / 32U) * sizeof(std::uint32_t);
    std::uint8_t word_bytes[sizeof(std::uint32_t)]{};
    if (memory_->ReadBytes(word_address, word_bytes,
                           sizeof(word_bytes)) != GuestMemoryError::None) {
        return false;
    }
    const std::uint32_t mask = 1U << (bit_index % 32U);
    *out_allocated = (LoadU32(word_bytes) & mask) != 0U;
    return true;
}

bool Win32PebContext::WriteTlsBit(
    std::uint32_t index, bool allocated) noexcept {
    if (!initialized_ || index >= kWin32Teb32DynamicTlsCapacity) {
        return false;
    }

    const bool expansion = index >= kWin32Peb32TlsBitmapCount;
    const std::uint32_t bit_index = expansion
        ? index - static_cast<std::uint32_t>(kWin32Peb32TlsBitmapCount)
        : index;
    const std::uint32_t pointer_field = peb_address_ +
        (expansion ? kWin32Peb32TlsExpansionBitmapOffset
                   : kWin32Peb32TlsBitmapOffset);
    const std::uint32_t expected_descriptor =
        peb_address_ + kWin32Peb32BitmapDescriptorPageOffset +
        (expansion ? 8U : 0U);
    const std::uint32_t expected_buffer = peb_address_ +
        (expansion ? kWin32Peb32TlsExpansionBitmapBitsOffset
                   : kWin32Peb32TlsBitmapBitsOffset);
    std::uint8_t pointer_bytes[sizeof(std::uint32_t)]{};
    std::uint8_t descriptor[8U]{};
    if (memory_->ReadBytes(pointer_field, pointer_bytes,
                           sizeof(pointer_bytes)) != GuestMemoryError::None ||
        LoadU32(pointer_bytes) != expected_descriptor ||
        memory_->ReadBytes(expected_descriptor, descriptor,
                           sizeof(descriptor)) != GuestMemoryError::None ||
        LoadU32(descriptor) !=
            (expansion ? kWin32Peb32TlsExpansionBitmapCount
                       : kWin32Peb32TlsBitmapCount) ||
        LoadU32(descriptor + sizeof(std::uint32_t)) != expected_buffer) {
        return false;
    }

    const std::uint32_t word_address =
        expected_buffer + (bit_index / 32U) * sizeof(std::uint32_t);
    std::uint8_t word_bytes[sizeof(std::uint32_t)]{};
    if (memory_->ReadBytes(word_address, word_bytes,
                           sizeof(word_bytes)) != GuestMemoryError::None) {
        return false;
    }
    std::uint32_t word = LoadU32(word_bytes);
    const std::uint32_t mask = 1U << (bit_index % 32U);
    word = allocated ? (word | mask) : (word & ~mask);
    StoreU32(word, word_bytes);
    return memory_->WriteBytes(word_address, word_bytes,
                               sizeof(word_bytes)) == GuestMemoryError::None;
}

Win32PebTlsStatus Win32PebContext::AllocateTlsIndex(
    std::uint32_t* out_index) noexcept {
    if (out_index == nullptr) return Win32PebTlsStatus::InvalidArgument;
    // Match the Win32 TLS_OUT_OF_INDEXES failure value on every failed allocation.
    *out_index = 0xffffffffU;
    if (!initialized_) return Win32PebTlsStatus::InvalidArgument;
    for (std::uint32_t index = 1U;
         index < kWin32Peb32TlsBitmapCount; ++index) {
        bool allocated = false;
        if (!ReadTlsBit(index, &allocated)) return Win32PebTlsStatus::AccessFailed;
        if (!allocated) {
            if (!WriteTlsBit(index, true)) return Win32PebTlsStatus::AccessFailed;
            *out_index = index;
            return Win32PebTlsStatus::Success;
        }
    }
    for (std::uint32_t index =
             static_cast<std::uint32_t>(kWin32Peb32TlsBitmapCount);
         index < kWin32Teb32DynamicTlsCapacity; ++index) {
        bool allocated = false;
        if (!ReadTlsBit(index, &allocated)) return Win32PebTlsStatus::AccessFailed;
        if (!allocated) {
            if (!WriteTlsBit(index, true)) return Win32PebTlsStatus::AccessFailed;
            *out_index = index;
            return Win32PebTlsStatus::Success;
        }
    }
    return Win32PebTlsStatus::NoAvailableIndices;
}

Win32PebTlsStatus Win32PebContext::FreeTlsIndex(
    std::uint32_t index) noexcept {
    if (!initialized_ || index >= kWin32Teb32DynamicTlsCapacity ||
        index == 0U) {
        return Win32PebTlsStatus::InvalidArgument;
    }
    bool allocated = false;
    if (!ReadTlsBit(index, &allocated)) return Win32PebTlsStatus::AccessFailed;
    if (!allocated) return Win32PebTlsStatus::IndexNotAllocated;
    return WriteTlsBit(index, false) ? Win32PebTlsStatus::Success
                                     : Win32PebTlsStatus::AccessFailed;
}

Win32PebTlsStatus Win32PebContext::IsTlsIndexAllocated(
    std::uint32_t index, bool* out_allocated) const noexcept {
    if (out_allocated == nullptr) return Win32PebTlsStatus::InvalidArgument;
    // A failed query must not preserve a caller's previous allocation state.
    *out_allocated = false;
    if (!initialized_ || index >= kWin32Teb32DynamicTlsCapacity) {
        return Win32PebTlsStatus::InvalidArgument;
    }
    return ReadTlsBit(index, out_allocated) ? Win32PebTlsStatus::Success
                                            : Win32PebTlsStatus::AccessFailed;
}

Win32TebContext::Win32TebContext(
    X86GuestMemory* memory,
    Win32ThreadContext* thread_context,
    std::uint32_t process_id,
    std::uint32_t teb_address,
    std::uint32_t tls_vector_address,
    std::uint32_t stack_base,
    std::uint32_t stack_limit,
    std::uint32_t peb_address,
    std::uint16_t fs_selector) noexcept
    : memory_(memory),
      thread_context_(thread_context),
      process_id_(process_id),
      teb_address_(teb_address),
      tls_vector_address_(tls_vector_address),
      stack_base_(stack_base),
      stack_limit_(stack_limit),
      peb_address_(peb_address),
      fs_selector_(fs_selector) {}

Win32TebContext::~Win32TebContext() {
    // The guest memory and thread context must outlive this owner.
    if (teb_mapped_ || tls_vector_mapped_ ||
        tls_expansion_slots_mapped_ || initialized_ || peb_context_ != nullptr) {
        (void)Destroy();
    }

    // A failed best-effort Destroy() must not leave this dead object in the
    // PEB's callback table. Explicit callers can still retry Destroy() before
    // object lifetime ends when they need guaranteed guest-memory cleanup.
    if (peb_context_ != nullptr) {
        Win32PebContext* peb = peb_context_;
        peb_context_ = nullptr;
        (void)peb->UnregisterTebReference(this);
    }
}

Win32TebStatus Win32TebContext::Initialize() noexcept {
    if (initialized_) {
        return Win32TebStatus::AlreadyInitialized;
    }
    if (teb_mapped_ || tls_vector_mapped_ || tls_expansion_slots_mapped_) {
        // A prior cleanup was incomplete; let the caller retry Destroy first.
        return Win32TebStatus::CleanupFailed;
    }
    if (memory_ == nullptr || thread_context_ == nullptr ||
        process_id_ == 0U || teb_address_ == 0U ||
        tls_vector_address_ == 0U ||
        (teb_address_ & (kGuestMemoryPageSize - 1U)) != 0U ||
        (tls_vector_address_ & (kGuestMemoryPageSize - 1U)) != 0U ||
        !IsValidGuestRange(teb_address_, kWin32Teb32Size) ||
        !IsValidGuestRange(tls_vector_address_, kGuestMemoryPageSize) ||
        !IsStackRangeValid(stack_base_, stack_limit_) ||
        fs_selector_ == 0U || (fs_selector_ & 0x3U) != 0x3U) {
        return Win32TebStatus::InvalidArgument;
    }

    const std::uint64_t teb_begin = teb_address_;
    const std::uint64_t teb_end = teb_begin + kWin32Teb32Size;
    const std::uint64_t tls_begin = tls_vector_address_;
    const std::uint64_t tls_end = tls_begin + kGuestMemoryPageSize;
    const std::uint64_t stack_begin = stack_limit_;
    const std::uint64_t stack_end = stack_base_;
    if (RangesOverlap(teb_begin, teb_end, tls_begin, tls_end) ||
        RangesOverlap(teb_begin, teb_end, stack_begin, stack_end) ||
        RangesOverlap(tls_begin, tls_end, stack_begin, stack_end)) {
        return Win32TebStatus::InvalidArgument;
    }
    if (peb_address_ != 0U &&
        !memory_->IsMapped(peb_address_, 1U, kGuestMemoryRead)) {
        return Win32TebStatus::InvalidArgument;
    }

    const GuestMemoryPermissions permissions =
        kGuestMemoryRead | kGuestMemoryWrite;
    if (memory_->MapZeroed(teb_address_, kWin32Teb32Size, permissions) !=
        GuestMemoryError::None) {
        return Win32TebStatus::TebMappingFailed;
    }
    teb_mapped_ = true;

    if (memory_->MapZeroed(tls_vector_address_,
                           kGuestMemoryPageSize,
                           permissions) != GuestMemoryError::None) {
        const GuestMemoryError cleanup =
            memory_->UnmapRegion(teb_address_);
        if (cleanup == GuestMemoryError::None) {
            teb_mapped_ = false;
            return Win32TebStatus::TlsVectorMappingFailed;
        }
        return Win32TebStatus::CleanupFailed;
    }
    tls_vector_mapped_ = true;

    std::array<std::uint8_t, kWin32Teb32PrefixSize> prefix{};
    StoreU32(0xffffffffU, prefix.data() + kWin32Teb32ExceptionListOffset);
    StoreU32(stack_base_, prefix.data() + kWin32Teb32StackBaseOffset);
    StoreU32(stack_limit_, prefix.data() + kWin32Teb32StackLimitOffset);
    StoreU32(0U, prefix.data() + kWin32Teb32SubsystemTibOffset);
    StoreU32(0U, prefix.data() + kWin32Teb32FiberDataOffset);
    StoreU32(0U, prefix.data() + kWin32Teb32ArbitraryUserPointerOffset);
    StoreU32(teb_address_, prefix.data() + kWin32Teb32SelfOffset);
    StoreU32(0U, prefix.data() + kWin32Teb32EnvironmentPointerOffset);
    StoreU32(process_id_,
             prefix.data() + kWin32Teb32ClientProcessIdOffset);
    StoreU32(thread_context_->GetThreadId(),
             prefix.data() + kWin32Teb32ClientThreadIdOffset);
    StoreU32(0U, prefix.data() + kWin32Teb32ActiveRpcHandleOffset);
    StoreU32(tls_vector_address_,
             prefix.data() + kWin32Teb32TlsVectorOffset);
    StoreU32(peb_address_, prefix.data() + kWin32Teb32PebOffset);
    StoreU32(thread_context_->GetLastError(),
             prefix.data() + kWin32Teb32LastErrorOffset);

    if (memory_->WriteBytes(teb_address_, prefix.data(), prefix.size()) !=
        GuestMemoryError::None) {
        const GuestMemoryError teb_cleanup =
            memory_->UnmapRegion(teb_address_);
        if (teb_cleanup == GuestMemoryError::None) {
            teb_mapped_ = false;
        }
        const GuestMemoryError tls_cleanup =
            memory_->UnmapRegion(tls_vector_address_);
        if (tls_cleanup == GuestMemoryError::None) {
            tls_vector_mapped_ = false;
        }
        return teb_mapped_ || tls_vector_mapped_
                   ? Win32TebStatus::CleanupFailed
                   : Win32TebStatus::InitializationWriteFailed;
    }

    if (!thread_context_->BindGuestTeb(memory_, teb_address_)) {
        const GuestMemoryError teb_cleanup =
            memory_->UnmapRegion(teb_address_);
        if (teb_cleanup == GuestMemoryError::None) {
            teb_mapped_ = false;
        }
        const GuestMemoryError tls_cleanup =
            memory_->UnmapRegion(tls_vector_address_);
        if (tls_cleanup == GuestMemoryError::None) {
            tls_vector_mapped_ = false;
        }
        return teb_mapped_ || tls_vector_mapped_
                   ? Win32TebStatus::CleanupFailed
                   : Win32TebStatus::ThreadBindingFailed;
    }

    initialized_ = true;
    peb_binding_lost_ = false;
    return Win32TebStatus::Success;
}

void Win32TebContext::OnProcessPebDestroyed(
    Win32PebContext* peb) noexcept {
    if (peb == nullptr || peb_context_ != peb) return;

    peb_context_ = nullptr;
    peb_binding_lost_ = true;

    // Clear the guest-visible reference when permissions allow it. The host
    // binding is invalidated regardless of whether this best-effort write works.
    if (initialized_ && memory_ != nullptr) {
        const std::uint8_t null_peb[sizeof(std::uint32_t)]{};
        (void)memory_->WriteBytes(
            teb_address_ + kWin32Teb32PebOffset,
            null_peb, sizeof(null_peb));
    }
}

Win32TebStatus Win32TebContext::Destroy() noexcept {
    if (!initialized_ && !teb_mapped_ && !tls_vector_mapped_ &&
        !tls_expansion_slots_mapped_ && peb_context_ == nullptr) {
        return Win32TebStatus::NotInitialized;
    }
    if (initialized_) {
        if (thread_context_ == nullptr ||
            !thread_context_->UnbindGuestTeb(memory_, teb_address_)) {
            return Win32TebStatus::ThreadBindingFailed;
        }
        initialized_ = false;
    }

    // Remove the TEB first so no guest-visible pointer can target a TLS vector
    // after its backing mapping is released.
    if (teb_mapped_) {
        // UnmapRange also handles fragments left by guest VirtualProtect calls.
        const GuestMemoryError error = memory_->UnmapRange(
            teb_address_, kWin32Teb32Size);
        if (error != GuestMemoryError::None) {
            if (thread_context_ != nullptr &&
                thread_context_->BindGuestTeb(memory_, teb_address_)) {
                initialized_ = true;
                return Win32TebStatus::UnmapFailed;
            }
            return Win32TebStatus::CleanupFailed;
        }
        teb_mapped_ = false;
    }

    // Once the guest TEB mapping is gone, it no longer holds a live PEB pointer.
    if (peb_context_ != nullptr) {
        (void)peb_context_->UnregisterTebReference(this);
        peb_context_ = nullptr;
    }

    if (tls_expansion_slots_mapped_) {
        // UnmapRange also handles a page split by a guest VirtualProtect call.
        const GuestMemoryError error = memory_->UnmapRange(
            tls_expansion_slots_address_, kWin32Teb32TlsExpansionSlotsSize);
        if (error != GuestMemoryError::None) {
            return Win32TebStatus::UnmapFailed;
        }
        tls_expansion_slots_mapped_ = false;
        tls_expansion_slots_address_ = 0U;
    }

    if (tls_vector_mapped_) {
        // The guest may have changed permissions and split this owned page.
        const GuestMemoryError error = memory_->UnmapRange(
            tls_vector_address_, kGuestMemoryPageSize);
        if (error != GuestMemoryError::None) {
            return Win32TebStatus::UnmapFailed;
        }
        tls_vector_mapped_ = false;
    }
    return Win32TebStatus::Success;
}

bool Win32TebContext::IsInitialized() const noexcept {
    return initialized_;
}

bool Win32TebContext::IsBackedBy(
    const X86GuestMemory* memory) const noexcept {
    return initialized_ && memory != nullptr && memory_ == memory;
}

bool Win32TebContext::BindProcessPebContext(
    Win32PebContext* peb) noexcept {
    if (!initialized_ || peb_binding_lost_ || peb == nullptr ||
        peb->GetPebAddress() != peb_address_ || !peb->OwnsTeb(this)) {
        return false;
    }
    if (peb_context_ != nullptr) return peb_context_ == peb;

    if (peb->RegisterTebReference(this) != Win32PebStatus::Success) {
        return false;
    }
    peb_context_ = peb;
    return true;
}

std::uint32_t Win32TebContext::GetTebAddress() const noexcept {
    return teb_address_;
}

std::uint32_t Win32TebContext::GetPebAddress() const noexcept {
    return peb_address_;
}

bool Win32TebContext::ReferencesPeb(
    std::uint32_t peb_address) const noexcept {
    if (!initialized_ || peb_binding_lost_ || memory_ == nullptr || peb_address == 0U ||
        peb_address_ != peb_address) {
        return false;
    }

    std::uint8_t bytes[sizeof(std::uint32_t)]{};
    return memory_->ReadBytes(teb_address_ + kWin32Teb32PebOffset,
                              bytes, sizeof(bytes)) == GuestMemoryError::None &&
           LoadU32(bytes) == peb_address;
}

Win32ThreadContext* Win32TebContext::GetThreadContext() const noexcept {
    return initialized_ ? thread_context_ : nullptr;
}

std::uint32_t Win32TebContext::GetStaticTlsVectorAddress() const noexcept {
    return tls_vector_address_;
}

bool Win32TebContext::GetFsSegmentState(
    X86SegmentRegisterState* out_state) const noexcept {
    if (out_state == nullptr) {
        return false;
    }
    // A failed query must not preserve stale guest FS segment state.
    *out_state = X86SegmentRegisterState{};
    if (!initialized_) {
        return false;
    }
    X86SegmentRegisterState state{};
    state.selector = fs_selector_;
    state.attributes = kWin32Teb32FsAttributes;
    state.base = teb_address_;
    state.limit = kWin32Teb32Size - 1U;
    *out_state = state;
    return true;
}

bool Win32TebContext::ApplyToDllMainOptions(
    DllMainCallOptions* options) const noexcept {
    if (options == nullptr) {
        return false;
    }
    X86SegmentRegisterState fs{};
    if (!GetFsSegmentState(&fs)) {
        return false;
    }
    options->initial_segments.fs = fs;
    return true;
}

bool Win32TebContext::SetStaticTlsBlock(
    std::size_t index,
    std::uint32_t guest_address) noexcept {
    if (!initialized_ || index >= kWin32Teb32StaticTlsCapacity ||
        (guest_address != 0U && !memory_->IsAddressMapped(guest_address, 1U))) {
        return false;
    }
    std::uint8_t bytes[sizeof(std::uint32_t)]{};
    StoreU32(guest_address, bytes);
    const std::uint32_t slot_address =
        tls_vector_address_ +
        static_cast<std::uint32_t>(index * sizeof(std::uint32_t));
    return memory_->WriteBytes(slot_address, bytes, sizeof(bytes)) ==
           GuestMemoryError::None;
}

bool Win32TebContext::GetStaticTlsBlock(
    std::size_t index,
    std::uint32_t* out_guest_address) const noexcept {
    if (out_guest_address == nullptr) {
        return false;
    }
    // Failed vector reads must not leave an earlier guest address in output.
    *out_guest_address = 0U;
    if (!initialized_ || index >= kWin32Teb32StaticTlsCapacity) {
        return false;
    }
    std::uint8_t bytes[sizeof(std::uint32_t)]{};
    const std::uint32_t slot_address =
        tls_vector_address_ +
        static_cast<std::uint32_t>(index * sizeof(std::uint32_t));
    if (memory_->ReadBytes(slot_address, bytes, sizeof(bytes)) !=
        GuestMemoryError::None) {
        return false;
    }
    *out_guest_address =
        static_cast<std::uint32_t>(bytes[0]) |
        (static_cast<std::uint32_t>(bytes[1]) << 8U) |
        (static_cast<std::uint32_t>(bytes[2]) << 16U) |
        (static_cast<std::uint32_t>(bytes[3]) << 24U);
    return true;
}


bool Win32TebContext::EnsureTlsExpansionSlots(
    std::uint32_t* out_address) noexcept {
    if (!initialized_ || out_address == nullptr || memory_ == nullptr) {
        return false;
    }

    std::uint8_t pointer_bytes[sizeof(std::uint32_t)]{};
    const std::uint32_t pointer_field =
        teb_address_ + kWin32Teb32TlsExpansionSlotsOffset;
    if (memory_->ReadBytes(pointer_field, pointer_bytes,
                           sizeof(pointer_bytes)) != GuestMemoryError::None) {
        return false;
    }

    const std::uint32_t existing = LoadU32(pointer_bytes);
    if (existing != 0U) {
        if ((existing & (kGuestMemoryPageSize - 1U)) != 0U ||
            !memory_->IsMapped(existing, kWin32Teb32TlsExpansionSlotsSize,
                               kGuestMemoryRead | kGuestMemoryWrite)) {
            return false;
        }
        if (tls_expansion_slots_mapped_ &&
            existing != tls_expansion_slots_address_) {
            return false;
        }
        *out_address = existing;
        return true;
    }

    if (tls_expansion_slots_mapped_) {
        // Restore the TEB pointer if guest code cleared it, reusing our page.
        if (tls_expansion_slots_address_ == 0U ||
            !memory_->IsMapped(tls_expansion_slots_address_,
                               kWin32Teb32TlsExpansionSlotsSize,
                               kGuestMemoryRead | kGuestMemoryWrite)) {
            return false;
        }
        StoreU32(tls_expansion_slots_address_, pointer_bytes);
        if (memory_->WriteBytes(pointer_field, pointer_bytes,
                                sizeof(pointer_bytes)) !=
            GuestMemoryError::None) {
            return false;
        }
        *out_address = tls_expansion_slots_address_;
        return true;
    }

    const std::uint64_t stack_begin = stack_limit_;
    const std::uint64_t stack_end = stack_base_;
    for (std::uint64_t candidate = kTlsExpansionArenaBase;
         candidate + kWin32Teb32TlsExpansionSlotsSize <=
             kTlsExpansionArenaEnd;
         candidate += kGuestMemoryPageSize) {
        const std::uint64_t candidate_end =
            candidate + kWin32Teb32TlsExpansionSlotsSize;
        if (RangesOverlap(candidate, candidate_end, stack_begin, stack_end)) {
            continue;
        }

        const GuestMemoryError mapped = memory_->MapZeroed(
            static_cast<std::uint32_t>(candidate),
            kWin32Teb32TlsExpansionSlotsSize,
            kGuestMemoryRead | kGuestMemoryWrite);
        if (mapped == GuestMemoryError::Overlap) {
            continue;
        }
        if (mapped != GuestMemoryError::None) {
            return false;
        }

        tls_expansion_slots_address_ = static_cast<std::uint32_t>(candidate);
        tls_expansion_slots_mapped_ = true;

        std::uint8_t bytes[sizeof(std::uint32_t)]{};
        StoreU32(tls_expansion_slots_address_, bytes);
        if (memory_->WriteBytes(pointer_field, bytes, sizeof(bytes)) !=
            GuestMemoryError::None) {
            // Retain ownership if rollback itself fails so Destroy can retry.
            if (memory_->UnmapRegion(tls_expansion_slots_address_) ==
                GuestMemoryError::None) {
                tls_expansion_slots_address_ = 0U;
                tls_expansion_slots_mapped_ = false;
            }
            return false;
        }

        *out_address = tls_expansion_slots_address_;
        return true;
    }
    return false;
}

bool Win32TebContext::GetDynamicTlsValue(
    std::size_t index, std::uint32_t* out_value) const noexcept {
    if (out_value == nullptr) {
        return false;
    }
    // Failed guest TLS reads must not expose a caller's stale slot value.
    *out_value = 0U;
    if (!initialized_ || index >= kWin32Teb32DynamicTlsCapacity) {
        return false;
    }

    std::uint32_t slot_address = 0U;
    if (index < kWin32Teb32TlsSlotsCount) {
        slot_address = teb_address_ + kWin32Teb32TlsSlotsOffset +
            static_cast<std::uint32_t>(index * sizeof(std::uint32_t));
    } else {
        std::uint8_t pointer_bytes[sizeof(std::uint32_t)]{};
        if (memory_->ReadBytes(
                teb_address_ + kWin32Teb32TlsExpansionSlotsOffset,
                pointer_bytes, sizeof(pointer_bytes)) != GuestMemoryError::None) {
            return false;
        }
        const std::uint32_t expansion = LoadU32(pointer_bytes);
        if (expansion == 0U) {
            *out_value = 0U;
            return true;
        }
        if ((expansion & (kGuestMemoryPageSize - 1U)) != 0U ||
            (tls_expansion_slots_mapped_ &&
             expansion != tls_expansion_slots_address_)) {
            return false;
        }
        if (!memory_->IsMapped(expansion, kWin32Teb32TlsExpansionSlotsSize,
                               kGuestMemoryRead)) {
            return false;
        }
        slot_address = expansion +
            static_cast<std::uint32_t>(
                (index - kWin32Teb32TlsSlotsCount) * sizeof(std::uint32_t));
    }

    std::uint8_t bytes[sizeof(std::uint32_t)]{};
    if (memory_->ReadBytes(slot_address, bytes, sizeof(bytes)) !=
        GuestMemoryError::None) {
        return false;
    }
    *out_value = LoadU32(bytes);
    return true;
}

bool Win32TebContext::SetDynamicTlsValue(
    std::size_t index, std::uint32_t value) noexcept {
    if (!initialized_ || index >= kWin32Teb32DynamicTlsCapacity) {
        return false;
    }

    std::uint32_t slot_address = 0U;
    if (index < kWin32Teb32TlsSlotsCount) {
        slot_address = teb_address_ + kWin32Teb32TlsSlotsOffset +
            static_cast<std::uint32_t>(index * sizeof(std::uint32_t));
    } else {
        std::uint8_t pointer_bytes[sizeof(std::uint32_t)]{};
        if (memory_->ReadBytes(
                teb_address_ + kWin32Teb32TlsExpansionSlotsOffset,
                pointer_bytes, sizeof(pointer_bytes)) != GuestMemoryError::None) {
            return false;
        }
        std::uint32_t expansion = LoadU32(pointer_bytes);
        if (expansion == 0U) {
            // Windows allocates expansion storage lazily; writing NULL does
            // not needlessly create the 1,024-slot backing page.
            if (value == 0U) {
                return true;
            }
            if (!EnsureTlsExpansionSlots(&expansion)) {
                return false;
            }
        } else {
            if ((expansion & (kGuestMemoryPageSize - 1U)) != 0U ||
                (tls_expansion_slots_mapped_ &&
                 expansion != tls_expansion_slots_address_)) {
                return false;
            }
            if (!memory_->IsMapped(
                    expansion, kWin32Teb32TlsExpansionSlotsSize,
                    kGuestMemoryRead | kGuestMemoryWrite)) {
                return false;
            }
        }
        slot_address = expansion +
            static_cast<std::uint32_t>(
                (index - kWin32Teb32TlsSlotsCount) * sizeof(std::uint32_t));
    }

    std::uint8_t bytes[sizeof(std::uint32_t)]{};
    StoreU32(value, bytes);
    return memory_->WriteBytes(slot_address, bytes, sizeof(bytes)) ==
           GuestMemoryError::None;
}

bool Win32TebContext::PrepareDynamicTlsSlot(std::size_t index) noexcept {
    if (!initialized_ || index >= kWin32Teb32DynamicTlsCapacity) {
        return false;
    }
    if (index >= kWin32Teb32TlsSlotsCount) {
        std::uint32_t expansion_address = 0U;
        if (!EnsureTlsExpansionSlots(&expansion_address)) {
            return false;
        }
    }
    return SetDynamicTlsValue(index, 0U);
}

bool Win32TebContext::ClearDynamicTlsValues() noexcept {
    if (!initialized_ || memory_ == nullptr) {
        return false;
    }

    // Validate the expansion pointer and both backing ranges before clearing
    // either array. A corrupt or read-only expansion array must not erase the
    // inline TLS values first.
    std::uint8_t pointer_bytes[sizeof(std::uint32_t)]{};
    if (memory_->ReadBytes(
            teb_address_ + kWin32Teb32TlsExpansionSlotsOffset,
            pointer_bytes, sizeof(pointer_bytes)) != GuestMemoryError::None) {
        return false;
    }
    const std::uint32_t expansion = LoadU32(pointer_bytes);
    if (expansion != 0U &&
        ((expansion & (kGuestMemoryPageSize - 1U)) != 0U ||
         (tls_expansion_slots_mapped_ &&
          expansion != tls_expansion_slots_address_) ||
         !memory_->IsMapped(expansion, kWin32Teb32TlsExpansionSlotsSize,
                            kGuestMemoryRead | kGuestMemoryWrite))) {
        return false;
    }

    constexpr std::size_t kInlineSlotsSize =
        kWin32Teb32TlsSlotsCount * sizeof(std::uint32_t);
    const std::uint32_t inline_slots_address =
        teb_address_ + kWin32Teb32TlsSlotsOffset;
    if (!memory_->IsMapped(inline_slots_address,
                           static_cast<std::uint32_t>(kInlineSlotsSize),
                           kGuestMemoryRead | kGuestMemoryWrite)) {
        return false;
    }

    // Keep snapshots so an unexpected write failure can restore an earlier
    // range instead of leaving the two guest-visible arrays out of sync.
    std::array<std::uint8_t, kInlineSlotsSize> previous_inline{};
    if (memory_->ReadBytes(inline_slots_address, previous_inline.data(),
                           previous_inline.size()) != GuestMemoryError::None) {
        return false;
    }

    std::array<std::uint8_t, kWin32Teb32TlsExpansionSlotsSize>
        previous_expansion{};
    if (expansion != 0U &&
        memory_->ReadBytes(expansion, previous_expansion.data(),
                           previous_expansion.size()) != GuestMemoryError::None) {
        return false;
    }

    std::array<std::uint8_t, kInlineSlotsSize> cleared_inline{};
    if (memory_->WriteBytes(inline_slots_address, cleared_inline.data(),
                            cleared_inline.size()) != GuestMemoryError::None) {
        (void)memory_->WriteBytes(inline_slots_address, previous_inline.data(),
                                  previous_inline.size());
        return false;
    }

    if (expansion != 0U) {
        std::array<std::uint8_t, kWin32Teb32TlsExpansionSlotsSize>
            cleared_expansion{};
        if (memory_->WriteBytes(expansion, cleared_expansion.data(),
                                cleared_expansion.size()) !=
            GuestMemoryError::None) {
            (void)memory_->WriteBytes(expansion, previous_expansion.data(),
                                      previous_expansion.size());
            (void)memory_->WriteBytes(inline_slots_address,
                                      previous_inline.data(),
                                      previous_inline.size());
            return false;
        }
    }
    return true;
}


namespace {

std::uint64_t AlignUp(std::uint64_t value,
                      std::uint32_t alignment) noexcept {
    const std::uint64_t mask = static_cast<std::uint64_t>(alignment) - 1U;
    return (value + mask) & ~mask;
}

bool IsFullyMappedOwnedRangeInGuestMemory(const X86GuestMemory* memory,
                            std::uint32_t address,
                            std::uint32_t size) noexcept {
    if (memory == nullptr || address == 0U || size == 0U ||
        !memory->IsAddressMapped(address, size)) {
        return false;
    }

    // ProtectRange may split an owned allocation into adjacent regions. Accept
    // those fragments, but reject regions that extend beyond the original range
    // because UnmapRange must not remove bytes outside this allocation.
    const std::uint64_t range_begin = address;
    const std::uint64_t range_end = range_begin + size;
    for (std::size_t index = 0U; index < memory->GetRegionCount(); ++index) {
        GuestMemoryRegionInfo info{};
        if (!memory->GetRegionInfo(index, &info)) {
            return false;
        }
        const std::uint64_t region_begin = info.base;
        const std::uint64_t region_end = region_begin + info.size;
        if (region_begin < range_end && range_begin < region_end &&
            (region_begin < range_begin || region_end > range_end)) {
            return false;
        }
    }
    return true;
}

}  // namespace

Win32StaticTlsManager::Win32StaticTlsManager(
    X86GuestMemory* memory,
    std::uint32_t arena_base,
    std::uint32_t arena_end) noexcept
    : memory_(memory),
      arena_base_(arena_base),
      arena_end_(arena_end) {}

bool Win32StaticTlsManager::FindFreeAddress(
    std::uint32_t size,
    std::uint32_t alignment,
    std::uint32_t* out_address) const noexcept {
    if (memory_ == nullptr || out_address == nullptr || size == 0U ||
        alignment == 0U || (alignment & (alignment - 1U)) != 0U ||
        arena_base_ == 0U || arena_end_ <= arena_base_) {
        return false;
    }

    std::uint64_t candidate = AlignUp(arena_base_, alignment);
    const std::uint64_t arena_end = arena_end_;
    while (candidate + size <= arena_end) {
        bool moved_past_region = false;
        for (std::size_t index = 0U; index < memory_->GetRegionCount(); ++index) {
            GuestMemoryRegionInfo region{};
            if (!memory_->GetRegionInfo(index, &region)) {
                continue;
            }
            const std::uint64_t region_begin = region.base;
            const std::uint64_t region_end = region_begin + region.size;
            const std::uint64_t candidate_end = candidate + size;
            if (candidate < region_end && region_begin < candidate_end) {
                candidate = AlignUp(region_end, alignment);
                moved_past_region = true;
                break;
            }
        }
        if (!moved_past_region) {
            *out_address = static_cast<std::uint32_t>(candidate);
            return true;
        }
    }
    return false;
}

Win32StaticTlsStatus Win32StaticTlsManager::AllocateBlock(
    const ModuleRecord& module,
    std::uint32_t* out_address) noexcept {
    if (memory_ == nullptr || out_address == nullptr ||
        module.block_size == 0U || module.block_size >
            kWin32MaximumStaticTlsBlockSize ||
        module.alignment < 4U ||
        (module.alignment & (module.alignment - 1U)) != 0U) {
        return Win32StaticTlsStatus::InvalidArgument;
    }

    std::uint32_t address = 0U;
    if (!FindFreeAddress(module.block_size, module.alignment, &address)) {
        return Win32StaticTlsStatus::AddressSpaceExhausted;
    }

    try {
        const GuestMemoryError map_error = memory_->MapZeroed(
            address, module.block_size,
            kGuestMemoryRead | kGuestMemoryWrite);
        if (map_error != GuestMemoryError::None) {
            return map_error == GuestMemoryError::OutOfMemory
                       ? Win32StaticTlsStatus::AllocationFailed
                       : Win32StaticTlsStatus::AllocationFailed;
        }
    } catch (const std::bad_alloc&) {
        return Win32StaticTlsStatus::AllocationFailed;
    }

    std::array<std::uint8_t, 4096U> buffer{};
    std::uint32_t copied = 0U;
    while (copied < module.template_size) {
        const std::size_t chunk = std::min<std::size_t>(
            buffer.size(), module.template_size - copied);
        const GuestMemoryError read_error = memory_->ReadBytes(
            module.template_address + copied, buffer.data(), chunk);
        if (read_error != GuestMemoryError::None) {
            const GuestMemoryError cleanup = memory_->UnmapRegion(address);
            return cleanup == GuestMemoryError::None
                       ? Win32StaticTlsStatus::GuestMemoryAccessFailed
                       : Win32StaticTlsStatus::RollbackFailed;
        }
        const GuestMemoryError write_error = memory_->WriteBytes(
            address + copied, buffer.data(), chunk);
        if (write_error != GuestMemoryError::None) {
            const GuestMemoryError cleanup = memory_->UnmapRegion(address);
            return cleanup == GuestMemoryError::None
                       ? Win32StaticTlsStatus::GuestMemoryWriteFailed
                       : Win32StaticTlsStatus::RollbackFailed;
        }
        copied += static_cast<std::uint32_t>(chunk);
    }

    *out_address = address;
    return Win32StaticTlsStatus::Success;
}

bool Win32StaticTlsManager::IsFullyMappedOwnedRange(
    std::uint32_t address,
    std::uint32_t size) const noexcept {
    return IsFullyMappedOwnedRangeInGuestMemory(memory_, address, size);
}

Win32StaticTlsStatus Win32StaticTlsManager::RegisterThread(
    Win32TebContext* teb) noexcept {
    if (memory_ == nullptr || teb == nullptr || !teb->IsBackedBy(memory_)) {
        return Win32StaticTlsStatus::InvalidArgument;
    }
    for (const ThreadRecord& thread : threads_) {
        if (thread.teb == teb) {
            return Win32StaticTlsStatus::DuplicateThread;
        }
    }
    if (threads_.size() >= kWin32MaximumStaticTlsThreads) {
        return Win32StaticTlsStatus::CapacityExceeded;
    }

    ThreadRecord new_thread{};
    new_thread.teb = teb;
    for (std::size_t index = 0U; index < modules_.size(); ++index) {
        const ModuleRecord& module = modules_[index];
        if (!module.active) {
            continue;
        }

        std::uint32_t existing_block = 0U;
        if (!teb->GetStaticTlsBlock(index, &existing_block)) {
            return Win32StaticTlsStatus::GuestMemoryAccessFailed;
        }
        if (existing_block != 0U) {
            return Win32StaticTlsStatus::TlsSlotUnavailable;
        }

        std::uint32_t block_address = 0U;
        const Win32StaticTlsStatus allocation =
            AllocateBlock(module, &block_address);
        if (allocation != Win32StaticTlsStatus::Success) {
            bool rollback_ok = true;
            for (std::size_t rollback = index; rollback > 0U; --rollback) {
                const std::size_t slot = rollback - 1U;
                const std::uint32_t previous = new_thread.blocks[slot];
                if (previous == 0U) {
                    continue;
                }
                if (!teb->SetStaticTlsBlock(slot, 0U) ||
                    memory_->UnmapRegion(previous) != GuestMemoryError::None) {
                    rollback_ok = false;
                }
            }
            return rollback_ok ? allocation : Win32StaticTlsStatus::RollbackFailed;
        }
        if (!teb->SetStaticTlsBlock(index, block_address)) {
            const GuestMemoryError cleanup = memory_->UnmapRegion(block_address);
            bool rollback_ok = cleanup == GuestMemoryError::None;
            for (std::size_t rollback = index; rollback > 0U; --rollback) {
                const std::size_t slot = rollback - 1U;
                const std::uint32_t previous = new_thread.blocks[slot];
                if (previous == 0U) {
                    continue;
                }
                if (!teb->SetStaticTlsBlock(slot, 0U) ||
                    memory_->UnmapRegion(previous) != GuestMemoryError::None) {
                    rollback_ok = false;
                }
            }
            return rollback_ok ? Win32StaticTlsStatus::GuestMemoryWriteFailed
                               : Win32StaticTlsStatus::RollbackFailed;
        }
        new_thread.blocks[index] = block_address;
    }

    try {
        threads_.push_back(new_thread);
    } catch (const std::bad_alloc&) {
        bool rollback_ok = true;
        for (std::size_t index = 0U; index < new_thread.blocks.size(); ++index) {
            const std::uint32_t block = new_thread.blocks[index];
            if (block == 0U) {
                continue;
            }
            if (!teb->SetStaticTlsBlock(index, 0U) ||
                memory_->UnmapRegion(block) != GuestMemoryError::None) {
                rollback_ok = false;
            }
        }
        return rollback_ok ? Win32StaticTlsStatus::OutOfMemory
                           : Win32StaticTlsStatus::RollbackFailed;
    }
    return Win32StaticTlsStatus::Success;
}

Win32StaticTlsStatus Win32StaticTlsManager::UnregisterThread(
    Win32TebContext* teb) noexcept {
    if (memory_ == nullptr || teb == nullptr) {
        return Win32StaticTlsStatus::InvalidArgument;
    }
    const auto thread_it = std::find_if(
        threads_.begin(), threads_.end(),
        [teb](const ThreadRecord& thread) { return thread.teb == teb; });
    if (thread_it == threads_.end()) {
        return Win32StaticTlsStatus::ThreadNotFound;
    }
    if (!teb->IsBackedBy(memory_)) {
        return Win32StaticTlsStatus::InvalidArgument;
    }

    const std::size_t thread_index =
        static_cast<std::size_t>(thread_it - threads_.begin());
    for (std::size_t index = 0U; index < modules_.size(); ++index) {
        const std::uint32_t block = thread_it->blocks[index];
        if (block == 0U) {
            continue;
        }
        std::uint32_t vector_block = 0U;
        if (!teb->GetStaticTlsBlock(index, &vector_block) ||
            vector_block != block ||
            !memory_->IsMapped(
                teb->GetStaticTlsVectorAddress() +
                    static_cast<std::uint32_t>(index * sizeof(std::uint32_t)),
                sizeof(std::uint32_t), kGuestMemoryRead | kGuestMemoryWrite) ||
            !IsFullyMappedOwnedRange(block, modules_[index].block_size)) {
            return Win32StaticTlsStatus::GuestMemoryAccessFailed;
        }
    }

    // All vector slots and backing blocks are preflighted before mutation.
    for (std::size_t index = 0U; index < modules_.size(); ++index) {
        const std::uint32_t block = thread_it->blocks[index];
        if (block != 0U && !teb->SetStaticTlsBlock(index, 0U)) {
            for (std::size_t restore = 0U; restore < index; ++restore) {
                if (thread_it->blocks[restore] != 0U) {
                    (void)teb->SetStaticTlsBlock(
                        restore, thread_it->blocks[restore]);
                }
            }
            return Win32StaticTlsStatus::RollbackFailed;
        }
    }
    for (std::size_t index = 0U; index < modules_.size(); ++index) {
        const std::uint32_t block = thread_it->blocks[index];
        if (block != 0U &&
            memory_->UnmapRange(block, modules_[index].block_size) !=
                GuestMemoryError::None) {
            return Win32StaticTlsStatus::RollbackFailed;
        }
    }

    threads_.erase(threads_.begin() + static_cast<std::ptrdiff_t>(thread_index));
    return Win32StaticTlsStatus::Success;
}

Win32StaticTlsStatus Win32StaticTlsManager::RegisterModule(
    const PeMappedImage& image,
    std::uint32_t* out_tls_index) noexcept {
    if (out_tls_index == nullptr) {
        return Win32StaticTlsStatus::InvalidArgument;
    }
    // Do not expose a stale TLS index when registration fails.
    *out_tls_index = 0xffffffffU;
    if (memory_ == nullptr) {
        return Win32StaticTlsStatus::InvalidArgument;
    }
    if (image.guest_base == 0U || image.info.machine != 0x014cU ||
        image.info.image_size == 0U ||
        image.info.tls_directory.rva == 0U ||
        image.info.tls_directory.size < 24U ||
        static_cast<std::uint64_t>(image.guest_base) +
                image.info.image_size > 0x100000000ULL ||
        image.tls.template_end_rva < image.tls.template_start_rva ||
        image.tls.template_end_rva > image.info.image_size ||
        image.tls.index_rva == 0U ||
        static_cast<std::uint64_t>(image.tls.index_rva) + sizeof(std::uint32_t) >
            image.info.image_size) {
        return Win32StaticTlsStatus::InvalidImage;
    }
    for (const ModuleRecord& module : modules_) {
        if (module.active && module.guest_image_base == image.guest_base) {
            return Win32StaticTlsStatus::DuplicateModule;
        }
    }

    const std::uint32_t template_size =
        image.tls.template_end_rva - image.tls.template_start_rva;
    const std::uint64_t total_size =
        static_cast<std::uint64_t>(template_size) +
        image.tls.size_of_zero_fill;
    if (total_size > kWin32MaximumStaticTlsBlockSize) {
        return Win32StaticTlsStatus::InvalidImage;
    }

    const std::uint32_t alignment_code =
        (image.tls.characteristics >> 20U) & 0x0fU;
    if (alignment_code == 0x0fU) {
        return Win32StaticTlsStatus::InvalidImage;
    }
    const std::uint32_t declared_alignment =
        alignment_code == 0U ? 1U : (1U << (alignment_code - 1U));
    const std::uint32_t alignment = std::max(4U, declared_alignment);
    const std::uint32_t block_size = static_cast<std::uint32_t>(
        std::max<std::uint64_t>(4U, total_size));

    const std::uint64_t index_address_64 =
        static_cast<std::uint64_t>(image.guest_base) + image.tls.index_rva;
    const std::uint64_t template_address_64 =
        static_cast<std::uint64_t>(image.guest_base) +
        image.tls.template_start_rva;
    if (index_address_64 + sizeof(std::uint32_t) > 0x100000000ULL ||
        template_address_64 > 0xffffffffULL ||
        !memory_->IsMapped(static_cast<std::uint32_t>(index_address_64),
                           sizeof(std::uint32_t),
                           kGuestMemoryRead | kGuestMemoryWrite)) {
        return Win32StaticTlsStatus::InvalidTlsIndexAddress;
    }
    if (template_size != 0U &&
        !memory_->IsMapped(static_cast<std::uint32_t>(template_address_64),
                           template_size, kGuestMemoryRead)) {
        return Win32StaticTlsStatus::GuestMemoryAccessFailed;
    }

    std::uint8_t old_index_bytes[sizeof(std::uint32_t)]{};
    const std::uint32_t index_address =
        static_cast<std::uint32_t>(index_address_64);
    if (memory_->ReadBytes(index_address, old_index_bytes,
                           sizeof(old_index_bytes)) != GuestMemoryError::None) {
        return Win32StaticTlsStatus::GuestMemoryAccessFailed;
    }

    std::size_t module_index = modules_.size();
    for (std::size_t candidate = 0U; candidate < modules_.size(); ++candidate) {
        if (modules_[candidate].active) {
            continue;
        }
        bool slot_available = true;
        for (const ThreadRecord& thread : threads_) {
            std::uint32_t existing_block = 0U;
            if (!thread.teb->GetStaticTlsBlock(candidate, &existing_block)) {
                return Win32StaticTlsStatus::GuestMemoryAccessFailed;
            }
            if (existing_block != 0U) {
                slot_available = false;
                break;
            }
        }
        if (slot_available) {
            module_index = candidate;
            break;
        }
    }
    if (module_index == modules_.size()) {
        return Win32StaticTlsStatus::CapacityExceeded;
    }

    ModuleRecord module{};
    module.active = true;
    module.guest_image_base = image.guest_base;
    module.index_address = index_address;
    module.previous_index_value = LoadU32(old_index_bytes);
    module.template_address = static_cast<std::uint32_t>(template_address_64);
    module.template_size = template_size;
    module.block_size = block_size;
    module.alignment = alignment;

    std::array<std::uint32_t, kWin32MaximumStaticTlsThreads> allocated{};
    std::size_t allocated_count = 0U;
    const auto rollback_allocations = [&]() noexcept {
        bool rollback_ok = true;
        for (std::size_t rollback = allocated_count; rollback > 0U; --rollback) {
            const std::size_t thread_index = rollback - 1U;
            Win32TebContext* teb = threads_[thread_index].teb;
            if (!teb->SetStaticTlsBlock(module_index, 0U) ||
                memory_->UnmapRegion(allocated[thread_index]) !=
                    GuestMemoryError::None) {
                rollback_ok = false;
            }
        }
        return rollback_ok;
    };

    for (std::size_t thread_index = 0U;
         thread_index < threads_.size(); ++thread_index) {
        std::uint32_t block_address = 0U;
        const Win32StaticTlsStatus allocation =
            AllocateBlock(module, &block_address);
        if (allocation != Win32StaticTlsStatus::Success) {
            return rollback_allocations()
                       ? allocation
                       : Win32StaticTlsStatus::RollbackFailed;
        }
        if (!threads_[thread_index].teb->SetStaticTlsBlock(
                module_index, block_address)) {
            const bool current_cleanup =
                memory_->UnmapRegion(block_address) == GuestMemoryError::None;
            return rollback_allocations() && current_cleanup
                       ? Win32StaticTlsStatus::GuestMemoryWriteFailed
                       : Win32StaticTlsStatus::RollbackFailed;
        }
        allocated[thread_index] = block_address;
        ++allocated_count;
    }

    std::uint8_t index_bytes[sizeof(std::uint32_t)]{};
    StoreU32(static_cast<std::uint32_t>(module_index), index_bytes);
    if (memory_->WriteBytes(index_address, index_bytes,
                            sizeof(index_bytes)) != GuestMemoryError::None) {
        return rollback_allocations()
                   ? Win32StaticTlsStatus::GuestMemoryWriteFailed
                   : Win32StaticTlsStatus::RollbackFailed;
    }

    modules_[module_index] = module;
    for (std::size_t thread_index = 0U;
         thread_index < threads_.size(); ++thread_index) {
        threads_[thread_index].blocks[module_index] =
            allocated[thread_index];
    }
    *out_tls_index = static_cast<std::uint32_t>(module_index);
    return Win32StaticTlsStatus::Success;
}

Win32StaticTlsStatus Win32StaticTlsManager::UnregisterModule(
    std::uint32_t guest_image_base) noexcept {
    if (memory_ == nullptr || guest_image_base == 0U) {
        return Win32StaticTlsStatus::InvalidArgument;
    }
    std::size_t module_index = modules_.size();
    for (std::size_t index = 0U; index < modules_.size(); ++index) {
        if (modules_[index].active &&
            modules_[index].guest_image_base == guest_image_base) {
            module_index = index;
            break;
        }
    }
    if (module_index == modules_.size()) {
        return Win32StaticTlsStatus::ModuleNotFound;
    }
    const ModuleRecord& module = modules_[module_index];
    if (!memory_->IsMapped(module.index_address, sizeof(std::uint32_t),
                           kGuestMemoryRead | kGuestMemoryWrite)) {
        return Win32StaticTlsStatus::InvalidTlsIndexAddress;
    }
    std::uint8_t current_index_bytes[sizeof(std::uint32_t)]{};
    if (memory_->ReadBytes(module.index_address, current_index_bytes,
                           sizeof(current_index_bytes)) != GuestMemoryError::None ||
        LoadU32(current_index_bytes) != module_index) {
        return Win32StaticTlsStatus::GuestMemoryAccessFailed;
    }

    for (const ThreadRecord& thread : threads_) {
        const std::uint32_t block = thread.blocks[module_index];
        if (block == 0U || thread.teb == nullptr ||
            !thread.teb->IsBackedBy(memory_)) {
            return Win32StaticTlsStatus::GuestMemoryAccessFailed;
        }
        std::uint32_t vector_block = 0U;
        if (!thread.teb->GetStaticTlsBlock(module_index, &vector_block) ||
            vector_block != block ||
            !memory_->IsMapped(
                thread.teb->GetStaticTlsVectorAddress() +
                    static_cast<std::uint32_t>(module_index * sizeof(std::uint32_t)),
                sizeof(std::uint32_t), kGuestMemoryRead | kGuestMemoryWrite) ||
            !IsFullyMappedOwnedRange(block, module.block_size)) {
            return Win32StaticTlsStatus::GuestMemoryAccessFailed;
        }
    }

    std::uint8_t old_index_bytes[sizeof(std::uint32_t)]{};
    StoreU32(module.previous_index_value, old_index_bytes);
    if (memory_->WriteBytes(module.index_address, old_index_bytes,
                            sizeof(old_index_bytes)) != GuestMemoryError::None) {
        return Win32StaticTlsStatus::GuestMemoryWriteFailed;
    }

    std::size_t cleared_threads = 0U;
    for (; cleared_threads < threads_.size(); ++cleared_threads) {
        if (!threads_[cleared_threads].teb->SetStaticTlsBlock(
                module_index, 0U)) {
            bool rollback_ok = memory_->WriteBytes(
                module.index_address, current_index_bytes,
                sizeof(current_index_bytes)) == GuestMemoryError::None;
            for (std::size_t restore = 0U; restore < cleared_threads; ++restore) {
                if (!threads_[restore].teb->SetStaticTlsBlock(
                        module_index, threads_[restore].blocks[module_index])) {
                    rollback_ok = false;
                }
            }
            return rollback_ok ? Win32StaticTlsStatus::GuestMemoryWriteFailed
                               : Win32StaticTlsStatus::RollbackFailed;
        }
    }

    for (const ThreadRecord& thread : threads_) {
        const std::uint32_t block = thread.blocks[module_index];
        if (memory_->UnmapRange(block, module.block_size) !=
                GuestMemoryError::None) {
            return Win32StaticTlsStatus::RollbackFailed;
        }
    }
    for (ThreadRecord& thread : threads_) {
        thread.blocks[module_index] = 0U;
    }
    modules_[module_index] = ModuleRecord{};
    return Win32StaticTlsStatus::Success;
}

bool Win32StaticTlsManager::GetModuleIndex(
    std::uint32_t guest_image_base,
    std::uint32_t* out_tls_index) const noexcept {
    if (out_tls_index == nullptr) {
        return false;
    }
    // A failed lookup must not leave a caller's previous module index intact.
    *out_tls_index = 0xffffffffU;
    if (guest_image_base == 0U) {
        return false;
    }
    for (std::size_t index = 0U; index < modules_.size(); ++index) {
        if (modules_[index].active &&
            modules_[index].guest_image_base == guest_image_base) {
            *out_tls_index = static_cast<std::uint32_t>(index);
            return true;
        }
    }
    return false;
}

std::size_t Win32StaticTlsManager::GetModuleCount() const noexcept {
    return static_cast<std::size_t>(std::count_if(
        modules_.begin(), modules_.end(),
        [](const ModuleRecord& module) { return module.active; }));
}

std::size_t Win32StaticTlsManager::GetThreadCount() const noexcept {
    return threads_.size();
}

const char* Win32StaticTlsStatusName(
    Win32StaticTlsStatus status) noexcept {
    switch (status) {
        case Win32StaticTlsStatus::Success: return "success";
        case Win32StaticTlsStatus::InvalidArgument: return "invalid_argument";
        case Win32StaticTlsStatus::InvalidImage: return "invalid_image";
        case Win32StaticTlsStatus::DuplicateModule: return "duplicate_module";
        case Win32StaticTlsStatus::DuplicateThread: return "duplicate_thread";
        case Win32StaticTlsStatus::ModuleNotFound: return "module_not_found";
        case Win32StaticTlsStatus::ThreadNotFound: return "thread_not_found";
        case Win32StaticTlsStatus::CapacityExceeded: return "capacity_exceeded";
        case Win32StaticTlsStatus::TlsSlotUnavailable: return "tls_slot_unavailable";
        case Win32StaticTlsStatus::InvalidTlsIndexAddress: return "invalid_tls_index_address";
        case Win32StaticTlsStatus::GuestMemoryAccessFailed: return "guest_memory_access_failed";
        case Win32StaticTlsStatus::GuestMemoryWriteFailed: return "guest_memory_write_failed";
        case Win32StaticTlsStatus::AllocationFailed: return "allocation_failed";
        case Win32StaticTlsStatus::AddressSpaceExhausted: return "address_space_exhausted";
        case Win32StaticTlsStatus::OutOfMemory: return "out_of_memory";
        case Win32StaticTlsStatus::RollbackFailed: return "rollback_failed";
    }
    return "unknown";
}

}  // namespace aml_asi
