#include "aml_asi/win32_api.h"

#include <array>
#include <cstdint>
#include <limits>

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

bool IsStackRangeValid(std::uint32_t stack_base,
                       std::uint32_t stack_limit) noexcept {
    // Windows x86 stacks grow down: StackLimit must be below StackBase.
    return stack_limit != 0U && stack_base > stack_limit;
}

}  // namespace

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
    if (teb_mapped_ || tls_vector_mapped_ || initialized_) {
        (void)Destroy();
    }
}

Win32TebStatus Win32TebContext::Initialize() noexcept {
    if (initialized_) {
        return Win32TebStatus::AlreadyInitialized;
    }
    if (teb_mapped_ || tls_vector_mapped_) {
        // A prior cleanup was incomplete; let the caller retry Destroy first.
        return Win32TebStatus::CleanupFailed;
    }
    if (memory_ == nullptr || thread_context_ == nullptr ||
        process_id_ == 0U || teb_address_ == 0U ||
        tls_vector_address_ == 0U ||
        (teb_address_ & (kWin32GuestMemoryPageSize - 1U)) != 0U ||
        (tls_vector_address_ & (kWin32GuestMemoryPageSize - 1U)) != 0U ||
        !IsValidGuestRange(teb_address_, kWin32Teb32Size) ||
        !IsValidGuestRange(tls_vector_address_, kWin32GuestMemoryPageSize) ||
        !IsStackRangeValid(stack_base_, stack_limit_) ||
        fs_selector_ == 0U || (fs_selector_ & 0x3U) != 0x3U) {
        return Win32TebStatus::InvalidArgument;
    }

    const std::uint64_t teb_begin = teb_address_;
    const std::uint64_t teb_end = teb_begin + kWin32Teb32Size;
    const std::uint64_t tls_begin = tls_vector_address_;
    const std::uint64_t tls_end = tls_begin + kWin32GuestMemoryPageSize;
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
                           kWin32GuestMemoryPageSize,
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
    return Win32TebStatus::Success;
}

Win32TebStatus Win32TebContext::Destroy() noexcept {
    if (!initialized_ && !teb_mapped_ && !tls_vector_mapped_) {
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
        const GuestMemoryError error = memory_->UnmapRegion(teb_address_);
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

    if (tls_vector_mapped_) {
        const GuestMemoryError error =
            memory_->UnmapRegion(tls_vector_address_);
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

std::uint32_t Win32TebContext::GetTebAddress() const noexcept {
    return teb_address_;
}

std::uint32_t Win32TebContext::GetStaticTlsVectorAddress() const noexcept {
    return tls_vector_address_;
}

bool Win32TebContext::GetFsSegmentState(
    X86SegmentRegisterState* out_state) const noexcept {
    if (!initialized_ || out_state == nullptr) {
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
    if (!initialized_ || out_guest_address == nullptr ||
        index >= kWin32Teb32StaticTlsCapacity) {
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

}  // namespace aml_asi
