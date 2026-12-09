#include "aml_asi/guest_runtime.h"
#include "aml_asi/win32_api.h"

#include <algorithm>
#include <array>
#include <cstring>
#include <limits>
#include <new>
#include <stdexcept>
#include <utility>

namespace aml_asi {
namespace {

constexpr std::uint64_t kGuestAddressSpaceSize = 0x100000000ULL;
constexpr std::size_t kMinimumStackSize = 4096U;
constexpr std::size_t kMaximumStackSize = 16U * 1024U * 1024U;
constexpr std::size_t kDllMainFrameSize = 16U;
constexpr std::uint32_t kInitialEflags = 0x00000202U;
constexpr GuestMemoryPermissions kKnownPermissions =
    kGuestMemoryRead | kGuestMemoryWrite | kGuestMemoryExecute;

bool HasValidRange(std::uint32_t base, std::size_t size) noexcept {
    return size != 0 &&
           static_cast<std::uint64_t>(base) + static_cast<std::uint64_t>(size) <=
               kGuestAddressSpaceSize;
}

bool HasPermissions(GuestMemoryPermissions actual,
                    GuestMemoryPermissions required) noexcept {
    return (actual & required) == required;
}

bool HasBufferRange(std::size_t total,
                    std::size_t offset,
                    std::size_t length) noexcept {
    return offset <= total && length <= total - offset;
}

std::uint32_t ReadU32(const std::uint8_t* data, std::size_t offset) noexcept {
    return static_cast<std::uint32_t>(data[offset]) |
           (static_cast<std::uint32_t>(data[offset + 1U]) << 8U) |
           (static_cast<std::uint32_t>(data[offset + 2U]) << 16U) |
           (static_cast<std::uint32_t>(data[offset + 3U]) << 24U);
}

void WriteU32(std::uint8_t* destination, std::uint32_t value) noexcept {
    destination[0] = static_cast<std::uint8_t>(value & 0xffU);
    destination[1] = static_cast<std::uint8_t>((value >> 8U) & 0xffU);
    destination[2] = static_cast<std::uint8_t>((value >> 16U) & 0xffU);
    destination[3] = static_cast<std::uint8_t>((value >> 24U) & 0xffU);
}

DllEntryResult SetupFailure(DllEntrySetupError error,
                            GuestMemoryError memory_error = GuestMemoryError::None) {
    DllEntryResult result{};
    result.status = DllEntryStatus::SetupFailed;
    result.setup_error = error;
    result.memory_error = memory_error;
    return result;
}

DllEntrySetupError PrepareDllMainCall(const PeMappedImage& image,
                                      X86GuestMemory* memory,
                                      const DllMainCallOptions& options,
                                      X86CpuState* cpu,
                                      std::uint32_t* out_stack_top,
                                      GuestMemoryError* out_memory_error) {
    if (out_memory_error != nullptr) {
        *out_memory_error = GuestMemoryError::None;
    }
    if (memory == nullptr || cpu == nullptr || out_stack_top == nullptr ||
        options.instruction_limit == 0 || options.return_address == 0 ||
        (options.reason != DllMainReason::ProcessAttach &&
         options.reason != DllMainReason::ProcessDetach &&
         options.reason != DllMainReason::ThreadAttach &&
         options.reason != DllMainReason::ThreadDetach)) {
        return DllEntrySetupError::InvalidArgument;
    }

    constexpr std::uint16_t kPeMachineI386 = 0x014cU;
    constexpr std::uint16_t kPeImageFileDll = 0x2000U;
    if (image.bytes.empty() || image.guest_base == 0U ||
        image.info.machine != kPeMachineI386 ||
        (image.info.characteristics & kPeImageFileDll) == 0U ||
        image.info.image_size == 0U ||
        image.bytes.size() != static_cast<std::size_t>(image.info.image_size) ||
        image.info.headers_size == 0U ||
        image.info.headers_size > image.info.image_size) {
        return DllEntrySetupError::InvalidImage;
    }
    const std::uint64_t image_end =
        static_cast<std::uint64_t>(image.guest_base) + image.info.image_size;
    if (image_end > kGuestAddressSpaceSize) {
        return DllEntrySetupError::InvalidImage;
    }
    if (image.entry_point < image.guest_base ||
        static_cast<std::uint64_t>(image.entry_point) >= image_end) {
        return DllEntrySetupError::InvalidEntryPoint;
    }
    if (!memory->IsMapped(image.entry_point, 1U, kGuestMemoryExecute)) {
        return DllEntrySetupError::EntryPointNotExecutable;
    }

    const std::uint64_t stack_end =
        static_cast<std::uint64_t>(options.stack_base) + options.stack_size;
    if (options.stack_base == 0 ||
        options.stack_size < kMinimumStackSize ||
        options.stack_size > kMaximumStackSize ||
        (options.stack_base & 0x0fU) != 0 ||
        (options.stack_size & 0x0fU) != 0 ||
        stack_end > std::numeric_limits<std::uint32_t>::max()) {
        return DllEntrySetupError::InvalidStack;
    }

    if (memory->IsAddressMapped(options.return_address, 1U) ||
        (options.return_address >= options.stack_base &&
         static_cast<std::uint64_t>(options.return_address) < stack_end)) {
        return DllEntrySetupError::ReturnAddressMapped;
    }

    const GuestMemoryError map_error =
        memory->MapZeroed(options.stack_base,
                          options.stack_size,
                          kGuestMemoryRead | kGuestMemoryWrite);
    if (map_error != GuestMemoryError::None) {
        if (out_memory_error != nullptr) {
            *out_memory_error = map_error;
        }
        return DllEntrySetupError::StackMappingFailed;
    }

    const std::uint32_t stack_top = static_cast<std::uint32_t>(stack_end);
    const std::uint32_t stack_pointer =
        stack_top - static_cast<std::uint32_t>(kDllMainFrameSize);

    const std::uint32_t reason = static_cast<std::uint32_t>(options.reason);

    // At DllMain entry: [ESP]=return address, then hinstDLL, reason, reserved.
    std::uint8_t frame[kDllMainFrameSize]{};
    WriteU32(frame, options.return_address);
    WriteU32(frame + 4U, image.guest_base);
    WriteU32(frame + 8U, reason);
    WriteU32(frame + 12U, options.reserved);

    const GuestMemoryError write_error =
        memory->WriteBytes(stack_pointer, frame, sizeof(frame));
    if (write_error != GuestMemoryError::None) {
        const GuestMemoryError cleanup_error =
            memory->UnmapRange(options.stack_base, options.stack_size);
        if (out_memory_error != nullptr) {
            *out_memory_error = cleanup_error == GuestMemoryError::None
                                    ? write_error
                                    : cleanup_error;
        }
        return DllEntrySetupError::StackWriteFailed;
    }

    *cpu = X86CpuState{};
    cpu->segments = options.initial_segments;
    cpu->eip = image.entry_point;
    cpu->esp = stack_pointer;
    cpu->eflags = kInitialEflags;
    *out_stack_top = stack_top;
    return DllEntrySetupError::None;
}

}  // namespace

GuestMemoryError X86GuestMemory::MapRegion(std::uint32_t base,
                                           const std::uint8_t* data,
                                           std::size_t size,
                                           GuestMemoryPermissions permissions) {
    if (base == 0 || data == nullptr || size == 0 ||
        (permissions & static_cast<GuestMemoryPermissions>(~kKnownPermissions)) != 0) {
        return GuestMemoryError::InvalidArgument;
    }
    if (!HasValidRange(base, size)) {
        return GuestMemoryError::AddressOverflow;
    }

    const std::uint64_t new_end =
        static_cast<std::uint64_t>(base) + static_cast<std::uint64_t>(size);
    for (const Region& region : regions_) {
        const std::uint64_t current_begin = region.base;
        const std::uint64_t current_end = current_begin + region.bytes.size();
        if (static_cast<std::uint64_t>(base) < current_end &&
            current_begin < new_end) {
            return GuestMemoryError::Overlap;
        }
    }

    try {
        Region region{};
        region.base = base;
        region.permissions = permissions;
        region.bytes.assign(data, data + size);
        regions_.push_back(std::move(region));
    } catch (const std::bad_alloc&) {
        return GuestMemoryError::OutOfMemory;
    } catch (const std::length_error&) {
        return GuestMemoryError::OutOfMemory;
    }
    return GuestMemoryError::None;
}

GuestMemoryError X86GuestMemory::MapZeroed(std::uint32_t base,
                                           std::size_t size,
                                           GuestMemoryPermissions permissions) {
    if (base == 0 || size == 0 ||
        (permissions & static_cast<GuestMemoryPermissions>(~kKnownPermissions)) != 0) {
        return GuestMemoryError::InvalidArgument;
    }
    if (!HasValidRange(base, size)) {
        return GuestMemoryError::AddressOverflow;
    }

    const std::uint64_t new_end =
        static_cast<std::uint64_t>(base) + static_cast<std::uint64_t>(size);
    for (const Region& region : regions_) {
        const std::uint64_t current_begin = region.base;
        const std::uint64_t current_end = current_begin + region.bytes.size();
        if (static_cast<std::uint64_t>(base) < current_end &&
            current_begin < new_end) {
            return GuestMemoryError::Overlap;
        }
    }

    try {
        Region region{};
        region.base = base;
        region.permissions = permissions;
        region.bytes.assign(size, 0);
        regions_.push_back(std::move(region));
    } catch (const std::bad_alloc&) {
        return GuestMemoryError::OutOfMemory;
    } catch (const std::length_error&) {
        return GuestMemoryError::OutOfMemory;
    }
    return GuestMemoryError::None;
}

GuestMemoryError X86GuestMemory::UnmapRegion(std::uint32_t base) {
    const auto region = std::find_if(
        regions_.begin(), regions_.end(),
        [base](const Region& candidate) { return candidate.base == base; });
    if (region == regions_.end()) {
        return GuestMemoryError::Unmapped;
    }
    regions_.erase(region);
    return GuestMemoryError::None;
}

GuestMemoryError X86GuestMemory::UnmapRange(std::uint32_t base,
                                             std::size_t size) {
    if (base == 0U || size == 0U) {
        return GuestMemoryError::InvalidArgument;
    }
    if (!HasValidRange(base, size)) {
        return GuestMemoryError::AddressOverflow;
    }
    if (!IsAddressMapped(base, size)) {
        return GuestMemoryError::Unmapped;
    }

    const std::uint64_t range_end =
        static_cast<std::uint64_t>(base) + size;
    for (const Region& region : regions_) {
        const std::uint64_t region_begin = region.base;
        const std::uint64_t region_end = region_begin + region.bytes.size();
        if (region_begin < range_end && base < region_end &&
            (region_begin < base || region_end > range_end)) {
            return GuestMemoryError::InvalidArgument;
        }
    }

    regions_.erase(
        std::remove_if(
            regions_.begin(), regions_.end(),
            [base, range_end](const Region& region) {
                const std::uint64_t region_begin = region.base;
                const std::uint64_t region_end =
                    region_begin + region.bytes.size();
                return region_begin >= base && region_end <= range_end;
            }),
        regions_.end());
    return GuestMemoryError::None;
}

GuestMemoryError X86GuestMemory::ProtectRange(
    std::uint32_t base,
    std::size_t size,
    GuestMemoryPermissions permissions,
    GuestMemoryPermissions* out_previous_permissions) {
    if (out_previous_permissions != nullptr) {
        *out_previous_permissions = 0U;
    }
    if (base == 0U || size == 0U || out_previous_permissions == nullptr ||
        (permissions & static_cast<GuestMemoryPermissions>(~kKnownPermissions)) != 0U) {
        return GuestMemoryError::InvalidArgument;
    }
    if (!HasValidRange(base, size)) {
        return GuestMemoryError::AddressOverflow;
    }
    if (!IsAddressMapped(base, size)) {
        return GuestMemoryError::Unmapped;
    }

    const std::uint64_t range_begin = base;
    const std::uint64_t range_end = range_begin + size;
    GuestMemoryPermissions previous_permissions = 0U;
    bool found_first_region = false;
    for (const Region& region : regions_) {
        const std::uint64_t region_begin = region.base;
        const std::uint64_t region_end = region_begin + region.bytes.size();
        if (range_begin >= region_begin && range_begin < region_end) {
            previous_permissions = region.permissions;
            found_first_region = true;
            break;
        }
    }
    if (!found_first_region) {
        return GuestMemoryError::Unmapped;
    }

    // Construct a complete replacement before swapping so allocation failure is atomic.
    std::vector<Region> updated_regions;
    try {
        updated_regions.reserve(regions_.size() + 2U);
        for (const Region& region : regions_) {
            const std::uint64_t region_begin = region.base;
            const std::uint64_t region_end = region_begin + region.bytes.size();
            if (region_begin >= range_end || range_begin >= region_end) {
                updated_regions.push_back(region);
                continue;
            }

            const std::uint64_t overlap_begin =
                std::max(region_begin, range_begin);
            const std::uint64_t overlap_end =
                std::min(region_end, range_end);

            if (region_begin < overlap_begin) {
                Region left{};
                left.base = region.base;
                left.permissions = region.permissions;
                const std::size_t left_size =
                    static_cast<std::size_t>(overlap_begin - region_begin);
                left.bytes.assign(region.bytes.begin(),
                                  region.bytes.begin() + left_size);
                updated_regions.push_back(std::move(left));
            }

            Region protected_region{};
            protected_region.base = static_cast<std::uint32_t>(overlap_begin);
            protected_region.permissions = permissions;
            const std::size_t overlap_offset =
                static_cast<std::size_t>(overlap_begin - region_begin);
            const std::size_t overlap_size =
                static_cast<std::size_t>(overlap_end - overlap_begin);
            protected_region.bytes.assign(
                region.bytes.begin() + overlap_offset,
                region.bytes.begin() + overlap_offset + overlap_size);
            updated_regions.push_back(std::move(protected_region));

            if (overlap_end < region_end) {
                Region right{};
                right.base = static_cast<std::uint32_t>(overlap_end);
                right.permissions = region.permissions;
                const std::size_t right_offset =
                    static_cast<std::size_t>(overlap_end - region_begin);
                right.bytes.assign(region.bytes.begin() + right_offset,
                                   region.bytes.end());
                updated_regions.push_back(std::move(right));
            }
        }
    } catch (...) {
        return GuestMemoryError::OutOfMemory;
    }

    regions_.swap(updated_regions);
    *out_previous_permissions = previous_permissions;
    return GuestMemoryError::None;
}

std::size_t X86GuestMemory::GetRegionCount() const noexcept {
    return regions_.size();
}

bool X86GuestMemory::GetRegionInfo(
    std::size_t index,
    GuestMemoryRegionInfo* out_info) const noexcept {
    if (out_info == nullptr) {
        return false;
    }
    *out_info = GuestMemoryRegionInfo{};
    if (index >= regions_.size()) {
        return false;
    }

    const Region& region = regions_[index];
    out_info->base = region.base;
    out_info->size = region.bytes.size();
    out_info->permissions = region.permissions;
    return true;
}

GuestMemoryError X86GuestMemory::BuildPageMapPlan(
    std::vector<GuestMemoryPagePlanEntry>* out_pages) const {
    if (out_pages == nullptr) {
        return GuestMemoryError::InvalidArgument;
    }

    try {
        // Work on a temporary list so callers never receive a partial plan.
        std::vector<std::uint32_t> page_bases;
        for (const Region& region : regions_) {
            const std::uint64_t region_begin = region.base;
            const std::uint64_t region_end = region_begin + region.bytes.size();
            const std::uint64_t page_mask =
                ~(static_cast<std::uint64_t>(kGuestMemoryPageSize) - 1U);
            const std::uint64_t first_page = region_begin & page_mask;
            const std::uint64_t last_page = (region_end - 1U) & page_mask;

            for (std::uint64_t page = first_page; page <= last_page;
                 page += kGuestMemoryPageSize) {
                page_bases.push_back(static_cast<std::uint32_t>(page));
            }
        }

        std::sort(page_bases.begin(), page_bases.end());
        page_bases.erase(std::unique(page_bases.begin(), page_bases.end()),
                         page_bases.end());

        std::vector<GuestMemoryPagePlanEntry> plan;
        plan.reserve(page_bases.size());

        for (const std::uint32_t page_base : page_bases) {
            const std::uint64_t page_begin = page_base;
            const std::uint64_t page_end = page_begin + kGuestMemoryPageSize;

            std::vector<const Region*> intersecting_regions;
            for (const Region& region : regions_) {
                const std::uint64_t region_begin = region.base;
                const std::uint64_t region_end = region_begin + region.bytes.size();
                if (region_begin < page_end && page_begin < region_end) {
                    intersecting_regions.push_back(&region);
                }
            }
            std::sort(intersecting_regions.begin(), intersecting_regions.end(),
                      [](const Region* left, const Region* right) {
                          return left->base < right->base;
                      });

            GuestMemoryPagePlanEntry entry{};
            entry.base = page_base;
            std::uint64_t covered_until = page_begin;
            bool first_permissions_seen = false;
            GuestMemoryPermissions first_permissions = 0;

            for (const Region* region : intersecting_regions) {
                const std::uint64_t region_begin = region->base;
                const std::uint64_t region_end = region_begin + region->bytes.size();
                const std::uint64_t covered_begin = std::max(page_begin, region_begin);
                const std::uint64_t covered_end = std::min(page_end, region_end);

                if (covered_begin != covered_until) {
                    // A gap or unexpected overlap means page permissions alone
                    // cannot model the exact byte-level guest address space.
                    entry.requires_access_validation = true;
                }

                if (!first_permissions_seen) {
                    first_permissions = region->permissions;
                    first_permissions_seen = true;
                } else if (region->permissions != first_permissions) {
                    entry.requires_access_validation = true;
                }

                entry.permissions = static_cast<GuestMemoryPermissions>(
                    entry.permissions | region->permissions);
                covered_until = covered_end;
            }

            if (!first_permissions_seen || covered_until != page_end) {
                entry.requires_access_validation = true;
            }
            plan.push_back(entry);
        }

        // Publish only a complete plan; the caller's previous output survives allocation failure.
        out_pages->swap(plan);
    } catch (const std::bad_alloc&) {
        return GuestMemoryError::OutOfMemory;
    } catch (const std::length_error&) {
        return GuestMemoryError::OutOfMemory;
    }

    return GuestMemoryError::None;
}

bool X86GuestMemory::CopyRegionBytesForBackend(
    std::size_t index,
    std::size_t offset,
    std::uint8_t* destination,
    std::size_t size) const noexcept {
    if (destination == nullptr || size == 0 || index >= regions_.size()) {
        return false;
    }

    const Region& region = regions_[index];
    if (!HasBufferRange(region.bytes.size(), offset, size)) {
        return false;
    }

    std::memcpy(destination, region.bytes.data() + offset, size);
    return true;
}

GuestMemoryError X86GuestMemory::WriteRegionBytesFromBackend(
    std::size_t index,
    std::size_t offset,
    const std::uint8_t* source,
    std::size_t size) noexcept {
    if (source == nullptr || size == 0) {
        return GuestMemoryError::InvalidArgument;
    }
    if (index >= regions_.size()) {
        return GuestMemoryError::Unmapped;
    }

    const Region& region = regions_[index];
    if (!HasBufferRange(region.bytes.size(), offset, size)) {
        return GuestMemoryError::AddressOverflow;
    }

    // Delegate to the normal guest write path so region permissions remain authoritative.
    const std::uint64_t guest_address =
        static_cast<std::uint64_t>(region.base) + offset;
    if (guest_address > std::numeric_limits<std::uint32_t>::max()) {
        return GuestMemoryError::AddressOverflow;
    }
    return WriteBytes(static_cast<std::uint32_t>(guest_address), source, size);
}

bool X86GuestMemory::IsMapped(std::uint32_t address,
                              std::size_t size,
                              GuestMemoryPermissions permissions) const noexcept {
    if (!HasValidRange(address, size) || permissions == 0 ||
        (permissions & static_cast<GuestMemoryPermissions>(~kKnownPermissions)) != 0) {
        return false;
    }

    const std::uint64_t requested_end =
        static_cast<std::uint64_t>(address) + static_cast<std::uint64_t>(size);
    std::uint64_t cursor = address;
    while (cursor < requested_end) {
        bool found_region = false;
        for (const Region& region : regions_) {
            const std::uint64_t region_begin = region.base;
            const std::uint64_t region_end = region_begin + region.bytes.size();
            if (cursor < region_begin || cursor >= region_end) {
                continue;
            }
            if (!HasPermissions(region.permissions, permissions)) {
                return false;
            }
            cursor = std::min(requested_end, region_end);
            found_region = true;
            break;
        }
        if (!found_region) {
            return false;
        }
    }
    return true;
}

bool X86GuestMemory::IsAddressMapped(std::uint32_t address,
                                     std::size_t size) const noexcept {
    if (!HasValidRange(address, size)) {
        return false;
    }

    const std::uint64_t requested_end =
        static_cast<std::uint64_t>(address) + static_cast<std::uint64_t>(size);
    std::uint64_t cursor = address;
    while (cursor < requested_end) {
        bool found_region = false;
        for (const Region& region : regions_) {
            const std::uint64_t region_begin = region.base;
            const std::uint64_t region_end = region_begin + region.bytes.size();
            if (cursor < region_begin || cursor >= region_end) {
                continue;
            }
            cursor = std::min(requested_end, region_end);
            found_region = true;
            break;
        }
        if (!found_region) {
            return false;
        }
    }
    return true;
}

GuestMemoryError X86GuestMemory::ReadBytes(std::uint32_t address,
                                           std::uint8_t* destination,
                                           std::size_t size) const noexcept {
    if (destination == nullptr || size == 0) {
        return GuestMemoryError::InvalidArgument;
    }
    if (!HasValidRange(address, size)) {
        return GuestMemoryError::AddressOverflow;
    }
    if (!IsMapped(address, size, kGuestMemoryRead)) {
        return IsAddressMapped(address, size)
                   ? GuestMemoryError::PermissionDenied
                   : GuestMemoryError::Unmapped;
    }

    const std::uint64_t requested_end =
        static_cast<std::uint64_t>(address) + static_cast<std::uint64_t>(size);
    std::uint64_t cursor = address;
    std::size_t destination_offset = 0;
    while (cursor < requested_end) {
        for (const Region& region : regions_) {
            const std::uint64_t region_begin = region.base;
            const std::uint64_t region_end = region_begin + region.bytes.size();
            if (cursor < region_begin || cursor >= region_end) {
                continue;
            }
            const std::size_t chunk_size =
                static_cast<std::size_t>(std::min(requested_end, region_end) - cursor);
            const std::size_t region_offset =
                static_cast<std::size_t>(cursor - region_begin);
            std::memcpy(destination + destination_offset,
                        region.bytes.data() + region_offset,
                        chunk_size);
            cursor += chunk_size;
            destination_offset += chunk_size;
            break;
        }
    }
    return GuestMemoryError::None;
}

GuestMemoryError X86GuestMemory::FetchInstructionBytes(
    std::uint32_t address,
    std::uint8_t* destination,
    std::size_t maximum_size,
    std::size_t* out_size) const noexcept {
    constexpr std::size_t kMaximumX86InstructionLength = 15U;

    if (out_size != nullptr) {
        *out_size = 0;
    }
    if (destination == nullptr || out_size == nullptr ||
        maximum_size == 0 ||
        maximum_size > kMaximumX86InstructionLength) {
        return GuestMemoryError::InvalidArgument;
    }
    if (!HasValidRange(address, maximum_size)) {
        return GuestMemoryError::AddressOverflow;
    }

    const std::uint64_t requested_end =
        static_cast<std::uint64_t>(address) + maximum_size;
    std::uint64_t cursor = address;

    while (cursor < requested_end) {
        const Region* matching_region = nullptr;
        for (const Region& region : regions_) {
            const std::uint64_t region_begin = region.base;
            const std::uint64_t region_end = region_begin + region.bytes.size();
            if (cursor >= region_begin && cursor < region_end) {
                matching_region = &region;
                break;
            }
        }

        if (matching_region == nullptr ||
            !HasPermissions(matching_region->permissions, kGuestMemoryExecute)) {
            if (*out_size != 0) {
                // Return the executable prefix; the decoder can request more
                // bytes only if the current instruction actually needs them.
                return GuestMemoryError::None;
            }
            return matching_region == nullptr
                       ? GuestMemoryError::Unmapped
                       : GuestMemoryError::PermissionDenied;
        }

        const std::uint64_t region_end =
            static_cast<std::uint64_t>(matching_region->base) +
            matching_region->bytes.size();
        const std::size_t chunk_size =
            static_cast<std::size_t>(std::min(requested_end, region_end) - cursor);
        const std::size_t region_offset =
            static_cast<std::size_t>(cursor - matching_region->base);

        std::memcpy(destination + *out_size,
                    matching_region->bytes.data() + region_offset,
                    chunk_size);
        cursor += chunk_size;
        *out_size += chunk_size;
    }

    return GuestMemoryError::None;
}

GuestMemoryError X86GuestMemory::WriteBytes(std::uint32_t address,
                                            const std::uint8_t* source,
                                            std::size_t size) noexcept {
    if (source == nullptr || size == 0) {
        return GuestMemoryError::InvalidArgument;
    }
    if (!HasValidRange(address, size)) {
        return GuestMemoryError::AddressOverflow;
    }
    if (!IsMapped(address, size, kGuestMemoryWrite)) {
        return IsAddressMapped(address, size)
                   ? GuestMemoryError::PermissionDenied
                   : GuestMemoryError::Unmapped;
    }

    const std::uint64_t requested_end =
        static_cast<std::uint64_t>(address) + static_cast<std::uint64_t>(size);
    std::uint64_t cursor = address;
    std::size_t source_offset = 0;
    while (cursor < requested_end) {
        for (Region& region : regions_) {
            const std::uint64_t region_begin = region.base;
            const std::uint64_t region_end = region_begin + region.bytes.size();
            if (cursor < region_begin || cursor >= region_end) {
                continue;
            }
            const std::size_t chunk_size =
                static_cast<std::size_t>(std::min(requested_end, region_end) - cursor);
            const std::size_t region_offset =
                static_cast<std::size_t>(cursor - region_begin);
            std::memcpy(region.bytes.data() + region_offset,
                        source + source_offset,
                        chunk_size);
            cursor += chunk_size;
            source_offset += chunk_size;
            break;
        }
    }
    return GuestMemoryError::None;
}

GuestMemoryError MapPe32ImageIntoGuestMemory(const PeMappedImage& image,
                                             X86GuestMemory* memory) {
    constexpr std::uint16_t kMachineI386 = 0x014c;
    constexpr std::size_t kSectionHeaderSize = 40U;
    constexpr std::size_t kMaximumSectionCount = 96U;
    constexpr std::uint32_t kSectionMemExecute = 0x20000000U;
    constexpr std::uint32_t kSectionMemRead = 0x40000000U;
    constexpr std::uint32_t kSectionMemWrite = 0x80000000U;

    if (memory == nullptr) {
        return GuestMemoryError::InvalidArgument;
    }

    if (image.guest_base == 0 || image.info.machine != kMachineI386 ||
        image.bytes.empty() || image.info.image_size == 0 ||
        image.bytes.size() != image.info.image_size ||
        image.info.headers_size == 0 ||
        image.info.headers_size > image.bytes.size() ||
        image.info.section_count == 0 ||
        image.info.section_count > kMaximumSectionCount) {
        return GuestMemoryError::InvalidImage;
    }

    const std::uint64_t guest_end =
        static_cast<std::uint64_t>(image.guest_base) + image.bytes.size();
    const std::uint64_t section_table_size =
        static_cast<std::uint64_t>(image.info.section_count) * kSectionHeaderSize;
    if (guest_end > kGuestAddressSpaceSize ||
        image.info.section_table_offset > image.info.headers_size ||
        section_table_size >
            image.info.headers_size - image.info.section_table_offset ||
        !HasBufferRange(image.bytes.size(),
                        image.info.section_table_offset,
                        static_cast<std::size_t>(section_table_size))) {
        return GuestMemoryError::InvalidImage;
    }

    // A PE image has at most 96 sections plus its headers. Keep rollback
    // bookkeeping allocation-free so OOM cannot interrupt cleanup.
    std::array<std::uint32_t, kMaximumSectionCount + 1U> mapped_bases{};
    std::size_t mapped_count = 0U;
    const auto rollback = [&]() {
        while (mapped_count > 0U) {
            memory->UnmapRegion(mapped_bases[--mapped_count]);
        }
    };

    // PE headers are readable metadata, not executable code.
    GuestMemoryError map_error =
        memory->MapRegion(image.guest_base,
                          image.bytes.data(),
                          image.info.headers_size,
                          kGuestMemoryRead);
    if (map_error != GuestMemoryError::None) {
        return map_error;
    }
    mapped_bases[mapped_count++] = image.guest_base;

    for (std::uint16_t index = 0; index < image.info.section_count; ++index) {
        const std::size_t section_offset =
            static_cast<std::size_t>(image.info.section_table_offset) +
            static_cast<std::size_t>(index) * kSectionHeaderSize;
        const std::uint32_t virtual_size = ReadU32(image.bytes.data(), section_offset + 8U);
        const std::uint32_t virtual_address = ReadU32(image.bytes.data(), section_offset + 12U);
        const std::uint32_t raw_size = ReadU32(image.bytes.data(), section_offset + 16U);
        const std::uint32_t characteristics = ReadU32(image.bytes.data(), section_offset + 36U);
        const std::uint32_t mapped_size = std::max(virtual_size, raw_size);

        if (mapped_size == 0) {
            continue;
        }
        if (virtual_address < image.info.headers_size ||
            virtual_address >= image.info.image_size ||
            mapped_size > image.info.image_size - virtual_address) {
            rollback();
            return GuestMemoryError::InvalidImage;
        }

        GuestMemoryPermissions permissions = 0;
        if ((characteristics & kSectionMemRead) != 0) {
            permissions |= kGuestMemoryRead;
        }
        if ((characteristics & kSectionMemWrite) != 0) {
            permissions |= kGuestMemoryWrite;
        }
        if ((characteristics & kSectionMemExecute) != 0) {
            permissions |= kGuestMemoryExecute;
        }

        const std::uint64_t guest_section_base =
            static_cast<std::uint64_t>(image.guest_base) + virtual_address;
        if (guest_section_base > std::numeric_limits<std::uint32_t>::max()) {
            rollback();
            return GuestMemoryError::AddressOverflow;
        }

        const std::uint32_t section_base =
            static_cast<std::uint32_t>(guest_section_base);
        map_error = memory->MapRegion(section_base,
                                      image.bytes.data() + virtual_address,
                                      mapped_size,
                                      permissions);
        if (map_error != GuestMemoryError::None) {
            rollback();
            return map_error;
        }
        mapped_bases[mapped_count++] = section_base;
    }

    return GuestMemoryError::None;
}


GuestMemoryError UnmapPe32ImageFromGuestMemory(const PeMappedImage& image,
                                               X86GuestMemory* memory) {
    constexpr std::uint16_t kMachineI386 = 0x014cU;
    constexpr std::size_t kSectionHeaderSize = 40U;
    constexpr std::uint32_t kSectionMemExecute = 0x20000000U;
    constexpr std::uint32_t kSectionMemRead = 0x40000000U;
    constexpr std::uint32_t kSectionMemWrite = 0x80000000U;

    if (memory == nullptr) {
        return GuestMemoryError::InvalidArgument;
    }
    if (image.guest_base == 0U || image.info.machine != kMachineI386 ||
        image.bytes.empty() || image.info.image_size == 0U ||
        image.bytes.size() != image.info.image_size ||
        image.info.headers_size == 0U ||
        image.info.headers_size > image.bytes.size() ||
        image.info.section_count == 0U || image.info.section_count > 96U) {
        return GuestMemoryError::InvalidImage;
    }

    const std::uint64_t guest_end =
        static_cast<std::uint64_t>(image.guest_base) + image.bytes.size();
    const std::uint64_t section_table_size =
        static_cast<std::uint64_t>(image.info.section_count) * kSectionHeaderSize;
    if (guest_end > kGuestAddressSpaceSize ||
        image.info.section_table_offset > image.info.headers_size ||
        section_table_size >
            image.info.headers_size - image.info.section_table_offset ||
        !HasBufferRange(image.bytes.size(),
                        image.info.section_table_offset,
                        static_cast<std::size_t>(section_table_size))) {
        return GuestMemoryError::InvalidImage;
    }

    struct ExpectedRegion {
        std::uint32_t base = 0U;
        std::size_t size = 0U;
        GuestMemoryPermissions permissions = 0U;
    };

    try {
        std::vector<ExpectedRegion> expected;
        expected.reserve(static_cast<std::size_t>(image.info.section_count) + 1U);
        expected.push_back(
            {image.guest_base, image.info.headers_size, kGuestMemoryRead});

        for (std::uint16_t index = 0U; index < image.info.section_count; ++index) {
            const std::size_t section_offset =
                static_cast<std::size_t>(image.info.section_table_offset) +
                static_cast<std::size_t>(index) * kSectionHeaderSize;
            const std::uint32_t virtual_size =
                ReadU32(image.bytes.data(), section_offset + 8U);
            const std::uint32_t virtual_address =
                ReadU32(image.bytes.data(), section_offset + 12U);
            const std::uint32_t raw_size =
                ReadU32(image.bytes.data(), section_offset + 16U);
            const std::uint32_t characteristics =
                ReadU32(image.bytes.data(), section_offset + 36U);
            const std::uint32_t mapped_size = std::max(virtual_size, raw_size);
            if (mapped_size == 0U) {
                continue;
            }
            if (virtual_address < image.info.headers_size ||
                virtual_address >= image.info.image_size ||
                mapped_size > image.info.image_size - virtual_address) {
                return GuestMemoryError::InvalidImage;
            }

            const std::uint64_t section_base =
                static_cast<std::uint64_t>(image.guest_base) + virtual_address;
            if (section_base > std::numeric_limits<std::uint32_t>::max()) {
                return GuestMemoryError::AddressOverflow;
            }

            GuestMemoryPermissions permissions = 0U;
            if ((characteristics & kSectionMemRead) != 0U) {
                permissions |= kGuestMemoryRead;
            }
            if ((characteristics & kSectionMemWrite) != 0U) {
                permissions |= kGuestMemoryWrite;
            }
            if ((characteristics & kSectionMemExecute) != 0U) {
                permissions |= kGuestMemoryExecute;
            }
            expected.push_back({static_cast<std::uint32_t>(section_base),
                                mapped_size, permissions});
        }

        std::sort(expected.begin(), expected.end(),
                  [](const ExpectedRegion& left, const ExpectedRegion& right) {
                      return left.base < right.base;
                  });

        // Refuse overlapping section metadata before inspecting or removing mappings.
        std::uint64_t previous_end = 0U;
        bool first_region = true;
        for (const ExpectedRegion& region : expected) {
            const std::uint64_t region_end =
                static_cast<std::uint64_t>(region.base) + region.size;
            if (!first_region && region.base < previous_end) {
                return GuestMemoryError::InvalidImage;
            }
            previous_end = region_end;
            first_region = false;
        }

        // Verify every expected map as one intact region before unmapping any.
        for (const ExpectedRegion& region : expected) {
            bool found = false;
            for (std::size_t index = 0U; index < memory->GetRegionCount(); ++index) {
                GuestMemoryRegionInfo actual{};
                if (!memory->GetRegionInfo(index, &actual)) {
                    return GuestMemoryError::InvalidImage;
                }
                if (actual.base != region.base) {
                    continue;
                }
                if (actual.size != region.size ||
                    actual.permissions != region.permissions) {
                    return GuestMemoryError::InvalidImage;
                }
                found = true;
                break;
            }
            if (!found) {
                return GuestMemoryError::Unmapped;
            }
        }

        // All regions are known to be exact matches, so cleanup cannot touch
        // neighboring modules or partially remove an image on ordinary failures.
        for (auto iterator = expected.rbegin(); iterator != expected.rend(); ++iterator) {
            const GuestMemoryError error = memory->UnmapRegion(iterator->base);
            if (error != GuestMemoryError::None) {
                return error;
            }
        }
        return GuestMemoryError::None;
    } catch (...) {
        return GuestMemoryError::OutOfMemory;
    }
}

DllEntryResult RunPe32DllMain(const PeMappedImage& image,
                              X86GuestMemory* memory,
                              X86ExecutionBackend* backend,
                              const DllMainCallOptions& options) {
    if (memory == nullptr || backend == nullptr) {
        return SetupFailure(DllEntrySetupError::InvalidArgument);
    }

    X86CpuState cpu{};
    std::uint32_t stack_top = 0;
    GuestMemoryError memory_error = GuestMemoryError::None;
    DllEntrySetupError setup_error = DllEntrySetupError::None;
    try {
        setup_error =
            PrepareDllMainCall(image, memory, options, &cpu, &stack_top, &memory_error);
    } catch (...) {
        return SetupFailure(DllEntrySetupError::StackMappingFailed,
                            GuestMemoryError::OutOfMemory);
    }
    if (setup_error != DllEntrySetupError::None) {
        return SetupFailure(setup_error, memory_error);
    }

    X86ExecutionOptions execution_options{};
    execution_options.stop_address = options.return_address;
    execution_options.instruction_limit = options.instruction_limit;
    execution_options.software_interrupt_handler =
        options.software_interrupt_handler;
    execution_options.software_interrupt_user_data =
        options.software_interrupt_user_data;

    X86ExecutionResult execution{};
    try {
        execution = backend->Execute(&cpu, memory, execution_options);
    } catch (...) {
        DllEntryResult result{};
        result.status = DllEntryStatus::ExecutionFailed;
        result.execution_status = X86ExecutionStatus::BackendError;
        result.cleanup_memory_error =
            memory->UnmapRange(options.stack_base, options.stack_size);
        return result;
    }

    const GuestMemoryError cleanup_error =
        memory->UnmapRange(options.stack_base, options.stack_size);

    DllEntryResult result{};
    result.execution_status = execution.status;
    result.instructions_executed = execution.instructions_executed;
    result.return_value = cpu.eax;
    result.fault_address = execution.fault_address;
    result.interrupt_vector = execution.interrupt_vector;
    result.cleanup_memory_error = cleanup_error;

    if (execution.instructions_executed > options.instruction_limit) {
        result.execution_status = X86ExecutionStatus::InstructionLimit;
    }
    if (result.cleanup_memory_error != GuestMemoryError::None ||
        result.execution_status != X86ExecutionStatus::StopAddressReached ||
        cpu.eip != options.return_address ||
        cpu.esp != stack_top) {
        result.status = DllEntryStatus::ExecutionFailed;
        return result;
    }

    // Windows interprets the BOOL result only for DLL_PROCESS_ATTACH.
    result.status =
        (options.reason != DllMainReason::ProcessAttach || cpu.eax != 0U)
            ? DllEntryStatus::Accepted
            : DllEntryStatus::Rejected;
    return result;
}

TlsCallbackResult RunPe32TlsCallback(
    const PeMappedImage& image,
    std::uint32_t callback_rva,
    X86GuestMemory* memory,
    X86ExecutionBackend* backend,
    const TlsCallbackCallOptions& options) {
    TlsCallbackResult result{};
    if (memory == nullptr || backend == nullptr ||
        options.instruction_limit == 0U || options.return_address == 0U) {
        result.status = TlsCallbackStatus::InvalidArgument;
        return result;
    }

    constexpr std::uint16_t kPeMachineI386 = 0x014cU;
    constexpr std::uint16_t kPeImageFileDll = 0x2000U;
    constexpr std::uint64_t kAddressSpaceSize = 0x100000000ULL;
    if (image.guest_base == 0U || image.info.machine != kPeMachineI386 ||
        image.info.image_size == 0U ||
        image.bytes.size() != static_cast<std::size_t>(image.info.image_size) ||
        image.info.headers_size == 0U ||
        image.info.headers_size > image.info.image_size ||
        image.info.tls_directory.rva == 0U ||
        image.info.tls_directory.size < 24U ||
        (image.info.characteristics & kPeImageFileDll) == 0U ||
        static_cast<std::uint64_t>(image.guest_base) +
                image.info.image_size > kAddressSpaceSize) {
        result.status = TlsCallbackStatus::InvalidImage;
        return result;
    }

    if (callback_rva == 0U ||
        callback_rva >= image.info.image_size ||
        std::find(image.tls.callback_rvas.begin(),
                  image.tls.callback_rvas.end(), callback_rva) ==
            image.tls.callback_rvas.end()) {
        result.status = TlsCallbackStatus::CallbackNotRegistered;
        return result;
    }
    const std::uint64_t callback_address_64 =
        static_cast<std::uint64_t>(image.guest_base) + callback_rva;
    if (callback_address_64 >= kAddressSpaceSize ||
        !memory->IsMapped(static_cast<std::uint32_t>(callback_address_64),
                          1U, kGuestMemoryExecute)) {
        result.status = TlsCallbackStatus::CallbackNotExecutable;
        return result;
    }

    if (options.reason != TlsCallbackReason::ProcessDetach &&
        options.reason != TlsCallbackReason::ProcessAttach &&
        options.reason != TlsCallbackReason::ThreadAttach &&
        options.reason != TlsCallbackReason::ThreadDetach) {
        result.status = TlsCallbackStatus::InvalidArgument;
        return result;
    }

    const std::uint64_t stack_end =
        static_cast<std::uint64_t>(options.stack_base) + options.stack_size;
    if (options.stack_base == 0U ||
        options.stack_size < kMinimumStackSize ||
        options.stack_size > kMaximumStackSize ||
        (options.stack_base & 0x0fU) != 0U ||
        (options.stack_size & 0x0fU) != 0U ||
        stack_end > std::numeric_limits<std::uint32_t>::max()) {
        result.status = TlsCallbackStatus::InvalidStack;
        return result;
    }
    if (memory->IsAddressMapped(options.return_address, 1U) ||
        (options.return_address >= options.stack_base &&
         static_cast<std::uint64_t>(options.return_address) < stack_end)) {
        result.status = TlsCallbackStatus::ReturnAddressMapped;
        return result;
    }

    GuestMemoryError map_error = GuestMemoryError::None;
    try {
        map_error = memory->MapZeroed(
            options.stack_base, options.stack_size,
            kGuestMemoryRead | kGuestMemoryWrite);
    } catch (...) {
        map_error = GuestMemoryError::OutOfMemory;
    }
    if (map_error != GuestMemoryError::None) {
        result.status = TlsCallbackStatus::StackMappingFailed;
        result.memory_error = map_error;
        return result;
    }

    const std::uint32_t stack_top = static_cast<std::uint32_t>(stack_end);
    const std::uint32_t stack_pointer =
        stack_top - static_cast<std::uint32_t>(kDllMainFrameSize);
    std::uint8_t frame[kDllMainFrameSize]{};
    WriteU32(frame, options.return_address);
    WriteU32(frame + 4U, image.guest_base);
    WriteU32(frame + 8U, static_cast<std::uint32_t>(options.reason));
    WriteU32(frame + 12U, 0U);  // IMAGE_TLS_CALLBACK Reserved must be nullptr.

    const GuestMemoryError write_error =
        memory->WriteBytes(stack_pointer, frame, sizeof(frame));
    if (write_error != GuestMemoryError::None) {
        result.cleanup_memory_error =
            memory->UnmapRange(options.stack_base, options.stack_size);
        result.memory_error = write_error;
        result.status = result.cleanup_memory_error == GuestMemoryError::None
                            ? TlsCallbackStatus::StackWriteFailed
                            : TlsCallbackStatus::CleanupFailed;
        return result;
    }

    X86CpuState cpu{};
    cpu.segments = options.initial_segments;
    cpu.eip = static_cast<std::uint32_t>(callback_address_64);
    cpu.esp = stack_pointer;
    cpu.eflags = kInitialEflags;

    X86ExecutionOptions execution_options{};
    execution_options.stop_address = options.return_address;
    execution_options.instruction_limit = options.instruction_limit;
    execution_options.software_interrupt_handler =
        options.software_interrupt_handler;
    execution_options.software_interrupt_user_data =
        options.software_interrupt_user_data;

    X86ExecutionResult execution{};
    try {
        execution = backend->Execute(&cpu, memory, execution_options);
    } catch (...) {
        result.execution_status = X86ExecutionStatus::BackendError;
        result.cleanup_memory_error =
            memory->UnmapRange(options.stack_base, options.stack_size);
        result.status = result.cleanup_memory_error == GuestMemoryError::None
                            ? TlsCallbackStatus::ExecutionFailed
                            : TlsCallbackStatus::CleanupFailed;
        return result;
    }

    result.execution_status = execution.status;
    result.instructions_executed = execution.instructions_executed;
    result.fault_address = execution.fault_address;
    result.interrupt_vector = execution.interrupt_vector;
    result.cleanup_memory_error =
        memory->UnmapRange(options.stack_base, options.stack_size);

    if (execution.instructions_executed > options.instruction_limit) {
        result.execution_status = X86ExecutionStatus::InstructionLimit;
    }
    if (result.cleanup_memory_error != GuestMemoryError::None) {
        result.status = TlsCallbackStatus::CleanupFailed;
        return result;
    }
    if (result.execution_status != X86ExecutionStatus::StopAddressReached ||
        cpu.eip != options.return_address || cpu.esp != stack_top) {
        result.status = TlsCallbackStatus::ExecutionFailed;
        return result;
    }

    // IMAGE_TLS_CALLBACK returns VOID; EAX is intentionally not interpreted.
    result.status = TlsCallbackStatus::Success;
    return result;
}

const char* TlsCallbackStatusName(TlsCallbackStatus status) noexcept {
    switch (status) {
        case TlsCallbackStatus::Success: return "success";
        case TlsCallbackStatus::InvalidArgument: return "invalid callback argument";
        case TlsCallbackStatus::InvalidImage: return "invalid PE32 TLS callback image";
        case TlsCallbackStatus::CallbackNotRegistered: return "callback RVA is not in the parsed TLS callback list";
        case TlsCallbackStatus::CallbackNotExecutable: return "TLS callback is not executable in guest memory";
        case TlsCallbackStatus::InvalidStack: return "invalid TLS callback stack";
        case TlsCallbackStatus::ReturnAddressMapped: return "TLS callback return sentinel must be unmapped";
        case TlsCallbackStatus::StackMappingFailed: return "unable to map TLS callback guest stack";
        case TlsCallbackStatus::StackWriteFailed: return "unable to initialize TLS callback guest stack";
        case TlsCallbackStatus::ExecutionFailed: return "TLS callback execution failed";
        case TlsCallbackStatus::CleanupFailed: return "TLS callback stack cleanup failed";
    }
    return "unknown TLS callback status";
}

Pe32DllLifecycle::Pe32DllLifecycle(
    X86GuestMemory* memory,
    X86ExecutionBackend* backend,
    Win32ModuleContext* module_context) noexcept
    : memory_(memory),
      backend_(backend),
      module_context_(module_context) {}

bool Pe32DllLifecycle::DetachAttachedImage(
    AttachedImage* attached,
    const DllMainCallOptions& options,
    Pe32DllLifecycleResult* result,
    bool rollback) noexcept {
    if (attached == nullptr || attached->image == nullptr || result == nullptr ||
        memory_ == nullptr || backend_ == nullptr) {
        return false;
    }

    TlsCallbackCallOptions tls_options{};
    tls_options.stack_base = options.stack_base;
    tls_options.stack_size = options.stack_size;
    tls_options.return_address = options.return_address;
    tls_options.instruction_limit = options.instruction_limit;
    tls_options.reason = TlsCallbackReason::ProcessDetach;
    tls_options.software_interrupt_handler =
        options.software_interrupt_handler;
    tls_options.software_interrupt_user_data =
        options.software_interrupt_user_data;
    tls_options.initial_segments = options.initial_segments;

    // TLS callbacks are notified before DllMain and in their PE array order.
    while (attached->tls_callbacks_detached <
           attached->tls_callbacks_attached) {
        const std::size_t callback_index =
            attached->tls_callbacks_detached;
        if (callback_index >= attached->image->tls.callback_rvas.size()) {
            TlsCallbackResult failure{};
            failure.status = TlsCallbackStatus::CallbackNotRegistered;
            result->failed_image_index = attached->source_index;
            if (rollback) {
                result->rollback_tls_callback_result = failure;
                result->status = Pe32DllLifecycleStatus::RollbackFailed;
            } else {
                result->tls_callback_result = failure;
                result->status = Pe32DllLifecycleStatus::TlsCallbackDetachFailed;
                result->failed_image_index = attached->source_index;
            }
            return false;
        }

        const TlsCallbackResult callback_result = RunPe32TlsCallback(
            *attached->image,
            attached->image->tls.callback_rvas[callback_index],
            memory_, backend_, tls_options);
        if (rollback) {
            result->rollback_tls_callback_result = callback_result;
        } else {
            result->tls_callback_result = callback_result;
        }
        if (callback_result.status != TlsCallbackStatus::Success) {
            result->failed_image_index = attached->source_index;
            if (rollback) {
                result->status = Pe32DllLifecycleStatus::RollbackFailed;
            } else {
                result->status =
                    Pe32DllLifecycleStatus::TlsCallbackDetachFailed;
                result->failed_image_index = attached->source_index;
            }
            return false;
        }
        ++attached->tls_callbacks_detached;
    }

    if (attached->dllmain_attached || attached->dllmain_detach_pending) {
        DllMainCallOptions detach_options = options;
        detach_options.reason = DllMainReason::ProcessDetach;
        const DllEntryResult detach_result = RunPe32DllMain(
            *attached->image, memory_, backend_, detach_options);
        if (rollback) {
            result->rollback_entry_result = detach_result;
        } else {
            result->entry_result = detach_result;
        }
        if (detach_result.status != DllEntryStatus::Accepted) {
            result->failed_image_index = attached->source_index;
            if (rollback) {
                result->status = Pe32DllLifecycleStatus::RollbackFailed;
            } else {
                result->status = Pe32DllLifecycleStatus::DetachFailed;
                result->failed_image_index = attached->source_index;
            }
            return false;
        }
        attached->dllmain_attached = false;
        attached->dllmain_detach_pending = false;
    }

    if (attached->loader_initialized) {
        if (module_context_ == nullptr ||
            !module_context_->SetMappedModuleInitialized(
                attached->image->guest_base, false)) {
            result->failed_image_index = attached->source_index;
            result->status = rollback
                ? Pe32DllLifecycleStatus::RollbackFailed
                : Pe32DllLifecycleStatus::DetachFailed;
            return false;
        }
        attached->loader_initialized = false;
    }

    return true;
}

Pe32DllLifecycleResult Pe32DllLifecycle::Attach(
    const PeMappedImage& root_image,
    const PeMappedImage* const* dependencies_in_load_order,
    std::size_t dependency_count,
    const DllMainCallOptions& options) noexcept {
    Pe32DllLifecycleResult result{};
    constexpr std::size_t kMaximumDependencies = 256U;
    constexpr std::size_t kMaximumTlsCallbacks = 128U;
    constexpr std::uint16_t kMachineI386 = 0x014cU;
    constexpr std::uint64_t kAddressSpaceSize = 0x100000000ULL;

    if (memory_ == nullptr || backend_ == nullptr ||
        (dependency_count != 0U && dependencies_in_load_order == nullptr) ||
        dependency_count > kMaximumDependencies ||
        options.instruction_limit == 0U) {
        result.status = Pe32DllLifecycleStatus::InvalidArgument;
        return result;
    }
    if (!attached_images_.empty()) {
        result.status = Pe32DllLifecycleStatus::AlreadyInitialized;
        result.attached_module_count = attached_images_.size();
        return result;
    }

    struct OrderedImage {
        const PeMappedImage* image = nullptr;
        std::size_t source_index = 0U;
    };

    try {
        std::vector<OrderedImage> ordered;
        ordered.reserve(dependency_count + 1U);

        const auto append_image = [&](const PeMappedImage* image,
                                      std::size_t source_index) -> bool {
            constexpr std::uint16_t kPeImageFileDll = 0x2000U;
            if (image == nullptr || image->guest_base == 0U ||
                image->info.machine != kMachineI386 ||
                (image->info.characteristics & kPeImageFileDll) == 0U ||
                image->info.image_size == 0U ||
                image->bytes.size() != image->info.image_size ||
                image->info.headers_size == 0U ||
                image->info.headers_size > image->info.image_size ||
                image->tls.callback_rvas.size() > kMaximumTlsCallbacks) {
                result.failed_image_index = source_index;
                result.status = Pe32DllLifecycleStatus::InvalidArgument;
                return false;
            }

            const std::uint64_t image_end =
                static_cast<std::uint64_t>(image->guest_base) +
                image->info.image_size;
            if (image_end > kAddressSpaceSize) {
                result.failed_image_index = source_index;
                result.status = Pe32DllLifecycleStatus::InvalidArgument;
                return false;
            }

            for (const OrderedImage& previous : ordered) {
                const std::uint64_t previous_end =
                    static_cast<std::uint64_t>(previous.image->guest_base) +
                    previous.image->info.image_size;
                if (image == previous.image ||
                    (static_cast<std::uint64_t>(image->guest_base) < previous_end &&
                     static_cast<std::uint64_t>(previous.image->guest_base) < image_end)) {
                    result.failed_image_index = source_index;
                    result.status = Pe32DllLifecycleStatus::InvalidArgument;
                    return false;
                }
            }

            if (image->entry_point != 0U &&
                (image->entry_point < image->guest_base ||
                 static_cast<std::uint64_t>(image->entry_point) >= image_end ||
                 !memory_->IsMapped(image->entry_point, 1U, kGuestMemoryExecute))) {
                result.failed_image_index = source_index;
                result.status = Pe32DllLifecycleStatus::InvalidArgument;
                return false;
            }

            ordered.push_back({image, source_index});
            return true;
        };

        // Dependencies use dependency-first order; the root attaches last.
        for (std::size_t index = 0U; index < dependency_count; ++index) {
            if (!append_image(dependencies_in_load_order[index], index + 1U)) {
                return result;
            }
        }
        if (!append_image(&root_image, 0U)) {
            return result;
        }

        // Reserve before guest execution so recording successful attach progress
        // cannot allocate after callbacks or DllMain have already run.
        attached_images_.reserve(ordered.size());

        DllMainCallOptions attach_options = options;
        for (const AttachedThread& thread : attached_threads_) {
            if (!thread.initial_thread) {
                continue;
            }
            X86SegmentRegisterState fs_state{};
            if (thread.teb == nullptr ||
                !thread.teb->GetFsSegmentState(&fs_state)) {
                result.status = Pe32DllLifecycleStatus::InvalidArgument;
                result.attached_module_count = attached_images_.size();
                return result;
            }
            // Process notifications execute on the already registered first thread.
            attach_options.initial_segments.fs = fs_state;
            break;
        }
        attach_options.reason = DllMainReason::ProcessAttach;
        attach_options.reserved = 0U;
        result.status = Pe32DllLifecycleStatus::Success;

        for (const OrderedImage& item : ordered) {
            const PeMappedImage& image = *item.image;
            AttachedImage current{};
            current.image = &image;
            current.source_index = item.source_index;

            TlsCallbackCallOptions tls_options{};
            tls_options.stack_base = attach_options.stack_base;
            tls_options.stack_size = attach_options.stack_size;
            tls_options.return_address = attach_options.return_address;
            tls_options.instruction_limit = attach_options.instruction_limit;
            tls_options.reason = TlsCallbackReason::ProcessAttach;
            tls_options.software_interrupt_handler =
                attach_options.software_interrupt_handler;
            tls_options.software_interrupt_user_data =
                attach_options.software_interrupt_user_data;
            tls_options.initial_segments = attach_options.initial_segments;

            // The PE callback array is invoked in the order it records addresses.
            for (const std::uint32_t callback_rva : image.tls.callback_rvas) {
                result.tls_callback_result = RunPe32TlsCallback(
                    image, callback_rva, memory_, backend_, tls_options);
                if (result.tls_callback_result.status !=
                    TlsCallbackStatus::Success) {
                    result.failed_image_index = item.source_index;
                    result.status =
                        Pe32DllLifecycleStatus::TlsCallbackAttachFailed;
                    break;
                }
                ++current.tls_callbacks_attached;
            }
            if (result.status != Pe32DllLifecycleStatus::Success) {
                if (current.tls_callbacks_attached != 0U) {
                    attached_images_.push_back(current);
                }
                break;
            }

            if (image.entry_point != 0U) {
                result.entry_result = RunPe32DllMain(
                    image, memory_, backend_, attach_options);
                if (result.entry_result.status != DllEntryStatus::Accepted) {
                    result.failed_image_index = item.source_index;
                    result.status =
                        result.entry_result.status == DllEntryStatus::Rejected
                            ? Pe32DllLifecycleStatus::AttachRejected
                            : Pe32DllLifecycleStatus::AttachFailed;

                    // Windows sends PROCESS_DETACH after a rejected
                    // DLL_PROCESS_ATTACH. A backend execution failure, however,
                    // does not prove that DllMain completed an attach notification.
                    current.dllmain_detach_pending =
                        result.entry_result.status == DllEntryStatus::Rejected;
                    if (current.tls_callbacks_attached != 0U ||
                        current.dllmain_detach_pending) {
                        attached_images_.push_back(current);
                    }
                    break;
                }
                current.dllmain_attached = true;
            }

            if (module_context_ != nullptr) {
                if (!module_context_->SetMappedModuleInitialized(
                        image.guest_base, true)) {
                    result.failed_image_index = item.source_index;
                    result.status = Pe32DllLifecycleStatus::AttachFailed;
                    if (current.tls_callbacks_attached != 0U ||
                        current.dllmain_attached) {
                        attached_images_.push_back(current);
                    }
                    break;
                }
                current.loader_initialized = true;
                // Track even DLLs without DllMain or TLS callbacks so their
                // initialization-order membership is removed during unload.
                attached_images_.push_back(current);
            } else if (current.tls_callbacks_attached != 0U ||
                       current.dllmain_attached) {
                attached_images_.push_back(current);
            }
        }

        if (result.status == Pe32DllLifecycleStatus::Success) {
            result.attached_module_count = attached_images_.size();
            return result;
        }

        // Roll back any partially initialized current module and all earlier
        // modules in reverse module order. Progress is retained on failure.
        DllMainCallOptions detach_options = attach_options;
        detach_options.reason = DllMainReason::ProcessDetach;
        detach_options.reserved = 0U;
        while (!attached_images_.empty()) {
            AttachedImage& attached = attached_images_.back();
            if (!DetachAttachedImage(
                    &attached, detach_options, &result, true)) {
                break;
            }
            attached_images_.pop_back();
            ++result.detached_module_count;
        }
        result.attached_module_count = attached_images_.size();
        return result;
    } catch (...) {
        result.status = Pe32DllLifecycleStatus::OutOfMemory;
        result.attached_module_count = attached_images_.size();
        return result;
    }
}

Pe32DllLifecycleResult Pe32DllLifecycle::Detach(
    std::uint32_t reserved,
    const DllMainCallOptions& options) noexcept {
    Pe32DllLifecycleResult result{};
    if (memory_ == nullptr || backend_ == nullptr ||
        options.instruction_limit == 0U) {
        result.status = Pe32DllLifecycleStatus::InvalidArgument;
        result.attached_module_count = attached_images_.size();
        return result;
    }
    for (const AttachedThread& thread : attached_threads_) {
        // Other guest threads must finish DLL_THREAD_DETACH before process unload.
        if (!thread.initial_thread) {
            result.status = Pe32DllLifecycleStatus::ThreadStillAttached;
            result.attached_module_count = attached_images_.size();
            return result;
        }
    }

    DllMainCallOptions detach_options = options;
    for (const AttachedThread& thread : attached_threads_) {
        if (!thread.initial_thread) {
            continue;
        }
        X86SegmentRegisterState fs_state{};
        if (thread.teb == nullptr ||
            !thread.teb->GetFsSegmentState(&fs_state)) {
            result.status = Pe32DllLifecycleStatus::InvalidArgument;
            result.attached_module_count = attached_images_.size();
            return result;
        }
        detach_options.initial_segments.fs = fs_state;
        break;
    }
    detach_options.reason = DllMainReason::ProcessDetach;
    detach_options.reserved = reserved;

    while (!attached_images_.empty()) {
        AttachedImage& attached = attached_images_.back();
        if (!DetachAttachedImage(
                &attached, detach_options, &result, false)) {
            result.attached_module_count = attached_images_.size();
            return result;
        }
        attached_images_.pop_back();
        ++result.detached_module_count;
    }

    result.status = Pe32DllLifecycleStatus::Success;
    result.attached_module_count = 0U;
    return result;
}

std::size_t Pe32DllLifecycle::GetAttachedModuleCount() const noexcept {
    return attached_images_.size();
}

Pe32DllThreadLifecycleResult Pe32DllLifecycle::RegisterInitialThread(
    Win32TebContext* teb,
    Win32StaticTlsManager* tls_manager) noexcept {
    Pe32DllThreadLifecycleResult result{};
    if (memory_ == nullptr || teb == nullptr ||
        !teb->IsBackedBy(memory_)) {
        result.status = Pe32DllThreadLifecycleStatus::InvalidArgument;
        return result;
    }
    if (!attached_images_.empty()) {
        result.status = Pe32DllThreadLifecycleStatus::ProcessAlreadyAttached;
        return result;
    }
    if (!attached_threads_.empty()) {
        result.status = Pe32DllThreadLifecycleStatus::DuplicateThread;
        return result;
    }
    for (const AttachedThread& thread : attached_threads_) {
        if (thread.teb == teb || thread.initial_thread) {
            result.status = Pe32DllThreadLifecycleStatus::DuplicateThread;
            return result;
        }
    }

    try {
        AttachedThread initial{};
        initial.teb = teb;
        initial.tls_manager = tls_manager;
        initial.initial_thread = true;
        attached_threads_.push_back(std::move(initial));
    } catch (...) {
        result.status = Pe32DllThreadLifecycleStatus::OutOfMemory;
        return result;
    }

    AttachedThread& thread = attached_threads_.back();
    if (tls_manager != nullptr) {
        result.static_tls_status = tls_manager->RegisterThread(teb);
        if (result.static_tls_status != Win32StaticTlsStatus::Success) {
            attached_threads_.pop_back();
            result.status = Pe32DllThreadLifecycleStatus::StaticTlsRegistrationFailed;
            return result;
        }
        thread.registered_with_tls_manager = true;
    }
    result.status = Pe32DllThreadLifecycleStatus::Success;
    return result;
}

Pe32DllThreadLifecycleResult Pe32DllLifecycle::AttachThread(
    Win32TebContext* teb,
    Win32StaticTlsManager* tls_manager,
    const DllMainCallOptions& options) noexcept {
    Pe32DllThreadLifecycleResult result{};
    if (memory_ == nullptr || backend_ == nullptr || teb == nullptr ||
        !teb->IsBackedBy(memory_) || options.instruction_limit == 0U) {
        result.status = Pe32DllThreadLifecycleStatus::InvalidArgument;
        return result;
    }
    if (attached_images_.empty()) {
        result.status = Pe32DllThreadLifecycleStatus::ProcessNotAttached;
        return result;
    }
    const auto initial_thread = std::find_if(
        attached_threads_.begin(), attached_threads_.end(),
        [](const AttachedThread& thread) { return thread.initial_thread; });
    if (initial_thread == attached_threads_.end() ||
        (tls_manager != nullptr &&
         !initial_thread->registered_with_tls_manager)) {
        result.status =
            Pe32DllThreadLifecycleStatus::InitialThreadNotRegistered;
        return result;
    }
    if (initial_thread->tls_manager != tls_manager) {
        result.status =
            Pe32DllThreadLifecycleStatus::StaticTlsManagerMismatch;
        return result;
    }
    for (const AttachedThread& existing : attached_threads_) {
        if (existing.teb == teb) {
            result.status = Pe32DllThreadLifecycleStatus::DuplicateThread;
            return result;
        }
    }

    try {
        AttachedThread new_thread{};
        new_thread.teb = teb;
        new_thread.tls_manager = tls_manager;
        new_thread.images.resize(attached_images_.size());
        attached_threads_.push_back(std::move(new_thread));
    } catch (...) {
        result.status = Pe32DllThreadLifecycleStatus::OutOfMemory;
        return result;
    }

    AttachedThread& thread = attached_threads_.back();
    if (tls_manager != nullptr) {
        result.static_tls_status = tls_manager->RegisterThread(teb);
        if (result.static_tls_status != Win32StaticTlsStatus::Success) {
            attached_threads_.pop_back();
            result.status = Pe32DllThreadLifecycleStatus::StaticTlsRegistrationFailed;
            return result;
        }
        thread.registered_with_tls_manager = true;
    }

    X86SegmentRegisterState fs_state{};
    if (!teb->GetFsSegmentState(&fs_state)) {
        result.status = Pe32DllThreadLifecycleStatus::InvalidArgument;
    } else {
        result.status = Pe32DllThreadLifecycleStatus::Success;
        try {
            for (std::size_t index = 0U; index < attached_images_.size(); ++index) {
                const AttachedImage& module = attached_images_[index];
                ThreadImageProgress& progress = thread.images[index];
                if (module.image == nullptr) {
                    result.status = Pe32DllThreadLifecycleStatus::InvalidArgument;
                    result.failed_image_index = index;
                    break;
                }

                TlsCallbackCallOptions tls_options{};
                tls_options.stack_base = options.stack_base;
                tls_options.stack_size = options.stack_size;
                tls_options.return_address = options.return_address;
                tls_options.instruction_limit = options.instruction_limit;
                tls_options.reason = TlsCallbackReason::ThreadAttach;
                tls_options.software_interrupt_handler =
                    options.software_interrupt_handler;
                tls_options.software_interrupt_user_data =
                    options.software_interrupt_user_data;
                tls_options.initial_segments = options.initial_segments;
                tls_options.initial_segments.fs = fs_state;

                for (const std::uint32_t callback_rva :
                     module.image->tls.callback_rvas) {
                    result.tls_callback_result = RunPe32TlsCallback(
                        *module.image, callback_rva, memory_, backend_,
                        tls_options);
                    if (result.tls_callback_result.status !=
                        TlsCallbackStatus::Success) {
                        result.status =
                            Pe32DllThreadLifecycleStatus::TlsCallbackAttachFailed;
                        result.failed_image_index = module.source_index;
                        break;
                    }
                    ++progress.tls_callbacks_attached;
                }
                if (result.status != Pe32DllThreadLifecycleStatus::Success) {
                    break;
                }

                if (module.image->entry_point != 0U) {
                    DllMainCallOptions thread_options = options;
                    thread_options.reason = DllMainReason::ThreadAttach;
                    thread_options.reserved = 0U;
                    if (!teb->ApplyToDllMainOptions(&thread_options)) {
                        result.status =
                            Pe32DllThreadLifecycleStatus::InvalidArgument;
                        result.failed_image_index = module.source_index;
                        break;
                    }
                    result.entry_result = RunPe32DllMain(
                        *module.image, memory_, backend_, thread_options);
                    if (result.entry_result.status != DllEntryStatus::Accepted) {
                        result.status =
                            Pe32DllThreadLifecycleStatus::DllMainAttachFailed;
                        result.failed_image_index = module.source_index;
                        break;
                    }
                    progress.dllmain_attached = true;
                }
                ++result.attached_module_count;
            }
        } catch (...) {
            result.status = Pe32DllThreadLifecycleStatus::OutOfMemory;
            if (result.failed_image_index ==
                static_cast<std::size_t>(-1)) {
                result.failed_image_index = result.attached_module_count;
            }
        }
    }

    if (result.status != Pe32DllThreadLifecycleStatus::Success) {
        const Pe32DllThreadLifecycleStatus attach_failure = result.status;
        Pe32DllThreadLifecycleResult rollback{};
        if (DetachThreadRecord(&thread, options, &rollback, true)) {
            attached_threads_.pop_back();
            result.rollback_entry_result = rollback.rollback_entry_result;
            result.rollback_tls_callback_result =
                rollback.rollback_tls_callback_result;
            result.status = attach_failure;
        } else {
            result.rollback_entry_result = rollback.rollback_entry_result;
            result.rollback_tls_callback_result =
                rollback.rollback_tls_callback_result;
            result.static_tls_status = rollback.static_tls_status;
            result.status = Pe32DllThreadLifecycleStatus::RollbackFailed;
            result.attached_module_count = 1U;
        }
        return result;
    }

    result.status = Pe32DllThreadLifecycleStatus::Success;
    result.attached_module_count = attached_images_.size();
    return result;
}

bool Pe32DllLifecycle::DetachThreadRecord(
    AttachedThread* thread,
    const DllMainCallOptions& options,
    Pe32DllThreadLifecycleResult* result,
    bool rollback) noexcept {
    if (thread == nullptr || result == nullptr || thread->teb == nullptr ||
        (thread->tls_manager != nullptr &&
         !thread->registered_with_tls_manager)) {
        return false;
    }

    X86SegmentRegisterState fs_state{};
    if (!thread->teb->GetFsSegmentState(&fs_state)) {
        result->status = rollback
            ? Pe32DllThreadLifecycleStatus::RollbackFailed
            : Pe32DllThreadLifecycleStatus::InvalidArgument;
        return false;
    }

    if (thread->images.size() != attached_images_.size()) {
        // The initial process thread has no thread notifications to unwind.
        if (!thread->initial_thread || !thread->images.empty() ||
            !attached_images_.empty()) {
            result->status = rollback
                ? Pe32DllThreadLifecycleStatus::RollbackFailed
                : Pe32DllThreadLifecycleStatus::InvalidArgument;
            return false;
        }
    }

    for (std::size_t reverse = thread->images.size(); reverse > 0U; --reverse) {
        const std::size_t index = reverse - 1U;
        const AttachedImage& module = attached_images_[index];
        ThreadImageProgress& progress = thread->images[index];
        if (module.image == nullptr) {
            result->failed_image_index = module.source_index;
            result->status = Pe32DllThreadLifecycleStatus::RollbackFailed;
            return false;
        }

        TlsCallbackCallOptions tls_options{};
        tls_options.stack_base = options.stack_base;
        tls_options.stack_size = options.stack_size;
        tls_options.return_address = options.return_address;
        tls_options.instruction_limit = options.instruction_limit;
        tls_options.reason = TlsCallbackReason::ThreadDetach;
        tls_options.software_interrupt_handler =
            options.software_interrupt_handler;
        tls_options.software_interrupt_user_data =
            options.software_interrupt_user_data;
        tls_options.initial_segments = options.initial_segments;
        tls_options.initial_segments.fs = fs_state;

        while (progress.tls_callbacks_detached <
               progress.tls_callbacks_attached) {
            const std::size_t callback_index =
                progress.tls_callbacks_detached;
            if (callback_index >= module.image->tls.callback_rvas.size()) {
                TlsCallbackResult failure{};
                failure.status = TlsCallbackStatus::CallbackNotRegistered;
                if (rollback) {
                    result->rollback_tls_callback_result = failure;
                } else {
                    result->tls_callback_result = failure;
                }
                result->failed_image_index = module.source_index;
                result->status = rollback
                    ? Pe32DllThreadLifecycleStatus::RollbackFailed
                    : Pe32DllThreadLifecycleStatus::TlsCallbackDetachFailed;
                return false;
            }

            const TlsCallbackResult callback = RunPe32TlsCallback(
                *module.image,
                module.image->tls.callback_rvas[callback_index],
                memory_, backend_, tls_options);
            if (rollback) {
                result->rollback_tls_callback_result = callback;
            } else {
                result->tls_callback_result = callback;
            }
            if (callback.status != TlsCallbackStatus::Success) {
                result->failed_image_index = module.source_index;
                result->status = rollback
                    ? Pe32DllThreadLifecycleStatus::RollbackFailed
                    : Pe32DllThreadLifecycleStatus::TlsCallbackDetachFailed;
                return false;
            }
            ++progress.tls_callbacks_detached;
        }

        if (progress.dllmain_attached) {
            DllMainCallOptions detach_options = options;
            detach_options.reason = DllMainReason::ThreadDetach;
            detach_options.reserved = 0U;
            if (!thread->teb->ApplyToDllMainOptions(&detach_options)) {
                result->failed_image_index = module.source_index;
                result->status = rollback
                    ? Pe32DllThreadLifecycleStatus::RollbackFailed
                    : Pe32DllThreadLifecycleStatus::InvalidArgument;
                return false;
            }
            const DllEntryResult entry = RunPe32DllMain(
                *module.image, memory_, backend_, detach_options);
            if (rollback) {
                result->rollback_entry_result = entry;
            } else {
                result->entry_result = entry;
            }
            if (entry.status != DllEntryStatus::Accepted) {
                result->failed_image_index = module.source_index;
                result->status = rollback
                    ? Pe32DllThreadLifecycleStatus::RollbackFailed
                    : Pe32DllThreadLifecycleStatus::DllMainDetachFailed;
                return false;
            }
            progress.dllmain_attached = false;
        }
        ++result->detached_module_count;
    }

    if (thread->tls_manager != nullptr &&
        thread->registered_with_tls_manager) {
        result->static_tls_status =
            thread->tls_manager->UnregisterThread(thread->teb);
        if (result->static_tls_status != Win32StaticTlsStatus::Success) {
            result->status = rollback
                ? Pe32DllThreadLifecycleStatus::RollbackFailed
                : Pe32DllThreadLifecycleStatus::StaticTlsUnregistrationFailed;
            return false;
        }
        thread->registered_with_tls_manager = false;
    }
    result->status = Pe32DllThreadLifecycleStatus::Success;
    return true;
}

Pe32DllThreadLifecycleResult Pe32DllLifecycle::DetachThread(
    Win32TebContext* teb,
    const DllMainCallOptions& options) noexcept {
    Pe32DllThreadLifecycleResult result{};
    if (teb == nullptr || options.instruction_limit == 0U) {
        result.status = Pe32DllThreadLifecycleStatus::InvalidArgument;
        return result;
    }

    const auto thread_it = std::find_if(
        attached_threads_.begin(), attached_threads_.end(),
        [teb](const AttachedThread& thread) { return thread.teb == teb; });
    if (thread_it == attached_threads_.end()) {
        result.status = Pe32DllThreadLifecycleStatus::ThreadNotFound;
        return result;
    }
    if (thread_it->initial_thread && !attached_images_.empty()) {
        result.status = Pe32DllThreadLifecycleStatus::ProcessStillAttached;
        return result;
    }

    if (!DetachThreadRecord(&*thread_it, options, &result, false)) {
        return result;
    }
    attached_threads_.erase(thread_it);
    result.attached_module_count = attached_images_.size();
    return result;
}

std::size_t Pe32DllLifecycle::GetAttachedThreadCount() const noexcept {
    return attached_threads_.size();
}

const char* Pe32DllLifecycleStatusName(Pe32DllLifecycleStatus status) noexcept {
    switch (status) {
        case Pe32DllLifecycleStatus::Success: return "success";
        case Pe32DllLifecycleStatus::InvalidArgument: return "invalid DLL lifecycle argument";
        case Pe32DllLifecycleStatus::AlreadyInitialized: return "DLL image set is already attached";
        case Pe32DllLifecycleStatus::AttachRejected: return "DLL_PROCESS_ATTACH was rejected";
        case Pe32DllLifecycleStatus::AttachFailed: return "DLL_PROCESS_ATTACH execution failed";
        case Pe32DllLifecycleStatus::TlsCallbackAttachFailed: return "TLS callback process attach failed";
        case Pe32DllLifecycleStatus::DetachFailed: return "DLL_PROCESS_DETACH execution failed";
        case Pe32DllLifecycleStatus::TlsCallbackDetachFailed: return "TLS callback process detach failed";
        case Pe32DllLifecycleStatus::ThreadStillAttached: return "guest threads must detach before process unload";
        case Pe32DllLifecycleStatus::RollbackFailed: return "DLL attach rollback failed";
        case Pe32DllLifecycleStatus::OutOfMemory: return "unable to allocate DLL lifecycle state";
    }
    return "unknown DLL lifecycle status";
}

const char* Pe32DllThreadLifecycleStatusName(
    Pe32DllThreadLifecycleStatus status) noexcept {
    switch (status) {
        case Pe32DllThreadLifecycleStatus::Success: return "success";
        case Pe32DllThreadLifecycleStatus::InvalidArgument: return "invalid thread lifecycle argument";
        case Pe32DllThreadLifecycleStatus::ProcessPebBindingLost: return "process PEB binding was invalidated";
        case Pe32DllThreadLifecycleStatus::ProcessNotAttached: return "process DLL lifecycle is not attached";
        case Pe32DllThreadLifecycleStatus::ProcessAlreadyAttached: return "initial thread must be registered before process attach";
        case Pe32DllThreadLifecycleStatus::ProcessStillAttached: return "process must detach before unregistering its initial thread";
        case Pe32DllThreadLifecycleStatus::InitialThreadNotRegistered: return "initial process thread is not registered";
        case Pe32DllThreadLifecycleStatus::StaticTlsManagerMismatch: return "all guest threads must share one static TLS manager";
        case Pe32DllThreadLifecycleStatus::DuplicateThread: return "guest thread is already registered";
        case Pe32DllThreadLifecycleStatus::ThreadNotFound: return "guest thread is not registered";
        case Pe32DllThreadLifecycleStatus::StaticTlsRegistrationFailed: return "unable to register thread static TLS";
        case Pe32DllThreadLifecycleStatus::StaticTlsUnregistrationFailed: return "unable to release thread static TLS";
        case Pe32DllThreadLifecycleStatus::DynamicTlsRegistrationFailed: return "unable to register thread dynamic TLS";
        case Pe32DllThreadLifecycleStatus::DynamicTlsUnregistrationFailed: return "unable to release thread dynamic TLS";
        case Pe32DllThreadLifecycleStatus::TlsCallbackAttachFailed: return "TLS callback thread attach failed";
        case Pe32DllThreadLifecycleStatus::DllMainAttachFailed: return "DllMain thread attach execution failed";
        case Pe32DllThreadLifecycleStatus::TlsCallbackDetachFailed: return "TLS callback thread detach failed";
        case Pe32DllThreadLifecycleStatus::DllMainDetachFailed: return "DllMain thread detach execution failed";
        case Pe32DllThreadLifecycleStatus::RollbackFailed: return "thread attach rollback failed";
        case Pe32DllThreadLifecycleStatus::OutOfMemory: return "unable to allocate thread lifecycle state";
    }
    return "unknown thread lifecycle status";
}

const char* GuestMemoryErrorName(GuestMemoryError error) noexcept {
    switch (error) {
        case GuestMemoryError::None: return "success";
        case GuestMemoryError::InvalidArgument: return "invalid guest-memory argument";
        case GuestMemoryError::InvalidImage: return "invalid PE32 image for guest mapping";
        case GuestMemoryError::AddressOverflow: return "guest-memory range exceeds 32-bit address space";
        case GuestMemoryError::Overlap: return "guest-memory region overlaps an existing region";
        case GuestMemoryError::Unmapped: return "guest-memory range is not mapped";
        case GuestMemoryError::PermissionDenied: return "guest-memory access permission denied";
        case GuestMemoryError::OutOfMemory: return "guest-memory operation ran out of memory";
    }
    return "unknown guest-memory error";
}

const char* DllEntrySetupErrorName(DllEntrySetupError error) noexcept {
    switch (error) {
        case DllEntrySetupError::None: return "success";
        case DllEntrySetupError::InvalidArgument: return "invalid DLL entry-point setup argument";
        case DllEntrySetupError::InvalidImage: return "invalid mapped PE32 image";
        case DllEntrySetupError::InvalidEntryPoint: return "DLL entry point is outside the guest image";
        case DllEntrySetupError::EntryPointNotExecutable: return "DLL entry point is not executable in guest memory";
        case DllEntrySetupError::InvalidStack: return "invalid or out-of-range guest stack";
        case DllEntrySetupError::ReturnAddressMapped: return "guest return sentinel must be unmapped";
        case DllEntrySetupError::StackMappingFailed: return "unable to map the guest DLL-call stack";
        case DllEntrySetupError::StackWriteFailed: return "unable to initialize the guest DLL-call stack";
    }
    return "unknown DLL entry setup error";
}

const char* X86ExecutionStatusName(X86ExecutionStatus status) noexcept {
    switch (status) {
        case X86ExecutionStatus::StopAddressReached: return "stop address reached";
        case X86ExecutionStatus::InstructionLimit: return "instruction limit reached";
        case X86ExecutionStatus::MemoryFault: return "guest memory fault";
        case X86ExecutionStatus::UnsupportedInstruction: return "unsupported x86 instruction";
        case X86ExecutionStatus::InvalidState: return "invalid x86 CPU state";
        case X86ExecutionStatus::BackendUnavailable: return "x86 execution backend unavailable";
        case X86ExecutionStatus::BackendError: return "x86 execution backend error";
        case X86ExecutionStatus::SoftwareInterruptUnhandled: return "unhandled guest software interrupt";
    }
    return "unknown x86 execution status";
}

}  // namespace aml_asi
