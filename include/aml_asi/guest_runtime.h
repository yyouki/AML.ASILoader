#pragma once

#include "aml_asi/pe_mapper.h"

#include <cstddef>
#include <cstdint>
#include <vector>

namespace aml_asi {

class Win32TebContext;
class Win32StaticTlsManager;
class Win32ModuleContext;
enum class Win32StaticTlsStatus : std::uint8_t;
enum class Win32DynamicTlsStatus : std::uint8_t;

using GuestMemoryPermissions = std::uint8_t;

constexpr GuestMemoryPermissions kGuestMemoryRead = 1U << 0U;
constexpr GuestMemoryPermissions kGuestMemoryWrite = 1U << 1U;
constexpr GuestMemoryPermissions kGuestMemoryExecute = 1U << 2U;

enum class GuestMemoryError : std::uint8_t {
    None = 0,
    InvalidArgument,
    InvalidImage,
    AddressOverflow,
    Overlap,
    Unmapped,
    PermissionDenied,
    OutOfMemory,
};

struct GuestMemoryRegionInfo {
    std::uint32_t base = 0;
    std::size_t size = 0;
    GuestMemoryPermissions permissions = 0;
};

constexpr std::uint32_t kGuestMemoryPageSize = 4096U;

struct GuestMemoryPagePlanEntry {
    std::uint32_t base = 0;
    GuestMemoryPermissions permissions = 0;

    // True when this page contains holes or byte ranges with different permissions.
    // Backends must validate each exact access against X86GuestMemory in that case.
    bool requires_access_validation = false;
};

class X86GuestMemory final {
public:
    // Allocation failures return OutOfMemory without adding a partial region.
    GuestMemoryError MapRegion(std::uint32_t base,
                               const std::uint8_t* data,
                               std::size_t size,
                               GuestMemoryPermissions permissions);

    // Allocation failures return OutOfMemory without adding a partial region.
    GuestMemoryError MapZeroed(std::uint32_t base,
                               std::size_t size,
                               GuestMemoryPermissions permissions);

    GuestMemoryError UnmapRegion(std::uint32_t base);

    // Removes a fully mapped contiguous range, including regions split by ProtectRange.
    GuestMemoryError UnmapRange(std::uint32_t base, std::size_t size);

    // Changes permissions across a fully mapped range while preserving its bytes.
    // The output receives the permissions covering the first byte before the change.
    // On failure with a non-null output, resets previous permissions to zero.
    GuestMemoryError ProtectRange(std::uint32_t base,
                                  std::size_t size,
                                  GuestMemoryPermissions permissions,
                                  GuestMemoryPermissions* out_previous_permissions);

    std::size_t GetRegionCount() const noexcept;

    // Exposes region metadata, never a native pointer to guest memory.
    // On failure with a non-null output, resets out_info to a zeroed structure.
    bool GetRegionInfo(std::size_t index,
                       GuestMemoryRegionInfo* out_info) const noexcept;

    // Builds a sorted 4 KiB page map. Page permissions are the union of the
    // guest regions intersecting each page; entries marked for access
    // validation require exact per-access checks against guest memory.
    // Returns OutOfMemory without modifying out_pages if allocation fails.
    GuestMemoryError BuildPageMapPlan(
        std::vector<GuestMemoryPagePlanEntry>* out_pages) const;

    // Copies bytes into backend-owned storage; never exposes a host pointer.
    // This is for emulator initialization, not a guest memory read operation.
    bool CopyRegionBytesForBackend(std::size_t index,
                                   std::size_t offset,
                                   std::uint8_t* destination,
                                   std::size_t size) const noexcept;

    // Writes emulator-side changes back only to a guest-writable region.
    // The write is bounded to the selected region and permission checked.
    GuestMemoryError WriteRegionBytesFromBackend(std::size_t index,
                                                  std::size_t offset,
                                                  const std::uint8_t* source,
                                                  std::size_t size) noexcept;

    bool IsMapped(std::uint32_t address,
                  std::size_t size,
                  GuestMemoryPermissions permissions) const noexcept;
    bool IsAddressMapped(std::uint32_t address,
                         std::size_t size = 1) const noexcept;

    GuestMemoryError ReadBytes(std::uint32_t address,
                               std::uint8_t* destination,
                               std::size_t size) const noexcept;

    // Fetches up to 15 instruction bytes, enforcing execute permission.
    // A short successful result means the next byte is not executable/mapped.
    GuestMemoryError FetchInstructionBytes(std::uint32_t address,
                                           std::uint8_t* destination,
                                           std::size_t maximum_size,
                                           std::size_t* out_size) const noexcept;
    GuestMemoryError WriteBytes(std::uint32_t address,
                                const std::uint8_t* source,
                                std::size_t size) noexcept;

private:
    struct Region {
        std::uint32_t base = 0;
        GuestMemoryPermissions permissions = 0;
        std::vector<std::uint8_t> bytes;
    };

    std::vector<Region> regions_;
};

// Maps the PE headers and section data into guest memory using the section's
// IMAGE_SCN_MEM_READ/WRITE/EXECUTE flags. Rollback tracking is allocation-free
// for the supported maximum of 96 sections; any mapping failure removes the
// mappings created by this call.
GuestMemoryError MapPe32ImageIntoGuestMemory(const PeMappedImage& image,
                                             X86GuestMemory* memory);

// Unmaps only the exact header/section regions produced by MapPe32ImageIntoGuestMemory.
// It preflights every region before removing any, and refuses split or modified regions.
GuestMemoryError UnmapPe32ImageFromGuestMemory(const PeMappedImage& image,
                                               X86GuestMemory* memory);

// A cached 32-bit x86 segment descriptor as visible to the guest CPU.
// attributes stores the descriptor access byte in bits 0-7 and descriptor
// flags (AVL, L, D/B, G) in bits 8-11. limit is the effective byte limit.
// A zeroed entry represents an unusable/null segment until initialized.
struct X86SegmentRegisterState {
    std::uint16_t selector = 0;
    std::uint16_t attributes = 0;
    std::uint32_t base = 0;
    std::uint32_t limit = 0;
};

struct X86SegmentState {
    X86SegmentRegisterState cs{};
    X86SegmentRegisterState ds{};
    X86SegmentRegisterState es{};
    X86SegmentRegisterState fs{};
    X86SegmentRegisterState gs{};
    X86SegmentRegisterState ss{};
};

struct X86CpuState {
    std::uint32_t eax = 0;
    std::uint32_t ebx = 0;
    std::uint32_t ecx = 0;
    std::uint32_t edx = 0;
    std::uint32_t esi = 0;
    std::uint32_t edi = 0;
    std::uint32_t ebp = 0;
    std::uint32_t esp = 0;
    std::uint32_t eip = 0;
    std::uint32_t eflags = 0;
    X86SegmentState segments{};
};

using X86SoftwareInterruptHandler = bool (*)(
    std::uint8_t interrupt_vector,
    std::uint32_t instruction_address,
    std::uint32_t eip_after_instruction,
    X86CpuState* cpu,
    X86GuestMemory* memory,
    void* user_data) noexcept;

struct X86ExecutionOptions {
    // The backend must stop before fetching an instruction at this address.
    std::uint32_t stop_address = 0;
    std::uint64_t instruction_limit = 0;
    // A handled software interrupt resumes from the CPU state after the callback.
    X86SoftwareInterruptHandler software_interrupt_handler = nullptr;
    void* software_interrupt_user_data = nullptr;
};

enum class X86ExecutionStatus : std::uint8_t {
    StopAddressReached = 0,
    InstructionLimit,
    MemoryFault,
    UnsupportedInstruction,
    InvalidState,
    BackendUnavailable,
    BackendError,
    SoftwareInterruptUnhandled,
};

struct X86ExecutionResult {
    X86ExecutionStatus status = X86ExecutionStatus::BackendError;
    std::uint64_t instructions_executed = 0;
    // For SoftwareInterruptUnhandled, this is the address of INT imm8.
    std::uint32_t fault_address = 0;
    std::uint8_t interrupt_vector = 0;
};

// Implementations own the CPU emulator. They must enforce the instruction
// budget, use X86GuestMemory for guest accesses, and stop at stop_address.
// Before an INT imm8 callback, they must publish all guest registers and set
// EIP just past the two-byte instruction. A true callback result resumes from
// the updated X86CpuState; false returns SoftwareInterruptUnhandled without
// executing native interrupt semantics. The INT instruction counts toward the
// instruction budget.
class X86ExecutionBackend {
public:
    virtual ~X86ExecutionBackend() = default;

    virtual X86ExecutionResult Execute(X86CpuState* cpu,
                                       X86GuestMemory* memory,
                                       const X86ExecutionOptions& options) = 0;
};

enum class DllMainReason : std::uint32_t {
    ProcessDetach = 0U,
    ProcessAttach = 1U,
    ThreadAttach = 2U,
    ThreadDetach = 3U,
};

struct DllMainCallOptions {
    std::uint32_t stack_base = 0x70000000U;
    std::size_t stack_size = 64U * 1024U;
    std::uint32_t return_address = 0xffff0000U;
    std::uint64_t instruction_limit = 10'000'000U;
    DllMainReason reason = DllMainReason::ProcessAttach;
    std::uint32_t reserved = 0U;
    X86SoftwareInterruptHandler software_interrupt_handler = nullptr;
    void* software_interrupt_user_data = nullptr;
    // Appended to preserve the existing aggregate-initialization field order.
    // Initial x86 segment selectors and hidden descriptor-cache state for DllMain.
    X86SegmentState initial_segments{};
};

enum class DllEntrySetupError : std::uint8_t {
    None = 0,
    InvalidArgument,
    InvalidImage,
    InvalidEntryPoint,
    EntryPointNotExecutable,
    InvalidStack,
    ReturnAddressMapped,
    StackMappingFailed,
    StackWriteFailed,
};

enum class DllEntryStatus : std::uint8_t {
    Accepted = 0,
    Rejected,
    SetupFailed,
    ExecutionFailed,
};

struct DllEntryResult {
    DllEntryStatus status = DllEntryStatus::SetupFailed;
    DllEntrySetupError setup_error = DllEntrySetupError::None;
    GuestMemoryError memory_error = GuestMemoryError::None;
    X86ExecutionStatus execution_status = X86ExecutionStatus::BackendError;
    std::uint32_t return_value = 0;
    std::uint64_t instructions_executed = 0;
    std::uint32_t fault_address = 0;
    std::uint8_t interrupt_vector = 0;
    // Reports failure to release the temporary guest stack after execution.
    GuestMemoryError cleanup_memory_error = GuestMemoryError::None;
};

// Executes the PE32 DLL entry point using the Windows x86 stdcall ABI.
// Supports all four process/thread attach and detach notifications. Only
// DLL_PROCESS_ATTACH interprets DllMain's BOOL return value. The image must be a metadata-consistent PE32/I386
// IMAGE_FILE_DLL. The caller must map the image and mark its entry-point region
// executable.
DllEntryResult RunPe32DllMain(const PeMappedImage& image,
                              X86GuestMemory* memory,
                              X86ExecutionBackend* backend,
                              const DllMainCallOptions& options = {});

enum class TlsCallbackReason : std::uint32_t {
    ProcessDetach = 0U,
    ProcessAttach = 1U,
    ThreadAttach = 2U,
    ThreadDetach = 3U,
};

struct TlsCallbackCallOptions {
    std::uint32_t stack_base = 0x70000000U;
    std::size_t stack_size = 64U * 1024U;
    std::uint32_t return_address = 0xffff0000U;
    std::uint64_t instruction_limit = 10'000'000U;
    TlsCallbackReason reason = TlsCallbackReason::ProcessAttach;
    X86SoftwareInterruptHandler software_interrupt_handler = nullptr;
    void* software_interrupt_user_data = nullptr;
    X86SegmentState initial_segments{};
};

enum class TlsCallbackStatus : std::uint8_t {
    Success = 0,
    InvalidArgument,
    InvalidImage,
    CallbackNotRegistered,
    CallbackNotExecutable,
    InvalidStack,
    ReturnAddressMapped,
    StackMappingFailed,
    StackWriteFailed,
    ExecutionFailed,
    CleanupFailed,
};

struct TlsCallbackResult {
    TlsCallbackStatus status = TlsCallbackStatus::InvalidArgument;
    GuestMemoryError memory_error = GuestMemoryError::None;
    GuestMemoryError cleanup_memory_error = GuestMemoryError::None;
    X86ExecutionStatus execution_status = X86ExecutionStatus::BackendError;
    std::uint64_t instructions_executed = 0U;
    std::uint32_t fault_address = 0U;
    std::uint8_t interrupt_vector = 0U;
};

// Executes exactly one callback RVA present in the parsed PE TLS callback list.
// Arguments follow IMAGE_TLS_CALLBACK's x86 stdcall ABI:
// (module_base, reason, nullptr). The callback's return value is ignored.
// The PE image must already be mapped with its callback byte executable.
TlsCallbackResult RunPe32TlsCallback(
    const PeMappedImage& image,
    std::uint32_t callback_rva,
    X86GuestMemory* memory,
    X86ExecutionBackend* backend,
    const TlsCallbackCallOptions& options = {});

const char* TlsCallbackStatusName(TlsCallbackStatus status) noexcept;

enum class Pe32DllLifecycleStatus : std::uint8_t {
    Success = 0,
    InvalidArgument,
    AlreadyInitialized,
    AttachRejected,
    AttachFailed,
    TlsCallbackAttachFailed,
    DetachFailed,
    TlsCallbackDetachFailed,
    ThreadStillAttached,
    RollbackFailed,
    OutOfMemory,
};

struct Pe32DllLifecycleResult {
    Pe32DllLifecycleStatus status = Pe32DllLifecycleStatus::InvalidArgument;
    DllEntryResult entry_result{};
    DllEntryResult rollback_entry_result{};
    TlsCallbackResult tls_callback_result{};
    TlsCallbackResult rollback_tls_callback_result{};
    std::size_t failed_image_index = static_cast<std::size_t>(-1);
    std::size_t attached_module_count = 0U;
    std::size_t detached_module_count = 0U;
};

enum class Pe32DllThreadLifecycleStatus : std::uint8_t {
    Success = 0,
    InvalidArgument,
    ProcessPebBindingLost,
    ProcessNotAttached,
    ProcessAlreadyAttached,
    ProcessStillAttached,
    InitialThreadNotRegistered,
    StaticTlsManagerMismatch,
    DuplicateThread,
    ThreadNotFound,
    StaticTlsRegistrationFailed,
    StaticTlsUnregistrationFailed,
    DynamicTlsRegistrationFailed,
    DynamicTlsUnregistrationFailed,
    TlsCallbackAttachFailed,
    DllMainAttachFailed,
    TlsCallbackDetachFailed,
    DllMainDetachFailed,
    RollbackFailed,
    OutOfMemory,
};

struct Pe32DllThreadLifecycleResult {
    Pe32DllThreadLifecycleStatus status =
        Pe32DllThreadLifecycleStatus::InvalidArgument;
    Win32StaticTlsStatus static_tls_status{};
    Win32DynamicTlsStatus dynamic_tls_status{};
    DllEntryResult entry_result{};
    DllEntryResult rollback_entry_result{};
    TlsCallbackResult tls_callback_result{};
    TlsCallbackResult rollback_tls_callback_result{};
    std::size_t failed_image_index = static_cast<std::size_t>(-1);
    std::size_t attached_module_count = 0U;
    std::size_t detached_module_count = 0U;
};

// Coordinates process and per-thread DLL notifications. Dependencies must be
// supplied in dependency-first order. When static TLS is used, register modules
// and TEBs with the same Win32StaticTlsManager. A null manager is permitted for
// processes that do not use static TLS; images/TEBs must remain alive until their
// respective detach/unregister operations complete. The first process thread is
// registered without DLL_THREAD_ATTACH notifications. When a module registry is
// supplied, successful process attach/detach transitions update its PEB init list.
class Pe32DllLifecycle final {
public:
    Pe32DllLifecycle(X86GuestMemory* memory,
                     X86ExecutionBackend* backend,
                     Win32ModuleContext* module_context = nullptr) noexcept;

    Pe32DllLifecycleResult Attach(
        const PeMappedImage& root_image,
        const PeMappedImage* const* dependencies_in_load_order,
        std::size_t dependency_count,
        const DllMainCallOptions& options = {}) noexcept;

    // Register the thread that receives DLL_PROCESS_ATTACH. This allocates its
    // static TLS blocks but deliberately does not send DLL_THREAD_ATTACH.
    Pe32DllThreadLifecycleResult RegisterInitialThread(
        Win32TebContext* teb,
        Win32StaticTlsManager* tls_manager) noexcept;

    // Register a newly created thread, then notify attached modules in load order.
    Pe32DllThreadLifecycleResult AttachThread(
        Win32TebContext* teb,
        Win32StaticTlsManager* tls_manager,
        const DllMainCallOptions& options = {}) noexcept;

    // Notify modules in reverse load order, then release this TEB's static TLS.
    // The initial process thread may only be unregistered after process Detach.
    Pe32DllThreadLifecycleResult DetachThread(
        Win32TebContext* teb,
        const DllMainCallOptions& options = {}) noexcept;

    std::size_t GetAttachedThreadCount() const noexcept;

    // reserved is forwarded to DLL_PROCESS_DETACH (normally zero; nonzero
    // indicates process termination). A failed detach retains remaining state.
    Pe32DllLifecycleResult Detach(
        std::uint32_t reserved = 0U,
        const DllMainCallOptions& options = {}) noexcept;

    std::size_t GetAttachedModuleCount() const noexcept;

private:
    struct AttachedImage {
        const PeMappedImage* image = nullptr;
        std::size_t source_index = 0U;
        std::size_t tls_callbacks_attached = 0U;
        std::size_t tls_callbacks_detached = 0U;
        bool dllmain_attached = false;
        bool dllmain_detach_pending = false;
        bool loader_initialized = false;
    };

    struct ThreadImageProgress {
        std::size_t tls_callbacks_attached = 0U;
        std::size_t tls_callbacks_detached = 0U;
        bool dllmain_attached = false;
    };

    struct AttachedThread {
        Win32TebContext* teb = nullptr;
        Win32StaticTlsManager* tls_manager = nullptr;
        bool initial_thread = false;
        bool registered_with_tls_manager = false;
        std::vector<ThreadImageProgress> images;
    };

    bool DetachAttachedImage(AttachedImage* attached,
                             const DllMainCallOptions& options,
                             Pe32DllLifecycleResult* result,
                             bool rollback) noexcept;
    bool DetachThreadRecord(AttachedThread* thread,
                            const DllMainCallOptions& options,
                            Pe32DllThreadLifecycleResult* result,
                            bool rollback) noexcept;

    X86GuestMemory* memory_;
    X86ExecutionBackend* backend_;
    Win32ModuleContext* module_context_;
    std::vector<AttachedImage> attached_images_;
    std::vector<AttachedThread> attached_threads_;
};

const char* Pe32DllLifecycleStatusName(Pe32DllLifecycleStatus status) noexcept;
const char* Pe32DllThreadLifecycleStatusName(
    Pe32DllThreadLifecycleStatus status) noexcept;

const char* GuestMemoryErrorName(GuestMemoryError error) noexcept;
const char* DllEntrySetupErrorName(DllEntrySetupError error) noexcept;
const char* X86ExecutionStatusName(X86ExecutionStatus status) noexcept;

}  // namespace aml_asi
