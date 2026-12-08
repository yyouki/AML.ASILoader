#pragma once

#include "aml_asi/guest_api_dispatch.h"
#include "aml_asi/guest_runtime.h"
#include "aml_asi/pe_mapper.h"

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace aml_asi {

constexpr const char* kWin32Kernel32LibraryName = "kernel32.dll";
constexpr std::uint32_t kWin32CurrentProcessPseudoHandle = 0xffffffffU;
constexpr std::uint32_t kWin32CurrentThreadPseudoHandle = 0xfffffffeU;

// Supported Win32 memory constants for the restricted VirtualAlloc/VirtualFree subset.
constexpr std::uint32_t kWin32MemCommit = 0x00001000U;
constexpr std::uint32_t kWin32MemReserve = 0x00002000U;
constexpr std::uint32_t kWin32MemRelease = 0x00008000U;
constexpr std::uint32_t kWin32MemPrivate = 0x00020000U;
constexpr std::uint32_t kWin32PageNoAccess = 0x00000001U;
constexpr std::uint32_t kWin32PageReadOnly = 0x00000002U;
constexpr std::uint32_t kWin32PageReadWrite = 0x00000004U;
constexpr std::uint32_t kWin32PageExecuteRead = 0x00000020U;
constexpr std::uint32_t kWin32PageExecuteReadWrite = 0x00000040U;

constexpr std::uint32_t kWin32ErrorNotEnoughMemory = 8U;
constexpr std::uint32_t kWin32ErrorInvalidParameter = 87U;
constexpr std::uint32_t kWin32ErrorModuleNotFound = 126U;
constexpr std::uint32_t kWin32ErrorProcedureNotFound = 127U;
constexpr std::uint32_t kWin32ErrorInvalidAddress = 487U;
constexpr std::uint32_t kWin32ErrorNoMoreItems = 259U;
constexpr std::size_t kWin32MaximumVirtualAllocationSize = 64U * 1024U * 1024U;

// The 32-bit Windows x86 MEMORY_BASIC_INFORMATION layout (seven DWORD fields).
struct Win32MemoryBasicInformation final {
    std::uint32_t base_address = 0U;
    std::uint32_t allocation_base = 0U;
    std::uint32_t allocation_protect = 0U;
    std::uint32_t region_size = 0U;
    std::uint32_t state = 0U;
    std::uint32_t protect = 0U;
    std::uint32_t type = 0U;
};
static_assert(sizeof(Win32MemoryBasicInformation) == 28U,
              "Win32 x86 MEMORY_BASIC_INFORMATION must be 28 bytes");

// Bounded PE32 PEB layout used by the process-wide dynamic TLS compatibility layer.
// These fields are internal/version-sensitive Windows details, not a stable ABI.
constexpr std::uint32_t kWin32Peb32Size = 0x480U;
constexpr std::uint32_t kWin32Peb32BeingDebuggedOffset = 0x02U;
constexpr std::uint32_t kWin32Peb32ImageBaseAddressOffset = 0x08U;
constexpr std::uint32_t kWin32Peb32LdrDataPointerOffset = 0x0cU;
constexpr std::uint32_t kWin32Peb32TlsExpansionCounterOffset = 0x3cU;

// Bounded x86 PEB_LDR_DATA32 profile. The structure and list heads are hosted
// in an adjacent page owned by Win32PebContext, not embedded in the PEB.
constexpr std::uint32_t kWin32Peb32LoaderDataOffset = 0x2000U;
constexpr std::uint32_t kWin32PebLdrData32Size = 0x30U;
constexpr std::uint32_t kWin32PebLdrData32LengthOffset = 0x00U;
constexpr std::uint32_t kWin32PebLdrData32InitializedOffset = 0x04U;
constexpr std::uint32_t kWin32PebLdrData32SsHandleOffset = 0x08U;
constexpr std::uint32_t kWin32PebLdrData32InLoadOrderListOffset = 0x0cU;
constexpr std::uint32_t kWin32PebLdrData32InMemoryOrderListOffset = 0x14U;
constexpr std::uint32_t kWin32PebLdrData32InInitializationOrderListOffset = 0x1cU;
constexpr std::uint32_t kWin32PebLdrData32EntryInProgressOffset = 0x24U;
constexpr std::uint32_t kWin32PebLdrData32ShutdownInProgressOffset = 0x28U;
constexpr std::uint32_t kWin32PebLdrData32ShutdownThreadIdOffset = 0x2cU;

// Bounded x86 LDR_DATA_TABLE_ENTRY32 layout used for host-registered DLLs.
constexpr std::uint32_t kWin32LdrDataTableEntry32InLoadOrderLinksOffset = 0x00U;
constexpr std::uint32_t kWin32LdrDataTableEntry32InMemoryOrderLinksOffset = 0x08U;
constexpr std::uint32_t kWin32LdrDataTableEntry32InInitializationOrderLinksOffset = 0x10U;
constexpr std::uint32_t kWin32LdrDataTableEntry32DllBaseOffset = 0x18U;
constexpr std::uint32_t kWin32LdrDataTableEntry32EntryPointOffset = 0x1cU;
constexpr std::uint32_t kWin32LdrDataTableEntry32SizeOfImageOffset = 0x20U;
constexpr std::uint32_t kWin32LdrDataTableEntry32FullDllNameOffset = 0x24U;
constexpr std::uint32_t kWin32LdrDataTableEntry32BaseDllNameOffset = 0x2cU;
constexpr std::uint32_t kWin32LdrDataTableEntry32FlagsOffset = 0x34U;
constexpr std::uint32_t kWin32LdrDataTableEntry32LoadCountOffset = 0x38U;
constexpr std::uint32_t kWin32LdrDataTableEntry32TlsIndexOffset = 0x3aU;
constexpr std::uint32_t kWin32LdrDataTableEntry32HashLinksOffset = 0x3cU;
constexpr std::uint32_t kWin32LdrDataTableEntry32TimeDateStampOffset = 0x44U;
constexpr std::uint32_t kWin32LdrDataTableEntry32Size = 0x48U;
constexpr std::uint32_t kWin32LdrDataTableEntry32ImageIsDllFlag = 0x00000004U;
constexpr std::uint32_t kWin32Peb32LoaderEntryTableOffset = 0x3000U;
constexpr std::uint32_t kWin32Peb32LoaderEntrySlotSize = 0x300U;
constexpr std::uint32_t kWin32Peb32LoaderEntryCapacity = 256U;
constexpr std::size_t kWin32Peb32TebReferenceCapacity = 64U;
constexpr std::uint32_t kWin32LdrDataTableEntry32NameBufferOffset =
    kWin32LdrDataTableEntry32Size;
constexpr std::uint32_t kWin32LdrDataTableEntry32NameBufferCapacity = 0x210U;
constexpr std::uint32_t kWin32Peb32TlsBitmapOffset = 0x40U;
constexpr std::uint32_t kWin32Peb32TlsBitmapBitsOffset = 0x44U;
constexpr std::uint32_t kWin32Peb32TlsExpansionBitmapOffset = 0x150U;
constexpr std::uint32_t kWin32Peb32TlsExpansionBitmapBitsOffset = 0x154U;
constexpr std::size_t kWin32Peb32TlsBitmapCount = 64U;
constexpr std::size_t kWin32Peb32TlsExpansionBitmapCount = 1024U;
constexpr std::uint32_t kWin32Peb32BitmapDescriptorPageOffset = 0x1000U;
constexpr std::uint32_t kWin32Peb32MappingSize =
    kWin32Peb32LoaderEntryTableOffset +
    kWin32Peb32LoaderEntryCapacity * kWin32Peb32LoaderEntrySlotSize;
static_assert(kWin32Peb32TlsBitmapBitsOffset + 2U * sizeof(std::uint32_t) <=
              kWin32Peb32Size, "PEB32 inline TLS bitmap must fit in PEB");
static_assert(kWin32Peb32TlsExpansionBitmapBitsOffset +
                  (kWin32Peb32TlsExpansionBitmapCount / 32U) *
                      sizeof(std::uint32_t) <= kWin32Peb32Size,
              "PEB32 expansion bitmap must fit in PEB");
static_assert(kWin32Peb32BitmapDescriptorPageOffset +
                  2U * 8U <= kWin32Peb32MappingSize,
              "PEB32 bitmap descriptors must fit in the owned metadata page");
static_assert(kWin32Peb32LoaderDataOffset + kWin32PebLdrData32Size <=
                  kWin32Peb32LoaderEntryTableOffset,
              "PEB32 loader data must fit before the loader-entry table");
static_assert(kWin32LdrDataTableEntry32NameBufferOffset +
                  kWin32LdrDataTableEntry32NameBufferCapacity <=
                  kWin32Peb32LoaderEntrySlotSize,
              "PEB32 loader entry name buffer must fit in its slot");
static_assert((260U + 1U) * sizeof(std::uint16_t) <=
                  kWin32LdrDataTableEntry32NameBufferCapacity,
              "PEB32 loader entry name capacity must include the terminator");
static_assert((kWin32Peb32MappingSize % kGuestMemoryPageSize) == 0U,
              "PEB32 mapping must be page aligned");

// Process-scoped identity and monotonic time source for the guest environment.
// The tick counter begins when this context is constructed, not at Android boot.
class Win32ProcessContext final {
public:
    explicit Win32ProcessContext(std::uint32_t process_id = 0x1000U,
                                 bool debugger_present = false) noexcept;

    std::uint32_t GetProcessId() const noexcept;
    std::uint32_t GetTickCount() const noexcept;
    bool IsDebuggerPresent() const noexcept;
    void SetDebuggerPresent(bool present) noexcept;

private:
    std::uint32_t process_id_;
    bool debugger_present_;
    std::chrono::steady_clock::time_point start_time_;
};

// Each emulated guest thread owns its own Win32 last-error value and thread ID.
class Win32TebContext;
class Win32DynamicTlsManager;
class Win32ModuleContext;
class Pe32DllLoadSession;

// Owns a bounded PE32 PEB mapping, RTL_BITMAP descriptors, and fixed loader
// entry slots. Bitmap backing words live in the PEB; descriptors and loader
// records live in the additional mapping owned by this context.
enum class Win32PebStatus : std::uint8_t {
    Success = 0, InvalidArgument, AlreadyInitialized, NotInitialized,
    MappingFailed, InitializationWriteFailed, UnmapFailed,
    ModulesStillRegistered, TebsStillRegistered, TebCapacityExceeded,
    TlsManagerStillBound, DynamicTlsManagerAlreadyBound,
    ModuleContextStillBound, ModuleContextAlreadyBound,
    LoadSessionStillBound, LoadSessionAlreadyBound,
};

enum class Win32PebTlsStatus : std::uint8_t {
    Success = 0, NoAvailableIndices, IndexNotAllocated, InvalidArgument,
    AccessFailed,
};

enum class Win32PebLoaderStatus : std::uint8_t {
    Success = 0, InvalidArgument, NotInitialized, CapacityExceeded,
    AddressConflict, AccessFailed,
};

class Win32PebContext final {
public:
    Win32PebContext(X86GuestMemory* memory, std::uint32_t peb_address,
                    std::uint32_t image_base = 0U,
                    bool debugger_present = false) noexcept;
    ~Win32PebContext();
    Win32PebContext(const Win32PebContext&) = delete;
    Win32PebContext& operator=(const Win32PebContext&) = delete;

    Win32PebStatus Initialize() noexcept;
    // Refuses teardown while loader modules, TEBs, managers, module contexts,
    // or load sessions remain bound.
    Win32PebStatus Destroy() noexcept;
    bool IsInitialized() const noexcept;
    bool IsBackedBy(const X86GuestMemory* memory) const noexcept;
    bool OwnsTeb(const Win32TebContext* teb) const noexcept;
    // Number of live TEB contexts currently holding this PEB reference.
    std::size_t GetRegisteredTebCount() const noexcept;
    std::uint32_t GetPebAddress() const noexcept;
    std::uint32_t GetLoaderDataAddress() const noexcept;
    // Adds a basename-only LDR entry to load-order and memory-order lists.
    // The initialization-order list is reserved for successfully attached DLLs.
    Win32PebLoaderStatus RegisterLoaderModule(
        const char* module_name,
        std::uint32_t image_base,
        std::uint32_t image_size,
        std::uint32_t entry_point,
        std::uint32_t time_date_stamp) noexcept;
    Win32PebLoaderStatus UnregisterLoaderModule(
        std::uint32_t image_base) noexcept;
    // Verifies guest LDR entries against their host-owned metadata records.
    Win32PebLoaderStatus ValidateLoaderEntries() const noexcept;
    // Verifies all three circular loader lists and their metadata registry.
    Win32PebLoaderStatus ValidateLoaderLists() const noexcept;
    // Adds/removes the module's initialization-order link after process notifications.
    // Repeated requests for the current state are idempotent.
    Win32PebLoaderStatus SetLoaderModuleInitialized(
        std::uint32_t image_base, bool initialized) noexcept;
    // On failure, out_index is reset to TLS_OUT_OF_INDEXES (0xffffffff).
    Win32PebTlsStatus AllocateTlsIndex(std::uint32_t* out_index) noexcept;
    Win32PebTlsStatus FreeTlsIndex(std::uint32_t index) noexcept;
    // On failure, out_allocated is reset to false.
    Win32PebTlsStatus IsTlsIndexAllocated(std::uint32_t index,
                                         bool* out_allocated) const noexcept;

private:
    friend class Win32TebContext;
    friend class Win32DynamicTlsManager;
    friend class Win32ModuleContext;
    friend class Pe32DllLoadSession;

    Win32PebStatus RegisterDynamicTlsManager(Win32DynamicTlsManager* manager) noexcept;
    void UnregisterDynamicTlsManager(Win32DynamicTlsManager* manager) noexcept;
    Win32PebStatus RegisterModuleContext(Win32ModuleContext* context) noexcept;
    void UnregisterModuleContext(Win32ModuleContext* context) noexcept;
    Win32PebStatus RegisterLoadSession(Pe32DllLoadSession* session) noexcept;
    void UnregisterLoadSession(Pe32DllLoadSession* session) noexcept;
    Win32PebStatus RegisterTebReference(Win32TebContext* teb) noexcept;
    Win32PebStatus UnregisterTebReference(Win32TebContext* teb) noexcept;

    struct LoaderModuleRecord {
        bool used = false;
        std::uint32_t image_base = 0U;
        std::uint32_t image_size = 0U;
        std::uint32_t entry_address = 0U;
        std::uint32_t entry_point = 0U;
        std::uint32_t time_date_stamp = 0U;
        std::uint16_t name_length = 0U;
        std::array<char,
            kWin32LdrDataTableEntry32NameBufferCapacity /
                sizeof(std::uint16_t)> module_name{};
        bool initialized = false;
    };

    bool ReadTlsBit(std::uint32_t index, bool* out_allocated) const noexcept;
    bool WriteTlsBit(std::uint32_t index, bool allocated) noexcept;

    X86GuestMemory* memory_;
    std::uint32_t peb_address_;
    std::uint32_t image_base_;
    bool debugger_present_;
    bool mapped_ = false;
    bool initialized_ = false;
    std::array<LoaderModuleRecord, kWin32Peb32LoaderEntryCapacity> loader_modules_{};
    std::array<Win32TebContext*, kWin32Peb32TebReferenceCapacity> teb_references_{};
    Win32DynamicTlsManager* dynamic_tls_manager_ = nullptr;
    Win32ModuleContext* module_context_ = nullptr;
    Pe32DllLoadSession* load_session_ = nullptr;
};

class Win32ThreadContext final {
public:
    explicit Win32ThreadContext(std::uint32_t initial_last_error = 0U,
                                std::uint32_t thread_id = 1U) noexcept;

    std::uint32_t GetLastError() const noexcept;
    bool SetLastError(std::uint32_t error) noexcept;
    std::uint32_t GetThreadId() const noexcept;

private:
    friend class Win32TebContext;

    bool BindGuestTeb(X86GuestMemory* memory,
                      std::uint32_t teb_address) noexcept;
    bool UnbindGuestTeb(X86GuestMemory* memory,
                        std::uint32_t teb_address) noexcept;

    mutable std::uint32_t last_error_;
    std::uint32_t thread_id_;
    X86GuestMemory* teb_memory_ = nullptr;
    std::uint32_t teb_address_ = 0U;
};

// Bounded 32-bit x86 TEB prefix used by this guest runtime.
// Windows documents the TEB as an internal, version-varying structure; this
// compatibility layer relies only on the stable x86 thread prefix and the
// documented FS:[0x2C] static-TLS-vector pointer.
constexpr std::uint32_t kWin32Teb32Size = 0x1000U;
constexpr std::uint32_t kWin32Teb32SelfOffset = 0x18U;
constexpr std::uint32_t kWin32Teb32ClientProcessIdOffset = 0x20U;
constexpr std::uint32_t kWin32Teb32ClientThreadIdOffset = 0x24U;
constexpr std::uint32_t kWin32Teb32TlsVectorOffset = 0x2cU;
constexpr std::uint32_t kWin32Teb32PebOffset = 0x30U;
constexpr std::uint32_t kWin32Teb32LastErrorOffset = 0x34U;
constexpr std::size_t kWin32Teb32StaticTlsCapacity = 64U;
constexpr std::uint32_t kWin32Teb32StaticTlsVectorSize =
    static_cast<std::uint32_t>(kWin32Teb32StaticTlsCapacity * sizeof(std::uint32_t));
// Verified 32-bit TEB layout: 64 inline Win32 TLS slots and a pointer to a
// lazily allocated 1,024-entry expansion array.
constexpr std::uint32_t kWin32Teb32TlsSlotsOffset = 0xE10U;
constexpr std::size_t kWin32Teb32TlsSlotsCount = 64U;
constexpr std::uint32_t kWin32Teb32TlsExpansionSlotsOffset = 0xF94U;
constexpr std::size_t kWin32Teb32TlsExpansionSlotCount = 1024U;
constexpr std::uint32_t kWin32Teb32TlsExpansionSlotsSize =
    static_cast<std::uint32_t>(kWin32Teb32TlsExpansionSlotCount * sizeof(std::uint32_t));
constexpr std::size_t kWin32Teb32DynamicTlsCapacity =
    kWin32Teb32TlsSlotsCount + kWin32Teb32TlsExpansionSlotCount;
static_assert(kWin32Teb32TlsSlotsOffset +
                  kWin32Teb32TlsSlotsCount * sizeof(std::uint32_t) <=
              kWin32Teb32TlsExpansionSlotsOffset,
              "x86 TEB TLS slots must not overlap TlsExpansionSlots pointer");
static_assert(kWin32Teb32TlsExpansionSlotsOffset + sizeof(std::uint32_t) <=
              kWin32Teb32Size,
              "x86 TEB TlsExpansionSlots pointer must fit within the TEB");
constexpr std::uint16_t kWin32Teb32DefaultFsSelector = 0x3bU;

enum class Win32TebStatus : std::uint8_t {
    Success = 0,
    InvalidArgument,
    AlreadyInitialized,
    NotInitialized,
    TebMappingFailed,
    TlsVectorMappingFailed,
    InitializationWriteFailed,
    ThreadBindingFailed,
    UnmapFailed,
    CleanupFailed,
};

// Owns one guest TEB page, a bounded 64-entry static TLS vector, and
// lazy Win32 dynamic-TLS expansion storage. Per-module static-TLS indices and
// blocks are managed separately by Win32StaticTlsManager; this class does not
// run TLS callbacks.
class Win32TebContext final {
public:
    Win32TebContext(X86GuestMemory* memory,
                    Win32ThreadContext* thread_context,
                    std::uint32_t process_id,
                    std::uint32_t teb_address,
                    std::uint32_t tls_vector_address,
                    std::uint32_t stack_base,
                    std::uint32_t stack_limit,
                    std::uint32_t peb_address = 0U,
                    std::uint16_t fs_selector = kWin32Teb32DefaultFsSelector) noexcept;
    ~Win32TebContext();

    Win32TebContext(const Win32TebContext&) = delete;
    Win32TebContext& operator=(const Win32TebContext&) = delete;

    Win32TebStatus Initialize() noexcept;
    // Releases owned mappings, including fragments split by guest protection changes.
    Win32TebStatus Destroy() noexcept;
    bool IsInitialized() const noexcept;
    // Confirms this initialized TEB belongs to the supplied shared guest address space.
    bool IsBackedBy(const X86GuestMemory* memory) const noexcept;
    // Binds this initialized TEB to the PEB it already references in guest memory.
    bool BindProcessPebContext(Win32PebContext* peb) noexcept;

    std::uint32_t GetTebAddress() const noexcept;
    std::uint32_t GetPebAddress() const noexcept;
    // Checks the live guest TEB.ProcessEnvironmentBlock pointer, not only cached metadata.
    bool ReferencesPeb(std::uint32_t peb_address) const noexcept;
    // Returns the host-owned context bound to this initialized guest thread.
    Win32ThreadContext* GetThreadContext() const noexcept;
    std::uint32_t GetStaticTlsVectorAddress() const noexcept;
    // On failure with a non-null output, resets out_state to a zeroed segment.
    bool GetFsSegmentState(X86SegmentRegisterState* out_state) const noexcept;
    bool ApplyToDllMainOptions(DllMainCallOptions* options) const noexcept;

    bool SetStaticTlsBlock(std::size_t index,
                           std::uint32_t guest_address) noexcept;
    // On failure, out_guest_address is reset to zero.
    bool GetStaticTlsBlock(std::size_t index,
                           std::uint32_t* out_guest_address) const noexcept;

    // Mirrors the Win32 TlsSlots/TlsExpansionSlots array for this guest thread.
    // On failure, out_value is reset to zero.
    bool GetDynamicTlsValue(std::size_t index,
                            std::uint32_t* out_value) const noexcept;
    bool SetDynamicTlsValue(std::size_t index,
                            std::uint32_t value) noexcept;
    // Prevalidates the inline and expansion ranges before clearing either array.
    bool ClearDynamicTlsValues() noexcept;
    // Ensures the slot is addressable and zero before TlsAlloc succeeds.
    bool PrepareDynamicTlsSlot(std::size_t index) noexcept;

private:
    friend class Win32PebContext;
    void OnProcessPebDestroyed(Win32PebContext* peb) noexcept;

    X86GuestMemory* memory_;
    Win32ThreadContext* thread_context_;
    std::uint32_t process_id_;
    std::uint32_t teb_address_;
    std::uint32_t tls_vector_address_;
    std::uint32_t stack_base_;
    std::uint32_t stack_limit_;
    std::uint32_t peb_address_;
    Win32PebContext* peb_context_ = nullptr;
    bool peb_binding_lost_ = false;
    std::uint16_t fs_selector_;
    std::uint32_t tls_expansion_slots_address_ = 0U;
    bool teb_mapped_ = false;
    bool tls_vector_mapped_ = false;
    bool tls_expansion_slots_mapped_ = false;
    bool initialized_ = false;

    bool EnsureTlsExpansionSlots(std::uint32_t* out_address) noexcept;
};

// Process-wide static TLS allocator for one shared guest address space.
// All registered TEBs must belong to the same X86GuestMemory instance.
// Calls are host-serialized; unregister modules/threads before unmapping their
// images or destroying their TEBs. This context does not execute TLS callbacks.
constexpr std::size_t kWin32MaximumStaticTlsThreads = 64U;
constexpr std::size_t kWin32MaximumStaticTlsBlockSize =
    64U * 1024U * 1024U;

enum class Win32StaticTlsStatus : std::uint8_t {
    Success = 0,
    InvalidArgument,
    InvalidImage,
    DuplicateModule,
    DuplicateThread,
    ModuleNotFound,
    ThreadNotFound,
    CapacityExceeded,
    TlsSlotUnavailable,
    InvalidTlsIndexAddress,
    GuestMemoryAccessFailed,
    GuestMemoryWriteFailed,
    AllocationFailed,
    AddressSpaceExhausted,
    OutOfMemory,
    RollbackFailed,
};

class Win32StaticTlsManager final {
public:
    explicit Win32StaticTlsManager(
        X86GuestMemory* memory,
        std::uint32_t arena_base = 0x68000000U,
        std::uint32_t arena_end = 0x70000000U) noexcept;

    // Registers an initialized TEB. Existing static-TLS modules are allocated
    // and copied into the new thread before it becomes visible to the manager.
    Win32StaticTlsStatus RegisterThread(Win32TebContext* teb) noexcept;
    Win32StaticTlsStatus UnregisterThread(Win32TebContext* teb) noexcept;

    // Assigns a free TLS index, writes AddressOfIndex, and creates one private
    // initialized block for every registered thread. The image must be mapped.
    // On failure, out_tls_index is reset to TLS_OUT_OF_INDEXES (0xffffffff).
    Win32StaticTlsStatus RegisterModule(
        const PeMappedImage& image,
        std::uint32_t* out_tls_index) noexcept;

    // Clears each thread's vector slot, restores the previous AddressOfIndex
    // value, and releases all owned blocks. The image must still be mapped.
    Win32StaticTlsStatus UnregisterModule(
        std::uint32_t guest_image_base) noexcept;

    // On failure, out_tls_index is reset to TLS_OUT_OF_INDEXES (0xffffffff).
    bool GetModuleIndex(std::uint32_t guest_image_base,
                        std::uint32_t* out_tls_index) const noexcept;
    std::size_t GetModuleCount() const noexcept;
    std::size_t GetThreadCount() const noexcept;

private:
    struct ModuleRecord {
        bool active = false;
        std::uint32_t guest_image_base = 0U;
        std::uint32_t index_address = 0U;
        std::uint32_t previous_index_value = 0U;
        std::uint32_t template_address = 0U;
        std::uint32_t template_size = 0U;
        std::uint32_t block_size = 0U;
        std::uint32_t alignment = 4U;
    };

    struct ThreadRecord {
        Win32TebContext* teb = nullptr;
        std::array<std::uint32_t, kWin32Teb32StaticTlsCapacity> blocks{};
    };

    bool FindFreeAddress(std::uint32_t size,
                         std::uint32_t alignment,
                         std::uint32_t* out_address) const noexcept;
    Win32StaticTlsStatus AllocateBlock(const ModuleRecord& module,
                                       std::uint32_t* out_address) noexcept;
    bool IsFullyMappedOwnedRange(std::uint32_t address,
                            std::uint32_t size) const noexcept;

    X86GuestMemory* memory_;
    std::uint32_t arena_base_;
    std::uint32_t arena_end_;
    std::array<ModuleRecord, kWin32Teb32StaticTlsCapacity> modules_{};
    std::vector<ThreadRecord> threads_;
};

// Process-scoped Win32 dynamic TLS index allocator.
// A TEB may be supplied per thread to mirror values into the PE32 x86
// TlsSlots/TlsExpansionSlots fields; the null-TEB path remains host-backed.
// Register every guest thread before using this manager and unregister it only
// after that thread has completed all guest TLS API calls. Calls are host-serialized.
constexpr std::size_t kWin32DynamicTlsSlotCount =
    kWin32Teb32DynamicTlsCapacity;
constexpr std::size_t kWin32MaximumDynamicTlsThreads = 64U;
static_assert(kWin32Peb32TebReferenceCapacity == kWin32MaximumDynamicTlsThreads,
              "PEB TEB-reference capacity must cover every dynamic TLS thread");

enum class Win32DynamicTlsStatus : std::uint8_t {
    Success = 0, InvalidArgument, DuplicateThread, ThreadNotFound,
    CapacityExceeded, NoAvailableIndices, IndexNotAllocated, OutOfMemory,
    LastErrorUpdateFailed, TebAccessFailed, RollbackFailed, PebAccessFailed,
    ThreadsStillRegistered, IndicesStillAllocated,
};

constexpr std::size_t kWin32DynamicTlsAvailableSlotCount =
    kWin32DynamicTlsSlotCount - 1U;  // PEB32 primary bitmap reserves index zero.

class Win32DynamicTlsManager final {
public:
    Win32DynamicTlsManager() noexcept;
    ~Win32DynamicTlsManager() noexcept;
    Win32DynamicTlsManager(const Win32DynamicTlsManager&) = delete;
    Win32DynamicTlsManager& operator=(const Win32DynamicTlsManager&) = delete;
    Win32DynamicTlsManager(Win32DynamicTlsManager&&) = delete;
    Win32DynamicTlsManager& operator=(Win32DynamicTlsManager&&) = delete;

    // Bind before registering threads or allocating slots. Calls remain host-serialized.
    Win32DynamicTlsStatus BindProcessPeb(Win32PebContext* peb) noexcept;
    // Unbind only after all registered threads and allocated indices are released.
    Win32DynamicTlsStatus UnbindProcessPeb() noexcept;
    Win32DynamicTlsStatus RegisterThread(
        Win32ThreadContext* thread,
        Win32TebContext* teb = nullptr) noexcept;
    Win32DynamicTlsStatus UnregisterThread(Win32ThreadContext* thread) noexcept;
    // On failure, out_index is reset to TLS_OUT_OF_INDEXES (0xffffffff).
    Win32DynamicTlsStatus Allocate(Win32ThreadContext* thread,
                                   std::uint32_t* out_index) noexcept;
    Win32DynamicTlsStatus Free(Win32ThreadContext* thread,
                               std::uint32_t index) noexcept;
    // On failure, out_value is reset to zero.
    Win32DynamicTlsStatus GetValue(Win32ThreadContext* thread,
                                   std::uint32_t index,
                                   std::uint32_t* out_value) noexcept;
    Win32DynamicTlsStatus SetValue(Win32ThreadContext* thread,
                                   std::uint32_t index,
                                   std::uint32_t value) noexcept;
    std::size_t GetAllocatedIndexCount() const noexcept;
    std::size_t GetThreadCount() const noexcept;
    bool IsThreadRegistered(const Win32ThreadContext* thread) const noexcept;
private:
    friend class Win32PebContext;
    void OnProcessPebDestroyed(Win32PebContext* peb) noexcept;

    struct ThreadRecord {
        Win32ThreadContext* context = nullptr;
        Win32TebContext* teb = nullptr;
        // Retains the legacy host-backed path when no TEB is supplied.
        std::array<std::uint32_t, kWin32DynamicTlsSlotCount> values{};
    };
    ThreadRecord* FindThread(Win32ThreadContext* thread) noexcept;
    const ThreadRecord* FindThread(const Win32ThreadContext* thread) const noexcept;
    bool IsAllocated(std::uint32_t index) const noexcept;
    bool MatchesProcessPebState() const noexcept;
    Win32DynamicTlsStatus SetFailureLastError(
        Win32ThreadContext* thread, std::uint32_t error) noexcept;
    std::array<bool, kWin32DynamicTlsSlotCount> allocated_{};
    Win32PebContext* peb_ = nullptr;
    bool peb_binding_lost_ = false;
    std::vector<ThreadRecord> threads_;
};

const char* Win32DynamicTlsStatusName(Win32DynamicTlsStatus status) noexcept;

const char* Win32StaticTlsStatusName(Win32StaticTlsStatus status) noexcept;

// Result codes for registering a host-mapped PE32 guest module.
enum class Win32ModuleRegistrationStatus : std::uint8_t {
    Success = 0,
    InvalidArgument,
    InvalidImage,
    DuplicateName,
    AddressConflict,
    CapacityExceeded,
    OutOfMemory,
    LoaderRegistryFailed,
    // Appended to preserve existing result values.
    ProcessPebBindingLost,
};

constexpr std::size_t kWin32MaximumMappedModules = 256U;
constexpr std::size_t kWin32MaximumMappedModuleImageSize = 256U * 1024U * 1024U;
constexpr std::size_t kWin32MaximumExportsPerMappedModule = 16384U;
constexpr std::size_t kWin32MaximumMappedModuleExports = 65536U;
constexpr std::size_t kWin32MaximumModuleNameLength = 260U;
constexpr std::size_t kWin32MaximumExportNameLength = 4096U;
static_assert(kWin32MaximumMappedModules == kWin32Peb32LoaderEntryCapacity,
              "module registry and PEB loader table capacities must match");

constexpr std::size_t kWin32MaximumDependencyCandidates =
    kWin32MaximumMappedModules;

enum class Win32DependencyPlanStatus : std::uint8_t {
    Success = 0,
    InvalidArgument,
    DuplicateModule,
    MissingModule,
    CyclicDependency,
    CapacityExceeded,
    OutOfMemory,
    // Appended to preserve the numeric values of existing statuses.
    ProcessPebBindingLost,
};

enum class Win32DependencyLoadStatus : std::uint8_t {
    Success = 0,
    InvalidArgument,
    PlanFailed,
    ImageMappingFailed,
    ModuleRegistrationFailed,
    RollbackFailed,
    // Appended to preserve existing result values.
    ProcessPebBindingLost,
};

// Describes a dependency map/register transaction. On failure,
// loaded_module_count is the number successfully registered before the failure.
// rollback_memory_error and rollback_registry_error report incomplete cleanup.
struct Win32DependencyLoadResult {
    Win32DependencyLoadStatus status = Win32DependencyLoadStatus::InvalidArgument;
    Win32DependencyPlanStatus plan_status = Win32DependencyPlanStatus::Success;
    GuestMemoryError memory_error = GuestMemoryError::None;
    Win32ModuleRegistrationStatus registration_status =
        Win32ModuleRegistrationStatus::Success;
    GuestMemoryError rollback_memory_error = GuestMemoryError::None;
    bool rollback_registry_error = false;
    std::size_t failed_candidate_index = static_cast<std::size_t>(-1);
    std::size_t loaded_module_count = 0U;
};

constexpr std::size_t kWin32MaximumMappedImportImages =
    kWin32MaximumDependencyCandidates + 1U;
constexpr std::size_t kWin32MaximumMappedImportBindings = 65536U;

enum class Win32MappedImportBindingStatus : std::uint8_t {
    Success = 0,
    InvalidArgument,
    InvalidImage,
    CapacityExceeded,
    ImportResolutionFailed,
    GuestMemoryAccessFailed,
    GuestMemoryWriteFailed,
    RollbackFailed,
    OutOfMemory,
    // Appended to preserve existing result values.
    ProcessPebBindingLost,
};

// Reports an all-images IAT transaction. On failure, no host image mirror is
// changed; rollback_memory_error identifies a guest-memory rollback failure.
struct Win32MappedImportBindingResult {
    Win32MappedImportBindingStatus status =
        Win32MappedImportBindingStatus::InvalidArgument;
    PeMapError pe_error = PeMapError::None;
    GuestMemoryError memory_error = GuestMemoryError::None;
    GuestMemoryError rollback_memory_error = GuestMemoryError::None;
    std::size_t failed_image_index = static_cast<std::size_t>(-1);
    std::size_t failed_import_index = static_cast<std::size_t>(-1);
    std::size_t bound_import_count = 0U;
};

// A parsed dependency candidate. The planner returns candidate indices in
// dependency-first order; it does not map, register, bind, or execute images.
struct Win32DependencyImage {
    std::string module_name;
    const PeMappedImage* image = nullptr;
};


// Provides module handles and export addresses for the guest API layer.
// The kernel32 handle remains the compatibility thunk-table base. PE module
// handles are their guest image bases and must be registered by the host only
// after MapPe32ImageIntoGuestMemory succeeds.
class Win32ModuleContext final {
public:
    Win32ModuleContext(GuestApiThunkTable* thunk_table,
                       Win32ThreadContext* thread_context) noexcept;
    ~Win32ModuleContext();
    Win32ModuleContext(const Win32ModuleContext&) = delete;
    Win32ModuleContext& operator=(const Win32ModuleContext&) = delete;
    Win32ModuleContext(Win32ModuleContext&&) = delete;
    Win32ModuleContext& operator=(Win32ModuleContext&&) = delete;

    bool IsBoundTo(const GuestApiThunkTable* thunk_table,
                   const Win32ThreadContext* thread_context) const noexcept;
    // Binds the module registry to the process-owned PEB loader lists.
    // Explicit PEB teardown remains blocked until modules are unregistered
    // and this context releases its lease with UnbindProcessPeb().
    bool BindProcessPeb(Win32PebContext* process_peb) noexcept;
    // Releases the PEB lease only after all mapped modules are unregistered.
    bool UnbindProcessPeb() noexcept;
    // Mirrors successful DLL_PROCESS_ATTACH/DETACH transitions into the PEB.
    bool SetMappedModuleInitialized(
        std::uint32_t module_handle, bool initialized) noexcept;

    // Registers a PE image that the host has already mapped into guest memory.
    // Header bytes and every export RVA are checked against this guest memory.
    // The context copies export metadata; the caller must unregister before
    // unmapping the image. This method never maps or executes guest memory.
    Win32ModuleRegistrationStatus RegisterMappedModule(
        const char* module_name,
        const PeMappedImage& image,
        const X86GuestMemory* guest_memory) noexcept;

    // Removes registry metadata only; it does not unmap guest memory.
    bool UnregisterMappedModule(std::uint32_t module_handle) noexcept;
    std::size_t GetMappedModuleCount() const noexcept;

    // Preflights root imports against already-registered modules and a bounded
    // set of parsed DLL candidates. Returns candidate indices dependency-first.
    // Missing modules and dependency cycles are rejected; no image is loaded.
    Win32DependencyPlanStatus BuildDependencyLoadOrder(
        const PeMappedImage& root_image,
        const Win32DependencyImage* candidates,
        std::size_t candidate_count,
        std::vector<std::size_t>* out_load_order) const noexcept;

    // Maps and registers all required candidate DLLs in dependency-first order.
    // On failure, it unregisters and unmaps completed candidates in reverse order.
    // It does not bind imports or invoke DllMain; callers do those steps separately.
    Win32DependencyLoadResult MapAndRegisterDependencies(
        const PeMappedImage& root_image,
        const Win32DependencyImage* candidates,
        std::size_t candidate_count,
        X86GuestMemory* guest_memory) noexcept;

    // Resolves imports for the root image followed by all supplied dependencies.
    // Every image must already be mapped; dependency images must be registered.
    // Every IAT slot must be guest-readable and writable. All imports are resolved
    // and snapshotted before any write; host image buffers update only after success.
    Win32MappedImportBindingResult BindMappedImageSetImports(
        PeMappedImage* const* images,
        std::size_t image_count,
        X86GuestMemory* guest_memory) noexcept;


    // Resolves kernel32.dll to its thunk table, or a registered PE DLL to its
    // guest image base. A null name (main executable lookup) is unsupported.
    // Both lookup APIs fail closed after a bound PEB has been invalidated.
    std::uint32_t GetModuleHandleA(const char* module_name) noexcept;

    // Returns guest thunk addresses for kernel32, or base+RVA for registered
    // PE exports. Forwarders are resolved only through already-registered
    // modules (including kernel32 thunks), with cycle and depth protection.
    bool ResolveProcedureAddress(std::uint32_t module_handle,
                                 bool by_ordinal,
                                 std::uint16_t ordinal,
                                 const char* function_name,
                                 std::uint32_t* out_guest_address) noexcept;

    // Binds imports in the host-side PeMappedImage::bytes buffer only; it does
    // not write guest memory. Use BindMappedImageSetImports for mapped IATs.
    PeMapError BindImports(PeMappedImage* image,
                           const X86GuestMemory* guest_memory) noexcept;

    void SetLastError(std::uint32_t error) noexcept;
    // Remains true after the bound process PEB has been destroyed.
    bool IsProcessPebBindingLost() const noexcept;

private:
    friend class Win32PebContext;
    void OnProcessPebDestroyed(Win32PebContext* peb) noexcept;

    struct RegisteredModule {
        std::string name;
        std::uint32_t guest_base = 0U;
        std::uint32_t image_size = 0U;
        std::vector<PeExportSymbol> exports;
        std::size_t export_name_count = 0U;
    };

    GuestApiThunkTable* thunk_table_;
    Win32ThreadContext* thread_context_;
    Win32PebContext* process_peb_ = nullptr;
    bool process_peb_binding_lost_ = false;
    std::vector<RegisteredModule> modules_;
};

const char* Win32ModuleRegistrationStatusName(
    Win32ModuleRegistrationStatus status) noexcept;

const char* Win32DependencyPlanStatusName(
    Win32DependencyPlanStatus status) noexcept;
const char* Win32DependencyLoadStatusName(
    Win32DependencyLoadStatus status) noexcept;
const char* Win32MappedImportBindingStatusName(
    Win32MappedImportBindingStatus status) noexcept;

// A bounded virtual address arena backed only by X86GuestMemory. It never
// allocates or changes protection on native Android process memory.
class Win32VirtualMemoryContext final {
public:
    Win32VirtualMemoryContext(X86GuestMemory* memory,
                              Win32ThreadContext* thread_context,
                              std::uint32_t arena_base = 0x50000000U,
                              std::uint32_t arena_end = 0x60000000U) noexcept;

    // Supports nullptr address hints, MEM_RESERVE | MEM_COMMIT, and the
    // explicitly documented PAGE_* values. Returns zero on failure.
    std::uint32_t Allocate(std::uint32_t requested_address,
                           std::uint32_t size,
                           std::uint32_t allocation_type,
                           std::uint32_t protection) noexcept;

    // Supports MEM_RELEASE only, and only for an allocation's exact base with
    // dwSize == 0. Returns false and sets the guest last-error value on failure.
    bool Release(std::uint32_t address,
                 std::uint32_t size,
                 std::uint32_t free_type) noexcept;

    // Changes page-rounded protection only inside one allocation from this arena.
    // Returns the prior protection of the first affected page.
    // On failure with a non-null output, resets out_old_protection to zero.
    bool Protect(std::uint32_t address,
                 std::uint32_t size,
                 std::uint32_t protection,
                 std::uint32_t* out_old_protection) noexcept;

    // Queries committed regions owned by this guest allocation arena.
    // Adjacent regions with equal permissions are reported as one region.
    // On failure with a non-null output, resets out_information to a zeroed structure.
    bool Query(std::uint32_t address,
               Win32MemoryBasicInformation* out_information) noexcept;

    // Allows an API handler to report pointer-validation failures consistently.
    void SetLastError(std::uint32_t error) noexcept;

    std::size_t GetAllocationCount() const noexcept;

private:
    struct Allocation {
        std::uint32_t base = 0U;
        std::size_t size = 0U;
        std::uint32_t allocation_protect = 0U;
    };

    X86GuestMemory* memory_;
    Win32ThreadContext* thread_context_;
    std::uint32_t arena_base_;
    std::uint32_t arena_end_;
    std::uint32_t next_candidate_;
    std::vector<Allocation> allocations_;
};

// Binds the shared process TLS manager to the calling guest thread for
// one kernel32 API registration. Keep this context alive with its dispatcher.
struct Win32DynamicTlsApiContext final {
    Win32DynamicTlsManager* manager = nullptr;
    Win32ThreadContext* thread_context = nullptr;
};

enum class Win32ApiRegistrationStatus : std::uint8_t {
    Success = 0,
    InvalidArgument,
    TablesNotEmpty,
    ThunkRegistrationFailed,
    DispatcherRegistrationFailed,
};

struct Win32ApiRegistrationResult {
    Win32ApiRegistrationStatus status = Win32ApiRegistrationStatus::InvalidArgument;
    GuestApiThunkError thunk_error = GuestApiThunkError::None;
    GuestApiDispatcherError dispatcher_error = GuestApiDispatcherError::None;
    std::size_t registered_api_count = 0U;
};

// Registers a small kernel32.dll subset:
//
// - GetLastError()       stdcall, 0 argument bytes
// - SetLastError(DWORD)  stdcall, 4 argument bytes
// - lstrlenA(LPCSTR)     stdcall, 4 argument bytes
// - lstrlenW(LPCWSTR)    stdcall, 4 argument bytes
// - GetCurrentProcessId() / GetCurrentThreadId()
// - GetCurrentProcess() / GetCurrentThread() pseudo-handles
// - GetTickCount()       monotonic milliseconds since guest context creation
// - IsDebuggerPresent() host-configured guest debugger flag
// - GetModuleHandleA() / GetProcAddress() for the registered kernel32 thunk table
// - VirtualAlloc() / VirtualFree() / VirtualProtect() / VirtualQuery()
//   on a bounded guest-only memory arena
// - TlsAlloc() / TlsFree() / TlsGetValue() / TlsSetValue() when an optional
//   per-thread dynamic-TLS API context is supplied
//
// Call with fresh, empty thunk and dispatcher objects before building the
// thunk table. All context objects must outlive their registered handlers.
// On an unexpected registration failure, discard both tables and create new
// ones rather than attempting to continue with a partially registered set.
Win32ApiRegistrationResult RegisterWin32Kernel32BaseApis(
    GuestApiThunkTable* thunk_table,
    GuestApiDispatcher* dispatcher,
    Win32ThreadContext* thread_context,
    Win32ProcessContext* process_context,
    Win32VirtualMemoryContext* virtual_memory_context,
    Win32ModuleContext* module_context,
    Win32DynamicTlsApiContext* dynamic_tls_api_context = nullptr);

const char* Win32ApiRegistrationStatusName(
    Win32ApiRegistrationStatus status) noexcept;

}  // namespace aml_asi
