#pragma once

#include "aml_asi/win32_api.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace aml_asi {

// Mutable parsed dependency images are required because successful import
// binding synchronizes the guest IAT back into each host-side image buffer.
struct Pe32DllDependencyCandidate {
    std::string module_name;
    PeMappedImage* image = nullptr;
};

enum class Pe32DllLoadSessionStatus : std::uint8_t {
    Success = 0,
    InvalidArgument,
    ProcessPebBindingLost,
    AlreadyActive,
    RootMappingFailed,
    RootRegistrationFailed,
    DependencyPlanningFailed,
    DependencyMappingFailed,
    DependencyRegistrationFailed,
    ImportBindingFailed,
    InitialThreadRequired,
    StaticTlsManagerRequired,
    StaticTlsRegistrationFailed,
    StaticTlsUnregistrationFailed,
    DynamicTlsUnregistrationFailed,
    AttachFailed,
    AttachRollbackPending,
    DetachFailed,
    CleanupFailed,
    OutOfMemory,
};

struct Pe32DllLoadSessionResult {
    Pe32DllLoadSessionStatus status =
        Pe32DllLoadSessionStatus::InvalidArgument;
    GuestMemoryError memory_error = GuestMemoryError::None;
    Win32ModuleRegistrationStatus registration_status =
        Win32ModuleRegistrationStatus::Success;
    Win32DependencyPlanStatus plan_status =
        Win32DependencyPlanStatus::Success;
    Win32MappedImportBindingResult import_binding_result{};
    Pe32DllLifecycleResult lifecycle_result{};
    Pe32DllThreadLifecycleResult thread_lifecycle_result{};
    Win32StaticTlsStatus static_tls_status = Win32StaticTlsStatus::Success;
    Win32DynamicTlsStatus dynamic_tls_status = Win32DynamicTlsStatus::Success;
    GuestMemoryError cleanup_memory_error = GuestMemoryError::None;
    bool cleanup_registry_error = false;
    std::size_t failed_candidate_index = static_cast<std::size_t>(-1);
    std::size_t loaded_dependency_count = 0U;
    bool resources_retained = false;
};

// Owns the guest mappings, module registrations, and optional static/dynamic
// TLS registrations for one loaded DLL set. It maps/registers the root, loads
// dependencies in dependency-first order, binds all IATs transactionally,
// registers TLS-bearing images, and invokes process lifecycle notifications.
// When either TLS manager is supplied, RegisterInitialThread must be called
// before LoadAndAttach. AttachThread/DetachThread coordinate worker TEBs with
// the configured managers. Dynamic TLS API contexts can be produced for each
// registered thread. DetachAndUnload refuses to unload while workers remain
// attached and releases TLS before unmapping its owning image.
// Call DetachAndUnload explicitly; this class does not run guest code from its
// destructor. If its PEB is destroyed first, callback-bearing detach operations
// fail closed with ProcessPebBindingLost and retain the owned resources. The
// caller must keep supplied images, TEBs, contexts, and the optional static-TLS
// manager alive for the session and must not independently unmap/unregister
// resources while the session owns them.
//
// This coordinator uses X86ExecutionBackend through the existing backend
// contract. It does not provide an emulator or GTA SA PC API compatibility.
class Pe32DllLoadSession final {
public:
    Pe32DllLoadSession(X86GuestMemory* memory,
                       Win32ModuleContext* module_context,
                       X86ExecutionBackend* backend,
                       Win32StaticTlsManager* static_tls_manager = nullptr,
                       Win32DynamicTlsManager* dynamic_tls_manager = nullptr,
                       Win32PebContext* process_peb = nullptr) noexcept;
    ~Pe32DllLoadSession();
    Pe32DllLoadSession(const Pe32DllLoadSession&) = delete;
    Pe32DllLoadSession& operator=(const Pe32DllLoadSession&) = delete;
    Pe32DllLoadSession(Pe32DllLoadSession&&) = delete;
    Pe32DllLoadSession& operator=(Pe32DllLoadSession&&) = delete;

    // Releases this session's PEB lease after its thread and image resources are idle.
    bool UnbindProcessPeb() noexcept;

    // Must be called before LoadAndAttach when either TLS manager is enabled.
    // When process_peb is supplied, it is bound to the dynamic TLS manager
    // automatically and the initial TEB must reference that same PEB.
    // The process's first TEB is registered without a DLL_THREAD_ATTACH event.
    Pe32DllThreadLifecycleResult RegisterInitialThread(
        Win32TebContext* teb) noexcept;

    Pe32DllThreadLifecycleResult AttachThread(
        Win32TebContext* teb,
        const DllMainCallOptions& options = {}) noexcept;

    Pe32DllThreadLifecycleResult DetachThread(
        Win32TebContext* teb,
        const DllMainCallOptions& options = {}) noexcept;

    // Fills a per-thread dynamic-TLS context only while the session owns that
    // thread's registration. The caller owns the returned context's lifetime.
    bool CreateDynamicTlsApiContext(
        Win32TebContext* teb,
        Win32DynamicTlsApiContext* out_context) const noexcept;

    Pe32DllLoadSessionResult LoadAndAttach(
        const char* root_module_name,
        PeMappedImage* root_image,
        const Pe32DllDependencyCandidate* candidates,
        std::size_t candidate_count,
        const DllMainCallOptions& options = {}) noexcept;

    // Retries any pending detach rollback, then unregisters and unmaps owned
    // images. If detach or cleanup fails, the remaining ownership is retained
    // so the caller can invoke this method again.
    Pe32DllLoadSessionResult DetachAndUnload(
        std::uint32_t reserved = 0U,
        const DllMainCallOptions& options = {}) noexcept;

    bool IsActive() const noexcept;
    std::size_t GetLoadedDependencyCount() const noexcept;

private:
    friend class Win32PebContext;
    void OnProcessPebDestroyed(Win32PebContext* peb) noexcept;

    struct ModuleRecord {
        std::string name;
        PeMappedImage* image = nullptr;
        bool mapped = false;
        bool registered = false;
        bool static_tls_registered = false;
        std::size_t source_candidate_index = static_cast<std::size_t>(-1);
    };

    bool IsProcessPebBindingLost() const noexcept;
    bool HasImageResources() const noexcept;
    bool HasResources() const noexcept;
    bool CleanupModule(ModuleRecord* module,
                       Pe32DllLoadSessionResult* result) noexcept;
    void CleanupResources(Pe32DllLoadSessionResult* result) noexcept;
    void ClearState() noexcept;

    X86GuestMemory* memory_;
    Win32ModuleContext* module_context_;
    Win32StaticTlsManager* static_tls_manager_;
    Win32DynamicTlsManager* dynamic_tls_manager_;
    Win32PebContext* process_peb_;
    bool process_peb_binding_lost_ = false;
    Win32TebContext* initial_teb_ = nullptr;
    bool initial_thread_registered_ = false;
    bool initial_dynamic_tls_registered_ = false;
    Pe32DllLifecycle lifecycle_;
    ModuleRecord root_;
    std::vector<ModuleRecord> dependencies_;
    std::vector<PeMappedImage*> import_images_;
    std::vector<const PeMappedImage*> lifecycle_dependencies_;
};

const char* Pe32DllLoadSessionStatusName(
    Pe32DllLoadSessionStatus status) noexcept;

}  // namespace aml_asi
