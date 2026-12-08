#include "aml_asi/pe_process.h"

#include <utility>

namespace aml_asi {

Pe32DllLoadSession::Pe32DllLoadSession(
    X86GuestMemory* memory,
    Win32ModuleContext* module_context,
    X86ExecutionBackend* backend,
    Win32StaticTlsManager* static_tls_manager,
    Win32DynamicTlsManager* dynamic_tls_manager,
    Win32PebContext* process_peb) noexcept
    : memory_(memory),
      module_context_(module_context),
      static_tls_manager_(static_tls_manager),
      dynamic_tls_manager_(dynamic_tls_manager),
      process_peb_(process_peb),
      lifecycle_(memory, backend, module_context) {
    if (process_peb_ != nullptr &&
        process_peb_->RegisterLoadSession(this) != Win32PebStatus::Success) {
        process_peb_ = nullptr;
        process_peb_binding_lost_ = true;
    }
}

Pe32DllLoadSession::~Pe32DllLoadSession() {
    if (process_peb_ != nullptr) {
        process_peb_->UnregisterLoadSession(this);
        process_peb_ = nullptr;
    }
}

void Pe32DllLoadSession::OnProcessPebDestroyed(
    Win32PebContext* peb) noexcept {
    if (peb == nullptr || process_peb_ != peb) return;
    process_peb_ = nullptr;
    process_peb_binding_lost_ = true;
}

bool Pe32DllLoadSession::UnbindProcessPeb() noexcept {
    if (process_peb_ == nullptr) return !process_peb_binding_lost_;
    if (HasResources() || lifecycle_.GetAttachedModuleCount() != 0U) return false;
    process_peb_->UnregisterLoadSession(this);
    process_peb_ = nullptr;
    return true;
}

Pe32DllThreadLifecycleResult Pe32DllLoadSession::RegisterInitialThread(
    Win32TebContext* teb) noexcept {
    Pe32DllThreadLifecycleResult result{};
    if (IsProcessPebBindingLost()) {
        result.status = Pe32DllThreadLifecycleStatus::ProcessPebBindingLost;
        return result;
    }
    if ((static_tls_manager_ == nullptr && dynamic_tls_manager_ == nullptr) ||
        memory_ == nullptr || teb == nullptr || !teb->IsBackedBy(memory_) ||
        teb->GetThreadContext() == nullptr) {
        result.status = Pe32DllThreadLifecycleStatus::InvalidArgument;
        return result;
    }
    if (HasImageResources() || lifecycle_.GetAttachedModuleCount() != 0U ||
        initial_thread_registered_ || initial_dynamic_tls_registered_) {
        result.status = Pe32DllThreadLifecycleStatus::ProcessAlreadyAttached;
        return result;
    }

    Win32ThreadContext* thread_context = teb->GetThreadContext();
    if (process_peb_ != nullptr) {
        if (dynamic_tls_manager_ == nullptr ||
            !process_peb_->OwnsTeb(teb) ||
            !teb->BindProcessPebContext(process_peb_)) {
            result.dynamic_tls_status =
                Win32DynamicTlsStatus::PebAccessFailed;
            result.status =
                Pe32DllThreadLifecycleStatus::DynamicTlsRegistrationFailed;
            return result;
        }
        result.dynamic_tls_status =
            dynamic_tls_manager_->BindProcessPeb(process_peb_);
        if (result.dynamic_tls_status != Win32DynamicTlsStatus::Success) {
            result.status =
                Pe32DllThreadLifecycleStatus::DynamicTlsRegistrationFailed;
            return result;
        }
    }
    if (dynamic_tls_manager_ != nullptr) {
        result.dynamic_tls_status =
            dynamic_tls_manager_->RegisterThread(thread_context, teb);
        if (result.dynamic_tls_status != Win32DynamicTlsStatus::Success) {
            result.status =
                Pe32DllThreadLifecycleStatus::DynamicTlsRegistrationFailed;
            return result;
        }
        initial_teb_ = teb;
        initial_dynamic_tls_registered_ = true;
    }

    Pe32DllThreadLifecycleResult lifecycle_result =
        lifecycle_.RegisterInitialThread(teb, static_tls_manager_);
    lifecycle_result.dynamic_tls_status = result.dynamic_tls_status;
    if (lifecycle_result.status != Pe32DllThreadLifecycleStatus::Success) {
        if (initial_dynamic_tls_registered_) {
            result.dynamic_tls_status =
                dynamic_tls_manager_->UnregisterThread(thread_context);
            if (result.dynamic_tls_status != Win32DynamicTlsStatus::Success) {
                result.status =
                    Pe32DllThreadLifecycleStatus::DynamicTlsUnregistrationFailed;
                return result;
            }
            initial_dynamic_tls_registered_ = false;
            initial_teb_ = nullptr;
        }
        return lifecycle_result;
    }

    initial_teb_ = teb;
    initial_thread_registered_ = true;
    return lifecycle_result;
}

Pe32DllThreadLifecycleResult Pe32DllLoadSession::AttachThread(
    Win32TebContext* teb,
    const DllMainCallOptions& options) noexcept {
    Pe32DllThreadLifecycleResult result{};
    if (IsProcessPebBindingLost()) {
        result.status = Pe32DllThreadLifecycleStatus::ProcessPebBindingLost;
        return result;
    }
    if (!initial_thread_registered_ ||
        (static_tls_manager_ == nullptr && dynamic_tls_manager_ == nullptr)) {
        result.status = Pe32DllThreadLifecycleStatus::InitialThreadNotRegistered;
        return result;
    }
    if (teb == nullptr || !teb->IsBackedBy(memory_) ||
        teb->GetThreadContext() == nullptr) {
        result.status = Pe32DllThreadLifecycleStatus::InvalidArgument;
        return result;
    }

    Win32ThreadContext* thread_context = teb->GetThreadContext();
    const std::size_t attached_before = lifecycle_.GetAttachedThreadCount();
    if (process_peb_ != nullptr &&
        (!process_peb_->OwnsTeb(teb) ||
         !teb->BindProcessPebContext(process_peb_))) {
        result.status =
            Pe32DllThreadLifecycleStatus::DynamicTlsRegistrationFailed;
        result.dynamic_tls_status = Win32DynamicTlsStatus::PebAccessFailed;
        return result;
    }
    if (dynamic_tls_manager_ != nullptr) {
        result.dynamic_tls_status =
            dynamic_tls_manager_->RegisterThread(thread_context, teb);
        if (result.dynamic_tls_status != Win32DynamicTlsStatus::Success) {
            result.status =
                Pe32DllThreadLifecycleStatus::DynamicTlsRegistrationFailed;
            return result;
        }
    }

    result = lifecycle_.AttachThread(teb, static_tls_manager_, options);
    if (dynamic_tls_manager_ != nullptr &&
        result.status != Pe32DllThreadLifecycleStatus::Success &&
        lifecycle_.GetAttachedThreadCount() == attached_before &&
        dynamic_tls_manager_->IsThreadRegistered(thread_context)) {
        result.dynamic_tls_status =
            dynamic_tls_manager_->UnregisterThread(thread_context);
        if (result.dynamic_tls_status != Win32DynamicTlsStatus::Success) {
            result.status =
                Pe32DllThreadLifecycleStatus::DynamicTlsUnregistrationFailed;
        }
    }
    return result;
}

Pe32DllThreadLifecycleResult Pe32DllLoadSession::DetachThread(
    Win32TebContext* teb,
    const DllMainCallOptions& options) noexcept {
    Pe32DllThreadLifecycleResult result{};
    if (IsProcessPebBindingLost()) {
        result.status = Pe32DllThreadLifecycleStatus::ProcessPebBindingLost;
        return result;
    }
    if (teb == nullptr || teb == initial_teb_) {
        result.status = Pe32DllThreadLifecycleStatus::ProcessStillAttached;
        return result;
    }
    Win32ThreadContext* thread_context = teb->GetThreadContext();
    if (thread_context == nullptr) {
        result.status = Pe32DllThreadLifecycleStatus::InvalidArgument;
        return result;
    }

    result = lifecycle_.DetachThread(teb, options);
    if (dynamic_tls_manager_ != nullptr &&
        (result.status == Pe32DllThreadLifecycleStatus::Success ||
         result.status == Pe32DllThreadLifecycleStatus::ThreadNotFound) &&
        dynamic_tls_manager_->IsThreadRegistered(thread_context)) {
        result.dynamic_tls_status =
            dynamic_tls_manager_->UnregisterThread(thread_context);
        if (result.dynamic_tls_status != Win32DynamicTlsStatus::Success) {
            result.status =
                Pe32DllThreadLifecycleStatus::DynamicTlsUnregistrationFailed;
            return result;
        }
        result.status = Pe32DllThreadLifecycleStatus::Success;
    }
    return result;
}

bool Pe32DllLoadSession::CreateDynamicTlsApiContext(
    Win32TebContext* teb,
    Win32DynamicTlsApiContext* out_context) const noexcept {
    if (out_context == nullptr) {
        return false;
    }
    *out_context = {};
    if (IsProcessPebBindingLost() || dynamic_tls_manager_ == nullptr ||
        teb == nullptr || !teb->IsBackedBy(memory_)) {
        return false;
    }
    Win32ThreadContext* thread_context = teb->GetThreadContext();
    if (thread_context == nullptr ||
        !dynamic_tls_manager_->IsThreadRegistered(thread_context)) {
        return false;
    }
    out_context->manager = dynamic_tls_manager_;
    out_context->thread_context = thread_context;
    return true;
}

Pe32DllLoadSessionResult Pe32DllLoadSession::LoadAndAttach(
    const char* root_module_name,
    PeMappedImage* root_image,
    const Pe32DllDependencyCandidate* candidates,
    std::size_t candidate_count,
    const DllMainCallOptions& options) noexcept {
    Pe32DllLoadSessionResult result{};
    if (IsProcessPebBindingLost()) {
        result.status = Pe32DllLoadSessionStatus::ProcessPebBindingLost;
        // Report any mappings still owned by this session; the PEB loss blocks cleanup.
        result.resources_retained = HasResources();
        result.loaded_dependency_count = GetLoadedDependencyCount();
        // Preserve the detailed cause when the module registry's PEB lease was lost.
        if (module_context_ != nullptr &&
            module_context_->IsProcessPebBindingLost()) {
            result.registration_status =
                Win32ModuleRegistrationStatus::ProcessPebBindingLost;
        }
        return result;
    }
    if (memory_ == nullptr || module_context_ == nullptr ||
        root_module_name == nullptr || root_module_name[0] == '\0' ||
        root_image == nullptr ||
        (candidate_count != 0U && candidates == nullptr) ||
        candidate_count > kWin32MaximumDependencyCandidates ||
        options.instruction_limit == 0U) {
        result.status = Pe32DllLoadSessionStatus::InvalidArgument;
        return result;
    }
    if (HasImageResources() || lifecycle_.GetAttachedModuleCount() != 0U) {
        result.status = Pe32DllLoadSessionStatus::AlreadyActive;
        result.resources_retained = true;
        result.loaded_dependency_count = GetLoadedDependencyCount();
        return result;
    }

    // Keep the module registry's PEB lists in sync with this process session.
    if (process_peb_ != nullptr &&
        !module_context_->BindProcessPeb(process_peb_)) {
        result.status = Pe32DllLoadSessionStatus::InvalidArgument;
        return result;
    }

    try {
        root_.name = root_module_name;
        root_.image = root_image;

        // Adapt the mutable session catalog to the planner's read-only view.
        std::vector<Win32DependencyImage> catalog;
        catalog.reserve(candidate_count);
        for (std::size_t index = 0U; index < candidate_count; ++index) {
            catalog.push_back({candidates[index].module_name,
                               candidates[index].image});
        }

        try {
            result.memory_error =
                MapPe32ImageIntoGuestMemory(*root_image, memory_);
        } catch (...) {
            result.memory_error = GuestMemoryError::OutOfMemory;
        }
        if (result.memory_error != GuestMemoryError::None) {
            result.status = Pe32DllLoadSessionStatus::RootMappingFailed;
            CleanupResources(&result);
            return result;
        }
        root_.mapped = true;

        if ((static_tls_manager_ != nullptr || dynamic_tls_manager_ != nullptr) &&
            !initial_thread_registered_) {
            result.status = Pe32DllLoadSessionStatus::InitialThreadRequired;
            CleanupResources(&result);
            return result;
        }

        result.registration_status = module_context_->RegisterMappedModule(
            root_.name.c_str(), *root_image, memory_);
        if (result.registration_status != Win32ModuleRegistrationStatus::Success) {
            result.status =
                result.registration_status ==
                        Win32ModuleRegistrationStatus::ProcessPebBindingLost
                    ? Pe32DllLoadSessionStatus::ProcessPebBindingLost
                    : Pe32DllLoadSessionStatus::RootRegistrationFailed;
            CleanupResources(&result);
            return result;
        }
        root_.registered = true;

        std::vector<std::size_t> load_order;
        result.plan_status = module_context_->BuildDependencyLoadOrder(
            *root_image, catalog.data(), catalog.size(), &load_order);
        if (result.plan_status != Win32DependencyPlanStatus::Success) {
            if (result.plan_status ==
                Win32DependencyPlanStatus::ProcessPebBindingLost) {
                result.status = Pe32DllLoadSessionStatus::ProcessPebBindingLost;
                module_context_->SetLastError(kWin32ErrorInvalidAddress);
            } else {
                result.status = Pe32DllLoadSessionStatus::DependencyPlanningFailed;
            }
            CleanupResources(&result);
            return result;
        }

        // Allocate the complete ownership journal before mapping dependencies.
        dependencies_.reserve(load_order.size());
        lifecycle_dependencies_.reserve(load_order.size());
        import_images_.reserve(load_order.size() + 1U);
        import_images_.push_back(root_image);

        for (const std::size_t candidate_index : load_order) {
            if (candidate_index >= candidate_count ||
                candidates[candidate_index].image == nullptr) {
                result.status = Pe32DllLoadSessionStatus::DependencyPlanningFailed;
                CleanupResources(&result);
                return result;
            }
            ModuleRecord module{};
            module.name = candidates[candidate_index].module_name;
            module.image = candidates[candidate_index].image;
            module.source_candidate_index = candidate_index;
            dependencies_.push_back(std::move(module));
            lifecycle_dependencies_.push_back(
                dependencies_.back().image);
            import_images_.push_back(dependencies_.back().image);
        }

        for (std::size_t index = 0U; index < dependencies_.size(); ++index) {
            ModuleRecord& module = dependencies_[index];
            const std::size_t candidate_index = load_order[index];
            try {
                result.memory_error =
                    MapPe32ImageIntoGuestMemory(*module.image, memory_);
            } catch (...) {
                result.memory_error = GuestMemoryError::OutOfMemory;
            }
            if (result.memory_error != GuestMemoryError::None) {
                result.failed_candidate_index = candidate_index;
                result.status = Pe32DllLoadSessionStatus::DependencyMappingFailed;
                CleanupResources(&result);
                result.loaded_dependency_count = GetLoadedDependencyCount();
                return result;
            }
            module.mapped = true;

            result.registration_status = module_context_->RegisterMappedModule(
                module.name.c_str(), *module.image, memory_);
            if (result.registration_status != Win32ModuleRegistrationStatus::Success) {
                result.failed_candidate_index = candidate_index;
                result.status =
                    result.registration_status ==
                            Win32ModuleRegistrationStatus::ProcessPebBindingLost
                        ? Pe32DllLoadSessionStatus::ProcessPebBindingLost
                        : Pe32DllLoadSessionStatus::DependencyRegistrationFailed;
                CleanupResources(&result);
                result.loaded_dependency_count = GetLoadedDependencyCount();
                return result;
            }
            module.registered = true;
            ++result.loaded_dependency_count;
        }

        // Dependencies are loaded before their consumers, so allocate static
        // TLS indices in dependency-first order and the root last.
        const auto register_static_tls = [&](ModuleRecord* module) noexcept {
            if (module == nullptr || module->image == nullptr ||
                module->image->info.tls_directory.rva == 0U) {
                return true;
            }
            if (static_tls_manager_ == nullptr) {
                result.status = Pe32DllLoadSessionStatus::StaticTlsManagerRequired;
                return false;
            }
            std::uint32_t tls_index = 0U;
            result.static_tls_status = static_tls_manager_->RegisterModule(
                *module->image, &tls_index);
            if (result.static_tls_status != Win32StaticTlsStatus::Success) {
                result.status =
                    Pe32DllLoadSessionStatus::StaticTlsRegistrationFailed;
                return false;
            }
            module->static_tls_registered = true;
            return true;
        };

        for (std::size_t index = 0U; index < dependencies_.size(); ++index) {
            ModuleRecord& module = dependencies_[index];
            if (!register_static_tls(&module)) {
                result.failed_candidate_index = module.source_candidate_index;
                CleanupResources(&result);
                result.loaded_dependency_count = GetLoadedDependencyCount();
                return result;
            }
        }
        if (!register_static_tls(&root_)) {
            result.status = result.status == Pe32DllLoadSessionStatus::StaticTlsManagerRequired
                ? result.status
                : Pe32DllLoadSessionStatus::StaticTlsRegistrationFailed;
            CleanupResources(&result);
            result.loaded_dependency_count = GetLoadedDependencyCount();
            return result;
        }

        result.import_binding_result =
            module_context_->BindMappedImageSetImports(
                import_images_.data(), import_images_.size(), memory_);
        if (result.import_binding_result.status !=
            Win32MappedImportBindingStatus::Success) {
            result.status =
                result.import_binding_result.status ==
                        Win32MappedImportBindingStatus::ProcessPebBindingLost
                    ? Pe32DllLoadSessionStatus::ProcessPebBindingLost
                    : Pe32DllLoadSessionStatus::ImportBindingFailed;
            const std::size_t failed_image_index =
                result.import_binding_result.failed_image_index;
            if (failed_image_index > 0U &&
                failed_image_index - 1U < dependencies_.size()) {
                result.failed_candidate_index =
                    dependencies_[failed_image_index - 1U].source_candidate_index;
            }
            CleanupResources(&result);
            result.loaded_dependency_count = GetLoadedDependencyCount();
            return result;
        }

        result.lifecycle_result = lifecycle_.Attach(
            *root_image,
            lifecycle_dependencies_.data(),
            lifecycle_dependencies_.size(),
            options);
        if (result.lifecycle_result.status != Pe32DllLifecycleStatus::Success) {
            if (lifecycle_.GetAttachedModuleCount() != 0U) {
                result.status = Pe32DllLoadSessionStatus::AttachRollbackPending;
                result.resources_retained = true;
                result.loaded_dependency_count = GetLoadedDependencyCount();
                return result;
            }
            result.status = Pe32DllLoadSessionStatus::AttachFailed;
            CleanupResources(&result);
            result.loaded_dependency_count = GetLoadedDependencyCount();
            return result;
        }

        result.status = Pe32DllLoadSessionStatus::Success;
        result.resources_retained = true;
        result.loaded_dependency_count = GetLoadedDependencyCount();
        return result;
    } catch (...) {
        result.status = Pe32DllLoadSessionStatus::OutOfMemory;
        CleanupResources(&result);
        result.loaded_dependency_count = GetLoadedDependencyCount();
        return result;
    }
}

Pe32DllLoadSessionResult Pe32DllLoadSession::DetachAndUnload(
    std::uint32_t reserved,
    const DllMainCallOptions& options) noexcept {
    Pe32DllLoadSessionResult result{};
    if (memory_ == nullptr || module_context_ == nullptr ||
        options.instruction_limit == 0U) {
        result.status = Pe32DllLoadSessionStatus::InvalidArgument;
        return result;
    }
    if (!HasResources() && lifecycle_.GetAttachedModuleCount() == 0U) {
        result.status = Pe32DllLoadSessionStatus::Success;
        return result;
    }

    // Never execute DLL detach callbacks after the PEB they may depend on
    // has been invalidated. Keep the ownership journal intact for diagnosis.
    if (IsProcessPebBindingLost()) {
        result.status = Pe32DllLoadSessionStatus::ProcessPebBindingLost;
        result.resources_retained = HasResources();
        result.loaded_dependency_count = GetLoadedDependencyCount();
        return result;
    }

    if (lifecycle_.GetAttachedModuleCount() != 0U) {
        result.lifecycle_result = lifecycle_.Detach(reserved, options);
        if (result.lifecycle_result.status != Pe32DllLifecycleStatus::Success) {
            result.status = Pe32DllLoadSessionStatus::DetachFailed;
            result.resources_retained = true;
            result.loaded_dependency_count = GetLoadedDependencyCount();
            return result;
        }
    }

    CleanupResources(&result);
    result.loaded_dependency_count = GetLoadedDependencyCount();
    result.resources_retained = HasResources();
    result.status = !result.resources_retained
                        ? Pe32DllLoadSessionStatus::Success
                        : (result.static_tls_status != Win32StaticTlsStatus::Success
                               ? Pe32DllLoadSessionStatus::StaticTlsUnregistrationFailed
                               : (result.dynamic_tls_status != Win32DynamicTlsStatus::Success
                                      ? Pe32DllLoadSessionStatus::DynamicTlsUnregistrationFailed
                                      : Pe32DllLoadSessionStatus::CleanupFailed));
    return result;
}

bool Pe32DllLoadSession::IsActive() const noexcept {
    return HasResources() || lifecycle_.GetAttachedModuleCount() != 0U;
}

std::size_t Pe32DllLoadSession::GetLoadedDependencyCount() const noexcept {
    std::size_t count = 0U;
    for (const ModuleRecord& dependency : dependencies_) {
        if (dependency.mapped || dependency.registered ||
            dependency.static_tls_registered) {
            ++count;
        }
    }
    return count;
}

bool Pe32DllLoadSession::IsProcessPebBindingLost() const noexcept {
    return process_peb_binding_lost_ ||
           (module_context_ != nullptr &&
            module_context_->IsProcessPebBindingLost());
}

bool Pe32DllLoadSession::HasImageResources() const noexcept {
    if (root_.mapped || root_.registered || root_.static_tls_registered) {
        return true;
    }
    for (const ModuleRecord& dependency : dependencies_) {
        if (dependency.mapped || dependency.registered ||
            dependency.static_tls_registered) {
            return true;
        }
    }
    return false;
}

bool Pe32DllLoadSession::HasResources() const noexcept {
    return HasImageResources() || initial_thread_registered_ ||
           initial_dynamic_tls_registered_;
}

bool Pe32DllLoadSession::CleanupModule(
    ModuleRecord* module,
    Pe32DllLoadSessionResult* result) noexcept {
    if (module == nullptr || result == nullptr) {
        return false;
    }
    if (module->image == nullptr) {
        return !module->mapped && !module->registered &&
               !module->static_tls_registered;
    }

    // Static TLS indices and all per-thread blocks must be released while the
    // image's AddressOfIndex slot is still mapped and writable.
    if (module->static_tls_registered) {
        if (static_tls_manager_ == nullptr) {
            result->static_tls_status = Win32StaticTlsStatus::InvalidArgument;
            return false;
        }
        result->static_tls_status =
            static_tls_manager_->UnregisterModule(module->image->guest_base);
        if (result->static_tls_status != Win32StaticTlsStatus::Success) {
            return false;
        }
        module->static_tls_registered = false;
    }

    if (module->registered) {
        if (module_context_ != nullptr &&
            module_context_->UnregisterMappedModule(module->image->guest_base)) {
            module->registered = false;
        } else {
            result->cleanup_registry_error = true;
            return false;
        }
    }

    // Never unmap an image while its export metadata is still registered.
    if (module->mapped) {
        GuestMemoryError error = GuestMemoryError::None;
        try {
            error = UnmapPe32ImageFromGuestMemory(*module->image, memory_);
        } catch (...) {
            error = GuestMemoryError::OutOfMemory;
        }
        if (error == GuestMemoryError::None) {
            module->mapped = false;
        } else {
            if (result->cleanup_memory_error == GuestMemoryError::None) {
                result->cleanup_memory_error = error;
            }
            return false;
        }
    }
    return true;
}

void Pe32DllLoadSession::CleanupResources(
    Pe32DllLoadSessionResult* result) noexcept {
    if (result == nullptr) {
        return;
    }
    if (lifecycle_.GetAttachedModuleCount() != 0U) {
        result->resources_retained = true;
        return;
    }

    // Release the root first. If it cannot be removed, keep every dependency
    // registered and mapped because the root may still contain references to them.
    if (!CleanupModule(&root_, result)) {
        result->resources_retained = true;
        return;
    }
    // Dependencies are released in reverse load order. Stop at the first
    // failure so modules earlier in the dependency graph remain available.
    for (auto iterator = dependencies_.rbegin();
         iterator != dependencies_.rend();
         ++iterator) {
        if (!CleanupModule(&*iterator, result)) {
            result->resources_retained = true;
            return;
        }
    }

    // The initial process thread is detached only after process notifications
    // and every module's static TLS index have been released.
    if (initial_thread_registered_) {
        result->thread_lifecycle_result =
            lifecycle_.DetachThread(initial_teb_);
        if (result->thread_lifecycle_result.status !=
            Pe32DllThreadLifecycleStatus::Success) {
            result->resources_retained = true;
            return;
        }
        initial_thread_registered_ = false;
    }

    // Dynamic TLS remains available through PROCESS_DETACH and is released only
    // after the lifecycle has removed the initial thread from its TEB registry.
    if (initial_dynamic_tls_registered_) {
        Win32ThreadContext* thread_context =
            initial_teb_ != nullptr ? initial_teb_->GetThreadContext() : nullptr;
        if (dynamic_tls_manager_ == nullptr || thread_context == nullptr) {
            result->dynamic_tls_status = Win32DynamicTlsStatus::InvalidArgument;
            result->resources_retained = true;
            return;
        }
        result->dynamic_tls_status =
            dynamic_tls_manager_->UnregisterThread(thread_context);
        if (result->dynamic_tls_status != Win32DynamicTlsStatus::Success) {
            result->resources_retained = true;
            return;
        }
        initial_dynamic_tls_registered_ = false;
    }
    initial_teb_ = nullptr;

    if (!HasResources()) {
        ClearState();
    }
    result->resources_retained = HasResources();
}

void Pe32DllLoadSession::ClearState() noexcept {
    root_ = ModuleRecord{};
    dependencies_.clear();
    import_images_.clear();
    lifecycle_dependencies_.clear();
}

const char* Pe32DllLoadSessionStatusName(
    Pe32DllLoadSessionStatus status) noexcept {
    switch (status) {
        case Pe32DllLoadSessionStatus::Success: return "success";
        case Pe32DllLoadSessionStatus::InvalidArgument: return "invalid DLL load-session argument";
        case Pe32DllLoadSessionStatus::ProcessPebBindingLost: return "process PEB binding was invalidated; DLL callbacks are blocked";
        case Pe32DllLoadSessionStatus::AlreadyActive: return "DLL load session already owns guest images";
        case Pe32DllLoadSessionStatus::RootMappingFailed: return "root DLL guest mapping failed";
        case Pe32DllLoadSessionStatus::RootRegistrationFailed: return "root DLL module registration failed";
        case Pe32DllLoadSessionStatus::DependencyPlanningFailed: return "DLL dependency planning failed";
        case Pe32DllLoadSessionStatus::DependencyMappingFailed: return "dependency DLL guest mapping failed";
        case Pe32DllLoadSessionStatus::DependencyRegistrationFailed: return "dependency DLL module registration failed";
        case Pe32DllLoadSessionStatus::ImportBindingFailed: return "DLL image-set import binding failed";
        case Pe32DllLoadSessionStatus::InitialThreadRequired: return "register the initial guest thread before loading static TLS images";
        case Pe32DllLoadSessionStatus::StaticTlsManagerRequired: return "a static TLS manager is required by the PE TLS directory";
        case Pe32DllLoadSessionStatus::StaticTlsRegistrationFailed: return "static TLS module registration failed";
        case Pe32DllLoadSessionStatus::StaticTlsUnregistrationFailed: return "static TLS module unregistration failed";
        case Pe32DllLoadSessionStatus::DynamicTlsUnregistrationFailed: return "dynamic TLS thread unregistration failed";
        case Pe32DllLoadSessionStatus::AttachFailed: return "DLL process attach failed";
        case Pe32DllLoadSessionStatus::AttachRollbackPending: return "DLL attach rollback is pending";
        case Pe32DllLoadSessionStatus::DetachFailed: return "DLL process detach failed";
        case Pe32DllLoadSessionStatus::CleanupFailed: return "DLL load-session cleanup failed";
        case Pe32DllLoadSessionStatus::OutOfMemory: return "DLL load-session allocation failed";
    }
    return "unknown DLL load-session status";
}

}  // namespace aml_asi
