# AML ASI Loader

A native Android Mod Loader (AML) plugin exploring compatibility with original Windows GTA: San Andreas ASI plugins.

The project goal is to run Windows PE32/x86 ASI binaries on GTA: San Andreas Android through a guest compatibility environment. Android loads ARM ELF shared objects, while classic Windows ASI plugins are normally x86 PE DLLs.

## Current status

The AML plugin scans the app-specific ASI/ directory and safely inspects PE32/x86 DLL candidates. The PE32 mapper copies image headers and sections into a bounded 32-bit guest buffer, applies supported HIGHLOW base relocations, enumerates imports, parses PE export records by name and ordinal, and records validated PE32 TLS Directory metadata (template range, TLS index slot, zero-fill size, alignment, and a bounded callback list). TLS virtual addresses are normalized to image RVAs only after relocations. The loader does not yet allocate per-module TLS templates for each guest thread or execute TLS callbacks. Forwarded exports are retained as metadata and can be resolved through already-registered PE modules or the built `kernel32.dll` thunk table. Resolution is limited to 16 forwarding hops, rejects cycles and malformed targets, and never loads a DLL automatically. A bounded guest API registry can bind name- or ordinal-based imports to configured 32-bit guest thunk addresses. The Win32 module context can also bind PE imports against registered PE DLL exports and the built kernel32 thunk table. Import binding stages all results and updates the IAT only after every dependency and symbol resolves and each guest target is still mapped. Module names are compared case-insensitively and export names case-sensitively; unresolved symbols and stale mappings are rejected.

The guest API thunk table can generate fixed-size x86 stubs using the private `INT 0xF1` trap convention. It maps the code read/execute-only, uses `UD2` guard padding to prevent accidental fall-through, records each thunk's import identity and calling-convention cleanup, resolves trap addresses, and binds PE imports to generated guest addresses. The backend-neutral dispatcher validates trap identity, post-trap EIP, stack readability, and executable return addresses before invoking a host-registered handler. Its call context exposes bounded guest-memory reads/writes without native guest pointers, including bounded NUL-terminated ANSI and UTF-16LE string copies; EAX receives the handler result while EIP/ESP remain unchanged for the guest `RET`. String helpers do not perform host code-page conversion. The backend-neutral `kernel32.dll` subset implements `GetLastError`, `SetLastError`, `lstrlenA`, `lstrlenW`, `GetCurrentProcessId`, `GetCurrentThreadId`, `GetCurrentProcess`, `GetCurrentThread`, `GetTickCount`, `IsDebuggerPresent`, `GetModuleHandleA`, and `GetProcAddress`. It also provides restricted guest-only `VirtualAlloc`, `VirtualFree`, `VirtualProtect`, and `VirtualQuery` handlers. The virtual-memory arena is backed by `X86GuestMemory`, has a per-allocation size cap, and never changes native Android process mappings. `VirtualAlloc` supports only `lpAddress == nullptr` and combined `MEM_RESERVE | MEM_COMMIT`; `VirtualFree` supports exact-base `MEM_RELEASE` with `dwSize == 0`. `VirtualProtect` page-rounds the requested range, requires the entire range to remain inside one allocation from this guest arena, and supports the same basic `PAGE_*` values. It returns the previous protection of the first affected page. Its output pointer must be guest-readable/writable and outside the changed pages. `VirtualQuery` reports only committed private regions created by this guest arena, coalesces adjacent regions with equal protection, preserves the initial allocation protection in `AllocationProtect`, and writes the 28-byte x86 structure to a writable guest buffer. It returns zero for addresses outside tracked allocations. Separate reserve/commit, decommit, fixed-address allocation, allocation modifiers, guard-page semantics, free-region enumeration, and protection values outside the documented subset are not implemented. Process and thread IDs, debugger state, and the guest monotonic tick epoch come from explicit host-owned contexts; last-error state remains per guest thread. The tick counter begins at guest context creation rather than Android boot and is an emulated compatibility value. The string functions read guest buffers through bounded, permission-checked helpers. The module lookup subset keeps `kernel32.dll` as a guest thunk-table compatibility handle and also supports host registration of PE images after they have been mapped into guest memory. A registered PE module uses its guest image base as HMODULE, and `GetProcAddress` returns `guest_base + export_RVA` for named or ordinal exports. Export metadata is copied into a bounded registry (256 modules, 256 MiB per image, and 16,384 exports per image); module names are printable ASCII matched case-insensitively and export names are printable ASCII matched case-sensitively. The host must register dependency images before binding imports and unregister a module before unmapping its guest image. Forwarder chains are resolved only across modules already registered by the host, including the built `kernel32.dll` thunks; cycles, malformed forwarders, and chains longer than 16 hops fail. API-set aliases and automatic DLL loading remain unsupported. Forwarded exports resolve only within the already-registered module set, and this registry does not implement `LoadLibraryA`, `FreeLibrary`, or main-executable lookup. These handlers provide API semantics only when a host assembles the thunk table and dispatcher; the AML plugin does not yet initialize or execute this guest environment.

A bounded dependency preflight API can traverse a root PE32 DLL's imports and a caller-supplied catalog of parsed DLL candidates. It returns candidate indices in dependency-first order, skips modules already registered in the module context (including the built kernel32 thunks), and rejects duplicate candidate names, missing modules, cyclic dependencies, malformed candidate images, and oversized catalogs. This is only a planning step: it does not read files, assign guest addresses, map/register images, bind IAT entries, or execute code. The host must still perform those operations in the returned order and roll back any partial work.

Mapped PE32 images can be explicitly unmapped through a matching helper. It validates the original header/section layout, exact region boundaries, and permissions for every expected mapping before removing any region. If any region is missing, split, or has altered permissions, it refuses cleanup without partially unmapping the remaining image regions. Unrelated guest regions are preserved. The helper is intended for images mapped through the matching PE mapping function; it is not a general-purpose module-memory ownership manager.

The backend-neutral x86 runtime maps PE headers as read-only guest memory and maps each PE section using its `IMAGE_SCN_MEM_READ`, `IMAGE_SCN_MEM_WRITE`, and `IMAGE_SCN_MEM_EXECUTE` flags. Partial mappings are rolled back if an invalid or overlapping section is encountered. The guest-memory API exposes region metadata without leaking host pointers, provides an instruction-fetch method that enforces execute permission and caps fetches at the x86 15-byte instruction maximum, can copy bounded region snapshots into backend-owned buffers for emulator initialization, and can write backend-side changes back only into regions with guest write permission. Its 4 KiB page-map planner reports the union of permissions for each emulator page and flags pages that require exact per-access validation because they contain holes or mixed permissions.

A managed `Pe32DllLoadSession` now coordinates one complete parsed-DLL set: it maps and registers the root DLL first, plans and maps dependencies in dependency-first order, registers every dependency, binds the root and dependency IATs as one transaction, and invokes the existing DLL lifecycle coordinator. It retains ownership records for mappings and registrations, reverses partial work after failures, and keeps retryable state when attach rollback or detach cannot finish. The caller supplies already-parsed mutable images and a dependency catalog, keeps those image objects alive for the session, and explicitly calls `DetachAndUnload`; the session does not execute code from its destructor. This orchestration still requires a real `X86ExecutionBackend` supplied by the host.\n\nThe Win32 compatibility layer can now create a bounded PE32/x86 thread environment. `Win32TebContext` maps a guest TEB page and a separate 64-entry static TLS vector, initializes the initial x86 TEB prefix, and exposes the TEB as the guest FS segment base for `DllMain` through `ApplyToDllMainOptions`. `Win32ThreadContext` keeps its last-error value synchronized with TEB offset `0x34`, including values written directly by guest code. Hosts may seed an already-mapped static TLS block into one of the 64 vector entries. Parsed PE32 TLS metadata can also be passed to the host-owned `Win32StaticTlsManager`, which assigns a process-wide module index, preserves/restores the prior `AddressOfIndex` value, allocates a distinct guest TLS block for each registered thread, copies initialized template bytes, zeroes the declared zero-fill tail, and writes each block pointer into that thread's TEB vector. The manager is bounded to 64 modules, 64 registered threads, and 64 MiB per TLS block; its guest-memory arena is configurable. Callers must unregister modules and threads before unmapping their images or destroying their TEBs. The host can execute one parser-recorded TLS callback at a time through `RunPe32TlsCallback`, using the x86 stdcall arguments `(module_base, reason, nullptr)` and the supplied execution backend; callback return registers are ignored as required for a void callback. The helper validates that the requested RVA is in the parsed callback list and is executable in guest memory, and releases its temporary stack after execution. For process lifecycle notifications, `Pe32DllLifecycle` now invokes each module's TLS callbacks in PE array order before its `DllMain`, attaches dependencies before the root, and detaches modules in reverse dependency order. Callback detach progress is retained if an execution or cleanup step fails so a later `Detach` call can resume without repeating callbacks that already completed. A rejected `DLL_PROCESS_ATTACH` receives the corresponding `DLL_PROCESS_DETACH` cleanup notification. Automatic thread attach/detach notifications, dynamic TLS APIs, and TEB expansion slots remain unsupported. The TEB is an internal, version-sensitive Windows structure, so this implementation deliberately limits itself to the documented x86 offsets it needs ([Microsoft TEB documentation](https://learn.microsoft.com/en-us/windows/win32/api/winternl/ns-winternl-teb), [PE TLS documentation](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)).

The runtime also defines x86 CPU register state, an instruction-budgeted execution interface, and the Windows x86 stdcall call frame for DLL process attach/detach. `Pe32DllLifecycle` calls parsed dependencies in dependency-first order, attaches the root last, detaches in reverse order, rolls back previously attached modules if an attach is rejected or fails, and retains retryable state when detach fails. DLLs without an entry point are skipped. Host tests use a recording backend to verify call order and ABI arguments; this is not an x86 emulator.

The thunk table, dispatcher, and initial Win32 API subset are not connected to the AML plugin's scan path. No concrete x86 CPU backend or GTA SA PC API bridge is implemented. The plugin does not execute Windows machine code and continues to inspect candidates only.

See docs/architecture.md for the compatibility boundary and staged plan. See docs/emulator-backend-evaluation.md for the x86 engine review.

## Plugin filenames

The Android plugin shared-library filenames are fixed:

| Android ABI | Output filename |
|---|---|
| `armeabi-v7a` (32-bit ARM) | `libAsiLoader.so` |
| `arm64-v8a` (64-bit ARM) | `libAsiLoader64.so` |

These are native Android ARM shared libraries. They are not Windows `.asi` files and do not change the guest architecture: the compatibility target remains PE32/x86 on both Android ABIs.

## Intended Android location

Place candidate Windows ASI files in the game's AML data directory:

    <AML Android data directory>/ASI/

The plugin obtains the app-specific directory from AML at runtime; it does not hard-code a package name.

## Build

Requirements:

- Android NDK with ndk-build
- Git
- AML source checkout (the bootstrap script fetches a pinned revision)

    ./scripts/bootstrap-aml-sdk.sh
    ./scripts/build-android.sh

The build script verifies that both expected output filenames are present.

For host-side tests:

    cmake -S . -B build
    cmake --build build
    ctest --test-dir build --output-on-failure

## Initial compatibility limits

- Guest image format: 32-bit x86 PE (IMAGE_FILE_MACHINE_I386, PE32).
- Host plugin ABIs: Android armeabi-v7a and arm64-v8a.
- Base relocation support: IMAGE_REL_BASED_ABSOLUTE and IMAGE_REL_BASED_HIGHLOW.
- PE headers are read-only in guest memory; section read/write/execute permissions are derived from PE section characteristics.
- Exports can be enumerated as named, ordinal-only, or forwarded metadata; host-registered mapped PE modules expose exports through `GetModuleHandleA`/`GetProcAddress`, and forwarders resolve only through already-registered modules or the built `kernel32.dll` thunks, with cycle and 16-hop limits. Imports can be enumerated and bound to registered 32-bit guest addresses or generated trap thunks; only the explicitly listed initial kernel32 API subset has host-side semantics.
- The guest API thunk ABI is a custom `INT 0xF1` trap followed by a cdecl `RET` or stdcall `RET imm16`. The execution backend must implement trap interception and invoke the dispatcher only for registered thunk addresses.
- The guest API dispatcher requires explicit host-registered handlers. It does not automatically provide Windows API functions.
- The guest runtime is an execution contract only. It provides no CPU emulator or instruction decoder.
- PE32+ / x86-64, delay imports, TLS callbacks, exception/unwind registration, activation contexts, and other advanced loader behaviors are not implemented.
- The host can map and register a bounded dependency catalog in dependency-first order. The operation rolls back successfully registered dependencies in reverse order if mapping or registration fails; import binding and DLL entry-point execution remain separate caller-controlled steps.
- After mapping and registration, the host can resolve imports for the root image and all supplied dependencies as one IAT transaction. Every target is validated and every guest IAT slot is snapshotted before writes; guest memory is updated first, and the host image buffers are synchronized only after the full batch succeeds.
- A valid PE file is not necessarily a compatible GTA plugin. Game-specific addresses, calling conventions, hooks, DirectX/RenderWare assumptions, and plugin dependencies require separate compatibility work.

No GTA SA game files or third-party ASI binaries are included.
