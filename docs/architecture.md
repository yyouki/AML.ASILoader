# Architecture and roadmap

## Goal

Load original Windows GTA: San Andreas ASI plugins in the Android GTA: SA process through an AML plugin. The Android plugin itself is an ARM ELF shared library; the target ASI remains a Windows PE DLL and will execute only inside a guest environment that is still under development.

## Android plugin outputs

The AML host plugin is built under the following exact filenames:

- `armeabi-v7a`: `libAsiLoader.so`
- `arm64-v8a`: `libAsiLoader64.so`

These ARM ELF filenames are independent of the PE32/x86 guest image format.

## Two execution domains

- **Host:** Android process, ARMv7 or ARM64, entered through AML's native plugin lifecycle.
- **Guest:** Windows PE32/x86 address space, with x86 registers, protected guest memory, Windows calling conventions, imported API stubs, and a controlled execution loop.

A host dlopen() cannot load a Windows PE file. Renaming .asi to .so does not change its format or machine code. CPU emulation alone also does not provide the Windows loader, Win32 APIs, or GTA SA PC APIs.

## Current implementation

1. AML invokes OnModLoad().
2. The plugin resolves the per-game Android data directory through IAML::GetAndroidDataPath().
3. It creates and scans the ASI/ directory.
4. Candidate files are read with a 128 MiB limit; symlinks are rejected.
5. The PE parser validates DOS/PE signatures, I386 machine type, PE32 optional-header format, DLL characteristics, data-directory bounds, section-table bounds, image/header sizes, and section ranges.
6. The PE mapper allocates a bounded byte vector representing guest memory, copies headers and raw section data to their RVAs, and zero-fills virtual tails.
7. HIGHLOW base relocations are applied when the guest base differs from the preferred base. Unsupported relocation types are rejected when relocation is needed.
8. Import descriptors and name/ordinal thunks are enumerated. A caller-supplied resolver can write 32-bit guest thunk addresses into the IAT. The PE export directory is also parsed into bounded name/ordinal records; ordinal-only exports and forwarded-export strings are retained as metadata, but forwarding is not resolved.
9. The runtime can map the PE headers and sections into separate guest memory regions. Headers are read-only; section permissions are derived from PE memory characteristics. Overlapping or malformed regions fail, and any regions already mapped for the image are rolled back.
10. The runtime layer defines the x86 register state and a backend interface with an explicit instruction budget, stop address, and optional software-interrupt callback. Guest memory exposes immutable region metadata, bounded instruction fetching that enforces execute permission, bounded region snapshots for initializing backend-owned emulator memory, bounded write-back that requires guest write permission, and a sorted 4 KiB page-map plan that flags partial-coverage or mixed-permission pages for exact access validation; no native host pointers are exposed.
11. The DLL entry-point runner prepares the Windows x86 stdcall frame for DllMain(hinstDLL, DLL_PROCESS_ATTACH, nullptr), forwards the optional software-interrupt callback to the backend, and propagates an unhandled interrupt's address and vector. It requires an executable guest entry point and accepts the DLL only when the backend returns to the sentinel with a nonzero EAX result and the expected post-stdcall stack pointer.
12. The guest API thunk table builds read/execute-only x86 stubs beginning with the private software-interrupt vector `INT 0xF1`. Each stub ends with `RET` (cdecl) or `RET imm16` (stdcall), followed by `UD2` guard padding. A backend reports the post-instruction EIP to the callback, which can dispatch the registered API and resume at the thunk's return instruction. The table can bind PE imports to these generated guest addresses.
13. The guest API dispatcher validates the registered trap instruction, post-trap EIP, call stack, and executable return address. A handler receives bounded guest memory access, can safely copy NUL-terminated ANSI byte strings or UTF-16LE strings with a 32,768-code-unit maximum (including terminator), and returns a 32-bit value through EAX; EIP/ESP are preserved so the generated RET applies cdecl/stdcall cleanup. Failed, missing, or throwing handlers are reported without changing EAX.
14. The initial backend-neutral `kernel32.dll` subset registers `GetLastError`, `SetLastError`, `lstrlenA`, and `lstrlenW` with exact x86 stdcall metadata. Last-error state is held by a per-guest-thread context. String lengths are calculated from bounded, permission-checked guest ANSI or UTF-16LE copies; invalid guest strings fail the API handler without committing EAX. Registration requires fresh thunk and dispatcher tables and is not yet invoked by the AML plugin.
15. The process/thread API subset adds `GetCurrentProcessId`, `GetCurrentThreadId`, the current-process/current-thread pseudo-handles, `GetTickCount`, and `IsDebuggerPresent`. Process IDs, thread IDs, and debugger state are supplied by explicit host-owned contexts. `GetTickCount` uses a monotonic counter whose epoch begins when the guest process context is created; it is not the Android device uptime or a claim of full Windows system-time emulation. Each dispatcher registration is bound to one `Win32ThreadContext`; a future multi-thread runtime must create or select the corresponding thread context for each guest thread.
16. The `kernel32.dll` HMODULE remains the guest thunk-table base. A bounded guest module registry can also register a PE image after the host maps it into `X86GuestMemory`; its HMODULE is the guest image base. `GetProcAddress` returns `guest_base + export_RVA` for a named or low-word ordinal export, and returns the registered thunk address for `kernel32.dll`. Module names are ASCII case-insensitive; export names are case-sensitive. Export metadata is copied into the registry, module image ranges cannot overlap, and the host must unregister a module before unmapping it. Registration validates PE32/I386 DLL identity, already-mapped headers and export targets, printable ASCII names, and caps the registry at 256 modules, 256 MiB per image, 16,384 exports per image, and 65,536 combined export records/names. Forwarded exports return procedure-not-found until a forwarder resolver exists. The main executable, `LoadLibraryA`, `FreeLibrary`, and automatic module discovery remain unsupported.
17. The restricted `VirtualAlloc`/`VirtualFree`/`VirtualProtect`/`VirtualQuery` subset manages zero-initialized page-rounded regions from a guest-only arena, with 64 KiB allocation-base alignment and a 64 MiB per-allocation cap. It supports `MEM_RESERVE | MEM_COMMIT` as one operation and `MEM_RELEASE` for an exact allocation base with zero size. `VirtualProtect` rounds byte ranges to 4 KiB pages, is restricted to a single allocation owned by this arena, and returns the prior protection of the first affected page. Its output pointer must be mapped readable/writable guest memory outside the pages being changed. Protection changes split guest-memory regions while preserving bytes, and release removes all split regions belonging to the original allocation. `VirtualQuery` reports committed private regions within tracked allocations using the 28-byte x86 `MEMORY_BASIC_INFORMATION` layout; adjacent regions with identical protection are coalesced, the original allocation protection is retained, and query output is written only to a validated writable guest buffer. It does not enumerate free address space or unrelated PE image/stack mappings. Supported protection values map to guest read/write/execute permissions. Requested fixed addresses, separate reserve/commit, decommit, allocation modifiers, and guard-page semantics remain unsupported. All mappings exist only in `X86GuestMemory`; no Android host virtual memory is allocated or protected by these APIs.
18. The `DispatchGuestApiSoftwareInterrupt` adapter connects the generic runtime callback to `GuestApiDispatcher` and preserves the full dispatch result in caller-owned context. An unhandled callback returns control to the backend as `SoftwareInterruptUnhandled`; the runner does not claim DLL success.
19. No concrete CPU backend is implemented, and no GTA SA PC API bridge is implemented. The AML plugin does not invoke the guest runtime and still performs inspection only.

## Compatibility roadmap

| Stage | Scope | Exit condition |
|---|---|---|
| M0 | AML plugin scaffold, pinned SDK, Android ABIs, CI | Host parser tests pass and Android libraries build |
| M1 | PE32/x86 static parser | Valid and malformed PE fixtures are distinguished safely |
| M2 | PE32 guest image mapper, import metadata, and export enumeration | Tests verify mapping, HIGHLOW relocation, import binding, and safe named/ordinal/forwarder export parsing |
| M3a | Guest memory mapping and runtime contract | Host tests verify per-section permissions, overlap rollback, memory boundaries, stdcall frame, return sentinel, stack cleanup, and failure reporting |
| M3b | Concrete x86 CPU backend | A controlled test DLL reaches and returns from its entry point under an instruction budget |
| M4 | Minimal Win32 API layer | A test DLL can use a documented subset of kernel32 APIs |
| M5 | GTA SA compatibility bridge | A deliberately small ASI test can call a documented game API adapter |
| M6 | Compatibility catalog | Individual real-world ASIs are tested and limitations are recorded |

## Design constraints

- Android ABIs (armeabi-v7a, arm64-v8a) are host architectures. The first Windows guest target is PE32/I386 on both hosts.
- PE32+ / x86-64 is rejected.
- The mapper parses export names, ordinals, and forwarder strings. The host-managed guest module registry can resolve non-forwarded exports for explicitly registered mapped PE images, but it does not resolve forwarded exports or dynamically load modules. It intentionally does not implement delay imports, TLS callbacks, exception registration, activation contexts, or every Windows loader behavior.
- Plugins that patch fixed PC addresses, expect the PC executable's memory layout, use Direct3D, or depend on unavailable Windows services need additional adapters and may remain incompatible.
- Each ASI is untrusted input. Parsing and future execution must enforce size limits, bounds checks, timeouts, and explicit unsupported-feature errors.
- Guest memory regions are checked for 32-bit overflow and overlap. Reads and writes require explicit permissions; guest code must not be cast to host pointers.
- The image mapping helper derives read/write/execute access from PE section flags and rolls back all sections it mapped when a later mapping fails.
- CPU adapters can enumerate mapped guest regions, copy bounded region snapshots into emulator-owned buffers, fetch x86 instruction bytes through a permission-checked API, and build a sorted 4 KiB page-map plan. Each page carries the union of intersecting guest permissions; pages with holes or mixed permission ranges require exact per-access validation using the guest-memory API. Backend write-back is restricted to the selected region and goes through the normal guest write-permission checks. These methods do not expose native host pointers to guest storage.
- The DllMain runner uses the Windows x86 stdcall layout. A backend must stop at the unmapped return sentinel, enforce the configured instruction budget, and report faults rather than continuing into arbitrary host memory.
- The custom `INT 0xF1` API trap is not a Windows interrupt handler or a real Win32 implementation. A backend must stop before native interrupt semantics, publish the full guest CPU state with EIP immediately after the two-byte instruction, and invoke the configured callback. The callback returns true only after a registered thunk is dispatched; false must stop execution with `SoftwareInterruptUnhandled` and must not fall through to host interrupt handling. After a successful callback, the backend must reload guest registers from `X86CpuState` and resume at the thunk's `RET` instruction. The trap instruction counts toward the instruction budget. Thunks are read/execute-only, and the guest cannot rewrite them.
- Imported names and ordinals can be matched by a bounded guest API registry. DLL module names use ASCII case-insensitive matching; imported function names are case-sensitive. Duplicate symbols cannot be rebound to a different address, and unknown imports fail resolution. The registry and thunk table do not store guest-supplied host pointers.
- Guest API handlers are trusted native callbacks registered by the host plugin before guest execution. The guest cannot register handlers or supply callback addresses. Handler contexts expose bounded guest-memory copies (up to 1 MiB per operation) and validate guest permissions. NUL-terminated ANSI byte strings and UTF-16LE strings can be copied only within an explicit code-unit bound; no implicit code-page conversion or Unicode normalization is performed. Dispatch does not change EIP/ESP; the generated return instruction retains responsibility for caller/callee cleanup.
- The current `kernel32.dll` subset explicitly implements `GetLastError`, `SetLastError`, `lstrlenA`, `lstrlenW`, `GetCurrentProcessId`, `GetCurrentThreadId`, `GetCurrentProcess`, `GetCurrentThread`, `GetTickCount`, `IsDebuggerPresent`, `GetModuleHandleA`, and `GetProcAddress`, plus restricted `VirtualAlloc`/`VirtualFree`/`VirtualProtect`/`VirtualQuery`. A `Win32ThreadContext` belongs to one guest thread; a `Win32ProcessContext` belongs to the guest process; a `Win32VirtualMemoryContext` owns one guest-memory arena; a `Win32ModuleContext` binds the built thunk table to the guest thread and owns copied metadata for host-registered PE modules. The host registers an image only after mapping it into guest memory and unregisters it before unmapping the image. All contexts must outlive their registered handlers. The virtual-memory APIs operate exclusively on guest memory, support only the documented subset flags, and do not allocate host memory. `VirtualQuery` enumerates committed regions only within the allocation records owned by its context; it does not model the process-wide free-address map. The registrar requires newly constructed, empty thunk and dispatcher tables. The module context must reference the same thunk table and guest-thread context passed to the registrar. Unsupported APIs and API-set DLL aliases are not silently substituted.
- The runtime layer does not decide how host API thunks are implemented. See [emulator backend evaluation](emulator-backend-evaluation.md) before selecting a CPU backend. The current leading technical candidate is Unicorn 2.1.4, but integration is gated on a documented project license compatible with its GPLv2 distribution.

## Reference SDK

The AML plugin interface is fetched from the official RusJJ/AndroidModLoader repository at a pinned commit by scripts/bootstrap-aml-sdk.sh. Its template_of_mod is used as the integration reference. The project does not patch AML itself.
