# x86 emulator backend evaluation

## Requirements

The backend must execute PE32/I386 guest code from a native Android AML plugin on both supported host ABIs:

- `armeabi-v7a` (32-bit ARM host)
- `arm64-v8a` (64-bit ARM host)

It must expose x86-32 register state, execute from controlled guest memory, support memory access faults and execution hooks, stop at a sentinel address, and enforce an instruction/time budget. It must not expose guest pointers as native ARM pointers.

The CPU core is only one component. The project still needs a PE loader lifecycle, a Win32 API subset, and a GTA SA PC API bridge.


The normative adapter requirements and conformance matrix are maintained in [the x86 execution backend contract](x86-execution-backend-contract.md). This contract clarifies the current API boundary; it does not select or integrate an emulator.

## Candidates

### Unicorn Engine 2.1.4 — best technical fit, GPLv2 integration gate

The current upstream release listing identifies **2.1.4** as the latest release reviewed for this checkpoint. Its upstream README lists x86 16/32/64 execution modes, confirms Android support, and identifies the project as GPLv2. The upstream NDK guide explicitly lists both `armeabi-v7a` and `arm64-v8a`, matching this repository's two host ABIs.

The engine is a C API and is a significantly cleaner CPU-core integration target than embedding a complete PC emulator. The exact candidate should be pinned to tag `2.1.4`, not a moving branch.

**Licensing gate:** the upstream project is distributed under GPLv2. This repository currently has no top-level `LICENSE` file. Do not vendor, link, or ship Unicorn as part of the AML plugin until the repository owner chooses and documents a compatible project distribution license. The public C header having its own notice does not change the license stated for the Unicorn project as a whole.

**Assessment:** technically preferred for the PE32/I386 guest on both Android ABIs, but blocked from production integration until the licensing decision is made.

References:

- https://github.com/unicorn-engine/unicorn/tree/2.1.4
- https://github.com/unicorn-engine/unicorn/blob/2.1.4/README.md
- https://github.com/unicorn-engine/unicorn/blob/2.1.4/docs/COMPILE.md
- https://github.com/unicorn-engine/unicorn/blob/2.1.4/COPYING
- https://github.com/unicorn-engine/unicorn/blob/master/include/unicorn/unicorn.h

### Proposed Unicorn adapter design (not implemented)

The existing `X86ExecutionBackend` remains vendor-neutral. If Unicorn is approved, the adapter should:

1. Open `UC_ARCH_X86` in `UC_MODE_32` and explicitly translate the project's 32-bit general registers, EIP, ESP, and EFLAGS to and from Unicorn registers.
2. Create emulator-owned memory pages from `GetRegionInfo()` and `CopyRegionBytesForBackend()`. Copy writable guest data back only after a successful execution through `WriteRegionBytesFromBackend()`.
3. Use `uc_mem_map` protections derived from the guest region permissions. Unicorn requires each mapped base address to be 4 KiB aligned and each mapping size to be a multiple of 4 KiB; the adapter must not assume the byte-granular guest regions already meet those constraints.
4. Validate exact guest byte ranges and permissions during execution. Page rounding can expose padding bytes or cause two byte-granular regions to share one emulator page. Hooks and a precomputed page plan must reject out-of-region accesses and permission conflicts; silently widening guest permissions is not acceptable.
5. Pass the existing stop sentinel and instruction budget to the execution API. Distinguish sentinel completion, instruction-limit exhaustion, invalid instructions, and memory faults.
6. Add controlled x86-32 fixtures for register round-trips, stack/RET behavior, memory reads and writes, read-only violations, unmapped access, stop-address handling, and instruction limits. Run the same fixtures using Android ARMv7 and ARM64 builds.

The snapshot and write-back methods plus the page-map planner added to `X86GuestMemory` are synchronization and planning primitives for such a backend; they do not themselves provide CPU emulation. The backend must install precise memory-access validation for every page flagged by the plan. No emulator dependency or code is added by this documentation plan.

### FEXCore — MIT, but wrong guest/host architecture pair

FEXCore is an MIT-licensed x86 emulation core. Its upstream README currently describes the core as an x86-64 userspace emulator targeting AArch64, specifically ARMv8.1 or newer. That does not match this project's PE32/I386 guest and does not supply an ARMv7 host implementation.

**Assessment:** licensing is permissive, but the current core's architecture target does not satisfy the two-ABI PE32 requirement.

References:

- https://github.com/FEX-Emu/FEX
- https://github.com/FEX-Emu/FEX/blob/main/LICENSE
- https://github.com/FEX-Emu/FEX/blob/main/FEXCore/Readme.md

### Box86 — MIT, but Linux ELF rather than Windows PE

Box86 is an MIT-licensed Linux userspace x86 emulator. Its documentation says it targets x86 Linux programs and requires a 32-bit ARM userspace; ARM64 systems need a 32-bit subsystem for Box86. It does not provide the Windows PE loader or Win32 API environment needed by ASI DLLs.

**Assessment:** useful in Linux compatibility stacks, not a direct PE32/Win32 backend for an AML plugin.

References:

- https://github.com/ptitSeb/box86
- https://github.com/ptitSeb/box86/blob/master/LICENSE
- https://github.com/ptitSeb/box86/blob/master/docs/README.md

### Boxedwine — Windows x86 stack, GPLv2 and large integration surface

Boxedwine aims to run 32-bit Windows programs by combining Wine with emulated CPU and Linux-kernel facilities. Its repository specifies GPLv2 and describes multi-platform support, but it is a full compatibility stack rather than a small CPU core intended to be embedded in an Android game process.

**Assessment:** relevant as a reference for how a full Windows-on-non-Windows stack is assembled, but it is not a low-friction AML library and carries GPLv2 considerations.

Reference: https://github.com/danoon2/Boxedwine

### Bochs — LGPL, IA-32-capable, but PC-emulator integration is heavy

Bochs is a portable IA-32 PC emulator written in C++. The official manual states that the project is distributed under the GNU LGPL (source files may carry their own compatible license notices). The official FAQ describes only minimal Android support through a special SDL setup and notes that Android ports also exist outside the main project.

The Android build scripts in an older third-party port enumerate both `armeabi-v7a` and `arm64-v8a`, so Android compilation has been demonstrated in a full emulator application. That does not establish a maintained, drop-in CPU-core API for an AML plugin. The standard Bochs startup path initializes simulator hardware and then enters `BX_CPU(0)->cpu_loop()`; embedding only that CPU loop would require adapting Bochs memory, CPU, simulator, and instrumentation internals rather than linking a small stable C API.

**Assessment:** worth a technical prototype if LGPL is preferred, but significantly more invasive than Unicorn. Do not assume the old Android port is a maintained upstream integration or that an isolated Bochs CPU core can be embedded without a fork.

References:

- https://bochs.sourceforge.io/doc/docbook/user/license.html
- https://bochs.sourceforge.io/doc/docbook/user/faq.html
- https://github.com/bochs-emu/Bochs
- https://github.com/lubomyr/bochs
- https://github.com/PSP-Archive/Bochs-PSP/blob/main/main.cc

### libx86emu — narrow instruction coverage

libx86emu describes itself as a deliberately incomplete emulator aimed at typical firmware blobs. Its README says FPU, MMX, and other instruction-set extensions are not implemented. That is too narrow to promise compatibility with a broad range of Windows ASI plugins.

**Assessment:** useful for firmware-oriented tasks, not selected for general ASI compatibility.

Reference: https://github.com/wfeldt/libx86emu

### QEMU TCG — capable but large integration surface

QEMU TCG supports x86/i386 and x86_64 guest CPU emulation across supported hosts. It is a viable alternative if direct low-level emulator integration becomes necessary, but integrating the larger QEMU codebase and its execution environment is heavier than a focused CPU-core API.

**Assessment:** fallback research candidate, not the first integration target.

References:

- https://www.qemu.org/docs/master/about/emulation.html
- https://qemu-project.gitlab.io/qemu/about/build-platforms.html

## Decision and next steps

1. Keep the CPU backend interface independent of a vendor.
2. Pin the leading technical candidate to Unicorn Engine 2.1.4, but do not integrate it until the repository owner documents a project license compatible with its GPLv2 distribution.
3. If GPLv2 is not acceptable, prototype Bochs as an LGPL alternative and budget for a deeper adaptation of simulator, CPU, and memory internals.
4. Do not use FEXCore as the shared implementation for both ABIs: its documented core target is x86-64 guest on AArch64 host, not PE32/I386 on ARMv7 and ARM64.
5. Do not use Box86 as a drop-in PE DLL engine; it targets Linux x86 userspace and requires the relevant 32-bit Linux userspace.
6. Preserve exact guest byte-level permissions when adapting memory to an emulator with page-granular mappings; reject unsupported page layouts rather than widening access silently.
7. Once a backend is approved, implement it behind the existing `X86ExecutionBackend` interface and test register round-trips, PE guest execution, section memory protection, stop-address handling, instruction budgets, and guest faults on both Android ABIs.

A CPU backend alone does not make arbitrary PC ASIs compatible. Plugins that expect Windows APIs, fixed PC executable addresses, DirectX/RenderWare, TLS, or other loader behavior still need separate adapters.

### Cpueaxh — MIT, but currently x86-64-focused and Windows-toolchain-oriented

Cpueaxh is a small, dependency-free CPU emulation project that publishes an MIT license and a C/C++ interface. Its current README describes an x86-64 execution core, common x64 instruction extensions, and a development/build workflow centered on Windows and Visual Studio 2022. It does not establish support for the required 32-bit x86 guest mode or Android NDK builds on both ARM ABIs.

**Assessment:** do not select it as the PE32/I386 backend based on its current documented feature set. Re-evaluate only if upstream adds a documented 32-bit guest mode and reproducible Android ARMv7/ARM64 builds.

Reference: https://github.com/saileaxh/cpueaxh

### v86 — BSD-2-Clause, but browser-oriented

v86 is an x86 PC emulator implemented for browser environments using JavaScript and WebAssembly. Its BSD-2-Clause license is permissive, but its architecture and integration surface are aimed at browser execution rather than a native Android AML plugin. It also models a PC environment, while this project needs a controlled in-process PE32 guest CPU core with explicit memory and interrupt hooks.

**Assessment:** useful as an educational/reference implementation, not a drop-in native AML backend.

Reference: https://github.com/copy/v86

