# x86 emulator backend evaluation

## Requirements

The backend must execute PE32/I386 guest code from a native Android AML plugin on both supported host ABIs:

- `armeabi-v7a` (32-bit ARM host)
- `arm64-v8a` (64-bit ARM host)

It must expose x86-32 register state, execute from controlled guest memory, support memory access faults and execution hooks, stop at a sentinel address, and enforce an instruction/time budget. It must not expose guest pointers as native ARM pointers.

The CPU core is only one component. The project still needs a PE loader lifecycle, a Win32 API subset, and a GTA SA PC API bridge.

## Candidates

### Unicorn Engine 2 — closest CPU-core fit, GPLv2

Unicorn provides x86 16/32/64 execution modes and a C API. Its NDK build documentation explicitly lists both `armeabi-v7a` and `arm64-v8a`, which matches the host ABI requirement for this project.

The official Unicorn COPYING file is GNU GPL version 2. This repository currently has no top-level LICENSE file. A combined distributed plugin that links Unicorn must not be treated as license-neutral; the project owner must decide whether to adopt a compatible GPLv2 distribution model before bundling or distributing it.

**Assessment:** technically the closest fit for the current PE32/I386 guest target. Do not vendor or link it until the project's licensing choice is documented.

References:

- https://github.com/unicorn-engine/unicorn
- https://github.com/unicorn-engine/unicorn/blob/master/docs/COMPILE.md
- https://github.com/unicorn-engine/unicorn/blob/master/COPYING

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
2. Treat Unicorn Engine 2 as the most direct CPU-core API candidate only if the project accepts a GPLv2-compatible distribution model.
3. Evaluate Bochs as an LGPL alternative, but budget for a deeper adaptation of its simulator and memory internals rather than a thin library adapter.
4. Do not use FEXCore as the shared implementation for both ABIs: its documented core target is x86-64 guest on AArch64 host, not PE32/I386 on ARMv7 and ARM64.
5. Do not use Box86 as a drop-in PE DLL engine; it targets Linux x86 userspace and requires the relevant 32-bit Linux userspace.
6. Keep the emulator dependency out of the plugin until the exact dependency version, build process, notices, and project license have been decided.
7. Once a backend is selected, implement it behind the existing `X86ExecutionBackend` interface and test register round-trips, PE guest execution, section memory protection, stop-address handling, instruction budgets, and guest faults on both Android ABIs.

A CPU backend alone does not make arbitrary PC ASIs compatible. Plugins that expect Windows APIs, fixed PC executable addresses, DirectX/RenderWare, TLS, or other loader behavior still need separate adapters.
