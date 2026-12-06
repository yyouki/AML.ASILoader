# x86 emulator backend evaluation

## Requirements

The backend must execute PE32/I386 guest code from a native Android AML plugin on both supported host ABIs:

- `armeabi-v7a` (32-bit ARM host)
- `arm64-v8a` (64-bit ARM host)

It must expose x86-32 register state, execute from controlled guest memory, support memory access faults and execution hooks, stop at a sentinel address, and enforce an instruction/time budget. It must not expose guest pointers as native ARM pointers.

The CPU core is only one component. The project still needs a PE loader lifecycle, a Win32 API subset, and a GTA SA PC API bridge.

## Candidates

### Unicorn Engine 2 — strongest technical fit, license review required

The upstream project describes Unicorn as a multi-architecture CPU emulator with x86 16/32/64-bit support, Android support, and a C API. Its NDK build guide explicitly lists both `armeabi-v7a` and `arm64-v8a`.

The upstream README states that Unicorn is distributed under GPLv2. This repository currently has no top-level LICENSE file, so the project must not vendor, statically link, or distribute a combined build with Unicorn until the project owner has selected and documented a compatible licensing approach.

**Assessment:** technically preferred candidate for M3b, subject to the licensing decision. No Unicorn source or binaries are included by this change.

References:

- https://github.com/unicorn-engine/unicorn
- https://github.com/unicorn-engine/unicorn/blob/master/docs/COMPILE.md
- https://github.com/unicorn-engine/unicorn/blob/master/COPYING

### FEX / FEXCore — not a dual-ABI Android solution

The FEX project FAQ says the full Linux user-mode emulator does not target Android. It notes that FEXCore may be built as a library for Android AArch64, but still carries Linux-environment assumptions in its surrounding execution model. That does not provide an ARMv7 backend for this project's two-ABI requirement.

**Assessment:** not selected as the common backend for ARMv7 and ARM64.

Reference: https://wiki.fex-emu.com/index.php/FAQ

### Box86 — wrong guest operating-system contract

Box86 is a Linux user-space x86 emulator. Its documentation expects a 32-bit host userspace and explains that ARM64 use requires a 32-bit subsystem. That is a different problem from loading a Windows PE DLL and implementing its Win32 imports inside an Android app process.

**Assessment:** not suitable as the direct PE32/Win32 guest backend.

Reference: https://github.com/ptitSeb/box86

### libx86emu — instruction coverage too limited for the target

libx86emu describes itself as a deliberately incomplete emulator aimed at typical firmware blobs. Its README says FPU, MMX, and other instruction-set extensions are not implemented. That is too narrow to promise compatibility with a broad range of Windows ASI plugins.

**Assessment:** useful as a small firmware-oriented emulator, but not selected for general ASI compatibility.

Reference: https://github.com/wfeldt/libx86emu

### QEMU TCG — capable but larger integration surface

QEMU TCG supports x86/i386 and x86_64 guest CPU emulation across supported hosts. It is a viable alternative if direct low-level emulator integration becomes necessary, but integrating the larger QEMU codebase and its execution environment is a heavier route than the focused Unicorn API.

**Assessment:** fallback research candidate, not the first integration target.

Reference: https://www.qemu.org/docs/master/about/emulation.html

## Decision and next steps

1. Keep the CPU backend interface independent of a vendor.
2. Prefer Unicorn Engine 2 for a first M3b prototype because it has explicit x86-32 and Android ARMv7/ARM64 support.
3. Before adding it, decide the top-level project license and check the exact pinned Unicorn revision's license and notices.
4. Implement the adapter behind a build option. Keep it disabled unless the dependency is explicitly supplied.
5. Add adapter tests for register round-trips, guest code execution, memory protection, stop-address handling, instruction budgets, and faults on both Android ABIs.
6. Only after those tests pass should the runtime be connected to PE mapping. Win32 API thunks and the GTA SA bridge remain separate milestones.

A CPU backend alone does not make arbitrary PC ASIs compatible. Plugins that expect Windows APIs, fixed PC executable addresses, DirectX/RenderWare, TLS, or other loader behavior still need separate adapters.
