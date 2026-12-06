# Architecture and roadmap

## Goal

Load original Windows GTA: San Andreas ASI plugins in the Android GTA: SA process through an AML plugin. The Android plugin itself is an ARM ELF shared library; the target ASI remains a Windows PE DLL and must execute in a separate guest environment.

## Two execution domains

- **Host:** Android process, ARMv7 or ARM64, entered through AML's native plugin lifecycle.
- **Guest:** Windows PE32/x86 address space, with x86 registers, guest memory, Windows calling conventions, imported API stubs, and a controlled execution loop.

A host dlopen() cannot load a Windows PE file. Renaming .asi to .so does not change its format or machine code. Likewise, CPU emulation alone does not provide the Windows loader, Win32 APIs, or GTA SA PC APIs.

## Current implementation

The current milestone is intentionally limited to safe discovery and static validation:

1. AML invokes OnModLoad().
2. The plugin resolves the per-game Android data directory through IAML::GetAndroidDataPath().
3. It creates and scans the ASI/ directory.
4. Candidate files are read with a 128 MiB limit and symlinks are rejected.
5. The PE parser validates DOS/PE signatures, I386 machine type, PE32 optional-header format, DLL characteristics, section-table bounds, image/header sizes, and section ranges.
6. No candidate code is mapped or executed.

## Compatibility roadmap

| Stage | Scope | Exit condition |
|---|---|---|
| M0 | AML plugin scaffold, pinned SDK, Android ABIs, CI | Host parser tests pass and Android libraries build |
| M1 | PE32/x86 static parser | Valid and malformed PE fixtures are distinguished safely |
| M2 | Guest address space and PE mapper | A test DLL's headers/sections/relocations/import metadata are mapped in an isolated x86 guest |
| M3 | x86 CPU backend | A controlled test DLL reaches and returns from its entry point |
| M4 | Minimal Win32 API layer | A test DLL can use a documented subset of kernel32 APIs |
| M5 | GTA SA compatibility bridge | A deliberately small ASI test can call a documented game API adapter |
| M6 | Compatibility catalog | Individual real-world ASIs are tested and limitations are recorded |

## Design constraints

- Android ABIs (armeabi-v7a, arm64-v8a) are host architectures. The first Windows guest target is PE32/I386 on both hosts.
- PE32+ / x86-64 is rejected by the initial parser.
- Plugins that patch fixed PC addresses, expect the PC executable's memory layout, use Direct3D, or depend on unavailable Windows services need additional adapters and may remain incompatible.
- Each ASI is untrusted input. Parsing and future execution must enforce size limits, bounds checks, timeouts, and explicit unsupported-feature errors.
- The emulator backend is not vendored or linked yet. Unicorn is GPL-2.0; adopting it requires a deliberate project-wide distribution/licensing decision or a separately packaged compatible architecture. See the upstream Unicorn license at https://github.com/unicorn-engine/unicorn/blob/master/COPYING.

## Reference SDK

The AML plugin interface is fetched from the official RusJJ/AndroidModLoader repository at a pinned commit by scripts/bootstrap-aml-sdk.sh. Its template_of_mod is used as the integration reference. The project does not patch AML itself.
