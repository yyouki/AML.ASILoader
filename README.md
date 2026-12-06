# AML ASI Loader

A native Android Mod Loader (AML) plugin exploring compatibility with original Windows GTA: San Andreas ASI plugins.

The project goal is to run Windows PE32/x86 ASI binaries on GTA: San Andreas Android through a guest compatibility environment. Android loads ARM ELF shared objects, while classic Windows ASI plugins are normally x86 PE DLLs.

## Current status

The AML plugin scans the app-specific ASI/ directory and safely inspects PE32/x86 DLL candidates. The PE32 mapper copies image headers and sections into a bounded 32-bit guest buffer, applies supported HIGHLOW base relocations, and enumerates imports. Imports can be bound to guest thunk addresses supplied by a resolver callback.

The current code does not execute Windows binaries. It does not yet include an x86 CPU backend, a Win32 implementation, or a GTA SA PC API bridge.

See docs/architecture.md for the compatibility boundary and staged plan.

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

For host-side tests:

    cmake -S . -B build
    cmake --build build
    ctest --test-dir build --output-on-failure

## Initial compatibility limits

- Guest image format: 32-bit x86 PE (IMAGE_FILE_MACHINE_I386, PE32).
- Host plugin ABIs: Android armeabi-v7a and arm64-v8a.
- Base relocation support: IMAGE_REL_BASED_ABSOLUTE and IMAGE_REL_BASED_HIGHLOW.
- Imports are enumerated and can be bound to 32-bit guest stubs; no Win32 API implementation is included yet.
- PE32+ / x86-64, delay imports, TLS callbacks, exception/unwind registration, activation contexts, and other advanced loader behaviors are not implemented.
- A valid PE file is not necessarily a compatible GTA plugin. Game-specific addresses, calling conventions, hooks, DirectX/RenderWare assumptions, and plugin dependencies require separate compatibility work.

No GTA SA game files or third-party ASI binaries are included.
