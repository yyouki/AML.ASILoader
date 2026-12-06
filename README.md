# AML ASI Loader

A native Android Mod Loader (AML) plugin exploring compatibility with **original Windows GTA: San Andreas ASI plugins**.

The project goal is to run Windows PE32/x86 `.asi` binaries on GTA: San Andreas Android through a guest compatibility environment. It is not a simple extension-based rename: Android loads ARM ELF shared objects, while classic Windows ASI plugins are normally x86 PE DLLs.

## Current status

This repository is being bootstrapped. The first implementation milestone is a safe PE32/x86 file inspector and an AML plugin that discovers and reports candidate ASI files. It does **not** execute Windows binaries yet.

See [Architecture and roadmap](docs/architecture.md) for the compatibility boundary and staged plan.

## Intended Android location

Place candidate Windows ASI files in the game's AML data directory:

```text
<AML Android data directory>/ASI/
```

The plugin obtains the app-specific directory from AML at runtime; it does not hard-code a package name.

## Build

Requirements:

- Android NDK with `ndk-build`
- Git
- AML source checkout (the bootstrap script fetches a pinned revision)

```sh
./scripts/bootstrap-aml-sdk.sh
./scripts/build-android.sh
```

For host-side parser tests:

```sh
cmake -S . -B build
cmake --build build
ctest --test-dir build --output-on-failure
```

## Important compatibility limits

- The first guest target is **32-bit x86 PE** (`IMAGE_FILE_MACHINE_I386`, PE32).
- PE32+ / x86-64 ASI files are not supported by the initial parser.
- A valid PE file is not necessarily a compatible GTA plugin. Windows API calls, game-specific addresses, calling conventions, hooks, DirectX/RenderWare assumptions, and plugin dependencies require separate compatibility work.
- Android ARM32/ARM64 describes the host plugin ABI; it does not change the guest ASI's x86 instruction set.

No GTA SA game files or third-party ASI binaries are included.
