# x86 execution backend contract

## Status

This document defines the required behavior for an implementation of
`aml_asi::X86ExecutionBackend`. It is a backend integration contract, not an
emulator implementation. The repository currently has no production x86 CPU
emulator connected to the AML plugin.

The guest target is **PE32 / I386 (32-bit x86)**. The native Android plugin is
built for both `armeabi-v7a` and `arm64-v8a`; those are host ABIs, not guest
instruction sets.

The words **MUST**, **MUST NOT**, and **SHOULD** describe requirements for a
backend that is considered conformant.

## 1. Public execution boundary

A backend implements:

```cpp
X86ExecutionResult Execute(
    X86CpuState* cpu,
    X86GuestMemory* memory,
    const X86ExecutionOptions& options);
```

The backend:

- MUST execute guest IA-32 instructions in an emulator or equivalent isolated
  execution engine. It MUST NOT cast guest addresses to native pointers or
  execute guest bytes as native ARM code.
- MUST reject invalid input state without dereferencing null pointers.
- MUST preserve the 32-bit guest address space. Guest EIP, ESP, register values,
  and memory addresses remain guest values even when the host process is
  64-bit.
- MUST enforce `instruction_limit`; it MUST NOT silently treat a zero budget
  as unlimited.
- MUST stop before fetching an instruction at `stop_address`. Reaching that
  address is reported as `StopAddressReached`, not as a guest execution fault.
- MUST report the number of executed instructions and MUST count a handled
  `INT imm8` instruction toward the instruction budget.
- MUST copy the final guest general-purpose register state, EIP, and EFLAGS
  back to `X86CpuState` after guest execution has begun.

The backend MUST NOT report successful sentinel completion when it stopped for
an instruction limit, memory fault, unsupported instruction, unhandled
interrupt, or internal backend error.

## 2. Result status mapping

Use the existing `X86ExecutionStatus` values consistently:

| Status | Required meaning |
| --- | --- |
| `StopAddressReached` | The next instruction address equals `stop_address`; that instruction was not fetched or executed. |
| `InstructionLimit` | The instruction budget was exhausted before reaching the stop address. |
| `MemoryFault` | A guest instruction attempted an unmapped or disallowed memory access. |
| `UnsupportedInstruction` | The guest instruction is not supported by the selected engine/configuration. |
| `InvalidState` | The CPU state or execution arguments are invalid for starting execution. |
| `BackendUnavailable` | The selected engine is not available or could not be initialized. |
| `BackendError` | An unexpected engine or adapter failure occurred. |
| `SoftwareInterruptUnhandled` | No handler accepted an encountered `INT imm8` instruction. |

A backend MUST NOT turn an unsupported instruction or guest memory violation
into a successful return. It SHOULD preserve a useful fault address whenever
the engine provides one. The public result currently defines
`fault_address` specifically for an unhandled software interrupt; changing
that field's meaning requires a deliberate API change.

## 3. Guest memory isolation and synchronization

`X86GuestMemory` is the authority for guest memory contents, mappings, and
permissions. The emulator's memory is a private execution copy, not a native
alias of the guest address space.

A backend MUST use the guest-memory API:

- `BuildPageMapPlan()` to obtain the sorted 4 KiB page plan.
- `GetRegionInfo()` and `CopyRegionBytesForBackend()` to inspect region
  metadata and initialize emulator-owned memory.
- `WriteRegionBytesFromBackend()` to copy guest writes back into the
  authoritative memory model.

A backend MUST NOT expose internal `X86GuestMemory` storage or retain pointers
into it. Emulator memory pages MUST be owned by the backend and MUST be
discarded when the execution context is released.

### Page permissions

The page plan combines byte-granular guest regions into 4 KiB pages. Its
permissions are the union of the intersecting regions' permissions.

When a page has `requires_access_validation == true`, a backend MUST validate
each guest access against the exact address range and access type in
`X86GuestMemory`. Page-level permissions alone are insufficient: a page can
contain unmapped holes or ranges with different permissions.

A backend MUST NOT widen permissions to make a page map convenient. It MUST
reject a layout it cannot enforce safely. In particular:

- instruction fetches require execute permission;
- guest reads require read permission;
- guest writes require write permission;
- page padding outside mapped guest ranges is not guest memory;
- crossing a region or page boundary requires validation of the complete
  access range.

### Write-back

Writes made by the emulator MUST be synchronized through
`WriteRegionBytesFromBackend()`, which checks guest write permissions and
bounds. A backend MUST NOT copy an entire rounded emulator page over guest
memory: that could overwrite padding, read-only regions, or neighboring
regions. If synchronization fails, execution MUST be reported as failed; the
backend MUST NOT report successful completion with silently lost or
unauthorized guest writes.

## 4. Software interrupt hook

The runtime uses an `X86SoftwareInterruptHandler` for selected guest
`INT imm8` instructions, including the project's private `INT 0xF1` thunk
mechanism.

Before invoking the callback, the backend MUST:

1. publish all current guest general-purpose registers, EFLAGS, and the
   instruction pointer in `X86CpuState`;
2. pass the address of the `INT imm8` instruction as
   `instruction_address`;
3. set `eip_after_instruction` to the address immediately after the
   two-byte instruction;
4. count the interrupt instruction toward the instruction budget.

If the callback returns `true`, the backend MUST resume using the modified
`X86CpuState`. If it returns `false`, the backend MUST stop with
`SoftwareInterruptUnhandled`, set `fault_address` to the interrupt
instruction address, and set `interrupt_vector` to the vector. It MUST NOT
fall through to native host interrupt handling or execute an unrelated
emulated interrupt service.

## 5. DLL entry-point call context

`RunPe32DllMain()` owns the Windows x86 stdcall call-frame setup and delegates
instruction execution to the backend. At guest entry, the stack contains:

| Stack offset | Value |
| --- | --- |
| `[ESP]` | Return sentinel |
| `[ESP + 4]` | DLL image base (`hinstDLL`) |
| `[ESP + 8]` | `DLL_PROCESS_ATTACH` or `DLL_PROCESS_DETACH` |
| `[ESP + 12]` | Reserved value |

The backend MUST execute the guest code with the supplied CPU state and guest
memory. It MUST stop at the supplied return sentinel without fetching from
that address. The caller interprets the return value and lifecycle result;
the backend MUST NOT decide whether a DLL attach is accepted.

## 6. Current capability boundary

The current `X86CpuState` exposes EAX, EBX, ECX, EDX, ESI, EDI, EBP,
ESP, EIP, EFLAGS, and cached state for the CS, DS, ES, FS, GS, and SS
segment registers. Each segment state carries its selector, effective base,
effective byte limit, and descriptor access/flag bits. Callers can seed these
values through `DllMainCallOptions::initial_segments`, allowing a future
backend to receive a prepared flat address space and an FS/GS base.

This is state transport only. The current runtime does **not** implement
descriptor-table lookup, segment loading, privilege checks, GDT/LDT/IDT
management, or Windows TEB/TLS allocation and initialization. It also does not
model x87/FPU state, MMX/SSE state, CPUID feature policy, or the complete
Windows thread environment. A concrete backend must define and test how it
consumes the segment cache state; the presence of these fields does not itself
provide segment emulation or Windows TLS support.

Consequently, this API is not yet sufficient to claim broad compatibility with
arbitrary Windows ASI plugins. Many plugins can depend on segment-based thread
state, TLS, structured exception handling, floating-point or SIMD instructions,
or particular CPU features. Those capabilities require separate runtime work
and engine-specific tests before they can be advertised.

Likewise, a CPU backend does not implement the Windows loader, the complete
Win32 API, DirectX, RenderWare, or the GTA San Andreas PC plugin API. Those are
separate compatibility layers.

Consequently, the existing contract is not sufficient to claim broad
compatibility with arbitrary Windows ASI plugins. Many plugins can depend on
segment-based thread state, TLS, structured exception handling, floating-point
or SIMD instructions, or particular CPU features. Those capabilities require
separate API and runtime work, plus engine-specific tests, before they can be
advertised.

Likewise, a CPU backend does not implement the Windows loader, the complete
Win32 API, DirectX, RenderWare, or the GTA San Andreas PC plugin API. Those are
separate compatibility layers.

## 7. Backend conformance test matrix

A concrete backend MUST pass the same deterministic test vectors on Android
`armeabi-v7a` and `arm64-v8a` before it can be enabled in production:

| Area | Required test |
| --- | --- |
| Register state | Initialize and read back every register currently represented by `X86CpuState`. |
| Basic execution | Execute a small known instruction sequence and verify its result and instruction count. |
| Stop sentinel | Stop before fetching the sentinel instruction. |
| Instruction budget | Stop at the configured budget without executing additional instructions. |
| Stack and control flow | Verify 32-bit stack operations, CALL, and RET within mapped guest memory. |
| Memory access | Verify readable, writable, and executable permissions independently. |
| Access boundaries | Reject holes, mixed-permission pages, out-of-range accesses, and accesses crossing a disallowed boundary. |
| Write-back | Synchronize valid guest writes and reject writes to read-only or unmapped memory. |
| Software interrupts | Verify callback register publication, post-instruction EIP, callback state updates, unhandled vectors, and budget accounting. |
| Failure reporting | Distinguish memory faults, unsupported instructions, invalid state, unavailable engine, and unexpected backend errors. |
| Build integration | Build and run the host test suite; build the native AML plugin for both Android ABIs. |

Tests MUST use small controlled instruction fixtures, not third-party ASI
binaries. A passing conformance suite demonstrates that the adapter obeys this
interface; it does not demonstrate complete Windows or GTA SA compatibility.

## 8. Dependency and release gate

No emulator dependency is approved by this document. Before adding an engine,
the repository MUST record:

- the exact upstream project and pinned version or commit;
- its license and the project's distribution compatibility decision;
- Android NDK build evidence for both supported host ABIs;
- the engine configuration required for 32-bit x86 guest execution;
- the memory-hook and instruction-hook behavior used to enforce this contract;
- the known unsupported CPU features and instruction classes.

Until those checks and the conformance tests pass, the production AML plugin
MUST continue to treat Windows PE32 files as inspected candidates, not as
executable plugins.
