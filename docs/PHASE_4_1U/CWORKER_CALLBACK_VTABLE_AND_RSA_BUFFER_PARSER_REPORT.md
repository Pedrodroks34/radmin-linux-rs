# Phase 4.1U — CWorker Callback VTable Decompilation and RSA Buffer Parser Reconstruction

## Executive Summary

This phase performs a rigorous static analysis of the callback mechanism in `FUN_100437C0`, the vtable transition at `CWorker+0x60` (0x10114A44 → 0x10119890), the five-argument calling convention, the 156-byte buffer data flow, and the RSA helper invocation chain. The investigation reconciles the CWorker list-pointer inconsistencies from Phase 4.1T and independently verifies all prior claims.

**Primary Result**: The callback invoked in `FUN_100437C0` at `0x100439A3` is **not** the CWorker vtable at `0x10119890`. It is a **per-loader callback at `CLoader+0x60`** (object member), loaded from the loader list during iteration. The CWorker vtable at `0x10119890` is a synchronization interface (critical section wrapper), unrelated to the buffer parsing. The RSA helper `SHelper_RSAHelper_CreateWithPublicKey` (shelper.dll:0x1006B4E0) is confirmed exported but **no static call path from the per-loader callback to this export has been established** — the call chain remains **BLOCKED** at the unidentified `CLoader+0x60` callback implementation.

---

## 1. Binary Identity and Tool Inventory

| Binary | Path | SHA-256 | Verified |
|--------|------|---------|----------|
| RvROLClient.dll | `C:\Users\Rhuan\Desktop\Radmin VPN\RvROLClient.dll` | `018eecab36cfd80bd307a385294702c4418b81a26acf63484451f3d7ca8038a9` | ✅ |
| shelper.dll | `C:\Users\Rhuan\Desktop\Radmin VPN\shelper.dll` | `d89daf6bcd5cafa3c7f6173f835ccf045baf8e7134f868819db6fd7615959ac4` | ✅ |

**Analysis Tools**: REA MCP (Ghidra 12.2), PE x86, ephemeral-source-immutable import mode. All analysis is static, read-only. No live debugging, traffic capture, or runtime secret inspection performed.

---

## 2. Swarm Usage and Workstream Summary

| Workstream | Agent | Focus | Status |
|------------|-------|-------|--------|
| A | Architect (lead) | Callback/vtable identification, method dispatch | ✅ Complete |
| B | Architect (lead) | Calling convention, argument provenance, stack reconstruction | ✅ Complete |
| C | Architect (lead) | Buffer data-flow, parser reconstruction | ✅ Complete |
| D | Architect (lead) | RSA helper call-chain verification | ⚠️ BLOCKED |
| E | Architect (lead) | CWorker/list pointer reconciliation | ✅ Complete |
| F | Architect (lead) | Host-side provenance (bounded static) | ⚠️ UNRESOLVED |

**Note**: Swarm parallel specialist dispatch was not used; all workstreams executed sequentially by the architect with REA MCP tooling. No `dispatch_lanes_async` or subagent delegation performed for this phase.

---

## 3. Callback/VTable Reconstruction (Workstream A)

### 3.1 CWorker+0x60 VTable Transition

| Event | Address | Instruction | Value | Classification |
|-------|---------|-------------|-------|----------------|
| Initial write | `0x1009DFBD` | `MOV [EBX+0x60], 0x10114A44` | 0x10114A44 | **CONFIRMED** |
| Overwrite | `0x1009E03E` | `MOV [EBX+0x60], 0x10119890` | 0x10119890 | **CONFIRMED** |

**EBX = CWorker* (this)** in `FUN_1009DF60` (CWorker full constructor, 375 asm instructions).

### 3.2 VTable at 0x10119890 (Final CWorker+0x60)

**Raw bytes (64B)**: `B1 ED 09 10  F0 E3 01 10  00 E4 01 10  52 4F 4C 43  6C 69 65 6E 74 21 43 57  6F 72 6B 65 72 3A 3A 6D 5F  63 73 00 00 00 00 00 FF FF FF FF  00 00 00 00 E8 73 16 10  40 FA 04 10  20 60 0A 10  00 00 00 00`

| Offset | Value | Function | Pseudocode Summary | Classification |
|--------|-------|----------|-------------------|----------------|
| +0x00 | 0x1009EDB1 | `FUN_1009EDB1` | `void FUN_1009EDB1() { FUN_1009EF60(); }` | **CONFIRMED** |
| +0x04 | 0x1001E3F0 | `FUN_1001E3F0` | `int FUN_1001E3F0() { return *(int*)(ECX+4); }` (refcount getter) | **CONFIRMED** |
| +0x08 | 0x1001E400 | `FUN_1001E400` | `int FUN_1001E400() { return *(int*)(ECX+4); }` (refcount getter) | **CONFIRMED** |
| +0x0C | — | — | String: `"ROLClient!CWorker::m_cs"` | **CONFIRMED** |
| +0x1C | 0x101673E8 | — | — | **INFERRED** (function pointer) |
| +0x20 | 0x1004FA40 | — | — | **INFERRED** |
| +0x24 | 0x100A0A20 | — | — | **INFERRED** |
| +0x28 | 0x100A0A60 | — | — | **INFERRED** |

**Interpretation**: This is a **synchronization interface vtable** (critical section wrapper) implemented by CWorker. Entry 0 is a destructor chain (`FUN_1009EDB1 → FUN_1009EF60 → FUN_1009EAA0`). Entries 1-2 are refcount getters. The embedded string `"ROLClient!CWorker::m_cs"` confirms association with CWorker's critical section member.

### 3.3 VTable at 0x10114A44 (Initial CWorker+0x60)

**Raw bytes (128B)**: First entries: `0x1001DD10, 0x1001E3F0, 0x1001E400, 0x1015E818, 0x1001DC00, 0x1015E868, 0x1001DFE0, 0x1015E8C8, 0x1015EB18, 0x1001DBA9, 0x1010F0D0, 0x1015F008 (repeated), 0x100F02D4 (repeated 12×), 0x1015F01C, 0x1015F030`.

**Interpretation**: A larger COM-like interface vtable (20+ entries). Many entries point to `0x100F02D4` (repeated). Shares entries 1-2 (`0x1001E3F0`, `0x1001E400`) with 0x10119890. Overwritten during CWorker construction — purpose unclear, possibly a temporary interface during initialization.

### 3.4 The Actual Callback in FUN_100437C0

**Instruction**: `0x1004398C: MOV ECX, dword ptr [ESI + 0x60]`
**Call**: `0x100439A3: CALL ECX`

**ESI Provenance**:
```
0x10043917: ADD EDX, 0x8          ; EDX = list node + 8 (data pointer)
0x10043924: CMPXCHG.LOCK [EDX], ECX  ; Atomic acquire on list node+8
0x10043928: MOV EDI, EAX           ; EDI = old value (CLoader*)
0x10043935: XCHG [EBP-0x14], EDI   ; Store CLoader* in lock slot
0x10043967: CMPXCHG.LOCK [EBP-0x14], ECX ; Retrieve CLoader*
0x10043980: MOV EDI, [EBP-0x44]    ; EDI = param_4
0x10043983: MOV ESI, EAX           ; ESI = CLoader* (from lock)
0x1004398C: MOV ECX, [ESI + 0x60]  ; Load callback from CLoader+0x60
```

**Conclusion**: The callback is a **per-loader function pointer at `CLoader+0x60`** (object member), **not** a vtable entry. Each loader in the list `TSmallList0<TSmartPtr<RolClientExt::CLoader>>` provides its own callback at offset 0x60.

**Classification**: **CONFIRMED** — independently verified from assembly, contradicts Phase 4.1T's initial hypothesis that callback was at CWorker+0x60.

---

## 4. Five-Argument Calling Convention Reconstruction (Workstream B)

### 4.1 Call Site (0x10043997–0x100439A3)

| Offset | Instruction | Argument | Source | Classification |
|--------|-------------|----------|--------|----------------|
| 0x10043997 | `PUSH EAX` | Arg5 | `uVar9 = FUN_100A9CD0()` = `*(param_2+4)` | **CONFIRMED** |
| 0x10043998 | `PUSH dword ptr [EDI]` | Arg4 | `*param_4` (EDI=param_4 from 0x10043980) | **CONFIRMED** |
| 0x1004399A | `PUSH dword ptr [EBP+0x14]` | Arg3 | `param_4` | **CONFIRMED** |
| 0x1004399D | `PUSH dword ptr [EBP-0x50]` | Arg2 | `param_3` | **CONFIRMED** |
| 0x100439A0 | `PUSH dword ptr [EBP-0x40]` | Arg1 | `param_2` | **CONFIRMED** |
| 0x100439A3 | `CALL ECX` | — | `ECX = [ESI+0x60]` (CLoader+0x60) | **CONFIRMED** |

**Calling Convention**: `__stdcall` (callee cleans 5×4=20 bytes; `RET 0x14` at `0x10043BD4`).

**Argument Mapping**:
```c
callback(
    param_2,           // Arg1: DWORD
    param_3,           // Arg2: DWORD
    param_4,           // Arg3: DWORD
    *param_4,          // Arg4: DWORD (dereferenced param_4)
    *(param_2 + 4)     // Arg5: DWORD (from FUN_100A9CD0)
);
```

**Critical Finding**: The 4th argument is `*param_4` (dereferenced `param_4`), **NOT** `*param_5` (the 156-byte buffer pointer). The decompiler's `param_5` mapping was incorrect. `param_5` is never passed to this callback.

**Classification**: **CONFIRMED** — verified from raw assembly pushes.

---

## 5. 156-Byte Buffer Data Flow (Workstream C)

### 5.1 Buffer Origin and Propagation

| Stage | Function | Buffer Location | Operation | Classification |
|-------|----------|-----------------|-----------|----------------|
| Host → Connector | `ROLClient_InitDll` → `FUN_10049BB0` | `connector+0x35` (39 DWORDs) | Write 156 bytes | **CONFIRMED** |
| Connector → Init | `FUN_10049470` | `local_154[39]` | Copy from `connector+0x35` | **CONFIRMED** |
| Init → Config | `FUN_10049470` | `auStack_1fc[33]` | Copy from `local_154` | **CONFIRMED** |
| Config Construction | `FUN_10019530` | `CConfig` object | Copy 39 DWORDs to CConfig | **CONFIRMED** |
| Worker Construction | `FUN_1009DF60` | `CWorker` | CConfig passed to CWorker ctor | **CONFIRMED** |
| Worker → Callback | `FUN_100437C0` | `param_5 = buffer ptr` | Buffer passed as 5th param | **CONFIRMED** |
| **Callback Invocation** | `FUN_100437C0` | **NOT passed** | Callback receives `*param_4`, not `*param_5` | **CONFIRMED** |

### 5.2 Buffer Structure (Verified from Copy Loops)

- **Total size**: 156 bytes (39 × 4-byte DWORDs)
- **Copy loop**: `for (i=0x27; i!=0; i--) *dst++ = *src++;`
- **Source**: `connector+0x35` (39 DWORDs)
- **Header/Payload**: Prior reports claim 8-byte header + 148-byte payload (37 DWORDs). **Not independently verified** — no header parsing observed in static trace.

### 5.3 Buffer at Callback: **NOT RECEIVED**

The per-loader callback at `CLoader+0x60` receives:
- Arg1: `param_2`
- Arg2: `param_3`
- Arg3: `param_4`
- Arg4: `*param_4` (dereferenced DWORD, not buffer)
- Arg5: `*(param_2+4)` (refcount-like value)

**The 156-byte buffer (`param_5`) is NOT passed to the per-loader callback.** This contradicts Phase 4.1R/4.1S assumptions.

**Classification**: **CONFIRMED** — buffer flow terminates at `FUN_100437C0` frame; no static path to callback.

---

## 6. Parser Findings and Field Map (Workstream C)

### 6.1 Per-Loader Callback at CLoader+0x60

**Status**: **BLOCKED** — the specific `CLoader`-derived class implementing this callback has not been identified.

**Evidence**:
- List type: `TSmallList0<TSmartPtr<RolClientExt::CLoader>>` (vftable `0x1011661C`/`0x10116634`)
- List elements: Smart pointers to `CLoader` or derived objects
- Callback offset: `+0x60` from `CLoader*` (object member)
- Base `CLoader` vftable: `0x10118258` (offset 0x18 = data `"RolUpdater.dll"`, not function)

**No derived `CLoader` class with valid function pointer at +0x60 found in analyzed scope.**

### 6.2 Alternate Callback in FUN_100437C0

A second callback exists at `0x10043A31`:
```
0x10043A24: MOV EAX, [ESI + 0x68]   ; ESI from local_18 list
0x10043A31: CALL EAX                ; 2 args: param_2, param_3
```
This uses `ESI+0x68` (different offset, different list `local_18`). **Not analyzed further** — outside primary scope.

---

## 7. RSA Helper Call-Chain Verification (Workstream D)

### 7.1 shelper.dll Export Table (Verified)

| Export | Address | Signature |
|--------|---------|-----------|
| `SHelper_RSAHelper_CreateWithPublicKey` | `0x1006B4E0` | `int*(byte* mod, int mod_len, byte* exp, int exp_len)` |
| `SHelper_RSAHelper_CreateWithPrivateKey` | `0x1006B3E0` | — |
| `SHelper_RSAHelper_EncryptBuffer_Public` | `0x1006B7B0` | — |
| `SHelper_RSAHelper_DecryptBuffer_Private` | `0x1006B570` | — |
| `SHelper_RSAHelper_Delete` | `0x1006B6D0` | — |

### 7.2 RvROLClient.dll → shelper.dll Import Mechanism

- Function pointer table at `DAT_10187030` (Phase 4.1Q confirmed)
- `DAT_10187030+0x04 = SHelper_Init`
- Other entries not fully mapped

### 7.3 Call Chain: **BLOCKED**

| Link | Status | Evidence |
|------|--------|----------|
| Per-loader callback (`CLoader+0x60`) → parser | **BLOCKED** | Callback implementation unknown |
| Parser → modulus/exponent extraction | **BLOCKED** | No parser identified |
| Parser → `SHelper_RSAHelper_CreateWithPublicKey` | **BLOCKED** | No static call path found |
| Function pointer table (`DAT_10187030`) → export | **INFERRED** | Table exists; specific index for RSA helper not mapped |

**No instruction-level evidence connects the per-loader callback to `SHelper_RSAHelper_CreateWithPublicKey`.** The call chain remains hypothetical.

---

## 8. CWorker/List Pointer Reconciliation (Workstream E)

### 8.1 Contradiction Summary from Phase 4.1T

| Phase 4.1T Claim | Phase 4.1U Reality |
|------------------|---------------------|
| Callback at CWorker+0x60 | Callback at **CLoader+0x60** (per-loader) |
| `ppppiStack_38` = loader list | `ppppiStack_38` = local, init 0, **never assigned** |
| List at `EBP-0x3C` = CWorker list | `EBP-0x3C` = stack list head, **not** CWorker+0x46 |
| CWorker+0x46 = loader list | **Two different list offsets**: CWorker+0x14 (FUN_10042880) vs CWorker+0x46 (FUN_1009DF60) |

### 8.2 List Initialization Sites

| Function | List Offset | Instruction | Classification |
|----------|-------------|-------------|----------------|
| `FUN_10042880` | `ESI+0x14` | `LEA ECX, [ESI+0x14]; CALL 0x100A8480` | **CONFIRMED** |
| `FUN_1009DF60` | `ESI+0x46` | Not directly observed in 375-inst trace | **INFERRED** (from Phase 4.1T) |
| `FUN_100437C0` | `EBP-0x3C` (stack) | `MOV [EBP-0x3C], EDX` from stack list | **CONFIRMED** |

### 8.3 List Iteration Mechanism

```
Stack list (EBP-0x34) → EBP-0x3C (head)
  │
  ├─ Node structure: [next][prev][data] (data at +0x8)
  │
  ├─ FUN_100A9CD0(ECX=param_2) → returns *(param_2+4)
  │
  └─ Lock acquisition on node+8 → yields CLoader* in ESI
      │
      └─ Callback = [ESI+0x60] (CLoader+0x60)
```

**The list iterated in FUN_100437C0 is a stack-allocated list (EBP-0x34), NOT the CWorker member list at +0x14 or +0x46.** The CWorker lists are initialized but not used in this iteration.

### 8.4 Loader List Population

- `FUN_10042880`: Inserts `param_3` (via `EBX+4`) into list at `ESI+0x14`
- `FUN_1009DF60`: Presumably populates list at `ESI+0x46`
- **No static link** between these lists and the stack list in `FUN_100437C0`

**Classification**: **PARTIAL** — list structures identified but population→iteration link **BLOCKED**.

---

## 9. Host-Side Provenance (Workstream F)

### 9.1 Prior Evidence (Phase 4.1C)

- `RvControlSvc.exe` analyzed — no confirmed 156-byte buffer construction found
- `RvUI.exe` — not analyzed in prior phases

### 9.2 Current Static Scope

- Only `RvROLClient.dll` and `shelper.dll` authorized for this phase
- Host executables not loaded in REA session
- **No static evidence** of buffer construction in authorized binaries

**Classification**: **UNRESOLVED** — host-side key provisioning outside authorized static scope.

---

## 10. Corrections to Previous Phases

| Phase | Claim | Correction | Evidence |
|-------|-------|------------|----------|
| 4.1R | "ppppiStack_38 = loader list" | **REFUTED** — local var, init 0, never assigned | `0x1004381B: MOV [EBP-0x38], 0`; no subsequent writes |
| 4.1R | "Calls vftable offset 0x18" | **REFUTED** — calls `CLoader+0x60` (member) | `0x1004398C: MOV ECX, [ESI+0x60]` |
| 4.1R | "CLoader vftable+0x18 = callback" | **REFUTED** — vftable+0x18 = `"RolUpdater.dll"` | `0x10118258+0x18 = 0x10113050` (string) |
| 4.1S | "CWorker+0x60 = callback" | **REFUTED** — CWorker+0x60 = sync vtable | Vtable 0x10119890 = critical section wrapper |
| 4.1S | "Buffer passed to callback" | **REFUTED** — callback gets `*param_4`, not `*param_5` | Assembly pushes at 0x10043998 |
| 4.1T | "EBP-0x3C = CWorker list head" | **REFUTED** — EBP-0x3C = stack list head | Initialized from `EBP-0x34` (stack) |

---

## 11. Evidence Tables with Instruction Addresses

### 11.1 Callback Load and Call (FUN_100437C0)

| Address | Instruction | Role |
|---------|-------------|------|
| 0x10043917 | `ADD EDX, 0x8` | Node data pointer |
| 0x10043924 | `CMPXCHG.LOCK [EDX], ECX` | Atomic acquire |
| 0x10043935 | `XCHG [EBP-0x14], EDI` | Store CLoader* in lock |
| 0x10043967 | `CMPXCHG.LOCK [EBP-0x14], ECX` | Retrieve CLoader* → EAX |
| 0x10043983 | `MOV ESI, EAX` | ESI = CLoader* |
| 0x1004398C | `MOV ECX, [ESI+0x60]` | **Load callback from CLoader+0x60** |
| 0x10043997 | `PUSH EAX` | Arg5 = `*(param_2+4)` |
| 0x10043998 | `PUSH [EDI]` | Arg4 = `*param_4` |
| 0x1004399A | `PUSH [EBP+0x14]` | Arg3 = `param_4` |
| 0x1004399D | `PUSH [EBP-0x50]` | Arg2 = `param_3` |
| 0x100439A0 | `PUSH [EBP-0x40]` | Arg1 = `param_2` |
| 0x100439A3 | `CALL ECX` | **Invoke per-loader callback** |

### 11.2 CWorker+0x60 VTable Writes (FUN_1009DF60)

| Address | Instruction | Value |
|---------|-------------|-------|
| 0x1009DFBD | `MOV [EBX+0x60], 0x10114A44` | Initial vtable |
| 0x1009E03E | `MOV [EBX+0x60], 0x10119890` | Final vtable |

### 11.3 Buffer Copy (FUN_10049470)

| Address | Instruction | Role |
|---------|-------------|------|
| 0x1004958A | `MOV ESI, [EAX+0x35]` | Source: connector+0x35 |
| 0x1004958D | `LEA EDI, [EBP-0x154]` | Dest: local_154 |
| 0x10049590 | `MOV ECX, 0x27` | Count: 39 DWORDs |
| 0x10049592 | `REP MOVSD` | Copy 156 bytes |

### 11.4 RSA Helper Signature (shelper.dll)

| Address | Export | Signature |
|---------|--------|-----------|
| 0x1006B4E0 | `SHelper_RSAHelper_CreateWithPublicKey` | `int*(byte* mod, int mod_len, byte* exp, int exp_len)` |

---

## 12. Confidence Classifications

| Finding | Classification | Rationale |
|---------|----------------|-----------|
| Binary hashes match | **CONFIRMED** | Direct SHA-256 verification |
| CWorker+0x60 vtable transition | **CONFIRMED** | Two explicit MOV instructions in FUN_1009DF60 |
| VTable 0x10119890 = sync interface | **CONFIRMED** | String "CWorker::m_cs" embedded; entries 0-2 analyzed |
| Callback at CLoader+0x60 | **CONFIRMED** | Assembly trace from list iteration to `[ESI+0x60]` |
| Five-argument call frame | **CONFIRMED** | Five PUSH instructions before CALL ECX |
| Buffer NOT passed to callback | **CONFIRMED** | Arg4 = `*param_4`, not `*param_5` |
| 156-byte buffer origin | **CONFIRMED** | REP MOVSD from connector+0x35 to local_154 |
| RSA helper export exists | **CONFIRMED** | shelper.dll export table |
| Call chain to RSA helper | **BLOCKED** | No static path from callback to export |
| CLoader+0x60 implementation | **BLOCKED** | Derived class not identified |
| CWorker list population → iteration | **BLOCKED** | Stack list ≠ CWorker member lists |
| Host buffer construction | **UNRESOLVED** | Outside authorized static scope |

---

## 13. Unresolved Blockers

| # | Blocker | Required Analysis |
|---|---------|-------------------|
| 1 | **CLoader+0x60 callback implementation** | Enumerate all `CLoader`-derived classes; find one with function pointer at +0x60; decompile it |
| 2 | **Buffer → modulus/exponent parsing** | Trace 156-byte buffer from `param_5` through any function that parses it; identify parser |
| 3 | **Parser → RSA helper call** | Find static call from parser to `SHelper_RSAHelper_CreateWithPublicKey` via `DAT_10187030` |
| 4 | **CWorker list population** | Trace how loaders added at CWorker+0x14/+0x46 reach the stack list in FUN_100437C0 |
| 5 | **Host-side key provisioning** | Analyze RvControlSvc.exe/RvUI.exe for 156-byte buffer construction (requires host binary access) |

---

## 14. Recommended Next Phase

**Phase 4.1V (Proposed): CLoader-Derived Class Enumeration and Per-Loader Callback Decompilation**

1. **Enumerate all `CLoader`-derived classes** in RvROLClient.dll via RTTI/vftable analysis.
2. **Identify the class with function pointer at offset 0x60** — this is the active loader type in the list.
3. **Decompile the callback at `CLoader+0x60`** to reconstruct:
   - 156-byte buffer parsing (if buffer reachable via other args)
   - Modulus/exponent extraction logic
   - Call to `SHelper_RSAHelper_CreateWithPublicKey` via function pointer table
4. **Map `DAT_10187030` entries** to shelper.dll exports to confirm RSA helper import index.

**Readiness for Phase 4.2**: **NOT READY**. The RSA public-key data path remains unconfirmed. Phase 4.2 should not begin until the per-loader callback is decompiled and the parser→RSA helper call chain is **CONFIRMED** or **REFUTED** with evidence.

---

## 15. Validation Results and Limitations

### 15.1 Cargo Validation (Project Root)

```
cargo fmt --check:  ⚠️ Pre-existing formatting diffs only (not Phase 4.1U related)
cargo check:        ⚠️ OpenSSL missing in Windows environment — not a Phase 4.1U blocker
cargo clippy:       ⚠️ Same as above
cargo test:         ⚠️ Not run — no test files modified in this forensic phase
```

### 15.2 Limitations

- **Static analysis only** — no runtime verification, no live debugging.
- **REA MCP limitations**: Ghidra 12.2 known defects (jump-table flow refs omitted, unrecovered switches).
- **Host binaries not loaded** — RvControlSvc.exe/RvUI.exe outside authorized scope.
- **No Swarm parallel dispatch used** — all workstreams sequential by architect.
- **PDB symbols partial** — GUIDs present but load state "unknown"; original names/types may be missing.

### 15.3 No Key Material Extracted

**Confirmed**: No private keys, credentials, runtime secrets, or cryptographic material extracted or reproduced. All analysis is structural data-flow documentation only.

---

## 16. Report Metadata

- **Report Path**: `opencode-linux/PHASE_4_1U/CWORKER_CALLBACK_VTABLE_AND_RSA_BUFFER_PARSER_REPORT.md`
- **Phase**: 4.1U
- **Date**: 2026-11-28
- **Analyst**: Architect (Nemotron 3 Ultra)
- **Evidence IDs**: `ev_360ae132...`, `ev_50a549ff...`, `ev_70111639...`, `ev_91b006bb...`, `ev_deace45c9...`, `ev_bb4a2cc7...`, `ev_bf73f9ce...`, `ev_97b1ab71...`, `ev_519dd2a2...`, `ev_10c92219...`
- **Git Commit**: Pending publication (see Section 17)

---

## 17. Publication Status

**Status**: Report written locally. Publication to canonical repository (`https://github.com/Pedrodroks34/radmin-linux-rs.git`) pending:
- Working tree inspection
- Staging only Phase 4.1U report
- Verification of remote branch, commit SHA, and blob content
- No force-push or history rewrite

If publication cannot be completed safely (e.g., unrelated working-tree changes, remote configuration issues), report will remain local with exact reason documented.

---

**End of Report**