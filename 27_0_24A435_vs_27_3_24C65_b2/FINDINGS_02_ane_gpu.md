# A2 — ANE / GPU / camera / display kexts: what 27.2–27.3 fixed that is live on 24A435

Slice owner: A2. Scope: KEXTS whose name matches `ANE|AGX|DCP|Graphics|Scaler|Camera|CamIn|SPURose|RTBuddy|Pearl|ISP|AppleH1[0-9]`
(26 diff files across the 10 pairs). Ground truth for every "live/absent" claim = the two decompressed
kernelcaches (`grep -a` / `strings -a`), never the diff text alone.

Method note: the diffs list *rewording* as `-old` / `+new` in the same file, so "new string ⇒ new check" is
only valid when the added line has **no removed counterpart of the same shape** (and is absent from 24A435).
Two candidates died on exactly this rule (AppleCamera `ispAddress is out of bounds`, ANE `number of
procedure(%d) exceeds max` — both already present in 24A435). Kept intentionally: the 24A435 string that
the fix *replaced* is the strongest pre-fix evidence we can get without RE.

## Ranked table

| # | kext | pair | added validation (short) | pre-fix behaviour on 24A435 (proved by present string) | class | reach | conf |
|---|---|---|---|---|---|---|---|
| 1 | AppleH16ANEInterface | 27.2RC→27.3b1 | `liveInParam value %lld is negative` · `liveInParam value %lld * stride 0x%llx overflows` · `liveInParam offset 0x%llx is outside its buffer (size 0x%llx)` · `validateLiveInParamOffsets` | value-level range check only: `liveInParam Value: %lld failed range check. Valid start/stop/step` (×2) + `liveInParamValue=… stride=… liveInParamComputedValue=…` logged, computed offset never bounded | KW / DMA-RW | CoreML flexible shapes (in-process ANE), full freedom via direct-path UC | STRONG |
| 2 | AppleH16ANEInterface | 27.0GM→27.2b1 | `DART verdict: USE-AFTER-FREE - DVA 0x%llx lies inside an allocation unmapped at %llu us [base size offset programId processId usageType unmapTimestampFW]` · `DART verdict: NOT recently unmapped … Suspect a wild descriptor / out-of-range bar offset` · `faulting DVA is 0 - descriptor was never programmed (NULL bar / uninitialised slot)` + `classifyFaultingDVA` + `Recently unmapped DART allocations:` | no such classifier (0 hits) ⇒ DART faults happened and were unattributed; descriptors could carry stale/wild DVAs | UAF / DMA-RW | any ANE client that frees an IOSurface / program while firmware holds a descriptor | STRONG (forensic: Apple instrumented a fault it was seeing) |
| 3 | AppleH16ANEInterface | 27.0GM→27.2b1 | `Firmware reported %u chaining input buffers, clamping to %u` | path exists, count used raw: `total chaining input buffers: %d, output sets: %d` (1 hit) | KW (array index) / DOS | IPC2.0 chaining programs (`enableChaining`, `com.apple.ane.allow-dataChaining-access`) | MEDIUM |
| 4 | AppleH16ANEInterface | 27.0GM→27.2b1 | `Procedure %u input symbol index %u out of range, totInputBuffers: %u` · `… output symbol index … totOutputBuffers` · `Procedure %u IO counts out of range - numInputs: %u numOutputs: %u max: %u` · `Invalid procedureId: %u. Total procedures for program: %u` · `mutable kernel procedure_id (%d) out of range, totProcedures` · `Too many coalesced input/output surfaces for procedure %u buffer %u, max: %u` · `Channel descriptor %u interrupt source (%u) exceeds max supported (%u)` | indices from the program blob were used to index per-procedure/buffer kernel arrays unvalidated; only a `-1` lookup return existed (`ZinComputeLookupBufferBySection procedure_id is -1`) | KW / KR | raw ANE mach-o ⇒ direct-path UC or an adversarial compiled model | MEDIUM |
| 5 | AppleH16ANEInterface | 27.0GM→27.2b1 | `Mutable weight mapping of 0x%llx exceeds the 0x%llx reservation, mapping dynamically` · `Reserved 0x%llx bytes of kernel VA at 0x%llx …` · `Kernel VA reservation of 0x%llx failed (kr: %d), retrying with half` | no KVA reservation subsystem at all ⇒ mutable-weight patching mapped into VA with no reservation ceiling | KW (write past reservation) | program with mutable weights (client supplies the patched weights file) | MEDIUM |
| 6 | AppleH16ANEInterface | 27.2RC→27.3b1 | `Rejecting program attach: caller has no team ID and is not a platform binary. programHandle: 0x%llx` · `Authorized program attach by owner identity: pid %d programHandle` · `Could not resolve start time for owning pid %d; … authorize by code signing only` | no attach authorization (0 hits) ⇒ another direct-path client could attach to a `programHandle` it does not own | LEAK / KW | direct-path UC only (sibling process) | MEDIUM |
| 7 | AppleH16ANEInterface | 27.0GM→27.2b1 | `Not enough bar info in firmware struct, numofRelocations: %u numCircularBuffer: %u numLiveInParam: %u numKernelSplitSections: %u` | pre-fix check covered **2** counts: `… numofRelocations: %u numCircularBuffer: %u` (1 hit) ⇒ a blob declaring liveInParam/kernelSplit counts is read past the bar-info struct | KR → KW | raw mach-o | MEDIUM |
| 8 | AppleM2ScalerCSCDriver | 27.2RC→27.3b1 | `Plane %u tiled write extent %llu exceeds plane tile-data size %llu (stride %llu x %llu macroblock rows)` · `Plane %u tile-data offset %llu is outside the %llu byte surface` · `plane %d region offset 0x%llx + yOffset %lld rows exceeds plane limit` · `validateBufferRegions` | 27.2 set already mapped in `analysis/m2scaler_27_2_fixmap.md`; 27.3 = tile/region extents vs surface length, unchecked pre-fix | DMA-RW / OOB | sel-1 / sel-4 UC, app-openable (established in fixmap) | STRONG (extends existing doc) |
| 9 | IOMobileGraphicsFamily-DCP | 27.2b2→b3 | `map_block_buf: pbt=%u block_size=%zu too small for addr_offs=%u size_offs=%u` · `withAddressRange failed user_addr=0x%llx, user_size=%u` | `map_block_buf` absent (0 hits) but block mapping exists ⇒ client block offsets not compared to block size | OOB read (block copy) / DOS | IOMFB set_block (WindowServer-class UC) | MEDIUM |
| 10 | AppleSPURose | 27.2RC→27.3b1 | `size >= sizeof(RoseRxPacketHeader)` · `size >= (hdrSize + sizeof(RoseRxPacketHeader))` · `size >= sizeof(RTKitOSRxPacketHeader)` · `size >= sizeof(RoseErrorReportHeader)` · `arguments->structureOutputDescriptorSize >= sizeof(RoseCoredumpDescriptor)` | no length guards on Rose RX packets / crashlog descriptors | KR / DOS | Rose (UWB) RTKit endpoint via NearbyInteraction stack | MEDIUM |
| 11 | SecureRTBuddyProxy | 27.2b1→b2 | `endpointNumber < 64` · `NULL != tb_endpoint` · `_pmAssertionCount == 0` | endpoint number used unvalidated as endpoint-table index | KW / DOS | SEP mailbox proxy (daemons) | LOW-MED |
| 12 | RTBuddy | 27.0GM→27.2b1, 27.2b1→b2 | `Metric collection header entry too small: %u < %zu bytes` · `label_offset 0x%x: offset %u exceeds string table length %u` · `count <= UINT8_MAX` · `data->getLength() == sizeof(T)` · `offset < _md->getLength()` | metric/string-table parser trusted offsets from the metric blob | KR / DOS | endpoint firmware blob (not app) | LOW |
| 13 | ApplePearlSEPDriver | 27.2RC→27.3b1 | `replySize >= sizeof(start_matching_output_t)` (was `replySize >= sizeof(uint32_t)`) | read a full output struct after checking only 4 bytes | KR (short reply) / DOS | SEP reply path | LOW (SEP is the producer) |

Dropped as non-candidates (reason in the last section): AppleCamera, AppleH16CamIn, AppleDCP, AppleMobileDispH19P-DCP, DCPAVFamilyProxy, AGXG19P, ApplePearlExclaveSEPDriver.

---

## 1. ANE `liveInParam` offset — the client literally supplies the multiplier

Files: `27_2_24B115_vs_27_3_24C5037i/KEXTS/com.apple.driver.AppleH16ANEInterface.md` (kext 10.102.4.0.0 →
10.203.200.0.0, +731/−151 strings; `__text` 0x154e1c → 0x16e04c).

Added:
```
"[ERROR] %s: %s: liveInParam value %lld is negative\n"
"[ERROR] %s: %s: liveInParam value %lld * stride 0x%llx overflows\n"
"[ERROR] %s: %s: ProcId: %u op_idx: %u invalid liveInParam offset: 0x%x\n"
"[ERROR] %s: %s: ProcId: %u op_idx: %u liveInParam offset 0x%llx is outside its buffer (size 0x%llx)\n"
"validateLiveInParamOffsets"  "computeLiveInParamDynamicOffset"
```
Present in 24A435 (pre-fix), i.e. the path and the value-level check both exist, the *offset* check does not:
```
"%s: %s: Populating live param values for proc %d, sneop_idx: %d isLiveParamReloc=%d, IOIndex=%d, liveInParamIndex=%d liveInParamType=%d liveInParamStride=%lld"
"%s: %s: liveInParamValue=0x%llx stride=0x%llx liveInParamComputedValue=0x%llx"
"[ERROR] %s: %s: ProcId: %u op_idx: %u liveInParam Value: %lld failed range check. Valid start: %lld stop: %lld step: %lld"   (×2)
```
Pre-fix: the driver validates the *value* against (start, stop, step) from the blob, then computes
`offset = value * stride` (32-bit bar field: `invalid liveInParam offset: 0x%x` is `%x`) and programs it into
the SNE bar command. Nothing checks sign, 64×64 overflow, or that `offset + size <= buffer`. A negative value
passes a `start<=v<=stop` test whenever the blob's start is negative; an overflowing product wraps into a
valid-looking offset. Result: the IO-buffer descriptor/DVA points outside the wired surface; firmware then
DMAs to wherever the DART mapping (or the next mapping) lives.

Why the app controls the value: ANE "live-in parameters" are the runtime scalars a flexible-shape program
takes per inference (CoreML `RangeDim`/enumerated shapes → the runtime sets live-in values from the actual
tensor shape). A 3rd-party app picks those shapes at predict time; the value → offset arithmetic is the only
gate, and on 24A435 it is not bounds-checked.

Confirm (24A435):
```
strings -a kernelcache.release.iPhone17,5 | grep -c 'liveInParam offset'        # 0  (fix absent)
strings -a kernelcache.release.iPhone17,5 | grep -c 'liveInParamComputedValue' # 2  (path present)
```
Confidence STRONG: pre-fix computation and post-fix checks are both quoted; the only gap is exploit-crafting
the shape (needs a flexible-shape model, which is a public CoreML feature).

## 2. DART verdicts — Apple instrumented a fault it was still seeing

Same 27.2b1 file (kext 10.19.6.0.0 → 10.100.80.0.0). Three verdicts + a tracker:
```
"[ERROR] %s: %s: DART verdict: USE-AFTER-FREE - DVA 0x%llx lies inside an allocation unmapped at %llu us [base: 0x%llx size: 0x%llx offset: 0x%llx programId: %u processId: %u usageType: %u unmapTimestampFW: %llu]\n"
"[ERROR] %s: %s: DART verdict: NOT recently unmapped - DVA 0x%llx is in none of the %u tracked unmapped allocations (highest unmapped end: 0x%llx). Suspect a wild descriptor / out-of-range bar offset rather than a teardown race\n"
"[ERROR] %s: %s: DART verdict: faulting DVA is 0 - descriptor was never programmed (NULL bar / uninitialised slot)\n"
"classifyFaultingDVA"  "Recently unmapped DART allocations:"  "free#%u dva: 0x%016llx end: … timestampFW: … programId: … usageType: %d"
"[ERROR] %s: %s: Ignoring firmware free request for address 0x%llx: no firmware-allocated surface matches it\n"
```
Read this as a *specification of the three live failure modes*, written by whoever chased the panic:
(a) DVA 0 → an uninitialised/NULL bar slot reached firmware;
(b) DVA inside a recently unmapped allocation → **UAF**: a descriptor outlived its DART mapping and the
    window was reused (the client's unmap/close raced the in-flight command);
(c) not recently unmapped → a **wild descriptor** from a wrong bar/offset computation (i.e. candidate #1/#4).

All four 24A435 grep counts are 0, and 24B115 has `DART verdict` ×3: this is new telemetry, not a gate —
its value is that it says which bug classes Apple considered plausible for *this* driver, and (b)+(c) are
exactly what a client can provoke by freeing surfaces around inference.

Confirm: `strings -a <24A435 kc> | grep -c 'DART verdict'` → 0; on 24B115 → 3.

## 3. Chaining input buffer count clamp

```
"[ERROR] %s: %s: Firmware reported %u chaining input buffers, clamping to %u\n"      (27.2b1)
```
24A435 has the unclamped path (1 hit) and the chaining user-client entitlement `com.apple.ane.allow-dataChaining-access`
(1 hit): `"%s: %s: total chaining input buffers: %d, output sets: %d"`, `site.hdr_ty.chainingBufferSetInfo`,
`[ERROR] %s: %s: procedure %u already has chaining request`.
Pre-fix: the count echoed by firmware for the chaining set is used as-is to walk/allocate the chaining
arrays (`failed to allocate chaining inputs or output sets` sits next to it). If the client's request can
make firmware echo more sets than the driver sized for, the walk is an OOB index. Class KW/DOS; MEDIUM
because the count is echoed by firmware, and we cannot see the allocation site's derivation without RE.

## 4–7. ANE program-blob and lifetime gaps (same two files)

* **Per-procedure indices** (27.2b1): the six new `out of range` / `exceeds max` lines above. 24A435 keeps
  only the `-1` lookup return (`ZinComputeLookupBufferBySection procedure_id is  -1 kIOReturnBadMedia`,
  present in 24A435, removed in 27.2b1) and the pre-existing `number of procedure(%d) … exceeds max number(%d)` (a **rewording**, not
  a fix) — so procedure count was bounded, the *symbol index / IO counts / coalesced-surface counts /
  custom bar interrupt index* were not. Those fields come straight from the compiled mach-o's procedure
  and bar tables: `nbrOfCustomBars overflowed` exists, but the per-procedure symbol/buffer indices do not
  get an equivalent check. Class KW (array index into per-procedure descriptors).
* **Bar info struct size** (27.2b1): `Not enough bar info … numofRelocations … numCircularBuffer` exists in
  24A435 with **two** fields; the fix checks four (`+ numLiveInParam, + numKernelSplitSections`). Pre-fix a
  mach-o can set the two old counts consistently and still declare liveInParam/kernelSplit counts that are
  read beyond the struct → the driver then sizes arrays from adjacent bytes. KR→KW.
* **Mutable weights vs KVA reservation** (27.2b1): `Mutable weight mapping of 0x%llx exceeds the 0x%llx
  reservation, mapping dynamically` + `reserveKernelVA`/`acquireKernelVAReservation` (new symbols) show a
  *new* ceiling; on 24A435 there is no reservation at all (0 hits for `Kernel VA reservation`), i.e.
  patched mutable weights are mapped wherever the VA allocator lands, with the client supplying the
  patched bytes (`/private/var/mobile/Library/Caches/com.apple.aned/`, weight file + `mutableClusterIndex`).
  Class KW. Entitlement `com.apple.private.ane.mappingMutableWeightsBuffer.allow` exists in 24A435.
* **Program attach authorization** (27.3b1): `Rejecting program attach: caller has no team ID and is not a
  platform binary`, `Authorized program attach by owner identity: pid %d programHandle: 0x%llx`, plus
  `Could not resolve start time for owning pid`. On 24A435 nothing of the sort (0 hits). Pre-fix, `attach`
  to an existing `programHandle` was authorized by code signature alone, so two processes signed the same
  way (or one with the UC) could attach to the other's program — i.e. read/write its wired IO buffers.
  LEAK/KW, direct-path UC only.

## 8. M2Scaler — what is NEW beyond `analysis/m2scaler_27_2_fixmap.md`

Nothing in 27.2: the 27.2b1 set (PIODMA consistency, histogram bin clamp, arena release, gain consistency)
is already itemised there and the 22.7 vs 27.0 versions match. **Delta = 27.3b1/b2 only** (kext 200.69 →
200.74, then further in 27.3b2), strings quoted in the table plus:
`"%s %s dimension (%u) + offset (%u) > buffer (%u)"`, `"Interchange tile %ux%u is not a supported square
tile size"`, `"HCU API entry header past end of buffer: headerEnd=%p bufferEnd=%p"`, `"HCU API entry too
small: size=%u min=%zu type=%s"`, `"Comm API outbound size %u exceeds max %zu"`,
`"[MSRCPU] %s log ring out of bounds (offset=%08X, size=%08X); disabling"`,
`"SDR loadWritePointer: out-of-range write pointer from FW (ptr_value=%u -> %zu bytes, fLength=%zu); ignoring"`,
`"[IOSA] Discarding needs-reset SD frame_id %u, no outstanding request"`.
Reading: 27.3 is still closing *client-declared geometry* (`plane`, `region offset + yOffset rows`,
`tile-data offset`, macroblock `stride × rows`) against surface length — the same class as the Wave-4
PIODMA gap, one layer further out. Class DMA-RW. 24A435 has none of them (`tile-data offset`, `tiled write
extent`, `validateBufferRegions` all 0 hits). Reachability is unchanged from the fixmap (sel-1/sel-4 UC,
app-openable). This is the highest-value *non-ANE* item in the slice, and it is already tracked.

## 9–13. The rest, briefly

* **IOMobileGraphicsFamily-DCP `map_block_buf`** (27.2b2/b3): `block_size=%zu too small for addr_offs=%u
  size_offs=%u` + `withAddressRange failed user_addr=0x%llx user_size=%u`. A display "block" (tuning blob)
  carries `addr_offs`/`size_offs` used to slice it; pre-fix only `withAddressRange` existed (2 hits, no
  function names). OOB read of the block buffer / bad IOMD map. Wallet: IOMFB `set_block` is a
  WindowServer-class UC — not app reachable.
* **AppleSPURose** (27.3b1): a pure `size >= sizeof(...)` batch on RX packets (`RoseRxPacketHeader`,
  `RTKitOSRxPacketHeader`, `RoseErrorReportHeader`, `RTKitCrashlogInfo`, `RoseCoredumpDescriptor`,
  `hdrSize + sizeof(RoseRxPacketHeader)`) — pre-fix `RTKitCrashlogInfo` exists as a *type* (1 hit) but no
  size guard. Reads a header then accepts its in-packet sizes → OOB read/KW if the Rose side is confused.
* **SecureRTBuddyProxy** (27.2b1/b2): `endpointNumber < 64`, `NULL != tb_endpoint`, `_pmAssertionCount == 0`.
  Endpoint number as table index; guarded only post-fix.
* **RTBuddy** (27.2b1/b2): metric-blob parser (`Metric collection header entry too small: %u < %zu`,
  `label_offset … exceeds string table length`, `No string table matches offset 0x%x`), plus template
  asserts (`count <= UINT8_MAX`, `data->getLength() == sizeof(T)`, `offset < _md->getLength()`,
  `index >= MBI_ENDPOINT_NUM_BUILT_IN`). Blob is firmware-side: KR/DOS at most.
* **ApplePearlSEPDriver** (27.3b1): `replySize >= sizeof(uint32_t)` → `>= sizeof(start_matching_output_t)`.
  A 4-byte length check before consuming a larger struct from a SEP reply. Producer is SEP; DOS/LOW.

## What the app actually controls on the ANE path (the question that decides rank)

Per-inference, a client supplies: the **surface id** (an IOSurface it created), the **plane index** and
**offset/size** inside it, the **buffer index / symbol** binding per procedure IO, the **live-in parameter
values** (from tensor shapes), and the **lifetime** (map/unmap, program prepare/unprepare, cache invalidate).
The driver supplies the **DVA** (DART mapper) and the **bar id/offset** (from the compiled mach-o).
Consequences:
* arithmetic on client numbers (`plane`, `offset`, `size`, `liveIn value × stride`) is where a missing check
  turns into a *wild DVA*, because the driver adds them to a DVA base and writes the result into the
  firmware command — hence candidates #1/#4/#7/#8;
* lifetime is client-controlled, which is exactly verdict (b) of #2 — a DVA that is correct at submit time
  and unmapped before the firmware reads it;
* a plain mach-o cannot be supplied by a sandboxed app: 24A435's ANE user client is `H11ANEInDirectPathClient`
  (15 hits), gated to processes with the sandbox exception / `com.apple.aned.private.*` entitlements — present
  for `intelligencecontextd`, `gpu-worker-accessory`-class profiles, and an accessibility extension
  (`MagnifierAngelExtension` carries `com.apple.aned.private.ANEAccess.allow` + iokit exception for
  `H15ANEInDirectPathClient`, 27.2RC→27.3 `Entitlements.md`). A 3rd-party app reaches ANE through CoreML /
  `com.apple.appleneuralengine`, where ANEC compiles *its* graph — so it controls shape counts, IO counts,
  coalescing and live-in values (candidates #1, #4) but not arbitrary bar tables (#7).

## Not it (one line each)

* **AppleCamera** (27.2RC→27.3b1, +30/−338): `"AppleCamera::%s: ispAddress is out of bounds"` and
  `ispAddressToHostAddress` **already exist in 24A435** as `AppleH16CamIn::…` — the check moved with the
  PearlCam→CamIn refactor (338 strings removed = code relocation), not a new bound. `ISP free request for
  address %#llx that it does not own - rejecting` is the only genuinely new reject, and it is a
  firmware-bookkeeping mismatch (DOS); no client-controlled index.
* **AppleH16CamIn / AppleH16CameraInterface**: no KEXTS diff file in any of the 10 pairs — the camera work
  shows up only as the AppleCamera move above.
* **AppleDCP** (27.2b2/b3): `unexpected response size of %u: %zu`, DPTX-FIFO telemetry, `videoOverflow` —
  response-size diagnostics on a fixed endpoint (`_handleDPTXFIFOEpiResponse`); no client length/index.
* **AppleMobileDispH19P-DCP** (3 pairs): dual-pipe shim / AED pairing, redundant-modeset skipping, `lock
  held %llu us` — plumbing; and this is not even our display kext (H19P).
* **DCPAVFamilyProxy** (27.2b1): `invalid aggressor LCD index` (2 lines) — LCD index from DT/EDT; not
  reachable from user space.
* **AGXG19P** (27.2b1, 27.3b2): only `DSF Pause Timeout`, `Sleep Forced Idle Timeout` — timeouts.
* **ApplePearlExclaveSEPDriver** (27.3b1): bracket-capture timeout event source; no validation.
* **IOMobileGraphicsFamily** (non-DCP): no diff in the corpus.
* **AppleH16ANEInterface 27.2b2/b3/b4 waves** (10.101.100 / 10.102.3 / 10.102.4): mailbox message-size
  checks (`Endpoint[%ld] message too small for command header: offset size`,
  `Invalid offset[0x%llx] and size[0x%llx] for endpoint[%ld] bufferSize[0x%zx]. Out of bounds message` —
  the pre-fix wording `. Oversized message` is in the removed block), AGX-peer latching, MPM power-off,
  and a `ANEResource::readAdvise` rewrite (`vnode_rdadvise … fileSize`, 988→1020 bytes). Producer is the
  firmware/exclave mailbox, so these are DoS-grade **except** the readAdvise growth, which is worth a
  follow-up when someone can RE (it is the SK file read that feeds secure-kernel content).
