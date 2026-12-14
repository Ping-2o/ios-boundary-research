# MASTER — candidates from the fix diffs 27.0 RC → 27.3 b2 (live on 24A435)

Summary across agents. Rule: a new check in a build after 24A435 = the check was not there for us.
Raw material: `analysis/diffs27c/A*.md`, index `analysis/diffs27c/INDEX.md`, brief `BRIEF.md`.
String check across the kernelcaches: `python3 scripts/ds_str_be.py -l '<string>'`.

## Agent status

| agent | slice | status |
|---|---|---|
| A1 | KEXTS of the shared profile | **done** → `A1_kexts.md` |
| A2 | ANE / GPU / DCP / camera | **done** → `A2_ane_gpu.md` |
| A3 | media stack (MediaToolbox/VT/CM/CMCapture/NRFV4) | **done** → `A3_media.md` |
| A4 | WebKit / JSC / WebGPU | in progress |
| A5 | XNU + sandbox profiles | **done** → `A5_xnu_sandbox.md` |
| A6 | the rest of userland | **done** → `A6_misc.md` |
| A4 | WebKit / JSC / WebGPU | **done** → `A4_webkit.md` |

## Candidates

### A6 (userland, done)

| # | target | pair | what was added | class | reachability | verdict |
|---|---|---|---|---|---|---|
| 1 | `AppleBCMWLANV3_driverkit` (dext) | 27.0GM→27.2b1 | `NAN attribute length %u exceeds the remaining attribute list`, `NAN attribute header runs past the end of the attribute list`, `NAN shared key descriptor body %u too short`, `key data length %u exceeds body %u` | KR (KW possible) | over-the-air Wi-Fi Aware, without association | **not our vector** — DriverKit dext, not kernel; but the class "TLV length without a cross-check" is clean |
| 2 | `AppleH16ANEInterface` + `AppleNeuralEngine` | 27.2 | `Procedure %u IO counts out of range - numInputs %u numOutputs %u max %u`, `input/output symbol index %u out of range, totInputBuffers: %u`, `Too many coalesced input/output surfaces`, `Number of procedures(%u) … exceeds max number(%u)`; all 6 strings = 0 in our kernelcache, the control `split count exceeds kANEMaxBars` = 1 | KW/KR (client counters → driver arrays) | sandboxed app via CoreML/ANE | **priority 1** — the same family as CAL-K1/AVE2, but the IO counters are not checked at all in ours |
| 3 | `NetworkExtension` | 27.3b1→b2 | `Fragment count %u exceeds maximum %u`, `Rejecting request with message ID %lld beyond window`, `forbidden before IKE_AUTH is done`; in ours only the heuristic `Fragment count %u > last received count %u, discarding stored fragments` | KR/DoS (pre-auth reassembly) | remote IKE peer | **not our vector** (network, not kernel) |
| 4 | `bluetoothd` | b3→b4 + increment | `csPhyDebugBufferNotify: chunk_bytes(%u) exceeds the %u usable bytes`, `Beacon service data has unexpected length`, `Unexpected plaintext length` | KR | controller/BLE | weak, root daemon |
| 5 | `DiskImages2` / `diskimagesiod` | b1→b2 | `bytes is smaller than its trailer`, `UDIF XML length … exceeds the maximum of`; in ours only `Can't read UDIF trailer` | KR | needs a DI entitlement | deferred |
| 6 | `libParallelCompression` | 27.2 | `patch_verify_header`, `rawimg_check_memory`, `chunks too large`, `variant too large`, `bad page index/stream position` (11 strings, all 0 in ours) | KR | depends on who supplies a non-Apple blob | check the consumers |
| 7 | `seserviced` / `caraccessoryd` | 27.2 | NFC reader TLV `Malformed/Incomplete reader descriptor`; car archives `archive has no readable info file`, `refusing to write an unkeyed archive` | KR | NFC/car accessory | weak |

Discarded A6: `uarppersonalizationd` (rewritten, 25×), `Network.framework` TLS-ePSK and `wifid` shmem (new subsystems in 27.3), `ANECompiler`/`Espresso` (churn), `CommCenter` (signed carrier assets), MobileAsset/installd/rapportd/safetyalertsd (TYPECONF/DoS/accounting).

### A4 (WebKit, done) — everything checked against the extracted 24A435 dsc, "0" = we have no gate

| # | target | pair | what was added | class | reachability | verdict |
|---|---|---|---|---|---|---|
| A4-1 | WebKit `RemoteMesh` / `libWebKitSwift` | 27.2 **b4→RC** (24B5110a→24B115) | `isValidGeometry(MeshDescriptor…)`, `isValidDescriptor(…, bool)`, `RemoteMesh::update(Vector<UpdateMeshDescriptor>&&…)`, 6× `Invalid message dispatched %s` in `RemoteMesh.cpp:286..305`; additions without removals = a backport | KR/KW in GPUProcess | `<model>` on any page, no entitlement | **priority 1** (together with ANE) — client mesh-descriptor sizes reach GPUProcess without validation; fix window = the Calif wave |
| A4-2 | WebKit `RemoteQueue` (WebGPU) | same b4→RC | `writeBufferWithCopy(… Size64, Vector<uint8_t>&&)`, `writeTextureWithCopy(… Vector<uint8_t>&&, ImageDataLayout, Extent3D)` + 2× `Invalid message dispatched`; in `WebGPU.framework` the check moved from `newData.size()` to `newDataSize(%zu)` | KW+KR in GPUProcess | any page with `navigator.gpu` | priority 2 |
| A4-3 | `libWebKitSwift` (model texture upload) | b4→RC | `rejecting texture level`, `aborting texture upload after invalid level`, `extent of destination level`, `rejecting cube image asset with non-square dimensions`, `rejecting model document that references assets outside itself` | KR + LEAK (path traversal) | `<model>` | priority 3 |
| A4-4 | NetworkProcess blob | 27.2 b2→b3 | `registerInternalBlobURLOptionallyFileBacked: refusing to back a blob with a file path this process is not allowed…` | LEAK / confused deputy | page | medium |
| A4-5 | WebKit downloads | 27.0GM→27.2b1 | `consumeDownloadAuthorization(DownloadID)` + `refusing to start download %llu because it is not authorized` | KW/LEAK | page | medium |
| A4-6 | libANGLE `programBinary` | 27.2 b1→b2 | `Program binary is too small to load`, `Invalid magic value`, `Decompressed size mismatch`, `CRC mismatch after decompression`, `Uncompressed program binary too large` | KR | WebGL page | the deserializer is new ⇒ a concrete OOB is not proven |
| A4-7/8 | libwebrtc (H.264/SDP) | 27.3b1→b2 / 27.2b1→b2 | `SPS id out of bounds`, `PPS or SPS id out of bounds`, `Rewritten SPS NAL unit too large for STAP-A`, `escaped_len overflow`, `InlinedVector::at failed bounds check` | KR/overflow in WebContent | malicious WebRTC peer | outside the kernel |

Discarded A4: `MTLCompilerService` (`entries array exceeds requestSize` — needs a send right), WebCore `Source/Destination buffer too small` (not localized), the new IPC policy `InvalidMessage`/`markCurrentlyDispatchedMessageAsInvalid` (not a bug but an oracle), indirect-draw `clamp*` (refactor), JSC memory64 (validation of a new feature), WebCrypto/TURN/WebDriver BiDi (DoS/spec).

### A1 (KEXTS of the shared profile, done) — checked against the real kext binaries of both kernelcaches

| # | target | pair | what was added | class | reachability | verdict |
|---|---|---|---|---|---|---|
| A1-1 | `AppleDiskImages2` `DIDeviceRequestPool::AllocateBuffersForRequest` (748→840 B) | 27.2b1→b2 | `Requested %zu buffers - does not fit the request buffer count`; on 24A435 `DIDeviceRequestPool`×11, `AllocateBuffers`×0 | **KW** (count from image metadata → fixed kernel array) | DI entitlement / image | the gate really is absent |
| A1-2 | `apfs` chunk-info | 27.2RC→27.3b1 (3288.60.7) | `error: chunk info index %u out of range for cib %u chunk info count %u`; the path (`spaceman_init_cib`, `ci_index`) exists in ours, the index comes from the container | **KR** → spaceman bitmap math → KW possible | mount a crafted APFS (needs entitlement/image) | interesting, but a carrier is needed |
| A1-3 | `usb.cdc.ncm` `AppleUSBNCMData::armRead` (404→528) | 27.2b1→b2 | Apple now **patches** `wNdpIn/OutAlignment` instead of trusting them | KR/KW (datagram offsets) | malicious USB-NCM gadget (physical) | outside the app vector |
| A1-4 | `DiskImages` `IOHDIXHDDrive::processPropertyList` (884→976) | 27.2RC→27.3b1 | `rejecting attach, non-512 block size %lld (rdar://185717528)` + `bad block-size multiple` — **the radar number = a silent security fix** | TYPECONF → KW/DOS (block size poisons the byte math of the whole storage stack) | attach an image plugin | strong signal, medium reachability |
| A1-5 | `IOAudioCodecs` `A5AC3PassThrough` | 27.2b4→RC | `input packet too large for output packet`, `insufficient input packet` — neither an upper nor a lower bound before the copy | **KW** | app-supplied passthrough audio frames | priority within A1 (in the Calif window) |
| A1-6 | `AppleHIDTransportFIFO` | 27.3b1→b2 | new assert `report->getLength() <= _controlPayloadCapacity` | KW | internal HID transport | weak |
| A1-7 | `AppleActuatorDriver` | 27.2b2→b3 | `Report struct … length [%u] is larger than max buffer size [%zu]`, `OVERRUN/UNDERRUN: mtReportID … reportLength of %d`; `reportLength` in ours ×0 | KW | digitizer→actuator | weakest reachability |

Discarded A1 (with the rationale in the file): `IOACIPCFamily` (the whole delta = a new debug-logger UC in 27.3b1; the BAR gate already exists in ours — an attribution trap: the string is 2 in the whole kernelcache, 0 in the extracted kext), `IOGPUFamily` (all the residency-set machinery was introduced in the same build), `AppleSEPManager` OOL asserts (refactor, we already have them), `AppleProcessorTrace`, `ApplePTD`/`AppleSecurityResearch` (new surface in 27.3b1, 0 in ours in both), the rest is telemetry/self-test.

**Important correction to the corpus (from A1):** `27_0_24A437_vs_27_2_24B5084k/KEXTS/{AppleConvergedIPCBBControl,IOACIPCFamily}.md` are byte-for-byte identical (md5) to the copies from `27_2_24B115_vs_27_3_24C5037i/`, and the strings themselves are absent in both 24A435 and 24B115 ⇒ the real point of appearance is 27.3b1, the "27.2b1" label in the diff is an artifact. This does not affect the conclusion "we don't have this", but the dating of these two files cannot be used.

### A2 (ANE / GPU / DCP / camera, done)

| # | target | pair | what was added | class | reachability | verdict |
|---|---|---|---|---|---|---|
| A2-1 | ANE `liveInParam` offset | 27.2RC→**27.3b1** | `+ liveInParam value %lld is negative`, `* stride 0x%llx overflows`, `+ offset 0x%llx is outside its buffer (size 0x%llx)`, new `validateLiveInParamOffsets`. We only have the **value** check (`failed range check. Valid start/stop/step` ×2) and the computation itself (`liveInParamValue=… stride=… liveInParamComputedValue=…`), but **not** the offsets | **KW / DMA-RW** (`offset = value×stride`, written into the SNE bar; `invalid liveInParam offset: 0x%x` — 32 bits) | the app sets flexible shapes via CoreML → live-in values; the direct UC `H11ANEInDirectPathClient` is gated by a sandbox exception (`intelligencecontextd`, `gpu-worker-accessory`, `MagnifierAngelExtension`) | **priority 1** among the kext leads |
| A2-2 | ANE `classifyFaultingDVA` + `DART verdict:` trio | 27.2b1 | UAF-DVA / "wild descriptor, out-of-range bar offset" / "DVA 0 — never programmed", tracker `Recently unmapped DART allocations:`, `Ignoring firmware free request … not owned`; in ours 0, in 24B115 ×3 | UAF / DMA-RW | — | **proof that the path really faulted**, not just diagnostics |
| A2-3 | ANE chaining clamp | 27.2b1 | `Firmware reported %u chaining input buffers, clamping to %u`; before the fix `total chaining input buffers: %d, output sets: %d`; entitlement `com.apple.ane.allow-dataChaining-access` | KW/DOS | app with an entitlement exception | medium |
| A2-4 | ANE indices from program-blob | 27.2b1 | `input/output symbol index %u out of range`, `IO counts out of range`, `Invalid procedureId … Total procedures`, `mutable kernel procedure_id … out of range`, coalesced-surface counts | KW/KR | CoreML graph | medium; the procedure-count check **did** exist before the fix (reword `%d`→`%u`), the index checks did not |
| A2-5 | ANE mutable weights vs KVA | 27.2b1 | `Mutable weight mapping … exceeds the 0x%llx reservation`; we don't have the subsystem (`Kernel VA reservation` ×0), the app supplies patched weights via `…/Library/Caches/com.apple.aned/` | KW | app-side | medium |
| A2-6 | ANE program attach | 27.3b1 | `Rejecting program attach: caller has no team ID and is not a platform binary`; before the fix attach to someone else's `programHandle` by a single signature → someone else's wired buffers | LEAK/KW | only direct-path UC | medium |
| A2-7 | M2Scaler (beyond `analysis/m2scaler_27_2_fixmap.md`) | 27.3b1 | `validateBufferRegions`, `region offset + yOffset rows exceeds plane limit`, tile-data extent, `not a supported square tile`, HCU entry bounds, `SDR loadWritePointer: out-of-range … from FW` | DMA-RW | sel-1/sel-4 UC, app-openable | **STRONG** — a continuation of Wave-4 one layer deeper into PIODMA |

Plus (in the file): ANE bar-info (2 counters → 4: liveInParam/kernelSplit were read past the structure), `IOMobileGraphicsFamily-DCP` `map_block_buf: block_size too small for addr_offs/size_offs`, `AppleSPURose` batch `size >= sizeof(...)`, `SecureRTBuddyProxy` `endpointNumber < 64`, RTBuddy metric-blob parser, `PearlSEP` `replySize >= sizeof(start_matching_output_t)`.
Discarded A2: AppleCamera (`ispAddress is out of bounds` already exists in ours — the check moved during the PearlCam→CamIn refactor, −338 lines), AppleDCP, AppleMobileDispH19P-DCP, AGXG19P, PearlExclaveSEPDriver, ANE 27.2b2/b3/b4 (mailbox-size — the producer is firmware, DoS).

**Reachability boundaries (important):** through CoreML the app controls the graph shape, counters, coalescing, live-in values and the lifetime of surfaces/programs — but **not** DVA or the bar table. So two classes are real: offset arithmetic (A2-1/4/7) and lifetime (A2-2).

#### A2-1 verification (done manually, 2026-11-30)

* In `com.apple.driver.AppleH16ANEInterface` **24A435** there is only: the log `liveInParamValue=0x%llx stride=0x%llx liveInParamComputedValue=0x%llx` in **two** places — code `0xfffffff008c461b4` (string `0xfffffff007463017`) and `0xfffffff008c46db0` (string `0xfffffff0074632f7`); next to it `0xfffffff008c46e78` — `[ERROR] ProcId: %u op_idx: %u liveInParam Value: %lld failed range check. Valid start: %lld stop: %lld step: %lld` and `dynamicOffset is not 64-bit aligned =%lld!!` (`0xfffffff008c46ef8`).
* The strings `outside its buffer`, `liveInParam offset`, `overflows` (for offset/stride) are **absent in both 24A435 and 24B115** ⇒ the offset check appeared only in 27.3b1; in 27.2 RC it did not exist yet. So on our device it is guaranteed absent.
* Tools for such checks (added today): `scripts/ds_strva.py` (string → VA), `scripts/ds_adrp_scan.py` (VA → the code that materializes it; `otool -tvV` on the carved kext returns 0 instructions, `/usr/bin/objdump -d --start-address/--stop-address` works), `scripts/ds_str_be.py` (string in both kernelcaches → verdict).
* Remaining: analyze the arithmetic around `0xfffffff008c46b00–0xfffffff008c46d40` (value×stride multiplication → write into the bar) and confirm that the offset goes into the SNE bar without being bounded by the buffer size.

### A5 (XNU + sandbox, done)

Corpus coverage (important): `KEXTS/com.apple.kernel.md` exists in 7 of 10 pairs. In `24A435→24A437`, `24A437→24A446`, `24B115→24B156` there is no `KEXTS/` directory at all — this may mean "the kexts did not change", or it may mean "the diff was not generated"; there is no way to check (we don't have the GM kernelcache). Therefore the kernel delta is really measured from 24A437, and the 27.3 kernel delta is unverifiable in principle — we don't have the 27.3 kernelcache.
DYLIBS: from the kernel environment only `libsystem_kernel`, `libsystem_trace`, `libsystem_platform`, `libsystem_containermanager` changed. `libxpc`, `libdispatch`, `securityd`, `trustd`, `amfid`, Seatbelt — no diff files in any pair ⇒ the "XPC/Seatbelt fix" class is dead in this corpus.

| # | target | pair | what was added | class | reachability | verdict |
|---|---|---|---|---|---|---|
| A5-1 | `m_sum16` / `bsd/kern/uipc_mbuf2.c` | 27.0GM→27.2b1 | `mbuf %p len (%u) < off+len (%u+%u)` — was `%d` | KR/LEAK (+KW via `m_adj_sum16`) | packet path; a negative `off` passed the comparison | STRONG as a gate; cannot be reached directly from an app |
| A5-2 | `vm_entry_lock.c` | 27.0GM→27.2b1 | `VM entry %p lock shared lock overflow <v:%d c:%c%c w:%c%c>` | DOS→TYPECONF (4-bit nibble of waiters) | any app, many threads on one shared entry | STRONG |
| A5-3 | exclaves IPC | 27.3b1→b2 | assert `trunc_page_64(ipcb_paddr) == trunc_page_64(ipcb_paddr + sizeof(...)-1)`; `is_sk_shared_rw(trunc_page_64(ipcb_paddr))` instead of raw pa | DMA-RW/KW in the SK framebank | an exclave side is needed | not our vector |
| A5-4 | `copyio` vectors | 27.2RC→27.3b1 | `n %p bad copy len %d`, `!upl->is_copyout_from` | KW/KR | the widest gate of the slice | WEAK (no 27.3 kernelcache to check) |
| A5-5 | task/cs entitlements | 27.2b1..b4 | `com.apple.private.verified-jit-mode`, `…vfs.unmunged-access-time`, `…cs.debugger`; in 27.3 `verified-jit-mode` was granted to **WebContent** | TYPECONF(JIT)/LEAK(atime) | the gate exists | STRONG gate, WEAK effect |
| A5-D1 | `libsystem_trace` (`_os_metric_get_bin_count`, `__os_metric_create_impl` 312→596) | 27.2 | `BUG IN CLIENT OF LIBTRACE: custom histogram cannot have greater than (128 / 2) bins.` — in 24A435 **0**, in 24B115 **1** | length/type-confusion in userland, the metric is flattened into os_log → logd | **a sandboxed app can call it directly, no entitlement needed** | **the only app-accessible candidate in the slice**, but not kernel |

Discarded A5: the whole 27.2 coredump/KDP block (≈300 of the 395 diff lines), TLS-PSK/ipsec-offload/`feth` (new subsystems in 27.3, no pre-fix state), RACK `clamp partial-below snd_una` (DoS from a peer), PMU tables, SPTM `Page modified after framebank withdraw`, boot-arg checks, `vm_compressor` segment limit (device-tree, not attackable), the removed `protect_privileged_from_untrusted` (looks like a rename).

**Sandbox (top-5, method — multiset of stripped lines):** (1) `nesessionmanager` received `(kernel-mig-routine mach_vm_region_recurse)` in `require-any` → a kernel-VA oracle from NEFilter; (2) `PerformanceTraceService` — `kernel-mig-routine task_set_exc_guard_behavior`; (3) the third-party app profile (`Collection/container.md`) — new mach-lookups `com.apple.appledepthd`, `com.apple.ThreadNetwork.xpc`; (4) `proximitycamerad` — all at once `IOGPUDeviceUserClient`, `IOSurfaceRoot(UserClient)`, `AGXAccelerator`, `AppleJPEGDriverUserClient`; (5) the `AppleCredentialManager` bundle was granted to `mobile_installation_proxy`, `misagent`, `installd` neighbours, `findmydeviced`. Not a single narrowing except harmless ones.

**A5 conclusion: there is no live set in XNU/Seatbelt** — 27.2/27.3 only widened the sandbox. The live bugs sit in the kexts and in WebKit/GPU, which matches what A1/A2/A4 have already found.

### A3 (media stack, done) — and the corpus's main methodological finding

**The "27.2b1 megawave" trap.** The whole gigantic delta of the media frameworks in the `27.0GM→27.2b1` pair (CoreMedia +9276 lines, VideoToolbox +8467, MediaToolbox +36665, CMCapture +20771, all VideoProcessors) is **Apple's internal debug log**, reverted in b3. Checked with sets: `+` from b1 minus `−` from b3 leaves almost nothing (for MediaToolbox 36656 added / 36634 removed → **22** survivors). It is also confirmed against the shipped caches: all the loud b1 strings are absent in both 24A435 and 24B115. Therefore "CMBlockBuffer `(offset+dataLength) exceeds blockLength`", "VT blitter `out of bounds write plane`", "HEIF grid extent" are **noise**. Tool: `scripts/ds_b1wave.py <name>`.

Companion rule: *add ≈ del in a reciprocal pair = revert, not a fix*. That is how `VCPHEVC.videocodec b4→RC` was discarded (score 600, 1230 additions, and 12/1230 in the reverse pair) — its `OOB destination for tile`, `DPB overflow!`, `MaxDpbSize constraint violated` **are present on 24A435**.

| # | target | pair | what was added | class | reachability | verdict |
|---|---|---|---|---|---|---|
| A3-1 | **ImageIO** (in-process parser) | 27.2 **b4→RC** | JPEG markers `marker 0x%04X is out of bounds … skipping`, `markerLength too big` (was `WARNING: check markerLength`); thumbnail offset+len in **three** places: our known `CGImagePluginInitThumbJPEGAtOffset…` + **new** `extractImageInfo:` and `initThumbnail:`; `short read for tag %d, count: %d`; `decodeStrip/TilePlanar … the scatter needs %llu`; ICO `header+pixels+mask exceeds %zu bytes` | KW/KR | **in-process**: on 24A435 the ImageIO parsers run in the calling process (XPC `com.apple.imageio.<fmt>` + ASR gate is already 27.3, i.e. a mitigation) | **PROVEN**, our track + 2 new sites |
| A3-2 | **CoreVideo** `CVPixelBufferCreateWithPlanarBytes` | 27.3b1 | full geometry validator: `planeBaseAddress+size overflows`, `planeHeight*planeBytesPerRow overflows`, `planes do not fit inside dataPtr..dataSize`, `planeWidth/Height != required by image W/H & subsampling`, `bytesPerRow too small for width` | KW/KR **at the buffer recipient** | public API, sandboxed app, no entitlement needed | **PROVEN**; we have none of the checks (and not in 27.2 either) |
| A3-3 | **AVD.videodecoder** | b4→RC | MV-HEVC `RequestedMVHEVCVideoLayerIDs`: `videoLayerID %d out of range [0,%d)`, `not declared in VPS`, `numLayersToDecode %d exceeds supported 2` (the function existed before the fix) | TYPECONF→KW (userland → AppleAVD) | video daemon (videocodecd) | **PROVEN**; same class "layer from the bitstream" as AVE2-VPS, but in the decoder |
| A3-4 | **ImageIO** (parsers that live on our device) | b1, **survived** b3 | `decode buffer too small: need %zu bytes (%zu x %zu), have %zu`, `_bitsPerPixel too small for 4 channels`, `DDS/ASTC: image dimensions overflow`, APNG `fcTL`/`truncated chunk header` (ASTC×38, fcTL×7 on 24A435) | KW heap | in-process | **PROVEN** |
| A3-5 | **ave.videoencoder** (913.63.1) | b2→b3 | `AV1 reorder hold overflow, dropping frame`, `ready FIFO overflow`, `WrapAV1BlockBuffer bad size %zu`, `m_iAV1TokenCount >= 0 && < 32`, `num_negative_pics <= 16`, `iSampleSize > 0`, temporal-layer ≤ 7 | KW/LEAK — **a new channel in our AVE binaries** | video daemon / our CAL-K1 pipeline | **PROVEN** |
| A3-6 | CMCapture | b1, survived | `currentMode has invalid geometry (%dx%d @ %.2fHz); reporting videoSettings as nil` + 6× time-machine metadata count/port mismatches | TYPECONF/DOS | camera | PROVEN |
| A3-7 | CoreGraphics | b3→b4 | `CG-SEC-187882136: used-cmap codespace-dimension mismatch` — the **second** CG-SEC besides our type-5 (#187882049) | DOS/KR | PDF rendering | STRONG, not investigated |

Discarded A3: the whole b1 megawave (see above), `VCPHEVC.videocodec b4→RC` (revert), `too many slices!`/`AVC_MAX_SLICES` (rename), H16ISP b3→b4 (new proximity feature), `JPEGH1 height must be >16` (b1, removed in b3), AudioToolbox/AudioDSP (1:1 churn).

**A3 tooling correction:** `ipsw dyld extract` for **CoreMedia / VideoToolbox** yields a binary with an uncoalesced `__cstring` — grep returns 0 in **both** builds. Check them only against the whole cache (`grep -a -l -m1 -F` over `dyld_shared_cache_arm64e*`, ~2 s per pattern). ImageIO, VCPHEVC, AVD extract correctly (proven differentially).

---

## FINAL RANKING (all 6 agents)

Priority = (reachability × memory class), not diff size.

| # | candidate | who triggers it | fix window | class | verification status |
|---|---|---|---|---|---|
| 1 | **A4-1** WebKit `RemoteMesh` mesh descriptors (`isValidDescriptor`/`isValidGeometry` = 0 in ours) | any page → GPUProcess | 27.2 **b4→RC** | KW/KR | strings verified in dsc 24A435 |
| 2 | **A3-2** CoreVideo planar geometry `CVPixelBufferCreateWithPlanarBytes` | sandboxed app, public API | 27.3b1 | KW/KR | verified against both caches |
| 3 | **A2-1** ANE `liveInParam` offset (`value×stride` without a bound) | CoreML app (ANE direct UC behind a sandbox exception) | 27.3b1 | KW/DMA-RW | code sites found: `0xfffffff008c46db0`, `0xfffffff008c461b4`, gate `0xfffffff008c46e78` |
| 4 | **A3-1** ImageIO JPEG marker/thumbnail offset (3 sites, 2 new) | in-process parser | 27.2 **b4→RC** | KW/KR | PROVEN against the caches |
| 5 | **A1-5** `IOAudioCodecs` A5AC3PassThrough (neither an upper nor a lower bound) | app passthrough frames | 27.2 **b4→RC** | KW | requires RE |
| 6 | **A3-5** `ave.videoencoder` AV1 reorder/FIFO/token-count | video daemon | 27.2 b2→b3 | KW/LEAK | requires RE |
| 7 | **A3-3** AVD MV-HEVC `RequestedMVHEVCVideoLayerIDs` | videocodecd | 27.2 b4→RC | TYPECONF→KW | requires RE |
| 8 | **A1-1** `AppleDiskImages2` request-buffer count | DI image | 27.2b1→b2 | KW | requires an entitlement assessment |
| 9 | **A5-D1** `libsystem_trace` bin-count (0→1) | sandboxed app | 27.2 | userland type-confusion → logd | the only app-accessible one, but not kernel |
| 10 | **A1-4** `DiskImages` block-size (`rdar://185717528`) | image attach | 27.3b1 | TYPECONF→KW | medium reachability |

**Where to look next (in descending order):** A4-1 → A3-2 → A2-1. All three are "client size/offset without a check", and all three are already localized down to files/functions.
