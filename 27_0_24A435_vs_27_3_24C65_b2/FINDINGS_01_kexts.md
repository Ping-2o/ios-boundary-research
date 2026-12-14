# A1 — KEXTS slice: IOKit families, apfs, SEP, baseband/converged-IPC, power, USB, network kexts

Slice: 45 distinct kexts in `ipsw-diffs-27rc/iOS/*/KEXTS/` after excluding
`ANE|AGX|DCP|Graphics|Scaler|Camera|CamIn|SPURose|RTBuddy|Pearl|ISP|AppleH1[0-9]|AVE2|AppleAVD`
and `com.apple.kernel` (A5). 63 validation-smelling added strings reviewed.

**Ground truth used:** every claim below was checked against the real binaries, not the diff text.
Per-kext Mach-Os extracted with
`ipsw kernel extract <kernelcache> --all -o <dir>` (300 kexts, 0.5 s each build) from
`24A435__iPhone17,5/kernelcache.release.iPhone17,5` and
`24B115__iPhone17,5/kernelcache.release.v59.decompressed`; string counts are byte counts inside the
kext's own file, so they are attributable (*the whole-kernelcache `grep -a` is not* — it merges all
300 kexts and produced two false positives here, see §3).

Corpus note (affects other agents): `27_0_24A437_vs_27_2_24B5084k/KEXTS/com.apple.driver.AppleConvergedIPCBBControl.md`
and the `27_2_24B115_vs_27_3_24C5037i/` copy are **byte-identical (md5 a10f13c9…)**; same for
`IOACIPCFamily` (07f84ee0…). For both kexts the strings are absent from *both* 24A435 and 24B115,
i.e. the real landing point is 27.3b1 and the "27.2b1" attribution is a corpus artifact. Treat
duplicate-md5 pairs as one event at the later build.

---

## 1. Ranked candidates

| # | kext | pair (landing) | added line (quoted, file:line) | class | who can drive it | conf |
|---|---|---|---|---|---|---|
| 1 | `com.apple.driver.AppleDiskImages2` | 27.2b1→b2 | `"[%d (ctx)] %s::%d: Requested %zu buffers - does not fit the request buffer count\n"` (:34) + fn `DIDeviceRequestPool::AllocateBuffersForRequest` 748→840 (:30) | **KW** (kernel heap OOB) | disk-image metadata (plist) via `diskimages-helper`/DiskImages2; app-deliverable DMG | STRONG |
| 2 | `com.apple.filesystems.apfs` | 27.2RC→27.3b1 | `"%s:%d: %s error: chunk info index %u out of range for cib %u chunk info count %u\n"` (:31) | **KR** (kext heap OOB read → spaceman arithmetic) | crafted/corrupt APFS container; mounted DMG | STRONG |
| 3 | `com.apple.driver.usb.cdc.ncm` | 27.2b1→b2 | `"Patching invalid NCM 1.1 NTB parameter wNdpInAlignment %d\n"` (:28) / `wNdpOutAlignment` (:29) + fn `AppleUSBNCMData::armRead` 404→528 (:26) | **KR/KW** (NTB datagram OOB) | malicious USB-NCM gadget / Lightning–Ethernet accessory (physical) | STRONG |
| 4 | `com.apple.driver.DiskImages` | 27.2RC→27.3b1 | `"IOHDIXHDDrive::processPropertyList: rejecting attach, non-512 block size %lld (rdar://185717528)\n"` (:28) + `bad block-size multiple` (:27) + fn 884→976 (:24) | **TYPECONF → KW/DOS** (block geometry poisons IOStorage/apfs byte math) | plist at image attach | STRONG |
| 5 | `com.apple.driver.IOAudioCodecs` | 27.2b4→RC | `"A5AC3PassThrough::%s input packet too large for output packet\n"` (:27) / `"… insufficient input packet\n"` (:28) | **KW** (packet copy overflow) | app-supplied compressed/passthrough audio frames | STRONG |
| 6 | `com.apple.driver.AppleHIDTransportFIFO` | 27.3b1→b2 | `"report->getLength() <= _controlPayloadCapacity"` (:31) | **KW** (control-report overrun) | HID transport client (internal digitizer/accessory) | WEAK reach |
| 7 | `com.apple.driver.AppleActuatorDriver` | 27.2b2→b3 | `"… Report struct [ID:0x%02x] length [%u] is larger than max buffer size [%zu]\n"` (:29) + `OVERRUN/UNDERRUN: mtReportID …` (:30,:31) | **KW** (HID report buffer overrun) | internal multitouch/actuator HID path only | WEAK reach |
| 8 | `com.apple.driver.AppleSEPCredentialManager` | 27.0GM→27.2b1 | `"newValue && newValueSize == sizeof(ACMDeviceInfo)"` (:41) | **KR/TYPECONF** (short-length property copy) | entitled proxy daemon | WEAK |
| 9 | `com.apple.filesystems.apfs` | 27.2b3→b4 | `"… apfs_rr: cleanup 0 failed to decrement head split crypto refcount (ret %d) \n"` (:28) + `cleanup first|last` (:29,:30) | **UAF/LEAK hint** (crypto-refcount imbalance) | crafted container + clone/split workload | WEAK |
| 10 | `com.apple.driver.AppleConvergedIPCBBControl` | 27.3b1 | `"pdp:%s: size (%u) out of range.\n"` (:140), `"Invalid bar Index for MSI-X: %u!"` (:51), `"dart window range: %p --> %p"` (:67) | DOS/KR (modem PDP) | baseband / modem firmware | WEAK |
| 11 | `com.apple.driver.AppleSEPKeyStore` | 27.0GM→27.2b1 | `"\"device state der too big to cache: %u > %zu\" @%s:%d"` (:33) | DOS/LEAK | SEP keystore user client (entitled) | WEAK |

---

## 2. Details

### 2.1 AppleDiskImages2 — request-buffer count not bounded (**KW**, best in slice)

Pair `27_0_24A437_vs_27_2_24B5084k`-adjacent `27_2_24B5084k_vs_27_2_24B5089g`, file
`KEXTS/com.apple.driver.AppleDiskImages2.md`:

```
:27  ~ __ZN20AppleDiskImageDevice14PrepareRequestE… : 756 -> 748
:30  ~ __ZN19DIDeviceRequestPool25AllocateBuffersForRequestEP15DIDeviceRequestmbPFbPvES2_ : 748 -> 840
:33  + "IOReturn DIDeviceRequestPool::AllocateBuffersForRequest(DIDeviceRequest *, size_t, bool, abort_request_allocation_fn_t, void *)"
:34  + "[%d (ctx)] %s::%d: Requested %zu buffers - does not fit the request buffer count\n"
```
`+92` bytes in `AllocateBuffersForRequest` = the check itself was inserted into that function.
Signature is `(DIDeviceRequest *, size_t buffers, bool, …)`: the **count is a caller argument**, and the
new message says the count did not fit the request's fixed buffer-array ("the request buffer count").
Pre-fix inference: the loop populated `req->buffers[0 … count-1]` / programmed as many DMA segments as
asked, with only the *byte* size checked (cf. `SetupDormantRequestBuffers` 580→572, unchanged logic) —
i.e. a count straight out of the image's segment/decompression metadata sized a fixed kernel array /
DART map. Class: attacker-chosen count → kernel heap write past a fixed-size array, or a DART window
believing it has N segments.

Reachability: no app-facing user client — `com.apple.private.DiskImages`-style clients only, i.e. the
`diskimages-helper` / DiskImages2 daemon (root) attaching a DMG that arrived in a file. Same delivery
shape as the entry-side ImageIO path: one crafted file, no entitlement on the attacker's side.

Confirm (per-kext, both builds):
```bash
D="<firmware>"
ipsw kernel extract "$D/24A435__iPhone17,5/kernelcache.release.iPhone17,5" com.apple.driver.AppleDiskImages2 -o /tmp/k435
python3 -c "print(open('/tmp/k435/com.apple.driver.AppleDiskImages2','rb').read().count(b'does not fit the request buffer count'))"   # 0
strings -a /tmp/k435/com.apple.driver.AppleDiskImages2 | grep -c DIDeviceRequestPool                                      # 11 (pool exists, no count check)
# same kext from 24B115 → 1 / 12
```
Measured: 24A435 `does not fit…`=0, `AllocateBuffers`=0, `DIDeviceRequestPool`=11 ·
24B115 =1/1/12. Confidence **STRONG** (absent pre-fix; function-level delta at the validating site).

### 2.2 apfs — chunk-info index vs per-cib count (**KR**)

`27_2_24B115_vs_27_3_24C5037i/KEXTS/com.apple.filesystems.apfs.md:31` (apfs 3288.42.1 → 3288.60.7,
build date `2026/10/24`):

```
+ "%s:%d: %s error: chunk info index %u out of range for cib %u chunk info count %u\n"
```
The path exists on our device — 24A435 apfs already carries `spaceman_init_cib`, `spaceman_cib_sanity_check`,
`failed to read cib %d`, `skip bad chunk info ci @ block %lld (cib %lld) ci_index 0x%x …` (`cib` ×17).
The *new* check compares a container-supplied chunk-info **index** against the `ci_count` of the cib it
was found in. Pre-fix inference: the existing "skip bad chunk info ci" sanity check validated the
entry (ci_addr/block) but indexed the per-cib chunk-info array without clamping to `ci_count` → a
crafted container yields an OOB read of kext heap (spaceman bitmap/chunk-info array neighbour) and the
read value then feeds allocation/bitmap arithmetic (`ci_addr`, `xid`) → escalation to a write is the
normal shape for spaceman bugs.
Reachability: a crafted APFS container (DMG in a downloaded file, or a corrupted external volume) →
kernel apfs through the same daemon-driven mount as §2.1. No app entitlement needed at the app layer.
Confirm:
```bash
ipsw kernel extract "$D/24A435__iPhone17,5/kernelcache.release.iPhone17,5" com.apple.filesystems.apfs -o /tmp/k435
python3 -c "print(open('/tmp/k435/com.apple.filesystems.apfs','rb').read().count(b'chunk info index'))"  # 0
strings -a /tmp/k435/com.apple.filesystems.apfs | grep -c 'ci_index'                                     # 1 (path present)
```
Measured 0 on both 24A435 and 24B115 → genuinely post-RC (27.3b1). Confidence **STRONG** for
"check absent on our build"; the KR-vs-KW conclusion is inference, no disassembly.

### 2.3 usb.cdc.ncm — NCM NTB alignment fields unvalidated (**KR/KW**)

`27_2_24B5084k_vs_27_2_24B5089g/KEXTS/com.apple.driver.usb.cdc.ncm.md` (404.0.0.0.0 → 404.40.2.0.0):
```
:26  ~ __ZN15AppleUSBNCMData7armReadEP15InputPipeRecord : 404 -> 528
:28  + "Patching invalid NCM 1.1 NTB parameter wNdpInAlignment %d\n"
:29  + "Patching invalid NCM 1.1 NTB parameter wNdpOutAlignment %d\n"
```
`armRead` (the RX arm path) grew +124 bytes; Apple now *patches* the two alignment fields instead of
trusting them. These come from the device's CDC-NCM functional descriptor / NTB header — attacker
controlled if the attacker is the USB device. Pre-fix: `wNdpIn/OutAlignment` (a 16-bit field, legal
values 0/4/8/16) went straight into the datagram-offset computation (`NTH16`/`NDP16` alignment), so 0 or
a non-power-of-two value yields a misaligned / out-of-window datagram pointer → OOB read (and on the TX
path, an OOB write of the packet tail). Class **KR/KW**.
Reachability: needs a malicious USB Ethernet gadget (or a compromised Lightning/USB-C Ethernet
accessory) — physical, but iOS acts as USB host for such adapters. Field check: 24A435 ncm has
`wNdpInAlignment`×1 (field referenced, no patch message), 24B115 ×2.
Confidence **STRONG** (message + function delta; exploitability depends on physical access).

### 2.4 DiskImages — non-512 block size accepted at attach (**TYPECONF**, rdar-filed)

`27_2_24B115_vs_27_3_24C5037i/KEXTS/com.apple.driver.DiskImages.md` (710.0.0.0.0 → 710.60.2.0.0):
```
:24  ~ __ZN13IOHDIXHDDrive19processPropertyListEv : 884 -> 976
:27  + "IOHDIXHDDrive::processPropertyList: rejecting attach, bad block-size multiple %llu (rdar://185717528)\n"
:28  + "IOHDIXHDDrive::processPropertyList: rejecting attach, non-512 block size %lld (rdar://185717528)\n"
```
The `rdar://` reference is Apple's own bug number — a *silent* security fix. `processPropertyList`
parses the attach plist (`block-size`, `size`, segment list) supplied by the DiskImages client. Pre-fix:
any `block-size` was accepted (0, 1024, or a value not dividing the backing-store length). That value
becomes the `IOBlockStorageDevice` block size, i.e. it multiplies into every byte offset in the storage
stack above it (DI → apfs), and a `0`/non-multiple value divides by zero or truncates the last block →
kernel fault, and in the non-multiple case a read/write past the mapped backing buffer.
Reachability as §2.1. Nearest pre-fix binary: `DiskImages 710.0.0.0.0` on 24A435 (its only cstring
change vs 24A437 is `710`). Confidence **STRONG** (both rejections + fn delta + rdar id).

### 2.5 IOAudioCodecs — A5 AC3 passthrough packet sizing (**KW**)

`27_2_24B5110a_vs_27_2_24B115/KEXTS/com.apple.driver.IOAudioCodecs.md` (210.2.0.0.0 unchanged version,
`__TEXT.__cstring` 0x487→0x4f6, +1 function):
```
:27  + "A5AC3PassThrough::%s input packet too large for output packet\n"
:28  + "A5AC3PassThrough::%s insufficient input packet\n"
```
Two opposite size rejections on one copy routine = the input length was before neither bounded above
nor below against the output packet. Pre-fix: an AC3/E-AC3 frame with a declared size larger than the
output packet (or shorter than a full frame) was copied frame-wise into the codec's output buffer →
heap overflow of `output_len - in_len` bytes in kernel context. Reachability: the audio data path —
a process feeding passthrough frames (AudioToolbox / `kAudioFormatAC3` on a passthrough device). Any
app that can open an output stream is a candidate driver; no additional entitlement implied.
Measured: `PassThrough` 24A435×3 / 24B115×5, `packet too large` 0/1. Confidence **STRONG** on the
check being new, **MEDIUM** on app-reachability (needs a passthrough-capable route).

### 2.6/2.7 HID report-length family (AppleHIDTransportFIFO, AppleActuatorDriver)

`27_3_24C5037i_vs_27_3_24C5049d/…/AppleHIDTransportFIFO.md:31`:
`+ "report->getLength() <= _controlPayloadCapacity"` — an assert inserted where a control report is
written into a fixed-capacity payload buffer. 24A435: `_controlPayloadCapacity`=0.
`27_2_24B5089g_vs_27_2_24B5099f/…/AppleActuatorDriver.md:29–31`: `Report struct … length [%u] is
larger than max buffer size [%zu]`, plus `OVERRUN`/`UNDERRUN: mtReportID … has reportLength of %d,
attempting to write %d bytes`. 24A435 actuator: `mtReportID`×3, `reportLength`×0 → the length was
never compared before the write. Class **KW** both. Reachability is the limiter: both are on the
*internal* HID transports (digitizer → actuator sync), so an attacker needs the touch controller
already; listed for completeness, not as a chain step.

### 2.8–2.11 minor

* `AppleSEPCredentialManager` (:41, 27.0GM→27.2b1): `"newValue && newValueSize == sizeof(ACMDeviceInfo)"`
  — a `setProperty` length check added for `DataValidation_DeviceInfo` (`newValueSize` from the setter,
  previously unvalidated → code read past a short caller buffer). KR, entitled client only.
  24A435 = 0.
* `apfs` 3288.40.17→3288.42.1 (`27_2_24B5099f_vs_27_2_24B5110a/…apfs.md:28–30`): three new
  "failed to decrement … crypto refcount" warnings in the `apfs_rr` cleanup path — an *ignored* return
  value on a refcount that gates per-file crypto-key destruction (leak → stale key/UAF window).
  Diagnostic-only evidence, no gate; ranked 9.
* `AppleConvergedIPCBBControl` (:140 `pdp:%s: size (%u) out of range.`, :51 `Invalid bar Index for
  MSI-X`, :52 `Invalid index %d`, :67 `dart window range`): all absent in 24A435 **and** 24B115; the
  `pdp` size check is the interesting one (modem-supplied PDP interface size) but the driver is fed by
  baseband firmware, i.e. a modem-side bug, out of our reach from userspace.
* `AppleSEPKeyStore` (:33): `"device state der too big to cache: %u > %zu"` — cache bound, DOS.

---

## 3. Dropped, and why

* **IOACIPCFamily** (score 44, `index out of range %d`, `write falls outside BAR`, `mmioWrite`,
  `IOAppleConvergedIPCLogger`, `registerUserKnob`): the whole 311→313 delta is a *new debug-logger user
  client* landed at 27.3b1 (the "27.2b1" copy is the same md5). The BAR bound already exists on our
  device — whole-kernelcache `grep -a -c 'write falls outside BAR'` = **2** on 24A435 while the
  extracted `IOACIPCFamily` kext = **0**, i.e. the string belongs to another kext (attribution trap).
  New code ⇒ no pre-fix path to exploit; also entitlement-gated. Not a live bug for us.
* **IOGPUFamily** (27.3b1: `"Evicted member not found in main set"`, `freeToWireSysMemoryStrictLRU`,
  `disable_partial_evict`, *"Disable residency-set reclaim mitigations: demand full-teardown instead of
  partial evict"*): looks like a UAF mitigation, but the whole residency-set reclaim/evict machinery is
  introduced in the same 163.1.4 build (the 27.2RC side only has the `requiredBytes/preparedBytes`
  wiring diagnostics). No partial-evict code on 24A435 ⇒ nothing to exploit. Checked: all four strings
  = 0 in both caches. Watch it in the *next* diff pair.
* **AppleProcessorTrace** (`absMaxThresh < chunks_size`): the diff also **removes**
  `absMinThresh <= absMaxThresh` and renames `absMaxThresh < chunks.size()` — a refactor
  (`chunks` vector → `chunks_size` member), not a new gate. `absMaxThresh` already ×2 on 24A435.
* **AppleSEPManager** (`_recv_ool_size <= sep_page_size * getReceiveOolMaxPages()` etc., 27.3b2):
  pure refactor of asserts that already exist on our device — 24A435 already has
  `ool_size <= ds->getSepPageSize() * getReceiveOolMaxPages()` (×2 in the kext); the change splits one
  `ool_size` into `_recv_`/`_send_` and adds `> 0`. The bounds were already enforced on 24A435.
* **ApplePTD** (`kApplePTDUserClientMethodLookupPTD`, `entries == 0 || (msgOut && metaOut)`,
  `ApplePTDAccessorLocal`): the *entire* user-client surface is new in 27.3b1 (0 in both caches) — a new
  attack surface, not a pre-existing live bug. Future value: the `entries`/`len` args are the shape of
  an OOB, so it is the first thing to diff in 27.4.
* **AppleSecurityResearch** (`ActionTrie: principal index outside kIndexBound`, `ProcessTracker::queryColumns:
  client lane out of range`, `Struct input too large`): kext not present in either kernelcache
  (`ipsw kernel extract` yields no file) → 27.3b1-only, research/support kext.
* **AppleMobileFileIntegrity** `"Only launchd can set the system service launch type (parent trusted? %d)"`
  — already present in 24A435 (count 1): reworded, not new.
* **usb.cdc.ncm 27.3b1** `enableExtendedCapabilityMode`, **IOAccessoryManager** ConfigStream HID
  deadline, **EXDisplayPipeH19P** secure-display power notifications, **AppleAuthCP** deferred CMD,
  **AppleT8160MCC** `memProtectedWriteReg32`, **AppleCS42L79Audio** `enableHallStreaming invalid client`
  / `mic-settling-ms … clamping`, **AppleSARService** region-code clamp & `PTD data truncated`,
  **AppleSmartBatteryManagerEmbedded** `payload is %u bytes, expected %zu`, **IOTimeSyncFamily**
  egress-untimestamped counters, **IOThunderboltFamily** foreign-topology route mismatch, **lifs**
  lock-override asserts, **IONVMeFamily** Sanitize-status keys, **corecrypto** FIPSPOST self-test,
  **EXBrightKext** metadata tag, **AppleImage4** / **sandbox** / **DiskImages(24A437)** version-only:
  new feature, instrumentation, or self-test — no attacker-controlled length/index reaching a kernel
  load/store, or no attacker at all (battery/codec/PMIC telemetry is read from internal I²C devices).
  Each is one line here by design; none is worth a PoC.
* **IOUSBHostFamily**, **IOPHaptics**, **IOHIDFamily**, **AppleT8160CLPC**, **AppleFirmwareKit**
  (`"inBounds"`): added strings are telemetry keys/counters only.
