# A6 — MISC slice (DYLIBS + MACHOS minus the other slices)

Scope: everything not matched by
`Media|Video|CoreMedia|CMCapture|CoreImage|ImageIO|CoreGraphics|QuartzCore|Audio|WebKit|WebCore|JavaScriptCore|WebGPU|Metal|ANGLE|Safari|libsystem_kernel|libxpc|libdispatch|libplatform|Sandbox|securityd|trustd|amfid`
= telephony/baseband, Bluetooth, USB/accessory, network (Network/NetworkExtension/necp), XPC services, IOKit
userland clients (ANE, wifid/AOP, CoreAccessories, caraccessoryd, seserviced), filesystem/disk-image daemons,
backup/MDM/installd/mobileasset, compression.

## Method (and why `score/add` is the wrong ranking here)

7900 files survive the filter with `add>=8`, but density is dominated by Swift/SwiftUI symbol churn in
fitness/health/PrivacyPolicy-style frameworks — the top 60 by density are ~all UI noise. So: name-domain
filter (787 files) → keep files whose ADDED lines contain a validation verb AND a hardware/shared-memory noun
(48 files) → read the 20 with the highest absolute score. 111 files carried validation-ish added lines; 22
read in depth. "Was the check there on 24A435" was then checked on the 24A435 dyld cache / kernelcache
(recipe at the end).

**Slice verdict: no direct KWRITE / DMA-RW. Best is KR, plus one declared-count→array family that reaches a
driver user client (item 3) — the CAL-K1/AVE2 shape.**

## Ranked candidates

| # | target (pair) | what the new check gates | class | who drives it | conf |
|---|---|---|---|---|---|
| 1 | `AppleBCMWLANV3_driverkit` dext 27.0GM→27.2b1 (`1580.73→1582.4`) | NAN attribute len / shared-key-descriptor body — over-the-air Wi-Fi Aware frames | KR (+KW copy) | anyone in Wi-Fi range, no pairing | STRONG |
| 2 | **`AppleH16ANEInterface` kext** (+ `AppleNeuralEngine`) 27.0GM→27.2b1 / b1→b2 | program `numProcedures`, per-procedure `numInputs/numOutputs`, `input/output symbol index vs totInputBuffers`, coalesced-surface-per-buffer | **KW** (kext, count→array) | ANE user client / `_ANEVirtualClient` / CoreML apps | PROVEN absent on 24A435 |
| 3 | `NetworkExtension` 27.3b1→b2 (`2365.60.12→2365.60.13.0.1`) | IKEv2 fragment-count cap, request msg-ID window, "forbidden before IKE_AUTH", 64-bit msg IDs | KR/KW (IKE heap) + auth-confusion | remote pre-auth IKE peer | PROVEN |
| 4 | `usr/sbin/bluetoothd` b2→b3 / b3→b4 / 27.3b1 | controller PHY-debug `chunk_bytes` vs usable; AAP SDP seq; HID `GET_REPORT` fragment count; beacon plaintext len | KW (root daemon) | controller / paired accessory / advertiser | STRONG check, MED attacker |
| 5 | `DiskImages2` + `diskimagesiod` + `diskimagescontroller` 27.2b1→b2 | UDIF size vs trailer, trailer vs XML offset, XML length cap | KR/DoS + int-ovf | crafted .dmg via DI XPC | STRONG check, WEAK reach |
| 6 | `usr/lib/libParallelCompression` 27.0GM→27.2b1 (`469.0.0→469.40.4`) | patch reader: page index, stream/chunk position, chunk/variant counts; new `patch_verify_header`, `rawimg_check_memory` | KR/KW (decompressor) | whoever applies an untrusted patch blob | STRONG check, WEAK reach |
| 7 | `seserviced` / `caraccessoryd` | NFC reader-descriptor TLV; car custom-image archive info file | KR/DoS (root daemon) | NFC reader / paired car | WEAK |

Lower: `manageddeviced` (XPC ownership, TYPECONF), `CommCenter` ("Branded image exceeds maximum allowed
size"), `rapportd` PAKE caps, `safetyalertsd` manifest path, `SpotlightKnowledgeDaemon` cascade bounds.

---

## 1. AppleBCMWLAN DriverKit dext — NAN attribute parsing (27.0GM→27.2b1)

`MACHOS/filesystem/System/Library/DriverExtensions/com.apple.DriverKit-AppleBCMWLAN.dext`,
`AppleBCMWLANV3_driverkit-1580.73 → -1582.4`. Only the version strings are removed, so all four are new:

```
+ "[dk] %s@%d:ERROR: NAN attribute header runs past the end of the attribute list\n"
+ "[dk] %s@%d:ERROR: NAN attribute length %u exceeds the remaining attribute list\n"
+ "[dk] %s@%d:ERROR: NAN shared key descriptor body %u too short, minimum %u\n"
+ "[dk] %s@%d:ERROR: NAN shared key descriptor key data length %u exceeds body %u\n"
```

NAN (Wi-Fi Aware) service-discovery and shared-key-descriptor attributes are parsed out of **frames received
over the air**, no association, no pairing. Pre-fix: the TLV `attr_len` advanced the walk with no check
against the remaining frame length, and the descriptor's `body` length bounded the key-data copy without a
minimum/length cross-check → OOB read off the end of the frame buffer, and a length-bounded copy from a
mismatched source for the key data. Class KR (primary), KW (descriptor copy). Reachability: **best in this
slice** — any device emitting NAN frames while Wi-Fi Aware / a NAN app is active; zero interaction. It is a
dext (own process, but DMAs and owns an IOKit service), one hop from kernel.
No KEXTS diff carries these strings (`grep -rl 'NAN attribute length'` → dext only), so no other slice owns it.
Confirm: not in the kernelcache — extract from the IPSW (`ipsw extract --files`), `grep -c 'NAN attribute
length'` → 0. STRONG (strings); MED that the 24A435 dext had a NAN parser (the version bump says the
subsystem existed).

## 2. ANE — client-declared IO counts reach the driver (highest kernel value)

Kernel half (KEXTS — owned by the kernel slice, cited here as counterpart; `10.19.6 → 10.100.80`):

```
+ "[ERROR] %s: %s: Number of procedures(%u) in the program exceeds max number(%u) supported\n"
+ "[ERROR] %s: %s: Procedure %u IO counts out of range - numInputs: %u numOutputs: %u max: %u\n"
+ "[ERROR] %s: %s: Procedure %u input symbol index %u out of range, totInputBuffers: %u\n"
+ "[ERROR] %s: %s: Procedure %u output symbol index %u out of range, totOutputBuffers: %u\n"
+ "[ERROR] %s: %s: Too many coalesced input surfaces for procedure %u buffer %u, max: %u\n"
+ "[ERROR] %s: %s: Too many coalesced output surfaces for procedure %u buffer %u, max: %u\n"
```

`grep -a -c` on the 24A435 kernelcache: all six **0**, while the control `split count exceeds kANEMaxBars`
is **1** (pre-existing). So on our device the kext takes `numProcedures`, `numInputs`, `numOutputs` and the
per-procedure symbol/coalesced-surface counts **from the client-owned program struct** and walks
`totInputBuffers`/`totOutputBuffers`/proc-arg arrays with them — the AVE2 shape verbatim (`pClient[0x4678+4i]`
in CAL-K1): declared count, fixed array, no gate.

Userspace half, `AppleNeuralEngine` (`382.102.2 → 382.200.2`, 27.3b1→b2), new and with the old single
`"…Couldn't create CFDictionaryRef object"` line removed:

```
+ "Program declares more inputs or outputs than the driver supports"
+ "_ANEVirtualClient createCFDictionaryFromIOSurface : dataLength %llu exceeds IOSurface alloc size %llu"
+ "_ANEVirtualClient createCFDictionaryFromIOSurface : dataLength is 0"
+ "_ANEVirtualClient createCFDictionaryFromIOSurface : data (length %llu) is not a binary plist"
+ "_ANEVirtualClient createCFDictionaryFromIOSurface : parsed plist is not a dictionary"
+ "%@: ERROR asset has %lu entries, exceeding the manifest limit of %u"
+ "%@: scratchPadPath (%zu bytes) exceeds %zu"
```

Pre-fix userspace: `dataLength` (a host-written length) went straight into `CFPropertyListCreateWithData` on
an IOSurface the host filled, never compared with `IOSurfaceGetAllocSize` → OOB read of the client mapping
with a hostile host. Class **KW** (kext declared-count family) + KR (userspace plist path).
Reachability: CoreML/Espresso → ANE; `_ANEVirtualClient` is the virtualised client (model / error / asset
surfaces handed to and from a host), so at minimum a same-device process boundary under
`com.apple.private.appleneuralengine`. Open question worth the next pass: can a plain CoreML app set the
program's declared IO counts? Confirm (done): `grep -a -c 'Procedure %u IO counts out of range' <kernelcache>`
→ 0; `strings -a <AppleNeuralEngine from 24A435 dsc> | grep -c 'exceeds IOSurface alloc size'` → 0.

## 3. NetworkExtension — IKEv2 pre-auth hardening (27.3b1→b2)

`2365.60.12.0.0 → 2365.60.13.0.1`, +0x4a4 text, two new methods `-[NEIKEv2Packet hasValidIKESAInitHeader]`
and `-[NEIKEv2Session rejectRequestBeforeIKEAuth:]`:

```
+ "%@ Fragment count %u exceeds maximum %u"
+ "%@ Rejecting request with message ID %lld beyond window (last received %lld)"
+ "%@ Message IDs exhausted, cannot send request"
+ "%@ IKE_SA_INIT has no initiator SPI"
+ "%@ IKE_SA_INIT reply has the initiator flag set"
+ "%@ IKE_SA_INIT request has the wrong initiator flag or a responder SPI"
+ "%@ Received %@ request, which is forbidden before IKE_AUTH is done"
+ "%@ request is forbidden before IKE_AUTH is done"
```

The 24A435 dyld-cache binary still has the pre-fix text — a *heuristic*, not a bound — and none of the above:

```
"%@ Fragment count %u > last received count %u, discarding stored fragments"
"%@ Fragment count %u < last received count %u"
"%@ Invalid fragment numbers %u/%u"
"%s called with null (fragmentNumber <= self.expectedCount)"
```
Message IDs were `%u` (32-bit) everywhere; now `%lld`. Pre-fix: (a) the fragment map accepted any `total`
≥ the last seen count, (b) non-IKE_SA_INIT requests were processed before IKE_AUTH completed, (c) a 32-bit
message-ID space could be wrapped/spoofed into the reply window. Class KR/KW on the reassembly heap +
protocol/auth-confusion. Reachability: **remote, pre-auth** — a user-installed VPN/`NEPacketTunnelProvider`
profile pointing at a hostile server, or any inbound IKE to a device acting as responder; the IKE stack runs
in a system process (neagent / the provider extension). PROVEN (pre/post strings, both builds).

## 4. bluetoothd — controller/peer-supplied lengths

Pairs b2→b3 (`2701.3→2701.7`), b3→b4 (`→2701.7.1`), 27.3b1 (`→2702.3.1`); no removed counterpart for any:

```
+ "Warning: csPhyDebugBufferNotify: chunk_bytes(%u) exceeds the %u usable bytes; dropping PHY data"
+ "Warning: csPhyDebugBufferNotify: response too short (%u bytes)"
+ "Beacon service data has unexpected length %lu"
+ "Decrypted proximity control with invalid configFeatures: 0x%02X, length: %lu"
+ "Unexpected plaintext length"
+ "Rejected malformed AAP SDP Protocol Descriptor List -- seq type/size validation failed, ElemType:%d Size:%d"
+ "Rejected malformed AAP SDP Protocol Descriptor List -- l2capSeq element type validation failed"
+ "Rejecting HID GET_REPORT response - exceeded %d fragments for one request"
```

Pre-fix: LE Channel Sounding PHY-debug data arrives from the controller with a 32-bit `chunk_bytes` and was
copied into the per-procedure buffer saved by the CS agent with no comparison to its capacity (`response too
short` likewise). The b3→b4 beacon/plaintext messages belong to a **brand-new** HomeKit proximity-beacon
decryption added to the same radio parser (so not live on 24A435). Incremental on 24A435: the AAP SDP record
an accessory reports, and the HID `GET_REPORT` fragment cap (a paired device can send unlimited fragments).
Class KW in `bluetoothd` (root). Reachability: paired accessory (SDP/HID), or influence over the controller's
HCI event payload (CS). Confirm: extract `/usr/sbin/bluetoothd` from the 24A435 IPSW, `grep -c
'csPhyDebugBufferNotify'` → 0, `grep -c 'exceeded %d fragments'` → 0.

## 5. DiskImages2 — UDIF trailer / XML length (27.2b1→b2)

Same strings in `DiskImages2`, `diskimagesiod`, `diskimagescontroller.xpc`; only SLA/disclaimer strings were
removed → genuinely new gates:

```
+ " bytes is smaller than its trailer"   + "trailer of a "   + " bytes does not fit before the "
+ "UDIF XML at "  + "UDIF XML length "     + " exceeds the maximum of "
```
24A435 has `Can't read UDIF trailer` / `which is larger than allowed`, but none of the above. Pre-fix:
`koly` `DataForkOffset/DataForkLength/XMLOffset/XMLLength` are attacker-controlled 64-bit fields; only their
presence was checked, so `total < XMLOffset+XMLLength` makes the reader map past EOF and the XML length sized
an allocation directly. Class KR + int-ovf/DoS, root daemon. Reachability: mounting needs the DI client
entitlement — realistic drivers are restore/MobileBackup, `installcoordinationd` payloads, FSKit; not a plain
sandboxed-app primitive. STRONG check, WEAK reach.

## 6. libParallelCompression — patch-format reader (27.0GM→27.2b1)

```
+ "patch_verify_header"  + "rawimg_check_memory"        (new functions)
+ "chunks too large" + "variant too large" + "no variants"
+ "bad chunk position" + "bad stream position" + "bad page index"
+ "bad image size" + "bad fork compressed" + "bad fork flags"
```
24A435 already has generic `MemBuffer* n is too large` / `Payload too large` / `block is too large`, and
**zero** of the 11 above. So the patch walker is new validation on attacker-shaped counts in the decompressor
(KR/KW). Reachability is the whole question: Apple patch/asset payloads are signed, so this matters only if a
non-Apple blob reaches `patch_verify_header` (softwareupdated/appled/MobileAsset/`libAppleArchive`). Ask the
update slice; otherwise it is a hardening pass. STRONG check, WEAK reach.

## 7. seserviced / caraccessoryd

`seserviced` (27.0GM→27.2b1): `"Malformed reader descriptor data %{public}s"`,
`"Incomplete reader descriptor %{public}s"`, `"Ignoring unknown tag value %u for reader descriptor"` — TLV
walk over a reader-supplied descriptor in the daemon that owns the SE; pre-fix no tag/length validation.
Class KR/DoS (root). Reachability: external NFC reader (Tap-to-Pay), MED.
`caraccessoryd`: `"[currentCustomImageArchive] archive at %{public}s has no readable info file"`,
`"refusing to write an unkeyed archive"` — a car-supplied image archive; needs a paired CarPlay unit. WEAK.

---

## Not it (one line each)

* `usr/libexec/uarppersonalizationd` (27.2RC→27.3b1, +3312): `__TEXT 0x4a44 → 0x77ec4`, only 30 removals —
  a 25× **rewrite**, so the SuperBinary/ESPRESSO `Length too big/small`, `File too short`, `Unexpected header
  magic` strings arrive with new code, not as a gate added to the live one. The *old* UARP payload parser
  (`CoreUARP`/`MobileAccessoryUpdater`) is still worth a look by its owner.
* `Network.framework` (27.3b1): `TLS ePSK inbound/outbound: response %zu exceeds buffer %zu` — the whole
  TLS-ePSK/NECP feature is new in this build ⇒ not live on 24A435.
* `wifid` (27.3b1): `Unexpected shared memory size: %zu (expected %d)` + CSI shmem ring and BSSID writes —
  the AOP2 "wificsi" shared-memory feature is new in 27.3; nothing to attack on 24A435.
* `ANECompiler`: `Invalid range: offset %zu + num_elems %zu exceeds vector data size`, `Serialization buffer
  too small`, pool/transpose bounds — codegen rewrite (`10.203→10.205`), worst case userspace OOB.
* `Espresso`: version bump only (+`DisableBondedNetworks`). Nothing.
* `CommCenter`: `"Branded image exceeds maximum allowed size: %lu bytes (limit %lu)"` and
  `"%{public}s is %lld bytes, over the %zu-byte limit"` — caps on Apple-signed carrier-bundle assets; diff is
  satellite/bootstrap feature churn.
* `MobileAssetDaemon`: `unexpected class` / naming-collision / `not enough space` bookkeeping only.
* `manageddeviced`: `"Rejecting … not the owning connection"`, `"missing %{public}@"` — XPC ownership
  (TYPECONF), MDM apps only. `AppManagedFeatures`: `invalidManagementProviderConfiguration` = test hooks.
* `installd` / `installcoordinationd`: `"unexpected LS operation of class %@"` — ordering checks.
* `SpotlightKnowledgeDaemon`: `"bounds check failure in SKDCascadeSourceItemIdentityPack: expected "` — a
  *report* of a hit; useful only as evidence the cascade pack is drivable.
* `rapportd` (`PAKE entry limit reached`, unentitled-XPC rejections), `safetyalertsd` (unsafe manifest file
  name), `networkserviceproxy` (keychain size caps), `EnergyKitService` (entitlement rejections),
  `AccessoryTransportExtension` (all-new API), `VisualGeneration`/`TokenGeneration*` (guardrails),
  `chassisplatformhostd`, `anomalydetectiond`, `get-network-info`: no size→memory chain.
* Rejected as noise: the density top-60 (WorkoutUI, Blackbeard, NotesEditor, NutritionUICore, PrivacyPolicy,
  TextInputTestingKit, AccessibilityReadingUI…): SwiftUI/string-table churn, no parse path.

## Confirmation recipe (repeatable)

```bash
D="<firmware>/24A435__iPhone17,5/dyld_shared_cache_arm64e"
ipsw dyld extract "$D" /System/Library/PrivateFrameworks/AppleNeuralEngine.framework/AppleNeuralEngine -o /tmp/ane24
strings -a /tmp/ane24/AppleNeuralEngine | grep -c 'exceeds IOSurface alloc size'   # 0 == new check
K="<firmware>/24A435__iPhone17,5/kernelcache.release.iPhone17,5"
grep -a -c 'Procedure %u IO counts out of range' "$K"                             # 0 == live
grep -a -c 'split count exceeds kANEMaxBars' "$K"                                  # 1 == control (pre-existing)
```
