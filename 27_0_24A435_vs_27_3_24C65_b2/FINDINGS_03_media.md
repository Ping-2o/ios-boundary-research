# A3 — MEDIA slice (DYLIBS + MACHOS, 10 pairs)
Regex: MediaToolbox|VideoToolbox|CoreMedia|CMCapture|VideoProcessors|NRFV4|VideoStabilization|
CoreImage|ImageIO|CoreGraphics|QuartzCore|AudioToolbox|AVFoundation|CoreAudio|videocodecd|HEIF|
JPEG|ProRes|AppleVA|MediaRemote|Camera. 214 files matched; ~109 carried validation-flavoured
adds. Method: diff text + **ground-truth cache greps** (24A435 vs 24B115 dsc, `grep -a -m1 -F`).

> ## ⚠ THE TRAP IN THIS SLICE (read before trusting any media "new check")
> The `27.0GM→27.2b1` (24A437→24B5084k) "megawave" in the media frameworks is **Apple's internal
> debug-logging instrumentation, not fixes**. It is reverted in b3. Proof by set arithmetic
> (b1 `+` CStrings − b3 `−` CStrings, same literal strings):
> CoreMedia 9276 added → **9275 deleted** in 24B5089g→24B5099f; VideoToolbox 8467 → 8464;
> MediaToolbox 36665 → 36643; CMCapture 20771 → 20449; NRFV4 6077 → 5966; JPEGH1 67 → 67.
> Confirmed in the shipped caches: every headline b1 string below is **absent from BOTH**
> 24A435 *and* 24B115. Only b1 additions that **survive b3** (or late-pair additions) are real.

Ranked (rank = how close to kernel/out-of-bounds memory, after the trap above):

| # | target (pair) | what is new | class | who drives it | conf |
|---|---|---|---|---|---|
| 1 | ImageIO 27.2**b4→RC** | JPEG marker scan: warn→**skip**; thumbnail offset+len at **3** sites; TIFF short-read/count; ICO size; planar strip/tile "scatter" bounds | KW/KR (parser) | any app / ImageIO parser (UIKit, WebKit, QuickLook, Messages) | **PROVEN** |
| 2 | CoreVideo 27.2RC→**27.3b1** | `CVPixelBufferCreateWithPlanarBytes/Bytes` geometry validator: base+size overflow, planeH*bpr overflow, planes vs dataSize, plane W/H vs image W/H vs subsampling, bpr vs width | KW/KR at *receiver* of the buffer | any app; buffers cross to videocodecd/mediaserverd/blitter | **PROVEN** (absent 24A435) |
| 3 | AVD.videodecoder 27.2**b4→RC** | MV-HEVC `RequestedMVHEVCVideoLayerIDs`: "videoLayerID %d out of range [0,%d)", "not declared in VPS", "numLayersToDecode %d exceeds supported 2" | TYPECONF/KW at userland→AppleAVD | any app decoding MV-HEVC (spatial video) | **PROVEN** (func present, checks absent) |
| 4 | ImageIO 27.0GM→27.2b1 (**survives**) | "decode buffer too small: need %zu bytes (%zu x %zu), have %zu"; "_bitsPerPixel too small for 4 channels"; DDS/ASTC dims overflow; APNG fcTL/truncated chunk | KW (heap) | as #1 | **PROVEN** (435=0 / 115=1) |
| 5 | ave.videoencoder 27.2**b2→b3** (913.63.1) | AV1 reorder/token: "hold overflow, dropping frame", "ready FIFO overflow", `m_iAV1TokenCount >= 0 && < 32`, RPS `num_neg/pos_pics <= 16`, `iSampleSize > 0` | KW/LEAK adjacent to **our AVE2 track** | VTCompressionSession (AV1/HEVC encode) → AVE2 kext | **PROVEN** (absent 24A435) |
| 6 | CMCapture 27.0GM→27.2b1 (**survives**) | Broadcast sink "currentMode has invalid geometry (%dx%d @ %.2fHz)"; Time-machine metadata count/port mismatches | TYPECONF/DOS | app-supplied videoSettings to camera pipeline | **PROVEN** (absent 24A435) |
| 7 | QuartzCore (survives) | "(exceeds maximum surface size)" | DOS | any app (CA surface) | STRONG |
| 8 | CoreGraphics 27.2b3→b4 | `CG-SEC-187882136` used-cmap codespace-dimension mismatch (**second** CG-SEC besides our type-5) | DOS/KR | PDF/ICC cmap consumers | STRONG |

---

## 1. ImageIO — the b4→RC enforcement batch (PROVEN, live, 1-click) — highest value
pair `27_2_24B5110a_vs_27_2_24B115`, `DYLIBS/.../ImageIO.framework/ImageIO` (27 add / 7 del).
Quoted added lines:
```
+ "*** ERROR: CGImagePluginInitThumbJPEGAtOffsetWithOptions offset (%ld) + size (%ld) out of range (%zu)\n"
+ "*** ERROR: extractImageInfo: thumbnail offset (%llu) + length (%llu) out of range (%zu)\n"
+ "*** ERROR: initThumbnail: thumbnail offset (%zu) + length (%zu) out of range (%zu)\n"
+ "*** ERROR: marker 0x%04X is out of bounds (offset %llu, length %u, size %zd) - skipping\n"
+ "*** ERROR: markerLength too big: %u  max: %zd\n"
+ "*** ERROR: short read for tag %d, count: %d\n"
+ "*** ERROR: decodeStripPlanar destination row is %u bytes, the scatter needs %llu\n"
+ "*** ERROR: decodeTilePlanar  destination row is %u bytes, the scatter needs %llu\n"
- "*** WARNING: check markerLength: %d - expected max: %zd\n"
```
Pre-fix: the JPEG marker scanner only **warned** (`check markerLength … - expected max`) and kept
walking → marker `offset/length` from the file indexed past the stream end; `memcpy` of a
`decodeStripPlanar` row into a destination row narrower than the scatter width. Post-fix: skip/err.
Verified: `check markerLength` is **present on 24A435, gone on 24B115** (warn-only → enforced);
every `+` line above is **0 in 24A435 / ≥1 in 24B115**.

Relation to us: this batch is the **same wave** that carries our known track
(`CGImagePluginInitThumbJPEGAtOffsetWithOptions offset+size out of range`) — i.e. our ENTRY bug is
one of ~9 sibling checks. **New channels here** (not in our track): the *other two* thumbnail sites
(`extractImageInfo`, `initThumbnail` — TIFF/EXIF path, not the JPEG-at-offset path), the **marker
scan**, **ICO/BITMAPINFOHEADER** (`ico image %zu: header %u + pixels %zu + mask %zu exceeds %zu bytes`,
added b2→b3), and the **planar strip/tile scatter** (added b2→b3, dropped in b3→b4, re-added in
b4→RC — churn, but present in the final).
Class: `KW` (scatter/ICO copy into a too-small destination), `KR` (marker/thumbnail offset read).
Reachability: any sandboxed app that decodes an attacker-supplied image; parsers are in-process
today and move to XPC services in 27.3 (see #9).
Conf: **PROVEN** — quotes + 24A435/B115 presence flip.

## 2. CoreVideo — CVPixelBuffer planar geometry validation (27.3b1) — the "client geometry" item
pair `27_2_24B115_vs_27_3_24C5037i`, `CoreVideo` (28 add / 9 del):
```
+ "CVPixelBufferCreateWithPlanarBytes returning err %d because planeBaseAddress %p + plane size %d
   overflows the address space for planeIndex %d"
+ "... because planeHeight %d * planeBytesPerRow %d overflows for planeIndex %d"
+ "... because the planes %u do not fit inside dataPtr %p .. dataPtr+dataSize (%u bytes)"
+ "... because planeWidth %d is not equal to %d required by image width %d and
   horizontalSubsampling %d for planeIndex %d"
+ "CVPixelBufferCreateWithBytes ... bytesPerRow %u is too small for width %u (...)"
```
Pre-fix: none of these; a client could declare plane W/H/bpr/base that span more than the
`dataSize` it actually owns. Every downstream consumer that reads/writes the plane (VT blitter,
video processor, decoder output copy) trusts the declared geometry → OOB relative to the real
allocation. Note 27.3 downgrades `err`→`WARNING` for the same conditions, so the checks exist in
27.3 too (softened) — the defect class is 24A435-live.
Class: `KW`/`KR` at the *recipient*. Reachability: public C API (any app); the interesting case is a
buffer handed to a daemon/decoder, which then writes by geometry. Conf: **PROVEN** absence on
24A435 (`planeBytesPerRow %d overflows for planeIndex` = 0; `do not fit inside dataPtr` = 0).

## 3. AVD.videodecoder — MV-HEVC layer-id array (b4→RC)
pair `27_2_24B5110a_vs_27_2_24B115`, `DYLIBS/System/Library/VideoDecoders/AVD.videodecoder`:
```
+ "calcLayersToDecodeFromDisplayLayersList ERROR: numLayersToDecode %d exceeds supported 2"
+ "kVTDecompressionPropertyKey_RequestedMVHEVCVideoLayerIDs error: invalid layer id at index %d"
+ "... error: videoLayerID %d not declared in VPS at index %d"
+ "... error: videoLayerID %d out of range [0, %d) at index %d"
+ "m_avc_max_slices"   (AVC_MAX_SLICES renamed; "too many slices" check is OLD — see rejected)
```
Pre-fix: `calcLayersToDecodeFromDisplayLayersList` exists on 24A435 (symbol present) but the
client-supplied `RequestedMVHEVCVideoLayerIDs` CFArray was indexed/looked-up in the VPS layer table
without range/declaration checks → layer-array index and per-layer buffer setup driven by
attacker-controlled ids/counts, then handed to the AVD driver/kext.
Class: `TYPECONF`→`KW` at the AppleAVD boundary. Reachability: sandboxed app, MV-HEVC decode
(property is settable by the client). Conf: **PROVEN** — function string present pre-fix, the three
new error strings absent on 24A435, and b4→RC is a targeted (not logging) change.

## 4. ImageIO — decode-buffer sizing / container dims (b1 wave, **survives b3**)
pair `27_0_24A437_vs_27_2_24B5084k`, survivors after subtracting b3 deletions:
```
+ "*** decode buffer too small: need %zu bytes (%zu x %zu), have %zu\n"
+ "*** decode buffer is too small for the SDR conversion\n"
+ "*** _bitsPerPixel %d is too small for 4 channels of %d bits [%d-%d-%d-%d]\n"
+ "*** DDS/ASTC: image dimensions overflow\n"   + "*** bad DDS/ASTC width %u\n"
+ "*** truncated 'fcTL' chunk at offset %ld - expected frames: %ld  found: %ld\n"
+ "*** truncated chunk header at offset %ld ..."  + "*** bad packed KTX: [%ldx%ld] fileSize: %d\n"
```
Pre-fix: a container that declares `WxH` (or DDS/ASTC/KTX `width/height/bpp`, APNG `fcTL` frame
count) larger than the decode buffer actually allocated → the decoder wrote `W*H*bpp` into a
smaller buffer. The parsers themselves are **old** (24A435 contains `ASTC`×38, `fcTL`×7) — this is
*new validation on an existing parser*, the cleanest "live bug" shape. Class: `KW` (heap).
Conf: **PROVEN** (435=0 / 115=1 for each).

## 5. ave.videoencoder — AV1 reorder/token assertions (913.48.1→913.63.1→913.64.1)
pair `27_2_24B5089g_vs_27_2_24B5099f`, `DYLIBS/System/Library/VideoCodecs/ave.videoencoder`:
```
+ "%lld %d AVE %s: AV1 reorder hold overflow, dropping frame %d"
+ "%lld %d AVE %s: AV1 reorder ready FIFO overflow (bundle)" / "(sfx)"
+ "%lld %d AVE %s: %s::%s:%d %s | WrapAV1BlockBuffer bad size %zu"
+ "m_iAV1TokenCount >= 0 && m_iAV1TokenCount < 32"
+ "pInfo->num_negative_pics <= 16 && pInfo->num_positive_pics <= 16"
+ "iSampleSize > 0"    + "0 < iNumberOfTemporalLayers && iNumberOfTemporalLayers <= 7"
- "iNumberOfTemporalLayers >= 1"   - "iUserRPSForFaceTime > 0"
```
Per the brief: this is a **NEW channel in the same binaries as our AVE2 VPS track** (the userspace
AVE plugin, version-matched to the 913.64.1 kext). The temporal-layer/RPS/token caps are the
userspace half of the same accounting that the kext consumes in `AVE_PSGen::Init`. Class: `KW`
(userspace token/FIFO arrays), `LEAK`. Reachability: encoder sessions (app → VTCompressionSession →
plugin → AVE2 kext). Conf: **PROVEN** absent on 24A435 for all four quoted assertions.

## 6–8. Minor / adjacent
* **CMCapture** (b1, survives): `currentMode has invalid geometry (%dx%d @ %.2fHz); reporting
  videoSettings as nil` (BWBroadcastVideoSinkNode) + 6× `Time machine frames metadata invalid:
  Count mismatch. Got:%d. Expected:%d`. App `videoSettings` geometry was consumed unchecked by the
  broadcast sink / time machine. `TYPECONF`/`DOS`. Absent on 24A435. Conf: PROVEN.
* **QuartzCore** (b1, survives): `" (exceeds maximum surface size)"` — a CA surface-size clamp that
  did not exist; `DOS` only (self-inflicted by the app). Conf: STRONG (string absent on 24A435).
* **CoreGraphics** `27_2_24B5099f_vs_27_2_24B5110a`: `"CG-SEC-187882136: used-cmap
  codespace-dimension mismatch contained (decoded %zu codes from a %zu-byte code); falling back to
  identity."` — a **second** CG-SEC hardening in the same build as our known type-5 shading fix
  (`CG-SEC-187882049`, ours/closed). This one is the colour-space **cmap** decoder (PDF/ICC
  `/ToUnicode`-style table read with a count derived from a declared byte length). Not previously
  in our track list → worth a separate look. `DOS`/`KR`. Conf: STRONG.
* **ImageIO 27.3b1** (reachability note, not a bug): `com.apple.imageio.<fmt>` XPC service names ×32,
  `IIOAsrAllowsParser`, `"no client audit token for ASR check of '%s' - denying"`,
  `isHighlySandboxedProcess` — in 27.3 ImageIO moves per-format parsers behind an ASR-gated XPC
  service. That is the shape of the mitigation for exactly the #1/#4 class: **on 24A435 the parsers
  are in-process**, so #1/#4 land in the calling app's context.

---

## Rejected (and why) — do not re-open these
* **ALL b1-wave "validation" strings in CoreMedia / VideoToolbox / MediaToolbox / CMCapture /
  NRFV2/4 / VideoStabilizationV2 / all VideoProcessors bundles / JPEGH1 / CoreImage / AudioToolbox.**
  Internal logging build, reverted in b3. Explicitly killed by cache grep (absent in 24A435 **and**
  24B115): `(offset + dataLength) exceeds blockLength` (+4 siblings), `read past blockBuffer end`,
  `Number of non-contiguous block buffers exceeds INT32_MAX`, `Offset may not be negative`,
  `out of bounds write plane 0./1./2.`, `bad sampling factor`, `Mismatch between the height
  allocated`, `planeIndex out of range`, `rejecting bad clean aperture`, HEIF
  `Grid item body extent size is larger than expected`, `atom size is too big`,
  `AV1 NumTiles exceeds maximum supported tile count`. Tempting (CMBlockBuffer/VT-blitter OOB
  reads/writes look like the dream finding) — **it is noise**.
* **VCPHEVC.videocodec b4→RC (score 600, 1230 adds).** A *revert*: 24A437→b1 shows the reciprocal
  `12 add / 1230 del`, and `OOB destination for %zux%zu tile`, `DPB overflow!`, `MaxDpbSize
  constraint violated`, `Invalid min/max CTB size`, `Exceeded maximum CTB count` are all
  **PRESENT on 24A435** (extracted VCPHEVC is byte-identical in size on both builds, 1 747 792 B).
  The HEVC tile/CTB checks we would love to claim already exist pre-fix. Signature rule:
  `add ≈ del` in a *reciprocal* pair = revert, not a fix.
* **AVD `too many slices!` / `AVC_MAX_SLICES`** — pre-existing on 24A435 (PRESENT); b4→RC only
  renames the variable to `m_avc_max_slices`.
* **H16ISP.mediacapture b3→b4** — new feature (device-proximity / perception), not a fix.
* **JPEGH1.videodecoder** `height must be >16 / width must be >32` — b1-only, deleted at b3.
* **CoreMedia `eventCountByClass total out of range`, QuartzCore `CASurfaceStateViolation`** —
  diagnostics of an already-handled state, no memory angle.
* **AudioToolbox / AudioToolboxCore / libAudioDSP** — churn ≈ 1:1 add/del every pair (Swift/codec
  table churn); no geometry check survives. Not it.

## Cheapest static confirmation (reproducible)
```bash
# ground-truth presence on our device (stops at first hit, ~2 s/pattern)
cd "<firmware>/24A435__iPhone17,5" && export LC_ALL=C
grep -a -l -m1 -F "markerLength too big"        dyld_shared_cache_arm64e*   # expect: no output
grep -a -l -m1 -F "check markerLength"          dyld_shared_cache_arm64e*   # expect: hit (OLD warn-only)
grep -a -l -m1 -F "decode buffer too small: need" dyld_shared_cache_arm64e* # no output
grep -a -l -m1 -F "planeBytesPerRow %d overflows for planeIndex" dyld_shared_cache_arm64e*
grep -a -l -m1 -F "RequestedMVHEVCVideoLayerIDs error: videoLayerID" dyld_shared_cache_arm64e*
grep -a -l -m1 -F "m_iAV1TokenCount >= 0 && m_iAV1TokenCount < 32" dyld_shared_cache_arm64e*
# same six against .../24B115__iPhone17,5/  → first, second#2 and #3..#6 flip to hits except
# "check markerLength" (disappears) — that flip IS the fix.
# per-binary (faithful for ImageIO / VCPHEVC only — CoreMedia & VideoToolbox extract without cstrings):
ipsw dyld extract dyld_shared_cache_arm64e /System/Library/Frameworks/ImageIO.framework/ImageIO -o /out
grep -a -c -F "scatter needs" /out/ImageIO     # 0 on 24A435, 2 on 24B115
```
Caveat for later agents: `ipsw dyld extract` on **CoreMedia / VideoToolbox** yields a binary whose
`__cstring` is not stitched (all such greps return 0 on *both* builds) — verify those in the whole
cache, never in the extracted file. ImageIO, VCPHEVC, AVD extract faithfully (differential test
above proves it).
