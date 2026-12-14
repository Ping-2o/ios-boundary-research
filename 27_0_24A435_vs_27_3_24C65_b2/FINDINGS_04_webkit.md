# A4 — WebKit / WebCore / JSC / WebGPU / ANGLE / libwebrtc (fix-diff slice)

Slice = every `DYLIBS`+`MACHOS` entry matching WebKit|WebCore|JavaScriptCore|WebGPU|Metal|ANGLE|jsc|
WebContent|GPUProcess|Safari|WebKitLegacy across all 10 pairs (153 files). The corpus gives only
cstring/symbol deltas, so **absence of a string on 24A435 is the only hard evidence** (`BRIEF.md`).
Every claim below was checked against an `ipsw` extraction of the 24A435 dyld cache; `0` = the gate
did not exist on our device.

```bash
DSC="<firmware>/24A435__iPhone17,5/dyld_shared_cache_arm64e"
for p in /System/Library/Frameworks/WebKit.framework/WebKit \
         /System/Library/PrivateFrameworks/WebCore.framework/WebCore \
         /System/Library/PrivateFrameworks/WebGPU.framework/WebGPU \
         /System/Library/Frameworks/WebKit.framework/Frameworks/libWebKitSwift.dylib; do
  ipsw dyld extract "$DSC" "$p" -o /tmp/x; done
strings -a /tmp/x/* | grep -cF '<added string>'      # 0 == gate missing on 24A435
```

## Ranked table

| # | target | pair (added in) | what got added | class | reach | conf |
|---|---|---|---|---|---|---|
| A4-1 | WebKit `GPUProcess/graphics/Model/RemoteMesh.cpp` | 27.2 b4→RC `24B5110a→24B115` | `isValidDescriptor`/`isValidGeometry` + 6 MESSAGE_CHECKs | KR/KW (GPUProcess heap) | page: `<model>` element → GPUProcess | PROVEN-new / STRONG |
| A4-2 | WebKit `GPUProcess/graphics/WebGPU/RemoteQueue.cpp` | 27.2 b4→RC | 2 MESSAGE_CHECKs + RELEASE_ASSERT in `writeBufferWithCopy` / `writeTextureWithCopy` | KW/KR (GPUProcess) | page: `navigator.gpu` queue writes | PROVEN-new / STRONG |
| A4-3 | `libWebKitSwift` model asset loader | 27.2 b4→RC | "rejecting texture level", "extent of destination level", cube/colorSpace/path checks | KR + LEAK (path traversal) | page: attacker USDZ via `<model>` | PROVEN-new / STRONG |
| A4-4 | WebKit `NetworkProcess` blob registration | 27.2 b2→b3 `24B5089g→24B5099f` | "refusing to back a blob with a file path this process is not allowed" | LEAK (arbitrary file read) | page: Blob/File-System API | PROVEN-new / STRONG |
| A4-5 | WebKit `NetworkConnectionToWebProcess` download auth | 27.0 GM→27.2b1 | `consumeDownloadAuthorization(DownloadID)` + "not authorized" | KW/LEAK (write a file WebContent chose) | page: `<a download>` | PROVEN-new / STRONG |
| A4-6 | `libANGLE-shared` program-binary loader | 27.2 b1→b2 `24B5084k→24B5089g` | size/CRC/magic checks on a page-supplied program binary | KR/KW (WebContent) | page: `gl.programBinary` | STRONG-new / class WEAK |
| A4-7 | `libwebrtc` H.264 RTP depacketizer | 27.3 b1→b2 | "SPS/PPS id out of bounds", "Rewritten SPS NAL unit too large for STAP-A" | KR/DOS (WebContent) | remote WebRTC peer | STRONG |
| A4-8 | `libwebrtc` SDP escaper | 27.2 b1→b2 | "escaped_len overflow", "InlinedVector::at bounds check" | heap overflow | remote peer SDP | STRONG |
| A4-9 | `MTLCompilerService` (XPC) | 27.3 b1→b2 | "entries array exceeds requestSize", "libFromSource.align overflow" | KR (system daemon) | weak: needs mach send right | WEAK |
| A4-10 | WebCore pixel-buffer conversion | 27.2RC→27.3b1 | "Source/Destination buffer is too small for the requested conversion" | KW | page canvas/`copyExternalImageToTexture` | WEAK (unlocated) |
| A4-11 | WebKit IPC connection | 27.2RC→27.3b1 | `WebKit.InvalidMessage`, `shouldCrashOnMessageCheckFailure`, "The request is too large." | meta (any MESSAGE_CHECK site) | page | STRONG-new / no single bug |

---

## A4-1 — `<model>` mesh descriptor reaches GPUProcess unvalidated (best candidate)

**File/pair:** `27_2_24B5110a_vs_27_2_24B115/DYLIBS/System/Library/Frameworks/WebKit.framework/WebKit.md`
(27.2 b4 → 27.2 RC, i.e. the security-fix build). This is a *late-cycle, additions-only* patch:
12 new symbols, zero removals — the signature of a backported fix.

```
+ __ZN6WebKitL15isValidGeometryERKN8WebModel14MeshDescriptorERKNS0_20UpdateMeshDescriptorE
+ __ZN6WebKitL17isValidDescriptorERKN8WebModel14MeshDescriptorEb
+ __ZNK6WebKit10RemoteMesh10connectionEv
+ "void WebKit::RemoteMesh::update(Vector<WebModel::UpdateMeshDescriptor> &&, CompletionHandler<void (bool)> &&)"
+ ".../Source/WebKit/GPUProcess/graphics/Model/RemoteMesh.cpp 286: Invalid message dispatched %s"
+ "… 297: … / 298: … / 303: … / 304: … / 305: … Invalid message dispatched %s"   (6 MESSAGE_CHECK sites)
```

**Pre-fix behaviour (24A435):** `RemoteMesh::update` took the vector of `UpdateMeshDescriptor`
straight from the WebContent stream connection and pushed descriptors into `ModelObjectHeap` /
vertex+index buffer updates. `isValidDescriptor`/`isValidGeometry` do not exist there
(`strings -a wk24A435/WebKit | grep -cF 'isValidDescriptor'` → **0**, `isValidGeometry` → **0**;
`RemoteMesh` itself → 24 hits, so the class is present and live). No descriptor field was range
checked ⇒ a descriptor's geometry index/offset/count fed `Buffer` copies and heap object lookup.

**Class:** KR/KW inside the GPU process (OOB read of a vertex/index buffer, or out-of-range
`ModelObjectHeap` entry). Not a kernel primitive by itself — GPUProcess is the pivot, same shape as
the AVE pre-conditions in `REPORT_CALIF_CHAIN.md`.

**Reachability:** web page only. `<model>` content (USDZ/`WebModel`) is parsed in WebContent, then
`RemoteMeshProxy::update(Vector<WebModel::UpdateMeshDescriptor>&&)` → `Messages::RemoteMesh::Update`
over the GPU stream connection. No entitlement, no user gesture beyond loading the page.

**Confirm:**
```bash
strings -a /tmp/wk/WebKit | grep -c 'isValidGeometry\|isValidDescriptor'   # 0 on 24A435
strings -a /tmp/wk/WebKit | grep -c 'RemoteMesh'                          # 24  (feature is live)
```
Then disassemble `RemoteMesh::update` in the 24A435 cache and confirm the descriptor loop has no
compare against the buffer length before the store.

**Confidence:** PROVEN that the validation is absent on 24A435; STRONG that it gates
attacker-controlled geometry.

## A4-2 — WebGPU queue writes: client `Size64` against a shorter `Vector`

**Same pair.** `RemoteQueue.cpp` gains its *first* MESSAGE_CHECKs and both copy entry points gain a
release assertion:

```
+ ".../Source/WebKit/GPUProcess/graphics/WebGPU/RemoteQueue.cpp 134: Invalid message dispatched %s"
+ ".../Source/WebKit/GPUProcess/graphics/WebGPU/RemoteQueue.cpp 182: Invalid message dispatched %s"
+ "void WebKit::RemoteQueue::writeBufferWithCopy(WebGPUIdentifier, WebCore::WebGPU::Size64, Vector<uint8_t> &&)"
+ "void WebKit::RemoteQueue::writeTextureWithCopy(const WebGPU::ImageCopyTexture &, Vector<uint8_t> &&, const WebGPU::ImageDataLayout &, const WebGPU::Extent3D &)"
```

Both function-name strings are `RELEASE_ASSERT` payloads; `writeBufferWithCopy` takes the client's
`Size64` **and** a data vector, and `writeTextureWithCopy` takes `data` + `ImageDataLayout` +
`Extent3D` — i.e. the assertion compares a declared size with an actual one.
All four strings: **0** on 24A435 (`RemoteQueue::writeBufferWithCopy` → 0, `writeTextureWithCopy` → 0).

Corroborating change in `WebGPU.framework` on the same pair (the copy loop itself):

```
+ "y(%zu) * newBytesPerRow(%u) + z(%zu) * newBytesPerImage(%u) + newBytesPerRow(%u) > newDataSize(%zu)
   || y(%zu) * bytesPerRow(%lu) + … > dataSize(%zu), copySize %u, %u, %u, textureSize %u, %u, %u, offset %llu"
- (same, but "… > newData.size()(%zu) …")
```
On 24A435 only the `newData.size()` form exists (`grep -cF 'newData.size()'` → 1, `newDataSize` → 0):
the destination-bounds test was being made against the wrong length.

**Pre-fix:** `queue.writeBuffer(buf, offset, data, dataOffset, size)` — WebContent encoded
`size` (u64, page-chosen) next to a possibly shorter/cropped `Vector<uint8_t>`; the GPU side memcpy'd
`size` bytes ⇒ OOB read out of the IPC vector into the Metal buffer, and OOB write past the
`Buffer`/texture extent. Same for `writeTexture` where the layout arithmetic is page-controlled.

**Class:** KW (destination) + KR (source) in GPUProcess. **Reach:** any page — WebGPU is on by
default in Safari 26/27 (`navigator.gpu.requestAdapter()`), no entitlement.

**Confirm:** `strings -a /tmp/wk/WebKit | grep -c 'writeBufferWithCopy\|writeTextureWithCopy'` → 0,
`strings -a /tmp/wg/WebGPU | grep -cF 'newDataSize'` → 0 → pre-fix used a single, weaker bound.

**Confidence:** PROVEN-new; STRONG on class.

## A4-3 — `<model>` texture upload: level index / extent / external assets

`27_2_24B5110a_vs_27_2_24B115/…/WebKit.framework/Frameworks/libWebKitSwift.dylib.md` (+11 cstrings,
new imports `_CGColorSpaceGetModel`, `_CGColorSpaceGetNumberOfComponents`, new type
`WebKitSwift.ModelAssetPolicy`):

```
+ "rejecting texture level "
+ "aborting texture upload after invalid level "
+ "aborting layout-driven texture upload after invalid level "
+ "extent of destination level "
+ "rejecting cube image asset with non-square dimensions "
+ "rejecting model document that references assets outside itself"
+ "rejecting color space \""  /  " components, expected "  /  "-component RGB space"
+ "could not make metal texture from environment asset data"      (- "Could not make metal texture…")
```

**Pre-fix:** all of the above are **0** hits in 24A435 `libWebKitSwift` (only the old capitalized
"Could not make metal texture" survives, 1 hit). So on our device a model document could name a
mip level past the texture's level count and an extent larger than the level, and could reference
assets outside the document — no check.

**Class:** KR (mip-level array / texture extent) and LEAK (path traversal: `model document that
references assets outside itself` = read files adjacent to the asset, e.g. sibling app data).
**Reach:** page loads an attacker-authored USDZ through `<model src=…>`; parsing is in WebContent.

**Confirm:** `strings -a /tmp/wks/libWebKitSwift.dylib | grep -c 'rejecting texture level'` → 0.
**Confidence:** PROVEN-new; STRONG.

## A4-4 — NetworkProcess tricked into backing a blob with any file path

`27_2_24B5089g_vs_27_2_24B5099f/…/WebKit.framework/WebKit.md` — the only readable added string in
that whole build's WebKit diff:

```
+ "%p - [webProcessIdentifier=%llu] NetworkConnectionToWebProcess::registerInternalBlobURLOptionallyFileBacked:
   refusing to back a blob with a file path this process is not allowed, and srcURL is not registered"
```
0 hits on 24A435; the message and its `(URL&&, URL&&, const String&, String&&)` signature **do** exist
there (`NetworkConnectionToWebProcess_RegisterInternalBlobURLOptionallyFileBacked` present).

**Pre-fix:** WebContent could ask the NetworkProcess (bigger sandbox, holds the user's containers) to
register a blob whose backing file is an arbitrary path string, then read it back through the blob URL.
A page that can get a path into the `File`'s backing string (drag-and-drop / File-System-Access handle /
crafted `webkitRelativePath`) turns that into an arbitrary file read rendered into the page.
**Class:** LEAK (cross-process file disclosure; WebContent → NetworkProcess entitlements).
**Reach:** page. **Confirm:** the grep above; `grep -c OptionallyFileBacked` → non-zero (path live).
**Confidence:** PROVEN-new; STRONG that this is a confused-deputy fix.

## A4-5 — Downloads start without UIProcess authorization

`27_0_24A437_vs_27_2_24B5084k/…/WebKit.framework/WebKit.md`:

```
+ __ZN6WebKit29NetworkConnectionToWebProcess28consumeDownloadAuthorizationEN3WTF23ObjectIdentifierGenericINS_14DownloadIDType…EE
+ "bool WebKit::NetworkConnectionToWebProcess::consumeDownloadAuthorization(DownloadID)"
+ "%p - [webProcessIdentifier=%llu] NetworkConnectionToWebProcess::consumeDownloadAuthorization:
   refusing to start download %llu because it is not authorized"
```
`consumeDownloadAuthorization` → **0** on 24A435. The new shape is a one-shot token: the UIProcess
authorizes a `DownloadID`, the NetworkProcess consumes it before starting. On 24A435 no such message
exists, so `startDownload` was driven purely by the WebContent request.
**Class:** KW/LEAK — a WebContent-chosen destination path written by the NetworkProcess, plus a
download-privacy bypass. **Reach:** page (`<a download>`, `Content-Disposition`).
**Confirm:** `strings -a /tmp/wk/WebKit | grep -c consumeDownloadAuthorization` → 0.
**Confidence:** PROVEN-new; STRONG.

## A4-6 — WebGL `programBinary`: page-supplied blob deserialized

`27_2_24B5084k_vs_27_2_24B5089g/…/libANGLE-shared.dylib.md` (ANGLE 2.1.28348 → 2.1.28468):

```
+ "Program binary is too small to load ("      + "Failed to load program binary. Invalid magic value ("
+ "Decompressed size mismatch (expected size = "   + "CRC mismatch after decompression (expected CRC = "
+ "Uncompressed program binary too large ("    + "Program binary is too large to serialize ("
+ "Failed to decompress program binary."  + "loadBinary"  + "compressProgramBinaryBlob"  + "serialize"
```
This build introduces the compressed program-binary container *and* its validators. The pre-fix
loader in 24A435 has no size/magic/CRC gate on the uncompressed path (`grep -c 'Program binary is too'
→ 0`), and `gl.getProgramBinary`/`gl.programBinary` hand the page a blob it may hand straight back.

**Class:** KR/KW in WebContent (a fully page-controlled blob → lengths read out of its header).
**Reach:** any page with WebGL2. **Caveat:** because the container is new, "the exact check missing on
24A435" needs a byte-level look at `loadBinary` in the 24A435 ANGLE. **Confidence:** STRONG that this
hardens an attacker-controlled deserializer; WEAK that a specific OOB is live today.

## A4-7 / A4-8 — libwebrtc (remote peer, no page needed)
`27_3_24C5037i_vs_27_3_24C5049d/…/libwebrtc.dylib.md`: `+ "SPS id out of bounds: "`,
`+ "PPS or SPS id out of bounds: pps_id="`, `+ "Parsed SPS/PPS ID out of bounds."`,
`+ "Rewritten SPS NAL unit too large for STAP-A packet: "`.
`27_2_24B5084k_vs_27_2_24B5089g/…/libwebrtc.dylib.md`: `+ "escaped_len overflow"`,
`+ "CEscape length overflow"`, `+ "Check escaped_len <= std::numeric_limits<size_t>::max() - char_len failed: "`,
`+ "InlinedVector::at(size_type) failed bounds check"`, `+ "ts_periodicity out of range [1..16]"`.

SPS/PPS ids are parsed from an H.264 stream a **remote** peer controls, then used to index
parameter-set tables; the SDP escaper added lengths of a remote-supplied line unchecked.
**Class:** KR/DoS (A4-7), heap overflow (A4-8), both in WebContent. **Reach:** a WebRTC session
(Safari page or any WKWebView app) with a malicious peer — no interaction past the call.
**Confidence:** STRONG (the failure text names the exact fault).

## A4-9 — MTLCompilerService XPC — `+ "entries array exceeds requestSize"`, `+ "libFromSource.align overflow"`,
`+ "Invalid request data"` (was `- "Invalid request data size"`). Parallel-array bounds + alignment overflow on an
incoming mach message (`libFromSource` = compile MSL from source). WebGPU compiles from source but through the
GPU process, so the attacker needs a send right to `MTLCompilerService`. **Class:** KR in a system daemon.
**Confidence:** WEAK reachability; strings unambiguous.

## A4-10 / A4-11 — recorded, not ranked high

* WebCore 27.2RC→27.3b1 `"Source/Destination buffer is too small for the requested conversion"`,
  `"Mismatched pixel formats in data and settings"` (0 on 24A435); the same build adds WebGPU-side
  `WebKitCopyExternalImageArgs {sourceOriginX/Y, destinationOriginX/Y…}` ⇒ very likely the
  `copyExternalImageToTexture`/canvas-conversion path. Needs an xref to place it; WEAK until then.
* WebKit 27.2RC→27.3b1: new Swift `WebKit.InvalidMessage`, `IPC::Connection::markCurrentlyDispatchedMessageAsInvalid`,
  `"Received invalid IPC message: "`, `"The request is too large."` (0 on 24A435). The *policy* layer that makes
  every MESSAGE_CHECK fatal — raises the value of A4-1/A4-2 (kills become reliable oracles), not a bug itself.

## Not it (one line each)

* WebGPU 27.2RC→27.3b1 indirect-draw churn (`clampIndirectBufferToValidValues` → `clampIndexBufferToValidValues`,
  `verifyIndexBufferData` removed) — rename/refactor of existing `drawIndexedIndirect` validation, no new bound.
* JSC 27.2RC→27.3b1 `" is out of range for an i32 memory"`, `PageCount::fromBytesUnchecked`, `"provided an 'address'
  that is different from the module's declared …"` — validation of the *new* memory64/`address` attribute.
* WebCore `"publicExponent is too large"` (WebCrypto RSA import alloc, DoS); `"bandwidth/latency cannot be negative"`,
  `"Failed to send WebSocket frame: payload is too large"`, `"Invalid TURN URL query string"` — spec validation.
* WebKit `"serializationOptions.maxDom(Dbject)Depth …"`, `"Invalid frameId format"`, `"Invalid locator type: '"`,
  `"Invalid partition descriptor"` — WebDriver BiDi/automation-only surface.
* MPSGraph (1731/759) — Swift `Codable` error enums for locally-installed model packages; no web input.
  `SafariShared*`/`MobileSafari*`/`SafariServices` — password/autofill agent strings, UI-only.
  `WebKitLegacy` (350) — WK1 shim, unused by any modern WKWebView app. `"WebParentalControlsURLFilter…"`,
  `"IsolatedSitePersistence…"`, `SecurityFlagsController…` — features.
* WebGPU `crashGPUProcess(errorCode=N)` expansion, `"did not complete within 3s timeout"` — diagnostic only (but it
  confirms the GPU process is expected to hang/crash on driven input); `"GPURenderPassEncoder.setViewport: viewport
  is out of bounds"` — spec validation, page-visible JS error.
