# A5 — XNU core (`com.apple.kernel`) + core dylibs + sandbox/entitlements slice

Slice: `KEXTS/com.apple.kernel` in all 10 pairs; `DYLIBS/` libsystem_kernel / platform / trace, libxpc,
libdispatch, securityd/trustd/amfid, Sandbox/Seatbelt; every `SANDBOX/**` profile + `Entitlements.md`.
Rule: a *new* length/index/count/entitlement gate after 24A435 = a gate that does not exist on our
device. New-only subsystems (coredump/KDP, feth ipsec, TLS-PSK, sk_deferred) are excluded from the
ranking and listed at the bottom — they add *attack surface*, not a *fix*.

---

## 0. Corpus gaps (read before trusting "no diff")

* `KEXTS/com.apple.kernel.md` exists in only **7 of 10** pairs. Missing entirely:
  `27_0_24A435_vs_27_0_24A437` (no KEXTS dir), `27_0_24A437_vs_27_0_1_24A446`,
  `27_2_24B115_vs_27_2_1_24B156`. **The immediate post-24A435 kernel delta is not in the local
  corpus** — every kernel claim below is measured against 27.0 GM (24A437) or later.
* The XNU diffs in the corpus carry CStrings only (no symbol/import deltas, no `__assert` diff),
  so `__DATA_CONST.__assert` growth (0x148c→0x161c in 27.2) is *invisible* here. Stabilization
  asserts added in 27.2 are therefore not in this slice — they are the biggest blind spot.
* DYLIBS: only 4 requested binaries changed at all between 24A435 and 27.3 b2
  (`libsystem_kernel` +1.0, `libsystem_trace` +1.5, `libsystem_platform` +2.0,
  `libsystem_containermanager` +8.0). **`libxpc`, `libdispatch`, `securityd`, `trustd`, `amfid`,
  `Seatbelt`/`Sandbox` have no diff file in any pair** — no XPC/dispatch/AMFI/Seatbelt-side fix to
  mine, which kills a whole expected class of candidates (`xpc_dictionary` sizes, `sandbox_*`).

## 1. Ground truth (both kernelcaches, `grep -a -c -F`)

```
s                                             24A435  24B115(27.2RC)
"%s: mbuf %p len (%d) < off+len"                  1       0     <- signed, our build
"%s: mbuf %p len (%u) < off+len"                  0       1     <- unsigned, fixed
"configured segment limit would overflow slot mapping index" 0  1
"VM entry %p lock shared lock overflow"           0       1
"com.apple.private.verified-jit-mode"             0       1
"com.apple.private.vfs.unmunged-access-time"      0       1
"protect_privileged_from_untrusted"               2       0     <- removed in 27.2 b4
"%s n %p bad copy len %d"                         0       0     (27.3 only)
"!upl->is_copyout_from"                           0       0     (27.3 only)
"Attempted fault on a copy of a file beyond snapshotted file size" 0 0 (27.3 b2)
"phystokv_reason"                                 0       0     (27.3 b2)
"sk_deferred_page_count"                          0       0     (27.3 b1)
"exclaves_memory_pa_page_is_sk_shared_rw"         1       1     (untruncated in 435)
"stale RACK segment"                              1       1     ("below snd_una" pre-fix)
"TLS derived PSK"                                 0       0     (27.3 b1)
```

DYLD caches, same test: `"custom histogram cannot have greater than"` → **24A435 = 0, 24B115 = 1**
(libsystem_trace). The `vm.native_hw_pagesize` / `AppleThunderboltSATTimeSyncUserClient` /
`task_set_exc_guard_behavior` / `mach_vm_region_recurse` / `MessagesEscrow` rows read 435=115 because
they live in the sandbox DB / kext / userspace, not in XNU — expected, not a failed check.

---

## 2. Ranked candidates (kernel)

| # | target / pair | added gate | class | reach | conf |
|---|---|---|---|---|---|
| K1 | `kernel` `bsd/kern/uipc_mbuf2.c` `m_sum16` · 27.0GM→27.2b1 | `mbuf %p len (%u) < off+len (%u+%u)` (was `%d`) | KR / LEAK (+KW via `m_adj_sum16`) | in-kernel packet/checksum path; any proto that hands `m_sum16` an `off`/`len` derived from a wire/driver header — including remote packets, no entitlement | STRONG |
| K2 | `kernel` `vm_entry_lock.c` · 27.0GM→27.2b1 | `VM entry %p lock shared lock overflow <v:%d c:%c%c w:%c%c>` | DOS→TYPECONF (vm_map entry lock) | any process: many threads faulting one shared entry (`mmap` shared + N threads) | STRONG |
| K3 | `kernel` exclaves `exclaves_memory.c` · 27.3b1→b2 | `trunc_page_64(ipcb_paddr) == trunc_page_64(ipcb_paddr + sizeof(Exclaves_L4_IpcBuffer_t) - 1)`; `exclaves_memory_pa_page_is_sk_shared_rw(trunc_page_64(ipcb_paddr))` (was raw pa) | DMA-RW / KW into SK-shared pages | Exclave L4 IPC buffer; driven by an exclave/driver, not from a sandboxed app | STRONG (strings) / WEAK (reach) |
| K4 | `kernel` `copyio` vectors · 27.2RC→27.3b1 | `%s n %p bad copy len %d @%s:%d`; `!upl->is_copyout_from` | KW / KR (OOB if a copyin/copyout length is bad) | any client reaching a `copyin*` with attacker length — cannot name the caller without a 27.3 kernel | WEAK |
| K5 | `kernel` task/cs entitlements · 27.2b1..b4 | new entitlement gates `com.apple.private.verified-jit-mode`, `com.apple.private.vfs.unmunged-access-time`; `com.apple.security.cs.debugger` | TYPECONF (JIT page semantics) / LEAK (atime) | JIT processes (WebContent — entitlement granted in 27.3) / any app doing `getattrlist` atime | STRONG (gate) / WEAK (impact) |
| K6 | `kernel` `vm_compressor.c` · 27.0GM→27.2b1 | `vm: configured segment limit would overflow slot mapping index, reducing to %d` | — (boot-time clamp) | **not attacker-reachable**: boot-arg/device-tree segment limit | PROVEN |
| K7 | `kernel` `vm_map` flags · 27.2b3→b4 | `protect_privileged_from_untrusted` / `vm_protect_privileged_from_untrusted` **removed** (2 hits in 435, 0 in 115) | TYPECONF (vm_map protection bit) | unknown — flag name only, no function in the diff | WEAK |

### K1 — `m_sum16` signed length guard (best kernel find in this slice)
```
+ "%s: mbuf %p len (%u) < off+len (%u+%u) @%s:%d"
- "%s: mbuf %p len (%d) < off+len (%d+%d) @%s:%d"
```
Located in both builds between `m_adj_sum16` and `m_sum16` in `bsd/kern/uipc_mbuf2.c` (offset
661259 / 663770), sibling strings unchanged. Pre-fix the guard compared **signed** `int`: a negative
`off` (or `off+len`) satisfies `mlen < off+len` trivially, so the walk starts before `m_data` and
sums mbuf header / previous-chain bytes — a 16-bit checksum of kernel memory (LEAK oracle) and, in
`m_adj_sum16`, the same negative offset is used to *rewrite* the skipped region (KW).
*Confirm:* `grep -a -c -F 'mbuf %p len (%d)' $K435` → 1 = the signed form shipped. STRONG.

### K2 — vm_entry adaptive-lock waiter counter overflow
```
+ "VM entry %p lock shared lock overflow <v:%d c:%c%c w:%c%c %c/%d> @%s:%d"
+ "vm_entry_lock.c"     (source file already existed in 24A435; only this diagnostic is new)
```
Format shows packed counters (`c:%c%c`, `w:%c%c` = two 4-bit nibbles per group). 24A435 has
`VM entry %p lock is invalid/timeout` but *no* overflow arm → the shared-waiter nibble could wrap
silently and the state machine then sees "no waiters" while threads still queue, i.e. entry-lock
state divergence on a shared `vm_map_entry`. Every fault/`mprotect` on a shared region serialises
there, so a sandboxed app drives it with threads alone.
*Confirm:* `grep -a -c -F 'lock shared lock overflow' $K435` → 0 = no detection pre-fix. STRONG.

### K3 — exclave IPC buffer page-crossing / SK-shared page check
```
+ "trunc_page_64(ipcb_paddr) == trunc_page_64( ipcb_paddr + sizeof(Exclaves_L4_IpcBuffer_t) - 1)"
- "exclaves_memory_pa_page_is_sk_shared_rw(trunc_page_64(ipcb_paddr))"
+ "exclaves_memory_pa_page_is_sk_shared_rw( trunc_page_64(ipcb_paddr))"     (whitespace = recompiled)
+ "exclaves_ctx.c" , "ctx->scid == scid" , "c->scid <= UINT16_MAX" , "bootinfo.scid <= UINT16_MAX"
- "exclaves: Scheduler: Unexpected thread terminate: scid 0x%lx terminated scid 0x%llx"   (-> %hx/%hx)
```
Two tells: (a) the SK-shared-page predicate is now evaluated on the **page-aligned** pa — pre-fix a
pa with a non-zero page offset went through the "shared with the Secure Kernel" test unaligned;
(b) a new assert that the whole `Exclaves_L4_IpcBuffer_t` sits inside **one** physical page. So an
IPC buffer that straddles a page boundary could put its tail in a page that is *not* SK-shared (or
vice versa) = read/write of Secure-Kernel-framebank memory. `_is_sk_shared_rw` exists in 24A435
(1 hit); the *un-truncated* call site is what changed.
*Confirm:* `grep -a -c -F 'Exclaves_L4_IpcBuffer_t' $K435` (present, unguarded). STRONG delta,
essentially zero app reachability (needs the exclave side to hand you `ipcb_paddr`).

### K4 — copyio "bad copy len" + `!upl->is_copyout_from` (27.3, unverifiable locally)
```
+ "%s n %p bad copy len %d @%s:%d"          <- new arm in the copyio vector family
+ "!upl->is_copyout_from"
```
`__TEXT.__copyio_vectors` size is unchanged (0x2c0) but the fault-less path gained a length
rejection: the single most *broad* gate in the slice (every `copyin/copyout` with a computed length)
— and the least attributable without a 27.3 kernelcache. No 27.3 kernel is in the corpus. KW/KR, WEAK.

### K5 — `verified-jit-mode` / `unmunged-access-time`
```
27.2 kernel:  + "com.apple.private.verified-jit-mode"
              + "com.apple.private.vfs.unmunged-access-time"
              + "com.apple.security.cs.debugger"        (27.2b2->b3)
27.3 entitlements: com.apple.private.verified-jit-mode -> com.apple.WebKit.WebContent [WebContentExtension.appex]
```
Two new entitlement checks appear *inside XNU* in 27.2, absent from 24A435. `verified-jit-mode` is the
JIT-trust bit (a JIT region belonging to a verified JIT implementation); its first holder is
**WebContent**, the process an attacker reaches first. On 24A435 neither the bit nor the check
exists, so a JIT region carries no "verified" property at all. `vfs.unmunged-access-time` gates the
un-munged `st_atime` view; without it the "munge" (the iOS trick of hiding real access times) is
unconditional, so the pre-fix angle is a *metadata leak* — infer when another app or handler touched
a shared container file.
*Confirm:* `grep -a -c -F 'verified-jit-mode' $K435` → 0; `grep -a -c -F 'unmunged-access-time' $K435` → 0.
STRONG that the gates are new; WEAK on exploitable consequence.

### K6 / K7
K6 is a genuine new overflow clamp but sits in `vm_compressor_init` beside `vm: Maximum number of VM
swap files` — boot-time configuration, no client path. K7 is a *removal*:
`vm_protect_privileged_from_untrusted` existed in 24A435 (2 cstring hits, near `copied_on_read`)
and is gone in 27.2 RC. With no symbol table in the diff this may be a rename into the
`task_security_config`/JIT rework rather than a dropped mitigation — do not build on it.

### D1 — the only count clamp in the whole DYLIBS slice (`libsystem_trace`)
```
+ "BUG IN CLIENT OF LIBTRACE: custom histogram cannot have greater than (128 / 2) bins."
+ "_os_metric_get_bin_count" , "md->type == _OS_METRIC_TYPE_HISTOGRAM"
~ __os_metric_create_impl : 312 -> 596   (i.e. the allocation path grew the clamp)
```
Client calls `os_metric_create(…, _OS_METRIC_TYPE_HISTOGRAM, bin_count, …)`; pre-fix (24A435, dsc
grep = 0) `bin_count` came from the caller and sized the bins array and the emit loop. Floor:
self-corruption in the caller. Ceiling: the metric payload is flattened into an `os_log` message
(`__os_log_impl_flatten_and_send` grew too) and re-parsed by logd/`OSLogService`, so a >64-bin
histogram is a cross-process length/type confusion — and creating a metric needs no entitlement.
*Confirm:* `grep -a -c -F 'custom histogram cannot have greater' <dsc>` → 0 on 24A435 (done).
DOS→TYPECONF (KW if logd trusts the bin count); STRONG gate, WEAK cross-process half — the one
candidate here a sandboxed app can drive directly.

---

## 3. "Not it" (one line each — no client-reachable kernel-memory angle)

* 27.2 coredump/KDP rewrite (~300 of the 395 added 27.2 strings: `kdp_core.c`, `coredump_save_*`,
  `shmem_dbg_*`, `IOPolledFile*`, `com.apple.private.coredump-encryption-key`) — debugger-driven;
  `kdp_send: packet too large (%u > %d)` is a KDP transport bound, not a syscall bound.
* `vm_sk_deferred` / `sk_deferred_page_count` / `!os_add_overflow(*__counter, page_count, …)` —
  *new* subsystem in 27.3 (absent in both 24A435 and 27.2 RC); accounting asserts, no client entry.
* TLS-PSK derivation (`netagent_handle_tls_psk_derivation_context_*`, `user buffer too small (%zu < %zu)`,
  `service ID too long (%zu > %d)`) — new feature code in 27.3; the validations have no pre-fix
  counterpart because the setopt did not exist. Same for the 27.3 ipsec-offload / `feth` test knobs.
* `bytes_lost smaller than clamped length`, `clamp partial-below RACK segment … to snd_una` — TCP
  ACK/SACK accounting, remote peer triggered, DoS ceiling.
* PMU counter name tables (~120 strings), `Unable to retrieve range for root memory device`,
  `iBoot reported a total memory size …`, `RETRY SESSION (Signing Identifier Drop)` — kperf
  vocabulary, boot-args/device-tree bounds and a NECP debug trace; none is a gate.
* `Page modified after framebank withdraw %p` (27.3) — SPTM diagnostic, no client path.

## 4. Sandbox map — what was *given*, never what was taken

Method: per-profile **multiset diff of stripped lines** (`+` minus `-`), so block re-ordering and
re-indentation do not register. Raw `+` counts (container 118, SpringBoard 111, WebContent.Dev 81)
are ~90% reordering noise; the net-atom numbers are the real grants.

| pair | net-added `allow`-class atoms | shape of the widening |
|---|---|---|
| 27.0GM→27.2b1 | 141 across ~40 profiles | IOKit classes (26), `global-name` (18), socket/ioctl/necp (12), `ipc-posix-name` 5 |
| 27.2b1→b2 | 5 | one NECP nexus check (`Disallow request nexus with flow divert result`), `com.apple.private.verified-jit-mode` |
| 27.2b2→b3 | 61 | nothing kernel-adjacent: mdm/health/remote-mgmt XPC names |
| 27.2b3→b4 | 38 | health/gestalt/geo, plus kernel `com.apple.private.vfs.unmunged-access-time` |
| 27.2RC→27.3b1 | ~300 | IOKit classes (51), kernel-MIG exceptions (4), necp (5), `MessagesEscrow` storage class |

**Top 10 sandbox findings** (profile path · pair · quoted net-added atom · what it buys):

1. `SANDBOX/Protobox-Autobox/nesessionmanager.md` · 27.2RC→27.3b1 ·
   `(kernel-mig-routine mach_vm_region_recurse)` as the first branch of a `require-any` whose second
   branch is a `require-not` deny list — the NEFilter daemon gains a **kernel VA query** MIG routine
   (LEAK/KASLR oracle if its mach service is reachable). Best kernel-adjacent grant in the slice.
2. `SANDBOX/Protobox-Autobox/com.apple.PerformanceTrace.PerformanceTraceService.md` · 27.2RC→27.3b1 ·
   `(kernel-mig-routine task_set_exc_guard_behavior)` — per-task EXC_GUARD behaviour control, i.e.
   "make this task die on a guard exception". Terminates a victim deterministically.
3. `SANDBOX/Collection/container.md` (third-party-app profile) · 27.0GM→27.2b1 ·
   `(global-name "com.apple.appledepthd")` + `(global-name "com.apple.ThreadNetwork.xpc")` — the
   **app** sandbox itself gained mach lookups (depth-data camera service, Thread network).
4. `SANDBOX/Protobox-Autobox/proximitycamerad.md` · 27.2RC→27.3b1 ·
   `IOGPUDeviceUserClient` + `IOSurfaceRoot` + `IOSurfaceRootUserClient` + `AGXAccelerator` +
   `AppleJPEGDriverUserClient` — 5 GPU/surface classes at once into the camera daemon.
5. `AppleCredentialManager` batch · 27.2RC→27.3b1 · `AppleCredentialManager` (+`…UserClient`) added to
   `mobile_installation_proxy`, `misagent`, `notification_proxy`, `springboardservicesrelay`,
   `mc_mobile_tunnel`, `findmydeviced` — SEP-backed credential interface to install/agent daemons.
6. `SANDBOX/Protobox-Autobox/installd.md` · 27.0GM→27.2b1 · `(fsctl-command FSIOC_CAS_BSDFLAGS
   FSIOC_GET_GRAFT_INFO)` — installd may now query APFS **CAS/graft** state; a filesystem-integrity
   surface, not a file-path surface.
7. `SANDBOX/Protobox-Autobox/watchdogd.md` · 27.0GM→27.2b1 · `EndpointSecurityDriver` +
   `EndpointSecurityExternalClient` — watchdogd becomes an ES client (process-event firehose).
8. `SANDBOX/Platform/platform.md` · 27.2RC→27.3b1 · `(storage-class "MessagesEscrow")` +
   `(process-attribute is-installer)`: the platform-wide profile re-points its storage-class block
   from `com.apple.rootless.storage.CognitiveHealth` to **Messages escrow**, with an explicit
   10-signing-identifier allowlist (`MessagesBlastDoorService`, `MobileSMS*`,
   `IMAutomaticHistoryDeletionAgent`, `FileProviderResolver.Service`, …) behind the new gate
   `com.apple.private.security.storage.MessagesEscrow` — a first-class storage class held by the
   *blastdoor* parsers.
9. `SANDBOX/Protobox-Autobox/askpermissiond.md` · 27.0GM→27.2b1 · 7 paravirt classes at once
   (`AppleVideoToolboxParavirtualizationUserClient`, `IOGPUDeviceUserClient`,
   `IOSurfaceAcceleratorClient`, `AGXAccelerator`, `AppleM2ScalerCSCDriver`,
   `AppleM2ScalerParavirtDriver`, `AppleParavirtGPU`) — the widest single-profile IOKit bundle found.
10. `Entitlements.md` · 27.0GM→27.2b1 · `logd` (`/usr/libexec/logd`) gains
    `com.apple.security.exception.iokit-user-client-class` = `AppleThunderboltSATTimeSyncUserClient`;
    `SANDBOX/Protobox-Autobox/spindump.md` (27.3) gains `(ioctl-command TIOCGETA)`. logd/spindump
    already parse attacker-influenced data — new IOKit + tty surface on top of that is the classic
    escalation pairing.

**Narrowings found (only two):** `Collection/baseline.md` (27.3) *removes*
`(sysctl-name "vm.debug_range_enabled")` and adds `vm.native_hw_pagesize` — one debug sysctl closed,
a benign one opened; and `blastdoor-*`/`app-extension-enhanced-security` (27.2) add
`(global-name "com.apple.analyticsd")` to five hardened-parser profiles (a new post-exploit channel
for the blastdoor family, not a mitigation).

**Map summary:** the sandbox never lost an IOKit class and never gained a `deny`; widening is
(a) `AppleVirtIONeuralEngineDevice`/paravirt GPU-ANE classes into ~10 non-GPU daemons, (b)
`AppleCredentialManager` into install/agent daemons, (c) two kernel-MIG exceptions, (d) one new
storage class for Messages escrow. Most *app-reachable* addition: `appledepthd` in `container.md`;
most *kernel-relevant*: `mach_vm_region_recurse` in `nesessionmanager`.

## 5. Verdict for the Calif chain

This slice produced **no kerneld-grade candidate** and nothing resembling the MIE/EMTE bypass: the XNU
diffs here are dominated by two subsystems that never existed on 24A435 (27.2 coredump/KDP, 27.3
ipsec-offload/TLS-PSK), which inflates the 134/223 scores while adding zero pre-fix conditions. The
three deltas that *are* real gates missing from our build are `m_sum16`'s signed length compare (K1),
the vm_entry waiter-overflow arm (K2) and the exclave IPC page-identity checks (K3) — worth
instruction-level confirmation, none a jailbreak primitive alone. Sandbox-side Apple spent 27.2/27.3
*adding* capability rather than removing it, consistent with the live bug set sitting in the kexts
(AVE2/ANE/IOACIPC/AVD) rather than in XNU or Seatbelt.
