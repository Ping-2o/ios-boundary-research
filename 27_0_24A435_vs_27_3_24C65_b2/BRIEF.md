# BRIEF — fix-diff mining, iOS 27.0 RC (24A435) and later

**Mission:** from Apple's own post-24A435 fix diffs, reconstruct the bug set that is
still LIVE on our device, and rank it by how directly it yields **kernel memory read
or write** (KREAD / KWRITE / device-DMA-to-attacker-DVA). DoS-only findings are last.

## Build facts (do not re-derive)

* Our device: iPhone 16e (iPhone17,5), **iOS 27.0 RC 24A435** — security-equivalent to
  27.0.1 (24A446). Everything fixed in 24A437 / 24A446 / 27.2 betas / 27.2 RC / 27.2.1 /
  27.3 betas is **still live on 24A435**.
* Decompressed kernelcaches (Mach-O, ready for `strings`/`grep -a`):
  * 24A435: `<firmware>/24A435__iPhone17,5/kernelcache.release.iPhone17,5`
  * 24B115 (27.2 RC): `<firmware>/24B115__iPhone17,5/kernelcache.release.v59.decompressed`
* Dyld shared cache, both builds: `<firmware>/{24A435,24B115}__iPhone17,5/dyld_shared_cache_arm64e*`
  (`ipsw dyld info <dsc> --dylibs | grep -i <name>`, then `ipsw dyld extract`).
* `ipsw` CLI is on PATH. Binary Ninja headless is license-dead — **do not use it**.

## The diff corpus (local, sparse clone)

`<repo>/ipsw-diffs-27rc/iOS/<pair>/`

| pair dir | meaning |
|---|---|
| `27_0_24A435_vs_27_0_24A437` | RC → GM |
| `27_0_24A437_vs_27_0_1_24A446` | GM → 27.0.1 |
| `27_0_24A437_vs_27_2_24B5084k` | **the big fix wave (Calif CVEs)** |
| `27_2_24B5084k_vs_27_2_24B5089g` | 27.2 b1→b2 |
| `27_2_24B5089g_vs_27_2_24B5099f` | b2→b3 |
| `27_2_24B5099f_vs_27_2_24B5110a` | b3→b4 |
| `27_2_24B5110a_vs_27_2_24B115` | b4→RC |
| `27_2_24B115_vs_27_2_1_24B156` | RC → 27.2.1 |
| `27_2_24B115_vs_27_3_24C5037i` | 27.2 RC → 27.3 b1 |
| `27_3_24C5037i_vs_27_3_24C5049d` | 27.3 b1→b2 |

Subdirs: `KEXTS/`, `DYLIBS/`, `MACHOS/`, `SANDBOX/`, `FEATURES/`, `FILES/`, `IBOOT/`,
`FIRMWARE/`, `LOCALIZATIONS/` + `Entitlements.md`. Each `<name>.md` = one binary:
section-size table, then `+`/`-` CStrings and symbol/import deltas. Files whose body is
only `- [path](path.md)` lines are indexes — ignore them.

**Prebuilt ranking:** `analysis/diffs27c/INDEX.md` + `index.json`
(per file: `pair, name, path, sub, score, add, del, hits[]`; score = weighted
smell of ADDED strings: exceed/overflow/out-of-range/clamp/truncat/bounds/count/... ).

Query it with e.g.
```bash
python3 - <<'PY'
import json
for r in json.load(open("analysis/diffs27c/index.json")):
    if r["sub"]=="KEXTS" and "ANE" in r["name"]: print(r["pair"], r["score"], r["path"])
PY
```

## The one rule

A **new validation string** (bounds/cap/clamp/size/type widening) in a build *after*
24A435 = a check that **did not exist on our device**, i.e. the live bug.
New *diagnostics* ("DART verdict: USE-AFTER-FREE …", dumps, counters) are not a fix —
they are evidence the path can be driven to a fault, and often name the exact fault class.

Judge each added string: does it gate an **attacker-controlled length / index / offset /
DVA / count / geometry** that downstream reaches a kernel load/store or a device DMA?

## Deliverable (per candidate)

* target (kext/dylib/daemon) + pair + **quoted added lines** (and any removed lines)
* what the pre-fix code most plausibly did (infer: no check, 32-bit compare, etc.)
* **class**: `KW` kernel write · `KR` kernel read · `DMA-RW` device DMA to attacker DVA ·
  `TYPECONF` · `UAF` · `LEAK` · `DOS`
* **reachability**: which process drives it (sandboxed app / daemon X / entitlement Y);
  if the gate lives in `SANDBOX/` diffs or `Entitlements.md`, say so
* **cheapest static confirmation on 24A435**: exact command (`grep -a -c '<string>' <kernelcache>`,
  `ipsw ...`) and what a hit means
* **confidence**: PROVEN (instruction-level or string present pre-fix) / STRONG / WEAK + one line

## Rules

* Read-only on the diff corpus. Write only inside `analysis/diffs27c/`.
* No device runs, no `xcodebuild`, no git commands, no BN-MCP, no downloads.
* Verify any claimed string exists (or is absent) in the 24A435 kernelcache with `grep -a`
  before asserting — the diffs are Apple's, the kernelcache is ground truth.
* Do not pad. A candidate with no kernel-memory angle is listed in one line under "not it".
