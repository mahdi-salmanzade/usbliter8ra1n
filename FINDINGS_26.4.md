# usbliter8ra1n — iOS 26.4 (23E246) compatibility findings

**Device:** iPhone 11 Pro — `iPhone12,3` / `d421ap` / SoC T8030 (A13)
**Build:** iOS 26.4, `23E246`
**Kernel:** Darwin `xnu-12377.102.10~3` (25.4.0)
**iBoot:** `iBoot for d421 … Copyright 2007-2026`
**Date:** 2026-07-15
**Hardware status:** RP2350 board not yet on hand — everything below is offline
firmware analysis; on-device boot verification is still pending.

---

## TL;DR

- The offset-free iBoot and kernel patchfinders in this repo run **unmodified** on
  iOS 26.4, a build they had never seen. No pattern updates were needed.
- **The iBoot chain on this build is *not* GID-encrypted** — the `.im4p` payloads
  are plain LZFSE (`bvx2`, no `KBAG`). They decompress and patch fully offline,
  with **no board and no AES-GID decryption required**. This contradicts the
  working assumption in `STATUS.md` that the RP2350 is needed before firmware
  can be prepared.
- `usbliter8ctl boot` consumes the **raw** decrypted+patched image directly
  (`do_boot` just streams the file bytes and triggers `CUSTOM_BOOT`), so no
  img4 re-wrapping step is needed.

## Finding 1 — iBoot family is unencrypted on 26.4

Each of `iBSS`, `iBEC`, `iBoot`, `LLB` (`.d421`) is an `IM4P` container whose
payload begins with the LZFSE magic `bvx2` and contains **no `KBAG`**.
Decompressing the payload yields plaintext ARM64 with a readable
`iBoot for d421 …` banner.

Additional observation: on this build all four iBoot-family components
**decompress to a byte-identical payload** (same SHA-256). The role
(LLB/iBSS/iBEC/iBoot) appears to be selected by the img4 four-CC tag rather than
by shipping distinct binaries.

## Finding 2 — iBoot patchfinder resolves cleanly on 26.4

`tools/iboot_patcher.py` (semantic/pattern anchoring, base `0x870000000`):

| Patch | iBSS | iBEC |
|-------|------|------|
| image4 validate callback (canary b.ne NOP + `MOV X0,#0`) | `0x0215EC` / `0x0215F0` | `0x0215EC` / `0x0215F0` |
| CTRR_CTL_EL2 NOP | `0x027AB4`, `0x027AD4` | same |
| CTRR_LOCK_EL2 NOP | `0x027AC0` | same |
| boot-args string slot | — | `0x0BE610` |
| boot-args ADRP+ADD refs | — | `0x024D80`, `0x044220`, `0x0A3E2C`, `0x0E6D24` |

iBSS: 5 patches. iBEC: 14 patches. All anchors found automatically.

## Finding 3 — kernel patchfinder resolves 20 targets on 26.4

`tools/kernel_patchfinder.py` on `kernelcache.release.iphone12` (arm64e
`MH_FILESET`) resolved **20 targets** and applied 8 patches automatically
(~seconds, no IDA assistance):

| Symbol | file offset | VA |
|--------|-------------|----|
| AMFIIsCDHashInTrustCache | `0x01BA2DC4` | `0xFFFFFFF008BA6DC4` |
| PE_i_can_has_debugger | `0x01EF4664` | `0xFFFFFFF008EF8664` |
| SecureRootName | `0x0350D728` | `0xFFFFFFF00A511728` |
| _panic | `0x03577A24` | `0xFFFFFFF00A57BA24` |
| apfs_graft | `0x02BA2BDC` | `0xFFFFFFF009BA6BDC` |
| apfs_mount | `0x02BE5964` | `0xFFFFFFF009BE9964` |
| bsd_init | `0x0320F5D4` | `0xFFFFFFF00A2135D4` |
| cs_enforcement | `0x01BAB380` | `0xFFFFFFF008BAF380` |
| debug_enabled_init | `0x0354422C` | `0xFFFFFFF00A54822C` |
| developer_mode | `0x01BAFBA4` | `0xFFFFFFF008BB3BA4` |
| dounmount | `0x00FE0C00` | `0xFFFFFFF007FE4C00` |
| get_task_allow | `0x02EE936C` | `0xFFFFFFF009EED36C` |
| imageboot | `0x033126D8` | `0xFFFFFFF00A3166D8` |
| launch_constraints_func | `0x035A3EE0` | `0xFFFFFFF00A5A7EE0` |
| load_dylinker | `0x032F0118` | `0xFFFFFFF00A2F4118` |
| mac_policy | `0x01065BAC` | `0xFFFFFFF008069BAC` |
| nvram_verify | `0x034BB478` | `0xFFFFFFF00A4BF478` |
| task_for_pid | `0x03264148` | `0xFFFFFFF00A268148` |
| vm_fault_enter | `0x02E560AC` | `0xFFFFFFF009E5A0AC` |
| vm_map_protect_func | `0x02E6AF60` | `0xFFFFFFF009E6EF60` |

Patches applied: `PE_i_can_has_debugger` → `MOV W0,#1; RETAB`; AMFI trust-cache
→ `MOV X0,#1 / CBZ / STR / RET`; `launch_constraints_func` → `MOV W0,#0; RETAB`.

Patchfinder notes worth upstreaming: `mac_policy_register` matched only the
`"mac_policy_register faile"` string (not the bare string); `dounmount` fell
back to the caller-count heuristic (`callers=6`); `thid_should_crash` and
`seal_is_broken` strings exist but have no resolvable xrefs on this build.

## Open items (need hardware to close)

- No on-device boot verification yet — patchfinders can resolve a plausible-but-
  wrong anchor; only a real `iBSS → iBEC → patched kernel + ramdisk` boot proves
  the patch set.
- Kernel patch selection is minimal (codesign/AMFI/launch-constraints only); the
  other 17 resolved targets are left for the ramdisk workflow to choose from.
- iOS 17+ keeps `/var` SEP-encrypted, so the realistic target on 26.4 is a
  tethered research ramdisk, not a persistent jailbreak.

## Reproduction

```
# extract d421 images from the IPSW, then:
python3 - <<'PY'
import liblzfse
d=open('iBSS.d421.RELEASE.im4p','rb').read()
open('iBSS.d421.raw','wb').write(liblzfse.decompress(d[d.find(b'bvx2'):]))
PY
python3 tools/iboot_patcher.py   iBSS.d421.raw iBSS.d421.patched.raw --mode ibss
python3 tools/iboot_patcher.py   iBEC.d421.raw iBEC.d421.patched.raw --mode ibec
python3 tools/kernel_patchfinder.py kernelcache.raw --apply kernelcache.patched.raw
```

**No Apple firmware, decrypted images, or patched binaries are included in this
contribution** — only offsets and findings derived from a publicly downloadable
IPSW, for an already-public, coordinated-disclosed, unpatchable bootrom exploit.
