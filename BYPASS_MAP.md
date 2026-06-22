# Full Bypass Map: usbliter8 → Jailbreak (A12/A13)

What needs to be bypassed at every stage of the boot chain
to achieve a fully working checkra1n/palera1n equivalent.

```
┌─────────────────────────────────────────────────────────────┐
│                    HARDWARE LAYER                           │
│                                                             │
│  DWC2 USB Controller ──── DMA buffer underflow (usbliter8) │
│  DART (IOMMU) ─────────── Bypass mode on A12/A13 SecureROM │
│  PAC (A12: SCTLR, A13: EXTRAKEY) ── Disable at EL1 or     │
│                                      sign pointers          │
│                                                             │
│  Status: DONE (usbliter8 handles all three)                 │
└──────────────────────────┬──────────────────────────────────┘
                           │
                           ▼
┌─────────────────────────────────────────────────────────────┐
│                    SECUREROM (BootROM)                       │
│                                                             │
│  ┌─ IMG4 signature verification ── usbliter8 shellcode      │
│  │  patches ROM copy, installs custom USB handler           │
│  │                                                          │
│  ├─ DFU image loading ──────────── LOAD_AREA_SIZE expanded  │
│  │                                 to 0x358000 (3.4 MB)     │
│  │                                                          │
│  ├─ Production mode ────────────── CUSTOM_DEMOTE command    │
│  │  (CPFM register)                (temporary until reboot) │
│  │                                                          │
│  └─ Boot path ──────────────────── Force DFU + CUSTOM_BOOT  │
│     (jumps to iBoot)                raw iBoot loading        │
│                                                             │
│  Status: DONE (usbliter8 exploit + shellcode + handler)     │
└──────────────────────────┬──────────────────────────────────┘
                           │
                           ▼
┌─────────────────────────────────────────────────────────────┐
│                    iBOOT (iBSS → iBEC)                      │
│                                                             │
│  ┌─ IMG4 signature verification ── iboot_patcher.py         │
│  │  image4_validate_property_cb     NOP b.ne + MOV X0, #0   │
│  │                                                          │
│  ├─ CTRR lockdown ─────────────── iboot_patcher.py          │
│  │  MSR CTRR_CTL_EL2               NOP (3 MSR instructions) │
│  │  MSR CTRR_LOCK_EL2              Kernel text stays RW!    │
│  │                                                          │
│  ├─ Boot-args filtering ───────── iboot_patcher.py          │
│  │  "%s" → custom args             ADRP+ADD redirect to     │
│  │                                 "serial=3 -v debug=..."   │
│  │                                                          │
│  ├─ Kernel signature ──────────── Bypassed by image4 patch  │
│  │  (IMG4 verify of kernelcache)   above (same callback)     │
│  │                                                          │
│  ├─ DeviceTree signature ──────── Bypassed by image4 patch  │
│  │                                                          │
│  ├─ SEP firmware loading ──────── SKIP (no SEP = no FaceID, │
│  │  (SEP has own verification)     no Keychain, but boots)   │
│  │                                                          │
│  └─ TXM loading (iOS 27 only) ── Load patched TXM image    │
│     (txm.iphoneos.release.im4p)   or skip if possible       │
│                                                             │
│  Tools: iboot_patcher.py                                    │
│  Status: DONE for iOS 17-26. iOS 27 needs TXM handling.     │
└──────────────────────────┬──────────────────────────────────┘
                           │
              ┌────────────┴────────────┐
              │                         │
              ▼ (iOS 17-26)             ▼ (iOS 27 only)
┌──────────────────────────┐  ┌─────────────────────────────┐
│     TXM (iOS 27 only)    │  │   No TXM (iOS 17-26)       │
│                          │  │   Skip to kernel ──────────►│
│  ┌─ Trustcache ────────┐ │  └─────────────────────────────┘
│  │  cdhash validation  │ │
│  │  → MOV X0,#0; RET   │ │
│  │                     │ │
│  ├─ get-task-allow ───┐│ │
│  │  entitlement check ││ │
│  │  → MOV X0,#0; RET  ││ │
│  │                    ││ │
│  ├─ dynamic-codesign ─┤│ │
│  │  → MOV X0,#0; RET  ││ │
│  │                    ││ │
│  ├─ page enforcement ─┤│ │
│  │  (executable maps)  ││ │
│  │  → NOP check       ││ │
│  │                    ││ │
│  ├─ developer mode ───┤│ │
│  │  → NOP conditional  ││ │
│  │                    ││ │
│  ├─ platform code ────┤│ │
│  │  → MOV X0,#0; RET  ││ │
│  │                    ││ │
│  └─ pmap trust cache ─┘│ │
│     → MOV X0,#0; RET   │ │
│                          │
│  Tool: txm_patcher.py   │
│  Status: DONE (11 patches│
│  on iPhone 11 iOS 27)    │
└──────────────┬───────────┘
               │
               ▼
┌─────────────────────────────────────────────────────────────┐
│                    XNU KERNEL                                │
│                                                             │
│  ┌─ PE_i_can_has_debugger ─────── MOV W0, #1; RETAB        │
│  │  (debugger enabled flag)       (206 callers depend on it) │
│  │                                                          │
│  ├─ AMFI: AMFIIsCDHashInTrustCache                          │
│  │  (code signing gate)            MOV X0,#1; CBZ X2,+8;   │
│  │                                 STR X0,[X2]; RET         │
│  │                                                          │
│  ├─ AMFI: cs_enforcement ──────── NOP check in handler      │
│  │  (code sign enforcement)                                  │
│  │                                                          │
│  ├─ AMFI: get-task-allow ──────── Force entitlement check   │
│  │  (debugging entitlement)                                  │
│  │                                                          │
│  ├─ AMFI: developer-mode ──────── Bypass check              │
│  │                                                          │
│  ├─ Launch constraints ────────── MOV W0,#0; RETAB          │
│  │  proc_check_launch_constraints                            │
│  │                                                          │
│  ├─ vm_map_protect ────────────── NOP write-downgrade gate  │
│  │  (allow RWX mappings)                                     │
│  │                                                          │
│  ├─ vm_fault_enter ────────────── NOP TBZ #3 (cs_bypass)    │
│  │  (page fault code signing)                                │
│  │                                                          │
│  ├─ Sandbox MAC hooks ─────────── Stub ops table entries    │
│  │  (30+ hook functions)                                     │
│  │                                                          │
│  ├─ NVRAM verifyPermission ────── Bypass write restriction  │
│  │                                                          │
│  ├─ bsd_init: rootvp ──────────── NOP panic on unauth root  │
│  │                                                          │
│  ├─ SecureRootName ────────────── Force success return      │
│  │  (IOSecureBSDRoot)                                        │
│  │                                                          │
│  ├─ load_dylinker ─────────────── Skip /usr/lib/dyld gate   │
│  │                                                          │
│  ├─ imageboot_needed ──────────── Allow custom boot image   │
│  │                                                          │
│  ├─ dounmount ─────────────────── Allow rootfs unmount      │
│  │                                                          │
│  ├─ mac_mount ─────────────────── Bypass mount role checks  │
│  │                                                          │
│  ├─ APFS root snapshot ────────── NOP sealed volume check   │
│  │                                                          │
│  ├─ APFS seal_is_broken ──────── NOP seal panic             │
│  │                                                          │
│  ├─ APFS graft ────────────────── Allow filesystem graft    │
│  │                                                          │
│  └─ task_for_pid ──────────────── NOP pid==0 reject gate    │
│                                                             │
│  Tool: kernel_patchfinder.py (20 targets, ~6 seconds)       │
│  Status: DONE — 20/20 on iOS 17.0 + 27.0 beta              │
└──────────────────────────┬──────────────────────────────────┘
                           │
                           ▼
┌─────────────────────────────────────────────────────────────┐
│                    USERLAND                                  │
│                                                             │
│  ┌─ Ramdisk boot ─────────────── boot-args: rd=md0          │
│  │  (SSH access)                  Load ramdisk via iBEC      │
│  │                                                          │
│  ├─ SSH server ────────────────── dropbear on port 44       │
│  │  (remote access)               via USB (iproxy tunnel)    │
│  │                                                          │
│  ├─ Trustcache injection ──────── Insert CDHashes of        │
│  │  (run unsigned binaries)       jailbreak tools            │
│  │                                                          │
│  ├─ Bootstrap ─────────────────── Procursus + apt + dpkg    │
│  │  (package management)                                     │
│  │                                                          │
│  ├─ Package manager ───────────── Sileo or Zebra            │
│  │                                                          │
│  ├─ Tweak injection ───────────── ElleKit / substitute      │
│  │  (runtime hooks)               via dyld interpose         │
│  │                                                          │
│  └─ Root filesystem ───────────── Rootless (/var/jb)        │
│     (write access)                or FakeFS (full /root)     │
│                                                             │
│  Tool: vphone-cli ramdisk_build.py (adapted)                │
│  Status: TODO — need ramdisk DMG + trustcache for A13       │
└──────────────────────────┬──────────────────────────────────┘
                           │
                           ▼
┌─────────────────────────────────────────────────────────────┐
│                    LIMITATIONS                               │
│                                                             │
│  ✗ SEP (Secure Enclave) ──────── NOT bypassed               │
│    - Own BootROM, own GID key                               │
│    - No Face ID / Touch ID                                  │
│    - No Keychain crypto                                     │
│    - iOS 17+: /var encrypted by SEP = no user data access   │
│                                                             │
│  ✗ Tethered ──────────────────── Every reboot needs RP2350  │
│    - BootROM exploit = volatile                             │
│    - Semi-tethered possible (boot unjailbroken normally)    │
│                                                             │
│  ✗ AES GID seed bits ─────────── May be disabled by SEP     │
│    - Siguza: needs hardware testing                         │
│    - If disabled: no KBAG decrypt, no firmware key extract  │
│                                                             │
│  ✗ iOS 17+ user data ─────────── SEP required for /var      │
│    - Full jailbreak only on iOS 15-16                       │
│    - iOS 17+: research ramdisk only (no user data)          │
└─────────────────────────────────────────────────────────────┘
```

## Tool Coverage Summary

```
LAYER           TOOL                    STATUS    TARGETS
─────────────── ─────────────────────── ───────── ─────────
SecureROM       usbliter8 (RP2350)      ✅ DONE   exploit + shellcode
iBoot           iboot_patcher.py        ✅ DONE   image4 + CTRR + boot-args
TXM (iOS 27)    txm_patcher.py          ✅ DONE   11 patches / 7 targets
Kernel          kernel_patchfinder.py   ✅ DONE   20 targets / 14 devices
Userland        ramdisk + bootstrap     ❌ TODO   SSH + Sileo + tools
Integration     orchestrator.py         ✅ DONE   monitor + boot + read/write
```

## Boot Chain Flow

```
[DFU Mode]
    │
    ├── RP2350 exploit (~1 sec)
    │
[PWND DFU] ← cable swap to Mac
    │
    ├── usbliter8ctl boot ibss_patched.raw
    │
[Patched iBSS] ← image4 bypassed, CTRR unlocked
    │
    ├── loads iBEC from USB
    │
[Patched iBEC] ← boot-args injected, CTRR unlocked
    │
    ├── loads kernelcache + devicetree + ramdisk
    ├── loads TXM (iOS 27, patched)
    │
[Patched Kernel] ← 20 security checks bypassed
    │
    ├── mounts ramdisk as /
    ├── starts SSH (dropbear)
    │
[SSH Shell] ← connected via iproxy
    │
    ├── install bootstrap
    ├── install Sileo
    │
[Jailbroken]
```
