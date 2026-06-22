# SSH Ramdisk Plan -- A13 iPhone 11 via usbliter8

## 1. APPROACH: Modify Apple's Stock Restore Ramdisk

Use the stock iOS 17.x restore ramdisk as the base. Building from scratch is impractical (missing Apple launchd, ASN1 plumbing, IOKit drivers). palera1n's ramdisk is too entangled with its jailbreak payload (jbinit replaces dyld). The vphone-cli `ramdisk_build.py` approach is the closest reference -- it mounts the stock ramdisk, expands it, injects SSH tools, re-signs, and builds a trustcache. We adapt that flow for bare-metal A13.

Key difference from vphone-cli: no SHSH/IMG4 signing needed. Our patched iBoot skips Image4 verification entirely, so we send raw IM4P payloads (or even raw DMGs) without IM4M manifests.

## 2. MINIMUM VIABLE: SSH Over USB

Absolute minimum on the ramdisk:
- **dropbear** (arm64e, static or with bundled libs) -- SSH server on port 44 (or 22)
- **/bin/sh** (already on stock ramdisk) -- shell
- **restored_external replacement** -- a script/binary that starts dropbear instead of entering restore mode
- Host side: **iproxy 2222 44** (libimobiledevice) to tunnel USB to TCP

That is 3 binaries total to inject: dropbear, a launch script, and optionally `bash` for a better shell. Stock ramdisk already has `/bin/sh`, `/usr/bin/id`, basic coreutils.

## 3. BUILD STEPS

```
# a) Extract stock ramdisk from IPSW
unzip -j iPhone11,8_17.x.ipsw 048-xxxxx-xxx.dmg -d work/
pyimg4 im4p extract -i 048-xxxxx-xxx.dmg -o ramdisk.raw.dmg

# b) Create expanded copy (stock is ~226MB, expand to 300MB)
hdiutil create -size 300m -imagekey diskimage-class=CRawDiskImage \
  -format UDZO -fs APFS -layout NONE \
  -srcfolder /Volumes/StockRD -copyuid root ramdisk_custom.dmg

# c) Mount expanded ramdisk and inject SSH
hdiutil attach -mountpoint /tmp/SSHRD ramdisk_custom.dmg -owners off
cp dropbear_arm64e /tmp/SSHRD/usr/local/bin/dropbear
cp bash_arm64e    /tmp/SSHRD/usr/local/bin/bash
# Replace restored_external with SSH launcher:
cat > /tmp/SSHRD/usr/local/bin/restored_external << 'SH'
#!/bin/sh
mkdir -p /var/run
/usr/local/bin/dropbear -R -E -p 44 -F
SH
chmod 755 /tmp/SSHRD/usr/local/bin/restored_external

# d) Sign all injected binaries with ldid
ldid -S /tmp/SSHRD/usr/local/bin/dropbear
ldid -S /tmp/SSHRD/usr/local/bin/bash
ldid -S /tmp/SSHRD/usr/local/bin/restored_external

# e) Build trustcache (see section 4)
trustcache create trustcache.raw /tmp/SSHRD

# f) Shrink and finalize
hdiutil detach /tmp/SSHRD
hdiutil resize -sectors min ramdisk_custom.dmg
```

## 4. TRUSTCACHE

The kernel validates CDHashes of all executed binaries against the static trustcache. Without it, AMFI kills unsigned processes even with our kernel patches.

```
# Build raw trustcache v2 from mounted ramdisk
trustcache create trustcache.raw /tmp/SSHRD

# Wrap as IM4P with fourcc 'rtsc'
pyimg4 im4p create -i trustcache.raw -o trustcache.im4p -f rtsc
```

The `trustcache` tool (from palera1n / libimobiledevice-glue) walks the directory, computes CDHash for every Mach-O, and builds a sorted hash table. PongoOS loads this via the `overlay` command or the KPF injects it into the kernel's trust chain at boot.

## 5. BOOT FLOW

```
usbliter8 exploit (RP2350)  -->  PWND DFU on A13
    |
orchestrator.py boot iBSS.patched.raw
    |  (iBSS loads, enters DFU-like mode for iBEC)
orchestrator.py boot iBEC.patched.raw
    |  (iBEC has boot-args "rd=md0 -v wdt=-1")
    |  (iBEC enters recovery, awaits kernel+ramdisk)
    v
Wait for PongoOS or recovery mode:

OPTION A -- via PongoOS (if booting PongoOS instead of iBSS):
  orchestrator.py boot Pongo.bin
  orchestrator.py pongo \
    --kpf checkra1n-kpf.bin \
    --ramdisk ramdisk_custom.dmg \
    --overlay trustcache.im4p \
    --xargs "rd=md0 -v wdt=-1"

OPTION B -- direct iBEC loading (no PongoOS):
  irecovery -f devicetree.img4
  irecovery -c devicetree
  irecovery -f trustcache.img4
  irecovery -c firmware
  irecovery -f ramdisk.img4
  irecovery -c ramdisk
  irecovery -f kernelcache.img4
  irecovery -c bootx
```

Option A (PongoOS) is strongly preferred: it gives us KPF (runtime kernel patching), proper trustcache injection, and the `ramdisk` command that places the DMG at the md0 physical address the kernel expects.

## 6. TOOLS TO COMPILE

| Binary | Source | Build |
|--------|--------|-------|
| dropbear arm64e | github.com/mkj/dropbear | `CC=xcrun -sdk iphoneos clang -arch arm64e` static build, disable zlib |
| bash arm64e | ftp.gnu.org/gnu/bash | cross-compile with iPhoneOS SDK, static |
| trustcache | palera1n-suite or libimobiledevice-glue | `make` on macOS host (host tool, not on-device) |
| ldid | github.com/ProcursusTeam/ldid | host tool for ad-hoc signing |
| PongoOS | palera1n-suite/PongoOS | `make` (produces Pongo.bin for A13) |
| checkra1n-kpf | palera1n KPF module | built alongside PongoOS |

## 7. ALTERNATIVE: vphone-cli ramdisk_build.py

The `ramdisk_build.py` in vphone-cli is the most complete reference but is designed for Apple's PCC research VMs (vphone600), not bare-metal iPhones. Key differences:

- It requires SHSH blobs and signs everything as IMG4 -- we skip this (patched iBoot)
- It uses a pre-built `ssh.tar.gz` archive with dropbear + restored_external already compiled
- It patches iBEC boot-args in-place (we do this in our iboot_patcher.py already)
- The trustcache + ldid + pyimg4 flow is directly reusable

**Recommendation:** Extract the ramdisk-building core (steps b-f in section 3) from `ramdisk_build.py` into a standalone `usbliter8/tools/build_ramdisk.py`. Strip out SHSH signing, replace IMG4 wrapping with raw output, and reuse the trustcache generation verbatim. The `ssh.tar.gz` concept (pre-built arm64e binaries in a tarball) is worth adopting to avoid recompiling dropbear each time.
