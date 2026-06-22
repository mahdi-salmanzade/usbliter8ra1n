#!/usr/bin/env python3
"""
txm_patcher.py — TXM (Trust eXecution Monitor) patcher for iOS 27 A13 jailbreak.

TXM is a separate firmware component introduced in iOS 27 for A13 devices.
It handles trustcache, code signing, entitlements, and page enforcement.
This patcher modifies TXM to bypass security checks.

Patches:
  1. Trustcache bypass — force cdhash loader to always succeed
  2. get-task-allow — force handler to always grant
  3. dynamic-codesigning — bypass check
  4. Page enforcement — NOP failure path
  5. Developer mode — force enabled
  6. Platform code policy — bypass

Usage:
    txm_patcher.py <txm.raw> <output.raw>
"""

import argparse
import struct
import sys
import time
from pathlib import Path
from collections import defaultdict

PACIBSP_U32 = 0xD503237F
BTI_C_U32   = 0xD503245F
NOP_U32     = 0xD503201F
RET_U32     = 0xD65F03C0
RETAB_U32   = 0xD65F0FFF
MOV_W0_0    = 0x52800000
MOV_X0_0    = 0xD2800000
MOV_X0_1    = 0xD2800020
MOV_W0_1    = 0x52800020

def p32(v):
    return struct.pack('<I', v)

def rd32(d, o):
    return struct.unpack_from('<I', d, o)[0]

def rd64(d, o):
    return struct.unpack_from('<Q', d, o)[0]


class TXMPatcher:
    def __init__(self, data, verbose=True):
        self.data = bytearray(data)
        self.size = len(data)
        self.verbose = verbose
        self.patches = []
        self.segments = []
        self.adrp_index = defaultdict(list)

        self.parse_macho()
        self.build_adrp_index()

    def log(self, msg):
        if self.verbose:
            print(msg)

    def emit(self, off, patch_bytes, desc):
        self.data[off:off + len(patch_bytes)] = patch_bytes
        self.patches.append((off, desc))
        va = self.foff_to_va(off)
        va_str = f" (VA 0x{va:X})" if va else ""
        self.log(f"  0x{off:06X}{va_str}: {desc}")

    def parse_macho(self):
        ncmds = rd32(self.data, 16)
        off = 32
        for _ in range(ncmds):
            cmd, cs = rd32(self.data, off), rd32(self.data, off + 4)
            if cmd == 0x19:
                name = self.data[off+8:off+24].split(b'\x00')[0].decode()
                self.segments.append({
                    'name': name,
                    'vmaddr':  rd64(self.data, off + 24),
                    'vmsize':  rd64(self.data, off + 32),
                    'fileoff': rd64(self.data, off + 40),
                    'filesize': rd64(self.data, off + 48),
                })
            off += cs

    def va_to_foff(self, va):
        for s in self.segments:
            if s['vmaddr'] <= va < s['vmaddr'] + s['vmsize']:
                return int(va - s['vmaddr'] + s['fileoff'])
        return None

    def foff_to_va(self, foff):
        for s in self.segments:
            so, se = int(s['fileoff']), int(s['fileoff'] + s['filesize'])
            if so <= foff < se:
                return s['vmaddr'] + (foff - so)
        return None

    def text_exec_range(self):
        for s in self.segments:
            if s['name'] == '__TEXT_EXEC':
                return int(s['fileoff']), int(s['fileoff'] + s['filesize'])
        return 0, self.size

    def build_adrp_index(self):
        te_start, te_end = self.text_exec_range()
        for foff in range(te_start, te_end, 4):
            w = rd32(self.data, foff)
            if (w & 0x9F000000) != 0x90000000:
                continue
            immhi = (w >> 5) & 0x7FFFF
            immlo = (w >> 29) & 0x3
            imm = (immhi << 2) | immlo
            if imm & (1 << 20):
                imm -= (1 << 21)
            va = self.foff_to_va(foff)
            if va:
                page = ((va & ~0xFFF) + (imm << 12)) & 0xFFFFFFFFFFFFFFFF
                self.adrp_index[page].append(foff)

    def find_string(self, needle):
        if isinstance(needle, str):
            needle = needle.encode()
        idx = self.data.find(needle)
        return idx if idx >= 0 else None

    def find_func_by_string(self, needle, label):
        str_off = self.find_string(needle)
        if str_off is None:
            return None
        str_va = self.foff_to_va(str_off)
        if str_va is None:
            return None
        page = str_va & ~0xFFF
        page_off = str_va & 0xFFF
        for adrp_foff in self.adrp_index.get(page, []):
            for d in range(4, 20, 4):
                noff = adrp_foff + d
                if noff + 4 > self.size:
                    break
                w = rd32(self.data, noff)
                if (w & 0xFF800000) == 0x91000000 and ((w >> 10) & 0xFFF) == page_off:
                    func = self.find_func_start(adrp_foff)
                    if func is not None:
                        self.log(f"  {label}: func @ foff 0x{func:X}")
                        return func
        return None

    def find_func_start(self, off):
        for i in range(off & ~3, max(0, off - 0x2000), -4):
            w = rd32(self.data, i)
            if w in (PACIBSP_U32, BTI_C_U32):
                return i
        return None

    # ───────────────────────────────────────
    # Patches
    # ───────────────────────────────────────

    def patch_trustcache_bypass(self):
        """Force cdhash loader to always return 0 (success)."""
        self.log("\n[1] Trustcache / cdhash loader bypass")
        func = self.find_func_by_string("com.apple.private.amfi.can-load-cdhash", "cdhash_loader")
        if func is None:
            self.log("  [-] Not found")
            return False
        self.emit(func, p32(MOV_X0_0), "cdhash_loader: MOV X0, #0 (always allow)")
        self.emit(func + 4, p32(RET_U32), "cdhash_loader: RET")
        return True

    def patch_get_task_allow(self):
        """Force get-task-allow handler to always grant."""
        self.log("\n[2] get-task-allow bypass")
        func = self.find_func_by_string("get-task-allow", "get_task_allow")
        if func is None:
            self.log("  [-] Not found")
            return False
        self.emit(func, p32(MOV_X0_0), "get_task_allow: MOV X0, #0 (always grant)")
        self.emit(func + 4, p32(RET_U32), "get_task_allow: RET")
        return True

    def patch_dynamic_codesigning(self):
        """Bypass dynamic codesigning check."""
        self.log("\n[3] dynamic-codesigning bypass")
        func = self.find_func_by_string("dynamic-codesigning", "dynamic_codesign")
        if func is None:
            self.log("  [-] Not found")
            return False
        self.emit(func, p32(MOV_X0_0), "dynamic_codesign: MOV X0, #0")
        self.emit(func + 4, p32(RET_U32), "dynamic_codesign: RET")
        return True

    def patch_developer_mode(self):
        """Force developer mode enabled."""
        self.log("\n[4] Developer mode force enable")
        func = self.find_func_by_string("developer mode enabled due to system policy", "developer_mode")
        if func is None:
            self.log("  [-] Not found")
            return False
        # Find the byte_FFFFFFF017084DB4 check and force it
        te_start, te_end = self.text_exec_range()
        for off in range(func, min(func + 0x40, te_end), 4):
            w = rd32(self.data, off)
            # TBZ/TBNZ checking bit 0 of a global
            if (w & 0x7F000000) in (0x36000000, 0x37000000):
                self.emit(off, p32(NOP_U32), "developer_mode: NOP conditional branch")
                return True
        self.log("  [-] Conditional branch not found in function")
        return False

    def patch_platform_code_policy(self):
        """Bypass platform code only policy."""
        self.log("\n[5] Platform code policy bypass")
        func = self.find_func_by_string("platform code only policy", "platform_code")
        if func is None:
            self.log("  [-] Not found")
            return False
        self.emit(func, p32(MOV_X0_0), "platform_code: MOV X0, #0")
        self.emit(func + 4, p32(RET_U32), "platform_code: RET")
        return True

    def patch_pmap_trust_cache(self):
        """Bypass pmap trust cache entitlement check."""
        self.log("\n[6] pmap trust cache bypass")
        func = self.find_func_by_string("com.apple.private.pmap.load-trust-cache", "pmap_trust")
        if func is None:
            self.log("  [-] Not found")
            return False
        self.emit(func, p32(MOV_X0_0), "pmap_trust: MOV X0, #0")
        self.emit(func + 4, p32(RET_U32), "pmap_trust: RET")
        return True

    def patch_debug_enabled(self):
        """Force debug-enabled property to be recognized."""
        self.log("\n[7] debug-enabled bypass")
        func = self.find_func_by_string("debug-enabled", "debug_enabled")
        if func is None:
            return False
        # Don't stub the whole function — just log that we found it
        self.log(f"  Found debug-enabled handler @ 0x{func:X} (needs manual analysis for safe patch)")
        return False

    # ───────────────────────────────────────
    # Run all
    # ───────────────────────────────────────

    def patch_all(self):
        self.log(f"=== TXM Patcher ({self.size/1024:.0f} KB) ===")

        # Identify
        ident = self.find_string("TrustedExecutionMonitor")
        if ident:
            end = self.data.find(b'\x00', ident)
            self.log(f"  Identity: {self.data[ident:end].decode('ascii', errors='replace')}")

        self.patch_trustcache_bypass()
        self.patch_get_task_allow()
        self.patch_dynamic_codesigning()
        self.patch_developer_mode()
        self.patch_platform_code_policy()
        self.patch_pmap_trust_cache()
        self.patch_debug_enabled()

        self.log(f"\n  [{len(self.patches)} patches applied]")
        return self.data


def main():
    ap = argparse.ArgumentParser(description="TXM patcher for iOS 27 A13")
    ap.add_argument("input", type=Path)
    ap.add_argument("output", type=Path)
    ap.add_argument("-q", "--quiet", action="store_true")
    args = ap.parse_args()

    data = args.input.read_bytes()
    patcher = TXMPatcher(data, verbose=not args.quiet)
    patched = patcher.patch_all()
    args.output.write_bytes(bytes(patched))
    print(f"\nSaved to {args.output}")


if __name__ == "__main__":
    main()
