# /// script
# dependencies = ["pefile>=2023.2.7", "rich"]
# ///
"""
Patch PE OptionalHeader.AddressOfEntryPoint to a new VA or RVA.

Examples:
  uv run patch_ep.py dump3_SCY_plus_overlay.exe --ep-va 0x0040C6A1
  uv run patch_ep.py dump3_SCY_plus_overlay.exe --ep-rva 0xC6A1 -o dump3_fixed.exe
"""

from __future__ import annotations

import argparse
import os
import sys

import pefile
from rich import print


def hex0(x: int) -> str:
    return f"0x{x:08X}"


def rva_to_fileoff(pe: pefile.PE, rva: int) -> int | None:
    for s in pe.sections:
        va = int(s.VirtualAddress)
        vsz = max(int(s.Misc_VirtualSize), int(s.SizeOfRawData))
        if va <= rva < va + vsz:
            return int(s.PointerToRawData) + (rva - va)
    # It might be in headers
    if rva < int(pe.OPTIONAL_HEADER.SizeOfHeaders):
        return rva
    return None


def main() -> int:
    ap = argparse.ArgumentParser(description="Patch PE entry point (AddressOfEntryPoint).")
    ap.add_argument("pe", help="Input PE file")
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--ep-va", help="New entry point as VA (e.g. 0x0040C6A1)")
    g.add_argument("--ep-rva", help="New entry point as RVA (e.g. 0x0000C6A1 or 0xC6A1)")
    ap.add_argument("-o", "--out", help="Output file (default: <input>.epfixed.exe)")
    ap.add_argument("--no-verify", action="store_true", help="Skip byte check at EP file offset")
    args = ap.parse_args()

    in_path = args.pe
    if not os.path.isfile(in_path):
        print(f"[-] Not a file: {in_path}", file=sys.stderr)
        return 2

    out_path = args.out or (os.path.splitext(in_path)[0] + ".epfixed.exe")

    try:
        pe = pefile.PE(in_path, fast_load=False)
    except pefile.PEFormatError as e:
        print(f"[-] PEFormatError: {e}", file=sys.stderr)
        return 3

    img_base = int(pe.OPTIONAL_HEADER.ImageBase)

    if args.ep_va:
        ep_va = int(args.ep_va, 0)
        if ep_va < img_base:
            print(f"[-] EP VA {hex0(ep_va)} is below ImageBase {hex0(img_base)}", file=sys.stderr)
            return 4
        ep_rva = ep_va - img_base
    else:
        ep_rva = int(args.ep_rva, 0)

    old_ep = int(pe.OPTIONAL_HEADER.AddressOfEntryPoint)
    pe.OPTIONAL_HEADER.AddressOfEntryPoint = ep_rva

    # Write updated PE
    pe_data = pe.write()
    with open(out_path, "wb") as f:
        f.write(pe_data)

    print(f"[+] Input:  {in_path}")
    print(f"[+] Output: {out_path}")
    print(f"[+] ImageBase: {hex0(img_base)}")
    print(f"[+] Old EP RVA: {hex0(old_ep)}  (VA {hex0(img_base + old_ep)})")
    print(f"[+] New EP RVA: {hex0(ep_rva)}  (VA {hex0(img_base + ep_rva)})")

    if not args.no_verify:
        # Verify first byte at EP isn't 0xCC if mappable
        pe2 = pefile.PE(out_path, fast_load=False)
        off = rva_to_fileoff(pe2, ep_rva)
        if off is None:
            print("[!] Could not map EP RVA to file offset for verification.")
            return 0

        data = open(out_path, "rb").read()
        if off >= len(data):
            print("[!] EP file offset beyond EOF; something is wrong.")
            return 0

        b0 = data[off]
        print(f"[+] EP file offset: {hex0(off)}  first byte: {hex0(b0)}")
        if b0 == 0xCC:
            print("[!] Warning: EP still points at INT3 (0xCC). You likely need to move forward.", file=sys.stderr)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())