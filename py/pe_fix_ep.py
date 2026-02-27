# /// script
# dependencies = ["pefile>=2023.2.7", "rich"]
# ///
from __future__ import annotations

import argparse
import os
import sys
from typing import Optional, Tuple

import pefile
from rich import print


def hex0(x: int) -> str:
    return f"0x{x:08X}"


def align_up(v: int, a: int) -> int:
    return (v + a - 1) // a * a if a else v


def section_name(sec: pefile.SectionStructure) -> str:
    return sec.Name.rstrip(b"\0").decode(errors="replace")


def rva_to_file_off(pe: pefile.PE, rva: int) -> Optional[int]:
    try:
        return pe.get_offset_from_rva(rva)
    except Exception:
        return None


def section_rva_range(pe: pefile.PE) -> Tuple[int, int]:
    lo = min(s.VirtualAddress for s in pe.sections) if pe.sections else 0
    hi = (
        max(
            s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData)
            for s in pe.sections
        )
        if pe.sections
        else 0
    )
    return lo, hi


def find_overlay(pe: pefile.PE, file_size: int) -> Tuple[int, int]:
    """
    Returns (pe_end_offset, overlay_size).
    Uses the largest (PointerToRawData + SizeOfRawData) across sections.
    """
    pe_end = 0
    for s in pe.sections:
        end = s.PointerToRawData + s.SizeOfRawData
        if end > pe_end:
            pe_end = end
    overlay = max(0, file_size - pe_end)
    return pe_end, overlay


def ep_in_text(pe: pefile.PE, ep_rva: int) -> bool:
    for s in pe.sections:
        name = section_name(s)
        if name == ".text":
            start = s.VirtualAddress
            end = s.VirtualAddress + max(s.Misc_VirtualSize, 1)
            return start <= ep_rva < end
    return False


def main() -> int:
    ap = argparse.ArgumentParser(
        description="PE triage + overlay + EP validation + optional EP patch"
    )
    ap.add_argument("path", help="Path to PE")
    ap.add_argument(
        "--oep-va", help="Patch AddressOfEntryPoint using a VA (e.g. 0x401234)"
    )
    ap.add_argument(
        "--oep-rva", help="Patch AddressOfEntryPoint using an RVA (e.g. 0x1234)"
    )
    ap.add_argument("--out", help="Output patched file path (required if patching)")

    args = ap.parse_args()
    path = args.path
    if not os.path.isfile(path):
        print(f"[-] Not a file: {path}", file=sys.stderr)
        return 2

    file_size = os.path.getsize(path)
    print(f"[+] File: {path}")
    print(f"[+] Size: {hex0(file_size)} ({file_size} bytes)")

    try:
        pe = pefile.PE(path, fast_load=False)
    except pefile.PEFormatError as e:
        print(f"[-] PEFormatError: {e}", file=sys.stderr)
        return 3

    opt = pe.OPTIONAL_HEADER
    img_base = opt.ImageBase
    ep_rva = opt.AddressOfEntryPoint

    print(f"[+] ImageBase: {hex0(img_base)}")
    print(f"[+] AddressOfEntryPoint (RVA): {hex0(ep_rva)}")
    print(
        f"[+] SizeOfImage: {hex0(opt.SizeOfImage)}  SizeOfHeaders: {hex0(opt.SizeOfHeaders)}"
    )
    print(
        f"[+] SectionAlignment: {hex0(opt.SectionAlignment)}  FileAlignment: {hex0(opt.FileAlignment)}"
    )

    # Sections
    print("\n=== Sections ===")
    print("Idx  Name      VA        VSZ       RAW       RSZ       CHARS")
    for i, s in enumerate(pe.sections):
        print(
            f"{i:>3}  {section_name(s):<8} "
            f"{hex0(s.VirtualAddress)} "
            f"{hex0(s.Misc_VirtualSize)} "
            f"{hex0(s.PointerToRawData)} "
            f"{hex0(s.SizeOfRawData)} "
            f"{hex0(s.Characteristics)}"
        )

    # Overlay
    pe_end, overlay = find_overlay(pe, file_size)
    print("\n=== Overlay ===")
    print(f"[+] PE raw end (max section RAW+RSZ): {hex0(pe_end)}")
    print(f"[+] Overlay size: {hex0(overlay)} ({overlay} bytes)")
    if overlay:
        print(
            "[!] Large overlay detected. This can be installer/payload/packer data. Avoid truncating unless you know it's safe."
        )

    # EP sanity
    print("\n=== EntryPoint Sanity ===")
    sec_lo, sec_hi = section_rva_range(pe)
    print(f"[+] Sections RVA span (approx): {hex0(sec_lo)} .. {hex0(sec_hi)}")
    ep_off = rva_to_file_off(pe, ep_rva)
    print(f"[+] EP RVA -> FILE_OFF: {hex0(ep_off) if ep_off is not None else 'N/A'}")

    problems = []
    if ep_rva >= opt.SizeOfImage:
        problems.append(
            f"EP RVA {hex0(ep_rva)} is outside SizeOfImage {hex0(opt.SizeOfImage)}"
        )
    if not (sec_lo <= ep_rva < sec_hi):
        problems.append(f"EP RVA {hex0(ep_rva)} is outside section RVA span")
    if ep_off is None:
        problems.append(
            "EP RVA cannot be mapped to a file offset (broken header or raw layout)"
        )
    if problems:
        print("[!] EP looks invalid:")
        for p in problems:
            print(f"    - {p}")
    else:
        print("[+] EP maps into file and is within section span.")
        if ep_in_text(pe, ep_rva):
            print("[+] EP is inside .text (good sign).")
        else:
            print("[!] EP is not inside .text (not always wrong, but worth verifying).")

    # Imports quick note
    imp_dir = opt.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]]
    print("\n=== Imports ===")
    print(
        f"[+] Import Directory: RVA={hex0(imp_dir.VirtualAddress)} SIZE={hex0(imp_dir.Size)}"
    )
    try:
        pe.parse_data_directories(
            directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]]
        )
        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT") and pe.DIRECTORY_ENTRY_IMPORT:
            print(f"[+] Parsed imports: {len(pe.DIRECTORY_ENTRY_IMPORT)} DLL(s).")
        else:
            print("[!] Import dir present but no parsed entries.")
    except Exception as e:
        print(f"[!] Failed to parse imports: {e!r}")

    # Relocs
    reloc_dir = opt.DATA_DIRECTORY[
        pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_BASERELOC"]
    ]
    print("\n=== Relocations ===")
    print(
        f"[+] Base Reloc Directory: RVA={hex0(reloc_dir.VirtualAddress)} SIZE={hex0(reloc_dir.Size)}"
    )
    if reloc_dir.VirtualAddress == 0 or reloc_dir.Size == 0:
        print(
            "[!] No relocation directory declared. Prefer loading at ImageBase 0x00400000."
        )

    # Optional patch
    want_patch = args.oep_va is not None or args.oep_rva is not None
    if want_patch:
        if not args.out:
            print("[-] --out is required when patching.", file=sys.stderr)
            return 4
        if args.oep_va and args.oep_rva:
            print("[-] Provide only one of --oep-va or --oep-rva.", file=sys.stderr)
            return 4

        if args.oep_va:
            oep_va = (
                int(args.oep_va, 16)
                if args.oep_va.lower().startswith("0x")
                else int(args.oep_va)
            )
            new_rva = oep_va - img_base
            print(f"[+] Patching EP from OEP VA {hex0(oep_va)} -> RVA {hex0(new_rva)}")
        else:
            new_rva = (
                int(args.oep_rva, 16)
                if args.oep_rva.lower().startswith("0x")
                else int(args.oep_rva)
            )
            print(f"[+] Patching EP to RVA {hex0(new_rva)}")

        if new_rva < 0 or new_rva >= 0xFFFFFFFF:
            print("[-] Computed RVA out of 32-bit range.", file=sys.stderr)
            return 5

        pe.OPTIONAL_HEADER.AddressOfEntryPoint = new_rva
        pe.write(args.out)
        print(f"[+] Wrote patched file: {args.out}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
