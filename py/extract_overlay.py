# /// script
# dependencies = ["pefile>=2023.2.7", "rich"]
# ///
"""
Extract PE overlay (everything after the end of the last section's raw data).

Examples:
  uv run extract_overlay.py dump_2.exe
  uv run extract_overlay.py dump_2.exe -o overlay.bin
  uv run extract_overlay.py dump_2.exe --info

Notes:
- Overlay start = max(PointerToRawData + SizeOfRawData) across sections.
- If overlay size is 0, nothing is written unless --force is used.
"""

from __future__ import annotations

import argparse
import os
import sys
from typing import Tuple

import pefile
from rich import print


def hex0(x: int) -> str:
    return f"0x{x:08X}"


def pe_raw_end(pe: pefile.PE) -> int:
    if not pe.sections:
        return 0
    return max(int(s.PointerToRawData) + int(s.SizeOfRawData) for s in pe.sections)


def extract_overlay(src_path: str) -> Tuple[int, int, bytes]:
    pe = pefile.PE(src_path, fast_load=False)
    end = pe_raw_end(pe)

    with open(src_path, "rb") as f:
        data = f.read()

    file_size = len(data)
    if end > file_size:
        # Corrupt section table or truncated file; treat as no overlay
        return end, file_size, b""

    return end, file_size, data[end:]


def main() -> int:
    ap = argparse.ArgumentParser(description="Extract PE overlay to a file.")
    ap.add_argument("pe", help="Input PE file (exe/dll) with possible overlay.")
    ap.add_argument(
        "-o", "--out", help="Output overlay file (default: <input>.overlay.bin)"
    )
    ap.add_argument(
        "--info", action="store_true", help="Only print overlay info, do not write."
    )
    ap.add_argument(
        "--force",
        action="store_true",
        help="Write output even if overlay is empty (creates 0-byte file).",
    )
    args = ap.parse_args()

    src = args.pe
    if not os.path.isfile(src):
        print(f"[-] Not a file: {src}", file=sys.stderr)
        return 2

    out = args.out or (src + ".overlay.bin")

    try:
        end, file_size, ov = extract_overlay(src)
    except pefile.PEFormatError as e:
        print(f"[-] PEFormatError: {e}", file=sys.stderr)
        return 3
    except Exception as e:
        print(f"[-] Unexpected error: {e!r}", file=sys.stderr)
        return 4

    print(f"[+] Input: {src}")
    print(f"[+] File size: {hex0(file_size)} ({file_size} bytes)")
    print(f"[+] PE raw end: {hex0(end)} ({end} bytes)")
    print(f"[+] Overlay size: {hex0(len(ov))} ({len(ov)} bytes)")

    if args.info:
        return 0

    if len(ov) == 0 and not args.force:
        print(
            "[!] Overlay size is 0; nothing to write (use --force to create an empty output)."
        )
        return 0

    with open(out, "wb") as f:
        f.write(ov)

    print(f"[+] Wrote overlay to: {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
