# /// script
# dependencies = ["pefile>=2023.2.7", "rich"]
# ///
"""
Append PE overlay from an "original/big dump" onto a Scylla-fixed dump.

Typical use case:
- dump_2.exe      (has huge overlay/payload)
- dump_2_SCY.exe  (clean mapped-image PE, no overlay)

This script:
1) Locates overlay start in the original PE: max(PointerToRawData + SizeOfRawData) across sections
2) Copies overlay bytes (original[overlay_start:EOF])
3) Appends them to the fixed dump
4) Optionally verifies a list of known strings are present (as ASCII/UTF-8 and UTF-16LE)

Examples:
  uv run append_overlay.py dump_2.exe
  uv run append_overlay.py dump_2.exe --fixed dump_2_SCY.exe --out dump_2_SCY_plus_overlay.exe
  uv run append_overlay.py dump_2.exe --strings known_strings.txt
"""

from __future__ import annotations

import argparse
import os
import sys
from typing import Dict, List, Optional, Tuple

import pefile
from rich import print


def hex0(x: int) -> str:
    return f"0x{x:08X}"


def pe_raw_end(pe: pefile.PE) -> int:
    if not pe.sections:
        return 0
    return max(int(s.PointerToRawData) + int(s.SizeOfRawData) for s in pe.sections)


def default_fixed_path(original: str) -> str:
    """
    Default: assume fixed dump has suffix _SCY before extension, e.g.
      dump_2.exe -> dump_2_SCY.exe
    If no extension, append _SCY.
    """
    base, ext = os.path.splitext(original)
    if ext:
        return f"{base}_SCY{ext}"
    return f"{original}_SCY"


def default_out_path(fixed: str) -> str:
    base, ext = os.path.splitext(fixed)
    if ext:
        return f"{base}_plus_overlay{ext}"
    return f"{fixed}_plus_overlay"


def read_file_bytes(path: str) -> bytes:
    with open(path, "rb") as f:
        return f.read()


def extract_overlay_bytes(original_path: str) -> Tuple[int, int, bytes]:
    pe = pefile.PE(original_path, fast_load=False)
    raw_end = pe_raw_end(pe)
    data = read_file_bytes(original_path)
    if raw_end > len(data):
        # Corrupt/truncated original
        return raw_end, len(data), b""
    return raw_end, len(data), data[raw_end:]


def load_string_list(path: str) -> List[str]:
    items: List[str] = []
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            items.append(s)
    return items


def find_first(haystack: bytes, needle: bytes) -> Optional[int]:
    if not needle:
        return None
    idx = haystack.find(needle)
    return idx if idx != -1 else None


def check_strings(blob: bytes, strings: List[str]) -> Dict[str, Dict[str, Optional[int]]]:
    """
    For each string S, search:
      - UTF-8 (bytes)
      - UTF-16LE (wide)
    Return offsets (first match) or None.
    """
    results: Dict[str, Dict[str, Optional[int]]] = {}
    for s in strings:
        b_utf8 = s.encode("utf-8", errors="ignore")
        b_u16 = s.encode("utf-16le", errors="ignore")
        results[s] = {
            "utf8": find_first(blob, b_utf8) if b_utf8 else None,
            "utf16le": find_first(blob, b_u16) if b_u16 else None,
        }
    return results


def summarize_string_hits(label: str, results: Dict[str, Dict[str, Optional[int]]]) -> None:
    total = len(results)
    hit = 0
    for s, d in results.items():
        if d["utf8"] is not None or d["utf16le"] is not None:
            hit += 1
    print(f"\n=== String Check ({label}) ===")
    print(f"[+] Checked: {total}  Found: {hit}  Missing: {total - hit}")

    # Print up to 20 misses and up to 20 hits (compact)
    misses = [s for s, d in results.items() if d["utf8"] is None and d["utf16le"] is None]
    hits = [s for s, d in results.items() if d["utf8"] is not None or d["utf16le"] is not None]

    if hits:
        print("\n[+] Sample hits (up to 10):")
        for s in hits[:10]:
            d = results[s]
            off = d["utf8"] if d["utf8"] is not None else d["utf16le"]
            enc = "utf8" if d["utf8"] is not None else "utf16le"
            print(f"    - {s!r}  ({enc} @ {hex0(off)})")

    if misses:
        print("\n[!] Sample missing (up to 10):")
        for s in misses[:10]:
            print(f"    - {s!r}")


def main() -> int:
    ap = argparse.ArgumentParser(description="Append overlay from original dump onto Scylla-fixed dump.")
    ap.add_argument("original", help="Original/big dump PE that contains overlay payload (e.g. dump_2.exe)")
    ap.add_argument(
        "--fixed",
        help="Fixed dump to receive overlay (default: <original> with suffix _SCY before extension)",
    )
    ap.add_argument(
        "--out",
        help="Output file path (default: <fixed> with suffix _plus_overlay)",
    )
    ap.add_argument(
        "--strings",
        help="Optional plaintext file with known strings (one per line). Lines starting with # are ignored.",
    )
    ap.add_argument(
        "--verify-original",
        action="store_true",
        help="Also verify known strings exist in the original (useful to confirm your list is valid).",
    )
    ap.add_argument(
        "--verify-overlay-only",
        action="store_true",
        help="When verifying strings, search only in the extracted overlay (not the entire original file).",
    )
    args = ap.parse_args()

    original = args.original
    if not os.path.isfile(original):
        print(f"[-] Not a file: {original}", file=sys.stderr)
        return 2

    fixed = args.fixed or default_fixed_path(original)
    if not os.path.isfile(fixed):
        print(f"[-] Fixed dump not found: {fixed}", file=sys.stderr)
        print("    Provide --fixed explicitly, or ensure the default *_SCY file exists.", file=sys.stderr)
        return 3

    out = args.out or default_out_path(fixed)
    if os.path.abspath(out) == os.path.abspath(fixed):
        print("[-] Refusing to overwrite the fixed dump in-place. Choose a different --out.", file=sys.stderr)
        return 4

    # Extract overlay
    try:
        raw_end, orig_size, overlay = extract_overlay_bytes(original)
    except pefile.PEFormatError as e:
        print(f"[-] PEFormatError reading original: {e}", file=sys.stderr)
        return 5
    except Exception as e:
        print(f"[-] Unexpected error reading original: {e!r}", file=sys.stderr)
        return 6

    print(f"[+] Original: {original}")
    print(f"[+] Original size: {hex0(orig_size)} ({orig_size} bytes)")
    print(f"[+] Original PE raw end: {hex0(raw_end)} ({raw_end} bytes)")
    print(f"[+] Overlay size: {hex0(len(overlay))} ({len(overlay)} bytes)")

    if len(overlay) == 0:
        print("[!] Overlay is empty; nothing to append.")
        return 0

    # Append overlay to fixed dump
    fixed_bytes = read_file_bytes(fixed)
    combined = fixed_bytes + overlay
    with open(out, "wb") as f:
        f.write(combined)

    print(f"\n[+] Fixed: {fixed}")
    print(f"[+] Fixed size: {hex0(len(fixed_bytes))} ({len(fixed_bytes)} bytes)")
    print(f"[+] Output: {out}")
    print(f"[+] Output size: {hex0(len(combined))} ({len(combined)} bytes)")

    # Optional string verification
    if args.strings:
        if not os.path.isfile(args.strings):
            print(f"[!] Strings file not found: {args.strings}", file=sys.stderr)
            return 7

        known = load_string_list(args.strings)
        if not known:
            print("[!] Strings file contained no usable entries.")
            return 0

        # Decide what to search in for "original check"
        if args.verify_original:
            if args.verify_overlay_only:
                orig_blob = overlay
                label = "original overlay"
            else:
                orig_blob = read_file_bytes(original)
                label = "original file"
            res_orig = check_strings(orig_blob, known)
            summarize_string_hits(label, res_orig)

        # Always verify in output (this is the main point)
        res_out = check_strings(combined, known)
        summarize_string_hits("output (fixed + overlay)", res_out)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())