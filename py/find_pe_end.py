# /// script
# dependencies = ["pefile>=2023.2.7", "rich"]
# ///

import pefile
import argparse
from rich import print


def main(path):
    pe = pefile.PE(path)
    pe_end = max(s.PointerToRawData + s.SizeOfRawData for s in pe.sections)
    print(hex(pe_end))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("path")
    args = parser.parse_args()
    main(args.path)
