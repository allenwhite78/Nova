#!/usr/bin/env python3
"""Pack a directory into a NOVA RAM cell.

Usage: mkcell.py <source-dir> <output.cell>

Format (little-endian), mirrored by kernel/src/cells.rs:
  b"NOVACELL" u32 format_version(=1) u32 entry_count
  entry_count x { u16 name_len, u32 data_len, name, data }
  u64 FNV-1a over every preceding byte
Entries are sorted by name so the same input always produces the same bytes.
"""
import os
import struct
import sys


def fnv1a(data: bytes) -> int:
    h = 0xCBF29CE484222325
    for b in data:
        h ^= b
        h = (h * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return h


def main(src: str, out: str) -> None:
    names = sorted(
        os.path.relpath(os.path.join(root, f), src).replace(os.sep, "/")
        for root, _, files in os.walk(src)
        for f in files
    )
    body = bytearray(b"NOVACELL")
    body += struct.pack("<II", 1, len(names))
    for name in names:
        with open(os.path.join(src, name), "rb") as f:
            data = f.read()
        encoded = name.encode()
        body += struct.pack("<HI", len(encoded), len(data)) + encoded + data
    body += struct.pack("<Q", fnv1a(bytes(body)))
    with open(out, "wb") as f:
        f.write(body)
    print(f"{out}: {len(names)} files, {len(body)} bytes, fnv1a {fnv1a(bytes(body[:-8])):016x}")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    main(sys.argv[1], sys.argv[2])
