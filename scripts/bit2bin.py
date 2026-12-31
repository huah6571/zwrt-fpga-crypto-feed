#!/usr/bin/env python3
"""Convert a Xilinx .bit file (xc7frames2bit output) to a raw big-endian .bin
suitable for direct Slave Serial programming on ZTE G7615 V1 (XC7A100T-FGG676).
Verifies sync word (0xAA995566), IDCODE (0x03631093), and exact byte length.
"""
import argparse, hashlib, struct, sys
from pathlib import Path

EXPECTED_LEN = 3825788
EXPECTED_SYNC = 0xAA995566
EXPECTED_IDCODE = 0x03631093
MAGIC = bytes.fromhex("00090ff00ff00ff00ff0000001")

def parse_bit(data: bytes) -> bytes:
    if not data.startswith(MAGIC):
        raise ValueError("Not a valid Xilinx .bit header")
    pos = len(MAGIC)
    for tag in b"abcd":
        if pos + 3 > len(data) or data[pos] != tag:
            raise ValueError(f"Missing header tag {chr(tag)!r} at {pos}")
        ln = int.from_bytes(data[pos + 1:pos + 3], "big")
        pos += 3 + ln
    if pos + 5 > len(data) or data[pos:pos + 1] != b"e":
        raise ValueError("Missing payload tag 'e'")
    size = int.from_bytes(data[pos + 1:pos + 5], "big")
    raw = data[pos + 5:]
    if size != len(raw):
        raise ValueError(f"Declared size {size} != actual {len(raw)}")
    return raw

def verify_raw(raw: bytes) -> None:
    if not (3820000 <= len(raw) <= 3840000) or (len(raw) & 3):
        raise ValueError(f"Unexpected XC7A100T raw length {len(raw)}")
    hdr = raw[:512]
    sync_off = -1
    for off in range(0, len(hdr) - 8, 4):
        if struct.unpack_from(">I", hdr, off)[0] == EXPECTED_SYNC:
            sync_off = off
            break
    if sync_off < 0:
        raise ValueError("Missing big-endian 0xAA995566 sync word in first 512B")
    found_id = False
    for off in range(sync_off + 4, len(hdr) - 8, 4):
        cmd, idc = struct.unpack_from(">II", hdr, off)
        if cmd == 0x30018001 and idc == EXPECTED_IDCODE:
            found_id = True
            break
    if not found_id:
        raise ValueError("Missing XC7A100T IDCODE (0x30018001 0x03631093) after sync word")

def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("input_bit", type=Path)
    ap.add_argument("output_bin", type=Path)
    args = ap.parse_args()
    raw = parse_bit(args.input_bit.read_bytes())
    verify_raw(raw)
    args.output_bin.parent.mkdir(parents=True, exist_ok=True)
    args.output_bin.write_bytes(raw)
    print(f"OK: {args.output_bin} ({len(raw)} bytes, sha256={hashlib.sha256(raw).hexdigest()})")
    return 0

if __name__ == "__main__":
    sys.exit(main())
