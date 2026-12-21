#!/usr/bin/env python3
"""Regenerate binlist.bin.z and binlist-sample.tsv from ZAP commonlib's binlist-data.csv.

Usage: binlist.py PATH/TO/binlist-data.csv [--sample-all]

The CSV is bin-list-data (https://github.com/venelinkochev/bin-list-data), CC BY 4.0, as
shipped by ZAP commonlib. Only BIN, Brand, Category and Issuer are kept: the columns
BinRecord exposes to scan rules.

binlist.bin.z is zlib of, little-endian: u32 string-table bytes, u32 record count, the
distinct field strings sorted and joined by '\\n', each BIN as a LEB128 delta from the
previous one (starting at 0), then the brand, category and issuer string indexes as u16
columns.

binlist-sample.tsv holds lookups parsed straight from the CSV for the Rust test: the first
and last BIN, seeded random BINs, BINs with empty fields, and misses (BIN alone).
"""

import csv
import io
import random
import re
import struct
import sys
import zlib
from pathlib import Path

here = Path(__file__).parent
text = Path(sys.argv[1]).read_text(encoding="utf-8-sig")
records = {}
order = []
for row in csv.DictReader(io.StringIO(text, newline="")):
    assert len(row) == 10 and None not in row, row
    key = row["BIN"]
    assert re.fullmatch("[0-9]{6}", key), key
    fields = (row["Brand"], row["Category"], row["Issuer"])
    assert not any(c in s for s in fields for c in "\n\t"), fields
    if key not in records:
        order.append(key)
    records[key] = fields  # BinList fills a HashMap: the last duplicate wins.

keys = sorted(records, key=int)
strings = sorted({s for v in records.values() for s in v})
assert len(strings) < 1 << 16
index = {s: i for i, s in enumerate(strings)}
table = "\n".join(strings).encode()
deltas, prev = bytearray(), 0
for k in keys:
    n, prev = int(k) - prev, int(k)
    while n > 0x7F:
        deltas.append(n & 0x7F | 0x80)
        n >>= 7
    deltas.append(n)
columns = b"".join(
    struct.pack(f"<{len(keys)}H", *(index[records[k][i]] for k in keys)) for i in range(3)
)
blob = struct.pack("<II", len(table), len(keys)) + table + bytes(deltas) + columns
(here / "binlist.bin.z").write_bytes(zlib.compress(blob, 9))

if "--sample-all" in sys.argv:
    sample = keys
else:
    rng = random.Random(10062)
    sample = {order[0], order[-1], keys[0], keys[-1], *rng.sample(keys, 200)}
    for i in range(3):
        sample.update([k for k in keys if records[k][i] == ""][:3])
    sample = sorted(sample)
misses = [f"{n:06d}" for n in (0, 999998, 471617, 400000, 123456) if f"{n:06d}" not in records]
lines = ["\t".join((k, *records[k])) for k in sample] + misses
(here / "binlist-sample.tsv").write_text("\n".join(lines) + "\n")
print(f"{len(keys)} BINs, {len(strings)} strings, {len(blob)} bytes raw")
