"""Compile the pinned secret keywords for the target architecture."""

import ctypes as c
import json
from pathlib import Path

policy = json.loads(Path('/default.json').read_text())
keys = [key for rule in policy['rules'] for key in rule.get('keywords', [])]
exact = {'sk', 'akia', 'a3t', 'asia', 'abia', 'acca'}
words = [('.ey' if k == 'ey' else k.upper() if k in exact else k).encode() for k in keys]
flags = [int(k not in exact | {'s.', 'hvs.', 'ey'}) for k in keys]  # HS_FLAG_CASELESS
for marker in 'İKſ':
    words.append(marker.encode())
    flags.append(0)

hs = c.CDLL('libhs.so')
n = len(words)
uints = c.c_uint * n
db, error, blob, size = c.c_void_p(), c.c_void_p(), c.c_void_p(), c.c_size_t()
# Generic tuning and no optional CPU features: the build host need not be the worker.
platform = (c.c_uint64 * 4)()
if hs.hs_compile_lit_multi((c.c_char_p * n)(*words), uints(*flags), uints(*range(n)),
                           (c.c_size_t * n)(*map(len, words)), n, 1, platform,
                           c.byref(db), c.byref(error)):
    raise SystemExit('Cannot compile secret keywords')
if hs.hs_serialize_database(db, c.byref(blob), c.byref(size)):
    raise SystemExit('Cannot serialize secret keywords')
Path('/keywords.hs').write_bytes(c.string_at(blob, size.value))
