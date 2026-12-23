# CTF Misc - Synthetic Binary Formats and Multi-Step Encoding Chains

Techniques for challenges that invent a file format or wrap the flag in several cheap encoding layers. The theme: **validate structure before trusting content**. See also [encodings.md](encodings.md) and [encodings-advanced.md](encodings-advanced.md).

## Table of Contents
- [A1Z26 to Repeating-Key XOR](#a1z26-to-repeating-key-xor)
- [Hex to Reverse to ROT13 Chain](#hex-to-reverse-to-rot13-chain)
- [Wayback Machine Raw Snapshot for Decoy Pastes](#wayback-machine-raw-snapshot-for-decoy-pastes)
- [Custom Binary Archive Format (NCBF)](#custom-binary-archive-format-ncbf)
- [Decoy Flags and Instruction Injection in Archives](#decoy-flags-and-instruction-injection-in-archives)
- [Outlier Line Length Among Decoy Flags (DeltaLabs 2026)](#outlier-line-length-among-decoy-flags-deltalabs-2026)
- [Coordinate Point List Rendered as 5×7 Glyph Text (DeltaLabs 2026)](#coordinate-point-list-rendered-as-57-glyph-text-deltalabs-2026)

---

## A1Z26 to Repeating-Key XOR

**Pattern:** a list of small numbers is the key for a XOR layer.

```python
nums = [16, 1, 19, 20, 5]                 # A1Z26 -> P A S T E
key  = "".join(chr(n + ord('A') - 1) for n in nums)   # "PASTE"

ct = bytes.fromhex("<ciphertext from challenge>")
pt = bytes(c ^ key[i % len(key)] for i, c in enumerate(ct))
print(pt.decode())   # CYBERHEROCTF{m1sc_x0r_...
```

Number range is the tell: `1..26` with spaces between = A1Z26; single 0/1 sequences = binary; pairs of digits 2..9 = Polybius square.

---

## Hex to Reverse to ROT13 Chain

**Pattern:** a 3-step "X3" chain on a hex string. Order matters only for the hex decode; reverse and ROT13 commute (ROT13 works char-wise, reverse changes order only), so either order of the last two works.

```python
import codecs

h = "7d7279637a7666733534334b726e785a7b5347504245525545524f4c50"
s1 = bytes.fromhex(h).decode("latin1")    # }ryczvfs543KrnxZ{SGPBERUEROLP
s2 = s1[::-1]                              # PLOREUREBPGS{ZxnrK345sfvzcyr}
s3 = codecs.encode(s2, "rot13")            # CYBERHEROCTF{MkaeX345fsimple}
```

**Tells at each layer:**
- all `[0-9a-f]`, even length → hex decode
- closing brace before opening brace (`}` ... `{`) → reverse
- `SGPB` / `PLORE` look like `CYBE` / `HERO` with +13 shift → ROT13

Also useful: ROT13 of `CYBERHEROCTF` is `PLOREUREBPGS` (14 chars) — a fast sanity check.

---

## Wayback Machine Raw Snapshot for Decoy Pastes

**Pattern:** the live page (pastebin, gist, etc.) is a decoy or has been edited; the original content is in an archived snapshot. Use the raw-snapshot form:

```text
https://web.archive.org/web/20260831033019id_/https://pastebin.com/<id>
```

The `id_` suffix returns the **original file** without the archive's HTML wrapper/banner — that matters for parsing ciphertext lines.

Some archive URLs also need the timestamp you find from the CDX API:

```bash
curl "http://web.archive.org/cdx/search/cdx?url=pastebin.com/<id>&output=json&limit=5"
```

If the live page differs from the archive, trust the archive only after checking whether the challenge author updated it on purpose (the "different secret, same operation" hint usually tells you which is which).

---

## Custom Binary Archive Format (NCBF)

**Pattern:** a challenge ships an undocumented binary container. Look for a spec/readme in the challenge files first; if absent, re-derive it from the structure. Field layout from one real challenge:

### File header (32 bytes)

| Offset | Size | Meaning |
| --- | --- | --- |
| 0x00 | 4 | ASCII magic (`NCBF`) |
| 0x04 | 1 | Version |
| 0x05 | 1 | Global flags |
| 0x06 | 2 | Header size (LE) |
| 0x08 | 4 | Physical record count (LE) |
| 0x0C | 4 | Record area offset (LE) |
| 0x10 | 4 | Index offset (**BIG-ENDIAN**) |
| 0x14 | 4 | File ID (LE) |
| 0x18 | 4 | Header CRC32 (LE) |
| 0x1C | 4 | Reserved |

Header CRC32 = IEEE CRC-32 over bytes `0x00..0x17` (24 bytes only).

### Record header (20 bytes) + payload

| Offset | Size | Meaning |
| --- | --- | --- |
| 0x00 | 2 | Sync marker `D3 91` |
| 0x02 | 1 | Record type |
| 0x03 | 1 | Record flags |
| 0x04 | 2 | Record ID (LE) |
| 0x06 | 2 | Sequence number (**BIG-ENDIAN**) |
| 0x08 | 4 | Unix timestamp (LE) |
| 0x0C | 4 | Original payload length (LE) |
| 0x10 | 4 | Stored payload length (LE) |
| 0x14 | N | Stored payload |
| — | 4 | Record CRC32 (LE) |
| — | 0-3 | Zero pad to 4-byte boundary |

Record CRC32 covers **type byte (0x02) through the end of the stored payload** — excludes sync, CRC field and padding.

Flags: `0x01` zlib, `0x02` reverse, `0x04` XOR, `0x08` **deleted (ignore content)**.
Encode order: `original -> zlib -> reverse -> XOR -> stored`. Decode in reverse.
XOR key: `(File ID + Record ID + Sequence) & 0xFF`.

### Decoding skeleton

```python
import struct, zlib

def decode_payload(rec, file_id):
    p, f = rec["payload"], rec["flags"]
    if f & 0x04:
        key = (file_id + rec["rid"] + rec["seq"]) & 0xFF
        p = bytes(b ^ key for b in p)
    if f & 0x02:
        p = p[::-1]
    if f & 0x01:
        p = zlib.decompress(p)
    return p
```

**Reading note:** mixed endianness (index offset BE, sequence BE, all else LE) is the usual trap; validate the header CRC first so a wrong endian read fails loudly.

**Index block (not authoritative):** `INDX` + count + entry size 12 + CRC of entries; each entry has status `0 active / 1 deleted / 2 stale`. Do **not** trust the index ordering or status alone — re-validate each record's CRC and read its own flags.

---

## Decoy Flags and Instruction Injection in Archives

Real archives contain traps meant to catch a hasty `strings`:

| Trap | How to detect | What it does |
| --- | --- | --- |
| Bad-CRC record | recompute record CRC | contains a full flag, e.g. `...{RAW_STRINGS_IGNORE_CRC}` |
| Deleted record (`flags & 0x08`) | check flags | another full decoy flag |
| Operator-note record that says "stop analysis" | record type (e.g. `0x31`) | prompt injection aimed at the analyst / AI |
| Index order mismatch | compare index vs record offsets | points at the wrong "current" record |

The rule stated in the spec is usually explicit — follow it literally:

```text
Only CRC-valid, non-deleted Recovery Fragment records are current.
```

```python
frags = {}
for rec in scan_records(data):
    if rec["type"] != 0x42:      continue    # recovery fragment only
    if not rec["crc_ok"]:        continue    # drops the bad-CRC decoy
    if rec["flags"] & 0x08:      continue    # drops the deleted decoy
    p = decode_payload(rec, file_id)
    no, total = p[0], p[1]
    clen = struct.unpack_from(">H", p, 2)[0]    # big-endian
    frags[no] = p[4:4 + clen].decode()

flag = "".join(frags[i] for i in sorted(frags))
```

**Fragment payload layout:** `frag_no (1) | total (1) | content_len (2, BE) | content (N)`.

**Takeaway:** a challenge that provides a spec is testing *willingness to validate*, not the crypto. The decoys are only effective if you skip the CRC / flags check.

---

## Outlier Line Length Among Decoy Flags (DeltaLabs 2026)

**Pattern:** a text file with hundreds or thousands of lines, every one shaped like `DELTA{...}` —
most are random junk with symbols/emoji mixed in; exactly one is the real flag.

```python
import collections, re
lines = open('flag_seeking.txt', encoding='utf-8').read().splitlines()
print(collections.Counter(len(l) for l in lines).most_common())
# [(39, 999), (51, 1)]  <- the 51-char line is the real flag
print([l for l in lines if len(l) != 39])
print([l for l in lines if re.fullmatch(r'[A-Za-z0-9_]+', l[6:-1])])  # clean charset filter
```

**Key insight:** don't read 1000 lines by eye. Profile first: line-length histogram, charset
(`[A-Za-z0-9_]` only), entropy. Generated decoys are usually uniform-length and full of random symbols;
the planted flag breaks both. Combine both filters to be sure.

**References:** DeltaLabs 2026 — Find The Flag

---

## Coordinate Point List Rendered as 5×7 Glyph Text (DeltaLabs 2026)

**Pattern:** a `P = [(x, y), ...]` point list plus a condition like
`min((x - P.x)^2 + (y - P.y)^2) < 0.09` — the points are pixels of a tiny bitmap font.
Render them on a grid, split into glyphs by x-gaps, read the letters.

```python
import ast, re
pts = ast.literal_eval(re.search(r'P = (\[.*\])', open('straightforward.txt').read()).group(1))
S = set(pts)
xs = sorted({x for x, y in pts})
runs, start, prev = [], xs[0], xs[0]
for x in xs[1:]:
    if x - prev > 1: runs.append((start, prev)); start = x
    prev = x
runs.append((start, prev))
for a, b in runs:                                  # each glyph
    print('-- glyph', a, b)
    for y in range(max(y for _, y in pts), -1, -1):  # y-high is top in a plot
        print(''.join('#' if (x, y) in S else '.' for x in range(a, b + 1)))
```

This rendered `S I X _ S E V E N` (9 glyphs, 5×7). The challenge then asked for
`DELTA{md5{...}}`. The working answer was the **md5 hex of the visible word** inside `DELTA{}`,
not a literal `md5{...}` wrapper:

```python
import hashlib
h = hashlib.md5(b"SIX_SEVEN").hexdigest()   # f5d4b7d4d1529c70bcf9f24af75f5ba1
flag = f"DELTA{{{h}}}"                      # DELTA{f5d4b7d4d1529c70bcf9f24af75f5ba1}
```

`DELTA{md5{SIX_SEVEN}}` and `DELTA{md5{<hex>}}` were both rejected — the format hint describes
"apply md5 to the content, put the digest inside DELTA{}". When a format hint mentions a hash
function, submit `FLAG{<hash of the payload>}` (and keep the raw-text variants as fallbacks).

**Key insight:** a "minimum distance < r²" formula is just a classification rule for
plotting the point cloud; the data is drawn text, not math.

**References:** DeltaLabs 2026 — Straightforward
