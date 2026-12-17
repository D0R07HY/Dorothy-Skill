# CTF Reverse - Flag Stored as Integer Arrays and Obscured String Constants

Quick wins for binaries that check a password with `strcmp` and keep the flag in an integer array rather than a plain string. See also [patterns.md](patterns.md), [patterns-ctf.md](patterns-ctf.md) and [Initial Analysis](SKILL.md#initial-analysis).

## Table of Contents
- [Flag Stored as an Array of 32-bit Ints](#flag-stored-as-an-array-of-32-bit-ints)
- [VA-to-File-Offset Mapping](#va-to-file-offset-mapping)
- [Password Constants and Lookalike Characters](#password-constants-and-lookalike-characters)
- [Order of Operations for a Quick Solve](#order-of-operations-for-a-quick-solve)

---

## Flag Stored as an Array of 32-bit Ints

**Pattern:** the flag is not a C string; it is an array of 4-byte integers where only the **low byte** carries the character (the rest is zero or padding):

```c
uint32_t parts[25] = { 0x48, 0x54, 0x42, ... };   // 'H','T','B', ...
```

Extract with Python (little-endian):

```python
import struct

data = open("pass", "rb").read()
flag = "".join(chr(struct.unpack_from("<I", data, 0x3060 + i * 4)[0]) for i in range(26))
print(flag.rstrip("\x00"))     # HTB{un0bfu5c4t3d_5tr1ng5}
```

Variants worth trying if the low byte is not printable: `struct.unpack_from(">I", ...)`, XOR each value with a constant, or take `(v >> 16) & 0xff` / `(v >> 8) & 0xff`.

---

## VA-to-File-Offset Mapping

The array address is usually shown as a **virtual address** (e.g. `0x4060` from `objdump`/Ghidra), not a file offset. Find the section mapping:

```bash
readelf -S ./binary | grep -A1 -E '\.rodata|\.data'
```

For a non-PIE ELF typical layout: `.rodata` at VA `0x4020` maps to file offset `0x2020` — i.e. **file_offset = VA - 0x2000**, and in the example above `VA 0x4060` → file offset `0x3060` (section offset difference `0x1000` was used for this binary).

Always verify by reading the bytes and checking they look like characters.

```python
data = open("pass", "rb").read()
print(data[0x3060:0x3060+0x60].hex())     # sanity check
```

---

## Password Constants and Lookalike Characters

`strings` shows the expected password near the start of the file (often compared via `strcmp`):

```text
file offset 0x2080: s3cr3t_p455_f0r_gh05t5_4nd_gh0ul5
```

**Careful with lookalike glyphs in `strings` output:** `0` vs `o`, `1` vs `l`, `5` vs `s`. Confirm each character from the hex dump, not from a proportional font:

```python
end = data.index(b"\x00", 0x2080)
print(data[0x2080:end].decode("ascii"))
```

The password is usually only needed if you want to *run* the binary and let it print the flag itself — you can skip it if the flag array is already in the file.

---

## Order of Operations for a Quick Solve

1. `file binary` — ELF/PE, 32/64, stripped or not
2. `strings -a binary | less` — look for the password string and any flag fragment; **note the offsets**
3. `objdump -d` or Ghidra — find `strcmp` and the reference to the flag array
4. Compute the VA→file offset, extract the int array in Python
5. Cross-check: run the binary and feed the password; both should produce the same flag

**Trap to remember:** `strings` output is a *view*; the ground truth is the raw bytes at the right offset. When the two disagree (0 vs o), trust the hex dump.
