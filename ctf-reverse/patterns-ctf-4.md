# CTF Reverse - Competition Patterns (Part 4)

Competition-specific reversing patterns (ASEAN CTF 2026). For earlier parts, see [patterns-ctf.md](patterns-ctf.md), [patterns-ctf-2.md](patterns-ctf-2.md), and [patterns-ctf-3.md](patterns-ctf-3.md).

## Table of Contents
- [DFA Licence Key Acceptance + Manual AES-CTR (ASEAN CTF 2026)](#dfa-licence-key-acceptance--manual-aes-ctr-asean-ctf-2026)
- [XOR-Scheduled JIT Blob + MBA Linear System mod 2^32 (ASEAN CTF 2026)](#xor-scheduled-jit-blob--mba-linear-system-mod-232-asean-ctf-2026)
- [Custom VM: Round Inversion to Recover the Input (ASEAN CTF 2026)](#custom-vm-round-inversion-to-recover-the-input-asean-ctf-2026)
- [Android Native S-Box + Interdependent XOR Rounds + Anti-Debug/Anti-Root (ASEAN CTF 2026)](#android-native-s-box--interdependent-xor-rounds--anti-debuganti-root-asean-ctf-2026)
- [Unicorn Emulation of PIE .so Crypto Helpers (ASEAN CTF 2026)](#unicorn-emulation-of-pie-so-crypto-helpers-asean-ctf-2026)
- [Android Deep Link to AES-CBC Vault (ASEAN CTF 2026)](#android-deep-link-to-aes-cbc-vault-asean-ctf-2026)
- [Byte-Wise Shift + Magic Mutation ELFs (DeltaLabs 2026 — rotated, remoose) and Mach-O XOR const (polaroid)](#byte-wise-shift--magic-mutation-elfs-deltalabs-2026--rotated-remoose-and-mach-o-xor-const-polaroid)

---

## DFA Licence Key Acceptance + Manual AES-CTR (ASEAN CTF 2026)

**Pattern (Bastion Sentinel):** The licence check is a DFA table in `.rodata`: 8 states × 256 bytes of next-state values, `0xFF` = dead transition. The key format is known from triage notes (`AUTH-####-####-####`). DFS over the table with the format constraint finds the single accepted key (final state 7). That key seeds `sha256(key)[:16]`, and the ciphertext is AES-128-CTR where the keystream is built by hand from AES-ECB encrypting a big-endian 128-bit counter that starts at the IV.

```python
import hashlib
from Crypto.Cipher import AES

d = open("extracted/bastion_sentinel/bastion_agent", "rb").read()
T = [[d[0x3260 + s*256 + c] for c in range(256)] for s in range(8)]

pat = list("AUTH-") + ['d']*4 + ['-'] + ['d']*4 + ['-'] + ['d']*4
digits = [ord(str(i)) for i in range(10)]
found = []
def dfs(pos, st, s):
    if pos == 19:
        if st == 7: found.append(s)
        return
    for c in (digits if pat[pos] == 'd' else [ord(pat[pos])]):
        t = T[st][c]
        if t != 0xff: dfs(pos + 1, t, s + chr(c))
dfs(0, 0, "")
key = found[0]                       # AUTH-7731-9842-8819

k16 = hashlib.sha256(key.encode()).digest()[:16]
ct  = d[0x3220:0x3220 + 0x3e]
iv  = d[0x3a90:0x3a90 + 16]          # "SENTINEL_IV_2026"
ecb = AES.new(k16, AES.MODE_ECB)
ctr, out = int.from_bytes(iv, 'big'), bytearray()
for i in range((len(ct) + 15) // 16):
    ks = ecb.encrypt(ctr.to_bytes(16, 'big')); ctr = (ctr + 1) % (1 << 128)
    out.extend(a ^ b for a, b in zip(ct[i*16:(i+1)*16], ks))
print(out.decode())
```

**Key insight:** An explicit transition table is a DFA, not a hash — recover the accepted string by DFS/backtracking against the known format. When a binary only imports AES-ECB but the challenge says "CTR", check whether it uses `ECB_encrypt(counter)` as the keystream (and check the counter endianness and starting value = IV).

**References:** ASEAN CTF 2026 — Bastion Sentinel.

---

## XOR-Scheduled JIT Blob + MBA Linear System mod 2^32 (ASEAN CTF 2026)

**Pattern (Hyperion Aegis):** `.rodata` holds an encrypted x86-64 code blob. Decrypt it with a weak byte schedule (`key = s & 0xff; s = (37*s + 13 + i) & 0xffffffff`, `s0 = 0x5a`), verify with an FNV-1a over the plaintext, then disassemble with Capstone. The code is 8 straight-line blocks, each ending in `cmp r10d, imm32`. Every block computes an MBA-obfuscated **linear** combination of 8 input dwords. Evaluate each block on the 8 basis vectors with a tiny emulator to get the 8×8 matrix `A`, then solve `A·x ≡ b (mod 2^32)` (det is odd, so invertible over Z/2^32).

```python
import struct, hashlib, re
from fractions import Fraction
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from sympy import Matrix

d = open("extracted/hyperion_aegis/hyperion_sentinel", "rb").read()

# 1) decrypt JIT blob
s, jit = 0x5a, bytearray()
for i in range(0x690):
    jit.append(d[0x34a0 + i] ^ (s & 0xff))
    s = (37*s + 13 + i) & 0xffffffff
h, eax = 0x811c9dc5, 0
for b in jit:
    eax = h ^ b; h = (eax * 0x1000193) & 0xffffffff
assert eax == 0xd57ff0d0

# 2) split into 8 blocks at `cmp r10d, imm`
md = Cs(CS_ARCH_X86, CS_MODE_64)
blocks, cur = [], []
for ins in md.disasm(bytes(jit), 0):
    cur.append((ins.address, ins.mnemonic, ins.op_str))
    if ins.mnemonic == 'cmp' and ins.op_str.startswith('r10d'):
        blocks.append(cur); cur = []
consts = [int(b[-1][2].split(',')[1].strip(), 0) & 0xffffffff for b in blocks]

REGS = {'eax','ecx','edx','esi','r8d','r9d','r10d','rbp','rsp'}
def pv(tok, mem, R):
    tok = tok.strip()
    if tok.startswith('0x') or tok.lstrip('-').isdigit(): return int(tok, 0) & 0xffffffff
    m = re.match(r'dword ptr \[rdi(?:\s*\+\s*(0x[0-9a-f]+|\d+))?\]', tok)
    if m: return mem[(int(m.group(1), 0) if m.group(1) else 0)//4]
    return R[tok]

def emu(blk, mem):
    R = {r: 0 for r in REGS}
    for _, mn, ops in blk:
        if mn in ('push','pop','ret','jne'): continue
        p = [x.strip() for x in ops.split(',')]
        if mn == 'mov': R[p[0]] = pv(p[1], mem, R) & 0xffffffff
        elif mn in ('add','xor','and','or'):
            x, y = R[p[0]], pv(p[1], mem, R)
            R[p[0]] = {'add': x+y, 'xor': x^y, 'and': x & y, 'or': x | y}[mn] & 0xffffffff
        elif mn == 'imul':
            R[p[0]] = ((pv(p[1], mem, R)*pv(p[2], mem, R)) if len(p) == 3
                       else (R[p[0]]*pv(p[1], mem, R))) & 0xffffffff
        elif mn == 'shl': R[p[0]] = (R[p[0]] << pv(p[1], mem, R)) & 0xffffffff
        elif mn == 'cmp': return R
    return R

A = [[emu(blk, [1 if j == k else 0 for j in range(8)])['r10d'] for k in range(8)]
     for blk in blocks]
inv = Matrix(A).inv()
sol = []
for i in range(8):
    fr = Fraction(sum(inv[i, j] * consts[j] for j in range(8)))
    sol.append((fr.numerator % (1 << 32)) *
               pow(fr.denominator % (1 << 32), -1, 1 << 32) % (1 << 32))
key = b"".join(x.to_bytes(4, 'little') for x in sol)   # HYP3R10N_AEGIS_J1T_MBA_SOLVER_99
print(key)
```

The 32-byte key is then hashed with SHA-256 and used as a ChaCha20 key (standard quarter-rounds, 32-bit LE words, nonce 3×u32, counter starting at 1) to XOR the payload at `0x3440`.

**Key insight:** MBA (mixed boolean-arithmetic) obfuscation hides linear functions behind `and/or/xor/add`; don't simplify it symbolically—just execute one block on basis vectors and treat the result as a matrix row. Sympy's exact `Matrix.inv()` + `Fraction` gives a modular inverse mod 2^32 (odd determinant). Also check for a JIT blob emitted/decrypted at runtime: an XOR schedule and an FNV-1a checksum are common.

**References:** ASEAN CTF 2026 — Hyperion Aegis.

---

## Custom VM: Round Inversion to Recover the Input (ASEAN CTF 2026)

**Pattern (Spectre Core):** A toy VM (`firmware.spc`, 8-byte instructions `<BBBBI>`) reads 8 input bytes as two LE u32 registers `(r0, r1)` and applies 8 Feistel-like rounds:

```
r2 = ((r1 ^ K) * 0x9e3779b9) ^ rol32(r1, 13) ^ r0
(r0, r1) = (r1, r2)
```

The final pair must equal a hardcoded target. Invert the chain backwards from the target to recover the input, then run the firmware emulator with that input (it prints/decrypts the flag).

```python
import struct

M = 0xffffffff
def rol32(x, n):
    n &= 31
    return ((x << n) | (x >> (32 - n))) & M if n else x & M

Ks = [0x1337c0de, 0x5f3759df, 0xdeadbeef, 0xcafebabe,
      0x8badf00d, 0xfeedface, 0x0d15ea5e, 0xbaadf00d]
r0, r1 = 0xbd387d27, 0xd6b6d3c9           # required final state
for K in reversed(Ks):
    old_r1 = r0
    old_r0 = (r1 ^ ((old_r1 ^ K) * 0x9e3779b9 & M) ^ rol32(old_r1, 13)) & M
    r0, r1 = old_r0, old_r1

tok = struct.pack('<II', r0, r1)          # b"SP3CTR3!"
print(tok)
```

Then load `firmware.spc` (`<4sBBHI>` header: magic, ver, flags, count, entry; each instruction `<BBBBI>`) and emulate it with `tok` as input until opcode `0x07` (HALT); collect bytes from `PUTC` (`0xf2`).

**Key insight:** Recover the *required input* by inverting the rounds algebraically, not by brute force (64-bit state). For odd multipliers mod 2^32 the inverse is a modular inverse, and rotates/XORs are self-inverse. Verify the recovered input by running the forward recurrence before emulating the output stage.

**References:** ASEAN CTF 2026 — Spectre Core.

---

## Android Native S-Box + Interdependent XOR Rounds + Anti-Debug/Anti-Root (ASEAN CTF 2026)

**Pattern (Rogue MDM Core):** APK loads `libmdmcore.so` and calls `verifyEnrollment(String)`. The native function has anti-debug (`/proc/self/status` `TracerPid > 0`), anti-root (`access()` on 8 `su` paths), and requires length 16. Then:

```
A[i] = S[input[i]]                                  # 256-byte S-box in .rodata
for r in 0..7:
    B[j] = A[j] ^ A[j+1] ^ K[r][j]  (j = 0..14)
    B[15] = A[15] ^ B[0] ^ K[r][15]                 # note: uses B[0], not A[0]
compare B to 16-byte target
```

The `B[15]` dependency on `B[0]` makes the round invertible by back-substitution: first `A[15] = B[15] ^ B[0] ^ K[15]`, then `j = 14..0: A[j] = B[j] ^ A[j+1] ^ K[j]`. Invert the 8 rounds, invert the S-box (check for collisions — non-bijective S-boxes need backtracking), and verify the 16-byte input (`MDM-ALPHA-SEC-26`). On success the output flag is:

```
out[i] = outkey[i] ^ ((0x5a + 7*i) & 0xff) ^ S[(0x37 + 0xd*i + int8(inp[i & 0xf])) & 0xff]
```

for `i in range(58)`.

```python
from elftools.elf.elffile import ELFFile
elf = ELFFile(open("apk/lib/x86_64/libmdmcore.so", "rb"))
ro = elf.get_section_by_name(".rodata").data()
S       = ro[0x100:0x200]          # .rodata 0x2100
keys    = ro[0x200:0x280]          # 8 rounds x 16 bytes, 0x2200
target  = ro[0x280:0x290]          # 0x2280
outkey  = ro[0x290:0x290 + 0x3a]   # 0x2290

A = bytearray(target)
for r in range(7, -1, -1):
    K = keys[16*r:16*r + 16]
    B, A = A, bytearray(16)
    A[15] = B[15] ^ B[0] ^ K[15]
    for j in range(14, -1, -1):
        A[j] = B[j] ^ A[j+1] ^ K[j]
inv = {}
for i, b in enumerate(S): inv.setdefault(b, []).append(i)
inp = bytes(inv[A[i]][0] for i in range(16))          # 16 bytes
out = bytearray()
for i in range(0x3a):
    v = inp[i & 0xf] - 256 if inp[i & 0xf] > 127 else inp[i & 0xf]
    out.append(outkey[i] ^ ((0x5a + 7*i) & 0xff) ^ S[(0x37 + 0xd*i + v) & 0xff])
print(out.decode('latin1'))
```

**Key insight:** When a native verifier has anti-debug/anti-root, skip the checks by re-implementing the pure math in Python from disassembly (or patch/emulate). Look for a 256-byte high-entropy `.rodata` block as an S-box; if it isn't a permutation, inversion may have multiple candidates, so verify with a forward recomputation. Back-substitution solves rounds whose last element depends on the first output element.

**References:** ASEAN CTF 2026 — Rogue MDM Core.

---

## Unicorn Emulation of PIE .so Crypto Helpers (ASEAN CTF 2026)

**Pattern (Stealth DRM Guard):** APK loads `libx86_64/libdrmguard.so`; `loadSecureCore()` calls a native `derive_drm_key()` (writes a 32-byte key to a buffer) and `chacha20_crypt(key, "AJCCBC_DRM26", counter=0, buf, len)` in place over `assets/stage2.bin` -> DEX. Instead of re-implementing the native routines, emulate them with Unicorn: for a PIE `.so`, ELF vaddr == file offset, so map the file at address 0; add a stack and argument buffers; set registers per SysV ABI; hook `UC_HOOK_CODE` at the function's final address to stop; read the output buffer.

```python
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64, UC_HOOK_CODE
from unicorn.x86_const import *
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad
import hashlib

BASE = "extracted/stealth_drm_guard/apk"
SO, STAGE2 = f"{BASE}/lib/x86_64/libdrmguard.so", f"{BASE}/assets/stage2.bin"

def emu_chacha_decrypt(ct):
    d = open(SO, "rb").read()
    mu = Uc(UC_ARCH_X86, UC_MODE_64)
    mu.mem_map(0, 0x10000); mu.mem_write(0, d)             # PIE vaddr == file offset
    STACK = 0x20000000; mu.mem_map(STACK, 0x10000)
    KEYA, NONCEA, BUFA = 0x300000, 0x301000, 0x400000
    mu.mem_map(0x300000, 0x4000); mu.mem_map(0x400000, 0x4000)

    # derive_drm_key(KEYA)
    mu.reg_write(UC_X86_REG_RSP, STACK + 0xf000)
    mu.reg_write(UC_X86_REG_RDI, KEYA)
    mu.hook_add(UC_HOOK_CODE, lambda uc, a, s, u: uc.emu_stop() if a == 0x132f else None,
                begin=0x132f, end=0x1330)
    mu.emu_start(0x12d0, 0x1330)
    key = bytes(mu.mem_read(KEYA, 32))

    # chacha20_crypt(key, "AJCCBC_DRM26", 0, buf, len(ct))  in place
    mu.mem_write(NONCEA, b"AJCCBC_DRM26")
    mu.mem_write(BUFA, ct)
    mu.reg_write(UC_X86_REG_RSP, STACK + 0xf000)
    mu.reg_write(UC_X86_REG_RDI, KEYA)
    mu.reg_write(UC_X86_REG_RSI, NONCEA)
    mu.reg_write(UC_X86_REG_RDX, 0)
    mu.reg_write(UC_X86_REG_RCX, BUFA)
    mu.reg_write(UC_X86_REG_R8, len(ct))
    mu.hook_add(UC_HOOK_CODE, lambda uc, a, s, u: uc.emu_stop() if a == 0x1b1d else None,
                begin=0x1b1d, end=0x1b1e)
    mu.emu_start(0x1330, 0x1b1e)
    return bytes(mu.mem_read(BUFA, len(ct)))

dex = emu_chacha_decrypt(open(STAGE2, "rb").read())
assert dex[:4] == b"dex\n"
open("stage2.dex", "wb").write(dex)
```

The decrypted DEX reveals `LicenseManager.checkToken` (four small arithmetic constraints on token fields `SEC-AAAA-BBBB-CCCC-DDDD`) and `activate()` (`key = sha256(token)[:16]`, AES-128-ECB decrypt). After solving the token (`SEC-59AE-7315-862F-5272`):

```python
token = "SEC-59AE-7315-862F-5272"
ct = bytes.fromhex("eeefa0cebb9aeda0d3bfea552b29be1c970acbfecdf7fc81fc3ca65a373c66f9"
                   "c4fe39887c4f52a1f377565f0a046e2bb4e1b5c1b4a6ac60492a12997da08899")
print(unpad(AES.new(hashlib.sha256(token.encode()).digest()[:16], AES.MODE_ECB).decrypt(ct), 16))
```

**Key insight:** Unicorn is often faster than understanding obfuscated native code. Key details: map the PIE image at `0` so file offsets equal PC addresses; stop at the *end* address via a code hook; map scratch memory at low fixed addresses and set SysV args (`rdi, rsi, rdx, rcx, r8`); for in-place buffer crypto just read the buffer back. Also look for asset files that the native loader decrypts into DEX at runtime.

**References:** ASEAN CTF 2026 — Stealth DRM Guard.

---

## Android Deep Link to AES-CBC Vault (ASEAN CTF 2026)

**Pattern (Shadow Courier):** An exported activity handles a custom deep link (`cyberauth://stage2/unlock?auth_token=...&action=decrypt`) and decrypts `assets/vault.enc` with a key derived from the token and a hardcoded salt: `key = sha256(token + ":" + salt)[:16]`; the file is `iv(16) || ct`; AES/CBC/PKCS5Padding. The plaintext JSON contains the flag.

```python
import hashlib
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad

data = open("extracted/shadow_courier/apk/assets/vault.enc", "rb").read()
iv, ct = data[:16], data[16:]
key = hashlib.sha256(b"CYBER-MASTER-2026:AJCCBC_SEC_VAULT_2026").digest()[:16]
print(unpad(AES.new(key, AES.MODE_CBC, iv).decrypt(ct), 16).decode())
```

**Key insight:** For Android challenges, grep the decompiled DEX for `intent-filter`, `<data android:scheme=...`, `getQueryParameter`, and `Cipher.getInstance`. Deep-link tokens are often hardcoded in the manifest/JS or accepted with a fixed value; the salt is usually a constant next to the crypto call. The vault file's first 16 bytes are the IV, not part of the ciphertext.

**References:** ASEAN CTF 2026 — Shadow Courier.

## Byte-Wise Shift + Magic Mutation ELFs (DeltaLabs 2026 — rotated, remoose) and Mach-O XOR const (polaroid)

- **rotated (TJCTF 2026, q369)**: first 4 B `9c 62 69 63` vs ELF `7f 45 4c 46` differ by constant
  `0x1d` → `bytes([(b - 0x1d) % 256 for b in data])` → valid ELF. Run it → drops `script.sh` whose
  payload is `printf 'H4sI...'` = base64(gzip(base64(flag))) → decode b64, gzip.decompress, b64 again.
- **remoose (TJCTF 2026, q368)**: ELF magic `7f 45 4c 4b` (`\x7fELK`) + every `0x00` replaced by
  `0x20`. Patch: `b[3] = 0x46`, all `0x20 → 0x00`. Flag split across `flag()`→`flag4()` chained
  calls, each printing with putchar/printf one char at a time.
- **polaroid (TJCTF 2026, q384)**: Mach-O 64-bit arm64 (`cf fa ed fe`), password check len 17
  (`exposeTheNegative`). Repeating-key XOR over `__const` (`data[0x720:0x720+0x18b4]`,
  key `exposeTheNegative`, `i % 17`) → PNG, rotate it to read flag.

Detection: `xxd | head` magic bytes near-but-not-ELF (`7f454c4b`, `9c626963`), `file` says data;
constant delta across all 4 magic bytes → global byte shift; 0x20-filled zero pages → zero→space patch.

- **Sable Keys (DeltaLabs 2026, q389)**: PE64 `sable_keys.exe`; `argc==2`, `strlen==43`;
  loop i=0..42 compares `table[i]` (.rdata RVA 0x5080, raw 0x2a80) with
  `(19*prev + input[i]*(31+7*i) + i*i) % 251`, prev=17 at i=0 else input[i-1].
  `mul 0x828cbfbf; shr 39` = unsigned /251 magic → modulus 251. Solve sequentially:
  `input[i] = (table[i] - 19*prev - i*i) * inv(31+7*i) mod 251`. Decoy branch `argc==31337`
  prints a fake flag. Flag `0xV01D{sable_keys_turn_only_after_midnight}`.

- **Ancient Artifact (DeltaLabs 2026, q256)**: `encoder` = Base64 → ROT13 → each char as `%03d`
  decimal → digits 0–9 replaced by Greek letters `αβγδεζηθικ` (2-byte UTF-8); output wrapped
  `起 … 止`. Invert: filter Greek → digits → 3-digit ASCII → rot13 → b64decode.
- **average flag checker (DeltaLabs 2026, q262)**: 40-byte chain
  `a=p^(i+0x3a); b=a+7i; c=rol8(b,3); d=c*29; e=d^0xa5; f=e[perm[i]]` compare target.
  Invert with perm⁻¹, `pow(29,-1,256)`, ror8, minus 7i, xor.
- **Checking Flags (DeltaLabs 2026, q377)**: XTEA signature `delta=0x9e3779b9`, 32 rounds,
  key = {0x1337c0de,0xdeadbeef,0xcafebabe,0x12345678}; strlen 32 = 4 blocks of 8 B.
  Decrypt blocks (sum starts delta*32, subtract delta before each pair) → flag.
- **Lisan Switchboard (DeltaLabs 2026, q382; 0xV01D)**: decoy flag strings + decoy notes;
  real check: `base=31+17*i; idx=((S[i&31]^tok[i])+base)&0xff; T[idx]==tgt[i]` (len 48).
  T is a 256 permutation → `idx=invT[tgt[i]]`, `tok[i]=(idx-base)^S[i&31]`.
- **Very Tuff Engineering (DeltaLabs 2026, q385)**: custom VM, instr = 4 B `[op,a,b,c]`,
  `imm16 = b | c<<8`, 16 opcodes (MOVI/MOV/LOAD/STORE/ADD/SUB/MUL/XOR/CMP/JMP/JNZ/JZ/HALT/
  Wrong/Correct); 3857 instr straight-line: S-box (256) + 4 rounds of XOR→S-box→forward add
  chain→backward xor chain; invert rounds from 32-byte target; verify with Python emulator.
- **GHOST (DeltaLabs 2026, q391)**: ptrace(TRACEME) anti-debug + clock_gettime delta check;
  27 encrypted blocks (magic 0x47485354 "TSHG", block idx) each decrypt via seed
  (`seed=(seed-0x61c88647)^...`, murmur hash). Block i runs a stack VM that reads one flag
  byte (opcode 15), transforms, emits next seed (opcode 16). Brute each byte c∈0..255 and
  require next block magic/index/n_instr → unique; block 26 checks stack top 0x1337c0de.
