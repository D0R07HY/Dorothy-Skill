# CTF Crypto - Split-Flag Chain Triage and Key Encoding Traps

Challenges that hand out a flag in **several segments**, each unlocked by a different weakness. Also covers the "secret material encoding" trap that wastes hours. Individual techniques are in [rsa-attacks-2.md](rsa-attacks-2.md), [modern-ciphers-2.md](modern-ciphers-2.md), [stream-ciphers.md](stream-ciphers.md), [modern-ciphers.md](modern-ciphers.md).

## Table of Contents
- [Split-Flag Chain Recognition](#split-flag-chain-recognition)
- [Stage 1: RSA-CRT Fault Attack](#stage-1-rsa-crt-fault-attack)
- [Stage 2: SHA-256 Length Extension MAC Forging](#stage-2-sha-256-length-extension-mac-forging)
- [Stage 3: AES-CTR Keystream Reuse](#stage-3-aes-ctr-keystream-reuse)
- [Key Material Encoding Traps: ASCII Hex vs Raw Bytes](#key-material-encoding-traps-ascii-hex-vs-raw-bytes)
- [Offline Flag Token Recomputation](#offline-flag-token-recomputation)

---

## Split-Flag Chain Recognition

**Tells that the flag is split across layers:**

- source shows `FLAG_SEGMENT_LENGTH = 8`, `FLAG_SEGMENT_COUNT = 3`, and a token length 24
- two or more endpoints each return a "receipt" that is not the full flag
- the response from one endpoint is required as input to the next
- constants at the top of the app: `CHALLENGE_ID`, `FLAG_BODY_PREFIX`, `FLAG_TOKEN_LENGTH`

**Plan:** map `stage -> endpoint -> what you get -> what unlocks next`, solve stages strictly in order, and always verify the final assembly against the flag-format function if the source has one.

---

## Stage 1: RSA-CRT Fault Attack

**Pattern:** signatures are produced with CRT; occasionally a fault is injected into one half (`sp = (sp + delta) % p`):

```python
def crt_sign_with_occasional_fault(message, sequence):
    sp = pow(rep, D % (P - 1), P)
    sq = pow(rep, D % (Q - 1), Q)
    if is_fault_sequence(sequence):
        sp = (sp + delta) % P        # faulty half
    correction = ((sp - sq) * pow(Q, -1, P)) % P
    return (sq + Q * correction) % N
```

One faulty signature recovers the factor (`gcd(s'^e - m, N)`), which recovers `d`.

```python
from math import gcd
for seq in range(1, 200):                       # bounded by quota, e.g. 64 / 900s
    sig = sign(msg, seq)
    g = gcd(pow(sig, e, N) - m, N)
    if 1 < g < N:
        q = N // g
        d = pow(e, -1, (g - 1) * (q - 1))
        priv = RSA.construct((N, e, d, g, q))   # decrypt sealed manifest
        break
```

**Triggering the fault:** the sequence predicate is not random — real schedules look like `FAULT_INTERVAL = 13`, `FAULT_OFFSET = 11` → `seq % 13 == 11`. If `gcd` returns 1 or N, keep going; don't assume the first signature is faulty.

---

## Stage 2: SHA-256 Length Extension MAC Forging

**Pattern:** prefix-MAC built as `sha256(SECRET + message)`:

```python
def ledger_token(path):
    return hashlib.sha256(LEDGER_SECRET + path).hexdigest()
```

With the digest, the original message length and the **secret length** known (often leaked in stage 1, e.g. `secret_length = 32`), forge an extension without the secret:

```python
import hashpumpy

new_hash, forged = hashpumpy.hashpump(
    known_digest,          # digest from stage 1
    original_path,         # original message (length 53 in the example)
    b"/sealed-archive",    # appended data
    32                     # secret length
)
# send forged as the new path with the new_hash token
```

**On Windows without MSVC:** `hashpumpy` ships sdist only and fails to build. Do the extension manually: use the known digest as the SHA-256 internal state and run the compression function on your appended data (a ~40-line pure-Python helper); the forged length is `(secret_len + len(msg) + pad_to_block + len(append))`.

Notes:
- the forged message includes the SHA-256 glue padding between the original path and your extension — send the **raw bytes** of `forged`, not just the printable part
- if the server normalises the path, length extension fails; try another extension point or switch to a hash-length suffix trick

---

## Stage 3: AES-CTR Keystream Reuse

**Pattern:** one fixed key and nonce, counter starts at 0 every time:

```python
def archive_keystream_encrypt(plaintext):
    cipher = Cipher(algorithms.AES(ARCHIVE_KEY), modes.CTR(ARCHIVE_NONCE))
    return cipher.encryptor().update(plaintext) + ...finalize()
```

`C = P xor keystream`, so a known plaintext of the same length recovers the keystream:

```python
known_note = b"A" * 192              # any bytes you choose (limit: MAX_NOTE_BYTES)
ct_known   = archive_encrypt(known_note)
keystream  = xor(ct_known, known_note)
plaintext  = xor(archive_record, keystream[:len(archive_record)])
```

**If CTR uses a counter that starts at 0 and the archive is shorter than your known block** — truncate the keystream to the needed length.

---

## Key Material Encoding Traps: ASCII Hex vs Raw Bytes

The highest-cost time sink in a crypto challenge: a 64-hex-char secret can be used **as a string key** or **decoded to 32 bytes**. The wrong choice silently gives a different HMAC.

```python
SECRET_HEX = "f81be03cded377cf8accc4172c6d9e4c1346efc43b371d67542cfe09e1469708"
msg        = f"faultline-ledger-v3.2.0:instance:{IID}".encode()

hmac.new(bytes.fromhex(SECRET_HEX), msg, hashlib.sha256).hexdigest()[:24]
#   -> 8ad65e683bab29583a5f8490     WRONG (decoded bytes)

hmac.new(SECRET_HEX.encode(), msg, hashlib.sha256).hexdigest()[:24]
#   -> df6a28dda3785d4001214196     RIGHT (string used as-is)
```

**Triage procedure when a derivation doesn't match:**

1. try `secret.encode()` (ASCII hex string) and `bytes.fromhex(secret)` — both
2. try `secret` as base64 (`base64.b64decode`) if it looks base64
3. check the message separator and field order: `f"{CHALLENGE_ID}:instance:{iid}"`
4. check the truncation length (24 here) and whether it is hex or raw bytes
5. check case (hex lower/upper), trailing newline in the env value

Read the code path that builds the HMAC key; the type of the variable decides. In the example, the value came from `os.environ[...]` and was used as a **str** → `.encode()`.

---

## Offline Flag Token Recomputation

If the source includes the final flag function, verify your assembled flag offline:

```python
def flag_token(instance_id=None, secret=None):
    message = f"{CHALLENGE_ID}:instance:{instance_id}".encode()
    return hmac.new(secret, message, hashlib.sha256).hexdigest()[:FLAG_TOKEN_LENGTH]
```

Given the instance id and master secret from a mounted disk (`/etc/<challenge>.env`, `/var/lib/<challenge>/instance_id`), recompute the token and compare with the 24 hex chars from the three stages. Agreement is proof that your chain worked and that the on-disk secrets are the runtime ones.

**Note the decoy risk:** if the offline recomputation does *not* match the flag you got from the live chain (as above, using the wrong key encoding did), you are either (a) wrong about the key encoding, or (b) holding a rotated/decoy secret. Try the encoding variants before doubting the chain.
