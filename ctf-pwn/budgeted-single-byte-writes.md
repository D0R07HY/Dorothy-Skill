# CTF Pwn - Budgeted Single-Byte Write Loops and Tcache Chains

**Pattern:** the binary does *nothing* except `malloc(size)`, one byte write, and `free` — repeated a bounded number of times. No overflow, no format string, no input besides three numbers. This page turns that weak primitive into arbitrary write. See also [heap-techniques.md](heap-techniques.md), [heap-techniques-2.md](heap-techniques-2.md), [heap-fsop.md](heap-fsop.md).

## Table of Contents
- [Primitive Analysis: malloc + 1-Byte Write + free Loop](#primitive-analysis-malloc--1-byte-write--free-loop)
- [Budget Accounting: size Costs Bytes, Iterations Cost Nothing](#budget-accounting-size-costs-bytes-iterations-cost-nothing)
- [Chunk Reuse Without Poisoning (Byte-by-Byte String Build)](#chunk-reuse-without-poisoning-byte-by-byte-string-build)
- [Tcache Poisoning with Safe-Linking](#tcache-poisoning-with-safe-linking)
- [Leak from the Harness (/proc/pid/maps)](#leak-from-the-harness-procpidmaps)
- [GOT Overwrite: free to system](#got-overwrite-free-to-system)
- [Success Oracle with Randomized Inputs](#success-oracle-with-randomized-inputs)
- [glibc 2.35 Notes](#glibc-235-notes)

---

## Primitive Analysis: malloc + 1-Byte Write + free Loop

```c
size_t vuln() {
    size_t size; int i; char c;
    if (scanf("%zu %d %hhd", &size, &i, &c) < 3 || size > 0x3e8 || !(0 <= i < size))
        _exit(EXIT_FAILURE);
    char* ptr = malloc(size);
    ptr[i] = c;          // one byte, in-bounds
    free(ptr);
    return size;
}

int main(int argc, char* argv[]) {
    setup();             // free(malloc(0x800)) left in the heap as a gift
    ssize_t rem = atoi(argv[1]);        // MAX_MEM = 0x1000
    while (rem > 0) rem -= vuln();
}
```

**What you control per iteration:** `size` (<= 1000), `i` (0 <= i < size), `c` (signed char).
**Constraint:** `i < size` — the write offset is limited to the requested chunk size.

**What you get for free:** every iteration ends with `free(ptr)`, and the next `malloc` of the same size returns the *same* chunk (tcache LIFO). So a single chunk can be rewritten at any byte offset across many iterations.

---

## Budget Accounting: size Costs Bytes, Iterations Cost Nothing

`rem` decreases by `size` each round. So:

- total bytes of `malloc` across the whole exploit <= `0x1000` (4096)
- the **number of iterations** is not capped by the harness (unlike the server's `ITERATIONS` loop, which repeats your whole payload 32 times with a fresh password)

**Consequence:** use small `size` values to buy many write rounds. Writing a 12-char command string costs ~12 iterations of `size=1..16`, i.e. almost nothing; the expensive parts are the poisoning writes and the GOT bytes.

---

## Chunk Reuse Without Poisoning (Byte-by-Byte String Build)

Because of tcache LIFO, you can build a string in one chunk:

```python
# pseudo-payload: lines of "size i c"
def build_chunk(sz, target: bytes):
    lines = []
    for idx, ch in enumerate(target):
        lines.append(f"{sz} {idx} {ch}")     # malloc(sz); ptr[idx]=ch; free(ptr)
    return "\n".join(lines)
```

`malloc(sz) -> ptr[idx] = ch -> free(ptr)` repeated gives the same chunk back every time, so the final chunk contains `target` byte-for-byte. This is your **command string** for the next step (e.g. `cat password`).

(If the allocator ever returns a different chunk, add one `size=sz` line to refill the tcache entry before writing — the free/malloc still ends on the same address.)

---

## Tcache Poisoning with Safe-Linking

To make `malloc` return an **arbitrary address**, overwrite the tcache `next` pointer of a freed chunk:

1. Have a chunk at address `A` in the tcache list for size class `S`.
2. Write `next = target ^ (A >> 12)` (glibc >= 2.32 safe-linking: `PROTECT_PTR(pos, ptr) = (pos >> 12) ^ ptr`).
3. Two `malloc(S)` calls: the first returns `A`, the second returns `target`.

You need `A` (heap base) and `target` (GOT / libc). The harness's leak gives both.

**Sketch (conceptual, adjust offsets to the actual binary):**

```python
# 1. leak -> heap_base, bin_base
# 2. build a tcache entry and poison its next pointer
#    poison_next = target ^ (chunk_addr >> 12)
# 3. two mallocs of size S -> second allocation == target
# 4. now ptr[i]=c writes land on target
```

Watch out: `i < size` still applies, so choose `target` and `size` so the byte you need is within `0..size-1`; otherwise use the standard trick of aiming `target` slightly before the field (`target - k`).

---

## Leak from the Harness (/proc/pid/maps)

The server harness itself offers the leak:

```python
def get_proc_maps():
    p = spawn()
    with open(f"/proc/{p.pid}/maps", "r") as f:
        print(f.read())
    p.kill()
```

That prints the full memory map — **PIE base (binary), heap base, libc base** — with no exploitation needed. In pwn challenges, always read the harness first: it often leaks more than the binary itself.

If no map leak exists: the freed 0x800 chunk from `setup()` is an unsorted-bin chunk with libc pointers; or look for a `printf` of a pointer in the binary.

---

## GOT Overwrite: free to system

The loop calls `free(ptr)` every round, and `ptr` is a chunk whose bytes you control. So:

1. overwrite the GOT entry of `free` byte-by-byte with the address of `system`
2. put `cmd` string in the chunk
3. the next `free(ptr)` becomes `system(ptr)`

```text
free@GOT: write low 2-3 bytes (PIE/libc base known) -> system
chunk  : "cat password"
next iteration: free(chunk) -> system("cat password")
```

Constraints to check:
- **partial RELRO** is required for GOT writes; if FULL RELRO, aim at `stdout` FILE / `_IO_2_1_*` or an `exit_funcs` entry instead
- writing only the low bytes of the pointer is usually enough when libc is page-aligned and the two functions share the upper bytes

---

## Success Oracle with Randomized Inputs

The server validates your payload by running it **32 times** against a fresh 32-char random password each time:

```python
for i in range(ITERATIONS):
    password = random 32 chars; write("password", password); chmod 0644
    out, err = run(payload, user="ctf")
    if out.strip() != password:
        return i, out, err        # fail position
```

Consequences for exploit design:

- must be **deterministic** (no ASLR luck, no brute-force inside the payload)
- `out.strip() == password` means your shell command must print **exactly** the file contents (`cat password`)
- the password file is world-readable (0644), so a read primitive is enough
- if the harness tells you the failing iteration, compare `out` early to debug

---

## glibc 2.35 Notes

- **`__free_hook`/`__malloc_hook` are gone** (removed in 2.34) — do not build on hooks; use GOT, FILE structures, or `exit_funcs`
- **safe-linking is on** — `next` pointers are mangled with `(addr >> 12)`
- **tcache counts** are 7 per size class by default (`tcache_count`)
- the bundled `libc.so.6` and `ld-2.35.so` are given in the challenge; verify the version with `strings libc.so.6 | grep "GNU C Library"`
