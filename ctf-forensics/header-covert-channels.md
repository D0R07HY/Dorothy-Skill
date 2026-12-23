# CTF Forensics - Packet-Header Covert Channels and Decoy Flags

When a PCAP contains dozens of plausible flags littered across every protocol, the real channel is usually **not in any payload** — it is in packet headers. This page is the checklist for that situation. See also [network.md](network.md) and [network-advanced.md](network-advanced.md).

## Table of Contents
- [Decoy Flag Hygiene](#decoy-flag-hygiene)
- [IP ID High-Byte Covert Channel](#ip-id-high-byte-covert-channel)
- [Index-Byte Ordered Payload Reassembly](#index-byte-ordered-payload-reassembly)
- [Key Derived from ICMP Sequence Mapping](#key-derived-from-icmp-sequence-mapping)
- [Carrier Enumeration Checklist](#carrier-enumeration-checklist)

---

## Decoy Flag Hygiene

Modern forensics challenges plant decoys in many places. Before trusting any `FLAG{...}`-shaped string:

```bash
# List every flag-looking string and where it came from
strings -a traffic.pcap | grep -aoE '[A-Z]+CTF\{[^}]+\}' | sort -u
tshark -r traffic.pcap -T fields -e frame.number -e _ws.col.Protocol -e _ws.col.Info | head
```

Decoys seen in one challenge: DNS TXT, MQTT retained payload, Modbus device id, Modbus setpoint, HTTP header, HTML comment, SMTP attachment, telnet banner, FTP banner/content, SNMP string, syslog message, RDP cookie, SMB negotiate, DHCP vendor class, ICMP payload, and plain TCP streams.

**The decoy text often contains the hint to the real channel**, e.g.:

```text
CYBERHEROCTF{dns_channel_is_a_decoy_check_packet_headers}
                                     ^^^^^^^^^^^^^^^^^^^^^
```

Read the decoy wording: "check packet headers" means the answer is in a header field, not in any payload.

**Rule:** derive the flag from a validated channel (structural evidence, not a grep hit). If you cannot explain *why* a string is the flag, it is probably a decoy.

---

## IP ID High-Byte Covert Channel

**Pattern:** IP ID is normally a counter. In a covert channel, its high byte carries a byte of secret data:

```python
from scapy.all import rdpcap, IP

pkts = rdpcap("traffic.pcap")
data = bytes((p[IP].id >> 8) & 0xFF for p in pkts if p.haslayer(IP))
```

Detection:

- IP IDs look random or stay in a narrow non-sequential range while the low byte is constant.
- Only one protocol family (e.g. ICMP) shows the correlation; TCP/UDP IDs look normal.
- Sequence numbers form a small contiguous range (0..7) that maps 1:1 to ID high bytes.

---

## Index-Byte Ordered Payload Reassembly

**Pattern:** covert records can arrive out of order. Each payload starts with a small index byte, followed by data:

```python
from scapy.all import rdpcap, UDP

rec = {}
for p in rdpcap("traffic.pcap"):
    if p.haslayer(UDP) and p[UDP].dport == 7:        # e.g. echo port
        raw = bytes(p[UDP].payload)
        if raw:
            rec[raw[0]] = raw[1:]                    # index -> chunk

ct = b"".join(rec[i] for i in sorted(rec))            # reassemble in index order
```

Without sorting by the index byte, the ciphertext decrypts to garbage. Look for: same source/destination, fixed size records, a first byte that is always in `1..N`.

---

## Key Derived from ICMP Sequence Mapping

**Pattern:** the key is not given as a string; it is a **property of another packet field**. In one challenge, `ICMP.seq` mapped to the high byte of the IP ID:

```python
from scapy.all import rdpcap, ICMP, IP

mapping = {}
for p in rdpcap("traffic.pcap"):
    if p.haslayer(ICMP) and p.haslayer(IP):
        mapping.setdefault(p[ICMP].seq, (p[IP].id >> 8) & 0xFF)

key = bytes(mapping[i] for i in sorted(mapping))
print(key)          # b'0TS3cur3'  -> readable leetspeak key
```

Then XOR the reassembled ciphertext with the repeating key:

```python
pt = bytes(c ^ key[i % len(key)] for i, c in enumerate(ct))
print(pt.decode())  # CYBERHEROCTF{...}
```

If the bytes do not form ASCII, try XOR with `key` reversed, or `bytes(mapping.values())` in first-seen order.

---

## Carrier Enumeration Checklist

When a header-channel challenge is suspected, test every candidate carrier in order:

| Candidate | How |
| --- | --- |
| `IP.id` high byte | `(p[IP].id >> 8) & 0xFF` |
| `IP.id` low byte | `p[IP].id & 0xFF` |
| `IP.ttl` | unusual fixed values |
| `IP.len` | payload length encodes data |
| `TCP.seq` / `TCP.ack` | low bytes against a baseline |
| `TCP.window` | drift/variation |
| `TCP.sport` / `UDP.sport` | ephemeral ports as bytes |
| `ICMP.seq` / `ICMP.id` | mapping or sequence bytes |
| `payload[0]` | index byte vs data byte |
| timestamp deltas | inter-packet timing (see [network-advanced.md](network-advanced.md)) |

Brute-force helpers that paid off: try base transforms (XOR with 1-byte key scan, add/sub, bit reverse, nibble swap, ASCII offset ±95/±128) and score the result with printable-ratio or a regex `[A-Z]+CTF\{`.

**Do not stop at `strings`.** Decoys are *designed* to be found by `strings`; the real flag was the one you had to reconstruct.

## PNG IHDR compression-method byte covert channel (DeltaLabs 2026 — check-the-fine-print)

- PNG signature shows a ZIP trailer after `IEND` → 248 tiny 19×9 PNGs that merely draw their own index 1..248 (pure misdirection).
- Real channel: IHDR body byte at file offset **26** = compression method. Valid PNG must be `0`; here it is `0` or `1` → 1 covert bit per file.
- 248 files × 1 bit = 31 bytes = flag length; read bits in sorted filename order, MSB-first.
```python
raw=open('logo.png','rb').read(); zf=zipfile.ZipFile(io.BytesIO(raw[raw.find(b'IEND')+8:]))
bits=[zf.read(n)[26] for n in sorted(zf.namelist())]
out=bytearray(); 
for i in range(0,len(bits),8):
    b=0
    for bit in bits[i:i+8]: b=(b<<1)|bit
    out.append(b)
print(out.decode())
```
- Flag: `tjctf{wow_you_actually_read_it}`. Detection: compare IHDR bodies across a set of PNGs → >1 unique compression byte (or any non-zero).

## Custom TSCF Format — Raw RGBA Pixels, ASCII in Unused Byte (DeltaLabs 2026 — thomas-schools-of-china / TJCTF 2026)

`chall.tsc` magic `TSCF` (16–17 B header: ver=1, h=60, w=61) + low entropy → raw RGBA
(61×60×4 B, pixel bytes like `00 XX YY ZZ`). Bytes [1:4] of each pixel are ASCII in
3-char chunks. Skip triple-equal bytes (AAA/BBB padding), gather chunks matching
`[a-z0-9_{}!]+`, join, find `tjctf{...}`.

```python
body = data[16:]
chunks = []
for i in range(0, len(body)-3, 4):
    s = bytes(body[i+1:i+4]).decode(errors='ignore')
    if len(s) == 3 and s[0] == s[1] == s[2]: continue
    if re.fullmatch(r"[a-z0-9_{}!]+", s): chunks.append(s)
text = ''.join(chunks)
```
- Flag: `tjctf{c0ngr4ts_u_s0lv3d_my_f1st_CTF_chall!_btw_1_l1ke_b1rds}`.
- ID principle: magic + low entropy + 4-byte repetition ⇒ uncompressed pixel buffer.
