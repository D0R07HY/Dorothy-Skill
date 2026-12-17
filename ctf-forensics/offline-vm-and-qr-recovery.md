# CTF Forensics - Offline VM, Memory and ASCII-Art QR Recovery

Offline workflows for challenges that hand you a full VM archive, a memory dump, a disk image, or a QR code rendered as ASCII text. See also [disk-and-memory.md](disk-and-memory.md), [disk-advanced.md](disk-advanced.md), [disk-recovery.md](disk-recovery.md) and [stego-image.md](stego-image.md).

## Table of Contents
- [Offline VM Disk Chain (7z -> vmx -> qemu-nbd -> LVM)](#offline-vm-disk-chain-7z---vmx---qemu-nbd---lvm)
- [LVM Duplicate VG Collision](#lvm-duplicate-vg-collision)
- [AVML Memory Dump Triage](#avml-memory-dump-triage)
- [ext4 Journal (jbd2) and Deleted File Traces](#ext4-journal-jbd2-and-deleted-file-traces)
- [SUID Binary Inventory from a Mounted Image](#suid-binary-inventory-from-a-mounted-image)
- [ASCII-Art QR Code Reconstruction (zxing-cpp)](#ascii-art-qr-code-reconstruction-zxing-cpp)

---

## Offline VM Disk Chain (7z -> vmx -> qemu-nbd -> LVM)

**Pattern:** The challenge gives a password-protected archive containing a VMware VM (`.vmx` + `.vmdk`). You never need to boot it — read the disk read-only from your own machine. This also shows the challenge author's source code, unit files, env files and leftovers.

```bash
# 1) Extract the VM archive
7z x -p<password> vm.7z -o./vm

# 2) Find the top disk of the backing chain from the .vmx
grep -E 'scsi0:0\.fileName|guestOS' ./vm/*.vmx
#   scsi0:0.fileName = "Overpost-000002.vmdk"   <- latest delta

# 3) Inspect the chain
qemu-img info ./vm/Overpost-000002.vmdk

# 4) Attach read-only through nbd
sudo modprobe nbd max_part=16
sudo qemu-nbd -r -c /dev/nbd0 ./vm/Overpost-000002.vmdk

# 5) LVM inside the image
sudo blkid /dev/nbd0*
sudo pvscan
sudo vgchange -ay ubuntu-vg
sudo mount -o ro /dev/ubuntu-vg/ubuntu-lv /mnt/vmroot

# 6) Detach when done
sudo umount /mnt/vmroot
sudo vgchange -an ubuntu-vg
sudo qemu-nbd -d /dev/nbd0
```

**High-value files to read first (from the mounted root):**

| Path | Why |
| --- | --- |
| `/opt/<challenge>/**` | source code of the challenge app (the bug lives here) |
| `/etc/systemd/system/*.service` | `User=`, env vars, missing hardening (`NoNewPrivileges`, caps) |
| `/etc/<challenge>.env` | secrets, ports, data dirs, limits |
| `/var/lib/<challenge>/` | runtime data, instance id, uploaded leftovers |
| `find /mnt/vmroot -perm -4000 -type f` | SUID binaries for local privesc |
| `/root/flag*`, `/home/*/` | flag location and user leftovers |
| `~/.bash_history`, `/var/log/**` | author's commands and hints |

> **Note:** reading `/root/flag.txt` straight from the mounted image is possible when you mount as root, but the intended path is usually the app bug + privesc. Document both and check the leftover upload directory for the author's own exploit.

---

## LVM Duplicate VG Collision

If another VM with the **same VG name** is already active (e.g. two VMs both have `ubuntu-vg`), `vgchange -ay` fails with `Duplicate VG name`. Fix:

```bash
# Deactivate the other VG, or detach the other nbd device
sudo vgchange -an <conflicting-vg>
sudo qemu-nbd -d /dev/nbd1

# Or map the LV manually without activating the VG
sudo dmsetup ls
sudo dmsetup remove <name>
```

Check with `lsblk`, `pvs`, `vgs` to see what is currently active before mounting.

---

## AVML Memory Dump Triage

AVML (Microsoft's Linux memory acquisition tool) produces a raw `lime`-style dump, often many GB. Start with quick triage before heavy plugins:

```bash
# Volatility 3
vol -f memory.raw banners.Banners          # kernel version / distro
vol -f memory.raw linux.PsList             # processes
vol -f memory.raw linux.Bash               # shell history from memory
vol -f memory.raw linux.Malfind            # suspicious executable mappings

# Raw strings when plugins are slow on huge files
strings -a memory.raw | grep -aiE "sudo |cp /etc|curl |wget |flag|chmod|systemctl" | sort -u | head -50
```

**Cross-artifact correlation** is the key idea:

- memory tells you **what was done** (processes, commands, network connections)
- disk tells you **what is there** (files, deleted files, journals, config)

Example: memory bash history contains `sudo cp /etc/shadow /var/tmp/.cache/backup.dat`; the disk shows `/var/tmp/.cache/` is now empty and the ext4 journal shows the deletion. The challenge payload is usually hidden in the other artifact.

---

## ext4 Journal (jbd2) and Deleted File Traces

When a file was deleted after the disk image was taken:

```bash
# Journal metadata / replayed history
sudo debugfs -R "logdump" disk.img
sudo ext4magic disk.img -H          # recover deleted files from journal
sudo extundelete disk.img --restore-all

# Sleuthkit listing of an inode
istat disk.img <inode>
fls -r disk.img
```

**Suspicious orphan inode**: an inode with a large size (e.g. 520192 bytes) whose blocks are all zero except an 8-byte tail every 4 KB is wiped data (or a decoy) — compare with the jbd2 journal entries before spending time carving it.

**Correlation tip:** the memory dump's `cp <src> <dst>` command plus a zero-size `dst` directory is a strong signal to go digging in the journal instead of the filesystem tree.

---

## SUID Binary Inventory from a Mounted Image

```bash
find /mnt/vmroot -perm -4000 -type f 2>/dev/null
```

For each hit:

```bash
file /mnt/vmroot/usr/local/bin/maintenance
strings -a /mnt/vmroot/usr/local/bin/maintenance | grep -iE "bash|version|GNU"
```

**Classic trick:** a SUID binary that is actually **bash renamed** (or a shell wrapper). It only keeps euid if invoked with `-p`:

```bash
/usr/local/bin/maintenance -p -c 'id; cat /root/flag.txt'
```

Why it works: bash drops privileges on startup unless `-p` (privileged mode). It also only helps if the service that executes your payload does not set `NoNewPrivileges=yes` — check the systemd unit for that.

---

## ASCII-Art QR Code Reconstruction (zxing-cpp)

**Pattern:** A "library" or "image" file is actually plain text — a QR code drawn with ASCII characters (often with a drop shadow), e.g. 62 columns x 30 lines representing a 25x25 (version 2) QR.

1. Render the ASCII into a bitmap (1 char = 1 pixel).
2. Find the three **finder patterns** (7x7 squares) to calibrate module size and origin.
3. Sample the centre of every module with `cv2.remap` (25x25 grid).
4. Binarize with **Otsu**.
5. Decode with **zxing-cpp** (more tolerant than pyzbar on noisy/thin images).

```python
import cv2
import numpy as np
import zxingcpp

img = cv2.imread("qr_solved.png", cv2.IMREAD_GRAYSCALE)
_, bw = cv2.threshold(img, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
for r in zxingcpp.read_barcodes(bw):
    print(r.format, r.text)
```

Calibration sketch:

```python
# grid: 25x25 modules. Once you know the finder-pattern corners:
#   px_per_module = (finder2_center - finder1_center) / 14.0
#   map_y, map_x = np.mgrid[0:25, 0:25]
#   sample_x = int(round(x0 + (map_x + 0.5) * px_per_module))
#   sample_y = int(round(y0 + (map_y + 0.5) * px_per_module))
#   qr = cv2.remap(ascii_img, sample_x.astype(np.float32), sample_y.astype(np.float32),
#                  cv2.INTER_NEAREST)
#   _, qr = cv2.threshold(qr, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
```

Then decode the recovered `qr` with `zxingcpp` — the text is usually the flag content (wrap with the challenge prefix yourself).
