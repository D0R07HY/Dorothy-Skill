# DFIR Artifact Playbooks

Working playbooks for host, memory, network, and log forensics. Start from the
question ("what ran, when, as whom, from where, and what did it touch?") and
pick artifacts that answer it. Record acquisition hashes and use copies, never
the original evidence.

## DFIR Playbook: Triage Order and Evidence Hygiene

- Hash and document every image/memory/log file before parsing
  (`sha256sum`, `Get-FileHash`); note acquisition tool, timezone, and host.
- Volatile first: memory, running processes, network connections, logged-in
  users, then disk and remote logs.
- Build a timeline early (UTC + local) and attach every finding to a source
  artifact and timestamp.
- Keep a findings matrix: artifact, value, timestamp, confidence, and next
  pivot. Avoid conclusions from a single artifact when two independent sources
  can confirm.

## DFIR Playbook: Windows Execution Artifacts

- **Prefetch** (`C:\Windows\Prefetch\*.pf`): program path, run count, last-run
  timestamps, loaded DLL/volume references. Parse with PECmd or `prefetch.py`;
  absence is not proof (disabled/cleared/SSD tradeoffs).
- **ShimCache / AppCompatCache** and **Amcache**: execution traces and
  installed-file metadata; Amcache stores SHA1 and first/last seen times.
  Cross-check with Prefetch and EVTX.
- **UserAssist** (`NTUSER.DAT\...\Explorer\UserAssist`): GUI program launches
  with run counters and last-run times (ROT13 names).
- **SRUM** (`SRUDB.dat`): per-app network and resource usage over time; useful
  for exfil volume and process attribution.
- **BAM/DAM** (`SYSTEM` hive): background/desktop activity manager last-run
  times for executables.
- Validate execution by correlating at least two of Prefetch, Amcache,
  ShimCache, UserAssist, SRUM, and EVTX.

## DFIR Playbook: Windows File and User Activity

- **MFT** (`$MFT`): file creation/modification/record-change timestamps,
  alternate data streams, deleted-entry recovery. `MFTECmd` parses to CSV and
  highlights `$STANDARD_INFORMATION` vs `$FILE_NAME` timestamp discrepancies.
- **USN Journal** (`$J`): create/delete/rename/close records; reconstruct
  recent file activity around an incident window.
- **LNK and Jump Lists**: target paths, arguments, volume serial, timestamps,
  and recent-document history; parse with `LECmd`/`JLECmd`.
- **Shellbags**: folder navigation history and USB/network paths in the
  registry; parse `NTUSER.DAT`/`UsrClass.dat` with `SBECmd`.
- **USB history**: `SYSTEM\...\Enum\USBSTOR` (device make/model/serial),
  `MountedDevices`, setupapi logs; correlate with LNK/Shellbag paths.
- **Recycle Bin** (`$I`/`$R`): original path, deletion time, and recovered
  content; check timestomping inconsistencies.

## DFIR Playbook: Windows Registry and Persistence

- Run/RunOnce, Services, Scheduled Tasks, WMI subscriptions, AppInit DLLs,
  Winlogon Shell/Userinit, IFEO debugger, COM hijacks, DLL search-order
  hijacks, Startup folders, and `Image File Execution Options`.
- Parse offline hives (`SYSTEM`, `SOFTWARE`, `SAM`, `SECURITY`, `NTUSER.DAT`,
  `UsrClass.dat`) with Registry Explorer/RegRipper/`python-registry`.
- Scheduled tasks live under `C:\Windows\System32\Tasks` (XML) plus registry;
  extract author, triggers, action command, and hidden flag.
- Services: binary path with unquoted spaces, suspicious service accounts,
  recently created services (Event IDs 7045).
- Check PowerShell history (`ConsoleHost_history.txt`), transcription logs,
  AMSI/script-block logs, and `RunMRU`/typed paths.

## DFIR Playbook: Windows Event Logs

- Security: 4624 logon (type 2/3/10), 4625 failure, 4688 process creation
  (with command line), 4672 special privileges, 4720/4726 account changes,
  4768/4769/4771 Kerberos, 1102 log clear.
- System: 7045 new service, 7034/7036 service crashes/changes, 104 log clear,
  boot/shutdown events.
- PowerShell: 4103/4104 script block logging, 4105/4106 transcription.
- Sysmon: 1 process, 3 network, 7 image load, 8/10 injection, 11 file create,
  12/13/14 registry, 22 DNS query, 25 process tampering.
- Parse EVTX with `EvtxECmd`, `chainsaw`, or `hayabusa`; hunt by command-line
  patterns, parent/child process anomalies, and rare event IDs before broad
  keyword sweeps.
- Evidence: include event ID, timestamp, account, host, and full message text.

## DFIR Playbook: Memory Forensics with Volatility 3

- Identify profile/OS; run `windows.info`, `windows.pslist`, `windows.pstree`,
  `windows.cmdline`, `windows.netscan`, and `windows.dlllist` first.
- Code injection: `windows.malfind` (RWX/private executable pages), cross-check
  with `windows.handles`, `windows.vadinfo`, and process tree anomalies.
- Credentials/secrets: `windows.hashdump`, `windows.lsadump`, `windows.cachedump`
  (lab/authorized only); `windows.registry.printkey` for persisted config.
- Persistence: `windows.registry.userassist`, run keys, services; files:
  `windows.filescan`, `windows.dumpfiles`, `windows.memmap` then carve.
- Network: `windows.netscan` for connections, `windows.netstat` variants;
  map processes and memory strings to C2 endpoints.
- Linux: `linux.pslist`, `linux.bash`, `linux.lsof`, `linux.netscan`,
  `linux.malfind`; find injected code and deleted files.
- Correlate memory findings with disk artifacts; dump suspicious regions for
  strings/YARA and preserve hashes.

## DFIR Playbook: Disk and File-System Forensics

- Acquire with `dd`/`dcfldd`/FTK Imager and verify hashes; use write blockers
  for physical media.
- Mount read-only (`EWF`/`vmdk`/`raw`), identify partitions (`mmls`, `fdisk`),
  and parse filesystem with `fls`/`istat`/Autopsy/TSK.
- Carve deleted files with `photorec`/`foremost` when metadata is gone;
  carve by magic and validate file types.
- File-system journaling: NTFS `$LogFile`/`$UsnJrnl`, ext4 journal, APFS
  snapshots; reconstruct rename/delete sequences.
- Build a super-timeline with Plaso (`log2timeline.py` → `psort.py`) or
  Timeliner; review around initial access / persistence / exfil windows.
- Check hidden regions: slack space, alternate data streams, partition gaps,
  unallocated space, and volume shadow copies (`vssadmin list shadows`,
  `libvshadow`).

## DFIR Playbook: Linux Host Artifacts

- Logs: `/var/log/auth.log`, `secure`, `syslog`, `messages`, `audit/audit.log`,
  `wtmp`/`btmp`/`lastlog` (use `last`, `lastb`), `journalctl` persistent logs.
- Shell history: `~/.bash_history`, `.zsh_history`, `.python_history`; check
  timestamps and alternates (`HISTFILE` changes, in-memory history).
- Persistence: cron (`/etc/cron*`, user crontabs), systemd units/timers,
  `rc.local`, init scripts, SSH `authorized_keys`, PAM, ld.so.preload,
  `/etc/passwd` additions, setuid binaries, kernel modules.
- Execution: `/proc` snapshots, process accounting, auditd execve events,
  web server access/error logs, PHP shells, and `/tmp`/`/dev/shm` binaries.
- Containers: Docker storage (`overlay2`), container config JSON, image
  layers, `/var/lib/docker/containers/*-json.log`; inspect mounts, privileges,
  capabilities, and host-path binds.
- Check deleted-but-open files (`lsof +L1`) and memory for fileless activity.

## DFIR Playbook: Network Forensics and PCAP

- First-pass with `capinfos`, protocol hierarchy, conversations, DNS, and
  HTTP/TLS metadata; identify top talkers and unusual ports/protocols.
- `tshark` queries: HTTP requests/hosts, DNS queries, TLS SNI, SMB filenames,
  credentials in clear text, and export objects (`--export-objects`).
- Beaconing: periodic connections, jittered intervals, consistent packet
  sizes/URIs, DNS TXT/NULL or high-entropy subdomains; compute inter-arrival
  stats and compare with `zeek` conn/dns/http/ssl logs.
- Exfiltration: upload volume to rare destinations, DNS tunneling patterns
  (long labels, high entropy, many NXDOMAIN), SMTP/HTTP POST bodies, cloud
  storage uploads.
- Lateral movement: SMB pipes, NTLM/Kerberos anomalies, RDP, WinRM, WMI/DCOM,
  PsExec/service creation patterns.
- Reassemble streams and extract payloads; hash extracted files and correlate
  with host artifacts.

## DFIR Playbook: Email, Browser, and Chat Artifacts

- Email: parse PST/OST/MBOX/EML (`readpst`, `libpff`, Outlook) for headers,
  received chain, attachments, URLs, and sender infrastructure. Check
  `authentication-results`, `Received`, `Reply-To` mismatch, and attachment
  hashes.
- Browser: History, Downloads, Cookies, Cache, `Login Data`, `Web Data`,
  sessions, and extensions; parse Chrome/Edge/Firefox profiles with Hindsight
  or browser-specific scripts.
- Look for webmail rules/forwarding, OAuth grants, and SaaS audit logs
  (Microsoft 365 Unified Audit Log, Google Workspace).
- Chat/cloud storage artifacts: Teams/Slack caches, OneDrive/Google Drive
  logs, local sync DBs; extract URLs, tokens, and transferred files.
- Preserve timestamps/timezones and map browser downloads to executed files
  via filename and time correlation.

## DFIR Playbook: Cloud and Identity Logs

- AWS CloudTrail: focus on `ConsoleLogin`, `AssumeRole`, `CreateAccessKey`,
  `CreateUser`/`AttachUserPolicy`, `PutBucketPolicy`, `GetObject` spikes,
  `StopLogging`/`DeleteTrail`, and `CreateFunction`/`RunInstances`.
- Azure Activity/Entra sign-in logs: impossible travel, MFA manipulation,
  consent grants, app registrations, privileged role assignments, and
  service-principal credential additions.
- GCP Cloud Audit Logs: IAM policy changes, service account key creation,
  storage access, and `SetIamPolicy` by unexpected principals.
- Kubernetes audit logs: exec/attach/port-forward, secret reads, privileged
  pods, RBAC changes, anonymous access, and service-account token usage.
- Normalize timestamps to UTC and pivot on IP, user agent, access key ID, and
  resource ARN/ID; correlate with network logs.

## DFIR Playbook: Ransomware and Impact Analysis

- Identify ransomware family from note, extension, encrypted file headers,
  and public decryptor matches; hash samples before analysis.
- Reconstruct encryption window from file timestamps, shadow-copy deletion
  (vssadmin/wmic), event logs, and backup logs.
- Find initial access and lateral movement preceding encryption (phishing,
  VPN/RDP, vulnerable edge service, stolen credentials).
- Preserve ransom note, wallet addresses, onion sites, and victim ID; check
  leak-site/negotiation artifacts only in authorized investigation.
- Identify backups/snapshots and decryption options; check for partial
  encryption, intermittent encryption, and recoverable keys in memory.

## DFIR Playbook: Reporting and Confidence

- For each finding list artifact path, parsed value, timestamp, and the tool
  used; mark inference vs direct observation.
- Explain gaps: missing logs, time skew, anti-forensics, or encrypted
  containers; do not fill gaps with speculation.
- Provide an incident timeline (initial access → execution → persistence →
  lateral movement → exfil/impact) with evidence links.
- Keep a reproducibility appendix: commands, parser versions, and hashes.
