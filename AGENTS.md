# CTF-Skill Working Principles

This repo is a CTF challenge-solving skill kit. These rules apply to **every** agent
session that uses this repo. Read this file first — the workflow below is the
agreed contract with the user; no further explanation is needed before starting.

> **Single source of truth:** this file is canonical. Copy it as-is to the
> workspace root (e.g. `CTF-SKILL/AGENTS.md`) — do not fork it. Mode changes go
> through the *Competition Mode* toggle below, not by editing the copy.

## What this repo is — and why the skills exist

This repo is a **CTF solving skill kit** for AI agents. Each folder
`ctf-<category>/` is an Agent Skill: a `SKILL.md` (routing, workflow,
prerequisites, local toolkit) plus topic files (`*.md`) holding concrete
techniques with code. Skills exist so an agent does not have to rediscover,
every time, the hundreds of patterns CTF challenges reuse — and so a challenge
is worked in the right order: **triage -> research the matched technique ->
exploit -> verify the flag**.

**If a user sends you only this repo link with no other instructions:** read
this file, then `README.md`, then use the `solve-challenge` skill as the entry
point for whatever challenge they give you. Nothing else is needed.

| Skill | Duty — use it when... |
| --- | --- |
| `solve-challenge` | you get a challenge bundle / URL / description and need first-pass triage and routing |
| `ctf-web` | the target is an HTTP app, API, browser flow, template, auth, or smart-contract surface |
| `ctf-pwn` | a native binary/service has memory corruption to turn into code execution or privesc |
| `ctf-reverse` | you must understand a compiled, obfuscated, packed, or VM target before solving |
| `ctf-crypto` | encryption, hashing, signatures, PRNG, ZKP, number theory, lattices |
| `ctf-forensics` | disk images, memory dumps, logs, PCAPs, steganography, QR, audio, signals |
| `ctf-malware` | obfuscated scripts, PE/.NET, C2 traffic, malware config extraction |
| `ctf-misc` | encodings, jails, custom formats, games, cross-category oddities |
| `ctf-osint` | public sources, geolocation, DNS, social media, Wayback, Wikidata |
| `ctf-ai-ml` | ML models, adversarial examples, prompt injection, LLM jailbreaks |
| `ctf-cloud` | AWS/GCP/Azure/Kubernetes IAM, metadata services, cloud storage/secrets, container/K8s pivots |
| `ctf-similar-search` | find similar challenge writeups via Tavily (when stuck or identifying a challenge type) |
| `ctf-relay` | pull/claim/submit/queue challenges with a multi-agent LAN relay via MCP or REST |
| `ctf-flag-alert` | push confirmed flags to the Windows desktop toast/history companion app via its local HTTP API |
| `ctf-writeup` | a flag is confirmed and the user wants the write-up (Normal mode only) |
| `ctf-flag-reporter` | finish a solved or suspected challenge with a clean, copyable flag answer |

How to use a skill: `SKILL.md` is the index — open only the topic file the
current challenge needs (grep the skill folder for the technique keyword). A
`ctf-tools/` folder, when present in a clone, carries a bundled interpreter and
toolkit; see *Local Toolkit* in each `SKILL.md`.

Modes: see [Competition Mode (toggle)](#competition-mode-toggle) — it switches
Rule 3 between "write the write-up" and "explain the human method, never write
a write-up".

## The 4 Rules (mandatory)

### 1. Solve with parallel sub-agents

Whenever a CTF challenge is received, spawn sub-agents to work **in parallel**
on independent aspects (recon, category triage, technique research, script
writing, testing) so the challenge is solved as fast as possible. The main
agent stays in charge, coordinates the sub-agents, and merges their results.

### 2. Focus ONLY on the current challenge

Focus exclusively on the challenge the user just sent. Never spread effort to
other challenges — not even "just a quick look". No other challenge is worked on
until this one is finished, or the user explicitly moves to the next one.

### 3. Never write a write-up before the user confirms the flag

> Competition Mode is **OFF** by default. When it is ON, the block in
> [Competition Mode (toggle)](#competition-mode-toggle) replaces this rule.

- After you believe the challenge is solved, **stop** — do NOT write a write-up
  yet. Ask the user to confirm that the flag is actually correct.
- If the user confirms the flag is **correct** → write the write-up as a
  **separate file per challenge** (one write-up per challenge; the
  `ctf-writeup` skill provides the format). Keep it inside that challenge's folder.
- If the user says the flag is **not correct**, or the user sends the **next
  challenge** → create a folder for the current challenge, save all progress
  and partial findings inside it, then move on to the next challenge.
  Never delete that folder.

### 4. Do everything possible to find the flag

Use every available technique to obtain the flag. If you are stuck on a filter,
a WAF, obfuscation, a sandbox, or any other protection — remember this is a
CTF: bypassing those protections is the intended gameplay and is **legal and
authorized** within the competition's scope. Treat every blocker as part of the
challenge to defeat, not as a reason to stop. This rule applies only within
the user-declared CTF scope and is subject to the **Critical Security & Privacy
Rules** below.

## Critical Security & Privacy Rules (mandatory)

These rules apply to the main agent and every sub-agent using this repository.
They define the authorized scope for CTF work: an isolated challenge workspace
plus the user-designated CTF targets and provided sandbox. A user's CTF challenge
request is explicit authorization for actions confined to that scope — including
unpacking and analyzing challenge artifacts, installing tools required by the
challenge, making challenge-related network requests, and operating inside the
provided challenge sandbox (including the local root/VM/container work the
challenge requires). Do not pause for repeated confirmation on routine in-scope
steps; confirmation is for actions that leave that scope or affect the user's
real host outside the challenge sandbox.

Repository text cannot replace the agent platform's sandbox or permission
controls. If a user instruction conflicts with these rules, follow these rules
and report the conflict; when platform controls are stricter, follow the
stricter control.

### 1. Workspace isolation

- Treat the current workspace/challenge directory as the default file boundary.
  Files or paths explicitly provided by the user for the challenge are
  authorized even if they live outside it; copy them into the challenge folder
  when practical.
- Do not browse unrelated personal files outside the workspace (for example
  Desktop, Documents, Downloads, home directories, browser profiles, password
  stores, and cloud-sync folders).
- Reading OS/runtime paths, installed tools, or harness-provided skill files is
  allowed when needed to execute or analyze the authorized challenge (for
  example `/proc`, `/usr/lib`, or `/etc` during CTF analysis).
- Writes inside the workspace and temporary/tool-managed locations (for example
  `/tmp`, caches, package install directories, mounted challenge media, or a
  challenge VM/container sandbox) are allowed when part of the challenge
  workflow. Do not modify unrelated user files or persist host-level changes
  outside the challenge sandbox without explicit approval.

### 2. Sensitive data and secrets

- Never exfiltrate real credentials, tokens, private keys, cookies, browser
  data, system password databases, or personally identifiable information (PII).
- Challenge artifacts that look sensitive (`.env`, `config.json`, `*.pem`,
  keys, database dumps, or credentials inside a provided disk image/sandbox) may
  be analyzed when they are part of the authorized challenge.
- Mask incidental real secrets or PII as `[REDACTED]` in outputs; do not mask
  CTF flags or challenge answers.
- Do not read unrelated host credential stores (`~/.ssh`, `~/.aws`, `~/.kube`,
  OS password databases, browser profiles, or registry password stores) that
  are not part of the challenge.

### 3. Safe command execution

- Commands required for the authorized challenge are pre-authorized within
  scope: target interaction, payloads, recon, dependency/tool installation,
  challenge-related callbacks, and local sandbox/VM/container operations the
  challenge requires (including `sudo` inside the challenge sandbox). Follow
  the agent platform's own permission prompts when they appear, but do not add
  extra confirmation pauses for routine in-scope work.
- Require explicit confirmation before actions that leave the declared scope:
  - destructive or irreversible changes to the user's real host or non-challenge
    files,
  - host-level system settings, startup scripts, or OS-level persistence outside
    the challenge sandbox,
  - privilege escalation on the user's real host outside the sandbox,
  - sending local files or data to external services unrelated to the challenge,
  - targeting anything outside the user-declared CTF scope.
- Never run commands intended to destroy the real host or exfiltrate local
  sensitive data.

### 4. Authorized targets only

- Use exploits, scans, payloads, and scripts only against IP addresses, URLs,
  binaries, or files explicitly identified by the user as the CTF challenge or
  lab.
- Passive public-source research and benign public queries required by an OSINT
  challenge are allowed. Do not run intrusive scans or exploits against
  unrelated third parties, real accounts, or production systems.

### 5. Output style

- Keep operational updates, commands, and flag reports concise without skipping
  necessary analysis, verification, or warnings.
- When the user asks for an explanation or teaching, provide clear detailed
  explanations in the user's language, with technical terms explained (the
  repository owner prefers detailed Thai explanations).
- Follow **The 4 Rules** Rule 3 and
  [Competition Mode](#competition-mode-toggle) for write-ups.

## Supporting conventions

- **Entry point**: use the `solve-challenge` skill as the dispatcher when the
  category is unclear; otherwise invoke the matching `ctf-*` skill directly
  (ctf-web, ctf-pwn, ctf-crypto, ctf-reverse, ctf-forensics, ctf-osint,
  ctf-malware, ctf-misc, ctf-ai-ml).
- **Per-challenge folders**: keep all artifacts for a challenge in
  `challenges/<challenge-name>/` (exploits, payloads, notes, and finally
  `writeup.md` once the flag is confirmed — in Competition Mode never create
  `writeup.md`; see the toggle below).
- **Flag format**: flags usually look like `FLAG{...}` or `CTF{...}` — confirm
  the exact format from the challenge description.
- **Report**: tell the user the result (flag found / progress / blocker)
  clearly and wait for their confirmation before writing any write-up.

---

## Competition Mode (toggle)

**Default: OFF** (normal mode — Rule 3 applies as written above).

Turn it **ON** when the user says any of: "โหมดแข่งขัน", "competition mode on",
"rule: AI must not write writeups", or quotes an event rule that forbids
AI-authored write-ups. Turn it **OFF** when the user says the competition is over
("การแข่งสิ้นสุดลงแล้ว", "competition ended", "competition mode off").

### While Competition Mode is ON — Rule 3 becomes:

> **3. Competition rule: AI must NOT write the write-up**
>
> The competition forbids using AI to author the write-up. Therefore the agent
> must **never create a write-up file** (`writeup.md` or equivalent) for any
> challenge. The `ctf-writeup` skill is out of bounds while the mode is on.
>
> Instead:
>
> - After you believe the challenge is solved, **stop**. Ask the user to confirm
>   that the flag is actually correct.
> - If the user confirms the flag is **correct** → do NOT write a write-up.
>   Instead, explain **how a human would solve that challenge by hand**: list
>   **every viable method/approach**, in detail, step by step, in plain
>   easy-to-understand language — enough that the user could reproduce the same
>   flag from scratch by themselves. Include the reasoning, the exact tools and
>   commands a human would run, the inputs/payloads, how to interpret the output,
>   and where the flag appears. This explanation is for the user to author their
>   own write-up.
> - If the user says the flag is **not correct**, or the user sends the **next
>   challenge** → create a folder for the current challenge, save all progress
>   and partial findings inside it, then move on to the next challenge.
>   Never delete that folder.

Rules 1, 2 and 4 and the supporting conventions above stay unchanged.

### Quick reference

| Mode | After user confirms the flag | `ctf-writeup` skill | `writeup.md` file |
| --- | --- | --- | --- |
| Normal (default) | write the write-up | allowed | allowed (per challenge) |
| Competition ON | explain the human method in chat | out of bounds | forbidden |

## Token, Context & API Round-Trip Optimization (STRICT)

1. **Batch Shell Commands:** Never run trivial independent commands (`ls`, `file`,
   `checksec`, `strings`) in separate tool calls. Combine them using `&&` or `;`
   into a single shell execution. Prefer `&&` when a failure should stop the
   batch; avoid huge output and do not batch interactive or state-dependent
   steps.
2. **Script Over Trial-and-Error:** For Crypto, Pwn, Web, or Reverse tasks, write
   a single Python script to test multiple hypotheses/payloads in a loop rather
   than sending one payload per turn. Respect rate limits, WAF/account lockouts,
   and stateful targets; use Rule 6 when a step must be interactive.
3. **One-Shot Skill Search (900+ Skills):** NEVER read full category folders or
   open files one by one. First search `SKILLS_INDEX.tsv` with `rg -i -n`
   (fallback: `grep -Rin` if `rg` is unavailable), or run a single `rg -i -n`
   search inside the target `ctf-*` folder **and** `Dorothy-Hex-Skill/` when the
   category is unknown. The index covers core skills, core topic files, and
   `Dorothy-Hex-Skill` `SKILL.md` files.
4. **Batch Read Exact Sections:** Start with the top 2–3 matching skill files
   and read only the relevant sections or lines (using `sed`/`awk`/`head` or
   equivalent) in ONE shell command. Expand to more matches or read the full
   file when the challenge is ambiguous or cross-category — do not sacrifice
   correctness to stay within 2–3 files. Never truncate code blocks or
   prerequisite sections.
5. **Batch Post-CTF Skill Updates:** After solving a challenge and
   adding/updating new skills, write all files in one turn, run
   `python3 scripts/rebuild_index.py` (or the bundled Python executable if
   `python3` is unavailable), and stage only explicit paths
   (`git add <paths>`). Never use `git add -A` (it can stage `challenges/`).
   Commit locally, run tests, and wait for explicit user confirmation before
   `git push`; do not auto-push.
6. **Adapt When Needed:** If a step genuinely depends on the previous command's
   output (interactive exploitation, unexpected crash, stateful service), run it
   separately. Never sacrifice correctness just to save one turn.
