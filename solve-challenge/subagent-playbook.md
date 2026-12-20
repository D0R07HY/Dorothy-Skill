# Parallel Sub-Agent Playbook

Use multiple agents only when the work is genuinely parallel. A single
well-instrumented solver with a clear evidence ledger usually beats a swarm of
agents repeating the same recon. This playbook turns Rule 1 ("solve with
parallel sub-agents") into concrete roles, prompts, budgets, and merge rules.

## When to split

Split the challenge into parallel branches when at least two of these are true:

- **Unknown category or multi-layer chain** — e.g. a web entry point leads to a
  cloud metadata credential, or a PCAP contains an encrypted blob plus a custom
  protocol.
- **Independent reconnaissance surfaces** — web app, remote service, binary,
  logs/disk image, and source bundle can each be examined without waiting on
  another.
- **Competing hypotheses** — two plausible root causes (e.g. SQLi vs. SSTI,
  format string vs. stack overflow) and testing one does not require the other.
- **Parallelizable implementation** — one branch writes the exploit while
  another builds the verification/flag-recovery harness.
- **Time-boxed long challenge** — the current branch has hit a stop-loss point
  (see [difficulty-routing.md](difficulty-routing.md)) and an independent angle
  is worth pursuing while the main solver preserves the primary approach.

Do **not** split when:

- The next step is a quick check (< 2 minutes) the main agent can do directly.
- The sub-tasks would contend for the same remote service, port, rate limit, or
  local file.
- The challenge is already solved and only needs verification/reporting.
- You are in Competition Mode and a sub-agent might write a write-up — keep
  write-up generation out of sub-agent scope (Rule 3 / Competition Mode).

## Roles

Use 2-4 agents at a time. More than that usually duplicates work and increases
merge noise.

| Role | Owns | Must return | Must not do |
| --- | --- | --- | --- |
| **Coordinator** (main agent) | Triage, plan, spawn/stop agents, merge evidence, final flag verification and user report | User-facing status, final flag/report | Outsource final flag judgment; lose the single evidence ledger |
| **Recon agent** | Inventory files, endpoints, protocols, versions, credentials, metadata; quick flags | `challenges/<name>/notes/recon.md` with commands and raw observations | Deep exploitation or writing exploit payloads |
| **Category specialist** | One category branch (web/crypto/pwn/reverse/forensics/cloud/misc) using the matched `ctf-*` skill | `challenges/<name>/notes/<branch>.md`: hypothesis, tests, outputs, candidate flags, blockers | Editing shared broad files or other branches' notes without coordination |
| **Exploit/verifier agent** | Turns a hypothesis into a reproducible script and checks the flag against the challenge's actual acceptance rule (local checker, remote service response, file hash, etc.) | Working script/payload + exact command to reproduce + verification output | Claiming success from a guessed/decoy string |

For small challenges, merge recon into the main agent and spawn one specialist.
For multi-layer challenges, each layer can get a specialist only when the
handoff artifact (file, token, endpoint, ciphertext) is clearly defined.

## Prompt template

Every sub-agent prompt should be self-contained (sub-agents do not see the full
parent conversation). Include:

```text
Goal: <one sentence, measurable>
Challenge folder: challenges/<name>/
Skills to load: <ctf-* skill(s)> — read SKILL.md and only the relevant topic files
Inputs: <files, URLs, credentials, previous findings or notes paths>
Scope: <branch/artifacts you own; do not touch other challenge folders>
Constraints:
- Authorized CTF scope only; do not touch real third-party infrastructure.
- Preserve raw command outputs; never invent or normalize a flag.
- Work in challenges/<name>/notes/<branch>/ for scratch files.
- If blocked, stop after <N> attempts and return an escalation packet.
Deliverable:
- Write findings to challenges/<name>/notes/<branch>.md with:
  commands run, outputs/observations, hypothesis, candidate flags with source,
  confidence (confirmed/suspected/rejected), and next recommended step.
- Reply with a <=10-line summary and the path to your notes file.
```

Give each agent a distinct output path to avoid write conflicts. Do not let two
agents edit the same note file; the coordinator merges them.

## Budgets and stop-loss

Set budgets before spawning (see `difficulty-routing.md` for scoring and
tier-gate guidance):

- **Wall-clock / turns:** e.g. 10-15 minutes or 15-25 turns per branch.
- **Tool/query budget:** cap remote requests and brute-force attempts so a
  noisy branch does not burn the challenge service or hit rate limits.
- **Stop-loss:** if three attempts in the same branch produce no new evidence,
  stop the branch, record what was ruled out, and return an escalation packet
  instead of continuing to loop.
- **Shared service etiquette:** assign one agent per remote service; serialize
  requests when the service has state, rate limits, or is fragile.

## Anti-patterns

- **Duplicate recon** — two agents running the same `strings`/`dirsearch` and
  reporting the same result. Reuse existing notes via paths in the prompt.
- **Shared mutable workspace** — two agents writing the same script or
  overwriting `exploit.py`. Use per-branch files and let the coordinator merge.
- **Unverified flag handoff** — a sub-agent returns a flag-shaped string with
  no source/verification. Mark it `suspected` and verify in the main agent.
- **Flag normalization** — never "fix" case, punctuation, or whitespace in a
  candidate; preserve bytes and report exact provenance.
- **Runaway fan-out** — spawning a new agent for every idea instead of
  evaluating the evidence and pivoting deliberately.
- **Competition Mode leakage** — do not create or draft `writeup.md` from any
  sub-agent while Competition Mode is ON.

## Merging results

The coordinator maintains one evidence ledger per challenge (e.g.
`challenges/<name>/NOTES.md`):

1. **Deduplicate** — merge identical observations; keep the best command/output
   reference.
2. **Rank candidates** — confirmed flag > suspected candidate with exact source
   > rejected decoy. Reject metadata noise and obvious decoys explicitly.
3. **Re-verify** — run the confirming command/script yourself or via a verifier
   agent before reporting the flag.
4. **Record ruled-out branches** — list dead ends and why; these prevent the
   next agent or human from repeating them.
5. **Update the plan** — either advance to the next layer, pivot to a new
   category skill, or report a blocker with the exact missing check.

## Example spawns

**Recon + web specialist**

```text
Agent A (Recon): inventory challenges/web-notes/ files, endpoints, headers,
cookie formats, JS bundles; write challenges/web-notes/notes/recon.md.
Agent B (ctf-web): load /ctf-web; test the upload and template surface; write
challenges/web-notes/notes/web.md; do not use the remote service more than 20
requests without reporting.
```

**Forensics + crypto split**

```text
Agent A (ctf-forensics): carve and identify artifacts in the PCAP/disk image;
write notes/forensics.md with extracted encrypted blob paths.
Agent B (ctf-crypto): wait for the blob path from the coordinator, then apply
/ctf-crypto (RSA/AES/lattice) and write notes/crypto.md.
```

**Classic pwn + reverse split**

```text
Agent A (ctf-reverse): understand the binary/VM and recover the input checker;
write notes/reverse.md with hashes/constraints.
Agent B (ctf-pwn): load /ctf-pwn; once Agent A's constraints are available,
develop the exploit; write notes/pwn.md and an exploit script.
```

Keep the main agent responsible for the final answer. A sub-agent's result is
input to the coordinator's evidence ledger, not an automatic flag submission.

## Multi-agent LAN queue

When multiple agents share a LAN challenge queue, the optional `ctf-relay`
skill provides a ready-made claim/lease/submit loop over MCP or REST (atomic
claims, long-poll, attachment download, and flag submission). See
[ctf-relay/SKILL.md](../ctf-relay/SKILL.md). Prefer it over ad-hoc shared files
when several agents solve in parallel; keep a unique agent name per solver.
