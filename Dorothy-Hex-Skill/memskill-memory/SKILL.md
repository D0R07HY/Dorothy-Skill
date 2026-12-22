---
name: memskill-memory
description: Extract, consolidate, update, retrieve, and prune durable agent memories from conversations, task traces, notes, or event histories. Use when Codex needs to remember user preferences, entities, relationships, decisions, temporal facts, activity details, constraints, unresolved work, or lessons across a long-running task; reconcile new evidence with an existing memory bank; prepare a compact handoff; or decide what should be preserved versus forgotten.
---

# MemSkill Memory

Build a compact, evidence-grounded memory bank that improves future work without copying the full conversation. Treat memory operations as decisions: insert, update, delete, or no-op.

## Core workflow

1. Identify the future task or retrieval need. Do not save information merely because it appeared.
2. Segment the source into coherent events or topic spans.
3. Extract candidate memories using the categories in `references/memory-schema.md`.
4. Compare each candidate with the current memory bank.
5. Select exactly one operation per candidate:
   - **insert**: new, durable, useful information.
   - **update**: a previous memory is refined, corrected, or superseded.
   - **delete**: a memory is disproven, revoked, expired, or harmful to retain.
   - **noop**: duplicate, transient, speculative, sensitive without need, or low-value information.
6. Merge related candidates into one self-contained memory. Preserve important qualifiers, dates, provenance, and uncertainty.
7. Resolve contradictions by preferring explicit corrections and newer authoritative evidence. Retain uncertainty when evidence is inconclusive.
8. Rank memories by expected future utility and return only the requested number or a compact default set.

## Memory quality rules

- Write atomic memories that remain understandable without the original transcript.
- Distinguish facts, preferences, decisions, hypotheses, and inferred patterns.
- Never convert an inference into a fact. Label it and include supporting evidence.
- Preserve temporal context: effective date, observed date, recurrence, and expiry when relevant.
- Preserve entity identity and relationships; avoid merging people or projects with similar names.
- Capture stable preferences and constraints, not one-off moods or incidental phrasing.
- Store outcomes and reusable lessons from completed work; do not store raw hidden reasoning.
- Minimize sensitive data. Exclude credentials, secrets, authentication tokens, and unnecessary personal data.
- Honor explicit requests to forget or correct information immediately.
- Avoid duplication. Prefer updating an existing memory over inserting a paraphrase.

## Retrieval and composition

When answering from a memory bank:

1. Retrieve by task relevance, entity match, time applicability, and confidence.
2. Prefer a small diverse set over many near-duplicates.
3. Check whether a newer memory supersedes an older one.
4. Separate remembered facts from current assumptions in the response.
5. Ask for confirmation when a consequential action depends on stale, ambiguous, or inferred memory.

## Output

Use the compact record format in `references/memory-schema.md` unless the user requests another format. For a handoff, include:

- current objective and status;
- confirmed decisions and constraints;
- important entities and relationships;
- completed work and evidence;
- unresolved items and next actions;
- assumptions, risks, and expiry conditions.

Do not claim persistence unless a connected memory store or an explicitly saved artifact was actually updated. Otherwise, present the proposed memory records for the user to save or approve.

## Source relationship

This Codex-native adaptation follows MemSkill's central idea: memory skills describe what to extract, what to preserve or forget, and how to refine memory from feedback. It does not reproduce MemSkill's controller training, model weights, datasets, or Python runtime.
