# Memory record schema

Use this compact Markdown shape by default:

```markdown
- id: stable-slug
  type: fact | preference | decision | constraint | relationship | activity | lesson | open-loop
  subject: entity or topic
  memory: self-contained statement
  valid_from: YYYY-MM-DD | unknown
  valid_until: YYYY-MM-DD | none | unknown
  confidence: high | medium | low
  evidence: concise source description
  operation: insert | update | delete | noop
  supersedes: memory-id | none
  sensitivity: normal | sensitive
```

## Extraction categories

- **Activity details**: actions, outcomes, locations, tools, dependencies, and sequence.
- **Entity nuances**: roles, aliases, preferences, attributes, and disambiguating details.
- **Temporal context**: dates, durations, recurrence, ordering, deadlines, and validity windows.
- **Relationships**: ownership, membership, dependency, reporting, causality, and conflicts.
- **Decisions and constraints**: chosen options, rejected options, requirements, and boundaries.
- **Open loops**: unfinished work, blockers, promises, follow-ups, and validation still needed.
- **Reusable lessons**: verified patterns that can improve similar future work.

## Operation tests

### Insert

Insert only when the candidate is new, likely useful later, sufficiently supported, and not unnecessarily sensitive.

### Update

Update when the new candidate adds precision, changes validity, corrects an error, or supersedes an older record. Produce one consolidated replacement rather than a patch fragment.

### Delete

Delete when the subject revokes it, reliable evidence disproves it, its retention period expires, or retaining it creates avoidable risk. Record the target ID and a short reason when auditability matters.

### No-op

Use no-op for duplicates, greetings, transient state, unverified speculation, details with no plausible future value, and sensitive data that is not essential.

## Conflict resolution

Apply this precedence, while preserving provenance:

1. Explicit correction or revocation from the subject.
2. More authoritative direct evidence.
3. Newer evidence for time-varying facts.
4. Higher-specificity evidence.
5. If still unresolved, retain both claims as disputed and lower confidence.
