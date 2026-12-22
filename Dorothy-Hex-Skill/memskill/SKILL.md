---
name: memskill
description: Full MemSkill framework — learning and evolving memory skills for self-evolving AI agents. Covers the controller-designer-executor loop, PPO training, skill evolution from failure cases, and the complete skill bank (conversational + embodied task skills). Use when building agent memory systems that learn what to remember, how to organize it, and when to forget.
---

# MemSkill: Learning & Evolving Memory Skills

**Repo**: C:\Users\oakmu\AppData\Local\Temp\opencode\MemSkill
**Paper**: arxiv.org/abs/2602.02474
**License**: Apache-2.0

MemSkill replaces static hand-designed memory with a data-driven loop where memory **skills** are learned, refined, and reused from task feedback. Skills are meta-memory — they capture *what to extract, how to remember, where to focus, and what to preserve or forget*.

## Architecture

### Three-Component Loop

Controller (PPO policy) → selects skills → Executor (prompt) → executes → LLM → memory actions
Controller ← reward signal ← Executor ← eval results
Designer (LLM-based) → refines existing / proposes new skills → Operation Bank

### Components

| Component | File | Role |
|-----------|------|------|
| Controller | src/controller.py | PPO-based policy network (actor-critic) that selects which skills to apply per text chunk |
| Executor | src/executor.py | Builds prompts from selected skills, calls LLM, parses memory actions, applies changes |
| Designer | src/designer.py | Mines hard failure cases, clusters via embeddings, analyzes patterns via LLM, evolves skills |
| Operation Bank | src/operation_bank.py | Stores all evolvable skills with descriptions, templates, and usage metadata |
| Memory Bank | src/memory_bank.py | Stores accumulated memory items with embeddings for retrieval |
| Trainer | src/trainer.py | Orchestrates outer loop: collect episodes → compute rewards → PPO update → evolve → repeat |

## Skill Bank

### Conversational Skills (9) — for chat/interview interactions
- insert / update / delete / noop (core CRUD)
- capture_activity_details / capture_entity_nuances / capture_temporal_context
- handle_entity_relationships / refine_temporal_details_with_context

### Embodied Task Skills (7) — for agentic / ALFWorld-style tasks
- insert / update / delete / noop (core CRUD)
- track_object_location / track_object_movements / capture_action_constraints

## Quick Start

`ash
cd C:\Users\oakmu\AppData\Local\Temp\opencode\MemSkill
# conda create -n memskill python=3.10 && pip install -r requirements.txt
bash train_locomo.sh   # train on LoCoMo
bash eval_locomo.sh    # evaluate
`

## Key Configs
- --model / --designer-model: base LLM (cheaper: small model + large designer)
- --action-top-k: skills selected per step (K=1 or more)
- --enable-designer: enable skill evolution
- --designer-freq: evolve every N outer epochs
- --mem-top-k: top-K memories for retrieval
- --chunk-size / --chunk-overlap: text chunking params
- --reward-metric: f1 or llm_judge

## Memory Operation Format
`
ACTION: INSERT
MEMORY_ITEM: <summary>

ACTION: UPDATE
MEMORY_INDEX: <0-based>
UPDATED_MEMORY: <merged>

ACTION: DELETE
MEMORY_INDEX: <0-based>

ACTION: NOOP
`

## References
- references/conversational_skills/ — 9 skill definitions
- references/embodied_task_skills/ — 7 skill definitions
- references/architecture.md — detailed component architecture
- Repo: src/controller.py, src/executor.py, src/designer.py, src/trainer.py
