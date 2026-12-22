# MemSkill Architecture Reference

## File Map
`
MemSkill/
├── main.py                    # Entry point: training + evaluation loop
├── llm_utils.py               # LLM API calls with round-robin key rotation
├── rag_utils.py               # Retrieval: embeddings + memory search
├── eval_utils.py              # F1 scoring, LLM judge, answer extraction
├── alfworld_replay.py         # ALFWorld expert trajectory collection
├── prompts/
│   ├── operation_templates.py     # Seed skill definitions (insert/update/delete/noop)
│   ├── designer_prompts.py        # LLM prompts for skill analysis + refinement
│   ├── designer_prompts_interactive.py
│   └── prompt_pool.py
├── skills/                        # Skill definitions (also in references/)
├── data/                          # Datasets
├── src/
│   ├── controller.py              # PPOController, StateEncoder, OpEncoder, PPOBuffer
│   ├── executor.py                # Executor: prompt building, parsing, memory apply
│   ├── designer.py                # Designer: CaseCollector, EvolutionSnapshotManager
│   ├── operation_bank.py          # OperationBank: skill storage + evolution
│   ├── memory_bank.py             # MemoryBank: storage + retrieval
│   ├── trainer.py                 # Training loop orchestrator
│   ├── config.py                  # All config params
│   ├── alfworld_env_runner.py     # ALFWorld env interaction
│   ├── interactive_designer.py    # Manual skill design
│   ├── data_processing/           # Dataset processors
│   └── eval/                      # Dataset evaluators
`

## Controller (src/controller.py)
- PPOController: state_net + op_net dual encoder → actor head → logits → categorical dist
- Top-K selection via Gumbel-top-k trick
- Joint log-prob for K actions: log P = sum_i [log p(ai) - log(1 - sum_{j<i} p(aj))]
- PPOBuffer with reward redistribution (exponential decay) and GAE with episode boundaries
- StateEncoder: session + memory fusion (mean or sim_weighted)
- OpEncoder: operation descriptions → embeddings (shares BaseTextEncoder)

## Designer (src/designer.py)
1. Rolling failure pool (configurable window + size)
2. Filter correct cases, deduplicate
3. K-means clustering on embeddings
4. Sample top-K by importance (severity × log(fail_count))
5. LLM analysis → optional reflection → refinement (add_new / refine_existing / no_change)
6. EvolutionSnapshotManager: best-version tracking, accumulated failed attempts, early stopping

## Executor (src/executor.py)
1. Build prompt from selected skills + chunk + retrieved memories
2. Call LLM → parse actions (ACTION: INSERT/UPDATE/DELETE/NOOP → compatibility → JSON)
3. Apply: batch compute embeddings, UPDATEs → DELETEs (reverse index) → INSERTs

## Training Loop
`
for outer_epoch in range(outer_epochs):
    for inner_epoch in range(inner_epochs):
        for batch in dataloader:
            state_emb = encoder.encode(session, retrieved)
            op_embs = op_encoder.encode(operation_bank)
            action = controller.select_action(state_emb, op_embs)
            results = executor.execute(action, session, memories)
            executor.apply_to_memory_bank(results, memory_bank, indices)
        reward = evaluate_queries(memory_bank, test_set)
        buffer.finish_episode(reward)
        if enough_episodes: controller.update(buffer, returns, advantages)
    if enable_designer and epoch % designer_freq == 0: evolve skills
`

## Key Hyperparameters
| Param | Default | Desc |
|-------|---------|------|
| state_dim | 768 | State embedding dim |
| op_dim | 768 | Operation embedding dim |
| hidden_dim | 256 | Hidden dim |
| gamma | 0.99 | Discount |
| gae_lambda | 0.95 | GAE |
| clip_epsilon | 0.2 | PPO clip |
| entropy_coef | 0.01 | Entropy bonus |
| action_top_k | 1 | Skills per step |
| mem_top_k | 20 | Memories retrieved |
| chunk_size | 4096 | Chunk tokens |
