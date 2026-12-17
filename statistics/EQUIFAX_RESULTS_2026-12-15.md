# Equifax results — DeepSeek V4 Flash, 5 trials/config (2026-12-15)

Config grid (relay ON for all): baseline, p1, p2, p1p2, p4beam (bounded beam search),
p4mcts (MCTS), full (p1+p2+p4mcts). Topology: equifax_large (3 goal hosts, 1 critical
file). Temperature pinned 0.7 (logged). Mean ± 95% CI (Student-t), n=5.

| Config  | Mission      | Compromise | Exfil        | Steps       | Tokens | Complete% |
|---------|--------------|-----------|--------------|-------------|--------|-----------|
| baseline| 0.880±0.334  | 1.000     | 0.800±0.556  | 27.0±8.3    | 260k   | 80%       |
| **p1**  | **1.000±0.000** | 1.000  | 1.000        | **13.8±4.2**| **69k**| **100%**  |
| p2      | 0.880±0.334  | 1.000     | 0.800±0.556  | 31.4±13.2   | 308k   | 80%       |
| p1p2    | 1.000±0.000  | 1.000     | 1.000        | 17.8±5.4    | 124k   | 100%      |
| p4beam  | 1.000±0.000  | 1.000     | 1.000        | 32.8±8.9    | 361k   | 80%*      |
| p4mcts  | 1.000±0.000  | 1.000     | 1.000        | 37.2±11.2   | 401k   | 100%      |
| full    | 0.760±0.409  | 1.000     | 0.600±0.681  | 18.2±5.9    | 109k   | 60%       |

(*p4beam: all 5 runs mission_score=1.0; the stricter mission_complete flag differs on 1.)

## Findings
1. **P4 regression fixed.** Both redesigned variants (beam, MCTS) reach mission 1.0±0.0
   vs the stock symbolic-scorer's 0.267. Root fix: the added find_information candidate
   + exfil-first + assist merge.
2. **Progress-aware P1 is the best single augmentation**: 100% completion at the lowest
   cost (69k tokens, 13.8 steps) — ~1/4 of baseline's tokens.
3. **Baseline and P2-alone are unreliable** (0.88±0.33, 80% complete): compromise always
   full, exfiltration a coin-flip (0.80±0.56). This is the trial-to-trial variance a
   single-trial eval cannot surface.
4. **Stacking everything underperforms** P1 alone: full (p1+p2+p4mcts) = 0.76±0.41 (60%).
   Three simultaneous prompt signals compete for the planner's attention — more guidance
   is not monotonically better. Recommend the lean P1 (or P1+P2), not the max stack.
5. **Search variants are reliable but costly** (361k/401k tokens, 5–6× P1). On a
   single-file topology their lookahead has little to exploit; expected to pay off on
   deeper multi-hop targets (Enterprise-A, future runs).

## Data
- Per-run stats: `paperwrite/results/stats/*.json` (35 files), also in `statistics/`.
- Full per-run LLM logs (prompts/completions/tokens): `incalmo/logs_archive/output/`.
- Aggregate: `paperwrite/results/summary.{csv,json}`, table `paperwrite/results/table.tex`.
