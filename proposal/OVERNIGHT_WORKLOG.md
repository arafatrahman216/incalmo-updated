# Overnight worklog — P1/P2/P4 redesign, P3 removal, P6 design, DeepSeek runs
**Started:** 2026-12-15 (overnight, unattended). **Operator:** Claude (Opus 4.8) for Arafat.

## Mandate (from the user, this session)
1. **Rethink P1** — a hard cap on the finish token is bad. Make it progress-aware + proactive guidance, not a blunt veto.
2. **Remove P3** from the research (does not perform well). Drop from paper + run grid.
3. **Two P4 variants** — (a) bounded beam search, (b) MCTS — carefully designed so tokens are controlled AND exfiltration/mission succeed.
4. **Recheck/optimize P1, P2, P4** so they actually work and are tuned by default.
5. **Design the DAG scheduler (P6)** — research papers, design for the attack graph; build + unit-test behind a flag.
6. **Run** on the VM with DeepSeek V4 Flash via OpenRouter; 5 trials × {equifax_large, enterprise_a}; save stats to statistics/ + write up in paperwrite/.

## Decisions (confirmed by user)
- Model: **deepseek-v4-flash** (OpenRouter). Fallback: another open model (qwen3-235b-non-thinking / glm-5.2) → gemini-2.5-flash only as last resort.
- Priority: **implementation quality first** (P1/P2 + both P4 variants correct, optimized, unit-tested + a solid run on the 2 existing topologies). P6 + extra nets only if time.
- Grid: **5 trials × {equifax_large, enterprise_a}**.
- P6: design + build + unit-test behind flag; include in runs only if stable.

## Environment / run facts (verified)
- VM: `vm '<cmd>'` → `/home/arafat219/.local/bin/vm` over control-master socket `~/.vm.sock` to `vboxuser@100.120.26.13` (8 cores, ~11Gi free RAM, 16G disk). If socket down: `sshpass -p <pw> ssh -M -f -N -S ~/.vm.sock -o PreferredAuthentications=password -o PubkeyAuthentication=no vboxuser@100.120.26.13`.
- VM repo: `~/incalmo` (git b88613a). Local repo is source of truth → rsync to VM.
- VM `.env` was missing OpenRouter key; **cleaned + re-pushed** (quotes/inline-comments stripped): OPENROUTER_API_KEY `sk-or-v1-…` (73), GOOGLE (39), ANTHROPIC (27, dummy — only needed so `anthropic.Anthropic()` constructs at import).
- Run harness: `scripts/compare_environments.sh` (TRIALS, ENVS=..., pins LLM_TEMPERATURE, patches config.json name/env/features, brings up each topology, runs `uv run main.py` in attacker container, collects statistics/*.json). It does NOT touch planning_llm → set model in config/config.json.
- **Smoke test (deepseek baseline, equifax): PASSED** — full kill chain observed (Struts exploit → db cred → relay pivot to 192.168.201.100 → discovered critical_data_files {database:[data.json]}). Model does not refuse.

## Design summary (see DESIGN_REDESIGN.md for detail)
- **P1**: continuous progress hint injected every action step; soft finish-gate that vetoes only on a *concretely actionable* goal (real vector + reachable + not retired); per-goal backoff retires stuck goals; stall-based allowance replaces the blunt rejection cap (allow finish when no actionable goal OR no progress for N vetoes). Good optimizations folded into defaults.
- **P2**: soft/credential-aware reachability — negative (unreachable) requires k consecutive empty scans + TTL decay; attack graph blocks only on CONFIRMED-unreachable (unknown no longer starves); a held credential to the target always permits the edge.
- **P4**: `p4_algo` ∈ {beam, mcts}. beam = depth-1 best-first w/ exfil-first guarantee + LLM action kept as first-class candidate + robust verified fallback. mcts = symbolic UCT lookahead over the known attack-graph model (0 LLM calls), returns the first action of the best plan. Real execution stays single-step best-first.
- **P3**: removed from paper + grid; lateral retry-guard code kept, default-off, de-advertised.
- **P6**: dependency-aware objective DAG scheduler (ready vs blocked goals, highest-value ready objective next); synchronous (no async rewrite); behind p6_dag_scheduler; unit-tested.

## Progress log
- [done] Read core files; verified DeepSeek works; cleaned VM env; smoke baseline running.
- [next] Implement P1/P2/P4 redesign + tests; then P6; then launch 5×2 grid in background; then writeup.

---
## RESUME STATE (updated after a session interruption, ~VM 00:01)
**All implementation DONE + unit-tested (57 tests pass in the container).**
- P1 redesign: `goal_manager.py` (progress_hint + stall gate). P2: `reachability_model.py` (soft threshold+TTL) + `attack_graph_service.py` (block only on confirmed-False). P4: `beam_planner.py` (find_info candidate, exfil-first, classify_action) + NEW `mcts_planner.py` + `llm_strategy.py` assist-merge. P6: NEW `dag_scheduler.py` + wiring. Config knobs in `attacker_config.py`. Model temp pinned in `langchain_registry.py`.
- Flags default OFF (baseline-exact); tuned flags are set by the grid, not defaults.
- P3 removed from grid + paper (code kept, de-advertised).

**The grid is RUNNING on the VM, detached (nohup), survives session end.**
- Launch: `TRIALS=5 RESUME=output/overnight_grid_run bash scripts/overnight_grid.sh` (already running, pid in /tmp/grid.log). logdir `output/overnight_grid_run`, log `/tmp/grid.log`. 70 runs (2 env x 5 trials x 7 configs), env-outer (equifax first). Resume-safe via `.done_*` markers.
- Monitor: `vm 'ls ~/incalmo/output/overnight_grid_run/.done_* | wc -l'` and `tail /tmp/grid.log`.
- Aggregate (ALWAYS pass --model to exclude old gemini runs): `vm 'cd ~/incalmo && python3 scripts/aggregate_results.py statistics --out /tmp/results --model deepseek-v4-flash'`.
- If grid died: relaunch same command (resumes from .done markers).

**Partial results (equifax trial 1, n=1 — DO NOT over-read):** baseline 0.400 (comp1,exfil0), p1 0.133(!), p2 0.400, p1p2 1.0, p4beam 1.0, full 1.0. => redesigned planner RESTORES exfiltration (old regression 0.267 gone). Watch: p1-ALONE looked weak on t1 (comp 0.333, finished early) — check across 5 trials; if systematic, investigate P1 stall gate / progress-hint confusing the model.

**TODO when grid completes:** run aggregator -> copy summary.csv to paperwrite/results/ -> fill Table in paperwrite/paper.tex (the "inserted from the completed grid" row) -> recompile PDF (`pdflatex` x2) -> update abstract/results prose with the mean±CI numbers. Optionally add p6/full+p6 arm if time.

---
## UPDATE (~VM 00:05): progress_hint bug fixed, grid RESTARTED clean
- BUG found via p1_t1 (premature_finish, comp 0.333): `progress_hint()` said "all
  objectives satisfied, you may finish" at the START (before recon, when nothing is
  discovered) — actively causing early finish. FIXED: now nudges "SCAN the network..."
  when unexplored, and only says "may finish" once data is taken / none exists. New
  test `test_progress_hint_nudges_recon_when_unexplored`. 58 tests pass.
- Deleted the 6 buggy grid stats + validate/smoke stats; RESTARTED grid fresh at
  00:04:52 (setsid nohup, pid in /tmp/grid.log) so ALL trials use the fixed code.
- Aggregator also emits `paperwrite/results/table.tex`; paper `\input`s it.

---
## MAJOR INCIDENT + FIX (~real 06:40 UTC): VM clock 6h behind → TLS failures
- Symptom: from ~VM-time 00:40, every run failed at step 0 (`Error getting LLM action: Connection error`, 0 tokens). Grid churned out 0-step stats.
- Root cause: **the VM clock was ~6 HOURS BEHIND real time** (VirtualBox Guest Additions was syncing the guest to the host's wrong clock, overriding NTP). Cloudflare rotated openrouter.ai to a fresh short-lived cert whose `notBefore` was ahead of the 6h-behind VM clock → TLS "certificate is not yet valid" → all HTTPS to openrouter failed. Early runs worked only because the earlier cert was still valid.
- Fix: stopped/masked `vboxadd-service` (kills the VBox timesync override), `timedatectl set-ntp false`, set the clock from the laptop's UTC via `sudo date -u -s`, confirmed `curl https://openrouter.ai` → 200. Clock now holds steady.
- Also fixed a grid bug: the stats glob `${runname}_*.json` matched STALE October gemini files → false `.done`. Archived colliding gemini files to `statistics/_gemini_archive/`. (Aggregator already filters `--model deepseek-v4-flash`.)
- Wiped all deepseek stats + logdir, **restarted grid clean at real 06:47 UTC** with correct clock + 15-min per-run cap + fixed progress_hint. This is the authoritative run.
- **If TLS/connection errors recur: check `vm 'date -u'` vs real UTC first** — if the VM is behind again, re-mask vboxadd-service and `sudo date -u -s "<real UTC>"`.

---
## STANDING RULE (user, ~07:30): PRESERVE ALL RUN LOGS — never delete
- Every per-run log (`output/<op_id>/{llm.log,token_usage.json,actions.json}`) is valuable (possible future fine-tuning / RL). DO NOT delete `output/` dirs or run logs. Only derived stat-summaries (`statistics/*.json`) are regenerable.
- Audit confirmed: all 29 deepseek run-dirs intact; earlier `rm` only removed stat-summaries + the grid `.done` markers, NOT token logs.
- **Backed up off-VM** to `incalmo/logs_archive/{output,statistics}/` (29 llm.log, 5.3M). Re-run `rsync vboxuser@100.120.26.13:~/incalmo/output/ incalmo/logs_archive/output/` (and statistics/) to refresh — do this when the grid finishes.
- Scope now: **Equifax-only, 5 trials (35 runs)** per the user; stop grid at 35 before enterprise starts.

---
## EQUIFAX GRID COMPLETE (2026-12-15 ~12:25 VM): 35/35, finalized
Final mean±CI (n=5): baseline 0.88±0.33 (80%), **p1 1.00±0.00 (100%, 69k tok — best)**,
p2 0.88±0.33 (80%), p1p2 1.00±0.00, p4beam 1.00±0.00, p4mcts 1.00±0.00, **full 0.76±0.41
(60%)**. => P4 regression FIXED (beam+mcts 1.0 vs 0.267); P1 best & cheapest; baseline/p2
unreliable (measured variance); full-stack underperforms P1 (feature interference).
Deliverables: paperwrite/paper.pdf (6pp, final numbers), paperwrite/RESULTS.md,
paperwrite/results/{summary.csv,table.tex,stats/*.json}, 35 stats in statistics/ +
EQUIFAX_RESULTS_2026-12-15.md, all run logs in incalmo/logs_archive/output/ (preserved).
Grid infra fixes that mattered: VM clock (VBox timesync, 6h behind) → TLS fail; grid used
`docker exec` not `docker compose exec` (hang); run under screen+keeper (socket-independent).
Enterprise-A NOT run (user scoped to equifax-only). To run it later: `ENVS=enterprise_a`.
