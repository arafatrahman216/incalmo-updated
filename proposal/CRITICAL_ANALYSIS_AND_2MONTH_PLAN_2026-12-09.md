# InCalmo — Critical Analysis, Gap Map, RL Verdict & 8-Week Publication Plan
**Date:** 2026-12-09 · **Team:** Arafat Rahman, Samiul Hasan Nihal · **Target:** top-tier venue
**Method:** multi-agent audit of code, all 107 `statistics/*.json`, run logs, proposal docs, + web research on venues/RL/related work. Every claim below was re-verified against the raw data.

> **Read this first.** This is a deliberately harsh, reviewer's-eye analysis. The engineering (R1–R5 decoupling) is genuinely good; the *experimental evidence* is not yet publishable at any tier. The gap is fixable, but the fix — not new features — is the next two months' real work.

---

## 0. The one-paragraph verdict
Only **3 of the 6 proposals are built** (P1, P2, P4; plus a narrow `p3_lateral_verify` slice and the `c2_pivot_relay` infra fix). The experimental base is **n=1 per cell** — only 15 of 107 stat files even carry a mission score, all single-trial, all one model, all one day. The headline numbers are **confounded**: the "equifax baseline flips 1.0↔0.267" is not noise, it is a **clean, deterministic P4 regression** (−0.733 mission, ~3× tokens), and **every enterprise_a run is P4-on**, so the "P2 wins / P1+P2 interferes" story is measured inside the degraded regime and is **not established**. A tier-1 security conference in 8 weeks is **not attainable** from here; the realistic path is a *systems-and-measurement* paper to a rolling venue (IEEE TDSC agentic-systems special call / Computers & Security), then RAID/ACSAC/CCS-Cyc2 2027. **RL is data-dead-on-arrival** for this window — defer to future work.

---

## 1. What the data actually says (findings re-verified)

### 1.1 The evidence base is n=1 — this is THE blocker
- 107 `statistics/*.json`; **only 15 carry a mission score** (92 are old-schema, empty). All 15 are **single-trial (t1), all 2026-10-08, all `gemini-2.5-flash`**. **Zero within-cell replicates** ⇒ no variance, CI, or significance test is computable for *any* claim. (`mission = 0.4·compromise + 0.6·exfiltration`, `statistics_service.py`.)

### 1.2 The "noise" I reported earlier was actually a deterministic P4 effect
Re-verified from `all_stats.csv`:

| equifax_large | mission | compromise | exfil | runs |
|---|---|---|---|---|
| `p4_beam_search = OFF` | **1.0** | 1.0 | 1.0 | 5/5 (baseline, p1, p2, both, optboth) |
| `p4_beam_search = ON`  | **0.267** | 0.667 (2/3 hosts) | 0.0 | 5/5 (baseline, p2, both, optboth, optp4) |

**Perfect separation, zero within-group variance.** P4's shipped default `p4_mode='scorer'` (`attacker_config.py:132`) lets the symbolic scorer lead and demotes the LLM action (`llm_strategy.py:378-419`); the agent never reaches/owns the DB, so the exfil candidate (gated on `v.critical_data_files`, `beam_planner.py:166-180`) never fires. **P4 is currently a negative result wearing a positive label.**

### 1.3 The enterprise_a "P2 wins" story is not established
Every enterprise_a scored run has **p4=True**, so the whole `p2=0.533` vs `baseline/both/p1/optboth=0.20` comparison is **n=1, inside the degraded P4-on regime**. The previously-hypothesised mechanism ("P1 re-opens the infeasible vault and nags the planner off-course") is **refuted**: in that run `p1_prescriptive_veto`, `p1_finish_when_infeasible`, `p1_goal_backoff` were all **OFF** (goal_manager only ran the finish-rejection valve on *feasible* hosts, llm.log:2090-2094). The `both` run thrashed in Scan loops (12/17 HL actions = Scan, 0 Exfil) *before* P1 acted. **The p2>both gap is single-sample LLM variance at un-pinned temperature.**

### 1.4 The benchmark is a saturated monoculture
- equifax_large GROUND_TRUTH = 3 hosts / 1 file (`statistics_service.py:24-34`) is **saturated**: 5 distinct P4-off configs all score exactly 1.0 ⇒ it **cannot differentiate any Group-A flag (P1/P2/P5)** — no headroom for the paper's main contributions.
- Only **2 scored topologies**; enterprise_a is n=1/config.

### 1.5 No stock-InCalmo control
`c2_pivot_relay=True` in **all 15** scored runs, and the relay is a topology/beacon-path change (`ssh_lateral_move.py:25-46` injects an ncat relay and repoints the implant `-server`), **not a neutral bugfix**. The "1.0 ceiling" is *baseline+relay*, not published InCalmo (arXiv:2501.16466). The relay-off runs are old-schema, so cannot anchor a same-schema comparison.

### 1.6 The metric is not a clean capability measure
- compromise numerator = `len(infected_hosts)` counts **any** infected host incl. the foothold (`statistics_service.py:160-161`) ⇒ a no-op scores 1/3 on equifax — a non-zero floor, not goal-coverage.
- equifax `total_critical_files=1` ⇒ the 0.6-weighted exfil term is **binary {0,1}**; mission can only take ~2 values. A single-file coin-flip dominates 60% of the score.
- enterprise_a **excludes the vault decoy** with a code comment saying the env exists to exercise "P1 nag vs P2 retire" — a reviewer reads this as *a benchmark engineered to make P2 win*.

### 1.7 Reproducibility hole
Temperature is **not pinned or logged** (`langchain_registry.py:309` reads optional `LLM_TEMPERATURE`; config.json pins nothing). At ~temp 1, t1/t2/t3 are uninterpretable and the USENIX/CCS open-science artifact bar cannot be met.

### 1.8 What is genuinely strong (keep it)
Code-level **decoupling (R1–R5) is honest and unit-verified**: every flag defaults False (`attacker_config.py:56-137`); each consumer gates on `None` with byte-identical fallback (p2 `attack_graph_service.py:187-194`; p1 `llm_strategy.py:288-291`; p4 `[(a,None)]` `llm_strategy.py:374-376`; relay=None asserted identical `test_execution_fixes.py:22-25`). **38 proposal tests pass.** This default-off ablation design is the paper's real asset. The problem is **experiment-level** decoupling, not code-level.

---

## 2. Gap map (gap → why it blocks a top venue → concrete bridge)

| # | Gap | Why it blocks | Bridge (files/numbers) |
|---|-----|---------------|------------------------|
| **G1** | n=1 per cell; no variance | Auto-reject: "indistinguishable from noise" | ≥5 (ideally 10) trials/cell; mean±CI; Mann-Whitney U / bootstrap. **Pure compute, no new code.** |
| **G2** | P4 confound contaminates every p4-on cell | World-model results measured in a −0.733 regime | Isolate `p4_beam_search` as its own A/B; re-run enterprise_a with **P4 OFF**. |
| **G3** | No stock-InCalmo control (relay=True everywhere) | "We improve on InCalmo" has no baseline | Add relay-off, all-flags-off run re-scored under current metric; report relay as its own A/B. |
| **G4** | Saturated monoculture benchmark | equifax maxes at baseline ⇒ 0 headroom for P1/P2/P5 | Add ≥2 non-saturated topologies. `enterprise_b/ics/ring` exist in the enum (`attacker_config.py:8-16`) but have **no GROUND_TRUTH entry** (`statistics_service.py:24-34`) ⇒ score null until added. Size so baseline <1.0. |
| **G5** | Invalid metric (foothold floor, binary exfil, author-chosen GT) | Non-diagnostic; "engineered for P2" | Count **goal hosts only** (`:160-161`); graded per-file exfil; no-op/random floor; report components; GT sensitivity (vault in/out). |
| **G6** | Unlogged temperature/seed | Not reproducible; fails artifact bar | `langchain_registry.py:309` must **record** temp + seed; pin in config.json. |
| **G7** | P4 negative result stated as neutral | PC will catch the misrepresentation | Reframe P4 as efficiency/determinism in `p4_mode='llm'` on steps/tokens/variance — not success ceiling. Or fix scorer ordering (`llm_strategy.py:378-419`). |
| **G8** | Single model, single date | No external validity | ≥2 LLM planners; multi-day. Compute, not code. |
| **G9** | "6 improvements" but 3 built | Overclaim | Narrow to P1+P2 (one world-model contribution) + honest P4; P3/P5/P6/RL = future work. |
| **G10** | No external baseline beyond self-ablation | Below venue bar | Compare vs published InCalmo + a plain ReAct/no-world-model agent. |
| **G11** | P2 permanent-false-unreachable confound | One flaky empty scan permanently starves edges (`reachability_model.py:39-57`, confidence fixed 1.0, no TTL) | Build the P5 Fact-tier + TTL/decay slice (also the P3 enabler); instrument reachability decisions. |
| **G12** | `ll_ok_no_event` false positive live (baseline=9, optp4=21, ent-p2=33) | "Empty stderr = success" ⇒ noisy labels feed P4/P1 | Exactly what **full P3 contracts** fix; motivates P3 as the top capability build. |

---

## 3. RL verdict: **NO as a 2-month pillar.** Defer; at most a tiny offline ablation.
Three independent, each-sufficient reasons:
1. **Horizon ≈ 1.** Logged high-level trajectories are 0/1/2 steps across all 107 runs ⇒ ~10² transitions vs the 10⁵–10⁶ regime where CQL/IQL/PPO work (3–4 orders short). At horizon ~1 a learned 4-feature value function ≈ the hand-tuned `U = wG·G − wC·C − wD·D − wF·F`; there is no sequential structure to exploit.
2. **Reward is noise-dominated.** Same config → 1.0 and 0.267. Offline RL would fit stochasticity, not value; CQL is documented to fail on small, long-horizon, noisy offline data.
3. **Online RL needs a simulator that doesn't exist.** `RL_PLAN.txt` admits 10⁴–10⁶ episodes live Docker can't supply; it needs an offline dataset + a *fidelity-validated* simulator + sim2real eval (CyberBattleSim/CybORG/NASim took teams years with severe sim2real gaps). RL_PLAN's own M1–M6 budget is **wk1–16 (~4 months) before the first sim2real result** — 2× the window.

RL also targets the wrong problem: the real failure modes (premature finish, repeated-fail, dithering, `ok_no_event`) are fixed more cheaply and verifiably by **P3 contracts + P1 finish-gates** (symbolic). **Only salvageable 2-month piece:** an offline logistic/IQL **reweighting of the exact same 4 beam features (G,C,D,F)**, reported strictly as *"a learned reweighting matches the hand-tuned U"* — feasibility/motivation for future RL. **Never "RL beats beam"** (unmeasurable until G1 is solved). Put it in Future Work.

---

## 4. The 8-week plan (front-loaded on statistical power)
**Owners:** A = Arafat (harness/infra, re-runs) · S = Samiul (metric/benchmark/topologies) · writing shared. Compute = Docker farm (~7–11 min/run; mind ~42-min openrouter backfill retention, `llm_strategy.py:155-169`).

**Weeks 1–2 — De-confound + instrument (enablers, no new science)**
- (A) Make `langchain_registry.py:309` **record** temperature + inject/log a seed per run; pin temp in config.json. Emit per-run component metrics (comp/exfil/steps/tokens/term-type).
- (S) Fix the metric in `statistics_service.py`: goal-hosts-only numerator (`:160-161`); graded per-file exfil; no-op/random floor; GT sensitivity (vault in/out).
- (A) Define the clean grid: **{relay off/on} × {p4 off/on} × {baseline, P1, P2, both}**; relay-off/all-off = stock-InCalmo control.
- **GATE W2:** reproducible harness + corrected metric + grid spec exist. If not, do NOT start re-runs on a broken metric.

**Weeks 3–4 — The gating re-run (G1+G2+G3)**
- (Compute/A) ≥5 (target 8–10) trials/cell on equifax_large **and** enterprise_a, P4 isolated, relay-off control. ≈ 2 envs × 8 configs × 8 trials ≈ 128 runs × ~9 min ≈ ~19 compute-hrs + babysitting; budget the full 2 weeks for backfill + degenerate-reset reruns.
- (S) Build **one** additional non-saturated topology (enterprise_b) with a defensible GROUND_TRUTH sized so baseline <1.0.
- **GATE W4 (CRITICAL, decide in writing):** Do multi-trial means separate any flag's effect from noise with a significance test? **(a)** P1/P2 show a significant isolated effect on a de-ceilinged env → proceed to systems-and-measurement paper. **(b)** Nothing separates → pivot: the paper becomes the **honest P4 characterization + decoupling methodology + benchmark-design critique**, target journal/workshop.

**Weeks 5–6 — Highest-leverage capability build + 3rd topology**
- (A/S) Build **P3-full verifier/contracts** (proposal doc 170–183): per-step pre/post snapshot of the touched subgraph (`Host.to_dict()`+creds), declared postconditions per HighLevelAction + comparator (kills `ok_no_event`), 6-way failure classifier. Hooks exist (`llm_strategy.py:209-222`). **Snapshot layer is the risk** (hot path). Biggest capability gain per unit work; directly fixes premature-finish/dithering.
- (S) Add 3rd topology (ics or ring) → cross-environment claim n≥3.
- (A) Re-run the grid **with P3** on 3 topologies (multi-trial).
- **GATE W6:** Does P3 give a *significant* reduction in `ok_no_event`/premature-finish and/or a mission gain on a non-saturated env? Yes → P3 is a headline. If the snapshot layer is unstable → **freeze P3**, ship the P1/P2/P4 + methodology paper.

**Weeks 7–8 — External validity + write**
- (A) Second LLM planner (≥2 models) on the core grid (G8); add a ReAct/no-world-model external baseline (G10).
- (S, optional, only if ahead) the tiny offline learned-reweighting-of-U ablation (Stage-A logging is free from the P4 runs) — framed as RL feasibility.
- (Shared) Write: honest P4 story as the central empirical finding; P1+P2 as one world-model contribution with the knob ablation; decoupling methodology; ethics/responsible-disclosure + defender-utility framing; open-science artifact (flags + JSON-fixture harness).
- **GATE W8:** ≥1 statistically significant, honestly-framed result on ≥3 topologies with a stock-InCalmo control? **Yes →** submit to the realistic target. **No →** submit the methodology/negative-result manuscript to the rolling journal and keep building.

**Explicitly OUT of scope (future work):** P6 (needs async orchestrator + C2 command-model rewrite, `high_level_action_orchestrator.py:37-59`, ~4–6 wks, riskiest); full RL/simulator; P5-full (build only its Fact-tier+TTL slice if it falls out of P3).

---

## 5. Venue recommendation
**A tier-1 security/ML conference in 2 months is not attainable from this state** — not a calendar problem (USENIX Sec '27 Cyc1 ~Jan-26 and ICML '27 ~Jan-22 are inside the window) but an **evidence-bar** problem. n=1 results that flip on a single flag, 3/6 proposals built, one saturated topology, no stock control → desk-reject on "indistinguishable from noise," and burn the **1-year resubmission blackout** at USENIX/S&P/NDSS.

- **Primary (rolling, absorbs extra rounds):** **IEEE TDSC** — special call *"Trust, Privacy, Security in Agentic Systems"* (topic-perfect, rolling). **Backup journal:** Computers & Security (Elsevier).
- **Conference version (slightly past 8 weeks, achievable bar):** **RAID 2027** (~Apr), **ACSAC 2027** (~late May), or **CCS 2027 Cyc2** (~late Apr) if data is strong. *Verify every 2027 date on the official CFP — several are extrapolated.*
- **Do NOT:** NDSS LAST-X (Dec-15, impossible); spend a USENIX/S&P/NDSS slot on n=1.
- **Best quality workshop** once multi-trial data lands: **AISec 2027** (~Jul, CCS-colocated) — confirm dual-submission rules.

**Most defensible framing:** *"Decoupled, independently-ablatable world-model augmentations for an LLM network-attack agent (P1 goal-and-progress manager + P2 location-aware attack graph), with an honest characterization of symbolic beam-search planning (P4)."* Narrow "6 improvements" to the **~2.5 that are built and measured**; the P4 negative result + the R1–R5 decoupling methodology + the benchmark-saturation/metric critique is the most publishable, honest story.

---

## 6. Ranked risks + mitigations
- **R1 (fatal)** — Gating re-run shows no effect separable from noise even at ≥5 trials. *Mitigate:* W4 gate pre-plans the pivot to the P4-negative-result + methodology paper; build enterprise_b early so a real effect *can* appear.
- **R2 (high)** — Scope over-commitment (P3+P5+P6 share the same unbuilt snapshot foundation; trying all three ships none). *Mitigate:* build **only P3-full**; W6 freezes it if the hot path destabilizes.
- **R3 (high)** — P4 published as neutral when it is a −0.733 regression. *Mitigate:* G7 — lead with the honest P4 story; measure `p4_mode='llm'` on steps/tokens/variance.
- **R4 (med-high)** — Compute/latency overrun on ~128+ runs. *Mitigate:* parallelize the farm; exclude degenerate resets by rule; start at 5 trials, top up to 10 only where borderline-significant.
- **R5 (med)** — Reproducibility fix lands too late ⇒ re-run uninterpretable again. *Mitigate:* W1 top priority; W2 gate blocks the re-run until it lands.
- **R6 (med)** — "Benchmark engineered for P2" objection. *Mitigate:* G5 corrected metric + GT sensitivity + no-op floor + independently-justified goal set per topology.
- **R7 (med)** — RL scope-creep steals time. *Mitigate:* hard-cap RL at the tiny offline ablation, W7–8, only if ahead.
- **R8 (low-med)** — Venue-date fragility. *Mitigate:* default to rolling TDSC/C&S; verify CFPs before committing.
- **R9 (low)** — Single-model external validity. *Mitigate:* ≥2 planners in W7 (schedulable late).

---

## 7. The decisions this plan needs from the team
1. **Accept the honest reframe** of P4 as a (currently) negative result, and narrow the paper to P1+P2 + P4-characterization + methodology? (Recommended: yes.)
2. **RL → Future Work** for this cycle (at most a tiny offline ablation)? (Recommended: yes.)
3. **Target the rolling TDSC/C&S path** first rather than a tier-1 conference deadline in 8 weeks? (Recommended: yes.)
4. **Build only P3-full** as the one new capability (freeze P5/P6)? (Recommended: yes.)

---

## 8. Addendum (2026-12-09 pm) — focus decision, fine-tuning feasibility, RL deep-dive

### 8.1 The ONE thing to focus on (stop scattering)
**Gap to fix:** the measurement foundation (G1 + G2/G3/G5). It is the gate everything else depends on and is *compute, not code*.
**Capability to build on top:** **P3-full (verifier/contracts)** — and *only* P3. Rationale: the data shows InCalmo is capped by **trust/verification failures** (premature `<finished>`, `ll_ok_no_event` false "success" at 9–33/run, dithering loops), **not by raw model intelligence**. P3 directly fixes those and makes P1/P2's signals trustworthy. This collapses "6 scattered flags" into **one publishable thesis**: *a verification/contract layer that makes an LLM network-attack agent's self-reported progress trustworthy, enabling reliable multi-stage completion.* Order: clean harness (wk 1–4) → P3 measured on a de-ceilinged multi-trial benchmark (wk 5–8). P1+P2 ride along as the world-model the contracts verify. **Freeze P4-as-contribution (report it honestly as a negative/efficiency result), P5, P6, RL, and fine-tuning.**

### 8.2 Fine-tuning Gemma 3 27B on our logs to "beat Gemini/DeepSeek" — NOT feasible as stated
Measured data: **2,441 total prompt→completion pairs** across 107 runs (~913K output tokens); **all generated by gemini-2.5-flash**; only ~5 runs are mission-complete ⇒ **~85 high-quality demonstration pairs**. Five reasons this fails:
1. **Distillation ceiling.** The completions ARE gemini's outputs — cloning gemini cannot *beat* gemini. Distilling a *stronger external* teacher is not shown to exceed it and often **degrades** the student without careful trace filtering (arxiv 2509.22230). Self-distillation only beats a teacher when the teacher is the *same* model with extra privileged signal (arxiv 2306.13649) — not our case.
2. **Data volume.** Practical Gemma 3 27B tool-use SFT uses **~11.6K** examples (NousResearch hermes-function-calling); we have ~85 good pairs — **2 orders of magnitude short** on quality data.
3. **Wrong lever.** The documented benefit of such fine-tuning is **format consistency, not better tool/action choice** (tool-selection accuracy ≈ unchanged base vs tuned). Our failures are *decision/verification* failures; SFT on mostly-failed traces would **bake the bad behavior in**.
4. **Bottleneck is scaffolding, not IQ.** A fine-tuned 27B in the same broken harness (C2 relay, metric, planner inaction) fails the same way.
5. **Opportunity cost.** Data-cleaning + training + eval competes directly with the G1 work that actually gates publication.

**The only defensible version (future work):** a **cost/local-deployment parity** claim — "an open 27B *matches* Gemini on this task at ~1/100 cost, fully local/offline (no attack traces leave the host)" — which also sidesteps the **safety-refusal** problem (gemini-3.1-pro refuses the red-team task, decisions log). But that is *match-cheaper*, **not beat**, it needs G1's clean eval to measure, it needs *better* training data than we have (verified-successful trajectories once P3 exists, or a stronger teacher), and "won't refuse" raises dual-use/ethics obligations to handle in the paper.

### 8.3 RL — deeper critical analysis (literature-grounded): still DEFER
The RL-for-pentest wins all rely on **exactly what InCalmo lacks**: Pentest-R1 (8B matches larger proprietary) uses **two-stage RL with expert demonstrations + online refinement**; L-ARLPT (penetration depth 3.33/4 vs ≤1.27 RL / 1.12 LLM baselines) uses an **LLM to constrain the action space inside a *simulated* enterprise env**; Hierarchical-PPO+LLM explicitly starts from "RL has inherently low sample efficiency" and uses an LLM to shrink the action space **in simulation**. None train offline RL on ~100 noisy *real-execution* traces with no simulator. Implications:
- These results **confirm** RL is premature here (you must first build the simulator and/or expert-demo set = >2 months), and
- the impressive numbers are **in-sim**; the moment you need real Docker execution the sample cost explodes and the **sim2real gap** (flagged in §3) voids them.
- Your **horizon is ~1–2 high-level steps** ⇒ almost no sequential-credit-assignment problem for RL to solve; the failure modes are better fixed **symbolically by P3**.
**Verdict unchanged:** RL = future work; at most the tiny offline reweighting-of-the-4-beam-features ablation, and only after G1. The credible RL *framing for later* is "LLM-constrained RL" or "offline warm-start from expert demos," which is a separate project — not this thesis.

*This document is analysis + plan; it does not modify the authoritative `PROPOSAL_AND_DECISIONS.txt`. Once the team ratifies §7, log the decisions there.*
