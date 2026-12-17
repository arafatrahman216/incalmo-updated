# Incalmo — Findings So Far & Plan Forward
### Status check: what we built, what the data actually shows, and where we go next

---

## 1. What's actually implemented

| Proposal | Idea | Status |
|---|---|---|
| **P1** — Goal & progress manager | Don't let the agent quit early; track remaining work | ✅ Built, flag-gated |
| **P2** — Location-aware attack graph | Reachability depends on where you're standing | ✅ Built, flag-gated |
| **P3** — Verifier / contracts | Confirm a move *actually* worked, not just "no error" | 🟡 Narrow slice only (`p3_lateral_verify`) |
| **P4** — Bounded beam search | Score top-k candidate moves, try best-first, auto-recover | ✅ Built, flag-gated |
| **P5** — Structured 4-tier memory | Facts / hunches / failures / plans, with confidence+TTL | ⬜ Design only |
| **P6** — Parallel (DAG) execution | Run independent attack steps concurrently | ⬜ Design only |

Every proposal is an **independent on/off flag** — all off = stock Incalmo. 38 proposal-level unit tests pass. This decoupling discipline is the most solid thing we have right now.

Plus: two infra fixes — `c2_pivot_relay` (DB couldn't beacon to the C2 across subnets; fixed with a relay on the pivot host) and `p3_lateral_verify` (withholds a lateral edge after repeated failures, breaks retry loops).

---

## 2. The honest headline: our evidence base is n = 1

- 107 run logs exist, but only **15** carry a usable mission score — all single-trial, all one day (2026-10-08), all one model (gemini-2.5-flash).
- **Zero repeated trials per configuration.** No variance, no confidence interval, no significance test is possible on any number we've quoted so far.
- This is the single biggest problem with the project right now — bigger than any missing feature.

---

## 3. What we *thought* the data said, vs. what it actually says

**Before:** "equifax mission score flips between 1.0 and 0.267 — looks like noisy LLM variance."

**Re-checked, carefully:**

| equifax_large | mission score | runs |
|---|---|---|
| P4 **OFF** | **1.0** | 5 / 5 |
| P4 **ON** | **0.267** | 5 / 5 |

This is a **perfect, deterministic split** — not noise. Turning on P4 (in its shipped default mode) consistently makes the agent fail to exfiltrate data, at ~3× the token cost.

**Root cause:** P4's symbolic scorer leads and demotes the LLM's own action; the agent never finishes owning the database, so the exfiltration step never fires.

**Takeaway:** P4, as shipped, is a **negative result**, not an improvement — and we need to say so honestly rather than bury it.

---

## 4. The P1/P2 "win" on the second environment isn't established yet

- On `enterprise_a`, P2 scored higher (0.533) than baseline/P1/both (0.20) — but **every single one of those runs had P4 turned on**, i.e. measured inside the already-degraded regime above.
- Our earlier explanation ("P1 nags the agent off-course toward an infeasible target") doesn't hold up — the relevant P1 sub-flags were all off during that run.
- Most likely explanation: single-sample LLM variance at an unpinned temperature (~1.0), not a real P1/P2 effect.

**Bottom line:** we cannot yet claim P1 or P2 improves anything — we can only claim the *code* is correctly decoupled. The experiment hasn't been run cleanly enough to say yes or no.

---

## 5. Other gaps that limit what we can claim

- **No stock-Incalmo control** — the relay fix is present in every scored run, so we're comparing against our own patched baseline, not the published tool.
- **Saturated benchmark** — equifax already scores 1.0 at baseline with P4 off, so there's no headroom left to show P1/P2/P5 doing anything on it.
- **Blunt metric** — "compromise" counts the very first foothold host, and equifax has only 1 critical file, so the exfiltration term is a single coin-flip (0 or 1) that dominates 60% of the score.
- **Temperature/seed not logged** — can't tell real effect from LLM randomness after the fact.

None of this means the proposals are wrong — it means **we can't yet tell**, and that's the thing to fix before adding more features.

---

## 6. Should we use RL? — Not yet, and here's the reasoning

We seriously considered using reinforcement learning (instead of the hand-tuned P4 scorer) to pick the agent's next high-level action. Verdict: **not for this phase** — defer to future work.

**Three independent reasons, each enough on its own:**

1. **No sequential data.** Across all 107 runs, trajectories are only ~0–2 high-level steps long. That's ~10² transitions; offline RL (CQL/IQL) needs 10⁵–10⁶. There's barely a "sequence" for RL to learn from — a 4-feature hand-tuned score already captures about as much signal as a learned one could.
2. **The reward itself is noise-dominated.** The *same* configuration scores 1.0 one run and 0.267 the next (see §3) — before we fix that, RL would just be fitting randomness, not a real value function.
3. **No simulator exists.** Online RL needs thousands of cheap trial episodes; we only have slow, real Docker attacks (~7–11 min each). Every published RL-for-pentesting result that actually works (Pentest-R1, L-ARLPT, Hierarchical-PPO+LLM) trains inside a *simulated* environment first — building and validating one here is a ~4-month project by itself, not a 2-month add-on.

**What we'll keep from this exploration:** a small, cheap future-work ablation — fit a simple learned re-weighting of the same 4 beam features (goal-gain, cost, detection, past-failures) offline from logged runs, and report *"a learned weighting roughly matches the hand-tuned formula"* — never "RL beats beam search," since that isn't measurable yet.

RL also targets the wrong failure mode: our real problems (quitting early, false "success" with no actual effect, repeating failed moves) are fixed more cheaply and more verifiably by **symbolic contracts (P3)**, not by a learned policy.

(We also looked at fine-tuning a smaller open model on our run logs to match Gemini — not feasible yet either: we only have ~85 genuinely good demonstration trajectories out of 2,441 total, which is 2 orders of magnitude short of what tool-use fine-tuning needs.)

---

## 7. The one thing to focus on next: fix the measurement, then build P3

**Why P3 is the right next build:** the data shows Incalmo is bottlenecked by *trust/verification failures* — the agent declares success with no real effect ("silent no-op" success, seen 9–33 times per run), quits too early, or repeats failed moves — **not** by the underlying model being too weak. P3 (verifier/contracts) directly targets exactly that, and makes P1's and P2's signals trustworthy in the first place.

**Everything else is paused:** P5, P6, fine-tuning, and full RL are explicitly future work, not this cycle.

---

## 8. 8-week plan

**Weeks 1–2 — Fix the measurement (no new science, pure infra)**
- Log temperature + seed on every run; pin temperature in config.
- Fix the mission metric: goal-hosts-only compromise count, graded per-file exfiltration, a no-op floor baseline.
- Define a clean experiment grid: {relay off/on} × {P4 off/on} × {baseline, P1, P2, both}.
- **Gate:** don't start re-running until the harness + metric are actually trustworthy.

**Weeks 3–4 — The re-run that actually settles things**
- ≥5–10 trials per configuration, on equifax **and** enterprise_a, with P4 isolated and a true relay-off stock-Incalmo control (~128 runs).
- Add one new, non-saturated environment so baseline doesn't already max out.
- **Decision gate:** do P1/P2 show a statistically real effect once we can actually measure noise? If yes → proceed as a results paper. If no → pivot to an honest "P4 negative result + decoupling methodology + benchmark critique" paper — still publishable, just a different story.

**Weeks 5–6 — Build P3 (verifier/contracts) — the one new capability**
- Per-step before/after snapshot of the touched part of the network, a declared expected outcome per action, and a comparator that catches "claimed success, nothing happened."
- Add a 3rd environment for cross-environment generalization.
- Re-run the grid with P3 included, multi-trial.

**Weeks 7–8 — Broaden and write**
- Add a second LLM (not just Gemini) on the same grid, and a plain baseline agent with no world-model, for external comparison.
- If time allows: the small offline RL re-weighting ablation from §6 (future-work framing only).
- Write up: the honest P4 story as the central empirical finding, P1+P2 as one world-model contribution, the decoupling methodology, and the benchmark/metric critique.

---

## 9. Where we're aiming this

Not a top-tier security conference in 8 weeks — the evidence bar isn't there yet (n=1 data would get desk-rejected). Realistic target: a rolling venue that can absorb a stronger second round — **IEEE TDSC** (agentic-systems special call) or **Computers & Security**, with a later conference version (RAID / ACSAC / CCS) once the multi-trial data lands.

**The most defensible story we can tell right now:** *decoupled, independently-switchable world-model improvements to an LLM network-attack agent (P1 + P2), with an honest characterization of symbolic beam-search planning (P4) — including where it currently hurts, not just where it helps.*

---
---

# Technical Deep Dive
### How P2 and P4 are actually built, and the detailed theoretical plan for P6 (parallel DAG execution)

---

## 10. Deep dive — P2: location-aware attack graph

**The bug this fixes (seen live in our logs).** Today, reachability is **global and optimistic**: `AttackGraphService` emits an attack edge `attack_host → target` whenever the target has an open/exploitable port or the attacker holds a credential to it — with no check that `attack_host` can actually *route* to the target's subnet. Concretely: from the C2 vantage (`192.168.200.10`, web-network) the DB subnet `192.168.201.0/24` is not routable, yet the graph still offered the DB as attackable; the SSH pivot action "ran" but the implant never beaconed back. P1 then nagged forever about a goal that was never reachable.

**Core idea.** Model reachability as **vantage-conditioned**, and derive it **empirically from scans**, instead of assuming it from topology metadata.

**The data structure** (`core/services/reachability_model.py`):
```
ReachabilityModel:
  key:   stable host identity (sorted tuple of a host's IP addresses)
  value: { subnet_mask → { status: reachable|unreachable,
                            confidence, first_seen, last_seen } }
```

**How a fact gets written — every scan is evidence:**
- A scan from vantage `V` against subnet `S` that **returns hosts** → proof `V → S` is reachable → mark `reachable`.
- A scan that **returns nothing** → evidence `V` cannot reach `S` (or `S` is empty) → mark `unreachable`.
- **Same-subnet is always reachable** — computed directly from IP/subnet-mask arithmetic, no scan needed.
- **Update rule:** a positive (reachable) observation always wins and refreshes the timestamp; a negative one only overwrites if we never saw a positive — reachability is treated as *monotone toward reachable* (a door seen open once stays open for this model; see Gap G11 below for the one weakness this creates).

**The query is three-valued, not boolean** — `can_reach_host(attack_host, target_host)`:
1. same subnet → **True**
2. any of the target's subnets observed reachable from here → **True**
3. all known records for the target's subnets say unreachable → **False**
4. nothing recorded yet → **Unknown**

**The locked design decision (D1 — conservative):** the attack graph only emits an edge when the answer is **True**. **Unknown is treated as not-reachable.** An attack you've never verified a path to simply isn't offered — you must scan from a vantage that can see it first to earn the edge. Crucially, **scanning itself is never gated** by this rule — the agent can always try to expand its view, which is what keeps the conservative policy from dead-locking.

**Where it's wired in:**
- `core/actions/HighLevel/scan.py` — after every subnet scan, when `features.p2_location_aware` is on, calls `reachability.record_scan(vantage, subnet_mask, hosts_found=bool(...))`.
- `core/services/attack_graph_service.py` — holds an optional `ReachabilityModel` (injected when the flag is on, `None` otherwise); `get_possible_attack_paths` requires `can_reach_host(...) == True` before emitting any edge when the model is present. **Flag off → model is `None` → byte-identical to today's global behavior.**
- The reachability summary is also **surfaced directly in the LLM's prompt** (decision D3) — a per-vantage digest of *reachable / unreachable / unscanned* subnets, plus an instruction to scan before attacking an unscanned subnet — so the model reasons about location instead of being silently filtered.
- Because P1's goal-coverage oracle calls the same `get_possible_attack_paths`/`get_possible_targets_from_host`, turning P2 on **automatically makes P1 location-aware too**, with zero changes to P1's own code — a clean example of the "soft synergy, no hard dependency" rule (R2).

**Why conservative-unknown, not optimistic-unknown:** treating *Unknown* as reachable is exactly the baseline bug — it attacks blind. Treating it as unreachable, while leaving scanning always free, gives a self-correcting loop: **scan → learn → unlock new edges.** Three-valued logic matters because *"known-unreachable"* and *"never tried"* genuinely call for different behavior — one is a dead end, the other is a cue to go scan.

**Known limitation (flagged in our own audit, Gap G11):** because a positive observation is monotone ("a door seen open once stays open") but has no TTL/decay, one flaky *empty* scan can also permanently mark a subnet `unreachable` if it's never retried — this is exactly what the planned P5 Fact-tier (with confidence decay) is meant to fix later.

---

## 11. Deep dive — P4: bounded beam search

**Honest framing first.** This is **depth-1 best-first action selection** over the attack graph — *not* classic lookahead/tree beam search or MCTS. A live attack has **no simulator**: you cannot "try" a move and undo it, because executing it has real, irreversible effects (and real token/time/detection cost). So the "beam" is the **top-k alternatives at the current state**, tried best-first; if the best one fails *verified*, we **promote the next candidate without asking the LLM to replan**. True multi-step beam search would need a learned transition model — explicitly future work (ties to the RL discussion in §6).

**The optimization model.** State `s` = the attacker's knowledge graph (owned hosts, credentials, reachability, data exfiltrated so far). At each decision point, the legal action set `A(s)` is enumerated **symbolically, with no LLM call**:
- `LateralMove(v → t)` for every owned vantage `v` and every target `t` in `attack_graph.get_possible_targets_from_host(v)` — **already filtered by P2's reachability and P3's retry-guard**, so P4 respects location and avoided-failures for free.
- `ExfiltrateData(v)` for any owned `v` still holding un-exfiltrated critical files.
- `Scan(v, subnet)` for subnets not yet scanned from `v` (skipping subnets P2 already knows are unreachable).

**The scoring formula — one scalar utility per candidate:**
```
U(a) = wG·G(a) − wC·C(a) − wD·D(a) − wF·F(a)
        goal gain   cost     detection   past failures
```

- **G(a) — goal progress**, from a distance-to-goal heuristic:
  1. Identify all **goal hosts** — machines holding critical files not yet exfiltrated.
  2. Run a **multi-source reverse BFS** outward from every goal host over the attack graph (edge `x → y` iff `y` is exploitable from `x` or `x` holds a credential to `y` — a *structural* definition, independent of who currently holds an agent, so the distance map is stable step to step), labelling every host with its hop-distance to the nearest goal.
  3. `ExfiltrateData` from a goal host → fixed high value (the objective itself). `LateralMove` to target `t` → `GOAL_BASE / (1 + dist(t))` (0 if `t` can't reach a goal at all). `Scan` → small, **boosted when no data-holding host is known yet** (recon is worth more when you're blind).
- **C(a) — cost** and **D(a) — detection risk:** static per-technique lookup tables (e.g. scanning is cheap but noisy; credential reuse is quiet; exploits are costly).
- **F(a) — past failures:** a soft penalty = how many times this exact `(vantage, target, technique)` has already *verified*-failed — heavily weighted so a repeatedly-failing move sinks to the bottom of the beam. (Hard infeasibility — unreachable / no privilege — is already excluded from `A(s)` upstream by P2/P3; `F` only down-ranks things that are *technically legal but keep not working*.)

**Enumerate → score → keep top-k (`p4_beam_width`, default 3) → try best-first.**

**Two configurable modes (`p4_mode`):**
- **`"scorer"`** (shipped default) — the symbolic beam leads; the LLM's own suggested action for the step is appended **last**, as a safety-net fallback.
- **`"llm"`** — the LLM leads; the scored symbolic beam becomes the **recovery queue** used only when the LLM's own pick fails verification.

Both modes share the same enumerate/score/rank/best-first-with-fallback loop; they only differ in which candidate goes first.

**Decoupling (R2):** `p4` off → `beam_planner` is `None` → original single-action path, unchanged. `p4` on + `p2` off → enumeration falls back to global reachability (still correct, just less precise). `p4` on + `p3` off → the "did it succeed" check falls back to a cheap heuristic (new infected host / exfil event present) instead of a full contract verdict.

**The measured result (this is the one we must say honestly — see §3 above):** on the one topology where we have a clean A/B (`equifax_large`), the shipped default (`p4_mode="scorer"`) **regresses** mission score from 1.0 to 0.267 at ~3× the token cost, because the symbolic scorer's lead demotes the LLM's own action before it ever finishes owning the database — the exfiltration candidate then never has data to fire on. The fix under consideration (not yet re-measured): either report `p4_mode="llm"` instead (where the LLM still leads and the scorer only provides fallback/efficiency), or correct the scorer-leads ordering directly in `llm_strategy.py`. Either way, P4's honestly-measurable payoff is **fewer wasted steps, lower token cost, less run-to-run variance, and deterministic recovery from failure** — not (yet, as shipped) a higher success ceiling.

---

## 12. The detailed plan for P6 — parallel DAG execution (not yet built)

**Why this is the hardest proposal, and why it's parked for now.** Of all six proposals, P6 is the only one that needs **infrastructure changes below the planning layer**, not just a new scoring/graph module on top of the existing loop. That's why our own design notes flag it as the riskiest, ~4–6 week item, and why the 8-week plan (§8) explicitly keeps it as future work. Below is the actual design we'd execute when we get to it, so it's ready to put on a slide and build from later.

### 12.1 Why today's execution is strictly serial

The planning loop (`llm_strategy.py`) asks the LLM for **one** high-level action, hands it to `HighLevelActionOrchestrator.run_action(action)`, which `await`s the action's `.run(...)` to full completion — and a high-level action itself usually chains one or more `LowLevelActionOrchestrator.run_action(...)` calls, **each of which blocks for `command_delay` seconds** waiting for the real C2 agent to check in and report a result over HTTP (`C2ApiClient.send_command` / `get_agents`). Only once all of that resolves does `EnvironmentStateService.parse_events(events)` fold the result into the shared world-model, and only then does the next planning round start.

Nothing here is accidental-to-fix: it's correct and necessary for actions that genuinely depend on each other (you cannot exfiltrate from a database you haven't pivoted to yet). The waste is that **independent** work — e.g. scanning two unrelated subnets, or exfiltrating from two already-owned databases — still goes through this same one-at-a-time queue.

### 12.2 The dependency model (the actual DAG)

- **Node** = one candidate high-level action (reuses `BeamPlanner.enumerate_candidates()` from P4 — same symbolic, P2/P3-filtered candidate set, no new enumeration logic needed), tagged with a `touches` set: `{vantage_host_key} ∪ {target_host_key} ∪ {credentials it consumes/creates} ∪ {subnet it scans}`.
- **Edge `u → v`** when `v`'s precondition depends on an effect `u` produces — e.g. `LateralMove(web→db)` must precede `ExfiltrateData(db)`; a `Scan` of a subnet must precede any `LateralMove` whose target that scan is what makes reachable (this plugs directly into P2: an edge can only enter a *schedulable* state once P2 has marked the target reachable).
- **No edge (independent)** when two candidates' `touches` sets are disjoint and neither is a precondition of the other — e.g. `Scan(web, subnet_A)` and `Scan(c2, subnet_B)`; or `ExfiltrateData(db1)` and `ExfiltrateData(db2)` once both hosts are already owned.
- This is the standard **independent-task-set DAG scheduling** pattern: compute readiness per round (all nodes whose predecessors have completed), dispatch the whole ready layer concurrently, synchronize, recompute the next layer (because new information — a newly-discovered host, a newly-reachable subnet — can change what's "ready").

### 12.3 The per-round scheduling algorithm

```
1. Build the candidate set A(s)          — reuse BeamPlanner.enumerate_candidates()
2. Greedily pack a conflict-free batch:
     sort candidates by P4's own utility score U, descending
     batch = []
     for cand in candidates:
         if cand.touches is disjoint from every admitted candidate's touches
             AND cand has no unresolved dependency on another candidate this round:
             admit cand into batch   (cap batch size at p6_max_concurrent)
3. Dispatch the batch concurrently:       await asyncio.gather(*[orchestrator.run_action(a) for a in batch])
4. SYNC BARRIER:                          gather() already blocks until the whole batch finishes
5. Deterministic merge:                   fold each action's events into the world-model
                                           in a fixed order (e.g. candidate id) — concurrent
                                           EXECUTION, serial, race-free STATE UPDATE
6. Re-run P1's goal/progress check and P4's failure bookkeeping on the merged state,
   then go to step 1 for the next round.
```

Biasing admission by descending utility score (not arrival order) means when two candidates *do* conflict, the scheduler keeps the more valuable one for this round and defers the other — concurrency serves the same goal-directed priority P4 already established, it doesn't fight it.

### 12.4 The actual infrastructure work this requires (the hard, 4–6 week part)

This is exactly what our design notes mean by *"needs async orchestrator + C2 command-model changes (today synchronous)"*:

- **`C2ApiClient` calls are blocking I/O, not just synchronous Python** — today `LowLevelActionOrchestrator.run_action` wraps a per-agent `send_command` / `get_agents` HTTP round-trip and an `asyncio.sleep(command_delay)`. Simply wrapping several of these in `asyncio.gather` does **not** parallelize them if the underlying HTTP calls are blocking (`requests`-style) — they'd need to move to an async HTTP client, or be dispatched via `asyncio.to_thread` so the event loop can actually overlap them.
- **The world-model is not safe for concurrent writes.** `EnvironmentStateService.parse_events` / `AttackGraphService` must only ever be mutated by one coroutine at a time — hence the explicit **serialized merge step** (§12.3, step 5) rather than trying to make the whole world-model thread-safe. Execution is concurrent; the state update that follows it is not.
- **Logging must tolerate concurrent calls.** `HighLevelActionOrchestrator.run_action` already mints a fresh `HighLevelContext(hl_id=uuid4())` per call (so IDs don't collide across concurrent invocations — this part is already safe), but the shared `logging_service.action_logger()` sink needs to either be append-safe under concurrent `.info(...)` calls or have writes queued and flushed serially.
- **C2/agent load control.** Real attack infrastructure (and the honeypot-style lab environment) may not tolerate unlimited concurrent commands to multiple agents — hence `p6_max_concurrent` as a hard cap on batch size per round, not just a scheduling nicety.

### 12.5 Config flags (same pattern as every other proposal)

```
features.p6_dag_scheduler:  bool  = False   # master switch
p6_max_concurrent:          int   = 3       # cap on batch size per round
p6_conflict_policy:         str   = "resource_lock"   # the touches-set test above
```

### 12.6 Decoupling / graceful fallback (R1–R2)

- `p6` off → scheduler is never built; the existing one-action-per-round loop runs exactly as today.
- `p6` on + `p2` off → candidate enumeration falls back to global reachability (same soft-degradation pattern P4 already uses).
- `p6` on + `p4` off → P6 still needs *some* ranked candidate list to decide what to batch; it reuses P4's `BeamPlanner.enumerate()/score()` as a library call even when `p4_beam_search` itself is off — a **soft dependency on P4's code**, not a hard dependency on P4's feature flag (this distinction matters for the paper's decoupling claims and needs to be stated precisely).
- `p6` on + `p3` off → per-action success checks in the batch fall back to the same cheap heuristic P4 uses without P3.

### 12.7 Planned tests (fixture harness — no LLM, no Docker, no C2)

- `test_independent_actions_batch_together` — two `Scan` candidates on disjoint subnets from disjoint vantages → both admitted into the same round.
- `test_dependent_actions_serialize` — `LateralMove(web→db)` and `ExfiltrateData(db)` offered in the same round → only the `LateralMove` is admitted; `ExfiltrateData` appears in the *next* round once `db` is owned.
- `test_shared_resource_conflict` — two candidates both wanting the same vantage host → only the higher-`U` one is admitted this round, the other waits.
- `test_merge_determinism` — a fixed batch + fixed event set merges to the same world-model state on repeated runs (no ordering-induced races).
- `test_p6_off_single_action_per_round` — regression guard: flag off is byte-identical to today's loop.

### 12.8 Expected payoff — stated honestly, same bar as P4

P6 is a **throughput / wall-clock proposal**, not a capability proposal: on wide topologies with many genuinely independent subnets/hosts, it should cut end-to-end run time by overlapping C2 round-trips that are currently serialized for no dependency reason. It is **not** expected to change *what* the agent can ultimately reach or the mission-score ceiling — same honesty standard we're applying to P4's result. Its real risk is entirely in §12.4 (concurrency-safety engineering), which is why it's sequenced *after* the measurement fixes and P3 in our plan, not alongside them.
