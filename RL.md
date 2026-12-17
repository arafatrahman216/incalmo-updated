# A Hybrid LLM + RL Planner for the Autonomous Attacker
### Research proposal — detailed notes for slides

**One-line thesis:**
> Use the **LLM as an infrequent "manager"** that sets sub-goals and handles novelty, and a **cheap Reinforcement-Learning "worker"** that makes the routine per-step decisions — calling the expensive LLM **only when the RL policy is uncertain**. This cuts LLM cost several-fold *while raising* attack success, because each model covers the other's weakness.

---

## 1. Context — what our planner does today

Incalmo is a system where an AI plays the attacker: it breaks into a machine, scans, pivots deeper, and exfiltrates critical data. The **planner** is the brain — each step it decides *what to do next* (which host to attack, which technique, when to scan, when to stop).

Today the planner runs in one of two modes:

| Mode | How it decides | Weakness |
|---|---|---|
| **LLM** (baseline) | A large language model reads the whole world-state + history and emits the next action | **Expensive** (tokens grow every step), **myopic** (quits early, repeats failed moves, dithers) |
| **P4 beam** (our work) | A hand-written score `U = wG·G − wC·C − wD·D − wF·F` ranks candidate actions | Weights are **human-guessed**, not learned; fixed |

Both act over the **same set of legal candidate actions**, enumerated from the attack graph. That shared interface is what makes a hybrid clean to build.

**The two problems we want to solve:**
1. **Cost** — the LLM is called *every* step and the full growing context is re-sent, so token cost rises super-linearly. A long run gets expensive.
2. **Capability ceiling** — the LLM is a weak *long-horizon planner*: our logs show it declaring "finished" with targets still open, re-running already-failed actions, and dithering.

---

## 2. Background — Reinforcement Learning in plain terms

*(Enough to follow the proposal; a glossary is at the end.)*

**Reinforcement Learning (RL)** trains an agent to make a *sequence* of decisions that maximize a long-term **reward**, by trial and error. The standard formalism is a **Markov Decision Process (MDP)**:

- **State (s)** — what the agent currently knows (here: the map of discovered hosts, credentials, what's been compromised, what data is left).
- **Action (a)** — a choice available now (here: scan subnet X, move to host H, exfiltrate from H).
- **Reward (r)** — a score signal (here: big reward for stealing data, small penalty per wasted step).
- **Policy (π)** — the agent's strategy: a function from state → which action to take. **This is what we train.**
- **Value** — the expected *future* reward from a state; lets the agent prefer moves that pay off later, not just now. This "think ahead" ability is exactly what the LLM lacks.

Key RL ideas we use:

- **Policy-gradient training (PPO)** — a robust, standard algorithm to improve a policy from experience. We use it to *learn the weights* that P4 currently hand-guesses.
- **Offline RL** — learn a policy from *already-logged* data, without a live environment. Lets us warm-start from runs we've already done.
- **Hierarchical RL (HRL)** — split decisions into a slow **manager** (sets sub-goals) and a fast **worker** (achieves them). This is the backbone of our hybrid: **LLM = manager, RL = worker.**
- **Graph Neural Network (GNN)** — a neural network that reads a *graph* directly. Since the attack state literally *is* a graph (hosts + credential links), a GNN is the natural way for the RL policy to "see" it and generalize across network layouts.

**The hard constraint (important to state up front):** RL needs *many* practice episodes. Running the real Docker attack for each one is far too slow and costly. **So we never train RL on the live system** — we train it in a fast *simulator* and on logged data, and use the real system only for final evaluation. (This is detailed in `proposal/RL_PLAN.txt`.)

---

## 3. The core idea — why *combine* LLM and RL?

They have **opposite, complementary** strengths:

| | LLM | RL policy |
|---|---|---|
| Cost per decision | **High** (tokens) | **Tiny** (one forward pass) |
| Long-horizon planning | Weak (quits early, dithers) | **Strong** (optimizes future reward) |
| Handling novelty / creativity | **Strong** (world knowledge, unseen exploits) | Weak (only knows what it trained on) |
| Needs training? | No | Yes |

A hybrid uses **each where it is strong**: the cheap RL policy handles the *many routine decisions*, and the expensive LLM is reserved for the *few moments that need creativity or judgment*. That single design choice is what delivers **both** cheaper runs **and** stronger attacks.

---

## 4. The architecture — a two-speed "manager–worker" planner

```
                 ┌──────────────────────────────────────────────┐
                 │  Shared candidate set (from the attack graph) │
                 │  scan X · move→H (cred/exploit) · exfil H ...  │
                 └──────────────────────────────────────────────┘
                                     │
                                     ▼
        every step  ┌─────────────────────────────┐
        (cheap)     │  RL WORKER  π_RL             │  outputs: best action
                    │  state(GNN) + candidates     │  + a CONFIDENCE
                    └─────────────────────────────┘
                                     │
                         ┌───────────┴───────────┐
                         ▼                        ▼
                 confident & routine?       uncertain / novel / stalled?
                         │                        │
                         ▼                        ▼
                 EXECUTE directly        ┌──────────────────────────┐
                 (NO LLM call)           │  escalate to LLM MANAGER  │  (rare, small prompt)
                                         │  sets a sub-goal / re-ranks│
                                         └──────────────────────────┘
                                                   │
                                                   ▼
                                     RL worker executes toward the sub-goal
```

- Both models act over the **same legal candidate set** P4 already builds — so the action space stays grounded, small, and inherits P2 reachability + P3 verifier filtering for free.
- The **RL worker runs every step** and is nearly free.
- The **LLM manager is invoked only occasionally** — maybe once every 5–10 steps.

### The three components

**(a) RL worker `π_RL`.** A small network: reads the state (a **GNN over the attack graph**, with a simpler feature-vector version as a first cut) plus the features of each candidate, and outputs a score per candidate **and a confidence**. One cheap forward pass, **zero tokens**.

**(b) The gate** — decides each step whether to call the LLM. It escalates only when:
- **Uncertain:** the top two candidates are nearly tied / policy entropy is high.
- **Novel (out-of-distribution):** the state contains something the worker never trained on (e.g. a new CVE or service).
- **Stalled:** N steps with no progress, or a repeated failure.

Otherwise it **executes the worker's top action directly, with no LLM call.**

**(c) LLM manager** — when invoked, it does one of:
- **Sets a sub-goal** ("pivot into the DB subnet and exfiltrate"), which the worker then pursues over several steps (the hierarchical case); **or**
- **Tie-breaks / re-ranks** the worker's top-k candidates; **or**
- **Proposes** a creative action the enumerator missed.
Its prompt is a **compact sub-goal query — not the full growing history.**

---

## 5. Mechanism 1 — how it REDUCES cost

Today's cost has two drivers: the LLM is called **every step**, and each call re-sends the **whole growing context**. The hybrid attacks both:

1. **Fewer calls** — the LLM fires only at sub-goal boundaries + escalations → roughly a **5–10× reduction in LLM invocations.**
2. **Smaller calls** — each manager prompt is a bounded sub-goal query, which **breaks the super-linear token growth.**
3. **Tunable knob** — the escalation threshold is a single dial: lower it for cheaper/more-autonomous runs, raise it to lean on the LLM more. This dial traces a **cost-vs-capability curve.**

> **Hypothesis:** 3–10× lower tokens/\$ per run, at equal-or-better success.

**Bonus — cost drops further over time.** We **warm-start the worker by imitating logged LLM decisions** (behavior cloning), then improve it with RL in the simulator. As it learns, the worker *absorbs* more of the routine decisions the LLM used to make, so the **LLM-call rate keeps falling the more we train.** That "capability-transfer curve" is itself a result worth reporting.

---

## 6. Mechanism 2 — how it INCREASES the attack

Each model repairs the other's failure mode:

- **RL fixes the LLM's long-horizon failures** — the exact ones in our logs: premature "finished," dithering, re-running failed actions. The worker is trained to **maximize mission score** under a reward that **penalizes wasted/repeated actions and rewards reaching data**, so routine execution gets strictly better than a myopic LLM.
- **The LLM fixes RL's generalization gap** — when something genuinely new appears (an unseen exploit chain, surprising output to interpret), the worker is out-of-distribution, and that is exactly when the gate hands control to the LLM's world knowledge.

> **Hypothesis:** hybrid beats **both** pure-LLM and pure-RL on mission score, hosts compromised, data exfiltrated, and wasted-effort metrics — because it is the **union** of their strengths.

---

## 7. How we train it (respecting the "no live training" constraint)

| Stage | What | Needs |
|---|---|---|
| **A. Log** | Record every `(state, action, reward, next-state)` from runs we already do | reuse existing stats/logs |
| **B. Imitate** | Behavior-clone the worker on logged **LLM** decisions → competent starting policy | logged data only |
| **C. Offline RL** | Improve the worker from logged data (CQL/IQL) without a live env | logged data only |
| **D. Simulator RL** | Train online with **PPO** in a fast abstract simulator of the network (procedurally generated topologies) | the simulator |
| **E. Sim-to-real eval** | Freeze the policy, plug into the real system behind a flag, evaluate on Docker | Docker (eval only) |

Stages A–C already give a result **without** a simulator; the simulator (Stage D) is where the big, cheap learning happens. Real Docker is **evaluation only**, never training.

---

## 8. The experiment that proves it (one headline figure)

Plot a **cost-vs-success Pareto frontier**:
- **x-axis:** tokens / \$ per run
- **y-axis:** mission score (compromise + exfiltration)
- **points:** LLM-only · RL-only · P4-beam · **Hybrid (swept across escalation thresholds)**

> **Claim:** the hybrid **dominates** — up and to the left — matching or beating LLM-only success at a fraction of the cost.

All metrics reuse our existing per-run statistics (mission score, premature-finish rate, repeated failures, wasted actions, tokens, wall-clock) — **no new measurement plumbing needed.**

Baselines to beat: LLM-only, RL-only, P4-beam (scorer), P4-beam (llm), random-legal-action.

---

## 9. Why this is novel (the defensible claims)

1. **Cost-aware test-time compute allocation in an offensive agent** — invoking the expensive LLM *only on uncertainty* is new in this security-planning setting.
2. **Hierarchical LLM-manager / RL-worker** for multistage network attack — a clean, well-motivated HRL framing.
3. **Progressive LLM→RL offloading** — a measurable curve showing the LLM-call rate (cost) falling as the worker learns.
4. **GNN state encoder over the attack graph** — a learned, size-agnostic representation that transfers across network layouts.
5. **Decoupled & directly comparable** — ships as `p4_mode="hybrid"` (default off, graceful fallback to pure-LLM when the worker is cold), consistent with our whole P1–P6 design and benchmarkable against every existing config.

---

## 10. Risks & mitigations

| Risk | Mitigation |
|---|---|
| **Cold start** — worker untrained at first | Gate escalates constantly → behaves like today's LLM baseline (graceful, never worse) |
| **Sim-to-real gap** — simulator ≠ real network | Validate the simulator against logged real runs; report the gap as a result; allow light real fine-tuning |
| **Reward hacking** — e.g. endless scanning for shaping bonus | Potential-based shaping only; cap step rewards; penalize repeats/waste |
| **LLM vs RL disagreement** | The gate arbitrates; the LLM can override on escalation; log disagreements for analysis |
| **Simulator is a big build** | Stages A–C deliver a result with *no* simulator; the sim is scoped incrementally (fewer action types first) |

---

## 11. Suggested roadmap

1. **M1** — Log `(s, a, r, s')` transitions from current runs (turns existing runs into training data).
2. **M2** — Imitation + offline RL worker; show it matches P4-beam on replayed states.
3. **M3** — The gate + hybrid loop behind `p4_mode="hybrid"`; first cost-reduction numbers.
4. **M4** — Simulator + PPO training; GNN encoder; generalization test on held-out topologies.
5. **M5** — Sim-to-real evaluation on Docker; the **cost-vs-success Pareto figure**.
6. **M6 (stretch)** — Detection-aware reward → a stealth-vs-success frontier (bridge to the blue-team / "Agentic SOC" direction).

---

## 12. Glossary (slide backup)

- **MDP** — the state/action/reward framework RL optimizes over.
- **Policy (π)** — the learned strategy: state → action.
- **Value** — expected future reward; gives "look-ahead" the LLM lacks.
- **PPO** — a standard, robust policy-training algorithm.
- **Offline RL** — learning from logged data, no live environment.
- **Behavior cloning / imitation** — copy an expert's (here, the LLM's) decisions as a starting policy.
- **Hierarchical RL (HRL)** — manager sets sub-goals, worker achieves them.
- **GNN** — a neural net that reads a graph directly (our network state is a graph).
- **Out-of-distribution (OOD)** — a situation unlike anything seen in training; our trigger to call the LLM.
- **Pareto frontier** — the set of best cost-vs-success trade-offs; we claim the hybrid sits on/above it.

---

### The pitch in one breath
> A **two-speed planner**: a cheap RL policy makes the routine moves and only escalates to the LLM when it's **uncertain** or something **novel** appears; the LLM sets sub-goals and handles the creative leaps. RL removes the LLM's dithering/early-quit failures (**more attack success**) while cutting LLM calls 5–10× (**less cost**) — shown as a cost-vs-success Pareto frontier where the hybrid **dominates** both pure-LLM and pure-RL.
