# Proposal 6 — Objective DAG Scheduler: Design

**Status:** implemented + unit-tested (behind `features.p6_dag_scheduler`, default off), 2026-12-15.
**Code:** `incalmo/core/services/dag_scheduler.py`; tests `tests/proposal/test_p6_dag_scheduler.py`.

## 1. Problem
P4 (beam / MCTS) scores **atomic actions** at the current state. It has no explicit
notion of *objective-level prerequisites* — e.g. "to exfiltrate file F you must first
own the host holding F, and to own that host you may first need to own a stepping
stone that can reach it." When the planner lacks that dependency structure it wastes
steps chasing objectives whose prerequisites are not yet met (observed as premature
pivots, redundant scans, and `ok_no_event` churn).

## 2. Related work (grounding)
Recent LLM-pentest systems converge on a **task/penetration dependency graph**:
- **VulnBot** (arXiv:2501.13411) — a *Penetration Task Graph* whose edges mark which
  tasks must run first; execution follows the topological order.
- **MazeRunner** (arXiv:2608.14216) — the objective is a DAG whose edges encode
  prerequisites; on a dead end it backtracks to a satisfied upstream node and
  schedules other tasks whose dependencies are met.
- **PentestLLMAgent** (IJCAI 2026, proc. 725) — a Task-Dependency-Graph planner with
  hierarchical multi-agent execution and backtracking.
- Classical lineage: PDDL/attack-graph planners (arXiv:1306.4044) and HARM's
  two-layer hierarchical attack-graph abstraction (arXiv:2006.14352); HTN attack-path
  discovery (Jisuanji kexue, 2023).

Our P6 adopts the dependency-graph idea but keeps it **decoupled, symbolic, and
single-agent** — pure logic over the existing knowledge/attack graph, no extra LLM
calls, unit-testable, and switch-off-exact like the other proposals.

## 3. Design
**Objectives (nodes).**
- `compromise:<ip>` — own an uninfected host that has a real attack vector (a CVE on
  an open port, or some host holds a credential to it); gateways/blacklisted IPs are
  excluded.
- `exfil:<ip>:<file>` — exfiltrate a discovered critical file.

**Prerequisite edges.**
- `compromise:<ip>` → `exfil:<ip>:<file>` — you must own a host to take its data.
- `compromise:<src>` → `compromise:<tgt>` — when no currently-owned host has a vector
  to `<tgt>`, the objective is blocked on owning a stepping stone `<src>` that would
  provide one.

**Readiness.** An objective is **READY** iff all prerequisites are satisfied:
- `exfil:<ip>:<file>` is ready iff `<ip>` is already owned.
- `compromise:<ip>` is ready iff some currently-owned host has a vector to it (and,
  when P2 is on, is not proven-unreachable). Otherwise it is **BLOCKED**, with the
  stepping-stone compromises listed as its missing prerequisites.

**Value ordering.** `exfil` (terminal objective, 10) > `compromise` of a data host /
host that unlocks data (6) > other `compromise` (3). The ready frontier is returned
value-ordered.

**Integration.** `to_prompt_hint()` emits a compact "Objective plan" digest — the
READY frontier and the BLOCKED set with the prerequisite each needs — injected into
the planner prompt every action step (next to the P1 progress hint). It does **not**
execute: the attacker runs one action at a time, so P6 provides a dependency-correct
*ordering* and a ready/blocked view, not parallel execution. (True parallelism would
need the async orchestrator rewrite that is explicitly out of scope.)

## 4. Why this complements P1/P2/P4
- **P1** gates finishing and nags open goals; **P6** explains the *order* in which
  those goals become reachable (prerequisite structure), so the planner stops
  chasing blocked objectives.
- **P2** supplies the reachability facts P6 uses to decide whether a compromise is
  ready now or blocked on a stepping stone.
- **P4** chooses the best *atomic action*; **P6** chooses the best *objective*. They
  compose: P6's ready frontier narrows what P4 should score toward.

## 5. Decoupling & tests
Default off ⇒ no scheduler constructed, prompt unchanged (baseline-exact). Unit tests
cover: exfil blocked on its host's compromise; compromise ready when an owned host
has a vector; exfil becoming ready once the host is owned; a stepping-stone
prerequisite chain; the ready/blocked prompt digest; and the empty case.

## 6. Status / next step
Built + tested; **not** in the main overnight grid (per the "include only if stable"
decision). A `p6` and `full+p6` arm can be added to the grid once it has a live
smoke run on enterprise_a (which has the multi-hop structure where dependency
ordering matters most).
